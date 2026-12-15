// SPDX-License-Identifier: GPL-2.0
/*
 * Intel GRX350/GRX550 (GRX500 family) Ethernet DMA driver
 *
 * Each of the two GSWIP 3.0 switches of the SoC has a pair of DMA controllers,
 * one per direction, which move frames between memory and the PMAC on port 0 of
 * the switch. The frames carry the 8 byte PMAC header in both directions, which
 * is handled by the DSA tagger of the switch, see net/dsa/tag_gswip3.c.
 *
 * Channel 0 carries the traffic of the CPU. The other channels can connect the
 * two switches to each other, see grx500_eth_link_create().
 */

#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/dma-mapping.h>
#include <linux/dsa/grx500_eth.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/interrupt.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/of_net.h>
#include <linux/platform_device.h>
#include <linux/skbuff.h>
#include <net/netdev_queues.h>
#include <net/page_pool/helpers.h>

/* DMA controller registers */
#define DMA_CTRL			0x10
#define  DMA_CTRL_RST			BIT(0)
/* A channel waits while the PMAC signals congestion for it */
#define  DMA_CTRL_CH_FL			BIT(6)
#define  DMA_CTRL_ENBE			BIT(9)
#define  DMA_CTRL_MBRST_CNT		GENMASK(25, 16)
#define  DMA_CTRL_PKTARB		BIT(31)
#define DMA_CPOLL			0x14
#define  DMA_CPOLL_CNT			GENMASK(15, 4)
#define  DMA_CPOLL_EN			BIT(31)
#define DMA_CS				0x18
#define DMA_CCTRL			0x1c
#define  DMA_CCTRL_ON			BIT(0)
#define  DMA_CCTRL_RST			BIT(1)
#define  DMA_CCTRL_DIR_TX		BIT(8)
/* Channel number the PMAC uses for this channel, for the channels 0 to 7 */
#define  DMA_CCTRL_CLASS		GENMASK(11, 9)
#define  DMA_CCTRL_TXWGT		GENMASK(17, 16)
/* The ring is shared with an RX channel, which fills the descriptors */
#define  DMA_CCTRL_P2PCPY		BIT(24)
#define DMA_CDBA			0x20
#define DMA_CDLEN			0x24
#define DMA_CIS				0x28
#define DMA_CIE				0x2c
#define  DMA_CI_EOP			BIT(1)
#define  DMA_CI_DUR			BIT(2)
#define  DMA_CI_DESCPT			BIT(3)
#define  DMA_CI_CHOFF			BIT(4)
#define  DMA_CI_RDERR			BIT(5)
#define  DMA_CI_ALL			GENMASK(5, 1)
#define DMA_CGBL			0x30
#define DMA_PS				0x40
#define DMA_PCTRL			0x44
#define  DMA_PCTRL_RXBL			GENMASK(3, 2)
#define  DMA_PCTRL_TXBL			GENMASK(5, 4)
#define  DMA_PCTRL_RXENDI		GENMASK(9, 8)
#define  DMA_PCTRL_TXENDI		GENMASK(11, 10)
#define  DMA_PCTRL_TXWGT		GENMASK(14, 12)
#define DMA_IRNEN			0xf4
#define DMA_IRNCR			0xf8

/* Descriptor control word */
#define DESC_OWN			BIT(31)
#define DESC_C				BIT(30)
#define DESC_SOP			BIT(29)
#define DESC_EOP			BIT(28)
#define DESC_BYTE_OFF			GENMASK(25, 23)
#define DESC_LEN			GENMASK(15, 0)

#define GRX500_ETH_CHAN			0
#define GRX500_ETH_PORT			0
#define GRX500_ETH_RING_SIZE		256
/* Descriptors that a frame can take: one for the linear part and the fragments */
#define GRX500_ETH_TX_MAX_DESC		(MAX_SKB_FRAGS + 1)
#define GRX500_ETH_TX_WAKE_THRESH	(2 * GRX500_ETH_TX_MAX_DESC)
/* The DMA controllers transfer 64 bit words: a data pointer is aligned to them
 * and has a byte offset for the start of a frame. Within a frame, the data of a
 * descriptor has to end and the data of the next one has to start at a word
 * boundary.
 */
#define GRX500_ETH_DMA_ALIGN		8
/* Buffer for the headers of a frame with fragments */
#define GRX500_ETH_TX_HDR_SIZE		256
#define GRX500_ETH_LINK_RING_SIZE	128
#define GRX500_ETH_LINK_BUF_SIZE	2048
#define GRX500_ETH_LINK_BUF_PER_PAGE	(PAGE_SIZE / GRX500_ETH_LINK_BUF_SIZE)
#define GRX500_ETH_LINK_PAGES		(GRX500_ETH_LINK_RING_SIZE / \
					 GRX500_ETH_LINK_BUF_PER_PAGE)
#define GRX500_ETH_RX_HEADROOM		(NET_SKB_PAD + NET_IP_ALIGN)
#define GRX500_ETH_RX_BUF_SIZE		(PAGE_SIZE - GRX500_ETH_RX_HEADROOM - \
					 SKB_DATA_ALIGN(sizeof(struct skb_shared_info)))

/* The descriptors are made of two 64 bit words, each stored as two 32 bit
 * words with the higher numbered one first.
 */
struct grx500_eth_desc {
	__be32 dw1;
	__be32 dw0;
	__be32 ctl;	/* DW3 */
	__be32 addr;	/* DW2 */
};

struct grx500_eth_ring {
	struct grx500_eth_desc *desc;
	dma_addr_t desc_dma;
	unsigned int head;	/* next descriptor to use by the driver */
	unsigned int tail;	/* TX: next descriptor to reclaim */
};

struct grx500_eth_tx_buf {
	struct sk_buff *skb;	/* only set for the last descriptor of a frame */
	dma_addr_t dma;
	unsigned int len;	/* 0 for the header buffer, which stays mapped */
};

struct grx500_eth_dma {
	void __iomem *base;
	spinlock_t lock;	/* protects the channel select register */
	const char *irq_name;
	int irq;
};

struct grx500_eth_link {
	struct grx500_eth *from;
	struct grx500_eth *to;
	unsigned int chan;
	struct grx500_eth_desc *desc;
	dma_addr_t desc_dma;
	void *buf[GRX500_ETH_LINK_PAGES];
	dma_addr_t buf_dma[GRX500_ETH_LINK_PAGES];
};

struct grx500_eth {
	struct net_device *ndev;
	struct device *dev;

	struct grx500_eth_dma dma_rx;
	struct grx500_eth_dma dma_tx;

	struct grx500_eth_ring rx_ring;
	struct page *rx_page[GRX500_ETH_RING_SIZE];
	struct page_pool *page_pool;
	struct napi_struct rx_napi;

	struct grx500_eth_ring tx_ring;
	struct grx500_eth_tx_buf tx_buf[GRX500_ETH_RING_SIZE];
	u8 (*tx_hdr)[GRX500_ETH_TX_HDR_SIZE];
	dma_addr_t tx_hdr_dma;
	struct napi_struct tx_napi;
};

static u32 grx500_dma_chan_read(struct grx500_eth_dma *dma, unsigned int chan,
				u32 reg)
{
	unsigned long flags;
	u32 val;

	spin_lock_irqsave(&dma->lock, flags);
	writel(chan, dma->base + DMA_CS);
	val = readl(dma->base + reg);
	spin_unlock_irqrestore(&dma->lock, flags);

	return val;
}

static void grx500_dma_chan_write(struct grx500_eth_dma *dma,
				  unsigned int chan, u32 reg, u32 val)
{
	unsigned long flags;

	spin_lock_irqsave(&dma->lock, flags);
	writel(chan, dma->base + DMA_CS);
	writel(val, dma->base + reg);
	spin_unlock_irqrestore(&dma->lock, flags);
}

static void grx500_dma_chan_rmw(struct grx500_eth_dma *dma, unsigned int chan,
				u32 reg, u32 clear, u32 set)
{
	unsigned long flags;
	u32 val;

	spin_lock_irqsave(&dma->lock, flags);
	writel(chan, dma->base + DMA_CS);
	val = readl(dma->base + reg);
	writel((val & ~clear) | set, dma->base + reg);
	spin_unlock_irqrestore(&dma->lock, flags);
}

static void grx500_dma_irq_enable(struct grx500_eth_dma *dma, unsigned int chan,
				  bool enable)
{
	unsigned long flags;
	u32 val;

	spin_lock_irqsave(&dma->lock, flags);
	val = readl(dma->base + DMA_IRNEN);
	if (enable)
		val |= BIT(chan);
	else
		val &= ~BIT(chan);
	writel(val, dma->base + DMA_IRNEN);
	spin_unlock_irqrestore(&dma->lock, flags);
}

static unsigned int grx500_eth_tx_free(struct grx500_eth_ring *ring)
{
	return (READ_ONCE(ring->tail) - READ_ONCE(ring->head) - 1) % GRX500_ETH_RING_SIZE;
}

static bool grx500_eth_rx_pending(struct grx500_eth *eth)
{
	struct grx500_eth_ring *ring = &eth->rx_ring;
	u32 ctl = be32_to_cpu(READ_ONCE(ring->desc[ring->head].ctl));

	return (ctl & (DESC_OWN | DESC_C)) == DESC_C;
}

static bool grx500_eth_tx_pending(struct grx500_eth *eth)
{
	struct grx500_eth_ring *ring = &eth->tx_ring;

	return ring->tail != READ_ONCE(ring->head) &&
	       !(be32_to_cpu(READ_ONCE(ring->desc[ring->tail].ctl)) & DESC_OWN);
}

/* The controller only raises an interrupt when a channel status bit in CIS
 * goes from 0 to 1 while the channel is enabled in IRNEN; events that happen
 * while it is masked are not latched in IRNCR. So clear the status, unmask,
 * and then check the ring for work that completed in between.
 */
static void grx500_eth_napi_done(struct grx500_eth *eth,
				 struct grx500_eth_dma *dma,
				 struct napi_struct *napi,
				 bool (*pending)(struct grx500_eth *eth))
{
	grx500_dma_chan_write(dma, GRX500_ETH_CHAN, DMA_CIS, DMA_CI_ALL);
	grx500_dma_irq_enable(dma, GRX500_ETH_CHAN, true);

	if (pending(eth) && napi_schedule_prep(napi)) {
		grx500_dma_irq_enable(dma, GRX500_ETH_CHAN, false);
		__napi_schedule(napi);
	}
}

static int grx500_dma_ctrl_init(struct grx500_eth *eth,
				struct grx500_eth_dma *dma, u32 ctrl)
{
	u32 val;
	int err;

	/* Reset the whole controller, stopping anything a boot loader left
	 * running.
	 */
	writel(DMA_CTRL_RST, dma->base + DMA_CTRL);
	err = readl_poll_timeout(dma->base + DMA_CTRL, val,
				 !(val & DMA_CTRL_RST), 10, 10000);
	if (err)
		return err;

	writel(ctrl, dma->base + DMA_CTRL);
	writel(0, dma->base + DMA_IRNEN);
	writel(DMA_CPOLL_EN | FIELD_PREP(DMA_CPOLL_CNT, 0x18),
	       dma->base + DMA_CPOLL);

	/* Port 0: 4 word bursts, no byte swapping on the big endian bus */
	writel(GRX500_ETH_PORT, dma->base + DMA_PS);
	writel(FIELD_PREP(DMA_PCTRL_RXBL, 2) | FIELD_PREP(DMA_PCTRL_TXBL, 2) |
	       FIELD_PREP(DMA_PCTRL_RXENDI, 3) |
	       FIELD_PREP(DMA_PCTRL_TXENDI, 3) |
	       FIELD_PREP(DMA_PCTRL_TXWGT, 1), dma->base + DMA_PCTRL);

	return 0;
}

static int grx500_dma_chan_init(struct grx500_eth_dma *dma, unsigned int chan,
				dma_addr_t desc_dma, unsigned int num_desc,
				u32 cctrl)
{
	u32 val;
	int err;

	grx500_dma_chan_write(dma, chan, DMA_CCTRL, DMA_CCTRL_RST);
	err = read_poll_timeout(grx500_dma_chan_read, val,
				!(val & DMA_CCTRL_RST), 10, 10000, false,
				dma, chan, DMA_CCTRL);
	if (err)
		return err;

	grx500_dma_chan_write(dma, chan, DMA_CDBA, desc_dma);
	grx500_dma_chan_write(dma, chan, DMA_CDLEN, num_desc);
	grx500_dma_chan_write(dma, chan, DMA_CIE, DMA_CI_DESCPT);
	grx500_dma_chan_write(dma, chan, DMA_CCTRL,
			      FIELD_PREP(DMA_CCTRL_TXWGT, 1) |
			      FIELD_PREP(DMA_CCTRL_CLASS, chan) | cctrl);

	return 0;
}

static int grx500_eth_rx_refill_one(struct grx500_eth *eth, unsigned int i)
{
	struct grx500_eth_desc *desc = &eth->rx_ring.desc[i];
	struct page *page;
	dma_addr_t addr;

	page = page_pool_dev_alloc_pages(eth->page_pool);
	if (!page)
		return -ENOMEM;

	eth->rx_page[i] = page;
	addr = page_pool_get_dma_addr(page) + NET_SKB_PAD;

	desc->dw0 = 0;
	desc->dw1 = 0;
	desc->addr = cpu_to_be32(addr);
	/* make sure the address is written before handing over the
	 * descriptor
	 */
	dma_wmb();
	desc->ctl = cpu_to_be32(DESC_OWN |
				FIELD_PREP(DESC_BYTE_OFF, NET_IP_ALIGN) |
				FIELD_PREP(DESC_LEN, GRX500_ETH_RX_BUF_SIZE));

	return 0;
}

static int grx500_eth_rx_poll(struct napi_struct *napi, int budget)
{
	struct grx500_eth *eth = container_of(napi, struct grx500_eth,
					      rx_napi);
	struct grx500_eth_ring *ring = &eth->rx_ring;
	struct net_device *ndev = eth->ndev;
	int done = 0;

	while (done < budget) {
		unsigned int i = ring->head;
		struct grx500_eth_desc *desc = &ring->desc[i];
		struct page *page = eth->rx_page[i];
		struct sk_buff *skb;
		u32 ctl, len;

		ctl = be32_to_cpu(READ_ONCE(desc->ctl));
		if ((ctl & (DESC_OWN | DESC_C)) != DESC_C)
			break;
		/* read the rest of the descriptor after its status */
		dma_rmb();

		len = FIELD_GET(DESC_LEN, ctl);

		if (unlikely(grx500_eth_rx_refill_one(eth, i))) {
			/* keep the old buffer, drop the frame */
			dev_core_stats_rx_dropped_inc(ndev);
			eth->rx_page[i] = page;
			dma_wmb();
			desc->ctl = cpu_to_be32(DESC_OWN |
					FIELD_PREP(DESC_BYTE_OFF, NET_IP_ALIGN) |
					FIELD_PREP(DESC_LEN, GRX500_ETH_RX_BUF_SIZE));
			goto next;
		}

		if (unlikely((ctl & (DESC_SOP | DESC_EOP)) !=
			     (DESC_SOP | DESC_EOP) || len < ETH_HLEN)) {
			/* frames never span several buffers here */
			DEV_STATS_INC(ndev, rx_errors);
			page_pool_recycle_direct(eth->page_pool, page);
			goto next;
		}

		dma_sync_single_for_cpu(eth->dev,
					page_pool_get_dma_addr(page) +
					GRX500_ETH_RX_HEADROOM, len,
					page_pool_get_dma_dir(eth->page_pool));

		skb = napi_build_skb(page_address(page), PAGE_SIZE);
		if (unlikely(!skb)) {
			dev_core_stats_rx_dropped_inc(ndev);
			page_pool_recycle_direct(eth->page_pool, page);
			goto next;
		}
		skb_mark_for_recycle(skb);
		skb_reserve(skb, GRX500_ETH_RX_HEADROOM);
		skb_put(skb, len);
		skb->protocol = eth_type_trans(skb, ndev);

		dev_sw_netstats_rx_add(ndev, len);
		napi_gro_receive(napi, skb);
next:
		ring->head = (i + 1) % GRX500_ETH_RING_SIZE;
		done++;
	}

	if (done < budget && napi_complete_done(napi, done))
		grx500_eth_napi_done(eth, &eth->dma_rx, napi,
				     grx500_eth_rx_pending);

	return done;
}

static void grx500_eth_tx_unmap(struct grx500_eth *eth,
				struct grx500_eth_tx_buf *buf)
{
	if (buf->len)
		dma_unmap_page(eth->dev, buf->dma, buf->len, DMA_TO_DEVICE);
	buf->len = 0;
}

static int grx500_eth_tx_poll(struct napi_struct *napi, int budget)
{
	struct grx500_eth *eth = container_of(napi, struct grx500_eth,
					      tx_napi);
	struct grx500_eth_ring *ring = &eth->tx_ring;
	struct net_device *ndev = eth->ndev;
	unsigned int pkts = 0, bytes = 0;
	unsigned int head;

	/* Pairs with the release in grx500_eth_xmit() */
	head = smp_load_acquire(&ring->head);

	while (ring->tail != head) {
		unsigned int i = ring->tail;
		struct grx500_eth_tx_buf *buf = &eth->tx_buf[i];

		if (be32_to_cpu(READ_ONCE(ring->desc[i].ctl)) & DESC_OWN)
			break;

		grx500_eth_tx_unmap(eth, buf);
		if (buf->skb) {
			pkts++;
			bytes += buf->skb->len;
			napi_consume_skb(buf->skb, budget);
			buf->skb = NULL;
		}
		WRITE_ONCE(ring->tail, (i + 1) % GRX500_ETH_RING_SIZE);
	}

	dev_sw_netstats_tx_add(ndev, pkts, bytes);
	netif_subqueue_completed_wake(ndev, 0, pkts, bytes,
				      grx500_eth_tx_free(ring),
				      GRX500_ETH_TX_WAKE_THRESH);

	/* Report the reclaimed frames: the core defers the next hard IRQ
	 * (netdev_sw_irq_coalesce_default_on()) only when the poll did work.
	 * A budget of 0 (netpoll) must not complete the NAPI.
	 */
	if (budget && napi_complete_done(napi, pkts))
		grx500_eth_napi_done(eth, &eth->dma_tx, napi,
				     grx500_eth_tx_pending);

	return 0;
}

/* The number of bytes to take from the first fragment into the header buffer
 * to let the rest of the fragment start at a word boundary
 */
static unsigned int grx500_eth_tx_pull(const struct sk_buff *skb)
{
	return -skb_frag_off(&skb_shinfo(skb)->frags[0]) &
	       (GRX500_ETH_DMA_ALIGN - 1);
}

/* Check if the fragments meet the alignment requirements of the DMA */
static bool grx500_eth_tx_can_sg(const struct sk_buff *skb)
{
	const struct skb_shared_info *shinfo = skb_shinfo(skb);
	unsigned int i;

	if (skb_headlen(skb) > GRX500_ETH_TX_HDR_SIZE - 2 * GRX500_ETH_DMA_ALIGN ||
	    skb_frag_size(&shinfo->frags[0]) <= grx500_eth_tx_pull(skb))
		return false;

	for (i = 1; i < shinfo->nr_frags; i++) {
		const skb_frag_t *prev = &shinfo->frags[i - 1];

		if (!IS_ALIGNED(skb_frag_off(prev) + skb_frag_size(prev),
				GRX500_ETH_DMA_ALIGN) ||
		    !IS_ALIGNED(skb_frag_off(&shinfo->frags[i]),
				GRX500_ETH_DMA_ALIGN))
			return false;
	}

	return true;
}

/* Fill in a descriptor and return its control word. Writing that one hands the
 * descriptor over to the DMA controller.
 */
static u32 grx500_eth_tx_fill(struct grx500_eth *eth, unsigned int i,
			      dma_addr_t addr, unsigned int len)
{
	struct grx500_eth_desc *desc = &eth->tx_ring.desc[i];
	unsigned int off = addr & (GRX500_ETH_DMA_ALIGN - 1);

	desc->dw0 = 0;
	desc->dw1 = 0;
	desc->addr = cpu_to_be32(addr - off);

	return DESC_OWN | FIELD_PREP(DESC_BYTE_OFF, off) |
	       FIELD_PREP(DESC_LEN, len);
}

static int grx500_eth_tx_map(struct grx500_eth *eth, unsigned int i,
			     struct page *page, unsigned int off,
			     unsigned int len, u32 *ctl)
{
	struct grx500_eth_tx_buf *buf = &eth->tx_buf[i];

	buf->dma = dma_map_page(eth->dev, page, off, len, DMA_TO_DEVICE);
	if (unlikely(dma_mapping_error(eth->dev, buf->dma)))
		return -ENOMEM;
	buf->len = len;

	*ctl = grx500_eth_tx_fill(eth, i, buf->dma, len);

	return 0;
}

/* Copy the headers to the header buffer, up to a word boundary at the end */
static u32 grx500_eth_tx_copy_hdr(struct grx500_eth *eth, unsigned int i,
				  const struct sk_buff *skb, unsigned int len)
{
	unsigned int off = -len & (GRX500_ETH_DMA_ALIGN - 1);

	skb_copy_bits(skb, 0, &eth->tx_hdr[i][off], len);

	return grx500_eth_tx_fill(eth, i, eth->tx_hdr_dma +
				  i * GRX500_ETH_TX_HDR_SIZE + off, len);
}

static netdev_tx_t grx500_eth_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct grx500_eth *eth = netdev_priv(ndev);
	struct grx500_eth_ring *ring = &eth->tx_ring;
	unsigned int first = ring->head, i = first;
	unsigned int pull = 0, f;
	u32 first_ctl, ctl;

	if (skb_is_nonlinear(skb) && !grx500_eth_tx_can_sg(skb) &&
	    skb_linearize(skb))
		goto err_drop;

	if (skb_is_nonlinear(skb)) {
		pull = grx500_eth_tx_pull(skb);
		first_ctl = grx500_eth_tx_copy_hdr(eth, i, skb,
						   skb_headlen(skb) + pull);
	} else if (grx500_eth_tx_map(eth, i, virt_to_page(skb->data),
				     offset_in_page(skb->data), skb->len,
				     &first_ctl)) {
		goto err_drop;
	}

	for (f = 0; f < skb_shinfo(skb)->nr_frags; f++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[f];

		i = (i + 1) % GRX500_ETH_RING_SIZE;
		if (grx500_eth_tx_map(eth, i, skb_frag_page(frag),
				      skb_frag_off(frag) + pull,
				      skb_frag_size(frag) - pull, &ctl))
			goto err_unmap;
		pull = 0;

		if (f == skb_shinfo(skb)->nr_frags - 1)
			ctl |= DESC_EOP;
		dma_wmb();
		ring->desc[i].ctl = cpu_to_be32(ctl);
	}

	first_ctl |= DESC_SOP;
	if (i == first)
		first_ctl |= DESC_EOP;
	eth->tx_buf[i].skb = skb;

	netif_subqueue_sent(ndev, 0, skb->len);
	skb_tx_timestamp(skb);

	/* The DMA controller waits for the first descriptor of the frame: hand
	 * it over when all the others are in place.
	 */
	dma_wmb();
	ring->desc[first].ctl = cpu_to_be32(first_ctl);

	/* Let grx500_eth_tx_poll() see the frame after its buffers are set */
	smp_store_release(&ring->head, (i + 1) % GRX500_ETH_RING_SIZE);

	netif_subqueue_maybe_stop(ndev, 0, grx500_eth_tx_free(ring),
				  GRX500_ETH_TX_MAX_DESC,
				  GRX500_ETH_TX_WAKE_THRESH);

	return NETDEV_TX_OK;

err_unmap:
	while (i != first) {
		i = (i - 1) % GRX500_ETH_RING_SIZE;
		ring->desc[i].ctl = 0;
		grx500_eth_tx_unmap(eth, &eth->tx_buf[i]);
	}
err_drop:
	dev_kfree_skb_any(skb);
	dev_core_stats_tx_dropped_inc(ndev);
	return NETDEV_TX_OK;
}

static irqreturn_t grx500_eth_irq(int irq, void *data)
{
	struct napi_struct *napi = data;
	struct grx500_eth *eth = netdev_priv(napi->dev);
	struct grx500_eth_dma *dma;

	dma = napi == &eth->rx_napi ? &eth->dma_rx : &eth->dma_tx;

	if (!(readl(dma->base + DMA_IRNCR) & BIT(GRX500_ETH_CHAN)))
		return IRQ_NONE;

	/* Acknowledge first: the poll can run on another CPU, and finish there
	 * and unmask the interrupt before this function returns. A later write
	 * would then discard the next event, and there is no other one.
	 */
	writel(BIT(GRX500_ETH_CHAN), dma->base + DMA_IRNCR);
	if (napi_schedule_prep(napi)) {
		grx500_dma_irq_enable(dma, GRX500_ETH_CHAN, false);
		__napi_schedule(napi);
	}

	return IRQ_HANDLED;
}

static int grx500_eth_rx_ring_alloc(struct grx500_eth *eth)
{
	struct page_pool_params pp = {
		.flags = PP_FLAG_DMA_MAP | PP_FLAG_DMA_SYNC_DEV,
		.order = 0,
		.pool_size = GRX500_ETH_RING_SIZE,
		.nid = NUMA_NO_NODE,
		.dev = eth->dev,
		.napi = &eth->rx_napi,
		.netdev = eth->ndev,
		.dma_dir = DMA_FROM_DEVICE,
		.offset = GRX500_ETH_RX_HEADROOM,
		.max_len = GRX500_ETH_RX_BUF_SIZE,
	};
	unsigned int i;
	int err;

	eth->page_pool = page_pool_create(&pp);
	if (IS_ERR(eth->page_pool)) {
		err = PTR_ERR(eth->page_pool);
		eth->page_pool = NULL;
		return err;
	}

	for (i = 0; i < GRX500_ETH_RING_SIZE; i++) {
		err = grx500_eth_rx_refill_one(eth, i);
		if (err)
			return err;
	}
	eth->rx_ring.head = 0;

	return 0;
}

static void grx500_eth_rx_ring_free(struct grx500_eth *eth)
{
	unsigned int i;

	for (i = 0; i < GRX500_ETH_RING_SIZE; i++) {
		if (eth->rx_page[i])
			page_pool_put_full_page(eth->page_pool,
						eth->rx_page[i], false);
		eth->rx_page[i] = NULL;
	}
	if (eth->page_pool)
		page_pool_destroy(eth->page_pool);
	eth->page_pool = NULL;
}

static void grx500_eth_tx_ring_clean(struct grx500_eth *eth)
{
	struct grx500_eth_ring *ring = &eth->tx_ring;

	while (ring->tail != ring->head) {
		unsigned int i = ring->tail;
		struct grx500_eth_tx_buf *buf = &eth->tx_buf[i];

		grx500_eth_tx_unmap(eth, buf);
		dev_kfree_skb_any(buf->skb);
		buf->skb = NULL;
		ring->desc[i].ctl = 0;
		ring->tail = (i + 1) % GRX500_ETH_RING_SIZE;
	}
	netdev_reset_queue(eth->ndev);
}

static int grx500_eth_open(struct net_device *ndev)
{
	struct grx500_eth *eth = netdev_priv(ndev);
	int err;

	err = grx500_eth_rx_ring_alloc(eth);
	if (err)
		goto err_free;

	memset(eth->tx_ring.desc, 0,
	       GRX500_ETH_RING_SIZE * sizeof(*eth->tx_ring.desc));
	eth->tx_ring.head = 0;
	eth->tx_ring.tail = 0;

	err = grx500_dma_chan_init(&eth->dma_rx, GRX500_ETH_CHAN,
				   eth->rx_ring.desc_dma, GRX500_ETH_RING_SIZE,
				   0);
	if (err)
		goto err_free;
	err = grx500_dma_chan_init(&eth->dma_tx, GRX500_ETH_CHAN,
				   eth->tx_ring.desc_dma, GRX500_ETH_RING_SIZE,
				   DMA_CCTRL_DIR_TX);
	if (err)
		goto err_free;

	napi_enable(&eth->rx_napi);
	napi_enable(&eth->tx_napi);

	grx500_dma_irq_enable(&eth->dma_rx, GRX500_ETH_CHAN, true);
	grx500_dma_irq_enable(&eth->dma_tx, GRX500_ETH_CHAN, true);
	grx500_dma_chan_rmw(&eth->dma_rx, GRX500_ETH_CHAN, DMA_CCTRL, 0,
			    DMA_CCTRL_ON);
	grx500_dma_chan_rmw(&eth->dma_tx, GRX500_ETH_CHAN, DMA_CCTRL, 0,
			    DMA_CCTRL_ON);

	netdev_reset_queue(ndev);
	netif_start_queue(ndev);

	return 0;

err_free:
	grx500_eth_rx_ring_free(eth);
	return err;
}

static int grx500_dma_chan_stop(struct grx500_eth *eth,
				struct grx500_eth_dma *dma, unsigned int chan)
{
	u32 val;
	int err;

	grx500_dma_irq_enable(dma, chan, false);
	grx500_dma_chan_rmw(dma, chan, DMA_CCTRL, DMA_CCTRL_ON, 0);
	err = read_poll_timeout(grx500_dma_chan_read, val,
				!(val & DMA_CCTRL_ON), 10, 10000, false, dma,
				chan, DMA_CCTRL);
	if (err)
		netdev_warn(eth->ndev, "DMA channel did not stop\n");

	return err;
}

static int grx500_eth_stop(struct net_device *ndev)
{
	struct grx500_eth *eth = netdev_priv(ndev);

	netif_stop_queue(ndev);

	/* A poll which completes unmasks its interrupt, wait for it first */
	napi_disable(&eth->rx_napi);
	napi_disable(&eth->tx_napi);

	grx500_dma_chan_stop(eth, &eth->dma_rx, GRX500_ETH_CHAN);
	grx500_dma_chan_stop(eth, &eth->dma_tx, GRX500_ETH_CHAN);

	grx500_eth_tx_ring_clean(eth);
	grx500_eth_rx_ring_free(eth);

	return 0;
}

static const struct net_device_ops grx500_eth_netdev_ops = {
	.ndo_open = grx500_eth_open,
	.ndo_stop = grx500_eth_stop,
	.ndo_start_xmit = grx500_eth_xmit,
	.ndo_set_mac_address = eth_mac_addr,
	.ndo_validate_addr = eth_validate_addr,
};

static void grx500_eth_link_free(struct grx500_eth_link *link)
{
	struct device *dev = link->from->dev;
	unsigned int i;

	for (i = 0; i < GRX500_ETH_LINK_PAGES; i++)
		if (link->buf[i])
			dma_free_noncoherent(dev, PAGE_SIZE, link->buf[i],
					     link->buf_dma[i],
					     DMA_BIDIRECTIONAL);
	if (link->desc)
		dma_free_coherent(dev, GRX500_ETH_LINK_RING_SIZE *
				  sizeof(*link->desc), link->desc,
				  link->desc_dma);
	kfree(link);
}

static int grx500_eth_link_alloc(struct grx500_eth_link *link)
{
	struct device *dev = link->from->dev;
	unsigned int i;

	link->desc = dma_alloc_coherent(dev, GRX500_ETH_LINK_RING_SIZE *
					sizeof(*link->desc), &link->desc_dma,
					GFP_KERNEL);
	if (!link->desc)
		return -ENOMEM;

	for (i = 0; i < GRX500_ETH_LINK_PAGES; i++) {
		link->buf[i] = dma_alloc_noncoherent(dev, PAGE_SIZE,
						     &link->buf_dma[i],
						     DMA_BIDIRECTIONAL,
						     GFP_KERNEL);
		if (!link->buf[i])
			return -ENOMEM;
		/* Write back the zeros of the allocation before the device
		 * owns the buffer, or they overwrite received data later.
		 */
		dma_sync_single_for_device(dev, link->buf_dma[i], PAGE_SIZE,
					   DMA_BIDIRECTIONAL);
	}

	for (i = 0; i < GRX500_ETH_LINK_RING_SIZE; i++) {
		struct grx500_eth_desc *desc = &link->desc[i];
		dma_addr_t addr;

		addr = link->buf_dma[i / GRX500_ETH_LINK_BUF_PER_PAGE] +
		       i % GRX500_ETH_LINK_BUF_PER_PAGE *
		       GRX500_ETH_LINK_BUF_SIZE;
		desc->addr = cpu_to_be32(addr);
		desc->ctl = cpu_to_be32(DESC_OWN |
					FIELD_PREP(DESC_LEN,
						   GRX500_ETH_LINK_BUF_SIZE));
	}

	return 0;
}

/**
 * grx500_eth_link_create - connect a channel of the two switches
 * @from: conduit of the switch that sends the frames
 * @to: conduit of the switch that receives the frames
 * @chan: channel number, the same on both sides, must not be in use
 *
 * Let the DMA controllers pass all frames which the PMAC of one switch puts on
 * a channel to the PMAC of the other switch. The CPU does not see the frames.
 * Both devices must stay bound to their driver while the link exists.
 *
 * Context: Process context.
 * Return: the link or an ERR_PTR().
 */
struct grx500_eth_link *grx500_eth_link_create(struct net_device *from,
					       struct net_device *to,
					       unsigned int chan)
{
	struct grx500_eth_link *link;
	int err;

	if (from->netdev_ops != &grx500_eth_netdev_ops ||
	    to->netdev_ops != &grx500_eth_netdev_ops || from == to ||
	    chan == GRX500_ETH_CHAN || chan > FIELD_MAX(DMA_CCTRL_CLASS))
		return ERR_PTR(-EINVAL);

	link = kzalloc(sizeof(*link), GFP_KERNEL);
	if (!link)
		return ERR_PTR(-ENOMEM);

	link->from = netdev_priv(from);
	link->to = netdev_priv(to);
	link->chan = chan;

	err = grx500_eth_link_alloc(link);
	if (err)
		goto err_free;

	err = grx500_dma_chan_init(&link->to->dma_tx, chan, link->desc_dma,
				   GRX500_ETH_LINK_RING_SIZE,
				   DMA_CCTRL_DIR_TX | DMA_CCTRL_P2PCPY);
	if (err)
		goto err_free;
	grx500_dma_chan_write(&link->to->dma_tx, chan, DMA_CGBL,
			      GRX500_ETH_LINK_BUF_SIZE);
	err = grx500_dma_chan_init(&link->from->dma_rx, chan, link->desc_dma,
				   GRX500_ETH_LINK_RING_SIZE, 0);
	if (err)
		goto err_free;

	/* The receiver of the frames first */
	grx500_dma_chan_rmw(&link->to->dma_tx, chan, DMA_CCTRL, 0,
			    DMA_CCTRL_ON);
	grx500_dma_chan_rmw(&link->from->dma_rx, chan, DMA_CCTRL, 0,
			    DMA_CCTRL_ON);

	return link;

err_free:
	grx500_eth_link_free(link);
	return ERR_PTR(err);
}
EXPORT_SYMBOL_GPL(grx500_eth_link_create);

/**
 * grx500_eth_link_destroy - stop and free a link
 * @link: the link
 *
 * The caller has to stop the switch from using the channel before.
 *
 * Context: Process context.
 */
void grx500_eth_link_destroy(struct grx500_eth_link *link)
{
	int err;

	err = grx500_dma_chan_stop(link->from, &link->from->dma_rx, link->chan);
	err = grx500_dma_chan_stop(link->to, &link->to->dma_tx, link->chan) ?:
	      err;
	/* Rather lose the memory than let the hardware write to it later */
	if (err)
		return;
	grx500_eth_link_free(link);
}
EXPORT_SYMBOL_GPL(grx500_eth_link_destroy);

static int grx500_eth_dma_probe(struct platform_device *pdev,
				struct grx500_eth_dma *dma, const char *name)
{
	dma->base = devm_platform_ioremap_resource_byname(pdev, name);
	if (IS_ERR(dma->base))
		return PTR_ERR(dma->base);

	dma->irq = platform_get_irq_byname(pdev, name);
	if (dma->irq < 0)
		return dma->irq;
	dma->irq_name = devm_kasprintf(&pdev->dev, GFP_KERNEL, "%s-%s",
				       dev_name(&pdev->dev), name);
	if (!dma->irq_name)
		return -ENOMEM;

	spin_lock_init(&dma->lock);

	return 0;
}

static int grx500_eth_ring_alloc(struct grx500_eth *eth,
				 struct grx500_eth_ring *ring)
{
	ring->desc = dmam_alloc_coherent(eth->dev,
					 GRX500_ETH_RING_SIZE * sizeof(*ring->desc),
					 &ring->desc_dma, GFP_KERNEL);

	return ring->desc ? 0 : -ENOMEM;
}

static int grx500_eth_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct net_device *ndev;
	struct grx500_eth *eth;
	struct clk *clk;
	int err;

	ndev = devm_alloc_etherdev(dev, sizeof(*eth));
	if (!ndev)
		return -ENOMEM;

	SET_NETDEV_DEV(ndev, dev);
	eth = netdev_priv(ndev);
	eth->ndev = ndev;
	eth->dev = dev;

	/* The DMA engines are part of their switch */
	clk = devm_clk_get_optional_enabled(dev, NULL);
	if (IS_ERR(clk))
		return dev_err_probe(dev, PTR_ERR(clk),
				     "failed to enable the clock\n");

	err = grx500_eth_dma_probe(pdev, &eth->dma_rx, "rx");
	if (err)
		return err;
	err = grx500_eth_dma_probe(pdev, &eth->dma_tx, "tx");
	if (err)
		return err;

	err = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (err)
		return err;

	err = grx500_eth_ring_alloc(eth, &eth->rx_ring);
	if (err)
		return err;
	err = grx500_eth_ring_alloc(eth, &eth->tx_ring);
	if (err)
		return err;
	eth->tx_hdr = dmam_alloc_coherent(dev, GRX500_ETH_RING_SIZE *
					  sizeof(*eth->tx_hdr),
					  &eth->tx_hdr_dma, GFP_KERNEL);
	if (!eth->tx_hdr)
		return -ENOMEM;

	err = grx500_dma_ctrl_init(eth, &eth->dma_rx, 0);
	if (err)
		return dev_err_probe(dev, err, "DMA RX reset failed\n");
	err = grx500_dma_ctrl_init(eth, &eth->dma_tx,
				   DMA_CTRL_PKTARB | DMA_CTRL_ENBE |
				   DMA_CTRL_CH_FL |
				   FIELD_PREP(DMA_CTRL_MBRST_CNT, 4));
	if (err)
		return dev_err_probe(dev, err, "DMA TX reset failed\n");

	ndev->netdev_ops = &grx500_eth_netdev_ops;
	ndev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	netdev_sw_irq_coalesce_default_on(ndev);
	ndev->max_mtu = GRX500_ETH_RX_BUF_SIZE - VLAN_ETH_HLEN - ETH_FCS_LEN;

	/* The PMAC computes the checksums on request of the DSA tagger, which
	 * also deals with the frames the PMAC cannot handle. DSA takes the
	 * features of the user ports from vlan_features.
	 */
	ndev->hw_features = NETIF_F_SG;
	ndev->features = ndev->hw_features;
	ndev->vlan_features = NETIF_F_SG | NETIF_F_IP_CSUM | NETIF_F_IPV6_CSUM;

	err = of_get_ethdev_address(dev->of_node, ndev);
	if (err == -EPROBE_DEFER)
		return err;
	if (err)
		eth_hw_addr_random(ndev);

	netif_napi_add(ndev, &eth->rx_napi, grx500_eth_rx_poll);
	netif_napi_add_tx(ndev, &eth->tx_napi, grx500_eth_tx_poll);

	err = devm_request_irq(dev, eth->dma_rx.irq, grx500_eth_irq, 0,
			       eth->dma_rx.irq_name, &eth->rx_napi);
	if (err)
		goto err_napi;
	err = devm_request_irq(dev, eth->dma_tx.irq, grx500_eth_irq, 0,
			       eth->dma_tx.irq_name, &eth->tx_napi);
	if (err)
		goto err_napi;

	platform_set_drvdata(pdev, eth);

	err = register_netdev(ndev);
	if (err)
		goto err_napi;

	return 0;

err_napi:
	netif_napi_del(&eth->tx_napi);
	netif_napi_del(&eth->rx_napi);
	return err;
}

static void grx500_eth_remove(struct platform_device *pdev)
{
	struct grx500_eth *eth = platform_get_drvdata(pdev);

	unregister_netdev(eth->ndev);
	netif_napi_del(&eth->tx_napi);
	netif_napi_del(&eth->rx_napi);
	writel(DMA_CTRL_RST, eth->dma_rx.base + DMA_CTRL);
	writel(DMA_CTRL_RST, eth->dma_tx.base + DMA_CTRL);
}

/* Stop the DMA from writing to the memory of the next kernel */
static void grx500_eth_shutdown(struct platform_device *pdev)
{
	struct grx500_eth *eth = platform_get_drvdata(pdev);

	rtnl_lock();
	netif_device_detach(eth->ndev);
	dev_close(eth->ndev);
	rtnl_unlock();

	writel(DMA_CTRL_RST, eth->dma_rx.base + DMA_CTRL);
	writel(DMA_CTRL_RST, eth->dma_tx.base + DMA_CTRL);
}

static const struct of_device_id grx500_eth_of_match[] = {
	{ .compatible = "intel,grx500-eth" },
	{}
};
MODULE_DEVICE_TABLE(of, grx500_eth_of_match);

static struct platform_driver grx500_eth_driver = {
	.probe = grx500_eth_probe,
	.remove = grx500_eth_remove,
	.shutdown = grx500_eth_shutdown,
	.driver = {
		.name = "grx500-eth",
		.of_match_table = grx500_eth_of_match,
	},
};
module_platform_driver(grx500_eth_driver);

MODULE_DESCRIPTION("Intel GRX500 Ethernet DMA driver");
MODULE_LICENSE("GPL");
