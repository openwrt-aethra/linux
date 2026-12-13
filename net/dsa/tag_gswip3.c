// SPDX-License-Identifier: GPL-2.0
/*
 * Intel GSWIP 3.0 PMAC header tagging, as used on the GRX350 and GRX550
 * (GRX500 family) SoCs.
 *
 * The PMAC between the switch and the SoC's DMA prepends an 8 byte header
 * to every frame in both directions. Towards the switch it selects the
 * egress port(s), towards the CPU it carries the source port.
 */

#include <linux/bitfield.h>
#include <linux/dsa/gswip3.h>
#include <linux/etherdevice.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/skbuff.h>
#include <linux/unaligned.h>
#include <net/dsa.h>

#include "tag.h"

#define GSWIP3_NAME			"gswip3"
#define GSWIP3_HEADER_LEN		8

/* TX (CPU to switch) header, byte 0: compute the TCP or UDP checksum, and the
 * offset of the IP header from the start of this header
 */
#define GSWIP3_TX_CSUM_EN		BIT(7)
#define GSWIP3_TX_IP_OFFSET		GENMASK(5, 0)
/* TX header, byte 1: the offset of the TCP or UDP header from the start of the
 * IP header in units of 4 bytes, and the protocols
 */
#define GSWIP3_TX_L4_OFFSET		GENMASK(7, 3)
#define GSWIP3_TX_L4_TYPE		GENMASK(2, 0)
#define  GSWIP3_TX_L4_TYPE_TCP_IPV4	0
#define  GSWIP3_TX_L4_TYPE_UDP_IPV4	1
#define  GSWIP3_TX_L4_TYPE_TCP_IPV6	2
#define  GSWIP3_TX_L4_TYPE_UDP_IPV6	3
/* TX header, byte 3 */
#define GSWIP3_TX_PORT_MAP_EN		BIT(7)
/* TX header, bytes 6 and 7: big endian port map */
#define GSWIP3_TX_PORT_MAP		6

/* RX (switch to CPU) header, byte 2 */
#define GSWIP3_RX_SPPID			GENMASK(7, 4)

/* Fill in the first two bytes of the header to let the PMAC compute the TCP or
 * UDP checksum. Returns false if the PMAC cannot do it for this frame.
 */
static bool gswip3_tx_csum(const struct sk_buff *skb, u8 *hdr)
{
	unsigned int ip_off = skb_network_offset(skb) + GSWIP3_HEADER_LEN;
	unsigned int l4_off = skb_checksum_start_offset(skb) -
			      skb_network_offset(skb);
	u8 proto, type;
	bool ipv6;

	if (!FIELD_FIT(GSWIP3_TX_IP_OFFSET, ip_off))
		return false;

	switch (vlan_get_protocol(skb)) {
	case htons(ETH_P_IP):
		if (l4_off != sizeof(struct iphdr))
			return false;
		proto = ip_hdr(skb)->protocol;
		ipv6 = false;
		break;
	case htons(ETH_P_IPV6):
		if (l4_off != sizeof(struct ipv6hdr))
			return false;
		proto = ipv6_hdr(skb)->nexthdr;
		ipv6 = true;
		break;
	default:
		return false;
	}

	switch (proto) {
	case IPPROTO_TCP:
		type = ipv6 ? GSWIP3_TX_L4_TYPE_TCP_IPV6 :
			      GSWIP3_TX_L4_TYPE_TCP_IPV4;
		break;
	case IPPROTO_UDP:
		type = ipv6 ? GSWIP3_TX_L4_TYPE_UDP_IPV6 :
			      GSWIP3_TX_L4_TYPE_UDP_IPV4;
		break;
	default:
		return false;
	}

	hdr[0] = GSWIP3_TX_CSUM_EN | FIELD_PREP(GSWIP3_TX_IP_OFFSET, ip_off);
	hdr[1] = FIELD_PREP(GSWIP3_TX_L4_OFFSET, l4_off / 4) |
		 FIELD_PREP(GSWIP3_TX_L4_TYPE, type);

	return true;
}

static struct sk_buff *gswip3_tag_xmit(struct sk_buff *skb,
				       struct net_device *dev)
{
	u8 csum[2] = {};
	u8 *hdr;

	if (skb->ip_summed == CHECKSUM_PARTIAL) {
		if (gswip3_tx_csum(skb, csum)) {
			unsigned int off = skb_checksum_start_offset(skb) +
					   skb->csum_offset;

			/* The PMAC includes the checksum field in the sum */
			if (skb_ensure_writable(skb, off + sizeof(__sum16)))
				return NULL;
			*(__sum16 *)(skb->data + off) = 0;
			skb->ip_summed = CHECKSUM_NONE;
		} else if (skb_checksum_help(skb)) {
			return NULL;
		}
	}

	/* The switch strips the header, pad what remains to the minimum
	 * Ethernet frame size.
	 */
	if (__skb_put_padto(skb, ETH_ZLEN, false))
		return NULL;

	hdr = skb_push(skb, GSWIP3_HEADER_LEN);
	memset(hdr, 0, GSWIP3_HEADER_LEN);
	memcpy(hdr, csum, sizeof(csum));
	hdr[3] = GSWIP3_TX_PORT_MAP_EN;
	put_unaligned_be16(dsa_xmit_port_mask(skb, dev),
			   &hdr[GSWIP3_TX_PORT_MAP]);

	return skb;
}

static struct sk_buff *gswip3_tag_rcv(struct sk_buff *skb,
				      struct net_device *dev)
{
	int port;
	u8 *hdr;

	if (unlikely(!pskb_may_pull(skb, GSWIP3_HEADER_LEN)))
		return NULL;

	/* The header precedes the Ethernet header, which the conduit has
	 * already pulled.
	 */
	hdr = skb->data - ETH_HLEN;

	port = FIELD_GET(GSWIP3_RX_SPPID, hdr[2]);
	skb->dev = dsa_conduit_find_user(dev, 0, port);
	if (!skb->dev) {
		struct gswip3_tagger_data *data = dev->dsa_ptr->ds->tagger_data;

		/* Received by a port of the other switch, which passed the
		 * frame to this one
		 */
		skb->dev = rcu_dereference(data->remote_user[port]);
		if (!skb->dev)
			return NULL;
	}

	skb_pull_rcsum(skb, GSWIP3_HEADER_LEN);

	return skb;
}

static int gswip3_tag_connect(struct dsa_switch *ds)
{
	ds->tagger_data = kzalloc(sizeof(struct gswip3_tagger_data),
				  GFP_KERNEL);

	return ds->tagger_data ? 0 : -ENOMEM;
}

static void gswip3_tag_disconnect(struct dsa_switch *ds)
{
	kfree(ds->tagger_data);
	ds->tagger_data = NULL;
}

static const struct dsa_device_ops gswip3_netdev_ops = {
	.name = GSWIP3_NAME,
	.proto = DSA_TAG_PROTO_GSWIP3,
	.xmit = gswip3_tag_xmit,
	.rcv = gswip3_tag_rcv,
	.connect = gswip3_tag_connect,
	.disconnect = gswip3_tag_disconnect,
	.needed_headroom = GSWIP3_HEADER_LEN,
	.promisc_on_conduit = true,
};

MODULE_DESCRIPTION("DSA tag driver for Intel GSWIP 3.0 switches");
MODULE_LICENSE("GPL");
MODULE_ALIAS_DSA_TAG_DRIVER(DSA_TAG_PROTO_GSWIP3, GSWIP3_NAME);

module_dsa_tag_driver(gswip3_netdev_ops);
