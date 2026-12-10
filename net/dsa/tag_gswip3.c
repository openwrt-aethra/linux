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
#include <linux/etherdevice.h>
#include <linux/skbuff.h>
#include <linux/unaligned.h>
#include <net/dsa.h>

#include "tag.h"

#define GSWIP3_NAME			"gswip3"
#define GSWIP3_HEADER_LEN		8

/* TX (CPU to switch) header, byte 3 */
#define GSWIP3_TX_PORT_MAP_EN		BIT(7)
/* TX header, bytes 6 and 7: big endian port map */
#define GSWIP3_TX_PORT_MAP		6

/* RX (switch to CPU) header, byte 2 */
#define GSWIP3_RX_SPPID			GENMASK(7, 4)

static struct sk_buff *gswip3_tag_xmit(struct sk_buff *skb,
				       struct net_device *dev)
{
	u8 *hdr;

	/* The switch strips the header, pad what remains to the minimum
	 * Ethernet frame size.
	 */
	if (__skb_put_padto(skb, ETH_ZLEN, false))
		return NULL;

	hdr = skb_push(skb, GSWIP3_HEADER_LEN);
	memset(hdr, 0, GSWIP3_HEADER_LEN);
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
	if (!skb->dev)
		return NULL;

	skb_pull_rcsum(skb, GSWIP3_HEADER_LEN);

	return skb;
}

static const struct dsa_device_ops gswip3_netdev_ops = {
	.name = GSWIP3_NAME,
	.proto = DSA_TAG_PROTO_GSWIP3,
	.xmit = gswip3_tag_xmit,
	.rcv = gswip3_tag_rcv,
	.needed_headroom = GSWIP3_HEADER_LEN,
	.promisc_on_conduit = true,
};

MODULE_DESCRIPTION("DSA tag driver for Intel GSWIP 3.0 switches");
MODULE_LICENSE("GPL");
MODULE_ALIAS_DSA_TAG_DRIVER(DSA_TAG_PROTO_GSWIP3, GSWIP3_NAME);

module_dsa_tag_driver(gswip3_netdev_ops);
