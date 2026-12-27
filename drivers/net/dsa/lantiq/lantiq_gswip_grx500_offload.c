// SPDX-License-Identifier: GPL-2.0
/*
 * Flow offload for the two GSWIP 3.0 switches of the Intel GRX500 family
 *
 * Only GSWIP-R, the switch of the WAN port, has a routing engine (PAE). To
 * route between the LAN ports, which belong to GSWIP-L, and the WAN port
 * without the CPU, DMA channels link the two switches, one in each direction
 * for every LAN port:
 *
 *  - GSWIP-L sends the TCP and UDP frames a LAN port receives for the MAC
 *    address of the router to the channel of that port. They enter GSWIP-R on a
 *    port without a MAC which has the same number as the LAN port.
 *  - GSWIP-R looks for a session of the frame. If there is one, it modifies the
 *    frame and sends it to the WAN port. If not, the unmodified frame goes to
 *    the CPU through the conduit of the WAN port. The tag driver knows the LAN
 *    port from the port number.
 *  - In the other direction, the session of a frame from the WAN port selects
 *    the port of GSWIP-R that has the number of the LAN port.
 *
 * The sessions come from the flow table of netfilter, which only contains
 * established connections. The session key does not contain the ingress port
 * and the protocol. The flow rules of GSWIP-R add them as "routing extension
 * ID". They only accept plain TCP and UDP packets for the MAC address of the
 * router, and leave everything else to the CPU.
 *
 * Netfilter adds the two directions of a connection one after the other, and
 * the rule of a direction does not describe everything the software would check:
 * there is nothing about PPPoE in the rule for the received packets. A direction
 * is only programmed together with the matching opposite one, which tells the
 * PPPoE session.
 */

#include <linux/bitfield.h>
#include <linux/bitmap.h>
#include <linux/crc-itu-t.h>
#include <linux/dsa/grx500_eth.h>
#include <linux/dsa/gswip3.h>
#include <linux/etherdevice.h>
#include <linux/if_pppox.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/regmap.h>
#include <linux/rhashtable.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <net/cfg80211.h>
#include <net/dsa.h>
#include <net/dscp.h>
#include <net/flow_offload.h>
#include <net/ieee8021q.h>
#include <net/pkt_cls.h>

#include "lantiq_gswip.h"
#include "lantiq_gswip_grx500.h"

/* The tables of the PCE and of the routing engine have the same data registers
 * and a control register each.
 */
#define GRX500_TBL_WORDS		16
#define GRX500_TBL_VAL(n)		((n) < 5 ? GSWIP_PCE_TBL_VAL(n) : \
						   0x437 - ((n) - 5))
#define GRX500_PAE_TBL_CTRL		0x46d

/* PCE tables */
#define GRX500_PCE_ACTIVE_VLAN		GSWIP_TABLE_ACTIVE_VLAN
#define GRX500_PCE_PPPOE		0x03
#define GRX500_PCE_DSCP			0x0a
#define GRX500_PCE_RULE			0x0f
#define GRX500_PCE_QUEUE_MAP		0x11
#define GRX500_PCE_MAC_DA		0x16
#define GRX500_PCE_PARSER_FLAGS		0x18
#define GRX500_PCE_EG_VLAN		0x1e

/* What a port does with the VLAN tag of the frames it sends. The index in the
 * table is the sum of the start index of the port and the group (the bits 12 to 8)
 * of the destination sub-interface ID, which comes from the session. Frames
 * without a session have the group 0 or 16. An entry which is not enabled leaves
 * the decision to the VLAN tables.
 *
 * A port which is not in the sub-interface mode uses the FID as the group, and
 * would find the entries of the other ports.
 */
#define GRX500_EVLANCFG(port)		(0x541 + (port) * 0x10)
#define  GRX500_EVLANCFG_SUBIF		BIT(15)
/* Start indices */
#define GRX500_EG_VLAN_WAN		0
#define GRX500_EG_VLAN_LINK		32
#define GRX500_EG_VLAN_CPU		64
#define GRX500_EG_VLAN_NONE		96	/* no entry is enabled */
#define GRX500_EG_VLAN_GROUPS		32
#define GRX500_EG_VLAN_VAL0_EN		BIT(0)
#define GRX500_EG_VLAN_VAL1_REMOVE	BIT(2)
#define GRX500_EG_VLAN_VAL1_INSERT	BIT(3)
#define GRX500_EG_VLAN_VAL1_VID		GENMASK(15, 4)

/* Flow rule key */
#define GRX500_RULE_KEY0_PORT		GENMASK(7, 0)
#define GRX500_RULE_KEY0_VLAN		GENMASK(15, 8)
#define GRX500_RULE_KEY0_ANY_VLAN	0xff
#define GRX500_RULE_KEY5_MAC_SA		GENMASK(7, 0)
#define GRX500_RULE_KEY5_MAC_DA		GENMASK(15, 8)
#define GRX500_RULE_KEY7_PPPOE		GENMASK(15, 8)
#define GRX500_RULE_KEY12_FLAGS_LSB	GENMASK(7, 0)
#define GRX500_RULE_KEY12_FLAGS_MSB	GENMASK(15, 8)
#define GRX500_FLAGS_ANY		0xff
#define GRX500_RULE_KEY14_ANY_SUBIF	GENMASK(4, 0)
/* Tables of the buffer manager */
#define GRX500_BM_WEIGHT		0x08
#define GRX500_BM_WEIGHT_DEFAULT	0x1800	/* reset value */
#define GRX500_BM_QUEUE_PORT		0x0e
#define GRX500_BM_QUEUE_PORT_WAN	0x0f17	/* reset value of queue 31 */

/* Flow rule action */
#define GRX500_RULE_VAL0_CLASS_EN	BIT(2)
#define GRX500_RULE_VAL0_CLASS_ALT	BIT(14)
#define GRX500_RULE_VAL3_CLASS		GENMASK(11, 8)
#define GRX500_RULE_VAL3_UNUSED		(GENMASK(14, 12) | GENMASK(4, 0))
#define GRX500_RULE_VAL6_UNUSED		6
#define GRX500_RULE_VAL9_ROUTE_EN	BIT(0)
#define GRX500_RULE_VAL9_ACCEL		BIT(1)
#define GRX500_RULE_VAL9_EXT_ID		GENMASK(15, 8)
#define GRX500_RULE_VAL9_NO_EXT_ID	0xff

/* Flags of the parser for the headers of a frame, in two halves. The routing
 * engine skips VLAN tags, PPPoE and tunnel headers. Only frames whose flags are
 * all known to be harmless may use it.
 */
/* Lower half */
/* The frame ends where the parser wants to read more, e.g. UDP over IPv6 with
 * less than 4 bytes of data. The engine does not forward truncated packets.
 */
#define GRX500_FLAG_END			BIT(1)
/* All frames on the links between the switches */
#define GRX500_FLAG_SPECIAL_TAG		BIT(8)
#define GRX500_FLAG_VLAN		BIT(9)	/* exactly one */
#define GRX500_FLAG_PPPOE		BIT(14)
#define GRX500_FLAG_IPV4		BIT(15)
/* Upper half */
#define GRX500_FLAG_IPV6		BIT(0)
#define GRX500_FLAG_TCP			BIT(4)
#define GRX500_FLAG_UDP			BIT(5)
#define GRX500_FLAG_TCP_ACK		BIT(9)
/* Not suitable for LRO: ECN, and TCP flags such as PSH */
#define GRX500_FLAG_NO_LRO		BIT(15)

/* Tables of the routing engine */
#define GRX500_PAE_SESSION		0x00
#define GRX500_PAE_IP			0x01
#define GRX500_PAE_MAC			0x02
#define GRX500_PAE_PPPOE		0x03
#define GRX500_PAE_MTU			0x06

#define GRX500_PAE_SESSIONS		4096
#define GRX500_PAE_IPS			2048
#define GRX500_IP_VAL8_IPV6		BIT(15)
#define GRX500_PAE_MACS			512
/* A session has only 8 bits for the index of the source address */
#define GRX500_PAE_SRC_MACS		256
#define GRX500_PAE_MTUS			8
/* The entry of an encapsulation in the active VLAN table, and its group of
 * sub-interface IDs
 */
#define GRX500_ENCAP_VLAN(n)		(GSWIP_MAX_PORTS + 1 + (n))
#define GRX500_ENCAP_GROUP(n)		(1 + (n))
/* The engine follows the chain of a hash value up to this length */
#define GRX500_PAE_CHAIN_MAX		15

/* Only write the pointer to the next session of the chain */
#define GRX500_PAE_OPMOD_SESSION_NEXT	GSWIP_PCE_TBL_CTRL_OPMOD_KSRD

#define GRX500_SESS_KEY4_EXT_ID		GENMASK(7, 0)
#define GRX500_SESS_KEY4_VALID		BIT(15)
#define GRX500_SESS_VAL1_SUBIF_GROUP	GENMASK(15, 11)
#define GRX500_SESS_VAL2_NO_IP		0x7ff
#define GRX500_SESS_VAL4_MTU		GENMASK(2, 0)
#define GRX500_SESS_VAL4_MAC_SA		GENMASK(15, 8)
#define GRX500_SESS_VAL6_PPPOE		GENMASK(3, 0)
#define GRX500_SESS_VAL7_NO_RTP		GENMASK(13, 8)
#define GRX500_SESS_VAL8_FLOW_ID	GENMASK(15, 8)
/* The two upper bits of the flow ID select the PMAC egress entry. Sessions to
 * Wi-Fi use this value, which no other frame has.
 */
#define GRX500_FWD_FLOW_MSB		1
#define GRX500_FWD_FLOW_ID		(GRX500_FWD_FLOW_MSB << 6)
#define GRX500_SESS_VAL9_CLASS		GENMASK(11, 8)
#define GRX500_SESS_VAL12_SRC		BIT(0)	/* modify the source */
/* Add the PPPoE header to the packets to the WAN, remove it from the others */
#define GRX500_SESS_VAL12_PPPOE		BIT(1)
#define GRX500_SESS_VAL12_MODE		GENMASK(3, 2)
#define  GRX500_SESS_MODE_ROUTE		1
#define  GRX500_SESS_MODE_NAPT		3
#define GRX500_SESS_VAL12_CLASS		BIT(9)	/* set the class */
#define GRX500_SESS_VAL12_TTL		BIT(12)

/* LAN port n uses channel n and port n of GSWIP-R. GSWIP-L has the ports 1 to
 * 6, and the channels 1 to 7 can be used for links.
 */
#define GRX500_LAN_PORTS		7
#define GRX500_LINK_CLASS(port)		(8 + (port))
/* Pairs of a port and a MAC address of the router, for each switch */
#define GRX500_NUM_ROUTER_MACS		32
/* The rules for the MAC addresses of the WAN port follow those of the links */
#define GRX500_WAN_RULE(n, udp)		(32 + 2 * (n) + (udp))

/* Entries of the parser flags table of GSWIP-R */
enum {
	GRX500_WAN_FLAGS_TCP,
	GRX500_WAN_FLAGS_UDP,
	GRX500_WAN_FLAGS_PLAIN,
	GRX500_WAN_FLAGS_PLAIN_LINK,
	GRX500_WAN_FLAGS_PPPOE,
	GRX500_WAN_FLAGS_VLAN,
	GRX500_WAN_FLAGS_VLAN_PPPOE,
};

struct grx500_pae_tbl {
	unsigned int id;
	unsigned int size;
	u16 *ref;
	u64 *key;
};

/* In host byte order, the most significant word first. An IPv4 address is in the
 * last word.
 */
struct grx500_ip {
	u32 word[4];
};

/* An IPv6 address needs four entries, the index of the first one is a multiple
 * of four
 */
struct grx500_ip_tbl {
	u16 *ref;
	u32 *word;
	DECLARE_BITMAP(ipv6, GRX500_PAE_IPS / 4);
};

struct grx500_sess {
	u16 hash;	/* of the session in this entry */
	u16 num_hash;	/* sessions with the hash value of this index */
	u16 next;	/* index of this entry at the end of the chain */
	s16 prev;	/* -1 at the start of the chain */
	bool live;	/* contains a session */
};

struct grx500_router_mac {
	u8 mac[ETH_ALEN];
	u8 port;
	s8 encap;			/* index, or -1 */
	unsigned int ref;
};

/* What is between the Ethernet and the IP header on the WAN port, 0 if none */
struct grx500_encap {
	u16 vlan;
	u16 pppoe;
	unsigned int ref;
};

/* A flow table */
struct grx500_block {
	struct grx500_offload *off;
	struct list_head flows;
};

/* What the packets of one direction of a connection have in common */
struct grx500_flow_key {
	struct grx500_ip src, dst;
	u16 sport, dport;
	u8 port;			/* where they are received */
	bool ipv6;
	bool udp;
};

struct grx500_flow_spec {
	struct grx500_flow_key key;
	struct grx500_ip new_src, new_dst;
	u16 new_sport, new_dport;
	u8 mac[2 * ETH_ALEN];		/* destination, source */
	u8 mac_mask[2 * ETH_ALEN];
	u8 out;				/* port */
	bool up;			/* LAN to WAN */
	u16 vlan;			/* on the WAN port, or 0 */
	u16 pppoe;			/* session ID if "up", or 0 */
	unsigned int mtu;
	/* Wi-Fi device the packets go to (from the WAN) or come from (to the
	 * WAN), whose port is GRX500_CPU_PORT. Held for the life of the flow:
	 * the flow may be programmed only when its other direction comes.
	 */
	struct net_device *wifi;
	netdevice_tracker wifi_tracker;
};

/* One direction of a connection */
struct grx500_flow {
	struct rhash_head node;
	struct rhash_head key_node;
	struct list_head list;
	unsigned long cookie;
	struct grx500_flow_spec spec;
	struct grx500_flow *reply;	/* if both are programmed */

	/* Indices of table entries, or negative */
	int sess;
	int ip[3];
	int mac[2];
	int mtu;
	int encap;
	int router_mac;
	bool router_mac_wan;
	int wifi;			/* index in grx500_offload.wifi */

	u32 count;
	unsigned long last_used;
};

struct grx500_offload {
	struct gswip_priv *lan;
	struct gswip_priv *wan;
	unsigned int num_blocks;
	bool running;
	bool vlan_filtering;		/* on the WAN port */

	struct grx500_eth_link *up[GRX500_LAN_PORTS];
	struct grx500_eth_link *down[GRX500_LAN_PORTS];
	struct grx500_router_mac lan_mac[GRX500_NUM_ROUTER_MACS];
	struct {
		struct net_device *dev;
		netdevice_tracker tracker;
		unsigned int ref;
	} wifi[GRX500_ETH_FWD_DEVS];
	struct grx500_router_mac wan_mac[GRX500_NUM_ROUTER_MACS];

	struct grx500_ip_tbl ip;
	struct grx500_pae_tbl mac;
	struct grx500_pae_tbl mtu;
	struct grx500_encap encap[GRX500_ENCAPS];
	struct grx500_sess *sess;
	DECLARE_BITMAP(sess_used, GRX500_PAE_SESSIONS);
	unsigned int num_sess;
	struct rhashtable flows;	/* by cookie */
	struct rhashtable flow_keys;	/* by key */
};

/* There is one pair of switches. They probe in any order. */
static DEFINE_MUTEX(grx500_offload_lock);
static struct grx500_offload grx500_offload = {
	.mac = { .id = GRX500_PAE_MAC, .size = GRX500_PAE_MACS },
	.mtu = { .id = GRX500_PAE_MTU, .size = GRX500_PAE_MTUS },
};
static LIST_HEAD(grx500_block_cb_list);

static const struct rhashtable_params grx500_flow_params = {
	.head_offset = offsetof(struct grx500_flow, node),
	.key_offset = offsetof(struct grx500_flow, cookie),
	.key_len = sizeof(unsigned long),
	.automatic_shrinking = true,
};

static const struct rhashtable_params grx500_flow_key_params = {
	.head_offset = offsetof(struct grx500_flow, key_node),
	.key_offset = offsetof(struct grx500_flow, spec.key),
	.key_len = offsetofend(struct grx500_flow_key, udp),
	.automatic_shrinking = true,
};

/* Only an access point looks up the receiver of every frame and drops those
 * for devices which are not connected to it
 */
static bool grx500_is_ap(const struct net_device *dev)
{
#if IS_ENABLED(CONFIG_CFG80211_HEADERS)
	return dev->ieee80211_ptr &&
	       dev->ieee80211_ptr->iftype == NL80211_IFTYPE_AP;
#else
	return false;
#endif
}

/* Wi-Fi devices get the frames of their sessions through the forwarding channel
 * of the Ethernet driver, and the class tells which one
 */
static int grx500_wifi_get(struct grx500_offload *off, struct net_device *dev)
{
	struct net_device *conduit = dsa_port_to_conduit(dsa_to_port(off->wan->ds,
							     GRX500_WAN_PORT));
	int i, err, free = -ENOSPC;

	/* Class 0 is what a frame without a mark has. It belongs to no device,
	 * so that such a frame is dropped instead of sent to the wrong one.
	 */
	for (i = 1; i < GRX500_ETH_FWD_DEVS; i++) {
		if (!off->wifi[i].ref) {
			if (free < 0)
				free = i;
			continue;
		}
		if (off->wifi[i].dev == dev) {
			off->wifi[i].ref++;
			return i;
		}
	}
	if (free < 0)
		return free;

	netdev_hold(dev, &off->wifi[free].tracker, GFP_KERNEL);
	err = grx500_eth_fwd_set(conduit, free, dev);
	if (err) {
		netdev_put(dev, &off->wifi[free].tracker);
		return err;
	}
	off->wifi[free].dev = dev;
	off->wifi[free].ref = 1;

	return free;
}

static void grx500_wifi_put(struct grx500_offload *off, int i)
{
	struct net_device *conduit;

	if (i < 0 || --off->wifi[i].ref)
		return;

	conduit = dsa_port_to_conduit(dsa_to_port(off->wan->ds,
						  GRX500_WAN_PORT));
	/* Waits for the frames on their way to the device */
	grx500_eth_fwd_set(conduit, i, NULL);
	netdev_put(off->wifi[i].dev, &off->wifi[i].tracker);
	off->wifi[i].dev = NULL;
}

static int grx500_tbl_wait(struct gswip_priv *priv, unsigned int ctrl)
{
	u32 val;

	return regmap_read_poll_timeout(priv->gswip, ctrl, val,
					!(val & GSWIP_PCE_TBL_CTRL_BAS),
					1, 50000);
}

static int grx500_tbl_write(struct gswip_priv *priv, unsigned int ctrl,
			    unsigned int cmd, unsigned int index,
			    const u16 *key, const u16 *val, bool valid)
{
	int err, i;

	mutex_lock(&priv->pce_table_lock);

	err = grx500_tbl_wait(priv, ctrl);
	if (err)
		goto out;

	regmap_write(priv->gswip, GSWIP_PCE_TBL_ADDR, index);
	regmap_write(priv->gswip, ctrl, cmd);
	for (i = 0; i < GRX500_TBL_WORDS; i++)
		regmap_write(priv->gswip, GSWIP_PCE_TBL_KEY(i),
			     key ? key[i] : 0);
	regmap_write(priv->gswip, GSWIP_PCE_TBL_MASK, 0);
	for (i = 0; i < GRX500_TBL_WORDS; i++)
		regmap_write(priv->gswip, GRX500_TBL_VAL(i), val ? val[i] : 0);
	regmap_write(priv->gswip, ctrl, cmd | GSWIP_PCE_TBL_CTRL_BAS |
		     (valid ? GSWIP_PCE_TBL_CTRL_VLD : 0));

	err = grx500_tbl_wait(priv, ctrl);
	regmap_write(priv->gswip, GSWIP_PCE_TBL_CTRL, 0);
out:
	mutex_unlock(&priv->pce_table_lock);
	if (err)
		dev_err(priv->dev, "writing entry %u of table %#lx failed: %d\n",
			index, cmd & GSWIP_PCE_TBL_CTRL_ADDR_MASK, err);

	return err;
}

static int grx500_pce_write(struct gswip_priv *priv, unsigned int table,
			    unsigned int index, const u16 *key, const u16 *val,
			    bool valid)
{
	return grx500_tbl_write(priv, GSWIP_PCE_TBL_CTRL,
				table | GSWIP_PCE_TBL_CTRL_OPMOD_ADWR,
				index, key, val, valid);
}

static int grx500_bm_write(struct gswip_priv *priv, unsigned int table,
			   unsigned int index, u16 val)
{
	u32 ctrl;

	regmap_write(priv->gswip, GSWIP_BM_RAM_ADDR, index);
	regmap_write(priv->gswip, GSWIP_BM_RAM_VAL(0), val);
	regmap_write(priv->gswip, GSWIP_BM_RAM_CTRL,
		     table | GSWIP_BM_RAM_CTRL_OPMOD | GSWIP_BM_RAM_CTRL_BAS);

	return regmap_read_poll_timeout(priv->gswip, GSWIP_BM_RAM_CTRL, ctrl,
					!(ctrl & GSWIP_BM_RAM_CTRL_BAS),
					20, 50000);
}

/* Give the WAN port a queue for each class, and offloaded packets a class by
 * their DSCP. Nothing stops a host from marking all that it sends. So there is
 * no strict priority: every queue keeps its share of the port, and packets do
 * not wait in a queue that uses less than its share.
 */
int grx500_wan_queues_setup(struct gswip_priv *priv)
{
	static const u16 weight[GRX500_WAN_CLASSES] = {
		[GRX500_WAN_BEST_EFFORT] = GRX500_BM_WEIGHT_DEFAULT,
		[GRX500_WAN_CPU]	 = GRX500_BM_WEIGHT_DEFAULT,
		[GRX500_WAN_BACKGROUND]	 = GRX500_BM_WEIGHT_DEFAULT / 8,
		[GRX500_WAN_PRIORITY]	 = GRX500_BM_WEIGHT_DEFAULT,
	};
	u16 val[GRX500_TBL_WORDS] = {};
	int class, dscp, err;

	for (class = 0; class < GRX500_WAN_CLASSES; class++) {
		unsigned int queue = GRX500_WAN_QUEUE(class);

		err = grx500_bm_write(priv, GRX500_BM_QUEUE_PORT, queue,
				      GRX500_BM_QUEUE_PORT_WAN);
		if (err)
			return err;

		err = grx500_bm_write(priv, GRX500_BM_WEIGHT, queue,
				      weight[class]);
		if (err)
			return err;

		val[0] = queue;
		err = grx500_pce_write(priv, GRX500_PCE_QUEUE_MAP,
				       GRX500_WAN_PORT << 4 | class, NULL, val,
				       false);
		if (err)
			return err;
	}

	for (dscp = 0; dscp < DSCP_MAX; dscp++) {
		int tt = ietf_dscp_to_ieee8021q_tt(dscp);

		if (tt < 0)
			return tt;

		val[0] = tt == IEEE8021Q_TT_BK ? GRX500_WAN_BACKGROUND :
			 tt >= IEEE8021Q_TT_VI ? GRX500_WAN_PRIORITY :
						 GRX500_WAN_BEST_EFFORT;
		err = grx500_pce_write(priv, GRX500_PCE_DSCP, dscp, NULL, val,
				       false);
		if (err)
			return err;
	}

	return 0;
}

static int grx500_pae_write(struct gswip_priv *priv, unsigned int table,
			    unsigned int index, const u16 *key, const u16 *val,
			    bool valid)
{
	return grx500_tbl_write(priv, GRX500_PAE_TBL_CTRL,
				table | GSWIP_PCE_TBL_CTRL_OPMOD_ADWR,
				index, key, val, valid);
}

static int grx500_pae_read(struct gswip_priv *priv, unsigned int table,
			   unsigned int index, u16 *key, u16 *val)
{
	u32 tmp;
	int err, i;

	mutex_lock(&priv->pce_table_lock);

	err = grx500_tbl_wait(priv, GRX500_PAE_TBL_CTRL);
	if (err)
		goto out;

	regmap_write(priv->gswip, GSWIP_PCE_TBL_ADDR, index);
	regmap_write(priv->gswip, GRX500_PAE_TBL_CTRL,
		     table | GSWIP_PCE_TBL_CTRL_OPMOD_ADRD |
		     GSWIP_PCE_TBL_CTRL_BAS);
	err = grx500_tbl_wait(priv, GRX500_PAE_TBL_CTRL);
	if (err)
		goto out;

	for (i = 0; i < GRX500_TBL_WORDS; i++) {
		regmap_read(priv->gswip, GSWIP_PCE_TBL_KEY(i), &tmp);
		key[i] = tmp;
		regmap_read(priv->gswip, GRX500_TBL_VAL(i), &tmp);
		val[i] = tmp;
	}
	regmap_write(priv->gswip, GSWIP_PCE_TBL_CTRL, 0);
out:
	mutex_unlock(&priv->pce_table_lock);

	return err;
}

/* Match frames which have all the flags "set", at least one of "any_of" unless it
 * is 0, and no others than these and "optional". The table has a bitmap of the
 * allowed values for each group of four flags.
 */
static int grx500_parser_flags_write(struct gswip_priv *priv,
				     unsigned int index, u16 set, u16 any_of,
				     u16 optional)
{
	u16 key[GRX500_TBL_WORDS] = {};
	u16 allowed = set | any_of | optional;
	unsigned int group, val;

	for (group = 0; group < 4; group++) {
		unsigned int shift = group * 4;
		unsigned int s = set >> shift & 0xf;
		unsigned int a = any_of >> shift & 0xf;

		for (val = 0; val < 16; val++)
			if ((val & s) == s && (!a || (val & a)) &&
			    !(val & ~(allowed >> shift)))
				key[group] |= BIT(val);
	}

	return grx500_tbl_write(priv, GSWIP_PCE_TBL_CTRL,
				GRX500_PCE_PARSER_FLAGS |
				GSWIP_PCE_TBL_CTRL_OPMOD_ADWR |
				GSWIP_PCE_TBL_CTRL_KEYFORM,
				index, key, NULL, true);
}

static void grx500_rule_init(u16 *key, u16 *val, int port, int flags_lsb,
			     int flags_msb)
{
	memset(key, 0xff, GRX500_TBL_WORDS * sizeof(*key));
	key[0] = FIELD_PREP(GRX500_RULE_KEY0_VLAN, GRX500_RULE_KEY0_ANY_VLAN) |
		 FIELD_PREP(GRX500_RULE_KEY0_PORT, port);
	key[12] = FIELD_PREP(GRX500_RULE_KEY12_FLAGS_LSB, flags_lsb) |
		  FIELD_PREP(GRX500_RULE_KEY12_FLAGS_MSB, flags_msb);
	key[14] = GRX500_RULE_KEY14_ANY_SUBIF;
	key[15] = 0;

	memset(val, 0, GRX500_TBL_WORDS * sizeof(*val));
	val[1] = 0xffff;
	val[3] = GRX500_RULE_VAL3_UNUSED | GRX500_RULE_VAL3_CLASS;
	val[6] = GRX500_RULE_VAL6_UNUSED;
	val[9] = FIELD_PREP(GRX500_RULE_VAL9_EXT_ID,
			    GRX500_RULE_VAL9_NO_EXT_ID);
}

/* Also the index of the flow rule of a link */
static unsigned int grx500_ext_id(int port, int encap, bool udp)
{
	/* Every encapsulation is like a port of its own */
	if (encap >= 0)
		port = GSWIP_MAX_PORTS + encap;

	return port << 1 | udp;
}

/* Let the routing engine look at the plain TCP and UDP packets a port receives,
 * for one entry of the MAC address table or (-1) for all addresses, and only for
 * those with the given encapsulation or (-1) without any.
 */
static int grx500_accel_rules_write(struct grx500_offload *off,
				    unsigned int index, int port, int mac_idx,
				    int encap, bool enable)
{
	u16 key[GRX500_TBL_WORDS], val[GRX500_TBL_WORDS];
	const struct grx500_encap *e = NULL;
	int err, udp, flags;

	/* Otherwise a frame of a VLAN or a PPPoE session could use the session
	 * of a connection without them
	 */
	if (encap >= 0) {
		e = &off->encap[encap];
		flags = !e->vlan ? GRX500_WAN_FLAGS_PPPOE :
			e->pppoe ? GRX500_WAN_FLAGS_VLAN_PPPOE :
				   GRX500_WAN_FLAGS_VLAN;
	} else if (port == GRX500_WAN_PORT) {
		flags = GRX500_WAN_FLAGS_PLAIN;
	} else {
		flags = GRX500_WAN_FLAGS_PLAIN_LINK;
	}

	for (udp = 0; udp < 2; udp++) {
		grx500_rule_init(key, val, port, flags,
				 udp ? GRX500_WAN_FLAGS_UDP :
				       GRX500_WAN_FLAGS_TCP);
		if (e && e->vlan)
			FIELD_MODIFY(GRX500_RULE_KEY0_VLAN, &key[0],
				     GRX500_ENCAP_VLAN(encap));
		if (e && e->pppoe)
			FIELD_MODIFY(GRX500_RULE_KEY7_PPPOE, &key[7], encap);
		if (mac_idx >= 0)
			key[5] = FIELD_PREP(GRX500_RULE_KEY5_MAC_DA, mac_idx) |
				 GRX500_RULE_KEY5_MAC_SA;
		val[9] = FIELD_PREP(GRX500_RULE_VAL9_EXT_ID,
				    grx500_ext_id(port, encap, udp)) |
			 GRX500_RULE_VAL9_ACCEL | GRX500_RULE_VAL9_ROUTE_EN;
		err = grx500_pce_write(off->wan, GRX500_PCE_RULE, index + udp,
				       key, val, enable);
		if (err)
			return err;
	}

	return 0;
}

/* Pass what a LAN port receives for one MAC address of the router to GSWIP-R.
 * All TCP and UDP packets take the same way, so that those which the routing
 * engine cannot handle do not overtake the other ones of the connection.
 */
static int grx500_steer_rule_write(struct gswip_priv *priv, unsigned int index,
				   int port, int mac_idx, bool enable)
{
	u16 key[GRX500_TBL_WORDS], val[GRX500_TBL_WORDS];

	grx500_rule_init(key, val, port, GRX500_FLAGS_ANY, 0);
	key[5] = FIELD_PREP(GRX500_RULE_KEY5_MAC_DA, mac_idx) |
		 GRX500_RULE_KEY5_MAC_SA;
	val[0] = GRX500_RULE_VAL0_CLASS_EN | GRX500_RULE_VAL0_CLASS_ALT;
	val[3] = GRX500_RULE_VAL3_UNUSED |
		 FIELD_PREP(GRX500_RULE_VAL3_CLASS, GRX500_LINK_CLASS(port));

	return grx500_pce_write(priv, GRX500_PCE_RULE, index, key, val, enable);
}

static int grx500_router_mac_write(struct grx500_offload *off, bool wan,
				   int port, int idx, int encap, bool enable)
{
	if (wan)
		return grx500_accel_rules_write(off, GRX500_WAN_RULE(idx, 0),
						port, idx, encap, enable);

	return grx500_steer_rule_write(off->lan, idx, port, idx, enable);
}

/* Enable the offload for frames a port receives for a MAC address, with an
 * encapsulation or (-1) without any
 */
static int grx500_router_mac_get(struct grx500_offload *off, bool wan, int port,
				 const u8 *mac, int encap)
{
	struct grx500_router_mac *tbl = wan ? off->wan_mac : off->lan_mac;
	u16 key[GRX500_TBL_WORDS] = {
		mac[4] << 8 | mac[5], mac[2] << 8 | mac[3], mac[0] << 8 | mac[1]
	};
	int i, err, idx = -1;

	for (i = 0; i < GRX500_NUM_ROUTER_MACS; i++) {
		if (!tbl[i].ref) {
			if (idx < 0)
				idx = i;
			continue;
		}
		if (tbl[i].port == port && tbl[i].encap == encap &&
		    ether_addr_equal(tbl[i].mac, mac)) {
			tbl[i].ref++;
			return i;
		}
	}
	if (idx < 0)
		return -ENOSPC;

	err = grx500_pce_write(wan ? off->wan : off->lan, GRX500_PCE_MAC_DA,
			       idx, key, NULL, true);
	if (err)
		return err;
	err = grx500_router_mac_write(off, wan, port, idx, encap, true);
	if (err)
		return err;

	ether_addr_copy(tbl[idx].mac, mac);
	tbl[idx].port = port;
	tbl[idx].encap = encap;
	tbl[idx].ref = 1;

	return idx;
}

static void grx500_router_mac_put(struct grx500_offload *off, bool wan, int idx)
{
	struct grx500_router_mac *tbl = wan ? off->wan_mac : off->lan_mac;

	if (idx < 0 || --tbl[idx].ref)
		return;

	grx500_router_mac_write(off, wan, tbl[idx].port, idx, tbl[idx].encap,
				false);
}

/* Find or add an entry of a small table, from first to end - 1 */
static int grx500_pae_tbl_get(struct grx500_offload *off,
			      struct grx500_pae_tbl *tbl, unsigned int first,
			      unsigned int end, u64 key)
{
	u16 val[GRX500_TBL_WORDS] = { key, key >> 16, key >> 32 };
	int i, err, idx = -1;

	for (i = first; i < end; i++) {
		if (!tbl->ref[i]) {
			if (idx < 0)
				idx = i;
			continue;
		}
		if (tbl->key[i] == key) {
			tbl->ref[i]++;
			return i;
		}
	}
	if (idx < 0)
		return -ENOSPC;

	err = grx500_pae_write(off->wan, tbl->id, idx, NULL, val, true);
	if (err)
		return err;

	tbl->key[idx] = key;
	tbl->ref[idx] = 1;

	return idx;
}

static void grx500_pae_tbl_put(struct grx500_offload *off,
			       struct grx500_pae_tbl *tbl, int idx)
{
	if (idx < 0 || --tbl->ref[idx])
		return;

	grx500_pae_write(off->wan, tbl->id, idx, NULL, NULL, false);
}

/* An encapsulation uses the same index in all tables. The IDs are in those of the
 * PCE for the flow rules, and to find the VLAN tag of the frames the WAN port
 * sends, and in that of the routing engine for the PPPoE headers it adds.
 */
static int grx500_encap_write(struct grx500_offload *off, int idx,
			      const struct grx500_encap *e, bool valid)
{
	const u16 sid[GRX500_TBL_WORDS] = { e->pppoe };
	const u16 vid[GRX500_TBL_WORDS] = { e->vlan };
	const u16 tag[GRX500_TBL_WORDS] = {
		GRX500_EG_VLAN_VAL0_EN,
		GRX500_EG_VLAN_VAL1_INSERT |
		FIELD_PREP(GRX500_EG_VLAN_VAL1_VID, e->vlan)
	};
	int err = 0;

	if (e->pppoe) {
		err = grx500_pce_write(off->wan, GRX500_PCE_PPPOE, idx, sid,
				       NULL, valid);
		err = err ?: grx500_pae_write(off->wan, GRX500_PAE_PPPOE, idx,
					      NULL, sid, valid);
	}
	if (e->vlan) {
		err = err ?: grx500_pce_write(off->wan, GRX500_PCE_ACTIVE_VLAN,
					      GRX500_ENCAP_VLAN(idx), vid, NULL,
					      valid);
		err = err ?: grx500_pce_write(off->wan, GRX500_PCE_EG_VLAN,
					      GRX500_EG_VLAN_WAN +
					      GRX500_ENCAP_GROUP(idx), NULL,
					      valid ? tag : NULL, valid);
	}

	return err;
}

static int grx500_encap_get(struct grx500_offload *off, u16 vlan, u16 pppoe)
{
	struct grx500_encap *tbl = off->encap;
	int i, err, idx = -1;

	for (i = 0; i < GRX500_ENCAPS; i++) {
		if (!tbl[i].ref) {
			if (idx < 0)
				idx = i;
			continue;
		}
		if (tbl[i].vlan == vlan && tbl[i].pppoe == pppoe) {
			tbl[i].ref++;
			return i;
		}
	}
	if (idx < 0)
		return -ENOSPC;

	tbl[idx].vlan = vlan;
	tbl[idx].pppoe = pppoe;
	err = grx500_encap_write(off, idx, &tbl[idx], true);
	if (err) {
		grx500_encap_write(off, idx, &tbl[idx], false);
		return err;
	}
	tbl[idx].ref = 1;

	return idx;
}

static void grx500_encap_put(struct grx500_offload *off, int idx)
{
	if (idx < 0 || --off->encap[idx].ref)
		return;

	grx500_encap_write(off, idx, &off->encap[idx], false);
}

/* Index of the address in the table, or of a free place for it. IPv4 addresses
 * fill the table from the start and IPv6 addresses from the end.
 */
static int grx500_ip_find(const struct grx500_ip_tbl *tbl,
			  const struct grx500_ip *ip, bool ipv6)
{
	int i, free = -ENOSPC;

	if (ipv6) {
		/* Entry 0 is not used */
		for (i = GRX500_PAE_IPS - 4; i > 0; i -= 4) {
			if (test_bit(i / 4, tbl->ipv6)) {
				if (!memcmp(&tbl->word[i], ip, sizeof(*ip)))
					return i;
			} else if (free < 0 &&
				   !memchr_inv(&tbl->ref[i], 0,
					       4 * sizeof(*tbl->ref))) {
				free = i;
			}
		}
		return free;
	}

	for (i = 1; i < GRX500_PAE_IPS; i++) {
		if (test_bit(i / 4, tbl->ipv6))
			continue;
		if (!tbl->ref[i]) {
			if (free < 0)
				free = i;
		} else if (tbl->word[i] == ip->word[3]) {
			return i;
		}
	}

	return free;
}

static int grx500_ip_get(struct grx500_offload *off, const struct grx500_ip *ip,
			 bool ipv6)
{
	struct grx500_ip_tbl *tbl = &off->ip;
	u16 val[GRX500_TBL_WORDS] = {};
	int idx, err, i;

	idx = grx500_ip_find(tbl, ip, ipv6);
	if (idx < 0)
		return idx;
	if (tbl->ref[idx]) {
		tbl->ref[idx]++;
		return idx;
	}

	for (i = 0; i < (ipv6 ? 4 : 1); i++) {
		val[2 * i] = ip->word[3 - i];
		val[2 * i + 1] = ip->word[3 - i] >> 16;
	}
	if (ipv6)
		val[8] = GRX500_IP_VAL8_IPV6;
	err = grx500_pae_write(off->wan, GRX500_PAE_IP, idx, NULL, val, true);
	if (err)
		return err;

	if (ipv6) {
		memcpy(&tbl->word[idx], ip, sizeof(*ip));
		__set_bit(idx / 4, tbl->ipv6);
	} else {
		tbl->word[idx] = ip->word[3];
	}
	tbl->ref[idx] = 1;

	return idx;
}

static void grx500_ip_put(struct grx500_offload *off, int idx)
{
	if (idx < 0 || --off->ip.ref[idx])
		return;

	grx500_pae_write(off->wan, GRX500_PAE_IP, idx, NULL, NULL, false);
	/* Not set for an IPv4 address */
	__clear_bit(idx / 4, off->ip.ipv6);
}

static u32 grx500_ip_fold(const struct grx500_ip *ip)
{
	return ip->word[0] ^ ip->word[1] ^ ip->word[2] ^ ip->word[3];
}

static u16 grx500_pae_hash(const struct grx500_ip *src,
			   const struct grx500_ip *dst, u16 sport, u16 dport,
			   u8 ext_id)
{
	u8 data[13];
	u16 crc = 0;
	int i;

	put_unaligned_be32(grx500_ip_fold(src), data);
	put_unaligned_be32(grx500_ip_fold(dst), data + 4);
	put_unaligned_be16(sport, data + 8);
	put_unaligned_be16(dport, data + 10);
	data[12] = ext_id;

	/* CRC-ITU-T with the initial value 0 */
	for (i = 0; i < sizeof(data); i++)
		crc = crc_itu_t_byte(crc, data[i]);

	return crc & (GRX500_PAE_SESSIONS - 1);
}

static int grx500_sess_set_next(struct grx500_offload *off, unsigned int idx,
				unsigned int next)
{
	u16 key[GRX500_TBL_WORDS], val[GRX500_TBL_WORDS];
	int err;

	err = grx500_pae_read(off->wan, GRX500_PAE_SESSION, idx, key, val);
	if (err)
		return err;

	key[5] = next;
	err = grx500_tbl_write(off->wan, GRX500_PAE_TBL_CTRL,
			       GRX500_PAE_SESSION |
			       GRX500_PAE_OPMOD_SESSION_NEXT,
			       idx, key, val, key[4] & GRX500_SESS_KEY4_VALID);
	if (!err)
		off->sess[idx].next = next;

	return err;
}

/* An entry that is not in use is the end of its own chain */
static int grx500_sess_clear(struct grx500_offload *off, unsigned int idx)
{
	const u16 key[GRX500_TBL_WORDS] = { [5] = idx };

	return grx500_pae_write(off->wan, GRX500_PAE_SESSION, idx, key, NULL,
				false);
}

/* The engine starts at the entry with the hash value as index and follows the
 * "next" pointers. An entry without a session can be a part of a chain. Chains
 * of different hash values can have a common end.
 */
static int grx500_sess_add(struct grx500_offload *off, unsigned int hash,
			   u16 *key, const u16 *val)
{
	unsigned int idx = hash, tail = hash, len = 1;
	struct grx500_sess *sess = off->sess;
	bool append = false;
	int err;

	if (test_bit(hash, off->sess_used)) {
		while (sess[idx].live) {
			tail = idx;
			if (++len > GRX500_PAE_CHAIN_MAX)
				return -ENOSPC;
			if (sess[idx].next == idx) {
				append = true;
				break;
			}
			idx = sess[idx].next;
		}
	}
	if (append) {
		idx = find_first_zero_bit(off->sess_used, GRX500_PAE_SESSIONS);
		if (idx == GRX500_PAE_SESSIONS)
			return -ENOSPC;
	}
	if (!test_bit(idx, off->sess_used)) {
		sess[idx].next = idx;
		sess[idx].prev = -1;
	}

	key[4] |= GRX500_SESS_KEY4_VALID;
	key[5] = sess[idx].next;
	err = grx500_pae_write(off->wan, GRX500_PAE_SESSION, idx, key, val,
			       true);
	if (!err && append)
		err = grx500_sess_set_next(off, tail, idx);
	if (err)
		return err;

	if (append)
		sess[idx].prev = tail;
	__set_bit(idx, off->sess_used);
	sess[idx].live = true;
	sess[idx].hash = hash;
	sess[hash].num_hash++;
	off->num_sess++;

	return idx;
}

/* Take an entry without a session out of its chain, unless a lookup starts at
 * this entry.
 */
static void grx500_sess_unlink(struct grx500_offload *off, unsigned int idx)
{
	struct grx500_sess *sess = &off->sess[idx];
	bool last = sess->next == idx;

	if (!test_bit(idx, off->sess_used) || sess->live || sess->num_hash)
		return;

	if (sess->prev >= 0 &&
	    grx500_sess_set_next(off, sess->prev, last ? sess->prev : sess->next))
		return;
	if (!last)
		off->sess[sess->next].prev = sess->prev;
	grx500_sess_clear(off, idx);
	__clear_bit(idx, off->sess_used);
}

static void grx500_sess_del(struct grx500_offload *off, unsigned int idx)
{
	struct grx500_sess *sess = &off->sess[idx];
	u16 key[GRX500_TBL_WORDS] = { [5] = sess->next };
	unsigned int hash = sess->hash;

	grx500_pae_write(off->wan, GRX500_PAE_SESSION, idx, key, NULL, false);
	sess->live = false;
	off->sess[hash].num_hash--;
	off->num_sess--;

	grx500_sess_unlink(off, idx);
	if (hash != idx)
		grx500_sess_unlink(off, hash);
}

/* Returns NULL if it is not a port of the two switches. They cannot go away
 * while the lock of the offload is held.
 */
static struct dsa_port *grx500_find_port(struct grx500_offload *off,
					 struct net_device *dev)
{
	struct dsa_port *dp = dsa_port_from_netdev(dev);

	if (IS_ERR(dp) || (dp->ds != off->lan->ds && dp->ds != off->wan->ds))
		return NULL;

	return dp;
}

static bool grx500_is_wan(struct grx500_offload *off, struct dsa_port *dp)
{
	return dp->ds == off->wan->ds && dp->index == GRX500_WAN_PORT;
}

static bool grx500_is_lan(struct grx500_offload *off, struct dsa_port *dp)
{
	return dp->ds == off->lan->ds && dsa_port_is_user(dp) &&
	       off->up[dp->index];
}

static int grx500_flow_parse_match(struct grx500_offload *off,
				   struct flow_cls_offload *f,
				   struct grx500_flow_spec *spec)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct flow_match_ipv4_addrs ipv4;
	struct flow_match_ipv6_addrs ipv6;
	struct flow_match_control control;
	struct flow_match_basic basic;
	struct flow_match_ports ports;
	struct flow_match_meta meta;
	struct flow_match_vlan vlan;
	struct net_device *in_dev;
	struct dsa_port *dp;

	/* Anything else is not supported */
	if (rule->match.dissector->used_keys &
	    ~(BIT_ULL(FLOW_DISSECTOR_KEY_META) |
	      BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
	      BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
	      BIT_ULL(FLOW_DISSECTOR_KEY_VLAN) |
	      BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
	      BIT_ULL(FLOW_DISSECTOR_KEY_IPV6_ADDRS) |
	      BIT_ULL(FLOW_DISSECTOR_KEY_TCP) |
	      BIT_ULL(FLOW_DISSECTOR_KEY_PORTS)))
		return -EOPNOTSUPP;

	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CONTROL) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS))
		return -EOPNOTSUPP;

	flow_rule_match_control(rule, &control);
	if (flow_rule_has_control_flags(control.mask->flags, f->common.extack))
		return -EOPNOTSUPP;

	flow_rule_match_basic(rule, &basic);
	switch (basic.key->ip_proto) {
	case IPPROTO_TCP:
		break;
	case IPPROTO_UDP:
		spec->key.udp = true;
		break;
	default:
		return -EOPNOTSUPP;
	}

	switch (basic.key->n_proto) {
	case htons(ETH_P_IP):
		if (control.key->addr_type != FLOW_DISSECTOR_KEY_IPV4_ADDRS ||
		    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV4_ADDRS))
			return -EOPNOTSUPP;
		flow_rule_match_ipv4_addrs(rule, &ipv4);
		if (ipv4.mask->src != htonl(~0) || ipv4.mask->dst != htonl(~0))
			return -EOPNOTSUPP;
		spec->key.src.word[3] = ntohl(ipv4.key->src);
		spec->key.dst.word[3] = ntohl(ipv4.key->dst);
		break;
	case htons(ETH_P_IPV6):
		if (control.key->addr_type != FLOW_DISSECTOR_KEY_IPV6_ADDRS ||
		    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_IPV6_ADDRS))
			return -EOPNOTSUPP;
		flow_rule_match_ipv6_addrs(rule, &ipv6);
		if (memchr_inv(ipv6.mask, 0xff, sizeof(*ipv6.mask)))
			return -EOPNOTSUPP;
		be32_to_cpu_array(spec->key.src.word,
				  ipv6.key->src.s6_addr32,
				  ARRAY_SIZE(spec->key.src.word));
		be32_to_cpu_array(spec->key.dst.word,
				  ipv6.key->dst.s6_addr32,
				  ARRAY_SIZE(spec->key.dst.word));
		spec->key.ipv6 = true;
		break;
	default:
		return -EOPNOTSUPP;
	}

	flow_rule_match_ports(rule, &ports);
	if (ports.mask->src != htons(~0) || ports.mask->dst != htons(~0))
		return -EOPNOTSUPP;
	spec->key.sport = ntohs(ports.key->src);
	spec->key.dport = ntohs(ports.key->dst);

	flow_rule_match_meta(rule, &meta);
	rcu_read_lock();
	in_dev = dev_get_by_index_rcu(&init_net, meta.key->ingress_ifindex);
	dp = grx500_find_port(off, in_dev);
	/* Only the CPU sees these packets. The rule tells what the packets of
	 * the other direction need.
	 */
	if (!dp && in_dev && grx500_is_ap(in_dev)) {
		spec->wifi = in_dev;
		netdev_hold(in_dev, &spec->wifi_tracker, GFP_ATOMIC);
		spec->key.port = GRX500_CPU_PORT;
		spec->up = true;
	}
	rcu_read_unlock();
	if (!dp && !spec->wifi)
		return -EOPNOTSUPP;

	if (dp) {
		spec->key.port = dp->index;
		spec->up = grx500_is_lan(off, dp);
		if (!spec->up && !grx500_is_wan(off, dp))
			return -EOPNOTSUPP;
	}

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_VLAN)) {
		flow_rule_match_vlan(rule, &vlan);
		/* A bridge can have the same VLAN in the active VLAN table */
		if (spec->up || off->vlan_filtering || !vlan.key->vlan_id ||
		    vlan.mask->vlan_id != VLAN_VID_MASK ||
		    vlan.key->vlan_tpid != htons(ETH_P_8021Q))
			return -EOPNOTSUPP;
		spec->vlan = vlan.key->vlan_id;
	}

	return 0;
}

static int grx500_flow_mangle_eth(struct grx500_flow_spec *spec,
				  const struct flow_action_entry *act)
{
	__be32 val = (__force __be32)act->mangle.val;
	__be32 mask = (__force __be32)~act->mangle.mask;
	u8 *v = (u8 *)&val, *m = (u8 *)&mask;
	int i;

	if (act->mangle.offset > sizeof(spec->mac) - sizeof(val))
		return -EOPNOTSUPP;

	for (i = 0; i < sizeof(val); i++) {
		if (!m[i])
			continue;
		spec->mac[act->mangle.offset + i] = v[i] & m[i];
		spec->mac_mask[act->mangle.offset + i] = m[i];
	}

	return 0;
}

static int grx500_flow_mangle_ipv4(struct grx500_flow_spec *spec,
				   const struct flow_action_entry *act)
{
	u32 val = ntohl((__force __be32)act->mangle.val);

	if (spec->key.ipv6 || act->mangle.mask)
		return -EOPNOTSUPP;

	switch (act->mangle.offset) {
	case offsetof(struct iphdr, saddr):
		spec->new_src.word[3] = val;
		return 0;
	case offsetof(struct iphdr, daddr):
		spec->new_dst.word[3] = val;
		return 0;
	}

	return -EOPNOTSUPP;
}

static int grx500_flow_mangle_ipv6(struct grx500_flow_spec *spec,
				   const struct flow_action_entry *act)
{
	u32 val = ntohl((__force __be32)act->mangle.val);
	u32 offset = act->mangle.offset;

	if (!spec->key.ipv6 || act->mangle.mask || offset % sizeof(val))
		return -EOPNOTSUPP;

	if (offset >= offsetof(struct ipv6hdr, saddr) &&
	    offset < offsetof(struct ipv6hdr, daddr)) {
		offset -= offsetof(struct ipv6hdr, saddr);
		spec->new_src.word[offset / sizeof(val)] = val;
		return 0;
	}
	if (offset >= offsetof(struct ipv6hdr, daddr) &&
	    offset < sizeof(struct ipv6hdr)) {
		offset -= offsetof(struct ipv6hdr, daddr);
		spec->new_dst.word[offset / sizeof(val)] = val;
		return 0;
	}

	return -EOPNOTSUPP;
}

static int grx500_flow_mangle_ports(struct grx500_flow_spec *spec,
				    const struct flow_action_entry *act)
{
	u32 val = ntohl((__force __be32)act->mangle.val);

	/* Both ports are in the first word of the TCP and UDP headers */
	if (act->mangle.offset)
		return -EOPNOTSUPP;

	switch (ntohl((__force __be32)~act->mangle.mask)) {
	case 0xffff0000:
		spec->new_sport = val >> 16;
		return 0;
	case 0x0000ffff:
		spec->new_dport = val;
		return 0;
	}

	return -EOPNOTSUPP;
}

static bool grx500_spec_src_nat(const struct grx500_flow_spec *spec)
{
	return memcmp(&spec->new_src, &spec->key.src, sizeof(spec->new_src)) ||
	       spec->new_sport != spec->key.sport;
}

static bool grx500_spec_dst_nat(const struct grx500_flow_spec *spec)
{
	return memcmp(&spec->new_dst, &spec->key.dst, sizeof(spec->new_dst)) ||
	       spec->new_dport != spec->key.dport;
}

static int grx500_flow_parse_action(struct grx500_offload *off,
				    struct flow_cls_offload *f,
				    struct grx500_flow_spec *spec)
{
	struct flow_rule *rule = flow_cls_offload_flow_rule(f);
	struct net_device *out_dev = NULL;
	struct flow_action_entry *act;
	struct dsa_port *dp;
	int i, err;

	spec->new_src = spec->key.src;
	spec->new_dst = spec->key.dst;
	spec->new_sport = spec->key.sport;
	spec->new_dport = spec->key.dport;

	flow_action_for_each(i, act, &rule->action) {
		switch (act->id) {
		case FLOW_ACTION_MANGLE:
			switch (act->mangle.htype) {
			case FLOW_ACT_MANGLE_HDR_TYPE_ETH:
				err = grx500_flow_mangle_eth(spec, act);
				break;
			case FLOW_ACT_MANGLE_HDR_TYPE_IP4:
				err = grx500_flow_mangle_ipv4(spec, act);
				break;
			case FLOW_ACT_MANGLE_HDR_TYPE_IP6:
				err = grx500_flow_mangle_ipv6(spec, act);
				break;
			case FLOW_ACT_MANGLE_HDR_TYPE_TCP:
			case FLOW_ACT_MANGLE_HDR_TYPE_UDP:
				err = grx500_flow_mangle_ports(spec, act);
				break;
			default:
				err = -EOPNOTSUPP;
			}
			if (err)
				return err;
			break;
		case FLOW_ACTION_REDIRECT:
			out_dev = act->dev;
			break;
		case FLOW_ACTION_CSUM:
			/* The engine always updates the checksums */
			break;
		case FLOW_ACTION_VLAN_PUSH:
			/* The outer header comes first */
			if (!spec->up || spec->vlan || spec->pppoe ||
			    !act->vlan.vid ||
			    act->vlan.proto != htons(ETH_P_8021Q))
				return -EOPNOTSUPP;
			spec->vlan = act->vlan.vid;
			break;
		case FLOW_ACTION_VLAN_POP:
			if (spec->up || !spec->vlan)
				return -EOPNOTSUPP;
			break;
		case FLOW_ACTION_PPPOE_PUSH:
			if (!spec->up || spec->pppoe || !act->pppoe.sid)
				return -EOPNOTSUPP;
			spec->pppoe = act->pppoe.sid;
			break;
		default:
			return -EOPNOTSUPP;
		}
	}

	if (!out_dev ||
	    memchr_inv(spec->mac_mask, 0xff, sizeof(spec->mac_mask)))
		return -EOPNOTSUPP;

	if (!spec->up && grx500_is_ap(out_dev) &&
	    dev_net(out_dev) == &init_net) {
		spec->wifi = out_dev;
		netdev_hold(out_dev, &spec->wifi_tracker, GFP_KERNEL);
		spec->out = GRX500_CPU_PORT;
		/* Linux forwards the larger ones */
		spec->mtu = min_t(unsigned int, READ_ONCE(out_dev->mtu),
				  GRX500_ETH_FWD_MTU);
		goto check_nat;
	}

	/* Between the LAN ports and the WAN port only */
	dp = grx500_find_port(off, out_dev);
	if (!dp || !(spec->up ? grx500_is_wan(off, dp) :
				grx500_is_lan(off, dp)))
		return -EOPNOTSUPP;
	spec->out = dp->index;
	spec->mtu = READ_ONCE(out_dev->mtu);
	if (spec->pppoe)
		spec->mtu -= PPPOE_SES_HLEN;

check_nat:
	/* The engine modifies one side only */
	if (grx500_spec_src_nat(spec) && grx500_spec_dst_nat(spec))
		return -EOPNOTSUPP;

	return 0;
}

static void grx500_flow_unprogram(struct grx500_offload *off,
				  struct grx500_flow *flow)
{
	int i;

	if (flow->sess >= 0)
		grx500_sess_del(off, flow->sess);
	flow->sess = -1;

	grx500_router_mac_put(off, flow->router_mac_wan, flow->router_mac);
	flow->router_mac = -1;
	grx500_wifi_put(off, flow->wifi);
	flow->wifi = -1;
	grx500_encap_put(off, flow->encap);
	flow->encap = -1;
	grx500_pae_tbl_put(off, &off->mtu, flow->mtu);
	flow->mtu = -1;
	for (i = 0; i < ARRAY_SIZE(flow->mac); i++) {
		grx500_pae_tbl_put(off, &off->mac, flow->mac[i]);
		flow->mac[i] = -1;
	}
	for (i = 0; i < ARRAY_SIZE(flow->ip); i++) {
		grx500_ip_put(off, flow->ip[i]);
		flow->ip[i] = -1;
	}
}

/* "up" is the direction from the LAN to the WAN, which tells the encapsulation.
 * The caller cleans up after an error.
 */
static int grx500_flow_program(struct grx500_offload *off,
			       struct grx500_flow *flow,
			       const struct grx500_flow_spec *up)
{
	const struct grx500_flow_spec *spec = &flow->spec;
	const struct grx500_flow_key *fkey = &spec->key;
	u16 key[GRX500_TBL_WORDS] = {}, val[GRX500_TBL_WORDS] = {};
	bool src_nat = grx500_spec_src_nat(spec);
	bool dst_nat = grx500_spec_dst_nat(spec);
	unsigned int ext_id;

	flow->ip[0] = grx500_ip_get(off, &fkey->dst, fkey->ipv6);
	if (flow->ip[0] < 0)
		return flow->ip[0];
	flow->ip[1] = grx500_ip_get(off, &fkey->src, fkey->ipv6);
	if (flow->ip[1] < 0)
		return flow->ip[1];
	if (src_nat || dst_nat) {
		flow->ip[2] = grx500_ip_get(off, src_nat ? &spec->new_src :
							   &spec->new_dst,
					    fkey->ipv6);
		if (flow->ip[2] < 0)
			return flow->ip[2];
	}
	flow->mac[0] = grx500_pae_tbl_get(off, &off->mac, GRX500_PAE_SRC_MACS,
					  GRX500_PAE_MACS,
					  ether_addr_to_u64(spec->mac));
	if (flow->mac[0] < 0)
		return flow->mac[0];
	/* Entry 0 is not used */
	flow->mac[1] = grx500_pae_tbl_get(off, &off->mac, 1,
					  GRX500_PAE_SRC_MACS,
					  ether_addr_to_u64(spec->mac +
							    ETH_ALEN));
	if (flow->mac[1] < 0)
		return flow->mac[1];
	/* Packets have to be shorter than the value in the table */
	flow->mtu = grx500_pae_tbl_get(off, &off->mtu, 0, GRX500_PAE_MTUS,
				       spec->mtu + 1);
	if (flow->mtu < 0)
		return flow->mtu;
	if (up->vlan || up->pppoe) {
		flow->encap = grx500_encap_get(off, up->vlan, up->pppoe);
		if (flow->encap < 0)
			return flow->encap;
	}
	if (up->vlan)
		val[1] = FIELD_PREP(GRX500_SESS_VAL1_SUBIF_GROUP,
				    GRX500_ENCAP_GROUP(flow->encap));
	if (spec->wifi) {
		flow->wifi = grx500_wifi_get(off, spec->wifi);
		if (flow->wifi < 0)
			return flow->wifi;
		/* The flow ID selects the DMA channel, the class the device */
		val[8] = FIELD_PREP(GRX500_SESS_VAL8_FLOW_ID,
				    GRX500_FWD_FLOW_ID);
		val[9] = FIELD_PREP(GRX500_SESS_VAL9_CLASS, flow->wifi);
		val[12] |= GRX500_SESS_VAL12_CLASS;
	}
	if (up->pppoe) {
		val[6] = FIELD_PREP(GRX500_SESS_VAL6_PPPOE, flow->encap);
		val[12] |= GRX500_SESS_VAL12_PPPOE;
	}
	/* The packets from the LAN are not encapsulated yet */
	ext_id = grx500_ext_id(fkey->port, spec->up ? -1 : flow->encap,
			       fkey->udp);

	key[0] = flow->ip[0];
	key[1] = flow->ip[1];
	key[2] = fkey->dport;
	key[3] = fkey->sport;
	key[4] = FIELD_PREP(GRX500_SESS_KEY4_EXT_ID, ext_id);

	val[0] = BIT(spec->out);
	val[2] = GRX500_SESS_VAL2_NO_IP;
	if (src_nat || dst_nat) {
		val[2] = flow->ip[2];
		val[3] = src_nat ? spec->new_sport : spec->new_dport;
	}
	val[4] = FIELD_PREP(GRX500_SESS_VAL4_MTU, flow->mtu) |
		 FIELD_PREP(GRX500_SESS_VAL4_MAC_SA, flow->mac[1]);
	val[5] = flow->mac[0];
	val[7] = GRX500_SESS_VAL7_NO_RTP;
	val[12] |= FIELD_PREP(GRX500_SESS_VAL12_MODE,
			      src_nat || dst_nat ? GRX500_SESS_MODE_NAPT :
						   GRX500_SESS_MODE_ROUTE) |
		   GRX500_SESS_VAL12_TTL;
	if (src_nat || (spec->up && !dst_nat))
		val[12] |= GRX500_SESS_VAL12_SRC;

	flow->sess = grx500_sess_add(off, grx500_pae_hash(&fkey->src,
							  &fkey->dst,
							  fkey->sport,
							  fkey->dport, ext_id),
				     key, val);
	if (flow->sess < 0)
		return flow->sess;
	flow->count = 0;

	/* The source address of the frames the router sends on a port is the
	 * destination address of those it receives there, which belong to the
	 * other direction of the connection
	 */
	if (spec->wifi) {
		/* There is no session for the other direction, which would add
		 * the address of the router on the WAN port
		 */
		flow->router_mac_wan = true;
		flow->router_mac = grx500_router_mac_get(off, true,
							 GRX500_WAN_PORT,
							 up->mac + ETH_ALEN,
							 flow->encap);
	} else {
		flow->router_mac_wan = spec->up;
		flow->router_mac = grx500_router_mac_get(off, spec->up,
							 spec->out,
							 spec->mac + ETH_ALEN,
							 spec->up ? flow->encap :
								    -1);
	}

	return min(flow->router_mac, 0);
}

/* The key of the packets in the other direction */
static void grx500_reply_key(const struct grx500_flow_spec *spec,
			     struct grx500_flow_key *key)
{
	memset(key, 0, sizeof(*key));
	key->src = spec->new_dst;
	key->dst = spec->new_src;
	key->sport = spec->new_dport;
	key->dport = spec->new_sport;
	key->port = spec->out;
	key->ipv6 = spec->key.ipv6;
	key->udp = spec->key.udp;
}

static bool grx500_is_reply(const struct grx500_flow *a,
			    const struct grx500_flow *b)
{
	struct grx500_flow_key key;

	grx500_reply_key(&a->spec, &key);
	if (memcmp(&key, &b->spec.key, grx500_flow_key_params.key_len))
		return false;
	grx500_reply_key(&b->spec, &key);

	return !memcmp(&key, &a->spec.key, grx500_flow_key_params.key_len);
}

/* Both directions or none */
static int grx500_flow_pair(struct grx500_offload *off,
			    struct grx500_flow *flow)
{
	const struct grx500_flow_spec *up;
	struct grx500_flow_key key;
	struct grx500_flow *reply;
	int err;

	grx500_reply_key(&flow->spec, &key);
	reply = rhashtable_lookup_fast(&off->flow_keys, &key,
				       grx500_flow_key_params);
	if (!reply)
		return 0;
	if (reply->reply || !grx500_is_reply(flow, reply) ||
	    reply->spec.vlan != flow->spec.vlan)
		return -EOPNOTSUPP;
	/* Netfilter tries again every second as long as there are packets */
	if (off->num_sess + 2 > GRX500_PAE_SESSIONS)
		return -ENOSPC;

	up = flow->spec.up ? &flow->spec : &reply->spec;
	/* Only the packets from the WAN pass the routing engine on their way to
	 * a Wi-Fi device. The CPU port removes no VLAN tag.
	 */
	if (up->wifi && up->vlan)
		return -EOPNOTSUPP;
	err = 0;
	if (!flow->spec.wifi || !flow->spec.up)
		err = grx500_flow_program(off, flow, up);
	if (!err && (!reply->spec.wifi || !reply->spec.up))
		err = grx500_flow_program(off, reply, up);
	if (err) {
		grx500_flow_unprogram(off, flow);
		grx500_flow_unprogram(off, reply);
		return err;
	}
	flow->reply = reply;
	reply->reply = flow;

	return 0;
}

static void grx500_flow_free(struct grx500_flow *flow)
{
	netdev_put(flow->spec.wifi, &flow->spec.wifi_tracker);
	kfree(flow);
}

static void grx500_flow_remove(struct grx500_offload *off,
			       struct grx500_flow *flow)
{
	if (flow->reply) {
		grx500_flow_unprogram(off, flow->reply);
		flow->reply->reply = NULL;
	}
	grx500_flow_unprogram(off, flow);
	rhashtable_remove_fast(&off->flow_keys, &flow->key_node,
			       grx500_flow_key_params);
	rhashtable_remove_fast(&off->flows, &flow->node, grx500_flow_params);
	list_del(&flow->list);
	grx500_flow_free(flow);
}

static int grx500_flow_replace(struct grx500_block *block,
			       struct flow_cls_offload *f)
{
	struct grx500_offload *off = block->off;
	struct grx500_flow *flow;
	int err;

	flow = kzalloc(sizeof(*flow), GFP_KERNEL);
	if (!flow)
		return -ENOMEM;
	flow->cookie = f->cookie;
	flow->last_used = jiffies;
	flow->sess = -1;
	memset(flow->ip, 0xff, sizeof(flow->ip));
	memset(flow->mac, 0xff, sizeof(flow->mac));
	flow->mtu = -1;
	flow->encap = -1;
	flow->router_mac = -1;
	flow->wifi = -1;

	err = grx500_flow_parse_match(off, f, &flow->spec);
	if (err)
		goto err_free;
	err = grx500_flow_parse_action(off, f, &flow->spec);
	if (err)
		goto err_free;

	err = rhashtable_lookup_insert_fast(&off->flows, &flow->node,
					    grx500_flow_params);
	if (err)
		goto err_free;
	err = rhashtable_lookup_insert_fast(&off->flow_keys, &flow->key_node,
					    grx500_flow_key_params);
	if (err) {
		rhashtable_remove_fast(&off->flows, &flow->node,
				       grx500_flow_params);
		goto err_free;
	}
	list_add_tail(&flow->list, &block->flows);

	/* The software handles the packets until there is the other direction */
	err = grx500_flow_pair(off, flow);
	if (err)
		grx500_flow_remove(off, flow);

	return err;

err_free:
	grx500_flow_free(flow);
	return err;
}

static int grx500_flow_stats(struct grx500_offload *off,
			     struct grx500_flow *flow,
			     struct flow_cls_offload *f)
{
	u16 key[GRX500_TBL_WORDS], val[GRX500_TBL_WORDS];
	u32 count = flow->count;
	int err;

	if (flow->sess >= 0) {
		err = grx500_pae_read(off->wan, GRX500_PAE_SESSION, flow->sess,
				      key, val);
		if (err)
			return err;
		count = (u32)val[11] << 16 | val[10];
	}

	if (count != flow->count)
		flow->last_used = jiffies;
	flow_stats_update(&f->stats, 0, count - flow->count, 0,
			  flow->last_used, FLOW_ACTION_HW_STATS_DELAYED);
	flow->count = count;

	return 0;
}

static int grx500_flow_cb(enum tc_setup_type type, void *type_data,
			  void *cb_priv)
{
	struct grx500_block *block = cb_priv;
	struct grx500_offload *off = block->off;
	struct flow_cls_offload *f = type_data;
	struct grx500_flow *flow;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	guard(mutex)(&grx500_offload_lock);

	if (!off->running)
		return -EOPNOTSUPP;

	if (f->command == FLOW_CLS_REPLACE)
		return grx500_flow_replace(block, f);

	flow = rhashtable_lookup_fast(&off->flows, &f->cookie,
				      grx500_flow_params);
	if (!flow)
		return -ENOENT;

	switch (f->command) {
	case FLOW_CLS_DESTROY:
		grx500_flow_remove(off, flow);
		return 0;
	case FLOW_CLS_STATS:
		return grx500_flow_stats(off, flow, f);
	default:
		return -EOPNOTSUPP;
	}
}

/* The DMA channel of the frames to a port, for a range of classes and for one
 * upper part of the flow ID or (-1) all of them
 */
static int grx500_eg_chan_set_flow(struct gswip_priv *priv, int port,
				   int tc_first, int tc_last, int flow_msb,
				   int chan)
{
	const u16 val[5] = { 0, chan, GRX500_PMAC_EG_PMAC };
	int tc, flow, err;

	for (tc = tc_first; tc <= tc_last; tc++) {
		for (flow = 0; flow < GRX500_NUM_FLOW_MSB; flow++) {
			if (flow_msb >= 0 && flow != flow_msb)
				continue;
			err = grx500_pmac_tbl_write(priv, GRX500_PMAC_TBL_EGCFG,
						    GRX500_PMAC_EG_ADDR(port,
									tc,
									flow),
						    val);
			if (err)
				return err;
		}
	}

	return 0;
}

static int grx500_eg_chan_set(struct gswip_priv *priv, int port, int tc_first,
			      int tc_last, int chan)
{
	return grx500_eg_chan_set_flow(priv, port, tc_first, tc_last, -1,
				       chan);
}

static void grx500_link_stop(struct grx500_offload *off, int port)
{
	struct gswip3_tagger_data *data = off->wan->ds->tagger_data;
	struct regmap *map = off->wan->gswip;

	RCU_INIT_POINTER(data->remote_user[port], NULL);

	grx500_accel_rules_write(off, grx500_ext_id(port, -1, false), port, -1,
				 -1, false);
	grx500_eg_chan_set(off->lan, GRX500_CPU_PORT, GRX500_LINK_CLASS(port),
			   GRX500_LINK_CLASS(port), 0);
	regmap_clear_bits(map, GSWIP_SDMA_PCTRLp(port), GSWIP_SDMA_PCTRL_EN);
	regmap_clear_bits(map, GSWIP_FDMA_PCTRLp(port), GSWIP_FDMA_PCTRL_EN);
	/* Let the frames in the queues leave the links */
	usleep_range(1000, 2000);

	if (off->up[port])
		grx500_eth_link_destroy(off->up[port]);
	if (off->down[port])
		grx500_eth_link_destroy(off->down[port]);
	off->up[port] = NULL;
	off->down[port] = NULL;
}

static int grx500_link_start(struct grx500_offload *off, struct dsa_port *lan)
{
	struct dsa_port *wan = dsa_to_port(off->wan->ds, GRX500_WAN_PORT);
	struct gswip3_tagger_data *data = off->wan->ds->tagger_data;
	struct net_device *lan_conduit = dsa_port_to_conduit(lan);
	struct net_device *wan_conduit = dsa_port_to_conduit(wan);
	struct regmap *map = off->wan->gswip;
	struct grx500_eth_link *link;
	int port = lan->index;
	const u16 to_wan[5] = {
		0, port << 12, 0, 0, GRX500_PMAC_IG_ALL_DEF
	};
	const u16 to_lan[5] = {
		0, GRX500_PMAC_IG_HDR_PMAP_EN, 0, BIT(port),
		GRX500_PMAC_IG_ALL_DEF
	};
	int err;

	/* The frames enter GSWIP-R on this port, and GSWIP-L like frames of
	 * the CPU for one port
	 */
	err = grx500_pmac_tbl_write(off->wan, GRX500_PMAC_TBL_IGCFG, port,
				    to_wan);
	if (err)
		return err;
	err = grx500_pmac_tbl_write(off->lan, GRX500_PMAC_TBL_IGCFG, port,
				    to_lan);
	if (err)
		return err;

	link = grx500_eth_link_create(lan_conduit, wan_conduit, port);
	if (IS_ERR(link))
		return PTR_ERR(link);
	off->up[port] = link;
	link = grx500_eth_link_create(wan_conduit, lan_conduit, port);
	if (IS_ERR(link))
		return PTR_ERR(link);
	off->down[port] = link;

	/* Do not learn addresses. GSWIP-R must not bridge frames of the WAN
	 * port to the LAN, only a session may send a frame there.
	 */
	regmap_set_bits(map, GSWIP_PCE_PCTRL_3p(port), GSWIP_PCE_PCTRL_3_LNDIS);
	regmap_set_bits(map, GSWIP_PCE_PCTRL_0p(port),
			GSWIP_PCE_PCTRL_0_PSTATE_FORWARDING);
	/* Frames without a session may only go to the CPU, whatever addresses
	 * the WAN port has learned: use the VLAN and FID the port has as a
	 * standalone port.
	 */
	regmap_write(map, GSWIP_PCE_DEFPVID(port), port + 1);
	regmap_write(map, GSWIP_BM_PCFGp(port), GSWIP_BM_PCFG_CNTEN);
	/* Uploads can have a priority on the WAN port */
	regmap_update_bits(map, GSWIP_PCE_PCTRL_2p(port),
			   GSWIP_PCE_PCTRL_2_DSCP,
			   FIELD_PREP(GSWIP_PCE_PCTRL_2_DSCP,
				      GSWIP_PCE_PCTRL_2_DSCP_FIRST));
	err = grx500_eg_chan_set(off->wan, port, 0, GRX500_NUM_TC - 1, port);
	if (err)
		return err;
	regmap_set_bits(map, GSWIP_FDMA_PCTRLp(port), GSWIP_FDMA_PCTRL_EN);
	regmap_set_bits(map, GSWIP_SDMA_PCTRLp(port), GSWIP_SDMA_PCTRL_EN);

	err = grx500_accel_rules_write(off, grx500_ext_id(port, -1, false), port,
				       -1, -1, true);
	if (err)
		return err;

	rcu_assign_pointer(data->remote_user[port], lan->user);

	return grx500_eg_chan_set(off->lan, GRX500_CPU_PORT,
				  GRX500_LINK_CLASS(port),
				  GRX500_LINK_CLASS(port), port);
}

static void grx500_pae_tbl_free(struct grx500_pae_tbl *tbl)
{
	kvfree(tbl->ref);
	kvfree(tbl->key);
	tbl->ref = NULL;
	tbl->key = NULL;
}

static void grx500_offload_flow_free(void *ptr, void *arg)
{
	struct grx500_flow *flow = ptr;

	list_del(&flow->list);
	grx500_flow_unprogram(arg, flow);
	grx500_flow_free(flow);
}

/* The WAN port adds the VLAN tag of the encapsulation of a session. The links
 * remove it. The CPU port sends all frames as they are.
 */
static int grx500_eg_vlan_init(struct grx500_offload *off)
{
	const u16 remove[GRX500_TBL_WORDS] = {
		GRX500_EG_VLAN_VAL0_EN, GRX500_EG_VLAN_VAL1_REMOVE
	};
	const u16 keep[GRX500_TBL_WORDS] = { GRX500_EG_VLAN_VAL0_EN };
	int i, err;

	for (i = 0; i < GRX500_EG_VLAN_GROUPS; i++) {
		bool encap = i >= GRX500_ENCAP_GROUP(0) &&
			     i < GRX500_ENCAP_GROUP(GRX500_ENCAPS);

		err = grx500_pce_write(off->wan, GRX500_PCE_EG_VLAN,
				       GRX500_EG_VLAN_WAN + i, NULL, NULL,
				       false);
		err = err ?: grx500_pce_write(off->wan, GRX500_PCE_EG_VLAN,
					      GRX500_EG_VLAN_LINK + i, NULL,
					      encap ? remove : NULL, false);
		err = err ?: grx500_pce_write(off->wan, GRX500_PCE_EG_VLAN,
					      GRX500_EG_VLAN_CPU + i, NULL,
					      keep, false);
		err = err ?: grx500_pce_write(off->wan, GRX500_PCE_EG_VLAN,
					      GRX500_EG_VLAN_NONE + i, NULL,
					      NULL, false);
		if (err)
			return err;
	}

	for (i = 1; i < GRX500_LAN_PORTS; i++)
		regmap_write(off->wan->gswip, GRX500_EVLANCFG(i),
			     GRX500_EVLANCFG_SUBIF | GRX500_EG_VLAN_LINK);
	regmap_write(off->wan->gswip, GRX500_EVLANCFG(GRX500_WAN_PORT),
		     GRX500_EVLANCFG_SUBIF | GRX500_EG_VLAN_WAN);
	regmap_write(off->wan->gswip, GRX500_EVLANCFG(GRX500_CPU_PORT),
		     GRX500_EVLANCFG_SUBIF | GRX500_EG_VLAN_NONE);

	return 0;
}

/* The switch cannot remove the VLAN tag of a frame from a transparent port. For
 * the offload, the WAN port is not transparent. The CPU port keeps the tags, so
 * that nothing changes for the software. With VLAN filtering, the VLAN tables
 * decide, and the WAN port is not transparent anyway.
 */
static void grx500_wan_process_tags(struct grx500_offload *off, bool enable)
{
	struct regmap *map = off->wan->gswip;

	if (off->vlan_filtering)
		return;

	if (enable) {
		regmap_write(map, GRX500_EVLANCFG(GRX500_CPU_PORT),
			     GRX500_EVLANCFG_SUBIF | GRX500_EG_VLAN_CPU);
		regmap_clear_bits(map, GSWIP_PCE_PCTRL_0p(GRX500_WAN_PORT),
				  GSWIP_PCE_PCTRL_0_TVM);
	} else {
		regmap_set_bits(map, GSWIP_PCE_PCTRL_0p(GRX500_WAN_PORT),
				GSWIP_PCE_PCTRL_0_TVM);
		regmap_write(map, GRX500_EVLANCFG(GRX500_CPU_PORT),
			     GRX500_EVLANCFG_SUBIF | GRX500_EG_VLAN_NONE);
	}
}

static void grx500_offload_stop(struct grx500_offload *off)
{
	int i;

	if (!off->running)
		return;
	off->running = false;

	/* Back to the software path before the sessions go away */
	grx500_eg_chan_set_flow(off->wan, GRX500_CPU_PORT, 0,
				GRX500_NUM_TC - 1, GRX500_FWD_FLOW_MSB, 0);
	for (i = 0; i < GRX500_NUM_ROUTER_MACS; i++) {
		if (off->lan_mac[i].ref)
			grx500_router_mac_write(off, false,
						off->lan_mac[i].port, i, -1,
						false);
		if (off->wan_mac[i].ref)
			grx500_router_mac_write(off, true,
						off->wan_mac[i].port, i,
						off->wan_mac[i].encap, false);
	}
	for (i = 1; i < GRX500_LAN_PORTS; i++)
		if (off->up[i])
			grx500_link_stop(off, i);
	synchronize_net();
	grx500_wan_process_tags(off, false);

	for_each_set_bit(i, off->sess_used, GRX500_PAE_SESSIONS)
		grx500_sess_clear(off, i);
	rhashtable_destroy(&off->flow_keys);
	rhashtable_free_and_destroy(&off->flows, grx500_offload_flow_free, off);

	kvfree(off->sess);
	off->sess = NULL;
	kvfree(off->ip.ref);
	kvfree(off->ip.word);
	off->ip.ref = NULL;
	off->ip.word = NULL;
	grx500_pae_tbl_free(&off->mac);
	grx500_pae_tbl_free(&off->mtu);
}

static int grx500_pae_tbl_alloc(struct grx500_pae_tbl *tbl)
{
	tbl->ref = kvcalloc(tbl->size, sizeof(*tbl->ref), GFP_KERNEL);
	tbl->key = kvcalloc(tbl->size, sizeof(*tbl->key), GFP_KERNEL);

	return tbl->ref && tbl->key ? 0 : -ENOMEM;
}

static int grx500_offload_start(struct grx500_offload *off)
{
	struct dsa_port *dp;
	int err, i;

	err = rhashtable_init(&off->flows, &grx500_flow_params);
	if (err)
		return err;
	err = rhashtable_init(&off->flow_keys, &grx500_flow_key_params);
	if (err) {
		rhashtable_destroy(&off->flows);
		return err;
	}

	memset(off->lan_mac, 0, sizeof(off->lan_mac));
	memset(off->wan_mac, 0, sizeof(off->wan_mac));
	memset(off->encap, 0, sizeof(off->encap));
	bitmap_zero(off->sess_used, GRX500_PAE_SESSIONS);
	off->num_sess = 0;
	/* From here on, grx500_offload_stop() cleans up */
	off->running = true;

	off->sess = kvcalloc(GRX500_PAE_SESSIONS, sizeof(*off->sess),
			     GFP_KERNEL);
	off->ip.ref = kvcalloc(GRX500_PAE_IPS, sizeof(*off->ip.ref), GFP_KERNEL);
	off->ip.word = kvcalloc(GRX500_PAE_IPS, sizeof(*off->ip.word),
				GFP_KERNEL);
	bitmap_zero(off->ip.ipv6, GRX500_PAE_IPS / 4);
	err = off->sess && off->ip.ref && off->ip.word ? 0 : -ENOMEM;
	err = err ?: grx500_pae_tbl_alloc(&off->mac);
	err = err ?: grx500_pae_tbl_alloc(&off->mtu);
	if (err)
		goto err_stop;

	/* GSWIP-L drops frames which are too short after the routing engine has
	 * removed the PPPoE header
	 */
	regmap_set_bits(off->wan->gswip, GRX500_PMAC_CTRL_0,
			GRX500_PMAC_CTRL_0_PADEN);

	/* A reset of the switch does not clear the sessions */
	for (i = 0; i < GRX500_PAE_SESSIONS && !err; i++)
		err = grx500_sess_clear(off, i);
	err = err ?: grx500_parser_flags_write(off->wan, GRX500_WAN_FLAGS_TCP,
					       GRX500_FLAG_TCP, 0,
					       GRX500_FLAG_IPV6 |
					       GRX500_FLAG_TCP_ACK |
					       GRX500_FLAG_NO_LRO);
	err = err ?: grx500_parser_flags_write(off->wan, GRX500_WAN_FLAGS_UDP,
					       GRX500_FLAG_UDP, 0,
					       GRX500_FLAG_IPV6 |
					       GRX500_FLAG_NO_LRO);
	err = err ?: grx500_parser_flags_write(off->wan, GRX500_WAN_FLAGS_PLAIN,
					       0, 0, GRX500_FLAG_IPV4 |
					       GRX500_FLAG_END);
	err = err ?: grx500_parser_flags_write(off->wan,
					       GRX500_WAN_FLAGS_PLAIN_LINK,
					       GRX500_FLAG_SPECIAL_TAG, 0,
					       GRX500_FLAG_IPV4 |
					       GRX500_FLAG_END);
	err = err ?: grx500_parser_flags_write(off->wan, GRX500_WAN_FLAGS_PPPOE,
					       GRX500_FLAG_PPPOE, 0,
					       GRX500_FLAG_IPV4 |
					       GRX500_FLAG_END);
	err = err ?: grx500_parser_flags_write(off->wan, GRX500_WAN_FLAGS_VLAN,
					       GRX500_FLAG_VLAN, 0,
					       GRX500_FLAG_IPV4 |
					       GRX500_FLAG_END);
	err = err ?: grx500_parser_flags_write(off->wan,
					       GRX500_WAN_FLAGS_VLAN_PPPOE,
					       GRX500_FLAG_VLAN |
					       GRX500_FLAG_PPPOE, 0,
					       GRX500_FLAG_IPV4 |
					       GRX500_FLAG_END);
	err = err ?: grx500_eg_vlan_init(off);
	/* GSWIP-R decides about the frames on the links */
	err = err ?: grx500_parser_flags_write(off->lan, 0, 0,
					       GRX500_FLAG_TCP |
					       GRX500_FLAG_UDP, 0xffff);
	if (err)
		goto err_stop;

	dsa_switch_for_each_user_port(dp, off->lan->ds) {
		err = grx500_link_start(off, dp);
		if (err)
			goto err_stop;
	}
	grx500_wan_process_tags(off, true);

	/* The frames of the sessions to Wi-Fi devices */
	err = grx500_eg_chan_set_flow(off->wan, GRX500_CPU_PORT, 0,
				      GRX500_NUM_TC - 1, GRX500_FWD_FLOW_MSB,
				      GRX500_ETH_FWD_CHAN);
	if (err)
		goto err_stop;

	return 0;

err_stop:
	dev_err(off->wan->dev, "failed to start the flow offload: %d\n", err);
	grx500_offload_stop(off);
	return err;
}

/* Netfilter unbinds a flow table before it deletes the flows, and does not
 * report them as deleted then.
 */
static void grx500_block_cb_release(void *cb_priv)
{
	struct grx500_block *block = cb_priv;
	struct grx500_offload *off = block->off;
	struct grx500_flow *flow, *tmp;

	guard(mutex)(&grx500_offload_lock);

	if (off->running)
		list_for_each_entry_safe(flow, tmp, &block->flows, list)
			grx500_flow_remove(off, flow);
	kfree(block);

	if (!--off->num_blocks)
		grx500_offload_stop(off);
}

static int grx500_setup_ft_block(struct grx500_offload *off,
				 struct flow_block_offload *f)
{
	struct flow_block_cb *block_cb;
	struct grx500_block *block;
	int err;

	if (f->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;
	/* The rules name the ports by their index in this namespace */
	if (!net_eq(f->net, &init_net))
		return -EOPNOTSUPP;

	f->driver_block_list = &grx500_block_cb_list;

	switch (f->command) {
	case FLOW_BLOCK_BIND:
		/* All ports of a flow table share one callback */
		block_cb = flow_block_cb_lookup(f->block, grx500_flow_cb, off);
		if (block_cb) {
			flow_block_cb_incref(block_cb);
			return 0;
		}

		block = kzalloc(sizeof(*block), GFP_KERNEL);
		if (!block)
			return -ENOMEM;
		block->off = off;
		INIT_LIST_HEAD(&block->flows);

		block_cb = flow_block_cb_alloc(grx500_flow_cb, off, block,
					       grx500_block_cb_release);
		if (IS_ERR(block_cb)) {
			kfree(block);
			return PTR_ERR(block_cb);
		}

		scoped_guard(mutex, &grx500_offload_lock) {
			err = 0;
			if (!off->lan || !off->wan)
				err = -EOPNOTSUPP;
			else if (!off->running)
				err = grx500_offload_start(off);
			off->num_blocks++;
		}
		if (err) {
			flow_block_cb_free(block_cb);
			return err;
		}

		flow_block_cb_incref(block_cb);
		flow_block_cb_add(block_cb, f);
		list_add_tail(&block_cb->driver_list, &grx500_block_cb_list);
		return 0;
	case FLOW_BLOCK_UNBIND:
		block_cb = flow_block_cb_lookup(f->block, grx500_flow_cb, off);
		if (!block_cb)
			return -ENOENT;

		if (!flow_block_cb_decref(block_cb)) {
			flow_block_cb_remove(block_cb, f);
			list_del(&block_cb->driver_list);
		}
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

int grx500_setup_ft(void *type_data)
{
	return grx500_setup_ft_block(&grx500_offload, type_data);
}

/* Called after the common code has changed the mode of the port */
void grx500_port_vlan_filtering(struct dsa_switch *ds, int port,
				bool vlan_filtering)
{
	struct grx500_offload *off = &grx500_offload;
	struct gswip_priv *priv = ds->priv;
	bool running;

	guard(mutex)(&grx500_offload_lock);

	if (priv != off->wan || port != GRX500_WAN_PORT)
		return;

	/* Without the connections, which may be in a VLAN */
	running = off->running;
	grx500_offload_stop(off);
	off->vlan_filtering = vlan_filtering;
	regmap_update_bits(priv->gswip, GSWIP_PCE_PCTRL_0p(port),
			   GSWIP_PCE_PCTRL_0_TVM,
			   vlan_filtering ? 0 : GSWIP_PCE_PCTRL_0_TVM);
	if (running)
		grx500_offload_start(off);
}

void grx500_offload_add_switch(struct gswip_priv *priv, bool wan)
{
	guard(mutex)(&grx500_offload_lock);

	if (wan)
		grx500_offload.wan = priv;
	else
		grx500_offload.lan = priv;
}

void grx500_offload_remove_switch(struct gswip_priv *priv)
{
	guard(mutex)(&grx500_offload_lock);

	if (priv != grx500_offload.wan && priv != grx500_offload.lan)
		return;

	grx500_offload_stop(&grx500_offload);
	if (priv == grx500_offload.wan) {
		grx500_offload.wan = NULL;
		grx500_offload.vlan_filtering = false;
	} else {
		grx500_offload.lan = NULL;
	}
}
