/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __LANTIQ_GSWIP_GRX500_H
#define __LANTIQ_GSWIP_GRX500_H

#include <linux/bits.h>
#include <linux/netdevice.h>

struct dsa_switch;
struct gswip_priv;

#define GRX500_CPU_PORT			0
#define GRX500_WAN_PORT			15
/* Traffic classes on the WAN port, each with an egress queue. After reset, the
 * port only has the last two queues. The others belong to port 14, which does
 * not exist.
 */
enum grx500_wan_class {
	GRX500_WAN_BEST_EFFORT,
	GRX500_WAN_CPU,			/* all frames of the CPU */
	GRX500_WAN_BACKGROUND,
	GRX500_WAN_PRIORITY,
	GRX500_WAN_CLASSES
};

#define GRX500_WAN_QUEUE(class)		(28 + ((class) ^ 2))

/* VLANs and PPPoE sessions on the WAN port the routing engine can use. The
 * tables for PPPoE have 16 entries, but there are only 15 groups of sub-interface
 * IDs before the one of the frames from the CPU.
 */
#define GRX500_ENCAPS			15

/* Egress queues. After reset, they are divided evenly among the 8 ports of
 * GSWIP-L or the 16 ports of GSWIP-R.
 */
#define GRX500_NUM_QUEUES		32

/* Rate shaper of an egress queue */
#define GRX500_PQM_RS(queue)		(0x101 + (queue) * 2)
#define  GRX500_PQM_RS_EN1		BIT(7)
#define  GRX500_PQM_RS_RS1		GENMASK(3, 0)

/* Rate shapers. They add 8, 32, 64 or 96 bytes of credit (IBS 0 to 3) every
 * (MANT + 1) * 2^EXP * 40 ns, up to CBS * 64 bytes.
 */
#define GRX500_RS_CTRL(n)		(0x140 + (n) * 5)
#define  GRX500_RS_CTRL_EN		BIT(0)
#define GRX500_RS_CBS(n)		(0x141 + (n) * 5)
#define  GRX500_RS_CBS_MAX		GENMASK(9, 0)
#define  GRX500_RS_CBS_UNIT		64
#define GRX500_RS_IBS(n)		(0x142 + (n) * 5)
#define GRX500_RS_CIR_EXP(n)		(0x143 + (n) * 5)
#define  GRX500_RS_CIR_EXP_MAX		15
#define GRX500_RS_CIR_MANT(n)		(0x144 + (n) * 5)
#define  GRX500_RS_CIR_MANT_MAX		GENMASK(9, 0)
#define GRX500_RS_TICK_HZ		25000000U

/* PMAC registers, in the switch register range */
#define GRX500_PMAC_CTRL_0		0xd03
#define  GRX500_PMAC_CTRL_0_PADEN	BIT(8)
#define GRX500_PMAC_CTRL_4		0xd07
#define  GRX500_PMAC_CTRL_4_FLAGEN	BIT(0)
#define GRX500_PMAC_TBL_VAL(n)		(0xd44 - (n))
#define GRX500_PMAC_TBL_ADDR		0xd45
#define GRX500_PMAC_TBL_CTRL		0xd46
#define  GRX500_PMAC_TBL_CTRL_BAS	BIT(15)
#define  GRX500_PMAC_TBL_CTRL_OPMOD_WR	BIT(5)
#define  GRX500_PMAC_TBL_CTRL_ADDR	GENMASK(2, 0)
#define   GRX500_PMAC_TBL_BPMAP		0
#define   GRX500_PMAC_TBL_IGCFG		1
#define   GRX500_PMAC_TBL_EGCFG		2

/* PMAC backpressure table, one entry per DMA TX channel: the channel waits while
 * one of these ingress ports (VAL0) or egress queues (VAL1, VAL2) is congested.
 */

/* PMAC ingress configuration table, one entry per DMA TX channel. VAL0..3
 * hold a default PMAC header, VAL4 selects which fields are taken from the
 * default header instead of the header of the frame.
 */
#define GRX500_PMAC_IG_PRESENT		BIT(0)
#define GRX500_PMAC_IG_DEF_SPPID	BIT(1)
#define GRX500_PMAC_IG_DEF_SUBIF	BIT(2)
#define GRX500_PMAC_IG_DEF_CLASS_EN	BIT(3)
#define GRX500_PMAC_IG_DEF_PMAP_EN	BIT(4)
#define GRX500_PMAC_IG_DEF_CLASS	BIT(5)
#define GRX500_PMAC_IG_DEF_PMAP		BIT(6)
#define GRX500_PMAC_IG_ERR_DISC		BIT(7)
#define GRX500_PMAC_IG_ALL_DEF		GENMASK(7, 0)
/* Frames from the CPU: all but the port map */
#define GRX500_PMAC_IG_CPU		(GRX500_PMAC_IG_PRESENT | \
					 GRX500_PMAC_IG_DEF_SPPID | \
					 GRX500_PMAC_IG_DEF_SUBIF | \
					 GRX500_PMAC_IG_DEF_CLASS_EN | \
					 GRX500_PMAC_IG_DEF_CLASS | \
					 GRX500_PMAC_IG_ERR_DISC)
/* Traffic class and port map enable, in VAL1 */
#define GRX500_PMAC_IG_HDR_CLASS	GENMASK(11, 8)
#define GRX500_PMAC_IG_HDR_PMAP_EN	BIT(7)
#define GRX500_PMAC_IG_HDR_CLASS_EN	BIT(4)
#define GRX500_PMAC_DMA_CHANNELS	16
#define GRX500_PMAC_CPU_CHANNEL		0

/* PMAC egress configuration table, addressed by destination port, traffic
 * class and the flow ID MSBs (when PMAC_CTRL_4.FLAGEN is clear).
 */
#define GRX500_PMAC_EG_ADDR(port, tc, flow)	((port) | (tc) << 4 | (flow) << 8)
#define GRX500_PMAC_EG_PMAC		BIT(0)
#define GRX500_NUM_TC			16
#define GRX500_NUM_FLOW_MSB		4

int grx500_pmac_tbl_write(struct gswip_priv *priv, unsigned int table,
			  unsigned int addr, const u16 *val);

int grx500_setup_ft(void *type_data);
int grx500_wan_queues_setup(struct gswip_priv *priv);
void grx500_port_vlan_filtering(struct dsa_switch *ds, int port,
				bool vlan_filtering);
void grx500_offload_add_switch(struct gswip_priv *priv, bool wan);
void grx500_offload_remove_switch(struct gswip_priv *priv);

#endif /* __LANTIQ_GSWIP_GRX500_H */
