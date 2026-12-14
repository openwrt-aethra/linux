/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __LANTIQ_GSWIP_GRX500_H
#define __LANTIQ_GSWIP_GRX500_H

#include <linux/bits.h>
#include <linux/netdevice.h>

struct dsa_switch;
struct gswip_priv;

#define GRX500_CPU_PORT			0
#define GRX500_WAN_PORT			15

/* VLANs and PPPoE sessions on the WAN port the routing engine can use. The
 * tables for PPPoE have 16 entries, but there are only 15 groups of sub-interface
 * IDs before the one of the frames from the CPU.
 */
#define GRX500_ENCAPS			15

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
#define   GRX500_PMAC_TBL_IGCFG		1
#define   GRX500_PMAC_TBL_EGCFG		2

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
/* Port map enable, in VAL1 */
#define GRX500_PMAC_IG_HDR_PMAP_EN	BIT(7)
#define GRX500_PMAC_DMA_CHANNELS	16

/* PMAC egress configuration table, addressed by destination port, traffic
 * class and the flow ID MSBs (when PMAC_CTRL_4.FLAGEN is clear).
 */
#define GRX500_PMAC_EG_ADDR(port, tc, flow)	((port) | (tc) << 4 | (flow) << 8)
#define GRX500_PMAC_EG_PMAC		BIT(0)
#define GRX500_NUM_TC			16
#define GRX500_NUM_FLOW_MSB		4

int grx500_pmac_tbl_write(struct gswip_priv *priv, unsigned int table,
			  unsigned int addr, const u16 *val);

int grx500_port_setup_tc(struct dsa_switch *ds, int port,
			 enum tc_setup_type type, void *type_data);
void grx500_port_vlan_filtering(struct dsa_switch *ds, int port,
				bool vlan_filtering);
void grx500_offload_add_switch(struct gswip_priv *priv, bool wan);
void grx500_offload_remove_switch(struct gswip_priv *priv);

#endif /* __LANTIQ_GSWIP_GRX500_H */
