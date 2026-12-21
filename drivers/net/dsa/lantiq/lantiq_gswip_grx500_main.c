// SPDX-License-Identifier: GPL-2.0
/*
 * Intel GRX350/GRX550 (GRX500 family) GSWIP switch driver
 *
 * The GRX500 SoCs contain two GSWIP 3.0 switches, each connected to the SoC
 * through the PMAC on its port 0. GSWIP-L connects the internal Gigabit PHYs
 * of the LAN ports and an xMII port. GSWIP-R, the switch of the packet
 * acceleration engine, serves the WAN port, logical port 15, whose PHY is on
 * the MDIO bus of GSWIP-R but gets its firmware through GSWIP-L.
 */

#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/firmware.h>
#include <linux/log2.h>
#include <linux/math64.h>
#include <linux/mfd/syscon.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_net.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/regmap.h>
#include <linux/reset.h>

#include <net/dsa.h>
#include <net/pkt_cls.h>

#include "lantiq_gswip.h"
#include "lantiq_gswip3_pce.h"
#include "lantiq_gswip_grx500.h"

/* FDMA parser result insertion, in the switch register range */
#define GRX500_FDMA_PASR		0xa47
#define  GRX500_FDMA_PASR_CPU		GENMASK(1, 0)

/* Top level registers: MDIO master, xMII and GPHY configuration */
#define GRX500_TOP_MDC_CFG1		0x08
#define  GRX500_TOP_MDC_CFG1_MCEN	BIT(8)
#define GRX500_TOP_MII_CFG1		0x09
#define GRX500_TOP_MII_PCDU1		0x0a
#define GRX500_TOP_GPHY_REGS(n)		(0x88 + 4 * ((n) - 2))
#define  GRX500_TOP_GPHY_CFG		0
#define   GRX500_TOP_GPHY_CFG_DEFAULT	0x3
#define  GRX500_TOP_GPHY_BFDEV		1
#define   GRX500_TOP_GPHY_BFDEV_DEFAULT	0x51ec
#define  GRX500_TOP_GPHY_LBADR		2
#define  GRX500_TOP_GPHY_MBADR		3

/* Chip top level register: the PHY the data and MDIO lines of the WAN port are
 * connected to. GPHY is the reset value.
 */
#define GRX500_CHIPTOP_IFMUX_CFG	0x120
#define  GRX500_CHIPTOP_IFMUX_WAN	GENMASK(20, 18)
#define   GRX500_CHIPTOP_IFMUX_WAN_GPHY	1
#define   GRX500_CHIPTOP_IFMUX_WAN_RGMII	4

#define GRX500_GPHY_MIN			2
#define GRX500_GPHY_MAX			6
#define GRX500_GPHY_FW_ALIGN		SZ_16K

static const struct gswip_mdio_regs gswip_mdio_regs_grx500 = {
	.ctrl = 0x04,
	.read = 0x05,
	.write = 0x06,
	.mdc_cfg0 = 0x07,
	.mdc_cfg1 = GRX500_TOP_MDC_CFG1,
	.phy_base = 0x44,
	.phy_stride = 4,
	.mdc_freq = 0xff,	/* as used by the vendor driver */
};

int grx500_pmac_tbl_write(struct gswip_priv *priv, unsigned int table,
			  unsigned int addr, const u16 *val)
{
	u32 ctrl;
	int err, i;

	err = regmap_read_poll_timeout(priv->gswip, GRX500_PMAC_TBL_CTRL, ctrl,
				       !(ctrl & GRX500_PMAC_TBL_CTRL_BAS),
				       20, 50000);
	if (err)
		return err;

	regmap_write(priv->gswip, GRX500_PMAC_TBL_ADDR, addr);
	regmap_write(priv->gswip, GRX500_PMAC_TBL_CTRL,
		     GRX500_PMAC_TBL_CTRL_OPMOD_WR |
		     FIELD_PREP(GRX500_PMAC_TBL_CTRL_ADDR, table));
	for (i = 0; i < 5; i++)
		regmap_write(priv->gswip, GRX500_PMAC_TBL_VAL(i), val[i]);
	regmap_set_bits(priv->gswip, GRX500_PMAC_TBL_CTRL,
			GRX500_PMAC_TBL_CTRL_BAS);

	return regmap_read_poll_timeout(priv->gswip, GRX500_PMAC_TBL_CTRL, ctrl,
					!(ctrl & GRX500_PMAC_TBL_CTRL_BAS),
					20, 50000);
}

/* Set up the PMAC (port 0) for the 8 byte PMAC header in both directions,
 * see net/dsa/tag_gswip3.c.
 */
static int grx500_pmac_setup(struct gswip_priv *priv)
{
	u16 val[5];
	int tc, flow, ch;
	int err;

	/* No parser result header in front of the frames to the CPU */
	regmap_clear_bits(priv->gswip, GRX500_FDMA_PASR, GRX500_FDMA_PASR_CPU);

	regmap_clear_bits(priv->gswip, GRX500_PMAC_CTRL_4,
			  GRX500_PMAC_CTRL_4_FLAGEN);

	/* Frames to the CPU: insert the PMAC header and use DMA RX channel 0
	 * for all traffic classes.
	 */
	memset(val, 0, sizeof(val));
	val[2] = GRX500_PMAC_EG_PMAC;
	for (tc = 0; tc < GRX500_NUM_TC; tc++) {
		for (flow = 0; flow < GRX500_NUM_FLOW_MSB; flow++) {
			err = grx500_pmac_tbl_write(priv, GRX500_PMAC_TBL_EGCFG,
						    GRX500_PMAC_EG_ADDR(GRX500_CPU_PORT,
									tc, flow),
						    val);
			if (err)
				return err;
		}
	}

	/* Frames from the CPU carry a PMAC header with the port map; the
	 * source port (the CPU port), sub interface and class come from the
	 * all-zero default header. Discard frames with errors.
	 */
	memset(val, 0, sizeof(val));
	val[4] = GRX500_PMAC_IG_CPU;
	for (ch = 0; ch < GRX500_PMAC_DMA_CHANNELS; ch++) {
		err = grx500_pmac_tbl_write(priv, GRX500_PMAC_TBL_IGCFG, ch,
					    val);
		if (err)
			return err;
	}

	return 0;
}

static int grx500_setup(struct dsa_switch *ds)
{
	struct gswip_priv *priv = ds->priv;
	struct dsa_port *cpu_dp;
	int err;

	/* Software forwards frames of other stations through the CPU port. The
	 * switch would learn their addresses there, and send what is meant for
	 * them to the CPU instead of to the port they are on.
	 */
	dsa_switch_for_each_cpu_port(cpu_dp, ds)
		regmap_set_bits(priv->gswip,
				GSWIP_PCE_PCTRL_3p(cpu_dp->index),
				GSWIP_PCE_PCTRL_3_LNDIS);

	/* Drive the MDC pad, the internal PHYs work without it */
	regmap_set_bits(priv->mdio, GRX500_TOP_MDC_CFG1,
			GRX500_TOP_MDC_CFG1_MCEN);

	/* GSWIP 3.0 comes out of reset with VLAN tables that are indexed by the
	 * VID. The common code refers to the entries of the active VLAN table,
	 * like on GSWIP 2.1. Without this, all ports share FID 0.
	 */
	regmap_clear_bits(priv->gswip, GSWIP_PCE_GCTRL_1,
			  GSWIP_PCE_GCTRL_1_VLANMD);

	err = grx500_pmac_setup(priv);
	if (err)
		dev_err(priv->dev, "PMAC setup failed: %d\n", err);

	return err;
}

/* The WAN port is wired to either the internal GPHY6 or the RGMII pads */
static int grx500_r_setup(struct dsa_switch *ds)
{
	/* The DMA is faster than the WAN port, and a queue of the switch only
	 * holds 64 kB. Let the frames of the CPU wait in memory instead of
	 * dropping them. The LAN ports share a channel, where one slow port
	 * would stop the others.
	 *
	 * Offloaded connections can keep their queue full all the time. Use a
	 * separate queue for the CPU, so that its frames do not wait for them.
	 */
	const u16 bpmap[5] = {
		0, lower_16_bits(BIT(GRX500_WAN_QUEUE(GRX500_WAN_CPU))),
		upper_16_bits(BIT(GRX500_WAN_QUEUE(GRX500_WAN_CPU)))
	};
	const u16 igcfg[5] = {
		0, FIELD_PREP(GRX500_PMAC_IG_HDR_CLASS, GRX500_WAN_CPU) |
		   GRX500_PMAC_IG_HDR_CLASS_EN, 0, 0, GRX500_PMAC_IG_CPU
	};
	struct dsa_port *dp = dsa_to_port(ds, GRX500_WAN_PORT);
	struct gswip_priv *priv = ds->priv;
	phy_interface_t interface;
	struct regmap *chiptop;
	unsigned int mux;
	int err;

	if (dsa_port_is_unused(dp))
		return grx500_setup(ds);

	err = of_get_phy_mode(dp->dn, &interface);
	if (err)
		return err;

	chiptop = syscon_regmap_lookup_by_phandle(priv->dev->of_node,
						  "intel,chiptop");
	if (IS_ERR(chiptop))
		return dev_err_probe(priv->dev, PTR_ERR(chiptop),
				     "failed to get chiptop syscon\n");

	mux = phy_interface_mode_is_rgmii(interface) ?
		GRX500_CHIPTOP_IFMUX_WAN_RGMII : GRX500_CHIPTOP_IFMUX_WAN_GPHY;
	err = regmap_update_bits(chiptop, GRX500_CHIPTOP_IFMUX_CFG,
				 GRX500_CHIPTOP_IFMUX_WAN,
				 FIELD_PREP(GRX500_CHIPTOP_IFMUX_WAN, mux));
	if (err)
		return err;

	err = grx500_setup(ds);
	if (err)
		return err;

	err = grx500_wan_queues_setup(priv);
	if (err)
		return err;

	err = grx500_pmac_tbl_write(priv, GRX500_PMAC_TBL_IGCFG,
				    GRX500_PMAC_CPU_CHANNEL, igcfg);
	if (err)
		return err;

	return grx500_pmac_tbl_write(priv, GRX500_PMAC_TBL_BPMAP,
				     GRX500_PMAC_CPU_CHANNEL, bpmap);
}

static void grx500_r_phylink_get_caps(struct dsa_switch *ds, int port,
				      struct phylink_config *config)
{
	if (port == GRX500_CPU_PORT || port == GRX500_WAN_PORT)
		__set_bit(PHY_INTERFACE_MODE_INTERNAL,
			  config->supported_interfaces);

	if (port == GRX500_WAN_PORT)
		phy_interface_set_rgmii(config->supported_interfaces);

	config->mac_capabilities = MAC_ASYM_PAUSE | MAC_SYM_PAUSE |
		MAC_10 | MAC_100 | MAC_1000;
}

static void grx500_phylink_get_caps(struct dsa_switch *ds, int port,
				    struct phylink_config *config)
{
	switch (port) {
	case 0:
	case 2 ... 5:
		__set_bit(PHY_INTERFACE_MODE_INTERNAL,
			  config->supported_interfaces);
		break;
	case 1:
		phy_interface_set_rgmii(config->supported_interfaces);
		__set_bit(PHY_INTERFACE_MODE_MII,
			  config->supported_interfaces);
		__set_bit(PHY_INTERFACE_MODE_RMII,
			  config->supported_interfaces);
		break;
	}

	config->mac_capabilities = MAC_ASYM_PAUSE | MAC_SYM_PAUSE |
		MAC_10 | MAC_100 | MAC_1000;
}

/* Find the fastest setting that does not exceed the rate in bytes per second */
static int grx500_shaper_rate(u64 rate, unsigned int *ibs, unsigned int *exp,
			      unsigned int *mant)
{
	static const u8 ibs_bytes[] = { 8, 32, 64, 96 };
	u64 best = 0;
	int i;

	if (!rate)
		return -ERANGE;

	for (i = 0; i < ARRAY_SIZE(ibs_bytes); i++) {
		u32 credit = ibs_bytes[i] * GRX500_RS_TICK_HZ;
		u64 ticks = DIV64_U64_ROUND_UP(credit, rate);
		unsigned int e = 0;
		u64 real;

		while (ticks > (GRX500_RS_CIR_MANT_MAX + 1) << e &&
		       e < GRX500_RS_CIR_EXP_MAX)
			e++;

		ticks = DIV_ROUND_UP_ULL(ticks, 1 << e);
		if (ticks > GRX500_RS_CIR_MANT_MAX + 1)
			continue;

		real = div_u64(credit, ticks << e);
		if (real <= best)
			continue;

		best = real;
		*ibs = i;
		*exp = e;
		*mant = ticks - 1;
	}

	return best ? 0 : -ERANGE;
}

/* Limit the rate of a port, for frames of the CPU and of offloaded flows. Each
 * port has a shaper, which its queues share.
 */
static int grx500_setup_tbf(struct dsa_switch *ds, int port,
			    struct tc_tbf_qopt_offload *qopt)
{
	const struct tc_tbf_qopt_offload_replace_params *p;
	struct gswip_priv *priv = ds->priv;
	struct regmap *map = priv->gswip;
	unsigned int ibs, exp, mant, queue, queues, i;
	u32 burst, assign = 0;
	int err;

	if (qopt->parent != TC_H_ROOT)
		return -EOPNOTSUPP;

	switch (qopt->command) {
	case TC_TBF_REPLACE:
		p = &qopt->replace_params;
		err = grx500_shaper_rate(p->rate.rate_bytes_ps, &ibs, &exp,
					 &mant);
		if (err) {
			NL_SET_ERR_MSG_MOD(qopt->extack,
					   "Rate too low for the hardware");
			return err;
		}

		burst = DIV_ROUND_UP(p->max_size, GRX500_RS_CBS_UNIT);
		regmap_write(map, GRX500_RS_CBS(port),
			     min_t(u32, burst, GRX500_RS_CBS_MAX));
		regmap_write(map, GRX500_RS_CIR_EXP(port), exp);
		regmap_write(map, GRX500_RS_CIR_MANT(port), mant);
		regmap_write(map, GRX500_RS_IBS(port), ibs);
		regmap_write(map, GRX500_RS_CTRL(port), GRX500_RS_CTRL_EN);
		assign = GRX500_PQM_RS_EN1 |
			 FIELD_PREP(GRX500_PQM_RS_RS1, port);
		break;
	case TC_TBF_DESTROY:
		break;
	default:
		return -EOPNOTSUPP;
	}

	queues = GRX500_NUM_QUEUES / roundup_pow_of_two(ds->num_ports);
	queue = port * queues;
	if (port == GRX500_WAN_PORT) {
		queues = GRX500_WAN_CLASSES;
		queue = GRX500_NUM_QUEUES - queues;
	}

	for (i = 0; i < queues; i++)
		regmap_write(map, GRX500_PQM_RS(queue + i), assign);
	if (!assign)
		regmap_write(map, GRX500_RS_CTRL(port), 0);

	return 0;
}

static int grx500_port_setup_tc(struct dsa_switch *ds, int port,
				enum tc_setup_type type, void *type_data)
{
	switch (type) {
	case TC_SETUP_FT:
		return grx500_setup_ft(type_data);
	case TC_SETUP_QDISC_TBF:
		return grx500_setup_tbf(ds, port, type_data);
	default:
		return -EOPNOTSUPP;
	}
}

/* All GPHYs run the same firmware image, from a single copy in memory. */
static int grx500_gphy_fw_load(struct gswip_priv *priv, const char *fw_name,
			       dma_addr_t *dev_addr)
{
	struct device *dev = priv->dev;
	const struct firmware *fw;
	dma_addr_t dma_addr;
	void *fw_addr;
	int ret;

	ret = request_firmware(&fw, fw_name, dev);
	if (ret)
		return dev_err_probe(dev, ret, "failed to load firmware %s\n",
				     fw_name);

	/* The GPHYs fetch the firmware from a contiguous memory area with a
	 * 16 KiB aligned start address.
	 */
	fw_addr = dmam_alloc_coherent(dev, fw->size + GRX500_GPHY_FW_ALIGN,
				      &dma_addr, GFP_KERNEL);
	if (!fw_addr) {
		release_firmware(fw);
		return -ENOMEM;
	}

	fw_addr = PTR_ALIGN(fw_addr, GRX500_GPHY_FW_ALIGN);
	*dev_addr = ALIGN(dma_addr, GRX500_GPHY_FW_ALIGN);
	memcpy(fw_addr, fw->data, fw->size);
	release_firmware(fw);

	return 0;
}

static int grx500_gphy_start(struct gswip_priv *priv,
			     struct gswip_gphy_fw *gphy, dma_addr_t fw_addr)
{
	int err;

	err = reset_control_assert(gphy->reset);
	if (err)
		return err;

	/* The configuration replaces the strapping pins of a discrete PHY, the
	 * other register corrects the base frequency. The link does not come up
	 * with their reset values.
	 */
	regmap_write(priv->mdio, gphy->fw_addr_offset + GRX500_TOP_GPHY_CFG,
		     GRX500_TOP_GPHY_CFG_DEFAULT);
	regmap_write(priv->mdio, gphy->fw_addr_offset + GRX500_TOP_GPHY_BFDEV,
		     GRX500_TOP_GPHY_BFDEV_DEFAULT);
	regmap_write(priv->mdio, gphy->fw_addr_offset + GRX500_TOP_GPHY_LBADR,
		     lower_16_bits(fw_addr));
	regmap_write(priv->mdio, gphy->fw_addr_offset + GRX500_TOP_GPHY_MBADR,
		     upper_16_bits(fw_addr));

	return reset_control_deassert(gphy->reset);
}

static int grx500_gphy_fw_init(struct gswip_priv *priv,
			       struct device_node *gphy_fw_np)
{
	struct device *dev = priv->dev;
	const char *fw_name;
	dma_addr_t fw_addr;
	int err, i = 0;

	if (!of_property_read_string(gphy_fw_np, "firmware-name", &fw_name))
		dev_dbg(dev, "GPHY firmware %s from the device tree\n", fw_name);
	else if (of_device_is_compatible(gphy_fw_np, "intel,grx500a1x-gphy-fw"))
		fw_name = "lantiq/grx500_phy11g_a11.bin";
	else if (of_device_is_compatible(gphy_fw_np, "intel,grx500a2x-gphy-fw"))
		fw_name = "lantiq/grx500_phy11g_a21.bin";
	else
		return dev_err_probe(dev, -ENODEV,
				     "unsupported GPHY firmware type\n");

	priv->num_gphy_fw = of_get_available_child_count(gphy_fw_np);
	if (!priv->num_gphy_fw)
		return 0;

	priv->gphy_fw = devm_kcalloc(dev, priv->num_gphy_fw,
				     sizeof(*priv->gphy_fw), GFP_KERNEL);
	if (!priv->gphy_fw)
		return -ENOMEM;

	for_each_available_child_of_node_scoped(gphy_fw_np, np) {
		struct gswip_gphy_fw *gphy = &priv->gphy_fw[i++];
		u32 n;

		err = of_property_read_u32(np, "reg", &n);
		if (err)
			return err;
		if (n < GRX500_GPHY_MIN || n > GRX500_GPHY_MAX)
			return dev_err_probe(dev, -EINVAL,
					     "invalid GPHY number %u\n", n);

		gphy->fw_addr_offset = GRX500_TOP_GPHY_REGS(n);
		gphy->fw_name = (char *)fw_name;
		gphy->reset = of_reset_control_get_exclusive_by_index(np, 0);
		if (IS_ERR(gphy->reset))
			return dev_err_probe(dev, PTR_ERR(gphy->reset),
					     "failed to get GPHY%u reset\n", n);
	}

	err = grx500_gphy_fw_load(priv, fw_name, &fw_addr);
	if (err)
		return err;

	for (i = 0; i < priv->num_gphy_fw; i++) {
		err = grx500_gphy_start(priv, &priv->gphy_fw[i], fw_addr);
		if (err)
			return dev_err_probe(dev, err, "failed to start GPHY\n");
	}

	/* Same as on xRX200: the PHYs need time after leaving reset before
	 * they answer on MDIO.
	 */
	msleep(300);

	return 0;
}

static void grx500_gphy_fw_remove(struct gswip_priv *priv)
{
	int i;

	for (i = 0; i < priv->num_gphy_fw; i++) {
		struct gswip_gphy_fw *gphy = &priv->gphy_fw[i];

		if (IS_ERR_OR_NULL(gphy->reset))
			continue;
		reset_control_assert(gphy->reset);
		reset_control_put(gphy->reset);
	}
}

static const struct regmap_config grx500_sw_regmap_config = {
	.name = "switch",
	.reg_bits = 32,
	.val_bits = 32,
	.reg_shift = REGMAP_UPSHIFT(2),
	.max_register = GRX500_PMAC_TBL_CTRL,
};

static const struct regmap_config grx500_top_regmap_config = {
	.name = "top",
	.reg_bits = 32,
	.val_bits = 32,
	.reg_shift = REGMAP_UPSHIFT(2),
	.max_register = GRX500_TOP_GPHY_REGS(GRX500_GPHY_MAX) +
			GRX500_TOP_GPHY_MBADR,
};

static const struct gswip_hw_info gswip_grx500 = {
	.max_ports = 7,
	.allowed_cpu_ports = BIT(GRX500_CPU_PORT),
	.mdio_regs = &gswip_mdio_regs_grx500,
	.mac = { -1, 0, 1, 2, 3, 4, 5 },
	.cpu_port_pmac = true,
	.mii_cfg = {
		[0] = -1,
		[1] = GRX500_TOP_MII_CFG1,
		[2 ... 6] = -1,
	},
	.mii_pcdu = {
		[0] = -1,
		[1] = GRX500_TOP_MII_PCDU1,
		[2 ... 6] = -1,
	},
	.setup = grx500_setup,
	.phylink_get_caps = grx500_phylink_get_caps,
	.port_setup_tc = grx500_port_setup_tc,
	.pce_microcode = &gswip3_pce_microcode,
	.pce_microcode_size = ARRAY_SIZE(gswip3_pce_microcode),
	.tag_protocol = DSA_TAG_PROTO_GSWIP3,
};

static const struct gswip_hw_info gswip_grx500_r = {
	.max_ports = 16,
	.allowed_cpu_ports = BIT(GRX500_CPU_PORT),
	.mdio_regs = &gswip_mdio_regs_grx500,
	.mac = {
		[0 ... 14] = -1,
		[GRX500_WAN_PORT] = 0,
	},
	.cpu_port_pmac = true,
	.mii_cfg = {
		[0 ... 14] = -1,
		[GRX500_WAN_PORT] = GRX500_TOP_MII_CFG1,
	},
	.mii_pcdu = {
		[0 ... 14] = -1,
		[GRX500_WAN_PORT] = GRX500_TOP_MII_PCDU1,
	},
	.setup = grx500_r_setup,
	.phylink_get_caps = grx500_r_phylink_get_caps,
	.port_setup_tc = grx500_port_setup_tc,
	.port_vlan_filtering = grx500_port_vlan_filtering,
	.reserved_vlans = GRX500_ENCAPS,
	.pce_microcode = &gswip3_pce_microcode,
	.pce_microcode_size = ARRAY_SIZE(gswip3_pce_microcode),
	.tag_protocol = DSA_TAG_PROTO_GSWIP3,
};

static int grx500_gswip_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct device_node *gphy_fw_np;
	struct gswip_priv *priv;
	void __iomem *base;
	struct clk *clk;
	u32 version;
	int err;

	priv = devm_kzalloc(dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->dev = dev;
	priv->hw_info = device_get_match_data(dev);

	clk = devm_clk_get_optional_enabled(dev, NULL);
	if (IS_ERR(clk))
		return dev_err_probe(dev, PTR_ERR(clk),
				     "failed to enable the clock\n");

	base = devm_platform_ioremap_resource_byname(pdev, "switch");
	if (IS_ERR(base))
		return PTR_ERR(base);
	priv->gswip = devm_regmap_init_mmio(dev, base,
					    &grx500_sw_regmap_config);
	if (IS_ERR(priv->gswip))
		return PTR_ERR(priv->gswip);

	/* MDIO master, xMII configuration and GPHY configuration all live in
	 * the top level register block.
	 */
	base = devm_platform_ioremap_resource_byname(pdev, "top");
	if (IS_ERR(base))
		return PTR_ERR(base);
	priv->mdio = devm_regmap_init_mmio(dev, base,
					   &grx500_top_regmap_config);
	if (IS_ERR(priv->mdio))
		return PTR_ERR(priv->mdio);
	priv->mii = priv->mdio;

	regmap_read(priv->gswip, GSWIP_VERSION, &version);
	if (version != GSWIP_VERSION_3_0)
		return dev_err_probe(dev, -ENODEV,
				     "unknown GSWIP version: 0x%x\n", version);

	gphy_fw_np = of_get_child_by_name(dev->of_node, "gphy-fw");
	if (gphy_fw_np) {
		err = grx500_gphy_fw_init(priv, gphy_fw_np);
		of_node_put(gphy_fw_np);
		if (err)
			goto err_gphy;
	}

	err = gswip_probe_common(priv, version);
	if (err)
		goto err_gphy;

	platform_set_drvdata(pdev, priv);
	grx500_offload_add_switch(priv, priv->hw_info == &gswip_grx500_r);

	return 0;

err_gphy:
	grx500_gphy_fw_remove(priv);
	return err;
}

static void grx500_gswip_remove(struct platform_device *pdev)
{
	struct gswip_priv *priv = platform_get_drvdata(pdev);

	if (!priv)
		return;

	grx500_offload_remove_switch(priv);
	dsa_unregister_switch(priv->ds);
	grx500_gphy_fw_remove(priv);
}

static void grx500_gswip_shutdown(struct platform_device *pdev)
{
	struct gswip_priv *priv = platform_get_drvdata(pdev);

	if (!priv)
		return;

	grx500_offload_remove_switch(priv);
	dsa_switch_shutdown(priv->ds);

	platform_set_drvdata(pdev, NULL);
}

static const struct of_device_id grx500_gswip_of_match[] = {
	{ .compatible = "intel,grx500-gswip", .data = &gswip_grx500 },
	{ .compatible = "intel,grx500-gswip-r", .data = &gswip_grx500_r },
	{}
};
MODULE_DEVICE_TABLE(of, grx500_gswip_of_match);

static struct platform_driver grx500_gswip_driver = {
	.probe = grx500_gswip_probe,
	.remove = grx500_gswip_remove,
	.shutdown = grx500_gswip_shutdown,
	.driver = {
		.name = "gswip-grx500",
		.of_match_table = grx500_gswip_of_match,
	},
};
module_platform_driver(grx500_gswip_driver);

MODULE_FIRMWARE("lantiq/grx500_phy11g_a11.bin");
MODULE_FIRMWARE("lantiq/grx500_phy11g_a21.bin");
MODULE_DESCRIPTION("Intel GRX500 GSWIP switch driver");
MODULE_LICENSE("GPL");
