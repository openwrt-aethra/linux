// SPDX-License-Identifier: GPL-2.0-only
/*
 * Intel GRX500 (xRX500) PCIe slim PHY driver
 *
 * Copyright (C) 2018 Intel Corporation.
 */

#include <linux/bits.h>
#include <linux/clk.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/mfd/syscon.h>
#include <linux/mod_devicetable.h>
#include <linux/module.h>
#include <linux/phy/phy.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>
#include <linux/reset.h>

/*
 * PCIe 2.0 PDI PHY register definition. The block spans 0xc004..0xc014;
 * only CFG4 is programmed here, the rest keep their reset values.
 */
#define PCIE_PHY_CFG0			0xc004
#define PCIE_PHY_CFG1			0xc008
#define PCIE_PHY_CFG2			0xc00c
#define PCIE_PHY_CFG3			0xc010
#define PCIE_PHY_CFG4			0xc014
#define  PCIE_PHY_PIPE_PD		BIT(14)
#define  PCIE_PHY_PIPE_PD_O		BIT(15)

struct intel_pciephy {
	struct device *dev;
	void __iomem *phy_base;
	struct regmap *chiptop;
	unsigned int refclk_reg;
	u32 refclk_mask;
	struct phy *phy;
	struct clk *clk;
	struct reset_control *rst;
};

static void intel_pciephy_power(struct intel_pciephy *priv, bool on)
{
	u32 val;

	val = readl(priv->phy_base + PCIE_PHY_CFG4);
	if (on)
		val &= ~PCIE_PHY_PIPE_PD_O;
	else
		val |= PCIE_PHY_PIPE_PD_O;
	writel(val, priv->phy_base + PCIE_PHY_CFG4);

	mdelay(1);
}

static void intel_pciephy_reset(struct intel_pciephy *priv)
{
	int ret;

	/*
	 * Neither caller can do anything about a reset that will not complete,
	 * and the PHY has kept working in practice even when the poll timed
	 * out. But the reset controller polls a status bit the device tree
	 * names, so a timeout here means that bit is the wrong one and the
	 * line's real state is unknown. Say so instead of discarding it.
	 */
	ret = reset_control_assert(priv->rst);
	if (ret)
		dev_warn(priv->dev, "failed to assert the PHY reset: %d\n",
			 ret);

	ret = reset_control_deassert(priv->rst);
	if (ret)
		dev_warn(priv->dev, "failed to release the PHY reset: %d\n",
			 ret);

	udelay(1);
}

static void intel_pciephy_ref_clk(struct intel_pciephy *priv, bool on)
{
	/* 0 is enable, 1 is disable */
	regmap_update_bits(priv->chiptop, priv->refclk_reg, priv->refclk_mask,
			   on ? 0 : priv->refclk_mask);
}

static int intel_pciephy_init(struct phy *phy)
{
	struct intel_pciephy *priv = phy_get_drvdata(phy);
	int ret;

	intel_pciephy_power(priv, false);
	ret = clk_prepare_enable(priv->clk);
	intel_pciephy_power(priv, true);
	if (ret)
		return ret;

	intel_pciephy_reset(priv);

	intel_pciephy_ref_clk(priv, true);

	return 0;
}

static int intel_pciephy_exit(struct phy *phy)
{
	struct intel_pciephy *priv = phy_get_drvdata(phy);

	/* Powering the PDI down halts the whole system, leave it alone */
	intel_pciephy_ref_clk(priv, false);
	clk_disable_unprepare(priv->clk);

	return 0;
}

static const struct phy_ops intel_pciephy_ops = {
	.init = intel_pciephy_init,
	.exit = intel_pciephy_exit,
	.owner = THIS_MODULE,
};

static int intel_pciephy_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct device_node *np = dev->of_node;
	struct phy_provider *phy_provider;
	struct intel_pciephy *priv;
	unsigned int args[2];

	priv = devm_kzalloc(dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->dev = dev;

	priv->phy_base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(priv->phy_base))
		return dev_err_probe(dev, PTR_ERR(priv->phy_base),
				     "failed to map the PHY registers\n");

	priv->chiptop = syscon_regmap_lookup_by_phandle_args(np, "intel,syscon",
							     ARRAY_SIZE(args),
							     args);
	if (IS_ERR(priv->chiptop))
		return dev_err_probe(dev, PTR_ERR(priv->chiptop),
				     "failed to get the CHIPTOP syscon\n");
	if (args[1] > 31)
		return dev_err_probe(dev, -EINVAL, "invalid clock gate bit\n");
	priv->refclk_reg = args[0];
	priv->refclk_mask = BIT(args[1]);

	priv->clk = devm_clk_get(dev, NULL);
	if (IS_ERR(priv->clk))
		return dev_err_probe(dev, PTR_ERR(priv->clk),
				     "failed to get the clock\n");

	priv->rst = devm_reset_control_get_exclusive(dev, NULL);
	if (IS_ERR(priv->rst))
		return dev_err_probe(dev, PTR_ERR(priv->rst),
				     "failed to get the PHY reset\n");

	priv->phy = devm_phy_create(dev, np, &intel_pciephy_ops);
	if (IS_ERR(priv->phy))
		return dev_err_probe(dev, PTR_ERR(priv->phy),
				     "failed to create the PHY\n");

	phy_set_drvdata(priv->phy, priv);

	phy_provider = devm_of_phy_provider_register(dev, of_phy_simple_xlate);
	if (IS_ERR(phy_provider))
		return dev_err_probe(dev, PTR_ERR(phy_provider),
				     "failed to register the PHY provider\n");

	/* Leave the PHY in a known state before any consumer shows up */
	intel_pciephy_reset(priv);

	return 0;
}

static const struct of_device_id intel_pciephy_match[] = {
	{ .compatible = "intel,grx500-pciephy" },
	{}
};
MODULE_DEVICE_TABLE(of, intel_pciephy_match);

static struct platform_driver intel_pciephy_driver = {
	.probe = intel_pciephy_probe,
	.driver = {
		.name = "intel-pcie-slim-phy",
		.of_match_table = intel_pciephy_match,
	},
};
module_platform_driver(intel_pciephy_driver);

MODULE_DESCRIPTION("Intel GRX500 PCIe slim PHY driver");
MODULE_LICENSE("GPL");
