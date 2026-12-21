// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clock Generation Unit (CGU) of the Intel GRX500 SoC
 *
 * The boot loader configures the PLLs and dividers of the CPU and the buses. This
 * driver only reads them back, the CPU runs at different frequencies with
 * different boot loaders. It sets up the PLL of the PCIe PHYs and switches the
 * clocks of the peripherals.
 */

#include <linux/bitfield.h>
#include <linux/bits.h>
#include <linux/clk-provider.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/math64.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/platform_device.h>
#include <linux/slab.h>

#include <dt-bindings/clock/intel,grx500-cgu.h>

#define GRX500_PLL0A_CFG0	0x04
#define GRX500_PLL0A_CFG1	0x08
#define GRX500_PLL0B_CFG0	0x34
#define GRX500_PLL0B_CFG1	0x38

#define GRX500_PLL_CFG0_MULT	GENMASK(8, 2)
#define GRX500_PLL_CFG0_FRAC	GENMASK(29, 9)
#define GRX500_PLL_FRAC_SHIFT	21

#define GRX500_PLL_CFG1_DIV_WIDTH	4
/* in PLL0A_CFG1 */
#define GRX500_PLL_CFG1_DIV_CBM		0
#define GRX500_PLL_CFG1_DIV_NGI		4
#define GRX500_PLL_CFG1_DIV_SSX4	8
/* in PLL0B_CFG1 */
#define GRX500_PLL_CFG1_DIV_PAE		0
#define GRX500_PLL_CFG1_DIV_GSWIP	4
#define GRX500_PLL_CFG1_DIV_DDR		8
/* in both */
#define GRX500_PLL_CFG1_DIV_CPU		12
#define GRX500_PLL0A_CFG1_CPU_SEL	29

/* Each bank of gates has a status register and two to set and clear its bits */
#define GRX500_GATES1		0x120
#define GRX500_GATES2		0x130
#define GRX500_GATE_STATUS	0x0
#define GRX500_GATE_ENABLE	0x4
#define GRX500_GATE_DISABLE	0x8

/* The PLL for the reference clock of the PCIe PHYs */
#define GRX500_LCPLL_CFG0		0x94
#define GRX500_LCPLL_CFG0_LOCKED	BIT(1)
#define GRX500_LCPLL_CFG1		0x98
#define GRX500_LCPLL_SSC_CTRL		0x9c
#define GRX500_LCPLL_COEF(n)		(0xa4 + (n) * 4)
#define GRX500_LCPLL_NUM_COEFS		8

#define GRX500_NUM_CLKS		(GRX500_CLK_PCIE2 + 1)

struct grx500_pll {
	struct clk_hw hw;
	void __iomem *cfg0;
};

struct grx500_lcpll {
	struct clk_hw hw;
	void __iomem *base;
};

struct grx500_gate {
	struct clk_hw hw;
	void __iomem *bank;
	u32 mask;
};

struct grx500_gate_desc {
	unsigned int id;
	const char *name;
	unsigned int bank;
	unsigned int bit;
	unsigned long flags;
};

/*
 * A gate that no driver uses is switched off at the end of the boot. The ones of
 * the blocks that do not name their clock in the device tree, like the UART, are
 * not here for this reason. The switches have to run before their driver, which
 * can be a module, asks for them.
 */
static const struct grx500_gate_desc grx500_gates[] = {
	{ GRX500_CLK_USB0, "grx500-usb0", GRX500_GATES1, 6 },
	{ GRX500_CLK_SSO, "grx500-sso", GRX500_GATES1, 11 },
	{ GRX500_CLK_EIP97, "grx500-eip97", GRX500_GATES1, 20 },
	{ GRX500_CLK_TDM, "grx500-tdm", GRX500_GATES1, 25,
	  CLK_IGNORE_UNUSED },
	{ GRX500_CLK_GATE_PAE, "grx500-gate-pae", GRX500_GATES1, 26,
	  CLK_IGNORE_UNUSED },
	{ GRX500_CLK_USB1, "grx500-usb1", GRX500_GATES1, 27 },
	{ GRX500_CLK_GATE_GSWIP, "grx500-gate-gswip", GRX500_GATES1, 28,
	  CLK_IGNORE_UNUSED },
	{ GRX500_CLK_PCIE0, "grx500-pcie0", GRX500_GATES2, 1 },
	{ GRX500_CLK_PCIE1, "grx500-pcie1", GRX500_GATES2, 17 },
	{ GRX500_CLK_PCIE2, "grx500-pcie2", GRX500_GATES2, 25 },
};

static void __iomem *grx500_cgu_base;
static struct clk_hw_onecell_data *grx500_clk_data;

static const struct clk_div_table grx500_pll_div_table[] = {
	{ 1, 2 },   { 2, 3 },   { 3, 4 },   { 4, 5 },   { 5, 6 },
	{ 6, 8 },   { 7, 10 },  { 8, 12 },  { 9, 16 },  { 10, 20 },
	{ 11, 24 }, { 12, 32 }, { 13, 40 }, { 14, 48 }, { 15, 64 },
	{ }
};

static unsigned long grx500_pll_recalc_rate(struct clk_hw *hw,
					    unsigned long parent_rate)
{
	struct grx500_pll *pll = container_of(hw, struct grx500_pll, hw);
	u32 cfg0 = readl(pll->cfg0);
	u64 rate;

	rate = FIELD_GET(GRX500_PLL_CFG0_MULT, cfg0);
	rate = (rate << GRX500_PLL_FRAC_SHIFT) |
	       FIELD_GET(GRX500_PLL_CFG0_FRAC, cfg0);

	return (rate * parent_rate) >> GRX500_PLL_FRAC_SHIFT;
}

static const struct clk_ops grx500_pll_ops = {
	.recalc_rate = grx500_pll_recalc_rate,
};

static struct clk_hw *__init grx500_register_pll(struct device_node *np,
						 const char *name,
						 void __iomem *cfg0)
{
	const struct clk_parent_data parent = { .index = 0 };
	const struct clk_init_data init = {
		.name = name,
		.ops = &grx500_pll_ops,
		.parent_data = &parent,
		.num_parents = 1,
	};
	struct grx500_pll *pll;
	int ret;

	pll = kzalloc(sizeof(*pll), GFP_KERNEL);
	if (!pll)
		return ERR_PTR(-ENOMEM);

	pll->cfg0 = cfg0;
	pll->hw.init = &init;

	ret = of_clk_hw_register(np, &pll->hw);
	if (ret) {
		kfree(pll);
		return ERR_PTR(ret);
	}

	return &pll->hw;
}

static struct clk_hw *__init grx500_register_div(const char *name,
						 struct clk_hw *parent,
						 void __iomem *cfg1, u8 shift)
{
	if (IS_ERR(parent))
		return parent;

	return clk_hw_register_divider_table_parent_hw(NULL, name, parent, 0,
						       cfg1, shift,
						       GRX500_PLL_CFG1_DIV_WIDTH,
						       CLK_DIVIDER_READ_ONLY,
						       grx500_pll_div_table,
						       NULL);
}

static int grx500_gate_enable(struct clk_hw *hw)
{
	struct grx500_gate *gate = container_of(hw, struct grx500_gate, hw);

	writel(gate->mask, gate->bank + GRX500_GATE_ENABLE);

	return 0;
}

static void grx500_gate_disable(struct clk_hw *hw)
{
	struct grx500_gate *gate = container_of(hw, struct grx500_gate, hw);

	writel(gate->mask, gate->bank + GRX500_GATE_DISABLE);
}

static int grx500_gate_is_enabled(struct clk_hw *hw)
{
	struct grx500_gate *gate = container_of(hw, struct grx500_gate, hw);

	return !!(readl(gate->bank + GRX500_GATE_STATUS) & gate->mask);
}

static const struct clk_ops grx500_gate_ops = {
	.enable = grx500_gate_enable,
	.disable = grx500_gate_disable,
	.is_enabled = grx500_gate_is_enabled,
};

/* The frequencies of the clocks behind the gates are not known */
static int grx500_register_gate(struct device *dev,
				const struct grx500_gate_desc *desc)
{
	const struct clk_init_data init = {
		.name = desc->name,
		.ops = &grx500_gate_ops,
		.flags = desc->flags,
	};
	struct grx500_gate *gate;
	int ret;

	gate = devm_kzalloc(dev, sizeof(*gate), GFP_KERNEL);
	if (!gate)
		return -ENOMEM;

	gate->bank = grx500_cgu_base + desc->bank;
	gate->mask = BIT(desc->bit);
	gate->hw.init = &init;

	ret = devm_clk_hw_register(dev, &gate->hw);
	if (ret)
		return ret;

	grx500_clk_data->hws[desc->id] = &gate->hw;

	return 0;
}

/*
 * Turn the spread spectrum on, like the firmware of the vendors does. They do not
 * document the bits, these are their values.
 */
static int grx500_lcpll_prepare(struct clk_hw *hw)
{
	struct grx500_lcpll *pll = container_of(hw, struct grx500_lcpll, hw);
	void __iomem *base = pll->base;
	u32 val;
	int i, ret;

	writel(0x10003004, base + GRX500_LCPLL_CFG1);
	writel(0x10103004, base + GRX500_LCPLL_CFG1);

	/* Bit 0 has to change from 0 to 1 */
	writel(0x190, base + GRX500_LCPLL_CFG0);
	writel(0x191, base + GRX500_LCPLL_CFG0);

	ret = readl_poll_timeout(base + GRX500_LCPLL_CFG0, val,
				 val & GRX500_LCPLL_CFG0_LOCKED, 100, 100000);
	if (ret) {
		pr_err("%s: PLL did not lock\n", clk_hw_get_name(hw));
		return ret;
	}

	for (i = 0; i < GRX500_LCPLL_NUM_COEFS; i++)
		writel(i < GRX500_LCPLL_NUM_COEFS / 2 ? 0xff60 : 0xa0,
		       base + GRX500_LCPLL_COEF(i));

	writel(0xff1c, base + GRX500_LCPLL_SSC_CTRL);
	writel(0xff1f, base + GRX500_LCPLL_SSC_CTRL);
	writel(0xff1c, base + GRX500_LCPLL_SSC_CTRL);
	writel(0xff1d, base + GRX500_LCPLL_SSC_CTRL);
	usleep_range(1000, 2000);

	return 0;
}

static unsigned long grx500_lcpll_recalc_rate(struct clk_hw *hw,
					      unsigned long parent_rate)
{
	return 100000000;
}

static const struct clk_ops grx500_lcpll_ops = {
	.prepare = grx500_lcpll_prepare,
	.recalc_rate = grx500_lcpll_recalc_rate,
};

static int grx500_register_lcpll(struct device *dev)
{
	const struct clk_parent_data parent = { .index = 0 };
	const struct clk_init_data init = {
		.name = "grx500-pcie-phy",
		.ops = &grx500_lcpll_ops,
		.parent_data = &parent,
		.num_parents = 1,
	};
	struct grx500_lcpll *pll;
	int ret;

	pll = devm_kzalloc(dev, sizeof(*pll), GFP_KERNEL);
	if (!pll)
		return -ENOMEM;

	pll->base = grx500_cgu_base;
	pll->hw.init = &init;

	ret = devm_clk_hw_register(dev, &pll->hw);
	if (ret)
		return ret;

	grx500_clk_data->hws[GRX500_CLK_PCIE_PHY] = &pll->hw;

	return 0;
}

static int grx500_cgu_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	int i, ret;

	if (!grx500_clk_data)
		return -ENODEV;

	for (i = 0; i < ARRAY_SIZE(grx500_gates); i++) {
		ret = grx500_register_gate(dev, &grx500_gates[i]);
		if (ret)
			return dev_err_probe(dev, ret, "failed to register %s\n",
					     grx500_gates[i].name);
	}

	ret = grx500_register_lcpll(dev);
	if (ret)
		return dev_err_probe(dev, ret,
				     "failed to register the PLL of the PCIe PHYs\n");

	/* There is no driver for the others */
	for (i = 0; i < GRX500_NUM_CLKS; i++)
		if (grx500_clk_data->hws[i] == ERR_PTR(-EPROBE_DEFER))
			grx500_clk_data->hws[i] = ERR_PTR(-ENOENT);

	return 0;
}

static const struct of_device_id grx500_cgu_of_match[] = {
	{ .compatible = "intel,grx500-cgu" },
	{ }
};

static struct platform_driver grx500_cgu_driver = {
	.probe = grx500_cgu_probe,
	.driver = {
		.name = "clk-grx500",
		.of_match_table = grx500_cgu_of_match,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(grx500_cgu_driver);

/* The timers need the frequency of the CPU before there are platform drivers */
static void __init grx500_cgu_init(struct device_node *np)
{
	struct clk_hw_onecell_data *data;
	const struct clk_hw *cpu_parents[2];
	struct clk_hw **hws;
	void __iomem *base;
	int i;

	base = of_iomap(np, 0);
	if (!base) {
		pr_err("%pOF: failed to map the registers\n", np);
		return;
	}

	data = kzalloc(struct_size(data, hws, GRX500_NUM_CLKS), GFP_KERNEL);
	if (!data) {
		iounmap(base);
		return;
	}

	data->num = GRX500_NUM_CLKS;
	hws = data->hws;
	for (i = 0; i < GRX500_NUM_CLKS; i++)
		hws[i] = ERR_PTR(-EPROBE_DEFER);

	hws[GRX500_CLK_PLL0A] = grx500_register_pll(np, "grx500-pll0a",
						    base + GRX500_PLL0A_CFG0);
	hws[GRX500_CLK_PLL0B] = grx500_register_pll(np, "grx500-pll0b",
						    base + GRX500_PLL0B_CFG0);
	hws[GRX500_CLK_CBM] = grx500_register_div("grx500-cbm",
						  hws[GRX500_CLK_PLL0A],
						  base + GRX500_PLL0A_CFG1,
						  GRX500_PLL_CFG1_DIV_CBM);
	hws[GRX500_CLK_NGI] = grx500_register_div("grx500-ngi",
						  hws[GRX500_CLK_PLL0A],
						  base + GRX500_PLL0A_CFG1,
						  GRX500_PLL_CFG1_DIV_NGI);
	hws[GRX500_CLK_PAE] = grx500_register_div("grx500-pae",
						  hws[GRX500_CLK_PLL0B],
						  base + GRX500_PLL0B_CFG1,
						  GRX500_PLL_CFG1_DIV_PAE);
	hws[GRX500_CLK_GSWIP] = grx500_register_div("grx500-gswip",
						    hws[GRX500_CLK_PLL0B],
						    base + GRX500_PLL0B_CFG1,
						    GRX500_PLL_CFG1_DIV_GSWIP);
	hws[GRX500_CLK_DDR] = grx500_register_div("grx500-ddr",
						  hws[GRX500_CLK_PLL0B],
						  base + GRX500_PLL0B_CFG1,
						  GRX500_PLL_CFG1_DIV_DDR);
	hws[GRX500_CLK_SSX4] = grx500_register_div("grx500-ssx4",
						   hws[GRX500_CLK_PLL0A],
						   base + GRX500_PLL0A_CFG1,
						   GRX500_PLL_CFG1_DIV_SSX4);

	cpu_parents[0] = grx500_register_div("grx500-cpu-pll0a",
					     hws[GRX500_CLK_PLL0A],
					     base + GRX500_PLL0A_CFG1,
					     GRX500_PLL_CFG1_DIV_CPU);
	cpu_parents[1] = grx500_register_div("grx500-cpu-pll0b",
					     hws[GRX500_CLK_PLL0B],
					     base + GRX500_PLL0B_CFG1,
					     GRX500_PLL_CFG1_DIV_CPU);
	if (IS_ERR(cpu_parents[0]))
		hws[GRX500_CLK_CPU] = ERR_CAST(cpu_parents[0]);
	else if (IS_ERR(cpu_parents[1]))
		hws[GRX500_CLK_CPU] = ERR_CAST(cpu_parents[1]);
	else
		hws[GRX500_CLK_CPU] =
			clk_hw_register_mux_hws(NULL, "grx500-cpu", cpu_parents,
						ARRAY_SIZE(cpu_parents), 0,
						base + GRX500_PLL0A_CFG1,
						GRX500_PLL0A_CFG1_CPU_SEL, 1,
						CLK_MUX_READ_ONLY, NULL);

	for (i = 0; i < GRX500_NUM_CLKS; i++)
		if (IS_ERR(hws[i]) && hws[i] != ERR_PTR(-EPROBE_DEFER))
			pr_err("%pOF: failed to register clock %d: %pe\n",
			       np, i, hws[i]);

	if (of_clk_add_hw_provider(np, of_clk_hw_onecell_get, data))
		pr_err("%pOF: failed to add the clock provider\n", np);

	grx500_cgu_base = base;
	grx500_clk_data = data;
}
CLK_OF_DECLARE_DRIVER(grx500_cgu, "intel,grx500-cgu", grx500_cgu_init);
