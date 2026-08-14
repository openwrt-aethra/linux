// SPDX-License-Identifier: GPL-2.0
/*
 * PCIe host controller driver for Intel Gateway SoCs
 *
 * Copyright (c) 2019 Intel Corporation.
 */

#include <linux/bitfield.h>
#include <linux/clk.h>
#include <linux/gpio/consumer.h>
#include <linux/iopoll.h>
#include <linux/mfd/syscon.h>
#include <linux/mod_devicetable.h>
#include <linux/pci_regs.h>
#include <linux/phy/phy.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/regmap.h>
#include <linux/reset.h>

#include "../../pci.h"
#include "pcie-designware.h"

#define PORT_AFR_N_FTS_GEN12_DFT	(SZ_128 - 1)
#define PORT_AFR_N_FTS_GEN3		180
#define PORT_AFR_N_FTS_GEN4		196

/* PCIe Application logic Registers */
#define PCIE_APP_CCR			0x10
#define PCIE_APP_CCR_LTSSM_ENABLE	BIT(0)

#define PCIE_APP_MSG_CR			0x30
#define PCIE_APP_MSG_XMT_PM_TURNOFF	BIT(0)

#define PCIE_APP_PMC			0x44
#define PCIE_APP_PMC_IN_L2		BIT(20)

#define PCIE_APP_IRNEN			0xF4
#define PCIE_APP_IRNCR			0xF8
#define PCIE_APP_IRN_AER_REPORT		BIT(0)
#define PCIE_APP_IRN_PME		BIT(2)
#define PCIE_APP_IRN_RX_VDM_MSG		BIT(4)
#define PCIE_APP_IRN_PM_TO_ACK		BIT(9)
#define PCIE_APP_IRN_LINK_AUTO_BW_STAT	BIT(11)
#define PCIE_APP_IRN_BW_MGT		BIT(12)
#define PCIE_APP_IRN_INTA		BIT(13)
#define PCIE_APP_IRN_INTB		BIT(14)
#define PCIE_APP_IRN_INTC		BIT(15)
#define PCIE_APP_IRN_INTD		BIT(16)
#define PCIE_APP_IRN_MSG_LTR		BIT(18)
#define PCIE_APP_IRN_SYS_ERR_RC		BIT(29)

#define PCIE_APP_IRN_INTX \
	(PCIE_APP_IRN_INTA | PCIE_APP_IRN_INTB | \
	PCIE_APP_IRN_INTC | PCIE_APP_IRN_INTD)

#define PCIE_APP_IRN_INT \
	(PCIE_APP_IRN_AER_REPORT | PCIE_APP_IRN_PME | \
	PCIE_APP_IRN_RX_VDM_MSG | PCIE_APP_IRN_SYS_ERR_RC | \
	PCIE_APP_IRN_PM_TO_ACK | PCIE_APP_IRN_MSG_LTR | \
	PCIE_APP_IRN_BW_MGT | PCIE_APP_IRN_LINK_AUTO_BW_STAT | \
	PCIE_APP_IRN_INTX)

/* xRX500 decodes its 8 MiB config window with only three bits of bus number */
#define PCIE_XRX500_CFG_BUS(x)		(((x) & 0x7) << 20)
#define PCIE_XRX500_CFG_DEV(x)		(((x) & 0x1f) << 15)
#define PCIE_XRX500_CFG_FUNC(x)		(((x) & 0x7) << 12)
#define PCIE_XRX500_CFG_REG(x)		((x) & 0xfff)

#define RESET_INTERVAL_MS		100

/**
 * struct intel_pcie_soc - Per-SoC quirks and hooks
 * @dw_pcie_ops: DesignWare core accessor overrides for this SoC
 * @host_ops: DesignWare host bridge hooks for this SoC
 * @irn_mask: Application logic interrupts to unmask once the link is up
 * @core_rst_optional: SoC has no core reset line of its own
 * @native_ecam: Glue decodes the config window itself, keep generic ECAM away
 * @needs_endian_syscon: Byte swapping lives outside the controller, "intel,syscon"
 *			 is not optional here
 */
struct intel_pcie_soc {
	const struct dw_pcie_ops	*dw_pcie_ops;
	const struct dw_pcie_host_ops	*host_ops;
	u32				irn_mask;
	bool				core_rst_optional;
	bool				native_ecam;
	bool				needs_endian_syscon;
};

struct intel_pcie {
	struct dw_pcie		pci;
	const struct intel_pcie_soc *soc;
	void __iomem		*app_base;
	struct gpio_desc	*reset_gpio;
	u32			rst_intrvl;
	struct clk		*core_clk;
	struct reset_control	*core_rst;
	struct phy		*phy;
	struct regmap		*syscon;
	unsigned int		swap_reg;
	unsigned int		swap_bit;
	bool			inbound_swap;
};

static void pcie_update_bits(void __iomem *base, u32 ofs, u32 mask, u32 val)
{
	u32 old;

	old = readl(base + ofs);
	val = (old & ~mask) | (val & mask);

	if (val != old)
		writel(val, base + ofs);
}

static inline void pcie_app_wr(struct intel_pcie *pcie, u32 ofs, u32 val)
{
	writel(val, pcie->app_base + ofs);
}

static void pcie_app_wr_mask(struct intel_pcie *pcie, u32 ofs,
			     u32 mask, u32 val)
{
	pcie_update_bits(pcie->app_base, ofs, mask, val);
}

static inline u32 pcie_rc_cfg_rd(struct intel_pcie *pcie, u32 ofs)
{
	return dw_pcie_readl_dbi(&pcie->pci, ofs);
}

static inline void pcie_rc_cfg_wr(struct intel_pcie *pcie, u32 ofs, u32 val)
{
	dw_pcie_writel_dbi(&pcie->pci, ofs, val);
}

static void pcie_rc_cfg_wr_mask(struct intel_pcie *pcie, u32 ofs,
				u32 mask, u32 val)
{
	pcie_update_bits(pcie->pci.dbi_base, ofs, mask, val);
}

/*
 * DBI and configuration registers are accessed without byte swapping: a 32-bit
 * access returns the register in CPU byte order, so on a big-endian CPU byte and
 * halfword accesses have to address the bytes of the register in big-endian
 * order within the 32-bit word. A read-modify-write of the whole word would
 * work too, but it clears RW1C bits next to the bytes that are written.
 */
static void __iomem *intel_pcie_xrx500_addr(void __iomem *addr, size_t size)
{
	if (IS_ENABLED(CONFIG_CPU_BIG_ENDIAN))
		return (void __iomem *)((uintptr_t)addr ^ (4 - size));

	return addr;
}

static u32 intel_pcie_xrx500_read(void __iomem *addr, size_t size)
{
	addr = intel_pcie_xrx500_addr(addr, size);

	if (size == 1)
		return readb(addr);
	if (size == 2)
		return readw(addr);

	return readl(addr);
}

static void intel_pcie_xrx500_write(void __iomem *addr, size_t size, u32 val)
{
	addr = intel_pcie_xrx500_addr(addr, size);

	if (size == 1)
		writeb(val, addr);
	else if (size == 2)
		writew(val, addr);
	else
		writel(val, addr);
}

static u32 intel_pcie_xrx500_read_dbi(struct dw_pcie *pci, void __iomem *base,
				      u32 reg, size_t size)
{
	return intel_pcie_xrx500_read(base + reg, size);
}

static void intel_pcie_xrx500_write_dbi(struct dw_pcie *pci, void __iomem *base,
					u32 reg, size_t size, u32 val)
{
	intel_pcie_xrx500_write(base + reg, size, val);
}

/* pci_generic_config_read() and write() have the same problem */
static int intel_pcie_xrx500_rd_conf(struct pci_bus *bus, unsigned int devfn,
				     int where, int size, u32 *val)
{
	void __iomem *addr = bus->ops->map_bus(bus, devfn, where);

	if (!addr) {
		PCI_SET_ERROR_RESPONSE(val);
		return PCIBIOS_DEVICE_NOT_FOUND;
	}

	*val = intel_pcie_xrx500_read(addr, size);

	return PCIBIOS_SUCCESSFUL;
}

static int intel_pcie_xrx500_wr_conf(struct pci_bus *bus, unsigned int devfn,
				     int where, int size, u32 val)
{
	void __iomem *addr = bus->ops->map_bus(bus, devfn, where);

	if (!addr)
		return PCIBIOS_DEVICE_NOT_FOUND;

	intel_pcie_xrx500_write(addr, size, val);

	return PCIBIOS_SUCCESSFUL;
}

static int intel_pcie_xrx500_rd_own_conf(struct pci_bus *bus, unsigned int devfn,
					 int where, int size, u32 *val)
{
	/* RC BAR0 and BAR1 are not usable on this controller. */
	if ((where & ~0x3) == PCI_BASE_ADDRESS_0 ||
	    (where & ~0x3) == PCI_BASE_ADDRESS_1) {
		*val = 0;
		return PCIBIOS_SUCCESSFUL;
	}

	return intel_pcie_xrx500_rd_conf(bus, devfn, where, size, val);
}

static struct pci_ops intel_pcie_xrx500_own_ops = {
	.map_bus	= dw_pcie_own_conf_map_bus,
	.read		= intel_pcie_xrx500_rd_own_conf,
	.write		= intel_pcie_xrx500_wr_conf,
};

static void __iomem *intel_pcie_xrx500_child_map_bus(struct pci_bus *bus,
						     unsigned int devfn,
						     int where)
{
	struct dw_pcie_rp *pp = bus->sysdata;

	/* A point-to-point link has exactly one device on it. */
	if (pci_is_root_bus(bus->parent) && PCI_SLOT(devfn) > 0)
		return NULL;

	if (!dw_pcie_link_up(to_dw_pcie_from_pp(pp)))
		return NULL;

	return pp->va_cfg0_base + (PCIE_XRX500_CFG_BUS(bus->number) |
				   PCIE_XRX500_CFG_DEV(PCI_SLOT(devfn)) |
				   PCIE_XRX500_CFG_FUNC(PCI_FUNC(devfn)) |
				   PCIE_XRX500_CFG_REG(where));
}

/*
 * This controller decodes the "config" window itself; there is no address
 * translation unit in the path, which is why the vendor devicetree says
 * "intel,iatu = <0>". Providing .child_ops at all is what tells
 * dw_pcie_setup_rc() so: it programs the iATU only when child_ops is still
 * the DesignWare default. The eight bus numbers the window decodes are also
 * why the devicetree bus-range must stop at 7 -- bus 8 would alias onto DBI.
 */
static struct pci_ops intel_pcie_xrx500_child_ops = {
	.map_bus	= intel_pcie_xrx500_child_map_bus,
	.read		= intel_pcie_xrx500_rd_conf,
	.write		= intel_pcie_xrx500_wr_conf,
};

/*
 * The byte swappers of the xRX500 are in the chip-top syscon: one bit for the
 * outbound data of each root complex, and the next one for the inbound data.
 * They are for a big-endian CPU. No known board swaps the outbound data.
 */
static void intel_pcie_endian_setup(struct intel_pcie *pcie)
{
	u32 outbound, inbound;

	if (!pcie->syscon)
		return;

	outbound = BIT(pcie->swap_bit);
	inbound = BIT(pcie->swap_bit + 1);

	regmap_update_bits(pcie->syscon, pcie->swap_reg, outbound | inbound,
			   pcie->inbound_swap ? inbound : 0);
}

static void intel_pcie_ltssm_enable(struct intel_pcie *pcie)
{
	pcie_app_wr_mask(pcie, PCIE_APP_CCR, PCIE_APP_CCR_LTSSM_ENABLE,
			 PCIE_APP_CCR_LTSSM_ENABLE);
}

static void intel_pcie_ltssm_disable(struct intel_pcie *pcie)
{
	pcie_app_wr_mask(pcie, PCIE_APP_CCR, PCIE_APP_CCR_LTSSM_ENABLE, 0);
}

static void intel_pcie_link_setup(struct intel_pcie *pcie)
{
	u32 val;
	u8 offset = dw_pcie_find_capability(&pcie->pci, PCI_CAP_ID_EXP);

	val = pcie_rc_cfg_rd(pcie, offset + PCI_EXP_LNKCTL);

	val &= ~(PCI_EXP_LNKCTL_LD | PCI_EXP_LNKCTL_ASPMC);
	pcie_rc_cfg_wr(pcie, offset + PCI_EXP_LNKCTL, val);
}

static void intel_pcie_init_n_fts(struct dw_pcie *pci)
{
	switch (pci->max_link_speed) {
	case 3:
		pci->n_fts[1] = PORT_AFR_N_FTS_GEN3;
		break;
	case 4:
		pci->n_fts[1] = PORT_AFR_N_FTS_GEN4;
		break;
	default:
		pci->n_fts[1] = PORT_AFR_N_FTS_GEN12_DFT;
		break;
	}
	pci->n_fts[0] = PORT_AFR_N_FTS_GEN12_DFT;
}

static int intel_pcie_ep_rst_init(struct intel_pcie *pcie)
{
	struct device *dev = pcie->pci.dev;
	int ret;

	pcie->reset_gpio = devm_gpiod_get(dev, "reset", GPIOD_OUT_LOW);
	if (IS_ERR(pcie->reset_gpio)) {
		ret = PTR_ERR(pcie->reset_gpio);
		if (ret != -EPROBE_DEFER)
			dev_err(dev, "Failed to request PCIe GPIO: %d\n", ret);
		return ret;
	}

	/* Make initial reset last for 100us */
	usleep_range(100, 200);

	return 0;
}

static void intel_pcie_core_rst_assert(struct intel_pcie *pcie)
{
	reset_control_assert(pcie->core_rst);
}

static void intel_pcie_core_rst_deassert(struct intel_pcie *pcie)
{
	/*
	 * One micro-second delay to make sure the reset pulse
	 * wide enough so that core reset is clean.
	 */
	udelay(1);
	reset_control_deassert(pcie->core_rst);

	/*
	 * Some SoC core reset also reset PHY, more delay needed
	 * to make sure the reset process is done.
	 */
	usleep_range(1000, 2000);
}

static void intel_pcie_device_rst_assert(struct intel_pcie *pcie)
{
	gpiod_set_value_cansleep(pcie->reset_gpio, 1);
}

static void intel_pcie_device_rst_deassert(struct intel_pcie *pcie)
{
	msleep(pcie->rst_intrvl);
	gpiod_set_value_cansleep(pcie->reset_gpio, 0);
}

static void intel_pcie_core_irq_enable(struct intel_pcie *pcie)
{
	pcie_app_wr(pcie, PCIE_APP_IRNEN, 0);
	pcie_app_wr(pcie, PCIE_APP_IRNCR, pcie->soc->irn_mask);
	pcie_app_wr(pcie, PCIE_APP_IRNEN, pcie->soc->irn_mask);
}

static void intel_pcie_core_irq_disable(struct intel_pcie *pcie)
{
	pcie_app_wr(pcie, PCIE_APP_IRNEN, 0);
	pcie_app_wr(pcie, PCIE_APP_IRNCR, pcie->soc->irn_mask);
}

static int intel_pcie_get_resources(struct platform_device *pdev)
{
	struct intel_pcie *pcie = platform_get_drvdata(pdev);
	struct dw_pcie *pci = &pcie->pci;
	struct device *dev = pci->dev;
	int ret;

	pcie->core_clk = devm_clk_get(dev, NULL);
	if (IS_ERR(pcie->core_clk)) {
		ret = PTR_ERR(pcie->core_clk);
		if (ret != -EPROBE_DEFER)
			dev_err(dev, "Failed to get clks: %d\n", ret);
		return ret;
	}

	if (pcie->soc->core_rst_optional)
		pcie->core_rst = devm_reset_control_get_optional_exclusive(dev,
									  NULL);
	else
		pcie->core_rst = devm_reset_control_get(dev, NULL);
	if (IS_ERR(pcie->core_rst)) {
		ret = PTR_ERR(pcie->core_rst);
		if (ret != -EPROBE_DEFER)
			dev_err(dev, "Failed to get resets: %d\n", ret);
		return ret;
	}

	ret = device_property_read_u32(dev, "reset-assert-ms",
				       &pcie->rst_intrvl);
	if (ret)
		pcie->rst_intrvl = RESET_INTERVAL_MS;

	pcie->app_base = devm_platform_ioremap_resource_byname(pdev, "app");
	if (IS_ERR(pcie->app_base))
		return PTR_ERR(pcie->app_base);

	pcie->phy = devm_phy_get(dev, "pcie");
	if (IS_ERR(pcie->phy)) {
		ret = PTR_ERR(pcie->phy);
		if (ret != -EPROBE_DEFER)
			dev_err(dev, "Couldn't get pcie-phy: %d\n", ret);
		return ret;
	}

	if (pcie->soc->needs_endian_syscon) {
		unsigned int args[2];

		pcie->syscon = syscon_regmap_lookup_by_phandle_args(dev->of_node,
								    "intel,syscon",
								    ARRAY_SIZE(args),
								    args);
		if (IS_ERR(pcie->syscon))
			return dev_err_probe(dev, PTR_ERR(pcie->syscon),
					     "failed to get the syscon\n");
		if (args[1] > 30)
			return dev_err_probe(dev, -EINVAL, "invalid swap bit\n");

		pcie->swap_reg = args[0];
		pcie->swap_bit = args[1];
		pcie->inbound_swap = IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) &&
			!device_property_read_bool(dev, "intel,no-inbound-swap");
	}

	return 0;
}

static int intel_pcie_wait_l2(struct intel_pcie *pcie)
{
	u32 value;
	int ret;
	struct dw_pcie *pci = &pcie->pci;

	if (pci->max_link_speed < 3)
		return 0;

	/* Send PME_TURN_OFF message */
	pcie_app_wr_mask(pcie, PCIE_APP_MSG_CR, PCIE_APP_MSG_XMT_PM_TURNOFF,
			 PCIE_APP_MSG_XMT_PM_TURNOFF);

	/* Read PMC status and wait for falling into L2 link state */
	ret = readl_poll_timeout(pcie->app_base + PCIE_APP_PMC, value,
				 value & PCIE_APP_PMC_IN_L2, 20,
				 jiffies_to_usecs(5 * HZ));
	if (ret)
		dev_err(pcie->pci.dev, "PCIe link enter L2 timeout!\n");

	return ret;
}

static void intel_pcie_turn_off(struct intel_pcie *pcie)
{
	if (dw_pcie_link_up(&pcie->pci))
		intel_pcie_wait_l2(pcie);

	/* Put endpoint device in reset state */
	intel_pcie_device_rst_assert(pcie);
	pcie_rc_cfg_wr_mask(pcie, PCI_COMMAND, PCI_COMMAND_MEMORY, 0);
}

static int intel_pcie_start_link(struct dw_pcie *pci)
{
	struct intel_pcie *pcie = dev_get_drvdata(pci->dev);

	intel_pcie_device_rst_deassert(pcie);
	intel_pcie_ltssm_enable(pcie);

	return 0;
}

static int intel_pcie_host_setup(struct intel_pcie *pcie)
{
	int ret;
	struct dw_pcie *pci = &pcie->pci;

	/*
	 * Configure the chiptop byte swappers before anything else touches the
	 * controller: they sit in the path the DBI and configuration windows
	 * ride on, and the syscon block they live in is reachable while the
	 * core is still in reset and its clock still gated. The vendor BSP
	 * does this once in probe and never again, so its setting does not
	 * survive a suspend/resume cycle; doing it here covers ->init and
	 * intel_pcie_resume_noirq() alike.
	 */
	intel_pcie_endian_setup(pcie);

	intel_pcie_core_rst_assert(pcie);
	intel_pcie_device_rst_assert(pcie);
	intel_pcie_core_rst_deassert(pcie);

	/* Controller clock must be provided earlier than PHY */
	ret = clk_prepare_enable(pcie->core_clk);
	if (ret) {
		dev_err(pcie->pci.dev, "Core clock enable failed: %d\n", ret);
		goto clk_err;
	}

	ret = phy_init(pcie->phy);
	if (ret)
		goto phy_err;

	intel_pcie_ltssm_disable(pcie);
	intel_pcie_link_setup(pcie);
	intel_pcie_init_n_fts(pci);

	dw_pcie_upconfig_setup(pci);

	intel_pcie_core_irq_enable(pcie);

	return 0;

phy_err:
	clk_disable_unprepare(pcie->core_clk);
clk_err:
	intel_pcie_core_rst_assert(pcie);

	return ret;
}

static void __intel_pcie_remove(struct intel_pcie *pcie)
{
	intel_pcie_core_irq_disable(pcie);
	intel_pcie_turn_off(pcie);
	clk_disable_unprepare(pcie->core_clk);
	intel_pcie_core_rst_assert(pcie);
	phy_exit(pcie->phy);
}

static void intel_pcie_remove(struct platform_device *pdev)
{
	struct intel_pcie *pcie = platform_get_drvdata(pdev);
	struct dw_pcie_rp *pp = &pcie->pci.pp;

	dw_pcie_host_deinit(pp);
	__intel_pcie_remove(pcie);
}

static int intel_pcie_suspend_noirq(struct device *dev)
{
	struct intel_pcie *pcie = dev_get_drvdata(dev);
	int ret;

	intel_pcie_core_irq_disable(pcie);
	ret = intel_pcie_wait_l2(pcie);
	if (ret)
		return ret;

	phy_exit(pcie->phy);
	clk_disable_unprepare(pcie->core_clk);
	return ret;
}

static int intel_pcie_resume_noirq(struct device *dev)
{
	struct intel_pcie *pcie = dev_get_drvdata(dev);

	return intel_pcie_host_setup(pcie);
}

static int intel_pcie_rc_init(struct dw_pcie_rp *pp)
{
	struct dw_pcie *pci = to_dw_pcie_from_pp(pp);
	struct intel_pcie *pcie = dev_get_drvdata(pci->dev);

	return intel_pcie_host_setup(pcie);
}

static const struct dw_pcie_ops intel_pcie_ops = {
	.start_link = intel_pcie_start_link,
};

static const struct dw_pcie_host_ops intel_pcie_dw_ops = {
	.init = intel_pcie_rc_init,
};

/*
 * The MSI receiver of DesignWare is not there on this family. MSI needs the
 * separate controller which "msi-parent" points to, without it there is only
 * INTx: INTA-D reach the GIC over their own lines.
 */
static int intel_pcie_xrx500_msi_init(struct dw_pcie_rp *pp)
{
	return 0;
}

static int intel_pcie_xrx500_rc_init(struct dw_pcie_rp *pp)
{
	pp->bridge->ops = &intel_pcie_xrx500_own_ops;
	pp->bridge->child_ops = &intel_pcie_xrx500_child_ops;

	return intel_pcie_rc_init(pp);
}

static const struct dw_pcie_ops intel_pcie_xrx500_ops = {
	.start_link	= intel_pcie_start_link,
	.read_dbi	= intel_pcie_xrx500_read_dbi,
	.write_dbi	= intel_pcie_xrx500_write_dbi,
};

static const struct dw_pcie_host_ops intel_pcie_xrx500_dw_ops = {
	.init = intel_pcie_xrx500_rc_init,
	.msi_init = intel_pcie_xrx500_msi_init,
};

static const struct intel_pcie_soc lgm_pcie_soc = {
	.dw_pcie_ops		= &intel_pcie_ops,
	.host_ops		= &intel_pcie_dw_ops,
	.irn_mask		= PCIE_APP_IRN_INT,
};

static const struct intel_pcie_soc xrx500_pcie_soc = {
	.dw_pcie_ops		= &intel_pcie_xrx500_ops,
	.host_ops		= &intel_pcie_xrx500_dw_ops,
	/* Unmask the INTx sources and nothing else. */
	.irn_mask		= PCIE_APP_IRN_INTX,
	/*
	 * No core reset of its own: the controller leaves reset with the block
	 * it sits in, and the vendor devicetree describes no "resets" here.
	 */
	.core_rst_optional	= true,
	/*
	 * The controller decodes the "config" window itself; it is not
	 * ECAM-shaped, so the bus number is masked to three bits and
	 * bus-range stops at 7.
	 */
	.native_ecam		= true,
	/*
	 * Byte swapping for this SoC is in the chiptop syscon rather than in
	 * the controller, so an absent regmap is not a missing nicety, it is a
	 * datapath left in an unknown endianness. See intel_pcie_get_resources().
	 */
	.needs_endian_syscon	= true,
};

static int intel_pcie_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct intel_pcie *pcie;
	struct dw_pcie_rp *pp;
	struct resource *res;
	struct dw_pcie *pci;
	int ret;

	pcie = devm_kzalloc(dev, sizeof(*pcie), GFP_KERNEL);
	if (!pcie)
		return -ENOMEM;

	pcie->soc = device_get_match_data(dev);
	if (!pcie->soc)
		return -ENODEV;

	platform_set_drvdata(pdev, pcie);
	pci = &pcie->pci;
	pci->dev = dev;
	pci->use_parent_dt_ranges = true;
	pp = &pci->pp;

	ret = intel_pcie_get_resources(pdev);
	if (ret)
		return ret;

	ret = intel_pcie_ep_rst_init(pcie);
	if (ret)
		return ret;

	pci->ops = pcie->soc->dw_pcie_ops;
	pp->ops = pcie->soc->host_ops;
	pp->native_ecam = pcie->soc->native_ecam;

	/*
	 * If the 'atu' region is not available in the devicetree, use the
	 * default offset from DBI region for backwards compatibility. The
	 * 'atu' region should always be specified in the devicetree, as
	 * this is a hardware-specific address that should not be defined
	 * in the driver.
	 */
	res = platform_get_resource_byname(pdev, IORESOURCE_MEM, "atu");
	if (!res) {
		res = platform_get_resource_byname(pdev, IORESOURCE_MEM, "dbi");
		pci->dbi_base = devm_pci_remap_cfg_resource(pci->dev, res);
		if (IS_ERR(pci->dbi_base))
			return PTR_ERR(pci->dbi_base);

		pci->dbi_phys_addr = res->start;
		pci->atu_base = devm_ioremap(dev, res->start + 0xC0000, SZ_4K);
		if (!pci->atu_base) {
			dev_err(dev, "failed to remap ATU space\n");
			return -ENOMEM;
		}

		pci->atu_size = SZ_4K;
		pci->atu_phys_addr = res->start + 0xC0000;
		/* The xRX500 has no ATU which the device tree could describe */
		if (!pcie->soc->native_ecam)
			dev_warn(dev, "ATU region not specified in DT. Using default offset\n");
	}

	ret = dw_pcie_host_init(pp);
	if (ret) {
		dev_err(dev, "Cannot initialize host\n");
		return ret;
	}

	return 0;
}

static const struct dev_pm_ops intel_pcie_pm_ops = {
	NOIRQ_SYSTEM_SLEEP_PM_OPS(intel_pcie_suspend_noirq,
				  intel_pcie_resume_noirq)
};

static const struct of_device_id of_intel_pcie_match[] = {
	{ .compatible = "intel,lgm-pcie", .data = &lgm_pcie_soc },
	{ .compatible = "intel,grx500-pcie", .data = &xrx500_pcie_soc },
	{}
};

static struct platform_driver intel_pcie_driver = {
	.probe = intel_pcie_probe,
	.remove = intel_pcie_remove,
	.driver = {
		.name = "intel-gw-pcie",
		.of_match_table = of_intel_pcie_match,
		.pm = &intel_pcie_pm_ops,
	},
};
builtin_platform_driver(intel_pcie_driver);
