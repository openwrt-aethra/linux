// SPDX-License-Identifier: GPL-2.0-only
/*
 * PCIe MSI controller of the Intel GRX500 (xRX500) SoCs
 *
 * Each PCIe root complex has one of these next to it. It compares the address
 * and the data of the memory writes to a window of its own with a table, and
 * pulses the line of the interrupt controller selected by the entry which
 * matches.
 */

#include <linux/bitfield.h>
#include <linux/bitmap.h>
#include <linux/cleanup.h>
#include <linux/clk.h>
#include <linux/io.h>
#include <linux/irqchip/irq-msi-lib.h>
#include <linux/irqdomain.h>
#include <linux/mod_devicetable.h>
#include <linux/msi.h>
#include <linux/mutex.h>
#include <linux/of_irq.h>
#include <linux/platform_device.h>
#include <linux/property.h>

#define PIC_TABLE(n)		(4 * (n))
#define PIC_TABLE_DISABLE	BIT(31)
#define PIC_TABLE_INT_LINE	GENMASK(30, 28)
#define PIC_TABLE_MSG_ADDR	GENMASK(27, 16)
#define PIC_TABLE_MSG_DATA	GENMASK(15, 0)
#define PIC_ENDIAN		0x40
#define PIC_ENDIAN_BIG		BIT(0)
#define PIC_NUM_ENTRIES		16

/* The bits of the message address that are compared with the table entries */
#define PIC_MSI_ADDR_MATCH	GENMASK(23, 12)

/* The controller can drive eight interrupt lines: use one per vector */
#define PIC_NUM_VECTORS		8

/*
 * The message data of vector 0. The value is arbitrary, but Multiple Message
 * MSI needs the bits that select the vector to be zero.
 */
#define PIC_MSI_DATA		0x4ae0

struct grx500_msi {
	void __iomem		*base;
	phys_addr_t		msi_addr;
	struct irq_fwspec	parent[PIC_NUM_VECTORS];
	struct mutex		lock;	/* Protects used */
	DECLARE_BITMAP(used, PIC_NUM_VECTORS);
};

static void grx500_msi_enable(struct grx500_msi *msi, unsigned int vector)
{
	u32 addr = FIELD_GET(PIC_MSI_ADDR_MATCH, msi->msi_addr);

	writel(FIELD_PREP(PIC_TABLE_INT_LINE, vector) |
	       FIELD_PREP(PIC_TABLE_MSG_ADDR, addr) |
	       FIELD_PREP(PIC_TABLE_MSG_DATA, PIC_MSI_DATA + vector),
	       msi->base + PIC_TABLE(vector));
}

static void grx500_msi_disable(struct grx500_msi *msi, unsigned int entry)
{
	writel(PIC_TABLE_DISABLE, msi->base + PIC_TABLE(entry));
}

static void grx500_msi_compose_msg(struct irq_data *data, struct msi_msg *msg)
{
	struct grx500_msi *msi = irq_data_get_irq_chip_data(data);

	msg->address_hi = upper_32_bits(msi->msi_addr);
	msg->address_lo = lower_32_bits(msi->msi_addr);
	msg->data = PIC_MSI_DATA + data->hwirq;
}

static const struct irq_chip grx500_msi_chip = {
	.name			= "GRX500-MSI",
	.irq_ack		= irq_chip_ack_parent,
	.irq_mask		= irq_chip_mask_parent,
	.irq_unmask		= irq_chip_unmask_parent,
	.irq_set_affinity	= irq_chip_set_affinity_parent,
	.irq_compose_msi_msg	= grx500_msi_compose_msg,
};

static int grx500_msi_alloc(struct irq_domain *domain, unsigned int virq,
			    unsigned int nr_irqs, void *arg)
{
	struct grx500_msi *msi = domain->host_data;
	struct irq_fwspec fwspec;
	struct irq_data *parent;
	unsigned int i;
	int vector, ret;

	scoped_guard(mutex, &msi->lock)
		vector = bitmap_find_free_region(msi->used, PIC_NUM_VECTORS,
						 order_base_2(nr_irqs));
	if (vector < 0)
		return -ENOSPC;

	for (i = 0; i < nr_irqs; i++) {
		fwspec = msi->parent[vector + i];
		ret = irq_domain_alloc_irqs_parent(domain, virq + i, 1, &fwspec);
		if (ret)
			goto err_free;

		/*
		 * The controller only pulses the line, the interrupt controller
		 * has to latch it. The trigger type of the device tree is not
		 * applied to interrupts which are allocated like this.
		 */
		parent = irq_domain_get_irq_data(domain->parent, virq + i);
		ret = parent->chip->irq_set_type(parent, IRQ_TYPE_EDGE_RISING);
		if (ret) {
			irq_domain_free_irqs_parent(domain, virq + i, 1);
			goto err_free;
		}

		irq_domain_set_hwirq_and_chip(domain, virq + i, vector + i,
					      &grx500_msi_chip, msi);
		grx500_msi_enable(msi, vector + i);
	}

	return 0;

err_free:
	while (i--) {
		grx500_msi_disable(msi, vector + i);
		irq_domain_free_irqs_parent(domain, virq + i, 1);
	}

	scoped_guard(mutex, &msi->lock)
		bitmap_release_region(msi->used, vector, order_base_2(nr_irqs));

	return ret;
}

static void grx500_msi_free(struct irq_domain *domain, unsigned int virq,
			    unsigned int nr_irqs)
{
	struct irq_data *data = irq_domain_get_irq_data(domain, virq);
	struct grx500_msi *msi = domain->host_data;
	unsigned int vector = data->hwirq;
	unsigned int i;

	for (i = 0; i < nr_irqs; i++)
		grx500_msi_disable(msi, vector + i);

	irq_domain_free_irqs_parent(domain, virq, nr_irqs);

	scoped_guard(mutex, &msi->lock)
		bitmap_release_region(msi->used, vector, order_base_2(nr_irqs));
}

static const struct irq_domain_ops grx500_msi_domain_ops = {
	.select	= msi_lib_irq_domain_select,
	.alloc	= grx500_msi_alloc,
	.free	= grx500_msi_free,
};

static const struct msi_parent_ops grx500_msi_parent_ops = {
	.required_flags		= MSI_FLAG_USE_DEF_DOM_OPS |
				  MSI_FLAG_USE_DEF_CHIP_OPS |
				  MSI_FLAG_PCI_MSI_MASK_PARENT,
	.supported_flags	= MSI_GENERIC_FLAGS_MASK |
				  MSI_FLAG_MULTI_PCI_MSI |
				  MSI_FLAG_PCI_MSIX,
	.chip_flags		= MSI_CHIP_FLAG_SET_ACK,
	.bus_select_token	= DOMAIN_BUS_NEXUS,
	.bus_select_mask	= MATCH_PCI_MSI,
	.prefix			= "GRX500-",
	.init_dev_msi_info	= msi_lib_init_dev_msi_info,
};

static int grx500_msi_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct irq_domain_info info = {
		.fwnode	= dev_fwnode(dev),
		.ops	= &grx500_msi_domain_ops,
		.size	= PIC_NUM_VECTORS,
	};
	struct of_phandle_args args;
	struct grx500_msi *msi;
	struct resource *res;
	struct clk *clk;
	unsigned int i;
	bool swap;
	int ret;

	msi = devm_kzalloc(dev, sizeof(*msi), GFP_KERNEL);
	if (!msi)
		return -ENOMEM;

	msi->base = devm_platform_ioremap_resource_byname(pdev, "pic");
	if (IS_ERR(msi->base))
		return PTR_ERR(msi->base);

	res = platform_get_resource_byname(pdev, IORESOURCE_MEM, "msi");
	if (!res)
		return dev_err_probe(dev, -EINVAL, "no MSI window\n");
	msi->msi_addr = res->start;

	for (i = 0; i < PIC_NUM_VECTORS; i++) {
		ret = of_irq_parse_one(dev->of_node, i, &args);
		if (ret)
			return dev_err_probe(dev, ret, "missing interrupt %u\n", i);

		of_phandle_args_to_fwspec(args.np, args.args, args.args_count,
					  &msi->parent[i]);
		of_node_put(args.np);
	}

	info.parent = irq_find_matching_fwspec(&msi->parent[0], DOMAIN_BUS_ANY);
	if (!info.parent)
		return dev_err_probe(dev, -EPROBE_DEFER, "no interrupt parent\n");
	info.host_data = msi;

	clk = devm_clk_get_enabled(dev, NULL);
	if (IS_ERR(clk))
		return dev_err_probe(dev, PTR_ERR(clk),
				     "failed to enable the clock\n");

	ret = devm_mutex_init(dev, &msi->lock);
	if (ret)
		return ret;

	for (i = 0; i < PIC_NUM_ENTRIES; i++)
		grx500_msi_disable(msi, i);

	/* The messages go through the inbound swapper of the root complex */
	swap = IS_ENABLED(CONFIG_CPU_BIG_ENDIAN) &&
	       !device_property_read_bool(dev, "intel,no-inbound-swap");
	writel(swap ? PIC_ENDIAN_BIG : 0, msi->base + PIC_ENDIAN);

	if (!msi_create_parent_irq_domain(&info, &grx500_msi_parent_ops))
		return dev_err_probe(dev, -ENOMEM, "failed to create the MSI domain\n");

	return 0;
}

static const struct of_device_id grx500_msi_of_match[] = {
	{ .compatible = "intel,grx500-msi-pic" },
	{ }
};

static struct platform_driver grx500_msi_driver = {
	.probe = grx500_msi_probe,
	.driver = {
		.name			= "grx500-msi",
		.of_match_table		= grx500_msi_of_match,
		/* The domain is in use as long as there are PCI devices */
		.suppress_bind_attrs	= true,
	},
};
builtin_platform_driver(grx500_msi_driver);
