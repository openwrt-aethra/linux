// SPDX-License-Identifier: GPL-2.0-only
/*
 * Intel GRX500 support
 */

#include <linux/init.h>
#include <linux/io.h>
#include <linux/of.h>
#include <linux/types.h>

#include <asm/pgtable-bits.h>

/*
 * Bus masters reach the RAM through the caches when they use the IOCU window at
 * 0xc0000000. Each of them has a register with the cache attribute for these
 * accesses. The reset value is not coherent.
 */
#define GRX500_GCR_CUSTOM		0x123f0000
#define GRX500_GCR_CUSTOM_SIZE		0x100
#define GRX500_GCR_CCA_IC_MREQ(id)	(0x18 + (id) * 4)
#define GRX500_IOCU_MASTERS		32

static int __init grx500_iocu_init(void)
{
	void __iomem *gcr;
	int id;

	if (!of_machine_is_compatible("intel,grx500"))
		return 0;

	gcr = ioremap(GRX500_GCR_CUSTOM, GRX500_GCR_CUSTOM_SIZE);
	if (!gcr)
		return -ENOMEM;

	for (id = 0; id < GRX500_IOCU_MASTERS; id++)
		__raw_writel(_CACHE_CACHABLE_COW >> _CACHE_SHIFT,
			     gcr + GRX500_GCR_CCA_IC_MREQ(id));

	iounmap(gcr);

	return 0;
}
arch_initcall(grx500_iocu_init);
