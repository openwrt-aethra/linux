/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ASM_MACH_GRX500_SPACES_H
#define _ASM_MACH_GRX500_SPACES_H

/*
 * Physical memory map of the GRX500 as seen through the TLB and by DMA
 * masters:
 *
 *   0x00000000 - 0x0fffffff  alias of the first 256 MiB of the DDR
 *   0x10000000 - 0x1fffffff  peripherals, boot ROM and SPL scratch RAM
 *   0x20000000 - 0x9fffffff  DDR
 *
 * kseg0 and kseg1 reach the DDR through the alias. The kernel uses kseg0 for its
 * lowmem, but the physical addresses must be the real ones, as they end up in
 * TLB entries and DMA descriptors.
 */
#define PHYS_OFFSET		_AC(0x20000000, UL)
#define PAGE_OFFSET		_AC(0x80000000, UL)
#define CAC_PHYS_OFFSET		PHYS_OFFSET

/* Behind the alias, kseg0 and kseg1 reach the peripherals instead of DDR */
#define HIGHMEM_START		_AC(0x30000000, UL)

/*
 * Uncached alias of DDR is kseg1, i.e. UNCAC_BASE + physical address must
 * land at 0xa0000000 + (physical address - PHYS_OFFSET).
 */
#define UNCAC_BASE		(_AC(0xa0000000, UL) - PHYS_OFFSET)

#include <asm/mach-generic/spaces.h>

#endif /* _ASM_MACH_GRX500_SPACES_H */
