/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#ifndef _DT_BINDINGS_CLOCK_INTEL_GRX500_CGU_H
#define _DT_BINDINGS_CLOCK_INTEL_GRX500_CGU_H

/* PLLs, and the clocks that come from their dividers */
#define GRX500_CLK_PLL0A	0
#define GRX500_CLK_PLL0B	1
#define GRX500_CLK_CPU		2
#define GRX500_CLK_CBM		3
#define GRX500_CLK_NGI		4
#define GRX500_CLK_SSX4		5
#define GRX500_CLK_PAE		6
#define GRX500_CLK_GSWIP	7
#define GRX500_CLK_DDR		8
#define GRX500_CLK_PCIE_PHY	9

/* Gates for the clocks of the peripherals */
#define GRX500_CLK_VCODEC	10
#define GRX500_CLK_DMA0		11
#define GRX500_CLK_USB0		12
#define GRX500_CLK_SPI1		13
#define GRX500_CLK_SPI0		14
#define GRX500_CLK_GATE_CBM	15
#define GRX500_CLK_EBU		16
#define GRX500_CLK_SSO		17
#define GRX500_CLK_GPTC0	18
#define GRX500_CLK_GPTC1	19
#define GRX500_CLK_GPTC2	20
#define GRX500_CLK_UART		21
#define GRX500_CLK_EIP97	22
#define GRX500_CLK_EIP123	23
#define GRX500_CLK_TOE		24
#define GRX500_CLK_MPE		25
#define GRX500_CLK_TDM		26
#define GRX500_CLK_GATE_PAE	27
#define GRX500_CLK_USB1		28
#define GRX500_CLK_GATE_GSWIP	29
#define GRX500_CLK_PCIE0	30
#define GRX500_CLK_PCIE1	31
#define GRX500_CLK_PCIE2	32

#endif
