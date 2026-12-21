// SPDX-License-Identifier: GPL-2.0-only
/*
 * Start the secondary CPUs of the Intel GRX500 through its boot firmware
 *
 * Copyright (C) 2009-2015 Lantiq Deutschland GmbH
 * Copyright (C) 2016 Intel Corporation.
 *
 * The boot loader leaves the other VPEs of the two interAptiv cores waiting
 * in its code, already in the coherent domain. Each one has a slot in a
 * mailbox at the start of the RAM, and starts at the address found there when
 * its doorbell, a shared interrupt of the GIC, rings.
 */

#define pr_fmt(fmt) "smp-grx500: " fmt

#include <linux/init.h>
#include <linux/of.h>
#include <linux/sched/task_stack.h>
#include <linux/smp.h>
#include <linux/string.h>

#include <asm/addrspace.h>
#include <asm/mips-cps.h>
#include <asm/mips_mt.h>
#include <asm/mipsmtregs.h>
#include <asm/smp-ops.h>
#include <asm/time.h>

#define GRX500_NR_CPUS		4
#define GRX500_VPES_PER_CORE	2
#define GRX500_MAILBOX		0x20000000

#define GRX500_FW_WAITING	8	/* status: waits for a message */
#define GRX500_FW_CPU_START	1	/* msg_id */

struct grx500_mailbox {
	/* written by the firmware */
	u32 status;
	u32 fw_info;
	/* written by Linux */
	u32 msg_id;
	u32 start_addr;
	u32 sp;
	u32 gp;
	u32 a0;
	u32 unused[37];
};
static_assert(sizeof(struct grx500_mailbox) == 0xb0);

/* The shared interrupts on which the firmware waits */
static const u8 grx500_doorbell[GRX500_NR_CPUS] = { 0, 20, 21, 85 };

static struct grx500_mailbox *grx500_mailbox(unsigned int cpu)
{
	/* the firmware uses the uncached alias as well */
	return (struct grx500_mailbox *)CKSEG1ADDR(GRX500_MAILBOX) + cpu;
}

static bool grx500_cpu_waiting(unsigned int cpu)
{
	return READ_ONCE(grx500_mailbox(cpu)->status) == GRX500_FW_WAITING;
}

static void __init grx500_smp_setup(void)
{
	unsigned int cpu;

	/*
	 * The other CPUs take over the cache attribute of this one, so do not
	 * rely on the boot loader to have set a coherent one (CWB).
	 */
	change_c0_config(CONF_CM_CMASK, CONF_CM_CACHABLE_COW);

	smp_num_siblings = GRX500_VPES_PER_CORE;

	/* CPU numbers must not have holes: stop at the first one missing */
	for (cpu = 0; cpu < min(GRX500_NR_CPUS, NR_CPUS); cpu++) {
		if (cpu && !grx500_cpu_waiting(cpu)) {
			pr_warn("CPU%u does not wait in the firmware\n", cpu);
			break;
		}

		cpu_set_cluster(&cpu_data[cpu], 0);
		cpu_set_core(&cpu_data[cpu], cpu / GRX500_VPES_PER_CORE);
		cpu_set_vpe_id(&cpu_data[cpu], cpu % GRX500_VPES_PER_CORE);
		set_cpu_possible(cpu, true);
		set_cpu_present(cpu, true);
		__cpu_number_map[cpu] = cpu;
		__cpu_logical_map[cpu] = cpu;
	}
}

static void __init grx500_prepare_cpus(unsigned int max_cpus)
{
	mips_mt_set_cpuoptions();
}

static int grx500_boot_secondary(int cpu, struct task_struct *idle)
{
	struct grx500_mailbox *mbox = grx500_mailbox(cpu);
	unsigned int intr = grx500_doorbell[cpu];

	memset_io((void __iomem *)&mbox->msg_id, 0,
		  sizeof(*mbox) - offsetof(struct grx500_mailbox, msg_id));
	WRITE_ONCE(mbox->start_addr, (unsigned long)&smp_bootstrap);
	WRITE_ONCE(mbox->sp, __KSTK_TOS(idle));
	WRITE_ONCE(mbox->gp, (unsigned long)task_thread_info(idle));
	WRITE_ONCE(mbox->msg_id, GRX500_FW_CPU_START);

	/* The message has to be complete before the doorbell rings */
	wmb();

	/* The GIC driver has reset the interrupt, but not its routing */
	change_gic_trig(intr, GIC_TRIG_EDGE);
	write_gic_smask(intr);
	write_gic_wedge(GIC_WEDGE_RW | intr);

	return 0;
}

static void grx500_init_secondary(void)
{
	/* The doorbell has done its duty */
	write_gic_rmask(grx500_doorbell[smp_processor_id()]);

	change_c0_status(ST0_IM, STATUSF_IP2 | STATUSF_IP3 | STATUSF_IP4 |
				 STATUSF_IP5 | STATUSF_IP6 | STATUSF_IP7);
}

static void grx500_smp_finish(void)
{
	write_c0_compare(read_c0_count() + (8 * mips_hpt_frequency / HZ));
	local_irq_enable();
}

static const struct plat_smp_ops grx500_smp_ops = {
	.smp_setup		= grx500_smp_setup,
	.prepare_cpus		= grx500_prepare_cpus,
	.boot_secondary		= grx500_boot_secondary,
	.init_secondary		= grx500_init_secondary,
	.smp_finish		= grx500_smp_finish,
	.send_ipi_single	= mips_smp_send_ipi_single,
	.send_ipi_mask		= mips_smp_send_ipi_mask,
};

int __init register_grx500_smp_ops(void)
{
	if (!of_machine_is_compatible("intel,grx500") || !grx500_cpu_waiting(1))
		return -ENODEV;

	register_smp_ops(&grx500_smp_ops);

	return 0;
}
