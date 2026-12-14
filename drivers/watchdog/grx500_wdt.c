// SPDX-License-Identifier: GPL-2.0-only
/*
 * Watchdog of the Intel GRX500 SoC
 *
 * The SoC uses the watchdogs of the MIPS GIC, there is one in each VP. All of
 * them run, and each CPU restarts its own: a single CPU that hangs is enough
 * for a reset. In the "second countdown" mode a watchdog raises an interrupt
 * and starts again when it expires for the first time, and asks for a reset
 * when it expires again. The reset controller unit decides whether the request
 * resets the SoC. The interrupt of the first expiry is the pretimeout.
 */

#include <linux/bitfield.h>
#include <linux/cleanup.h>
#include <linux/clk.h>
#include <linux/cpu.h>
#include <linux/cpuhotplug.h>
#include <linux/interrupt.h>
#include <linux/math64.h>
#include <linux/mod_devicetable.h>
#include <linux/moduleparam.h>
#include <linux/of.h>
#include <linux/percpu.h>
#include <linux/platform_device.h>
#include <linux/regmap.h>
#include <linux/smp.h>
#include <linux/mfd/syscon.h>
#include <linux/watchdog.h>

#include <asm/mips-cps.h>

#define GRX500_RCU_RST_STAT		0x14
#define GRX500_RCU_RST_STAT_WDT		BIT(31)

/* One bit for each VP */
#define GRX500_RCU_WDT_RST_EN		0x50

#define GRX500_WDT_COUNTDOWNS		2
#define GRX500_WDT_DEFAULT_TIMEOUT	30

/* Keep counting while the CPU is in WAIT. Writing WDINTR clears it. */
#define GRX500_WDT_CONFIG						   \
	(FIELD_PREP(GIC_VX_WD_CONFIG0_TYPE, GIC_VX_WD_CONFIG0_TYPE_SCD) |  \
	 GIC_VX_WD_CONFIG0_NWAIT | GIC_VX_WD_CONFIG0_WDINTR)

struct grx500_wdt {
	struct watchdog_device wdd;
	unsigned long rate;
	u32 ticks;
	int irq;	/* of the first expiry, 0 if there is none */
	bool running;	/* Protected by the CPU hotplug lock */
};

/* There is only one, for the callbacks of the CPU hotplug */
static struct grx500_wdt *grx500_wdt;

/* The cookie of the per CPU interrupt, and the time each CPU has left */
static DEFINE_PER_CPU(struct grx500_wdt *, grx500_wdt_irq_data);
static DEFINE_PER_CPU(u64, grx500_wdt_ticks_left);

static bool nowayout = WATCHDOG_NOWAYOUT;
module_param(nowayout, bool, 0);
MODULE_PARM_DESC(nowayout, "Watchdog cannot be stopped once started (default="
		 __MODULE_STRING(WATCHDOG_NOWAYOUT) ")");

/*
 * The registers belong to the CPU which accesses them. These functions run on
 * every CPU.
 */
static void grx500_wdt_load(void *data)
{
	struct grx500_wdt *wdt = data;

	write_gic_vl_wd_initial0(wdt->ticks);
	/* Every write to this register restarts the countdown */
	write_gic_vl_wd_config0(GRX500_WDT_CONFIG | GIC_VX_WD_CONFIG0_START);
	/* The handler of the first expiry has disabled it */
	if (wdt->irq)
		enable_percpu_irq(wdt->irq, IRQ_TYPE_NONE);
}

static void grx500_wdt_halt(void *data)
{
	struct grx500_wdt *wdt = data;

	write_gic_vl_wd_config0(GRX500_WDT_CONFIG);
	if (wdt->irq)
		disable_percpu_irq(wdt->irq);
}

/*
 * A watchdog has expired for the first time. The next time resets the SoC.
 *
 * The interrupt stays pending: clearing it would start the first countdown
 * again, and the SoC would never be reset.
 */
static irqreturn_t grx500_wdt_pretimeout(int irq, void *data)
{
	struct grx500_wdt *wdt = *(struct grx500_wdt **)data;

	disable_percpu_irq(irq);
	pr_crit("watchdog of CPU%u expired, the SoC is going to be reset\n",
		smp_processor_id());
	watchdog_notify_pretimeout(&wdt->wdd);

	return IRQ_HANDLED;
}

static void grx500_wdt_read(void *data)
{
	struct grx500_wdt *wdt = data;
	u64 ticks = read_gic_vl_wd_count0();

	/* Unless the first countdown is over, a second one follows */
	if (!(read_gic_vl_wd_config0() & GIC_VX_WD_CONFIG0_WDINTR))
		ticks += wdt->ticks;

	this_cpu_write(grx500_wdt_ticks_left, ticks);
}

/* The first watchdog to expire for the second time resets the SoC */
static unsigned int grx500_wdt_get_timeleft(struct watchdog_device *wdd)
{
	struct grx500_wdt *wdt = watchdog_get_drvdata(wdd);
	u64 ticks = U64_MAX;
	unsigned int cpu;

	guard(cpus_read_lock)();
	on_each_cpu(grx500_wdt_read, wdt, 1);
	for_each_online_cpu(cpu)
		ticks = min(ticks, per_cpu(grx500_wdt_ticks_left, cpu));

	return div64_ul(ticks, wdt->rate);
}

static void grx500_wdt_is_running(void *data)
{
	bool *running = data;

	if (read_gic_vl_wd_config0() & GIC_VX_WD_CONFIG0_START)
		WRITE_ONCE(*running, true);
}

/*
 * This is also the ping: each CPU has to restart its own watchdog.
 *
 * This waits for all CPUs. If one of them hangs, it does not return and the
 * watchdogs of the others expire as well.
 */
static int grx500_wdt_start(struct watchdog_device *wdd)
{
	struct grx500_wdt *wdt = watchdog_get_drvdata(wdd);

	guard(cpus_read_lock)();
	wdt->running = true;
	on_each_cpu(grx500_wdt_load, wdt, 1);

	return 0;
}

static int grx500_wdt_stop(struct watchdog_device *wdd)
{
	struct grx500_wdt *wdt = watchdog_get_drvdata(wdd);

	guard(cpus_read_lock)();
	wdt->running = false;
	on_each_cpu(grx500_wdt_halt, wdt, 1);

	return 0;
}

static int grx500_wdt_cpu_online(unsigned int cpu)
{
	if (grx500_wdt->running)
		grx500_wdt_load(grx500_wdt);

	return 0;
}

static int grx500_wdt_cpu_offline(unsigned int cpu)
{
	grx500_wdt_halt(grx500_wdt);

	return 0;
}

static int grx500_wdt_set_timeout(struct watchdog_device *wdd,
				  unsigned int timeout)
{
	struct grx500_wdt *wdt = watchdog_get_drvdata(wdd);
	u64 ticks = div_u64((u64)timeout * wdt->rate, GRX500_WDT_COUNTDOWNS);

	wdd->timeout = timeout;
	/* The core takes care of what is above max_hw_heartbeat_ms */
	wdt->ticks = min_t(u64, ticks, U32_MAX);
	/* One countdown between the interrupt and the reset */
	if (wdt->irq)
		wdd->pretimeout = div64_ul(wdt->ticks, wdt->rate);

	return 0;
}

static int grx500_wdt_set_pretimeout(struct watchdog_device *wdd,
				     unsigned int pretimeout)
{
	return -EOPNOTSUPP;
}

static const struct watchdog_info grx500_wdt_info = {
	.options = WDIOF_SETTIMEOUT | WDIOF_KEEPALIVEPING | WDIOF_MAGICCLOSE |
		   WDIOF_CARDRESET,
	.identity = "Intel GRX500 Watchdog",
};

/* The pretimeout cannot be chosen, it is half of the countdowns */
static const struct watchdog_info grx500_wdt_pretimeout_info = {
	.options = WDIOF_SETTIMEOUT | WDIOF_KEEPALIVEPING | WDIOF_MAGICCLOSE |
		   WDIOF_CARDRESET | WDIOF_PRETIMEOUT,
	.identity = "Intel GRX500 Watchdog",
};

static const struct watchdog_ops grx500_wdt_ops = {
	.owner = THIS_MODULE,
	.start = grx500_wdt_start,
	.stop = grx500_wdt_stop,
	.set_timeout = grx500_wdt_set_timeout,
	.set_pretimeout = grx500_wdt_set_pretimeout,
	.get_timeleft = grx500_wdt_get_timeleft,
};

static void grx500_wdt_free_irq(void *data)
{
	struct grx500_wdt *wdt = data;

	free_percpu_irq(wdt->irq, &grx500_wdt_irq_data);
}

static int grx500_wdt_request_irq(struct platform_device *pdev,
				  struct grx500_wdt *wdt)
{
	unsigned int cpu;
	int irq, ret;

	irq = platform_get_irq_optional(pdev, 0);
	if (irq == -ENXIO)
		return 0;
	if (irq < 0)
		return irq;

	for_each_possible_cpu(cpu)
		per_cpu(grx500_wdt_irq_data, cpu) = wdt;

	ret = request_percpu_irq(irq, grx500_wdt_pretimeout, "grx500-wdt",
				 &grx500_wdt_irq_data);
	if (ret)
		return ret;
	wdt->irq = irq;

	return devm_add_action_or_reset(&pdev->dev, grx500_wdt_free_irq, wdt);
}

static int grx500_wdt_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct watchdog_device *wdd;
	struct device_node *np;
	struct grx500_wdt *wdt;
	struct regmap *rcu;
	struct clk *clk;
	bool running = false;
	u32 status, vps = 0;
	unsigned int cpu;
	int state, ret;

	if (!mips_gic_present())
		return -ENODEV;

	wdt = devm_kzalloc(dev, sizeof(*wdt), GFP_KERNEL);
	if (!wdt)
		return -ENOMEM;

	np = of_parse_phandle(dev->of_node, "intel,rcu", 0);
	if (!np)
		return dev_err_probe(dev, -EINVAL, "no intel,rcu property\n");

	rcu = device_node_to_regmap(np);
	of_node_put(np);
	if (IS_ERR(rcu))
		return dev_err_probe(dev, PTR_ERR(rcu), "failed to map the RCU\n");

	clk = devm_clk_get_enabled(dev, NULL);
	if (IS_ERR(clk))
		return dev_err_probe(dev, PTR_ERR(clk), "failed to get the clock\n");

	wdt->rate = clk_get_rate(clk);
	if (!wdt->rate)
		return dev_err_probe(dev, -EINVAL, "the clock has no rate\n");

	ret = grx500_wdt_request_irq(pdev, wdt);
	if (ret)
		return dev_err_probe(dev, ret, "failed to get the interrupt\n");

	ret = regmap_read(rcu, GRX500_RCU_RST_STAT, &status);
	if (ret)
		return ret;

	for_each_possible_cpu(cpu)
		vps |= BIT(mips_cm_vp_id(cpu));
	ret = regmap_set_bits(rcu, GRX500_RCU_WDT_RST_EN, vps);
	if (ret)
		return ret;

	wdd = &wdt->wdd;
	wdd->info = wdt->irq ? &grx500_wdt_pretimeout_info : &grx500_wdt_info;
	wdd->ops = &grx500_wdt_ops;
	wdd->parent = dev;
	wdd->timeout = GRX500_WDT_DEFAULT_TIMEOUT;
	wdd->min_timeout = 1;
	/*
	 * A ping has to come before anything happens: the reset after the second
	 * countdown, or already the pretimeout after the first one.
	 */
	wdd->max_hw_heartbeat_ms =
		div_u64((u64)U32_MAX * (wdt->irq ? 1 : GRX500_WDT_COUNTDOWNS) *
			MSEC_PER_SEC, wdt->rate);
	if (status & GRX500_RCU_RST_STAT_WDT)
		wdd->bootstatus = WDIOF_CARDRESET;

	watchdog_set_drvdata(wdd, wdt);
	watchdog_set_nowayout(wdd, nowayout);
	watchdog_init_timeout(wdd, 0, dev);
	grx500_wdt_set_timeout(wdd, wdd->timeout);

	grx500_wdt = wdt;
	ret = cpuhp_setup_state_nocalls(CPUHP_AP_ONLINE_DYN,
					"watchdog/grx500:online",
					grx500_wdt_cpu_online,
					grx500_wdt_cpu_offline);
	if (ret < 0)
		return ret;
	state = ret;

	/* The boot loader may have started it: go on with our own timeout */
	on_each_cpu(grx500_wdt_is_running, &running, 1);
	if (running) {
		grx500_wdt_start(wdd);
		set_bit(WDOG_HW_RUNNING, &wdd->status);
	}

	/* Built in and never unbound: this is only needed if it fails */
	ret = devm_watchdog_register_device(dev, wdd);
	if (ret) {
		if (running)
			grx500_wdt_stop(wdd);
		cpuhp_remove_state(state);
	}

	return ret;
}

static const struct of_device_id grx500_wdt_match[] = {
	{ .compatible = "intel,grx500-wdt" },
	{ }
};

static struct platform_driver grx500_wdt_driver = {
	.probe = grx500_wdt_probe,
	.driver = {
		.name = "grx500-wdt",
		.suppress_bind_attrs = true,
		.of_match_table = grx500_wdt_match,
	},
};
builtin_platform_driver(grx500_wdt_driver);
