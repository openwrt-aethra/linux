// SPDX-License-Identifier: GPL-2.0-only
/*
 * Thermal driver for the Intel GRX500 SoC
 *
 * The SoC has one converter for two sensors.
 *
 * Based on the ltq_thermal driver of the vendor kernel:
 * Copyright (c) 2017, Intel Corporation.
 */

#include <linux/bitfield.h>
#include <linux/bits.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/math64.h>
#include <linux/mfd/syscon.h>
#include <linux/mod_devicetable.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/regmap.h>
#include <linux/thermal.h>
#include <linux/time64.h>

#include "thermal_hwmon.h"

#define GRX500_TS_CTRL			0x0
#define  GRX500_TS_CTRL_START		BIT(0)
#define  GRX500_TS_CTRL_CHANNEL		GENMASK(10, 8)
#define  GRX500_TS_CTRL_POWER_DOWN	BIT(11)
#define GRX500_TS_DATA			0x4
#define  GRX500_TS_DATA_CODE		GENMASK(11, 0)
#define  GRX500_TS_DATA_VALID		BIT(31)

/* The codes of the temperatures in the calibration of the vendor */
#define GRX500_TS_CODE_M40C		3800
#define GRX500_TS_CODE_125C		3421

#define GRX500_TS_NUM_SENSORS		2

struct grx500_thermal;

struct grx500_thermal_sensor {
	struct grx500_thermal *priv;
	unsigned int channel;
};

struct grx500_thermal {
	struct regmap *regmap;
	u32 base;
	struct mutex lock; /* The sensors share the converter */
	struct grx500_thermal_sensor sensors[GRX500_TS_NUM_SENSORS];
};

static int grx500_thermal_code_to_mcelsius(int code)
{
	int low = code - GRX500_TS_CODE_M40C;
	int high = code - GRX500_TS_CODE_125C;

	return div_s64(-40000000LL - 435356LL * low - 360LL * low * high, 1000);
}

static int grx500_thermal_get_temp(struct thermal_zone_device *tz, int *temp)
{
	struct grx500_thermal_sensor *sensor = thermal_zone_device_priv(tz);
	struct grx500_thermal *priv = sensor->priv;
	u32 ctrl = priv->base + GRX500_TS_CTRL;
	u32 val;
	int ret;

	guard(mutex)(&priv->lock);

	/* Turn the converter on, but do not start it yet */
	ret = regmap_update_bits(priv->regmap, ctrl,
				 GRX500_TS_CTRL_START | GRX500_TS_CTRL_CHANNEL |
				 GRX500_TS_CTRL_POWER_DOWN,
				 FIELD_PREP(GRX500_TS_CTRL_CHANNEL, sensor->channel));
	if (ret)
		return ret;

	/* The analog part needs 160 us to start */
	usleep_range(160, 300);

	regmap_set_bits(priv->regmap, ctrl, GRX500_TS_CTRL_START);

	/*
	 * The converter starts over every 40 us and the result is only valid for
	 * 13 us of them. Do not sleep, to not miss that. It normally takes less
	 * than 100 us, but leave time for interrupts, which can hide some results.
	 */
	ret = regmap_read_poll_timeout_atomic(priv->regmap,
					      priv->base + GRX500_TS_DATA, val,
					      val & GRX500_TS_DATA_VALID,
					      2, 10 * USEC_PER_MSEC);

	regmap_update_bits(priv->regmap, ctrl,
			   GRX500_TS_CTRL_START | GRX500_TS_CTRL_POWER_DOWN,
			   GRX500_TS_CTRL_POWER_DOWN);
	if (ret)
		return ret;

	*temp = grx500_thermal_code_to_mcelsius(FIELD_GET(GRX500_TS_DATA_CODE, val));

	return 0;
}

static const struct thermal_zone_device_ops grx500_thermal_ops = {
	.get_temp = grx500_thermal_get_temp,
};

static int grx500_thermal_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct grx500_thermal *priv;
	unsigned int i;
	int ret;

	priv = devm_kzalloc(dev, sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->regmap = syscon_node_to_regmap(dev->parent->of_node);
	if (IS_ERR(priv->regmap))
		return dev_err_probe(dev, PTR_ERR(priv->regmap),
				     "failed to get the registers\n");

	ret = device_property_read_u32(dev, "reg", &priv->base);
	if (ret)
		return dev_err_probe(dev, ret, "failed to get the offset\n");

	ret = devm_mutex_init(dev, &priv->lock);
	if (ret)
		return ret;

	for (i = 0; i < GRX500_TS_NUM_SENSORS; i++) {
		struct grx500_thermal_sensor *sensor = &priv->sensors[i];
		struct thermal_zone_device *tz;

		sensor->priv = priv;
		sensor->channel = i;

		tz = devm_thermal_of_zone_register(dev, i, sensor,
						   &grx500_thermal_ops);
		if (IS_ERR(tz)) {
			/* Not every sensor has to be in a thermal zone */
			if (PTR_ERR(tz) == -ENODEV)
				continue;

			return dev_err_probe(dev, PTR_ERR(tz),
					     "failed to register sensor %u\n", i);
		}

		devm_thermal_add_hwmon_sysfs(dev, tz);
	}

	return 0;
}

static const struct of_device_id grx500_thermal_of_match[] = {
	{ .compatible = "intel,grx500-thermal" },
	{ }
};
MODULE_DEVICE_TABLE(of, grx500_thermal_of_match);

static struct platform_driver grx500_thermal_driver = {
	.probe = grx500_thermal_probe,
	.driver = {
		.name = "grx500-thermal",
		.of_match_table = grx500_thermal_of_match,
	},
};
module_platform_driver(grx500_thermal_driver);

MODULE_DESCRIPTION("Intel GRX500 thermal driver");
MODULE_LICENSE("GPL");
