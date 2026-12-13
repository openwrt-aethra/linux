/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between the tag driver and the switch driver of the GSWIP 3.0
 * switches of the Intel GRX500 family.
 */
#ifndef __LINUX_DSA_GSWIP3_H
#define __LINUX_DSA_GSWIP3_H

#include <linux/netdevice.h>

#define GSWIP3_TAG_PORTS	16

/**
 * struct gswip3_tagger_data - data shared with the switch driver
 * @remote_user: user port of another switch, whose frames enter this switch on
 *	the port with that number. NULL if there is none, which drops frames
 *	from ports that are not a user port.
 */
struct gswip3_tagger_data {
	struct net_device __rcu *remote_user[GSWIP3_TAG_PORTS];
};

#endif /* __LINUX_DSA_GSWIP3_H */
