/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between the Ethernet DMA driver and the switch driver of the Intel
 * GRX500 family.
 */
#ifndef __LINUX_DSA_GRX500_ETH_H
#define __LINUX_DSA_GRX500_ETH_H

#include <linux/err.h>
#include <linux/if_ether.h>
#include <linux/kconfig.h>

struct grx500_eth_link;
struct net_device;

/* DMA channel of the frames which the CPU passes on to another device, the
 * number of those devices, and the largest packet
 */
#define GRX500_ETH_FWD_CHAN	7
#define GRX500_ETH_FWD_DEVS	16
#define GRX500_ETH_FWD_MTU	ETH_DATA_LEN

#if IS_REACHABLE(CONFIG_LANTIQ_GRX500)
struct grx500_eth_link *grx500_eth_link_create(struct net_device *from,
					       struct net_device *to,
					       unsigned int chan);
void grx500_eth_link_destroy(struct grx500_eth_link *link);
int grx500_eth_fwd_set(struct net_device *conduit, unsigned int idx,
		       struct net_device *dev);
#else
static inline struct grx500_eth_link *
grx500_eth_link_create(struct net_device *from, struct net_device *to,
		       unsigned int chan)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static inline void grx500_eth_link_destroy(struct grx500_eth_link *link)
{
}

static inline int grx500_eth_fwd_set(struct net_device *conduit,
				     unsigned int idx, struct net_device *dev)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* __LINUX_DSA_GRX500_ETH_H */
