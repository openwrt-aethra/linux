/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Interface between the Ethernet DMA driver and the switch driver of the Intel
 * GRX500 family.
 */
#ifndef __LINUX_DSA_GRX500_ETH_H
#define __LINUX_DSA_GRX500_ETH_H

struct grx500_eth_link;
struct net_device;

struct grx500_eth_link *grx500_eth_link_create(struct net_device *from,
					       struct net_device *to,
					       unsigned int chan);
void grx500_eth_link_destroy(struct grx500_eth_link *link);

#endif /* __LINUX_DSA_GRX500_ETH_H */
