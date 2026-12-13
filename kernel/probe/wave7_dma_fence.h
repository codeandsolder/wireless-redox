// SPDX-License-Identifier: GPL-2.0-only
#ifndef WIRELESS_REDOX_WAVE7_DMA_FENCE_H
#define WIRELESS_REDOX_WAVE7_DMA_FENCE_H

#include <linux/types.h>

struct wireless_redox_wave7_gcc {
	u32 q6_bcr;
	u32 wcss_bcr;
	u32 ce_bcr;
	u32 wcss_axim;
	u32 wcss_axis;
	u32 ce_axi;
	u32 ce_ahb;
	u32 wcss_axi;
	u32 wcssaon;
	u32 master_bridge;
	u32 slave_bridge;
	u32 pcie_bcr;
	u32 pcie_ahb;
	u32 pcie_aux;
	u32 pcie_axi_m;
	u32 pcie_axi_s;
	u32 pcie_axi_s_bridge;
	u32 pcie_link_down;
	u32 pcie_sticky;
	u32 q6_axim;
	u32 q6_axis;
	u32 q6_ahb;
	u32 q6_ahb_s;
	u32 q6ss_atbm;
	u32 q6_tsctr;
	u32 q6ss_pclkdbg;
	u32 wcss_ecahb;
	u32 q6ss_trig;
};

int wireless_redox_wave7_gcc_snapshot(struct wireless_redox_wave7_gcc *out);

#ifdef WIRELESS_REDOX_POWERED_IDLE_TRIAL
int wireless_redox_wave7_off_counters(unsigned int phase, unsigned int member);
#endif

#endif
