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
};

int wireless_redox_wave7_gcc_snapshot(struct wireless_redox_wave7_gcc *out);

struct wireless_redox_wave7_bridge {
	u32 master_request;
	u32 master_ack;
	u32 slave_request;
	u32 slave_ack;
};

int wireless_redox_wave7_bridge_snapshot(struct wireless_redox_wave7_bridge *out);

struct wireless_redox_wave7_parf {
	u32 sys_ctrl;
	u32 pm_status;
	u32 wr_addr_halt;
	u32 ltssm;
	u32 int_status;
	u32 status;
	u32 link_status;
};

int wireless_redox_wave7_parf_snapshot(struct wireless_redox_wave7_parf *out);

#endif
