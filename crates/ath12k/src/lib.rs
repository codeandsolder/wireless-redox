// SPDX-License-Identifier: GPL-2.0-only
//! Native Qualcomm firmware protocol and transport primitives.
//!
//! The wire layer borrows buffers; the device layer will own DMA, endpoint
//! publication and recovery. No Linux ABI or packet allocation here.
#![no_std]

pub mod ce_hw;
pub mod ce_irq;
pub mod ce_owner;
pub mod ce_profile;
pub mod ce_refill;
pub mod ce_wire;
pub mod cookie;
pub mod cookie_hw;
pub mod cookie_pool;
pub mod dp_hw;
pub mod dp_idle;
pub mod dp_lmac;
pub mod dp_resources;
pub mod firmware_boot;
pub mod firmware_memory;
pub mod htc;
pub mod htc_ingress;
pub mod htt;
pub mod key_program;
pub mod mgmt_tx;
pub mod mmio;
pub mod peer;
pub mod platform_lifecycle;
pub mod qmi;
pub mod qmi_boot;
pub mod qmi_download;
pub mod qmi_group;
pub mod qmi_host;
pub mod qmi_session;
pub mod qmi_target;
pub mod qmi_wlan;
pub mod release_layout;
pub mod reo;
pub mod reo_wire;
pub mod ring_claim;
pub mod ring_io;
pub mod rx_admission;
pub mod rx_compact;
pub mod rx_decap;
pub mod rx_fragment;
pub mod rx_link;
pub mod rx_msdu;
pub mod rx_owner;
pub mod rx_poll;
pub mod rx_reinject;
pub mod rx_route;
pub mod rx_wire;
pub mod scan;
pub mod srng;
pub mod srng_hw;
pub mod tcl;
pub mod transport;
pub mod tso_admission;
pub mod tx_aggregate;
pub mod tx_owner;
pub mod wbm;
pub mod wmi;
pub mod wmi_init;
pub mod wmi_key;
pub mod wmi_mgmt;
pub mod wmi_startup;
