// SPDX-License-Identifier: GPL-2.0-only
//! Native Qualcomm firmware protocol and transport primitives.
//!
//! The wire layer borrows buffers; the device layer will own DMA, endpoint
//! publication and recovery. No Linux ABI or packet allocation here.
#![no_std]
#![deny(missing_docs)]

use core::num::NonZeroU16;
use wireless_ieee80211::phy::Guard;

pub mod ap_control;
pub mod board_data;
pub mod broadcast_ttlm;
pub mod calibration_cache;
pub mod ce_hw;
pub mod ce_irq;
pub mod ce_owner;
pub mod ce_profile;
pub mod ce_refill;
pub mod ce_wire;
pub mod clock_telemetry;
pub mod cookie;
pub mod cookie_hw;
pub mod cookie_pool;
pub mod data_vdev;
pub mod diagnostic_catalog;
pub mod direct_buffer;
pub mod dp_hw;
pub mod dp_idle;
pub mod dp_irq;
pub mod dp_lmac;
pub mod dp_poll;
pub mod dp_resources;
pub mod dp_service;
pub mod dynamic_link;
pub mod firmware_boot;
pub mod firmware_files;
pub mod firmware_memory;
pub mod htc;
pub mod htc_ingress;
pub mod htc_startup;
pub mod htt;
pub mod key_program;
pub mod mgmt_tx;
pub mod mmio;
pub mod monitor;
pub mod monitor_capture;
pub mod monitor_channel;
pub mod monitor_control;
pub mod monitor_eht;
pub mod monitor_he;
pub mod monitor_mpdu;
pub mod monitor_output;
pub mod monitor_status;
pub mod monitor_telemetry;
pub mod mu_edca_feedback;
pub mod oscillator_trim;
pub mod peer;
pub mod peer_link_priority;
pub mod platform_group;
pub mod platform_irq;
pub mod platform_lifecycle;
pub mod platform_resources;
pub mod pmlo_telemetry;
pub mod ppdu_telemetry;
pub mod ppe_direct_switch;
pub mod primary_migration;
pub mod qmi;
pub mod qmi_boot;
pub mod qmi_download;
pub mod qmi_group;
pub mod qmi_host;
pub mod qmi_session;
pub mod qmi_target;
pub mod qmi_wlan;
pub mod qrtr;
pub mod radio_profile;
pub mod ranging_az;
pub mod regulatory;
pub mod regulatory_policy;
pub mod release_layout;
pub mod remoteproc_power;
pub mod reo;
pub mod reo_descriptor;
pub mod reo_lookup;
pub mod reo_peer;
pub mod reo_wire;
pub mod ring_claim;
pub mod ring_io;
pub mod runtime_start;
pub mod rx_admission;
pub mod rx_compact;
pub mod rx_decap;
pub mod rx_delivery;
pub mod rx_dispatch;
pub mod rx_exception;
pub mod rx_fragment;
pub mod rx_link;
pub mod rx_msdu;
pub mod rx_owner;
pub mod rx_poll;
pub mod rx_reinject;
pub mod rx_route;
pub mod rx_wire;
pub mod sawf;
pub mod scan;
pub mod smps_control;
pub mod sounding;
pub mod spatial_reuse_control;
pub mod srng;
pub mod srng_hw;
pub mod startup_wait;
pub mod tcl;
pub mod transport;
pub mod tso_admission;
pub mod twt_dialog;
pub mod tx_aggregate;
pub mod tx_bank;
pub mod tx_monitor;
pub mod tx_monitor_rings;
pub mod tx_owner;
pub mod tx_packet;
pub mod ul_ofdma;
pub mod vdev;
pub mod wbm;
pub mod wlfw;
pub mod wmi;
pub mod wmi_assoc;
pub mod wmi_beacon;
pub mod wmi_bss_channel;
pub mod wmi_calibration;
pub mod wmi_dfs;
pub mod wmi_echo;
pub mod wmi_init;
pub mod wmi_key;
pub mod wmi_mgmt;
pub mod wmi_mlo_setup;
pub mod wmi_peer;
pub mod wmi_regulatory;
pub mod wmi_startup;
pub mod wmi_suspend;
pub mod wmi_tpc;
pub mod wmi_vdev;
pub mod wsi_load;

fn legacy_data_bitrate(packet_type: u8, code: u8) -> Option<NonZeroU16> {
    // See the pinned ath12k hw.h and mac.c legacy rate table. Both CCK
    // preambles report the same nominal rate for a given modulation.
    let rate = match packet_type {
        0 => *[480, 240, 120, 60, 540, 360, 180, 90].get(usize::from(code))?,
        1 => *[110, 55, 20, 10, 110, 55, 20].get(usize::from(code))?,
        _ => return None,
    };
    NonZeroU16::new(rate)
}

// Both RX MSDU_END and WBM TX_RATE_STATS use the hardware SGI codes.
// Code 1 represents 400 ns, which is not an HE guard interval.
const fn he_mcs_gi(mcs: u8, sgi: u8) -> Option<(u8, Guard)> {
    if mcs > 11 {
        return None;
    }
    let gi = match sgi {
        0 => Guard::Ns800,
        2 => Guard::Ns1600,
        3 => Guard::Ns3200,
        _ => return None,
    };
    Some((mcs, gi))
}
