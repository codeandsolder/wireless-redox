// SPDX-License-Identifier: GPL-2.0-only
//! Native `MediaTek` MT7925 firmware transport and hardware primitives.
//!
//! Protocol buffers are borrowed; hardware ownership and Linux integration
//! belong to separate layers.
#![no_std]
#![deny(missing_docs)]

pub mod board_policy;
pub mod boot;
pub mod capability;
pub mod clc;
pub mod cnm_residency;
pub mod control;
pub mod cqm;
pub mod descriptor;
pub mod device_config;
pub mod dma;
pub mod dma_link;
pub mod edca;
pub mod eeprom;
pub mod filter;
pub mod firmware;
pub mod ftm;
pub mod hif;
pub mod hminfo;
pub mod host_regulatory;
pub mod inbox;
pub mod interface;
pub mod key;
pub mod legacy;
pub mod lifecycle;
pub mod mac_rx;
pub mod mac_tx;
pub mod mac_txs;
pub mod management_rx;
pub mod management_tx;
pub mod mcu;
pub mod mcu_rx;
pub mod mmio;
pub mod offchannel;
pub mod pci;
pub mod plane;
pub mod pm;
pub mod power;
pub mod profile;
mod rate;
pub mod regulatory;
pub mod regulatory_gate;
pub mod ring;
pub mod roc;
pub mod rx;
pub mod rx_admission;
pub mod rx_dispatch;
pub mod rx_normalize;
pub mod scan;
pub mod scheduled;
pub mod session;
pub mod station;
pub mod status;
pub mod tlv;
pub mod token;
pub mod transport;
pub mod twt_dialog;
pub mod tx;
pub mod tx_admission;
pub mod tx_status_telemetry;
pub mod txfree;
