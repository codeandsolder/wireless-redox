// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free IEEE 802.11 protocol primitives shared by the wireless stack.
//!
//! Wire-format data is borrowed from byte slices, not cast to packed C structs.
#![no_std]
#![deny(missing_docs)]

pub mod block_ack;
pub mod channel;
pub mod discovery;
pub mod element;
pub mod fifo;
pub mod frame;
/// Management header parsing and plaintext action classification.
pub mod management;
pub mod msdu;
pub mod phy;
pub mod qos;
pub mod radiotap;
pub mod ranging;
pub mod rnr;
pub mod scatter;
pub mod security;
pub mod sequence;
