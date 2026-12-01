// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free IEEE 802.11 protocol primitives shared by the wireless stack.
//!
//! Wire-format data is borrowed from byte slices, not cast to packed C structs.
#![no_std]

pub mod block_ack;
pub mod channel;
pub mod discovery;
pub mod element;
pub mod frame;
pub mod management;
pub mod msdu;
pub mod qos;
pub mod scatter;
pub mod sequence;
