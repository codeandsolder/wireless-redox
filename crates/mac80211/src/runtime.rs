// SPDX-License-Identifier: GPL-2.0-only
//! Native MAC composition at the driver ownership boundary.
//!
//! The caller owns serialization across MLME, keys, regulatory validation,
//! and actual hardware publication. No platform-specific skb layout is used.

pub mod tx;

pub mod ap;

pub mod terminal;
