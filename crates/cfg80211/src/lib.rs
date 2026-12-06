// SPDX-License-Identifier: GPL-2.0-only
//! Native wireless control plane. Generic netlink transport and registration
//! are provided by the kernel adapter, not duplicated in the wireless stack.
#![no_std]
#![deny(missing_docs)]

pub mod nl80211;

pub mod dispatch;
pub mod endpoint;
pub mod inventory;
pub mod runtime;

pub mod scan;

pub mod regulatory;

pub mod interference_policy;

pub mod spatial_reuse;
