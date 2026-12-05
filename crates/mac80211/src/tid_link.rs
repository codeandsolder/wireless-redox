// SPDX-License-Identifier: GPL-2.0-only
//! Directional TID-to-link mapping, independent of hardware and packet ownership.

mod authority;
mod wire;

pub use authority::*;
pub use wire::*;
