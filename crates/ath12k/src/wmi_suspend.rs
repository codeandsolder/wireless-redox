// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 WMI physical-radio suspend command.
//!
//! Option one requests WAL radio suspension and interrupt disable, rather
//! than only suspending transport. The firmware's separate HTC control
//! acknowledgement is not proof of radio/fabric quiescence.

use crate::transport::Radio;

/// WMI header, fixed TLV tag 0x73 and two little-endian words.
#[must_use = "publish only through the original terminal suspend owner"]
pub const fn command(radio: Radio) -> [u8; 16] {
    let [a, b, c, d] = radio.firmware_pdev.to_le_bytes();
    [1, 0x10, 1, 0, 8, 0, 0x73, 0, a, b, c, d, 1, 0, 0, 0]
}
