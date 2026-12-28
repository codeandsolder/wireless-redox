// SPDX-License-Identifier: BSD-3-Clause-Clear
// Wire ABI: ath12k/wmi.h, wmi_pdev_bss_chan_info_event.
//! Passive BSS channel counters from a firmware WMI event. This codec does
//! not request a sample, associate it with a boot, or convert ticks to time.

use crate::wmi::{self, Message, Tag};

const EVENT: u32 = 0x4019;
const FIXED: Tag = Tag(0x297);

/// A malformed message or an event that does not carry one complete record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid common WMI framing, including an incomplete trailing TLV.
    Wire(wmi::Error),
    /// A different WMI event, even if it happens to contain this tag.
    WrongEvent,
    /// Missing, duplicate, or shorter than the 13-word fixed record.
    Record,
}

/// One raw firmware report; none of its counters are host timestamps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    /// Reported channel center frequency in MHz.
    pub freq_mhz: u32,
    /// Firmware noise floor word interpreted as signed dBm.
    pub noise_dbm: i32,
    /// Firmware RX-clear counter; no derived medium-busy fraction.
    pub rx_clear: u64,
    /// Total elapsed firmware clock ticks.
    pub cycles: u64,
    /// Ticks attributed to transmission.
    pub tx_cycles: u64,
    /// Ticks attributed to reception across all BSSes.
    pub rx_cycles: u64,
    /// Receive ticks attributed to this BSS.
    pub rx_bss_cycles: u64,
    /// Firmware PDEV identifier, not a validated host radio identity.
    pub pdev: u32,
}

fn counter(lo: [u8; 4], hi: [u8; 4]) -> u64 {
    u64::from(u32::from_le_bytes(lo)) | (u64::from(u32::from_le_bytes(hi)) << 32)
}

impl Report {
    /// Decode the fixed prefix of exactly one BSS channel info record. Unknown
    /// TLVs and a future extension of the fixed record do not change the prefix.
    ///
    /// # Errors
    /// Rejects wrong events, incomplete framing, and ambiguous or short records.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let message = Message::parse(bytes).map_err(Error::Wire)?;
        if message.header.id.get() != EVENT {
            return Err(Error::WrongEvent);
        }
        let mut records = message.tlvs.iter().filter(|record| record.tag == FIXED);
        let value = records.next().ok_or(Error::Record)?.value;
        if records.next().is_some() {
            return Err(Error::Record);
        }
        let (words, _) = value.as_chunks::<4>();
        let [
            freq,
            noise,
            clear_lo,
            clear_hi,
            cycles_lo,
            cycles_hi,
            tx_lo,
            tx_hi,
            rx_lo,
            rx_hi,
            bss_lo,
            bss_hi,
            pdev,
            ..,
        ] = words
        else {
            return Err(Error::Record);
        };
        Ok(Self {
            freq_mhz: u32::from_le_bytes(*freq),
            noise_dbm: i32::from_le_bytes(*noise),
            rx_clear: counter(*clear_lo, *clear_hi),
            cycles: counter(*cycles_lo, *cycles_hi),
            tx_cycles: counter(*tx_lo, *tx_hi),
            rx_cycles: counter(*rx_lo, *rx_hi),
            rx_bss_cycles: counter(*bss_lo, *bss_hi),
            pdev: u32::from_le_bytes(*pdev),
        })
    }
}
