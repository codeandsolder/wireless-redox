// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 scheduled scan configuration and independent global enable.
//!
//! The wire interval vector contains seconds, not Linux scan-plan iteration
//! counts. A random-address bit exists but there is no address/mask payload.
//! The caller must not advertise unsupported host semantics.

use crate::{
    regulatory::{Permit, Regulatory},
    scan::{self, Error, Ies, SsidMode},
};

/// Maximum firmware interval entries.
pub const MAX_INTERVALS: usize = 10;
/// Maximum match sets in the scheduled scan request.
pub const MAX_MATCHES: usize = 16;
const MATCH_LEN: usize = 40;
const FIXED: usize = 4 + 28 + 368 + 8 + MAX_MATCHES * MATCH_LEN + 136;

/// Firmware-generated source address selection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Address {
    /// Use the original interface source address.
    #[default]
    Interface,
    /// Request firmware randomization, without host mask guarantees.
    FirmwareRandom,
}

/// A firmware SSID/RSSI match record.
#[derive(Clone, Copy, Debug)]
pub struct Match<'a> {
    /// SSID bytes, or empty for an RSSI-only match.
    pub ssid: &'a [u8],
    /// Signed RSSI threshold in dBm, including host sentinel values.
    pub rssi_dbm: i32,
}

/// Firmware-native scheduled scan plan.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Explicit authorized 20 MHz channels. The scheduled protocol has
    /// no documented passive-only flag, so every channel requires
    /// initiation permission, including an empty SSID inventory.
    pub channels: &'a [Permit],
    /// Exact probe SSID list, including empty wildcard entries.
    pub ssids: &'a [&'a [u8]],
    /// Match records (up to sixteen).
    pub matches: &'a [Match<'a>],
    /// Nonzero firmware interval vector in seconds, up to ten entries.
    pub intervals: &'a [u16],
    /// Firmware source-address selection.
    pub address: Address,
    /// Probe information elements.
    pub ies: Ies<'a>,
}

impl Request<'_> {
    /// Encode the complete configuration before sending global enable.
    ///
    /// # Errors
    /// Invalid channel/SSID/match/interval geometry, insufficient RF
    /// permission, malformed probe IEs or short output.
    pub fn encode(
        &self,
        regulatory: &Regulatory,
        bss: u8,
        radio: u8,
        sequence: u8,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let header = scan::header(bss, radio, sequence)?;
        scan::validate_channels(self.channels, regulatory, true)?;
        scan::validate_ssids(self.ssids)?;
        if self.intervals.is_empty()
            || self.intervals.len() > MAX_INTERVALS
            || self.intervals.contains(&0)
            || self.matches.len() > MAX_MATCHES
            || self.matches.iter().any(|record| record.ssid.len() > 32)
        {
            return Err(Error::Geometry);
        }
        let len = FIXED + self.ies.extent(true, scan::MAX_PROBE_IE_LEN)?;
        if len > scan::MAX_PAYLOAD {
            return Err(Error::Geometry);
        }
        let out = output.get_mut(..len).ok_or(Error::Output)?;
        out.fill(0);
        out[..4].copy_from_slice(&header);
        let mut req = [0; 24];
        req[0] = 1;
        req[2] = u8::try_from(self.intervals.len()).map_err(|_| Error::Geometry)?;
        req[3] = u8::from(self.address == Address::FirmwareRandom);
        for (slot, interval) in req[4..]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(self.intervals)
        {
            *slot = interval.to_le_bytes();
        }
        let mut pos = 4;
        scan::append(out, &mut pos, 3, &req)?;
        scan::append_ssids(out, &mut pos, self.ssids, SsidMode::Scheduled)?;
        let mut matches = [0; 4 + MAX_MATCHES * MATCH_LEN];
        matches[0] = u8::try_from(self.matches.len()).map_err(|_| Error::Geometry)?;
        for (slot, record) in matches[4..]
            .as_chunks_mut::<MATCH_LEN>()
            .0
            .iter_mut()
            .zip(self.matches)
        {
            slot[..4].copy_from_slice(&record.rssi_dbm.to_le_bytes());
            slot[4..4 + record.ssid.len()].copy_from_slice(record.ssid);
            slot[36] = u8::try_from(record.ssid.len()).map_err(|_| Error::Geometry)?;
        }
        scan::append(out, &mut pos, 15, &matches)?;
        scan::append_channels(out, &mut pos, self.channels)?;
        self.ies.append(out, &mut pos)?;
        Ok(pos)
    }
}

/// Global scheduled-scan toggle. The firmware's active byte is inverted
/// (zero starts scanning and one stops it).
#[must_use = "submit only under the original scheduled scan owner"]
pub const fn enable(enabled: bool) -> [u8; 12] {
    [0, 0, 0, 0, 4, 0, 8, 0, if enabled { 0 } else { 1 }, 0, 0, 0]
}
