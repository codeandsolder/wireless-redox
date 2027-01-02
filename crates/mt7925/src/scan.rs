// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 immediate scan request and completion records.
//!
//! The immediate completion echoes the full eight-bit request sequence
//! (seven-bit counter and radio selector). The off-channel owner retains
//! the lane until terminal evidence and an external event-drain fence;
//! matching a wrapping wire sequence alone is not that fence.

use wireless_ieee80211::{channel::Band, element::Elements};

use crate::{
    control::Bandwidth,
    mcu::{Command, Operation, UNIFIED_HEADER_LEN},
    regulatory::{Access, Permit, Regulatory},
    tlv,
};

/// Revision-bound autonomous scan retirement observation.
pub mod retirement;

/// Unified scan request/cancel command.
pub const COMMAND: Command = Command::Unified {
    id: 0x16,
    operation: Operation::Set,
};
/// Unsolicited immediate/scheduled scan event.
pub const EVENT: u8 = 0x0e;
/// Maximum channels in one explicit firmware request.
pub const MAX_CHANNELS: usize = 64;
/// Maximum named SSIDs or RNR BSSID hints in one request.
pub const MAX_FILTERS: usize = 10;
/// Per-stream immediate-scan IE limit from the pinned firmware interface.
pub const MAX_IMMEDIATE_IE_LEN: usize = 600;
/// Maximum complete probe IE body supported by the Wave 7 scheduled-scan interface.
pub const MAX_PROBE_IE_LEN: usize = 2304;
/// Immediate scan flags implemented by the native Linux frontend:
/// cache flush, host-generated random MAC and explicit kHz reporting.
pub const HOST_FLAGS: u32 = (1 << 1) | (1 << 3) | (1 << 13);

/// Frontend scan capabilities that must agree with the actual installed
/// producer before the PHY becomes visible. Firmware capability alone
/// does not establish a userspace operation or a retirement fence.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HostLimits {
    /// Maximum host SSIDs in the actual immediate scan command.
    pub ssids: u16,
    /// Maximum caller-supplied probe information elements.
    pub ie_bytes: u16,
    /// Supported nl80211 scan request flags.
    pub flags: u32,
}

impl HostLimits {
    /// Validate the advertised limits against the installed producer and
    /// boot inventory. Feature numbers follow the pinned nl80211 UAPI.
    /// Other PHY features are not interpreted here.
    ///
    /// # Errors
    /// Unsupported limits, missing producer, or inconsistent feature bits.
    pub fn qualify(
        self,
        producer: bool,
        random_mac: bool,
        features: u32,
        extended: u64,
    ) -> Result<(), Error> {
        // LOW_PRIORITY_SCAN, SCAN_FLUSH, AP_SCAN, SCAN_RANDOM_MAC_ADDR,
        // SCHED_SCAN_RANDOM_MAC_ADDR, ND_RANDOM_MAC_ADDR.
        const FEATURE_MASK: u32 = (1 << 6) | (1 << 7) | (1 << 8) | (7 << 29);
        // SCAN_START_TIME, SET_SCAN_DWELL, SCHED_SCAN_RELATIVE_RSSI,
        // FILS_MAX_CHANNEL_TIME through the OCE flags, low-span/power/
        // high-accuracy, random SN, minimal probe content, obsolete
        // per-band scheduled RSSI, and explicit kHz frequencies.
        const EXT_MASK: u64 = (1 << 3)
            | (1 << 5)
            | (1 << 12)
            | (15 << 17)
            | (7 << 22)
            | (3 << 29)
            | (1 << 35)
            | (1 << 47);
        let expected_features = ((self.flags & (1 << 1)) << 6) | ((self.flags & (1 << 3)) << 26);
        let expected_extended = ((u64::from(self.flags)) & (1 << 13)) << 34;
        if usize::from(self.ssids) > MAX_FILTERS
            || usize::from(self.ie_bytes) > MAX_IMMEDIATE_IE_LEN
            || self.flags & !HOST_FLAGS != 0
            || (!producer && (self.ssids != 0 || self.ie_bytes != 0 || self.flags != 0))
            || (!random_mac && self.flags & (1 << 3) != 0)
            || features & FEATURE_MASK != expected_features
            || extended & EXT_MASK != expected_extended
        {
            return Err(Error::Geometry);
        }
        Ok(())
    }
}

pub(crate) const MAX_PAYLOAD: usize = u16::MAX as usize - UNIFIED_HEADER_LEN;
const FIXED: usize = 4 + 20 + 368 + 136 + 12;

/// A qualified 6 GHz reduced-neighbor-report BSSID hint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hint {
    /// Target BSSID.
    pub bssid: [u8; 6],
    /// Original channel number.
    pub channel: u8,
}

/// Probe information elements for the common and each band-specific stream.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ies<'a> {
    /// Appended to probes in every band.
    pub common: &'a [u8],
    /// Appended to 2.4 GHz probes.
    pub ghz2: &'a [u8],
    /// Appended to 5 GHz probes.
    pub ghz5: &'a [u8],
    /// Appended to 6 GHz probes.
    pub ghz6: &'a [u8],
}

impl<'a> Ies<'a> {
    const fn streams(self) -> [&'a [u8]; 4] {
        [self.common, self.ghz2, self.ghz5, self.ghz6]
    }

    pub(crate) fn extent(self, active: bool, max_stream: usize) -> Result<usize, Error> {
        let mut len = 0_usize;
        for ies in self.streams() {
            if ies.is_empty() {
                continue;
            }
            if ies.len() > max_stream || !active || Elements::new(ies).any(|record| record.is_err())
            {
                return Err(Error::Geometry);
            }
            len = len
                .checked_add(8)
                .and_then(|n| n.checked_add(ies.len()))
                .ok_or(Error::Geometry)?;
        }
        if [self.ghz2, self.ghz5, self.ghz6]
            .into_iter()
            .any(|ies| self.common.len().saturating_add(ies.len()) > MAX_PROBE_IE_LEN)
        {
            return Err(Error::Geometry);
        }
        Ok(len)
    }

    pub(crate) fn append(self, out: &mut [u8], pos: &mut usize) -> Result<(), Error> {
        for (band, ies) in self.streams().into_iter().enumerate() {
            if ies.is_empty() {
                continue;
            }
            let wire_len = u16::try_from(8 + ies.len()).map_err(|_| Error::Geometry)?;
            out[*pos..*pos + 2].copy_from_slice(&13u16.to_le_bytes());
            out[*pos + 2..*pos + 4].copy_from_slice(&wire_len.to_le_bytes());
            out[*pos + 4..*pos + 6].copy_from_slice(&(wire_len - 8).to_le_bytes());
            out[*pos + 6] = u8::try_from(band).map_err(|_| Error::Geometry)?;
            out[*pos + 8..*pos + usize::from(wire_len)].copy_from_slice(ies);
            *pos += usize::from(wire_len);
        }
        Ok(())
    }
}

/// Scan BSSID filtering policy.
#[derive(Clone, Copy, Debug)]
pub enum Filter<'a> {
    /// Exact BSSID or the broadcast wildcard.
    Bssid([u8; 6]),
    /// Explicit RNR targets on channels included in the scan.
    Rnr(&'a [Hint]),
}

/// Dwell policy for an immediate scan.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Dwell {
    /// Leave timing to firmware, including for slices of a longer scan.
    #[default]
    Firmware,
    /// Listen for a full 100 TU beacon interval plus a scheduling margin.
    /// Only valid for a single passive channel.
    PassiveBeacon,
}

/// Borrowed, host-owned scan plan.
///
/// Active and passive channels may be
/// partitioned into separate batches by the host. A single firmware
/// request cannot silently probe on channels only authorized for listening.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Explicit current 20 MHz permits, at most 64 per firmware request.
    pub channels: &'a [Permit],
    /// Empty list means passive; an empty SSID inside the list means wildcard.
    pub ssids: &'a [&'a [u8]],
    /// Timing selected from the original host request, before batching.
    pub dwell: Dwell,
    /// BSSID filtering or RNR targets.
    pub filter: Filter<'a>,
    /// Optional host-generated random unicast address.
    pub random_mac: Option<[u8; 6]>,
    /// Common/per-band probe information elements.
    pub ies: Ies<'a>,
}

/// Scan encoding or event geometry failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid request geometry, filters or information elements.
    Geometry,
    /// Stale or insufficient regulatory permission.
    Denied,
    /// Insufficient output storage.
    Output,
    /// Malformed event TLV.
    Wire(tlv::Error),
}

impl From<tlv::Error> for Error {
    fn from(error: tlv::Error) -> Self {
        Self::Wire(error)
    }
}

pub(crate) const fn band(band: Band) -> Option<u8> {
    match band {
        Band::Ghz2 => Some(1),
        Band::Ghz5 => Some(2),
        Band::Ghz6 => Some(3),
        _ => None,
    }
}

fn unicast(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

impl Request<'_> {
    fn validate(&self, regulatory: &Regulatory) -> Result<usize, Error> {
        validate_channels(self.channels, regulatory, !self.ssids.is_empty())?;
        validate_ssids(self.ssids)?;
        if self.random_mac.is_some_and(|mac| !unicast(mac)) {
            return Err(Error::Geometry);
        }
        let active = !self.ssids.is_empty();
        if self.dwell == Dwell::PassiveBeacon && (active || self.channels.len() != 1) {
            return Err(Error::Geometry);
        }
        let filters = match self.filter {
            Filter::Bssid(address) => {
                if address != [0xff; 6] && !unicast(address) {
                    return Err(Error::Geometry);
                }
                1
            }
            Filter::Rnr(hints) => {
                if hints.is_empty() || hints.len() > MAX_FILTERS || !active {
                    return Err(Error::Geometry);
                }
                for (index, hint) in hints.iter().enumerate() {
                    if !unicast(hint.bssid)
                        || hints[..index].contains(hint)
                        || !self.channels.iter().any(|permit| {
                            let channel = permit.channel().control;
                            channel.band == Band::Ghz6 && channel.number == u16::from(hint.channel)
                        })
                    {
                        return Err(Error::Geometry);
                    }
                }
                hints.len()
            }
        };
        let len = FIXED + filters * 16 + self.ies.extent(active, MAX_IMMEDIATE_IE_LEN)?;
        if len > MAX_PAYLOAD {
            return Err(Error::Geometry);
        }
        Ok(len)
    }

    /// Encode a complete scan request transactionally. The caller must
    /// retain the exact BSS incarnation and reserve the off-channel lane.
    ///
    /// # Errors
    /// Invalid request, stale/insufficient permits or short output.
    pub fn encode(
        &self,
        regulatory: &Regulatory,
        bss: u8,
        radio: u8,
        sequence: u8,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let header = header(bss, radio, sequence)?;
        let len = self.validate(regulatory)?;
        let out = output.get_mut(..len).ok_or(Error::Output)?;
        out.fill(0);
        out[..4].copy_from_slice(&header);
        let active = !self.ssids.is_empty();
        let mut req = [0; 16];
        req[0] = u8::from(active);
        req[1] = if active { 2 } else { 0 };
        req[2] = 1 << 5;
        if self.dwell == Dwell::PassiveBeacon {
            // Both the minimum and channel dwell are little-endian milliseconds.
            let dwell = 120_u16.to_le_bytes();
            req[4..6].copy_from_slice(&dwell);
            req[6..8].copy_from_slice(&dwell);
        }
        if self.random_mac.is_some() {
            req[2] |= 1;
        }
        if matches!(self.filter, Filter::Rnr(_)) {
            req[2] |= 1 << 3;
        }
        let mut pos = 4;
        append(out, &mut pos, 1, &req)?;
        append_ssids(out, &mut pos, self.ssids, SsidMode::Immediate)?;
        match self.filter {
            Filter::Bssid(address) => append_bssid(out, &mut pos, address, None)?,
            Filter::Rnr(hints) => {
                for hint in hints {
                    append_bssid(out, &mut pos, hint.bssid, Some(hint.channel))?;
                }
            }
        }
        append_channels(out, &mut pos, self.channels)?;
        let mut misc = [0; 8];
        if let Some(address) = self.random_mac {
            misc[..6].copy_from_slice(&address);
        }
        append(out, &mut pos, 14, &misc)?;
        self.ies.append(out, &mut pos)?;
        Ok(pos)
    }
}

pub(crate) const fn header(bss: u8, radio: u8, sequence: u8) -> Result<[u8; 4], Error> {
    if bss >= crate::station::BSS_COUNT || radio > 1 || sequence > 127 {
        return Err(Error::Geometry);
    }
    Ok([sequence | radio << 7, bss, 0, 0])
}

pub(crate) fn validate_channels(
    channels: &[Permit],
    regulatory: &Regulatory,
    active: bool,
) -> Result<(), Error> {
    if channels.is_empty() || channels.len() > MAX_CHANNELS {
        return Err(Error::Geometry);
    }
    for (index, permit) in channels.iter().copied().enumerate() {
        let channel = permit.channel();
        if channel.width != Bandwidth::Mhz20
            || band(channel.control.band).is_none()
            || channels[..index]
                .iter()
                .any(|old| old.channel().control == channel.control)
        {
            return Err(Error::Geometry);
        }
        if !regulatory.current(permit) || active && permit.access() != Access::Initiate {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

pub(crate) fn validate_ssids(ssids: &[&[u8]]) -> Result<(), Error> {
    if ssids.len() > MAX_FILTERS || ssids.iter().any(|ssid| ssid.len() > 32) {
        return Err(Error::Geometry);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SsidMode {
    Immediate,
    Scheduled,
}

pub(crate) fn append_ssids(
    out: &mut [u8],
    pos: &mut usize,
    ssids: &[&[u8]],
    mode: SsidMode,
) -> Result<(), Error> {
    let mut body = [0; 364];
    let mut count = 0;
    for ssid in ssids
        .iter()
        .copied()
        .filter(|ssid| mode == SsidMode::Scheduled || !ssid.is_empty())
    {
        let offset = 4 + count * 36;
        body[offset..offset + 4].copy_from_slice(
            &u32::try_from(ssid.len())
                .map_err(|_| Error::Geometry)?
                .to_le_bytes(),
        );
        body[offset + 4..offset + 4 + ssid.len()].copy_from_slice(ssid);
        count += 1;
    }
    body[0] = if mode == SsidMode::Immediate && count == 0 {
        1
    } else {
        4
    };
    body[1] = u8::try_from(count).map_err(|_| Error::Geometry)?;
    append(out, pos, 10, &body)
}

pub(crate) fn append_channels(
    out: &mut [u8],
    pos: &mut usize,
    channels: &[Permit],
) -> Result<(), Error> {
    let mut body = [0; 132];
    body[0] = 4;
    body[1] = u8::try_from(channels.len()).map_err(|_| Error::Geometry)?;
    for (slot, permit) in body[4..].as_chunks_mut::<2>().0.iter_mut().zip(channels) {
        let channel = permit.channel().control;
        slot[0] = band(channel.band).ok_or(Error::Geometry)?;
        slot[1] = u8::try_from(channel.number).map_err(|_| Error::Geometry)?;
    }
    append(out, pos, 12, &body)
}

pub(crate) fn append(out: &mut [u8], pos: &mut usize, tag: u16, body: &[u8]) -> Result<(), Error> {
    *pos += tlv::encode(tag, body, &mut out[*pos..])?;
    Ok(())
}

fn append_bssid(
    out: &mut [u8],
    pos: &mut usize,
    address: [u8; 6],
    channel: Option<u8>,
) -> Result<(), Error> {
    let mut body = [0; 12];
    body[..6].copy_from_slice(&address);
    if let Some(channel) = channel {
        body[6] = channel;
        body[7] = u8::try_from(MAX_FILTERS).map_err(|_| Error::Geometry)?;
        body[9] = u8::try_from(MAX_FILTERS).map_err(|_| Error::Geometry)?;
    }
    append(out, pos, 11, &body)
}

/// Cancel the original scan, using the reference's bare seven-bit sequence.
/// A successful command is not itself an event-drain fence.
///
/// # Errors
/// Invalid BSS or scan sequence.
pub const fn cancel(bss: u8, sequence: u8) -> Result<[u8; 12], Error> {
    if bss >= crate::station::BSS_COUNT || sequence > 127 {
        return Err(Error::Geometry);
    }
    Ok([sequence, bss, 0, 0, 2, 0, 8, 0, 0, 0, 0, 0])
}

/// The exact immediate scan result, including the original wire identity.
/// The basic record is confirmed by raw Wyse 20260813113118 MCU captures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Immediate {
    /// Request sequence, including the high radio-selection bit.
    pub sequence: u8,
    /// Number of completed scan channels.
    pub completed_channels: u8,
    /// Firmware scan state at completion.
    pub state: u8,
    /// Firmware basic record version.
    pub version: u8,
    /// Firmware PNO-enabled indication.
    pub pno_enabled: bool,
    /// Beacon count accumulated during scanning.
    pub beacon_count: u32,
}

/// Complete validated scan notification. The country hint is not an
/// authorization to change policy; the platform regulatory owner decides.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Completion {
    /// Immediate scan terminal record with its exact wire identity.
    pub immediate: Option<Immediate>,
    /// Channel-information country hint (including original third byte).
    pub country: Option<[u8; 3]>,
    /// Scheduled-scan result notification was present.
    pub scheduled: bool,
}

/// Parse the complete event before publishing any terminal state.
///
/// # Errors
/// Truncated prefix, malformed records or duplicate terminal/hint records.
pub fn completion(payload: &[u8]) -> Result<Completion, Error> {
    let [sequence, _, _, _] = *payload.first_chunk::<4>().ok_or(Error::Geometry)?;
    let mut input = &payload[4..];
    let mut event = Completion::default();
    while !input.is_empty() {
        let (record, rest) = tlv::split(input)?;
        input = rest;
        match record.tag {
            0 if event.immediate.is_none() => {
                let [completed_channels, state, version, pno, a, b, c, d] =
                    *record.body.first_chunk::<8>().ok_or(Error::Geometry)?;
                event.immediate = Some(Immediate {
                    sequence,
                    completed_channels,
                    state,
                    version,
                    pno_enabled: pno != 0,
                    beacon_count: u32::from_le_bytes([a, b, c, d]),
                });
            }
            2 if event.country.is_none() => {
                let body = record.body.first_chunk::<4>().ok_or(Error::Geometry)?;
                event.country = Some([body[1], body[2], body[3]]);
            }
            0 | 2 => return Err(Error::Geometry),
            3 => event.scheduled = true,
            _ => {}
        }
    }
    Ok(event)
}

/// Original Linux scan, split into firmware-sized homogeneous batches.
///
/// A passive permit never inherits probe SSIDs, IEs or a random TX address.
/// The caller must fence each native batch before advancing to the next.
#[derive(Clone, Debug)]
pub struct Plan<'a> {
    remaining: &'a [Permit],
    ssids: &'a [&'a [u8]],
    bssid: [u8; 6],
    random_mac: Option<[u8; 6]>,
    ies: Ies<'a>,
}

impl<'a> Plan<'a> {
    /// Validate the complete original request before issuing any command.
    /// Permit order is retained. The host resolves active vs passive using
    /// current RF policy, not the presence of a requested SSID alone.
    /// # Errors
    /// Duplicate, stale or invalid channels or probe filters.
    pub fn new(
        regulatory: &Regulatory,
        channels: &'a [Permit],
        ssids: &'a [&'a [u8]],
        bssid: [u8; 6],
        random_mac: Option<[u8; 6]>,
        ies: Ies<'a>,
    ) -> Result<Self, Error> {
        if channels.is_empty() || channels.len() > crate::regulatory::MAX_CHANNELS {
            return Err(Error::Geometry);
        }
        for (index, permit) in channels.iter().enumerate() {
            if channels[..index]
                .iter()
                .any(|old| old.channel().control == permit.channel().control)
            {
                return Err(Error::Geometry);
            }
        }
        validate_ssids(ssids)?;
        if bssid != [0xff; 6] && !unicast(bssid) || random_mac.is_some_and(|mac| !unicast(mac)) {
            return Err(Error::Geometry);
        }
        ies.extent(!ssids.is_empty(), MAX_IMMEDIATE_IE_LEN)?;
        let plan = Self {
            remaining: channels,
            ssids,
            bssid,
            random_mac,
            ies,
        };
        for batch in plan.clone() {
            batch.validate(regulatory)?;
        }
        Ok(plan)
    }

    fn active(&self, permit: Permit) -> bool {
        !self.ssids.is_empty() && permit.access() == Access::Initiate
    }
}

impl<'a> Iterator for Plan<'a> {
    type Item = Request<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let active = self.active(*self.remaining.first()?);
        let count = self
            .remaining
            .iter()
            .take(MAX_CHANNELS)
            .take_while(|permit| self.active(**permit) == active)
            .count();
        let (channels, rest) = self.remaining.split_at(count);
        self.remaining = rest;
        Some(Request {
            channels,
            ssids: if active { self.ssids } else { &[] },
            dwell: Dwell::Firmware,
            filter: Filter::Bssid(self.bssid),
            random_mac: if active { self.random_mac } else { None },
            ies: if active { self.ies } else { Ies::default() },
        })
    }
}
