// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed CFR payloads and correlation of independently delivered metadata.
use super::{Error, wire};
use crate::transport::Radio;

/// Encode a peer CFR capture command; raw parameters require target
/// qualification before publication.
///
/// # Errors
/// Invalid unicast address.
pub fn peer_capture(vdev: u32, peer: [u8; 6], parameters: [u32; 4]) -> Result<[u8; 36], Error> {
    if peer == [0; 6] || peer[0] & 1 != 0 {
        return Err(Error::Geometry);
    }
    let mut out = [0; 36];
    wire::put(&mut out, 0, 0x601a);
    wire::put(&mut out, 4, 0x02f3_001c);
    wire::put(&mut out, 8, vdev);
    out[12..18].copy_from_slice(&peer);
    for (i, p) in parameters.into_iter().enumerate() {
        wire::put(&mut out, 20 + i * 4, p);
    }
    Ok(out)
}

/// Raw CFR header and sample extent. The sample slice never includes DMA
/// padding beyond the firmware-declared payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    /// Complete declared header including optional metadata.
    pub header: &'a [u8],
    /// Original sample bytes; no assumed phase or amplitude scaling.
    pub samples: &'a [u8],
    /// Firmware PPDU identifier.
    pub ppdu: u16,
    /// Raw peer identifier (validity encoded in header byte 3).
    pub peer: u16,
    /// Header format version.
    pub version: u8,
}

impl<'a> Frame<'a> {
    /// Parse only after the original DMA mapping was synchronized for CPU access.
    ///
    /// # Errors
    /// Incomplete upload, truncated header/payload or invalid declared extent.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let h = bytes.first_chunk::<16>().ok_or(Error::Wire)?;
        let header_len = usize::from(h[1] & 63) * 4;
        let payload_len = usize::from(u16::from_le_bytes([h[8], h[9]]));
        if h[2] & 1 == 0 || header_len < 16 {
            return Err(Error::Wire);
        }
        let header = bytes.get(..header_len).ok_or(Error::Wire)?;
        let samples = bytes
            .get(header_len..header_len + payload_len)
            .ok_or(Error::Wire)?;
        Ok(Self {
            header,
            samples,
            ppdu: u16::from_le_bytes([h[6], h[7]]),
            peer: u16::from_le_bytes([h[4], h[5]]),
            version: h[10] & 15,
        })
    }
}

/// Correlation key bound to original ingress, not reconstructed from the
/// currently active radio or configuration after deferred processing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key {
    /// Original radio incarnation.
    pub radio: Radio,
    /// Capture configuration generation.
    pub generation: core::num::NonZeroU64,
    /// Firmware PPDU ID.
    pub ppdu: u16,
    /// Exact echoed DMA descriptor.
    pub descriptor: wire::Descriptor,
}

/// One bounded independently delivered CFR sample/metadata rendezvous.
/// Inputs remain with the caller on mismatch; neither side is overwritten.
#[derive(Debug)]
pub struct Pair<T, M> {
    key: Key,
    sample: Option<T>,
    metadata: Option<M>,
}

impl<T, M> Pair<T, M> {
    /// Reserve a slot for an exact capture identity.
    #[must_use = "retain the reserved capture identity"]
    pub const fn new(key: Key) -> Self {
        Self {
            key,
            sample: None,
            metadata: None,
        }
    }

    /// Add the synchronized sample owner.
    ///
    /// # Errors
    /// Mismatched identity, missing input, or duplicate sample.
    pub fn sample(&mut self, key: Key, value: &mut Option<T>) -> Result<(), Error> {
        if key != self.key || self.sample.is_some() || value.is_none() {
            return Err(Error::Identity);
        }
        self.sample = value.take();
        Ok(())
    }

    /// Add metadata independently of sample delivery order.
    ///
    /// # Errors
    /// Mismatched identity, missing input, or duplicate metadata.
    pub fn metadata(&mut self, key: Key, value: &mut Option<M>) -> Result<(), Error> {
        if key != self.key || self.metadata.is_some() || value.is_none() {
            return Err(Error::Identity);
        }
        self.metadata = value.take();
        Ok(())
    }

    /// Extract both sides when present. Consume the reservation so it cannot
    /// accept a second pair for the same key.
    pub fn finish(pair: &mut Option<Self>) -> Option<(T, M)> {
        if !pair
            .as_ref()
            .is_some_and(|p| p.sample.is_some() && p.metadata.is_some())
        {
            return None;
        }
        let mut pair = pair.take()?;
        Some((pair.sample.take()?, pair.metadata.take()?))
    }

    /// Cancel or expire this CPU-side rendezvous, preserving both inputs.
    pub fn cancel(self) -> (Option<T>, Option<M>) {
        (self.sample, self.metadata)
    }
}

/// Receiver capture filter configuration. Unknown but recovered bitfields
/// are explicitly raw; firmware capability and radio legality are external.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rcc {
    /// Target firmware physical radio.
    pub pdev: u32,
    /// Seven-bit filter type.
    pub filter: u8,
    /// Capture interval, raw 24-bit firmware field.
    pub interval: u32,
    /// Capture duration, raw 24-bit firmware field.
    pub duration: u32,
    /// Raw full-width control word.
    pub control: u32,
    /// Raw five-bit selector.
    pub selector: u8,
    /// Raw nine-bit flag field.
    pub flags: u16,
    /// Capture count.
    pub count: u16,
    /// Additional raw count flag.
    pub count_flag: bool,
}

/// One of sixteen independently selected RCC filter groups.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Group {
    /// Group identifier.
    pub id: u8,
    /// Nine-bit field validity mask.
    pub valid: u16,
    /// Transmitter address and mask; receiver address and mask.
    pub addresses: [[u8; 6]; 4],
    /// Raw low six and bits 16..23 bandwidth/NSS filter fields.
    pub bandwidth_nss: u32,
    /// Management, control, data subtype masks.
    pub subtypes: [u16; 3],
}

impl Rcc {
    /// Encode exact selected groups and derive the group bitmap.
    /// No output is modified if any group or field is invalid.
    ///
    /// # Errors
    /// Field width, duplicate group ID or insufficient output space.
    pub fn encode(self, groups: &[Group], output: &mut [u8]) -> Result<usize, Error> {
        if self.filter >= 128
            || self.interval >= 1 << 24
            || self.duration >= 1 << 24
            || self.selector >= 32
            || self.flags >= 512
            || groups.len() > 16
        {
            return Err(Error::Geometry);
        }
        let mut bitmap = 0u32;
        for group in groups {
            if group.id >= 16
                || group.valid >= 512
                || group.bandwidth_nss & !0x00ff_003f != 0
                || bitmap & (1 << group.id) != 0
            {
                return Err(Error::Geometry);
            }
            bitmap |= 1 << group.id;
        }
        let array_len = groups.len() * 60;
        let size = 48 + array_len;
        let out = output.get_mut(..size).ok_or(Error::Geometry)?;
        out.fill(0);
        let header = [
            0x44001,
            0x0342_0024,
            self.pdev,
            u32::from(self.filter),
            self.interval,
            self.duration,
            bitmap,
            self.control,
            u32::from(self.selector),
            u32::from(self.flags),
            u32::from(self.count) | (u32::from(self.count_flag) << 16),
            0x0012_0000 | u32::try_from(array_len).map_err(|_| Error::Geometry)?,
        ];
        for (i, w) in header.into_iter().enumerate() {
            wire::put(out, 4 * i, w);
        }
        for (i, g) in groups.iter().enumerate() {
            let base = 48 + 60 * i;
            wire::put(out, base, 0x0343_0038);
            wire::put(out, base + 4, u32::from(g.id));
            wire::put(out, base + 8, u32::from(g.valid));
            for (j, addr) in g.addresses.iter().enumerate() {
                let start = base + 12 + 8 * j;
                out[start..start + 6].copy_from_slice(addr);
            }
            wire::put(out, base + 44, g.bandwidth_nss);
            for (j, mask) in g.subtypes.into_iter().enumerate() {
                wire::put(out, base + 48 + 4 * j, u32::from(mask));
            }
        }
        Ok(size)
    }
}

/// Raw per-chain phase/gain fields of peer capture event 0x6019.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Phase {
    /// Original correction words, not assumed to be angles in degrees.
    pub correction: [u32; 8],
    /// Raw gain index per chain.
    pub gain: [u8; 8],
    /// Raw table selector per chain.
    pub table: [u8; 8],
}

impl Phase {
    /// Decode the unique recovered gain/phase record within a peer event.
    ///
    /// # Errors
    /// Wrong event, duplicate or absent record, invalid length.
    pub fn parse(message: crate::wmi::Message<'_>) -> Result<Self, Error> {
        if message.header.id.get() != 0x6019 {
            return Err(Error::Wire);
        }
        let mut records = message.tlvs.iter().filter(|t| t.tag.0 == 0x33b);
        let data = wire::words::<12>(records.next().ok_or(Error::Wire)?, 0x33b)?;
        if records.next().is_some() {
            return Err(Error::Wire);
        }
        Ok(Self {
            correction: core::array::from_fn(|i| data[i]),
            gain: core::array::from_fn(|i| data[8 + i / 4].to_le_bytes()[i % 4]),
            table: core::array::from_fn(|i| data[10 + i / 4].to_le_bytes()[i % 4]),
        })
    }
}

/// Enhanced `AoA` event. Retains the raw calibration selector and both
/// original packed tables without assuming a chain layout or phase unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Aoa<'a> {
    /// Raw calibration selector.
    pub selector: u32,
    /// Firmware physical radio.
    pub pdev: u32,
    /// Active physical chain mask.
    pub chains: u8,
    /// Three-bit logical chain index per physical chain; zero is identity.
    pub map: u32,
    /// Base phase corrections.
    pub base: [u32; 8],
    /// Packed phase table bytes (little-endian 16-bit values).
    pub phases: &'a [u8],
    /// Packed gain stop table bytes.
    pub gains: &'a [u8],
    /// Original high halfwords of the two array descriptors.
    pub auxiliary: [u16; 2],
}

impl<'a> Aoa<'a> {
    /// Parse the complete enhanced calibration event before exposing tables.
    ///
    /// # Errors
    /// Wrong event, invalid chains, incomplete or duplicate array descriptors.
    pub fn parse(message: crate::wmi::Message<'a>) -> Result<Self, Error> {
        if message.header.id.get() != 0x402f {
            return Err(Error::Wire);
        }
        let mut tlvs = message.tlvs.iter();
        let data = wire::words::<12>(tlvs.next().ok_or(Error::Wire)?, 0x4ae)?;
        let chains = u8::try_from(data[2] >> 16).map_err(|_| Error::Wire)?;
        if chains == 0 || chains.count_ones() != data[2] & 0xffff || data[3] >> 24 != 0 {
            return Err(Error::Wire);
        }
        let desc = tlvs.next().ok_or(Error::Wire)?;
        let values = tlvs.next().ok_or(Error::Wire)?;
        if desc.tag.0 != 18
            || values.tag.0 != 16
            || !values.value.len().is_multiple_of(4)
            || tlvs.next().is_some()
        {
            return Err(Error::Wire);
        }
        let mut tail = values.value;
        let mut tables = [None; 2];
        let mut auxiliary = [0; 2];
        for entry in desc.nested().map_err(|_| Error::Wire)?.iter() {
            let [raw] = wire::words::<1>(entry, 0x4af)?;
            let [kind, count, a, b] = raw.to_le_bytes();
            let slot = tables.get_mut(usize::from(kind)).ok_or(Error::Wire)?;
            if slot.is_some() {
                return Err(Error::Wire);
            }
            let (table, remaining) = tail
                .split_at_checked(usize::from(count) * 4)
                .ok_or(Error::Wire)?;
            *slot = Some(table);
            auxiliary[usize::from(kind)] = u16::from_le_bytes([a, b]);
            tail = remaining;
        }
        if !tail.is_empty() {
            return Err(Error::Wire);
        }
        let [Some(phases), Some(gains)] = tables else {
            return Err(Error::Wire);
        };
        Ok(Self {
            selector: data[0],
            pdev: data[1],
            chains,
            map: data[3],
            base: core::array::from_fn(|i| data[4 + i]),
            phases,
            gains,
            auxiliary,
        })
    }

    /// Map an advertised physical chain to its reported logical index.
    /// No contiguous-mask assumption is made.
    #[must_use = "qualify the chain before interpreting calibration data"]
    pub const fn logical_chain(self, physical: u8) -> Option<u8> {
        if physical >= 8 || self.chains & (1 << physical) == 0 {
            return None;
        }
        if self.map == 0 {
            Some(physical)
        } else {
            Some(((self.map >> (physical * 3)) & 7) as u8)
        }
    }
}

/// Decode one qualified gain-dependent phase table slice. Missing or
/// sentinel values remain unavailable, never substituted with zero.
///
/// # Errors
/// Unequal or nonmonotone gain-stop and delta arrays.
pub fn correction(
    gain: u16,
    base: u16,
    stops: &[u16],
    deltas: &[u16],
) -> Result<Option<u16>, Error> {
    if stops.len() != deltas.len() || !stops.is_sorted() {
        return Err(Error::Wire);
    }
    Ok(stops
        .iter()
        .zip(deltas)
        .find(|(stop, _)| gain <= **stop)
        .and_then(|(_, delta)| (*delta != 0xffff).then_some((base.wrapping_add(*delta)) & 1023)))
}

/// Optional freeze format selected by the original header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreezeFormat {
    /// Qualified legacy 28-byte format.
    Legacy,
    /// Version 3, 30-byte format with multiplexed high timestamp word.
    V3,
    /// Version 5, 32-byte format.
    V5,
}

impl FreezeFormat {
    const fn bytes(self) -> usize {
        match self {
            Self::Legacy => 28,
            Self::V3 => 30,
            Self::V5 => 32,
        }
    }
    const fn mu_stride(self) -> usize {
        if matches!(self, Self::V5) { 64 } else { 16 }
    }
}

/// Raw freeze timestamp, preserving ambiguity rather than inventing time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreezeTime {
    /// Full reported TSF; clock identity and validity remain external.
    Full(u64),
    /// Lower 48 bits and a multiplexed upper field (timestamp or user mask).
    Multiplexed {
        /// Lower reported TSF bits.
        low: u64,
        /// Original ambiguous upper word.
        upper: u16,
    },
}

/// Decoded freeze metadata with original user fields preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Freeze<'a> {
    /// Qualified format.
    pub format: FreezeFormat,
    /// Original complete record.
    pub raw: &'a [u8],
    /// Freeze peer identifier.
    pub peer: u16,
    /// Freeze PPDU identifier.
    pub ppdu: u16,
    /// Transmitter and receiver addresses.
    pub addresses: [[u8; 6]; 2],
    /// Reported timestamp or multiplexed timestamp/user field.
    pub time: FreezeTime,
}

/// Bounded optional header records, not assumed to be calibrated RF data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extensions<'a> {
    /// Freeze metadata, if advertised.
    pub freeze: Option<Freeze<'a>>,
    /// Exact MU user records, excluding trailing header padding.
    pub users: &'a [u8],
    /// Byte stride of each MU user record.
    pub stride: usize,
}

impl<'a> Frame<'a> {
    /// Validate optional freeze/MU boundaries. Legacy version must be
    /// explicitly qualified by the adapter, never inferred from an unknown
    /// version. The raw sample payload stays independently bounded.
    ///
    /// # Errors
    /// Unsupported freeze version or truncated optional metadata.
    pub fn extensions(self, qualified_legacy: Option<u8>) -> Result<Extensions<'a>, Error> {
        let h = self.header.first_chunk::<16>().ok_or(Error::Wire)?;
        let flags = h[11];
        if flags & 0x0c == 0 {
            return Ok(Extensions {
                freeze: None,
                users: &[],
                stride: 0,
            });
        }
        let version = flags >> 4;
        let format = match version {
            3 => FreezeFormat::V3,
            5 => FreezeFormat::V5,
            v if qualified_legacy == Some(v) => FreezeFormat::Legacy,
            _ => return Err(Error::Wire),
        };
        let mut tail = &self.header[16..];
        let freeze = if flags & 8 != 0 {
            let (raw, rest) = tail.split_at_checked(format.bytes()).ok_or(Error::Wire)?;
            tail = rest;
            Some(decode_freeze(raw, format))
        } else {
            None
        };
        let stride = format.mu_stride();
        let count = if flags & 4 != 0 {
            usize::from(h[12])
        } else {
            0
        };
        let users = tail.get(..count * stride).ok_or(Error::Wire)?;
        Ok(Extensions {
            freeze,
            users,
            stride,
        })
    }
}

fn decode_freeze(raw: &[u8], format: FreezeFormat) -> Freeze<'_> {
    let half = |i: usize| u16::from_le_bytes([raw[i], raw[i + 1]]);
    let addresses = core::array::from_fn(|i| {
        let base = 6 + 6 * i;
        let offsets = if format == FreezeFormat::V5 {
            [base, base + 2, base + 4]
        } else {
            [base + 4, base + 2, base]
        };
        core::array::from_fn(|j| half(offsets[j / 2]).to_le_bytes()[j % 2])
    });
    let time = match format {
        FreezeFormat::V5 => FreezeTime::Full(
            u64::from(half(18))
                | (u64::from(half(20)) << 16)
                | (u64::from(half(22)) << 32)
                | (u64::from(half(24)) << 48),
        ),
        FreezeFormat::V3 => FreezeTime::Multiplexed {
            low: u64::from(half(24)) | (u64::from(half(22)) << 16) | (u64::from(half(20)) << 32),
            upper: half(18),
        },
        FreezeFormat::Legacy => FreezeTime::Full(
            u64::from(half(24))
                | (u64::from(half(22)) << 16)
                | (u64::from(half(20)) << 32)
                | (u64::from(half(18)) << 48),
        ),
    };
    Freeze {
        format,
        raw,
        peer: half(2),
        ppdu: half(4),
        addresses,
        time,
    }
}
