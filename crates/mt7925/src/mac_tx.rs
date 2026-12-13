// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Wire fields: mt76_connac3_mac.h; mt7925/mac.c and mt7925/p2p.c.
//! Connac3 MAC transmit descriptor construction for MT7925 `PCIe`.

use crate::{
    descriptor::{self, Buffer},
    mac_txs::ReportFormat,
};
use wireless_ieee80211::{
    frame::{FrameControl, FrameType},
    management::Action,
    scatter::Span,
};

/// Fixed MAC transmit descriptor length, excluding the separate TXP.
pub const BYTES: usize = 32;

/// Queue selection before mapping to the firmware LMAC queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Queue {
    /// Linux access category (voice 0 through background 3).
    Access(u8),
    /// Power-save delivery or management using ALTX.
    Alternate,
    /// Firmware-owned beacon template.
    Beacon,
    /// Firmware-owned FILS discovery or unsolicited probe response.
    Discovery,
}

/// Hardware encapsulation mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// Ethernet header, translated by hardware; peer `QoS` capability.
    Ethernet {
        /// Peer supports WMM.
        qos: bool,
    },
    /// Native 802.11 MAC header.
    Native,
}

/// Installed encryption key class selected by the MAC owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    /// No hardware encryption key.
    None,
    /// Pairwise or group privacy cipher.
    Encrypt,
    /// AES-CMAC group robust management protection.
    BipCmac,
}

/// Per-link firmware configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Own-MAC index (six bits).
    pub own_mac: u8,
    /// WMM set (0..=3).
    pub wmm: u8,
    /// Hardware band index; None is firmware `BAND_AUTO`.
    pub band: Option<u8>,
    /// Multi-link device interface.
    pub mld: bool,
    /// Firmware basic-rate table index.
    pub basic_rate: u8,
    /// Optional multicast data rate override.
    pub multicast_rate: Option<u8>,
    /// Optional beacon rate override.
    pub beacon_rate: Option<u8>,
}

impl Link {
    /// Derive the native management descriptor from the acknowledged BSS
    /// selectors and original AP basic-rate bitmap. No arbitrary table
    /// index or MAC/radio selector is accepted from the effect executor.
    ///
    /// # Errors
    /// The original rate bitmap or acknowledged selectors are invalid.
    pub fn management(
        bss: &crate::control::TxBss,
        peer: crate::control::PeerPhy,
    ) -> Result<Self, Error> {
        let channel = bss.channel.ok_or(Error::Policy)?;
        if channel.control.band != peer.band {
            return Err(Error::Policy);
        }
        let membership = bss.membership.ok_or(Error::Policy)?;
        let basic_rate =
            crate::legacy::management_slot(peer.band, peer.basic_rates).ok_or(Error::Policy)?;
        Ok(Self {
            own_mac: bss.selectors.own_mac,
            wmm: bss.selectors.wmm,
            band: bss.selectors.radio,
            mld: matches!(membership.mode, crate::control::BssMode::Multi { .. }),
            basic_rate,
            multicast_rate: None,
            beacon_rate: None,
        })
    }
}

/// Explicit transmit policy flags. No implicit rate or ACK policy inferred
/// from the DMA token lifecycle.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Flags(u8);

impl Flags {
    /// No special per-frame policy.
    pub const NONE: Self = Self(0);
    /// Suppress ACK request.
    pub const NO_ACK: Self = Self(1);
    /// Peer permits hardware A-MSDU.
    pub const AMSDU: Self = Self(2);
    /// Use the configured minimum/basic rate.
    pub const MIN_RATE: Self = Self(4);
    /// Use the sequence number present in the injected frame.
    pub const INJECTED: Self = Self(8);

    /// Combine independent policy bits.
    #[must_use = "retain both transmit policy flags"]
    pub const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether this policy includes any of the selected flag bits.
    #[must_use = "select the appropriate status and descriptor policy"]
    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

/// P2P lifetime/timestamp policy, resolved by the remain-on-channel owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Timing {
    /// Ordinary transmission.
    Normal,
    /// Remaining off-channel dwell in milliseconds, after policy margin.
    OffChannel(u32),
    /// P2P GO probe response with an explicit lifetime and retry limit.
    ProbeResponse {
        /// Lifetime in milliseconds.
        lifetime_ms: u32,
        /// Remaining retry count (five-bit field).
        retry_limit: u8,
    },
}

/// Complete descriptor policy for a previously admitted packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    /// Firmware station index (12 bits).
    pub wlan: u16,
    /// Link context, or None for the global station.
    pub link: Option<Link>,
    /// Logical queue.
    pub queue: Queue,
    /// Header format.
    pub format: Format,
    /// Priority/TID (four bits).
    pub tid: u8,
    /// Firmware packet ID; IDs >= 3 request separate TX status.
    pub pid: u8,
    /// Explicit requested host report body; Packet for untracked policy IDs.
    pub report_format: ReportFormat,
    /// Installed key class.
    pub protection: Protection,
    /// Per-packet transmission flags.
    pub flags: Flags,
    /// Optional P2P timing.
    pub timing: Timing,
}

/// Invalid packet, field or mapping geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Packet header or required subtype-specific fields are truncated.
    Header,
    /// Packet length cannot fit the TX byte-count field.
    Length,
    /// Firmware context contains an out-of-range field.
    Field,
    /// Key class, frame type or timing policy is inconsistent.
    Policy,
    /// Firmware template cannot be submitted as a PCI data token.
    Template,
    /// DMA payload extent differs from the original packet length.
    Mapping,
    /// Hardware TX pointer geometry.
    Pointer(descriptor::Error),
}

#[derive(Clone, Copy)]
struct Header {
    format: u32,
    kind: u32,
    tid: u8,
    fixed: bool,
    multicast: bool,
    bip: bool,
    seq: Option<u16>,
}

fn read<const N: usize>(packet: Span<'_>, offset: usize) -> Result<[u8; N], Error> {
    packet.read(offset).map_err(|_| Error::Header)
}

fn native(packet: Span<'_>, request: Request) -> Result<Header, Error> {
    let fc_bytes = read(packet, 0)?;
    let fc = FrameControl::from_wire(fc_bytes);
    let len = fc.fixed_header_len();
    if fc.version() != 0 || packet.len() < len {
        return Err(Error::Header);
    }
    // Extension frames do not have the receiver-address layout used by
    // this hardware descriptor policy.
    if fc.frame_type() == FrameType::Extension {
        return Err(Error::Policy);
    }
    let multicast = read::<1>(packet, 4)?[0] & 1 != 0;
    let mgmt = fc.frame_type() == FrameType::Management;
    let data = fc.frame_type() == FrameType::Data;
    let action = if mgmt && fc.subtype() == 13 && packet.len() >= len + 2 {
        let [category, code] = read(packet, len)?;
        Some(Action { category, code })
    } else {
        None
    };
    let tid = if action.is_some_and(|action| action.category == 3 && action.code == 0) {
        2
    } else if mgmt {
        0
    } else {
        request.tid
    };
    let bip = request.protection == Protection::BipCmac;
    if bip
        && (!mgmt
            || !multicast
            || !(matches!(fc.subtype(), 10 | 12) || action.is_some_and(Action::robust)))
    {
        return Err(Error::Policy);
    }
    let seq = if request.flags.has(Flags::INJECTED) {
        let offset = if fc.frame_type() == FrameType::Control {
            // BAR has a starting sequence field; other control frames do
            // not have the normal sequence-control field.
            if fc.subtype() != 8 {
                return Err(Error::Policy);
            }
            18
        } else {
            22
        };
        Some(u16::from_le_bytes(read(packet, offset)?) >> 4)
    } else {
        None
    };
    Ok(Header {
        format: (2 << 14) | ((u32::try_from(len).map_err(|_| Error::Header)? / 2) << 16),
        kind: u32::from(fc_bytes[0] >> 2 & 3) << 4 | u32::from(fc.subtype()),
        tid,
        fixed: !data || multicast || request.flags.has(Flags::MIN_RATE),
        multicast,
        bip,
        seq,
    })
}

fn ethernet(packet: Span<'_>, request: Request, qos: bool) -> Result<Header, Error> {
    if request.protection == Protection::BipCmac
        || request.flags.has(Flags::INJECTED)
        || request.timing != Timing::Normal
    {
        return Err(Error::Policy);
    }
    let ethertype = u16::from_be_bytes(read(packet, 12)?);
    Ok(Header {
        format: u32::from(ethertype >= 0x0600) << 20,
        kind: (2 << 4) | if qos { 8 } else { 0 },
        tid: request.tid,
        fixed: false,
        multicast: false,
        bip: false,
        seq: None,
    })
}

fn resolve_link(link: Option<Link>) -> Result<Link, Error> {
    let link = link.unwrap_or(Link {
        own_mac: 0,
        wmm: 0,
        band: None,
        mld: true,
        basic_rate: 14,
        multicast_rate: None,
        beacon_rate: None,
    });
    if link.own_mac > 0x3f
        || link.wmm > 3
        || link.band.is_some_and(|band| band > 2)
        || link.basic_rate > 0x3f
        || link.multicast_rate.is_some_and(|rate| rate > 0x3f)
        || link.beacon_rate.is_some_and(|rate| rate > 0x3f)
    {
        return Err(Error::Field);
    }
    Ok(link)
}

fn lifetime(ms: u32) -> u32 {
    // Hardware counts 64 TU; host may program only the lower seven bits.
    (ms.saturating_mul(1000) / 65_536).clamp(1, 0x7f)
}

fn apply_timing(words: &mut [u32; 8], kind: u32, timing: Timing) -> Result<(), Error> {
    match timing {
        Timing::Normal => {}
        Timing::OffChannel(ms) if kind >> 4 == 0 => words[2] |= lifetime(ms) << 16,
        Timing::ProbeResponse {
            lifetime_ms,
            retry_limit,
        } if kind == 5 && retry_limit <= 31 => {
            words[2] |= lifetime(lifetime_ms) << 16;
            words[3] = (words[3] & !(0x1f << 11)) | (u32::from(retry_limit) << 11);
            words[6] |= (1 << 15) | (1 << 28);
        }
        _ => return Err(Error::Policy),
    }
    Ok(())
}

/// CPU-endian descriptor words, ready for little-endian serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Descriptor(pub [u32; 8]);

impl Descriptor {
    /// Encode the MT7925 `PCIe` TXD using the original logical packet bytes.
    ///
    /// # Errors
    /// Invalid header, policy, context or byte count.
    pub fn encode(packet: Span<'_>, request: Request) -> Result<Self, Error> {
        let count = u16::try_from(packet.len().checked_add(BYTES).ok_or(Error::Length)?)
            .map_err(|_| Error::Length)?;
        if request.wlan > 0x0fff
            || request.tid > 15
            || (request.pid < 3 && request.report_format != ReportFormat::Packet)
        {
            return Err(Error::Field);
        }
        let link = resolve_link(request.link)?;
        let (queue, format) = match request.queue {
            Queue::Access(ac) if ac <= 3 => (link.wmm * 4 + 3 - ac, 0),
            Queue::Access(_) => return Err(Error::Field),
            Queue::Alternate => (0x10, 0),
            Queue::Beacon => (0x12, 3),
            Queue::Discovery => (0x10, 3),
        };
        let header = match request.format {
            Format::Native => native(packet, request)?,
            Format::Ethernet { qos } => ethernet(packet, request, qos)?,
        };
        if format == 3 && request.format != Format::Native {
            return Err(Error::Policy);
        }
        let mut words = [0; 8];
        words[0] = u32::from(count) | (format << 23) | (u32::from(queue) << 25);
        words[1] = u32::from(request.wlan)
            | (u32::from(link.own_mac) << 25)
            | (u32::from(link.band.unwrap_or(0)) << 12)
            | header.format
            | (u32::from(header.tid) << 21);
        words[2] = header.kind;
        words[3] = 15 << 11;
        if request.protection == Protection::Encrypt {
            words[3] |= 1 << 1;
        }
        if request.flags.has(Flags::NO_ACK) {
            words[3] |= 1;
        }
        if request.flags.has(Flags::AMSDU) {
            words[3] |= 1 << 5;
        }
        if header.bip {
            words[1] |= 1 << 24;
        }
        if header.multicast {
            words[3] |= 1 << 4;
        }
        if header.kind == 8 {
            words[3] |= 0x1f << 11;
        } // beacon
        if let Some(seq) = header.seq {
            words[3] |= (1 << 31) | (u32::from(seq) << 16);
            words[3] &= !(1 << 5);
        }
        words[5] = u32::from(request.pid);
        if request.pid >= 3 {
            words[5] |= (1 << 10) | request.report_format.descriptor_bit();
            words[3] |= 1 << 28;
            words[3] &= !(1 << 5);
        }
        words[6] = (1 << 4) | (1 << 2);
        if request.link.is_some() && (!link.mld || (0x10..=0x12).contains(&queue)) {
            words[6] |= 1 << 3;
        }
        if header.fixed {
            words[1] |= 1 << 31;
            words[3] |= 1 << 28;
            let rate = if header.kind >> 4 == 2 && header.multicast {
                link.multicast_rate.filter(|rate| *rate != 0)
            } else if request.queue == Queue::Beacon {
                link.beacon_rate.filter(|rate| *rate != 0)
            } else {
                None
            }
            .unwrap_or(link.basic_rate);
            words[6] |= u32::from(rate) << 16;
        }
        apply_timing(&mut words, header.kind, request.timing)?;
        Ok(Self(words))
    }

    /// Combine a checked TXD with the payload pointer list for a data token.
    ///
    /// # Errors
    /// Firmware template, mismatched total payload extent or pointer geometry.
    pub fn metadata(
        self,
        token: u16,
        segments: &[Buffer],
    ) -> Result<[u8; crate::tx::METADATA_BYTES], Error> {
        if (self.0[0] >> 23) & 3 != 0 {
            return Err(Error::Template);
        }
        let length = usize::from(u16::from_le_bytes([
            self.0[0].to_le_bytes()[0],
            self.0[0].to_le_bytes()[1],
        ]))
        .checked_sub(BYTES)
        .ok_or(Error::Length)?;
        if segments.len() > descriptor::TX_POINTER_SEGMENTS {
            return Err(Error::Pointer(descriptor::Error::TooManySegments));
        }
        if segments
            .iter()
            .map(|segment| usize::from(segment.length()))
            .sum::<usize>()
            != length
        {
            return Err(Error::Mapping);
        }
        let txp = descriptor::tx_pointer(token, segments).map_err(Error::Pointer)?;
        let mut bytes = [0; crate::tx::METADATA_BYTES];
        bytes[..BYTES].copy_from_slice(&self.bytes());
        bytes[BYTES..].copy_from_slice(&txp);
        Ok(bytes)
    }

    /// Serialize in the device's little-endian wire order.
    #[must_use = "write the descriptor into the DMA metadata allocation"]
    pub fn bytes(self) -> [u8; BYTES] {
        let mut bytes = [0; BYTES];
        for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(self.0) {
            *out = word.to_le_bytes();
        }
        bytes
    }
}

/// Build the exact TXD/TXP metadata for one data-ring token. All four
/// payload pointer slots are supported and checked against the packet size.
///
/// # Errors
/// Invalid descriptor or token/pointer geometry, mismatched mapping length,
/// or a firmware-owned template rather than a PCI data-ring packet.
pub fn metadata(
    packet: Span<'_>,
    request: Request,
    token: u16,
    segments: &[Buffer],
) -> Result<[u8; crate::tx::METADATA_BYTES], Error> {
    if matches!(request.queue, Queue::Beacon | Queue::Discovery) {
        return Err(Error::Template);
    }
    Descriptor::encode(packet, request)?.metadata(token, segments)
}
