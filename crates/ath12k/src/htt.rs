// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire definitions from ath12k/dp_htt.h and dp_htt.c.
//! HTT firmware version, ring setup and peer mapping messages.
//!
//! Ring setup describes already-owned DMA storage; encoding an address does
//! not establish its validity or transfer its ownership to the firmware.

use core::num::NonZeroU16;

pub const TARGET_MAJOR: u8 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataVersion {
    V1,
    V2,
}

impl MetadataVersion {
    #[must_use = "send the HTT version request before configuring rings"]
    pub const fn request(self) -> [u8; 8] {
        let version = match self {
            Self::V1 => 1,
            Self::V2 => 2,
        };
        [0, 0, 0, 0, 5, 4, version, 0]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
}

impl Version {
    #[must_use = "reject incompatible HTT major versions before configuring rings"]
    pub const fn supported(self) -> bool {
        self.major == TARGET_MAJOR
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    InvalidMacId,
    InvalidEntrySize,
    InvalidRingSize,
    InvalidBatchThreshold,
    InvalidTimerThreshold,
    InvalidLowThreshold,
    UnalignedAddress,
    InvalidPdevMask,
    InvalidFilter,
}

/// HTT-facing ring direction, distinct from DMA mapping direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Direction {
    HardwareToSoftware = 0,
    SoftwareToHardware = 1,
    SoftwareToSoftware = 2,
}

/// The firmware ring identifiers, not HAL register indices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RingId {
    RxHostBuffer = 0,
    RxMonitorStatus = 1,
    RxMonitorBuffer = 2,
    RxMonitorDescriptor = 3,
    RxMonitorDestination = 4,
    Host1ToFirmwareRxBuffer = 5,
    Host2ToFirmwareRxBuffer = 6,
    RxNonMonitorDestination = 7,
    RxHostBuffer2 = 8,
    TxMonitorHostBuffer = 9,
    TxMonitorHostDestination = 10,
    RxMonitorHostBuffer = 11,
    RxMonitorHostDestination = 12,
}

/// Native functional ring role. The current ath12k setup path uses these
/// seven roles; HAL profile selection decides the buffer-refill topology.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    RxBuffer,
    FirmwareRefill,
    RxDestination,
    MonitorBuffer,
    MonitorStatus,
    MonitorDestination,
    MonitorDescriptor,
}

impl Role {
    const fn wire(self) -> (RingId, Direction) {
        use Direction::{HardwareToSoftware, SoftwareToHardware, SoftwareToSoftware};
        match self {
            Self::RxBuffer => (RingId::RxHostBuffer, SoftwareToHardware),
            Self::FirmwareRefill => (RingId::Host1ToFirmwareRxBuffer, SoftwareToSoftware),
            Self::RxDestination => (RingId::RxNonMonitorDestination, HardwareToSoftware),
            Self::MonitorBuffer => (RingId::RxMonitorHostBuffer, SoftwareToHardware),
            Self::MonitorStatus => (RingId::RxMonitorStatus, SoftwareToHardware),
            Self::MonitorDestination => (RingId::RxMonitorHostDestination, HardwareToSoftware),
            Self::MonitorDescriptor => (RingId::RxMonitorDescriptor, SoftwareToHardware),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub id: RingId,
    pub direction: Direction,
    pub pdev: u8,
}

impl Route {
    /// Convert a logical zero-based MAC index into the firmware pdev field.
    /// Hardware-facing rings use MAC+1; software-to-software uses MAC.
    ///
    /// # Errors
    /// The MAC index must fit after the required offset.
    pub fn lmac(role: Role, mac: u8) -> Result<Self, Error> {
        let (id, direction) = role.wire();
        let pdev = if direction == Direction::SoftwareToSoftware {
            mac
        } else {
            mac.checked_add(1).ok_or(Error::InvalidMacId)?
        };
        Ok(Self {
            id,
            direction,
            pdev,
        })
    }
}

/// Checked descriptor and ring geometry expressed in wire words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Geometry {
    entries: NonZeroU16,
    entry_words: u8,
    ring_words: u16,
}

impl Geometry {
    /// Convert byte-sized descriptors and entry counts to firmware units.
    ///
    /// # Errors
    /// Rejects zero, unaligned or unrepresentable sizes rather than masking
    /// overflowing fields into an incorrect DMA geometry.
    pub fn new(entries: u32, entry_bytes: u32) -> Result<Self, Error> {
        if entry_bytes == 0 || !entry_bytes.is_multiple_of(4) {
            return Err(Error::InvalidEntrySize);
        }
        let entry_words = u8::try_from(entry_bytes / 4).map_err(|_| Error::InvalidEntrySize)?;
        let entries = u16::try_from(entries)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(Error::InvalidRingSize)?;
        let ring_words = entries
            .get()
            .checked_mul(u16::from(entry_words))
            .ok_or(Error::InvalidRingSize)?;
        Ok(Self {
            entries,
            entry_words,
            ring_words,
        })
    }

    #[must_use = "the DMA ring must contain the negotiated entry count"]
    pub const fn entries(self) -> NonZeroU16 {
        self.entries
    }

    #[must_use = "the descriptor stride is used by the DMA ring"]
    pub const fn entry_bytes(self) -> u16 {
        (self.entry_words as u16) * 4
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Swaps {
    pub msi: bool,
    pub host_firmware: bool,
    pub tlv: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum Prefetch {
    #[default]
    Disabled = 0,
    Us1 = 1,
    Us4 = 2,
    Us8 = 3,
    Us16 = 4,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Interrupt {
    pub batch_entries: u32,
    pub timer_us: u32,
    pub level: bool,
    pub low_threshold: Option<u16>,
    pub prefetch: Prefetch,
    pub response_required: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Addresses {
    pub ring: u64,
    pub head: u64,
    pub tail: u64,
    pub msi: u64,
    pub msi_data: u32,
}

/// Firmware setup for a host-facing SRNG. Hardware profile and DMA owner
/// are responsible for alignment stronger than the wire's word alignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingSetup {
    pub route: Route,
    pub geometry: Geometry,
    pub addresses: Addresses,
    pub swaps: Swaps,
    pub interrupt: Interrupt,
}

impl RingSetup {
    /// Encode the 13 little-endian dwords used by the firmware.
    ///
    /// # Errors
    /// Rejects non-word-aligned DMA addresses, out-of-range interrupt
    /// thresholds and timer values that cannot fit in their wire fields.
    pub fn encode(self) -> Result<[u8; 52], Error> {
        let Self {
            route,
            geometry,
            addresses,
            swaps,
            interrupt,
        } = self;
        if [
            addresses.ring,
            addresses.head,
            addresses.tail,
            addresses.msi,
        ]
        .iter()
        .any(|addr| addr & 3 != 0)
        {
            return Err(Error::UnalignedAddress);
        }
        let batch = interrupt
            .batch_entries
            .checked_mul(u32::from(geometry.entry_words))
            .filter(|&words| words <= 0x7fff)
            .ok_or(Error::InvalidBatchThreshold)?;
        // Reference converts microseconds to 8us ticks by rounding down.
        let timer =
            u16::try_from(interrupt.timer_us >> 3).map_err(|_| Error::InvalidTimerThreshold)?;
        let low = interrupt.low_threshold.unwrap_or(0);
        if low > geometry.entries.get() {
            return Err(Error::InvalidLowThreshold);
        }
        let info0 = 0x0b
            | (u32::from(route.pdev) << 8)
            | ((route.id as u32) << 16)
            | ((route.direction as u32) << 24);
        let info1 = u32::from(geometry.ring_words)
            | (u32::from(geometry.entry_words) << 16)
            | (u32::from(route.direction == Direction::SoftwareToHardware) << 25)
            | (u32::from(swaps.msi) << 27)
            | (u32::from(swaps.host_firmware) << 28)
            | (u32::from(swaps.tlv) << 29);
        let intr_info = batch | (u32::from(interrupt.level) << 15) | (u32::from(timer) << 16);
        let info2 = u32::from(low)
            | ((interrupt.prefetch as u32) << 16)
            | (u32::from(interrupt.response_required) << 19);
        let mut bytes = [0; 52];
        bytes[..4].copy_from_slice(&info0.to_le_bytes());
        bytes[4..12].copy_from_slice(&addresses.ring.to_le_bytes());
        bytes[12..16].copy_from_slice(&info1.to_le_bytes());
        bytes[16..24].copy_from_slice(&addresses.head.to_le_bytes());
        bytes[24..32].copy_from_slice(&addresses.tail.to_le_bytes());
        bytes[32..40].copy_from_slice(&addresses.msi.to_le_bytes());
        bytes[40..44].copy_from_slice(&addresses.msi_data.to_le_bytes());
        bytes[44..48].copy_from_slice(&intr_info.to_le_bytes());
        bytes[48..].copy_from_slice(&info2.to_le_bytes());
        Ok(bytes)
    }
}

/// PPDU statistics subscription, including the reserved `SoC` stats bit.
///
/// # Errors
/// The firmware pdev mask is seven bits wide.
pub const fn ppdu_stats_request(pdev_mask: u8, soc: bool, tags: u16) -> Result<[u8; 4], Error> {
    if pdev_mask > 127 {
        return Err(Error::InvalidPdevMask);
    }
    let [lo, hi] = tags.to_le_bytes();
    Ok([0x11, (pdev_mask << 1) | soc as u8, lo, hi])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerHardware {
    pub ast_hash: u16,
    pub hardware_peer: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerMap {
    pub vdev: u8,
    pub peer: u16,
    pub address: [u8; 6],
    pub hardware: Option<PeerHardware>,
}

/// An MLD peer identity is not a link peer ID with a magic validity bit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloPeerMap {
    pub firmware_id: u16,
    pub address: [u8; 6],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    Version(Version),
    LinkMap(PeerMap),
    LinkUnmap { peer: u16 },
    MloMap(MloPeerMap),
    Unknown { id: u8, bytes: &'a [u8] },
}

fn peer_address(body: &[u8]) -> Result<[u8; 6], Error> {
    body.first_chunk::<6>().copied().ok_or(Error::Truncated)
}

impl<'a> Event<'a> {
    /// Decode version and peer lifecycle events with their exact field
    /// layouts. The three link-map wire variants normalize into one native
    /// event; old firmware may omit hardware identity entirely.
    ///
    /// # Errors
    /// Rejects messages shorter than the fields they claim to contain.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let ([id, vdev, p0, p1], body) = bytes.split_first_chunk::<4>().ok_or(Error::Truncated)?;
        let peer = u16::from_le_bytes([*p0, *p1]);
        match id {
            0 => Ok(Self::Version(Version {
                major: *p0,
                minor: *vdev,
            })),
            3 | 0x1e | 0x2b => {
                let address = peer_address(body)?;
                let hardware = match id {
                    0x1e => {
                        let [_, _, _, _, _, _, h0, h1, a0, a1, _, _] =
                            *body.first_chunk::<12>().ok_or(Error::Truncated)?;
                        Some(PeerHardware {
                            ast_hash: u16::from_le_bytes([a0, a1]),
                            hardware_peer: u16::from_le_bytes([h0, h1]),
                        })
                    }
                    0x2b => {
                        let [_, _, _, _, _, _, _, _, h0, h1, a0, a1] =
                            *body.first_chunk::<12>().ok_or(Error::Truncated)?;
                        Some(PeerHardware {
                            ast_hash: u16::from_le_bytes([a0, a1]),
                            hardware_peer: u16::from_le_bytes([h0, h1]),
                        })
                    }
                    _ => {
                        // info1 is a complete dword even when only low 16 bits are used.
                        body.first_chunk::<8>().ok_or(Error::Truncated)?;
                        None
                    }
                };
                Ok(Self::LinkMap(PeerMap {
                    vdev: *vdev,
                    peer,
                    address,
                    hardware,
                }))
            }
            4 | 0x1f => Ok(Self::LinkUnmap { peer }),
            0x29 => {
                // Source requires the full event including reserved words.
                body.first_chunk::<28>().ok_or(Error::Truncated)?;
                Ok(Self::MloMap(MloPeerMap {
                    firmware_id: u16::from_le_bytes([*vdev, *p0]),
                    address: peer_address(body)?,
                }))
            }
            _ => Ok(Self::Unknown { id: *id, bytes }),
        }
    }
}

/// Explicit offsets in the RX buffer, in bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RxOffsets {
    pub packet: u16,
    pub header: u16,
    pub mpdu_end: u16,
    pub mpdu_start: u16,
    pub msdu_end: u16,
    pub msdu_start: u16,
    pub attention: u16,
}

/// Selected compact TLV words. Both start and MSDU-end masks must be nonzero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactMasks {
    pub mpdu_start: u16,
    pub mpdu_end: u8,
    pub msdu_end: u32,
}

pub const RX_FILTER_BYTES: usize = 68;

/// RX ring selection, independent of the number of descriptors in the ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxFilter {
    pub route: Route,
    pub swaps: Swaps,
    pub buffer_bytes: u16,
    /// Management, control and data capture lengths, in firmware units.
    pub capture_lengths: [u8; 3],
    pub packet_flags: [u32; 4],
    pub tlvs: u32,
    pub offsets: Option<RxOffsets>,
    pub compact: Option<CompactMasks>,
    pub drop_threshold: Option<u16>,
    pub logs: [bool; 3],
    pub packet_tlv_offset: Option<u16>,
    pub monitor_enabled: bool,
}

impl RxFilter {
    /// Encode the complete RX ring selection command.
    ///
    /// # Errors
    /// Rejects unrepresentable capture lengths, offsets, thresholds and masks.
    pub fn encode(self) -> Result<[u8; RX_FILTER_BYTES], Error> {
        if self.buffer_bytes == 0
            || self.capture_lengths.iter().any(|length| *length > 7)
            || self
                .drop_threshold
                .is_some_and(|threshold| threshold > 1023)
            || self.packet_tlv_offset.is_some_and(|offset| offset > 0x3fff)
            || self.compact.is_some_and(|mask| {
                mask.mpdu_start == 0
                    || mask.mpdu_end > 7
                    || mask.msdu_end == 0
                    || mask.msdu_end > 0x1_ffff
            })
        {
            return Err(Error::InvalidFilter);
        }
        let offsets = self.offsets.unwrap_or_default();
        let masks = self.compact.map_or([0, 0], |mask| {
            [
                u32::from(mask.mpdu_start) | (u32::from(mask.mpdu_end) << 16),
                mask.msdu_end,
            ]
        });
        let [management, control, data] = self.capture_lengths.map(u32::from);
        let [log_management, log_control, log_data] = self.logs.map(u32::from);
        let words = [
            0x0c | (u32::from(self.route.pdev) << 8)
                | ((self.route.id as u32) << 16)
                | (u32::from(self.swaps.msi) << 24)
                | (u32::from(self.swaps.tlv) << 25)
                | (u32::from(self.offsets.is_some()) << 26)
                | (u32::from(self.drop_threshold.is_some()) << 27)
                | (u32::from(self.monitor_enabled) << 28),
            u32::from(self.buffer_bytes) | (management << 16) | (control << 19) | (data << 22),
            self.packet_flags[0],
            self.packet_flags[1],
            self.packet_flags[2],
            self.packet_flags[3],
            self.tlvs,
            u32::from(offsets.packet) | (u32::from(offsets.header) << 16),
            u32::from(offsets.mpdu_end) | (u32::from(offsets.mpdu_start) << 16),
            u32::from(offsets.msdu_end) | (u32::from(offsets.msdu_start) << 16),
            u32::from(offsets.attention),
            u32::from(self.drop_threshold.unwrap_or_default())
                | (log_management << 17)
                | (log_control << 18)
                | (log_data << 19)
                | (u32::from(self.compact.is_some()) << 23),
            0,
            0,
            masks[0],
            masks[1],
            u32::from(self.packet_tlv_offset.is_some())
                | (u32::from(self.packet_tlv_offset.unwrap_or_default()) << 1),
        ];
        let mut output = [0; RX_FILTER_BYTES];
        for (destination, source) in output.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *destination = source.to_le_bytes();
        }
        Ok(output)
    }
}
