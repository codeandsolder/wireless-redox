// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire definitions from ath12k/dp_htt.h and dp_htt.c.
//! HTT firmware version, ring setup and peer mapping messages.
//!
//! Ring setup describes already-owned DMA storage; encoding an address does
//! not establish its validity or transfer its ownership to the firmware.

pub mod umac_host;
pub mod umac_recovery;

use core::num::NonZeroU16;
pub mod umac_host;
pub mod umac_recovery;

use crate::ppdu_telemetry;

/// HTT major protocol version supported by this implementation.
pub const TARGET_MAJOR: u8 = 3;

/// Host peer metadata format requested in the HTT version message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataVersion {
    /// Request metadata format version one.
    V1,
    /// Request metadata format version two.
    V2,
}

impl MetadataVersion {
    /// Encode the version request with the selected metadata format.
    #[must_use = "send the HTT version request before configuring rings"]
    pub const fn request(self) -> [u8; 8] {
        let version = match self {
            Self::V1 => 1,
            Self::V2 => 2,
        };
        [0, 0, 0, 0, 5, 4, version, 0]
    }
}

/// Firmware HTT protocol version response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    /// Major protocol version reported by firmware.
    pub major: u8,
    /// Minor protocol version reported by firmware.
    pub minor: u8,
}

impl Version {
    /// Whether the reported major protocol version is supported.
    #[must_use = "reject incompatible HTT major versions before configuring rings"]
    pub const fn supported(self) -> bool {
        self.major == TARGET_MAJOR
    }
}

/// HTT message decoding or ring setup validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Event does not contain its required wire fields.
    Truncated,
    /// A recognized timing report is malformed.
    ClockOffset(crate::clock_telemetry::Error),
    /// Invalid original PPDU report framing.
    Ppdu(ppdu_telemetry::Error),
    /// MAC index cannot fit the derived firmware physical-device field.
    InvalidMacId,
    /// Descriptor size cannot be represented in wire words.
    InvalidEntrySize,
    /// Ring entry count or total word size cannot be represented.
    InvalidRingSize,
    /// Batch interrupt threshold exceeds its wire field.
    InvalidBatchThreshold,
    /// Timer interrupt threshold exceeds its wire field.
    InvalidTimerThreshold,
    /// Low-watermark threshold exceeds its wire field.
    InvalidLowThreshold,
    /// Ring or pointer address is not word-aligned.
    UnalignedAddress,
    /// Physical-device mask cannot represent the requested selection.
    InvalidPdevMask,
    /// RX filter geometry or options are inconsistent.
    InvalidFilter,
}

/// HTT-facing ring direction, distinct from DMA mapping direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Direction {
    /// Hardware produces entries consumed by host software.
    HardwareToSoftware = 0,
    /// Host software produces entries consumed by hardware.
    SoftwareToHardware = 1,
    /// Host software and firmware communicate through the ring.
    SoftwareToSoftware = 2,
}

/// The firmware ring identifiers, not HAL register indices.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RingId {
    /// Host-provided receive data buffer ring.
    RxHostBuffer = 0,
    /// Receive monitor status ring.
    RxMonitorStatus = 1,
    /// Receive monitor buffer ring.
    RxMonitorBuffer = 2,
    /// Receive monitor descriptor ring.
    RxMonitorDescriptor = 3,
    /// Receive monitor destination ring.
    RxMonitorDestination = 4,
    /// First host-to-firmware receive buffer ring.
    Host1ToFirmwareRxBuffer = 5,
    /// Second host-to-firmware receive buffer ring.
    Host2ToFirmwareRxBuffer = 6,
    /// Non-monitor receive destination ring.
    RxNonMonitorDestination = 7,
    /// Secondary host receive buffer ring.
    RxHostBuffer2 = 8,
    /// Host-provided transmit monitor buffer ring.
    TxMonitorHostBuffer = 9,
    /// Transmit monitor destination ring.
    TxMonitorHostDestination = 10,
    /// Host-provided receive monitor buffer ring.
    RxMonitorHostBuffer = 11,
    /// Host-facing receive monitor destination ring.
    RxMonitorHostDestination = 12,
}

/// Native functional ring role. The current ath12k setup path uses these
/// seven roles; HAL profile selection decides the buffer-refill topology.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Ordinary receive buffer refill role.
    RxBuffer,
    /// Firmware-facing receive buffer refill role.
    FirmwareRefill,
    /// Ordinary receive destination role.
    RxDestination,
    /// Receive monitor buffer supply role.
    MonitorBuffer,
    /// Receive monitor status-buffer supply role.
    MonitorStatus,
    /// Receive monitor destination role.
    MonitorDestination,
    /// Receive monitor descriptor supply role.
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

/// Wire ring identity and physical-device routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    /// Firmware ring identifier.
    pub id: RingId,
    /// Firmware-defined producer and consumer direction.
    pub direction: Direction,
    /// Physical-device selector encoded in the HTT command.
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

    /// Validated physical ring entry count.
    #[must_use = "the DMA ring must contain the negotiated entry count"]
    pub const fn entries(self) -> NonZeroU16 {
        self.entries
    }

    /// Validated descriptor stride in bytes.
    #[must_use = "the descriptor stride is used by the DMA ring"]
    pub const fn entry_bytes(self) -> u16 {
        (self.entry_words as u16) * 4
    }
}

/// Byte-swap options encoded in ring setup or filter selection.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Swaps {
    /// Enable MSI byte swapping.
    pub msi: bool,
    /// Enable host/firmware data byte swapping.
    pub host_firmware: bool,
    /// Enable TLV byte swapping.
    pub tlv: bool,
}

/// Firmware prefetch interval selector.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum Prefetch {
    /// Disable prefetch.
    #[default]
    Disabled = 0,
    /// Prefetch at the one-microsecond interval.
    Us1 = 1,
    /// Prefetch at the four-microsecond interval.
    Us4 = 2,
    /// Prefetch at the eight-microsecond interval.
    Us8 = 3,
    /// Prefetch at the sixteen-microsecond interval.
    Us16 = 4,
}

/// Firmware ring interrupt configuration.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Interrupt {
    /// Interrupt batch threshold in descriptors.
    pub batch_entries: u32,
    /// Interrupt timer threshold in microseconds.
    pub timer_us: u32,
    /// Select level-sensitive interrupt behavior.
    pub level: bool,
    /// Optional low-watermark threshold in entries.
    pub low_threshold: Option<u16>,
    /// Firmware prefetch interval selector.
    pub prefetch: Prefetch,
    /// Request a firmware response to ring setup.
    pub response_required: bool,
}

/// Original DMA addresses for a host-facing ring and its interrupt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Addresses {
    /// Device-visible descriptor ring base.
    pub ring: u64,
    /// Device-visible head-pointer address.
    pub head: u64,
    /// Device-visible tail-pointer address.
    pub tail: u64,
    /// Assigned MSI doorbell address.
    pub msi: u64,
    /// Assigned MSI message data.
    pub msi_data: u32,
}

/// Firmware setup for a host-facing SRNG. Hardware profile and DMA owner
/// are responsible for alignment stronger than the wire's word alignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingSetup {
    /// Firmware ring identity, direction and physical-device selector.
    pub route: Route,
    /// Validated ring size and descriptor geometry.
    pub geometry: Geometry,
    /// Original allocated ring, pointer and MSI addresses.
    pub addresses: Addresses,
    /// Byte-swap configuration.
    pub swaps: Swaps,
    /// Interrupt thresholds and response policy.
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
        // The HAL stores the low watermark in descriptor words, just as
        // the interrupt batch counter. The public policy uses entries.
        let low = interrupt.low_threshold.unwrap_or(0);
        if low > geometry.entries.get() {
            return Err(Error::InvalidLowThreshold);
        }
        let low = low
            .checked_mul(u16::from(geometry.entry_words))
            .ok_or(Error::InvalidLowThreshold)?;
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

/// Original Wave7 WBE stock PPDU report subscription.
///
/// Includes common,
/// user-common, rate, scheduler, completion, ACK/BA, flush and user array.
/// The firmware can additionally emit MLO scheduling notifications.
pub const PPDU_STATS_DEFAULT: u16 = 0x0e67;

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

/// Optional hardware identity supplied by newer peer-map events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerHardware {
    /// Hardware address-search-table hash.
    pub ast_hash: u16,
    /// Hardware peer identifier.
    pub hardware_peer: u16,
}

/// Normalized firmware link-peer mapping event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerMap {
    /// Firmware virtual-device identifier.
    pub vdev: u8,
    /// Firmware link-peer identifier.
    pub peer: u16,
    /// Link-peer MAC address.
    pub address: [u8; 6],
    /// Optional hardware peer and address-search identity.
    pub hardware: Option<PeerHardware>,
}

/// An MLD peer identity is not a link peer ID with a magic validity bit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloPeerMap {
    /// Firmware multi-link peer identifier.
    pub firmware_id: u16,
    /// Multi-link device MAC address.
    pub address: [u8; 6],
}

/// Decoded HTT event retaining unknown message bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    /// Firmware protocol version response.
    Version(Version),
    /// Link-peer mapping notification.
    LinkMap(PeerMap),
    /// Link-peer unmapping notification.
    LinkUnmap {
        /// Firmware link-peer identifier to unmap.
        peer: u16,
    },
    /// Multi-link peer mapping notification.
    MloMap(MloPeerMap),
    /// Original MLO clock offset, without an inferred clock mapping.
    MloOffset(crate::clock_telemetry::MloOffset),
    /// Original PPDU framing, without assuming the firmware TLV profile.
    Ppdu(ppdu_telemetry::Framing<'a>),
    /// Unrecognized HTT event retained for diagnostics or dispatch.
    Unknown {
        /// Original HTT event type identifier.
        id: u8,
        /// Complete original event bytes.
        bytes: &'a [u8],
    },
}

fn peer_address(body: &[u8]) -> Result<[u8; 6], Error> {
    body.first_chunk::<6>().copied().ok_or(Error::Truncated)
}

/// Identify the PPDU indication before attempting typed report decoding.
/// A malformed known indication is still distinct from an unknown event.
pub(crate) fn ppdu_indication(
    bytes: &[u8],
) -> Option<Result<ppdu_telemetry::Framing<'_>, ppdu_telemetry::Error>> {
    (bytes.first() == Some(&ppdu_telemetry::MESSAGE)).then(|| ppdu_telemetry::Framing::parse(bytes))
}

impl<'a> Event<'a> {
    /// Decode version, original PPDU framing, MLO timing and peer lifecycle events with exact field
    /// layouts. The three link-map wire variants normalize into one native
    /// event; old firmware may omit hardware identity entirely.
    ///
    /// # Errors
    /// Rejects truncated events and non-exact MLO timing report lengths.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if let Some(report) = ppdu_indication(bytes) {
            return report.map(Self::Ppdu).map_err(Error::Ppdu);
        }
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
            &crate::clock_telemetry::MLO_OFFSET_ID => {
                crate::clock_telemetry::MloOffset::parse(bytes)
                    .map(Self::MloOffset)
                    .map_err(Error::ClockOffset)
            }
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
    /// Packet payload offset.
    pub packet: u16,
    /// Captured wireless header offset.
    pub header: u16,
    /// MPDU-end TLV offset.
    pub mpdu_end: u16,
    /// MPDU-start TLV offset.
    pub mpdu_start: u16,
    /// MSDU-end TLV offset.
    pub msdu_end: u16,
    /// MSDU-start TLV offset.
    pub msdu_start: u16,
    /// Attention TLV offset.
    pub attention: u16,
}

/// Selected compact TLV words. Both start and MSDU-end masks must be nonzero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactMasks {
    /// MPDU-start compact word-selection mask.
    pub mpdu_start: u16,
    /// MPDU-end compact word-selection mask.
    pub mpdu_end: u8,
    /// MSDU-end compact word-selection mask.
    pub msdu_end: u32,
}

/// Encoded RX ring selection command size in bytes.
pub const RX_FILTER_BYTES: usize = 68;

/// RX ring selection, independent of the number of descriptors in the ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxFilter {
    /// Firmware ring identity and physical-device selection.
    pub route: Route,
    /// Byte-swap configuration for the selected RX ring.
    pub swaps: Swaps,
    /// Receive buffer size in bytes.
    pub buffer_bytes: u16,
    /// Management, control and data capture lengths, in firmware units.
    pub capture_lengths: [u8; 3],
    /// Raw packet-category and subtype selection flags.
    pub packet_flags: [u32; 4],
    /// Raw receive TLV selection bitmap.
    pub tlvs: u32,
    /// Optional explicit RX buffer offsets.
    pub offsets: Option<RxOffsets>,
    /// Optional compact receive metadata word masks.
    pub compact: Option<CompactMasks>,
    /// Optional firmware receive-drop threshold.
    pub drop_threshold: Option<u16>,
    /// Raw per-category receive logging enables.
    pub logs: [bool; 3],
    /// Optional packet TLV offset override.
    pub packet_tlv_offset: Option<u16>,
    /// Whether monitor capture is enabled.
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

/// Original firmware RX monitor selection, distinct from normal compact RX.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MonitorFilter {
    /// Default PHY status without captured packet DMA.
    Status,
    /// Full monitor packet and PHY status, including other BSS traffic.
    Capture,
    /// Disable the monitor's global register configuration.
    Disabled,
}

// Each subtype occupies three adjacent FP/MD/MO bits. The status profile
// selects only FP and excludes the reserved management subtypes and the
// first seven control subtypes. Full capture uses FP and MO, never MD.
const fn packet_categories(subtypes: u32, category: u32) -> u32 {
    let mut flags = 0;
    let mut index = 0;
    while index < 10 {
        if subtypes & (1 << index) != 0 {
            flags |= category << (3 * index);
        }
        index += 1;
    }
    flags
}

impl MonitorFilter {
    /// Encode the original monitor destination selection for its bound route.
    ///
    /// The buffer extent is the monitor DMA allocation size, not the number
    /// of descriptors in the refill ring. All monitor TLVs are uncompressed.
    ///
    /// # Errors
    /// Rejects a route other than the hardware-to-host monitor destination.
    pub fn encode(self, route: Route, swaps: Swaps) -> Result<[u8; RX_FILTER_BYTES], Error> {
        if route.id != RingId::RxMonitorHostDestination
            || route.direction != Direction::HardwareToSoftware
            || route.pdev == 0
        {
            return Err(Error::InvalidFilter);
        }
        let (packet_flags, tlvs) = match self {
            Self::Status => (
                [
                    packet_categories(0x37f, 1),
                    packet_categories(0x1f, 1),
                    packet_categories(0x380, 1),
                    packet_categories(0x1ff, 1),
                ],
                // MPDU_START, PPDU_END, STATUS_DONE, START_USER_INFO
                0x3201,
            ),
            Self::Capture => (
                [
                    packet_categories(0x3ff, 5),
                    packet_categories(0x3f, 5),
                    packet_categories(0x3ff, 5),
                    packet_categories(0x1ff, 5),
                ],
                // All monitor destination records except ATTENTION.
                0x3f7f,
            ),
            Self::Disabled => ([0; 4], 0),
        };
        let capture = self == Self::Capture;
        RxFilter {
            route,
            swaps,
            buffer_bytes: crate::rx_wire::RX_DMA_BYTES,
            capture_lengths: if capture { [7; 3] } else { [0; 3] },
            packet_flags,
            tlvs,
            offsets: None,
            compact: None,
            drop_threshold: capture.then_some(32),
            logs: [capture; 3],
            packet_tlv_offset: capture.then_some(1),
            monitor_enabled: self != Self::Disabled,
        }
        .encode()
    }
}

/// HTT messages whose publication state belongs to the native transport.
pub(crate) const fn owned_command(payload: &[u8]) -> bool {
    // TX monitor, SAWF and UMAC recovery require their original typed owners.
    matches!(
        payload.first(),
        Some(0 | 0xb | 0xc | 0x1b..=0x1e | 0x21 | 0x22)
    )
}
