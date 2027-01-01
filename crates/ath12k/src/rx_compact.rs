// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Compact QCN9274-family RX descriptors used by IPQ5332 and QCN6432.
//!
//! The descriptor layout is tied to the selected RXDMA qword masks.
//! Only MPDU-start metadata from the first buffer and MSDU-end metadata
//! from the completed terminal buffer are valid (Wave 7 patch 737).

use wireless_ieee80211::phy::{Bandwidth, Guard, Rate, ShortGi};

use crate::{legacy_data_bitrate, rx_msdu::End};

/// Byte length of the compact terminal MSDU-end metadata block.
pub const MSDU_END_BYTES: usize = 48;
/// Byte length of the compact first-buffer MPDU-start metadata block.
pub const MPDU_START_BYTES: usize = 80;
/// Total compact prefix byte length in RXDMA geometry units.
pub const DESCRIPTOR_BYTES_U16: u16 = 128;
/// Total compact prefix byte length for buffer slicing.
pub const DESCRIPTOR_BYTES: usize = MSDU_END_BYTES + MPDU_START_BYTES;
const _: () = assert!(DESCRIPTOR_BYTES == DESCRIPTOR_BYTES_U16 as usize);
/// MPDU-start qword selection mask programmed into RXDMA.
pub const MPDU_START_MASK: u16 = 0x0ffc;
/// MSDU-end qword selection mask programmed into RXDMA.
pub const MSDU_END_MASK: u32 = 0x0001_3441;

/// Compact descriptor validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input does not contain a complete compact descriptor prefix.
    Truncated,
    /// Terminal buffer does not have the MSDU-done bit set.
    Incomplete,
    /// Reassembled payload length does not fit the hardware field.
    InvalidLength,
}

/// Translate the common HAL encryption enum into native receive layouts.
#[must_use = "reject unsupported raw crypto layouts"]
pub const fn cipher(code: u8) -> Option<wireless_mac80211::rx_fragments::raw::Cipher> {
    use wireless_mac80211::rx_fragments::raw::Cipher;
    match code {
        2 => Some(Cipher::Tkip),
        4 => Some(Cipher::TkipMichael),
        6 => Some(Cipher::Ccmp128),
        7 => Some(Cipher::Open),
        8 => Some(Cipher::Ccmp256),
        9 => Some(Cipher::Gcmp128),
        10 => Some(Cipher::Gcmp256),
        _ => None,
    }
}

/// Completed MSDU fields. The original hardware flags remain available
/// for later receive status and decapsulation decisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Msdu {
    flags: u16,
    length_offsets: u32,
    protocol: u32,
    rate: RateSample,
    /// Raw physical-layer metadata word from the terminal descriptor.
    pub phy_metadata: u32,
    status: u32,
    completion: u32,
    /// Physical source-link selector from the terminal descriptor.
    pub source_link: u8,
    /// Captured source peer identifier.
    pub source_peer: u16,
    /// Captured source address-search index.
    pub source_index: u16,
    /// Destination address-search index or peer identifier as encoded by hardware.
    pub destination_index_or_peer: u16,
    /// Hardware flow hash word.
    pub flow_hash: u32,
    /// High word of the hardware timestamp.
    pub timestamp_high: u32,
}

impl Msdu {
    /// Derive assembler geometry and optionally validate the terminal source link.
    #[must_use = "use the completed length and first-buffer padding"]
    pub const fn end(self, use_late_link: bool) -> End {
        End {
            length: (self.length_offsets & 0x3fff) as u16,
            l3_padding: ((self.flags >> 10) & 3) as u8,
            done: true,
            hardware_link: if use_late_link {
                Some(self.source_link)
            } else {
                None
            },
        }
    }

    /// Original MSDU position, address-role and TID flags.
    #[must_use = "retain final MSDU position flags and TID"]
    pub const fn flags(self) -> u16 {
        self.flags
    }

    /// Packed payload length and protocol header offsets.
    #[must_use = "retain L3 and L4 offsets as well as payload length"]
    pub const fn length_offsets(self) -> u32 {
        self.length_offsets
    }

    /// Original protocol, decapsulation and mesh flags.
    #[must_use = "retain final decap, protocol and mesh status"]
    pub const fn protocol(self) -> u32 {
        self.protocol
    }

    /// Original receive rate and spatial-stream bitmap word.
    #[must_use = "retain final RSSI, modulation and spatial-stream bitmap"]
    pub const fn rate(self) -> u32 {
        self.rate.0
    }

    /// Compact rate sample from the completed MSDU descriptor.
    #[must_use = "retain a rate only for an accepted frame"]
    pub const fn rate_sample(self) -> RateSample {
        self.rate
    }

    /// Original hardware error and checksum status word.
    #[must_use = "retain all hardware error and checksum bits"]
    pub const fn status(self) -> u32 {
        self.status
    }

    /// Original terminal completion and decryption status word.
    #[must_use = "retain final decryption and completion status"]
    pub const fn completion(self) -> u32 {
        self.completion
    }

    /// Whether this is the first MSDU of the MPDU.
    #[must_use = "identify first MSDU in the MPDU"]
    pub const fn first(self) -> bool {
        self.flags & (1 << 12) != 0
    }

    /// Whether this is the last MSDU of the MPDU.
    #[must_use = "identify last MSDU in the MPDU"]
    pub const fn last(self) -> bool {
        self.flags & (1 << 13) != 0
    }

    /// Completed four-bit traffic identifier.
    #[must_use = "route by completed TID"]
    pub const fn tid(self) -> u8 {
        ((self.flags >> 3) & 15) as u8
    }

    /// Captured From-DS address-role flag.
    #[must_use = "retain DS address roles"]
    pub const fn is_from_ds(self) -> bool {
        self.flags & (1 << 14) != 0
    }

    /// Captured To-DS address-role flag.
    #[must_use = "retain DS address roles"]
    pub const fn is_to_ds(self) -> bool {
        self.flags & (1 << 2) != 0
    }

    /// Whether hardware classified the destination as multicast or broadcast.
    #[must_use = "classify multicast/broadcast delivery"]
    pub const fn multicast(self) -> bool {
        self.flags & (1 << 9) != 0
    }

    /// Raw hardware decapsulation format selector.
    #[must_use = "select the hardware decapsulation format"]
    pub const fn decap(self) -> u8 {
        ((self.protocol >> 8) & 3) as u8
    }

    /// Zero-based MSDU ordinal within the original MPDU.
    #[must_use = "detect missing or repeated hardware-split subframes"]
    pub const fn number(self) -> u8 {
        self.protocol.to_le_bytes()[0]
    }

    /// Whether hardware detected an invalid aggregate address relative to the DS roles.
    #[must_use = "reject an A-MSDU whose addresses disagree with its original MPDU"]
    pub const fn amsdu_address_mismatch(self) -> bool {
        self.status & (1 << 22) != 0
    }

    /// Whether hardware reports mesh-control data.
    #[must_use = "handle mesh-control bytes during decapsulation"]
    pub const fn mesh(self) -> bool {
        self.protocol & (1 << 22) != 0
    }

    /// Hardware PHY packet-type selector.
    #[must_use = "classify the received PHY packet"]
    pub const fn packet_type(self) -> u8 {
        self.rate.packet_type()
    }

    /// Hardware guard-interval selector.
    #[must_use = "decode the guard interval"]
    pub const fn guard_interval(self) -> u8 {
        self.rate.guard_interval()
    }

    /// Modulation and coding scheme index.
    #[must_use = "decode the modulation and coding index"]
    pub const fn mcs(self) -> u8 {
        self.rate.mcs()
    }

    /// Hardware channel-bandwidth selector.
    #[must_use = "decode the hardware bandwidth index"]
    pub const fn bandwidth(self) -> u8 {
        self.rate.bandwidth()
    }

    /// Number of set spatial-stream bits in the captured bitmap.
    #[must_use = "count the spatial streams in the hardware bitmap"]
    pub const fn spatial_streams(self) -> u32 {
        self.rate.spatial_streams()
    }

    /// Whether hardware reports a failed IP checksum.
    #[must_use = "report failed IP checksum independently of L4"]
    pub const fn ip_checksum_failed(self) -> bool {
        self.status & (1 << 19) != 0
    }

    /// Whether hardware reports a failed transport checksum.
    #[must_use = "report failed TCP/UDP checksum independently of IP"]
    pub const fn l4_checksum_failed(self) -> bool {
        self.status & (1 << 18) != 0
    }

    /// Raw three-bit decryption status.
    #[must_use = "retain the original decryption status code"]
    pub const fn decrypt_status(self) -> u8 {
        ((self.completion >> 10) & 7) as u8
    }

    /// Whether the HAL decryption status indicates success.
    #[must_use = "match the HAL's successful decryption predicate"]
    pub const fn decrypted(self) -> bool {
        self.decrypt_status() == 0
    }

    /// The seven error flags used by the original HAL extraction.
    #[must_use = "classify FCS, decrypt, MIC, aggregate, overflow and length errors"]
    pub const fn error_bitmap(self) -> u32 {
        ((self.status >> 31) & 1)
            | ((self.status >> 28) & 2)
            | ((self.status >> 26) & 4)
            | ((self.status >> 9) & 8)
            | ((self.status >> 12) & 16)
            | ((self.status >> 12) & 32)
            | ((self.status >> 21) & 64)
    }
}

/// Original rate word retained for one successfully delivered MSDU.
/// The default value carries no usable measurement.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RateSample(u32);

impl RateSample {
    const fn packet_type(self) -> u8 {
        ((self.0 >> 8) & 15) as u8
    }

    const fn guard_interval(self) -> u8 {
        ((self.0 >> 12) & 3) as u8
    }

    const fn mcs(self) -> u8 {
        ((self.0 >> 14) & 15) as u8
    }

    const fn bandwidth(self) -> u8 {
        ((self.0 >> 18) & 7) as u8
    }

    const fn spatial_streams(self) -> u32 {
        ((self.0 >> 24) & 127).count_ones()
    }

    /// MCS and guard interval from a compact HE20 single-user report.
    /// `info12` has no DCM or RU indication and only qualifies its spatial
    /// stream bitmap for downlink MU-MIMO reception.
    #[must_use = "retain only observed HE receive PHY fields"]
    pub const fn he20_mcs_gi(self) -> Option<(u8, Guard)> {
        let mcs = self.mcs();
        if self.packet_type() != 4 || self.bandwidth() != 0 || self.reception() != 0 || mcs > 11 {
            return None;
        }
        let gi = match self.guard_interval() {
            0 => Guard::Ns800,
            2 => Guard::Ns1600,
            3 => Guard::Ns3200,
            _ => return None,
        };
        Some((mcs, gi))
    }

    const fn reception(self) -> u8 {
        ((self.0 >> 21) & 7) as u8
    }

    /// Nominal PHY bitrate in 100-kbit/s units for qualified legacy or
    /// single-user HT/VHT metadata. Compact metadata does not qualify HE
    /// or EHT rates that depend on RU, puncturing or DCM information.
    #[must_use = "omit rates without a qualified PHY format"]
    pub fn bitrate(self) -> Option<u32> {
        if self.0 == 0 || self.reception() != 0 {
            return None;
        }
        let mcs = self.mcs();
        let bandwidth = match self.bandwidth() {
            0 => Bandwidth::M20,
            1 => Bandwidth::M40,
            2 => Bandwidth::M80,
            3 => Bandwidth::M160,
            _ => return None,
        };
        let packet_type = self.packet_type();
        if packet_type <= 1 {
            if bandwidth != Bandwidth::M20 {
                return None;
            }
            return legacy_data_bitrate(packet_type, mcs).map(|rate| u32::from(rate.get()));
        }
        let nss = u8::try_from(self.spatial_streams()).ok()?;
        if nss == 0 {
            return None;
        }
        let gi = match self.guard_interval() {
            0 => ShortGi::Normal,
            1 => ShortGi::Short,
            _ => return None,
        };
        let rate = match packet_type {
            2 if mcs <= 7 && nss <= 4 => Rate::Ht {
                mcs: mcs + 8 * (nss - 1),
                bandwidth,
                gi,
            },
            3 => Rate::Vht {
                mcs,
                nss,
                bandwidth,
                gi,
            },
            _ => return None,
        };
        let kbps = rate.kbps().ok()?;
        let divisor = 100 * kbps.denominator();
        Some((kbps.numerator() + divisor / 2) / divisor)
    }
}

/// First-buffer MPDU-start metadata. Validity bits govern the use of
/// captured header and crypto fields, independently of terminal MSDU status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mpdu {
    /// Captured 128-bit packet-number bytes, subject to crypto validity.
    pub packet_number: [u8; 16],
    info2: u32,
    /// Raw firmware-negotiated peer metadata word.
    pub peer_metadata: u32,
    /// Captured PPDU identifier.
    pub ppdu_id: u16,
    /// Captured address-search-table index.
    pub ast_index: u16,
    /// Captured peer identifier.
    pub peer_id: u16,
    validity: u32,
    info5: u32,
    info6: u32,
    /// Captured 802.11 frame control, subject to validity.
    pub frame_control: u16,
    /// Captured 802.11 duration field, subject to validity.
    pub duration: u16,
    /// Four captured 802.11 address fields in header order.
    pub addresses: [[u8; 6]; 4],
    /// Captured 802.11 sequence control field, subject to validity.
    pub sequence_control: u16,
    /// Captured 802.11 `QoS` control field, subject to validity.
    pub qos_control: u16,
}

impl Mpdu {
    /// Header and crypto metadata validity flags.
    #[must_use = "validate captured header and encryption fields before use"]
    pub const fn validity(self) -> u32 {
        self.validity
    }

    /// Raw crypto-key and decapsulation metadata word.
    #[must_use = "retain crypto key and decap metadata"]
    pub const fn info5(self) -> u32 {
        self.info5
    }

    /// Independent A-MSDU indication in MPDU-start INFO6.
    #[must_use = "check the compact descriptor against the captured QoS header"]
    pub const fn amsdu_present(self) -> bool {
        self.info6 & (1 << 30) != 0
    }

    /// Whether hardware returned the original raw wireless MPDU.
    #[must_use = "reject raw storage when receiving hardware-split Native Wi-Fi"]
    pub const fn raw_mpdu(self) -> bool {
        self.info5 & (1 << 30) != 0
    }

    /// HAL encryption selector, or OPEN when crypto metadata is invalid.
    #[must_use = "match hardware encryption type or OPEN for invalid crypto metadata"]
    pub const fn encryption(self) -> u8 {
        if self.validity & (1 << 9) == 0 {
            7
        } else {
            ((self.info2 >> 2) & 15) as u8
        }
    }

    /// Whether the captured sequence-control field is valid.
    #[must_use = "interpret sequence control only when hardware marks it valid"]
    pub const fn sequence_valid(self) -> bool {
        self.validity & (1 << 6) != 0
    }

    /// Whether the captured frame-control field is valid.
    #[must_use = "interpret captured frame control only when valid"]
    pub const fn frame_control_valid(self) -> bool {
        self.validity & 1 != 0
    }

    /// Captured 12-bit sequence number from the validity word.
    #[must_use = "retain the captured MPDU sequence field"]
    pub const fn sequence(self) -> u16 {
        (self.validity >> 20) as u16
    }

    /// Whether the captured second address is valid.
    #[must_use = "use transmitter address only if hardware marks it valid"]
    pub const fn address2_valid(self) -> bool {
        self.validity & (1 << 3) != 0
    }
}

/// Combined first-buffer and completed terminal-buffer metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// MPDU-start metadata decoded only from the first buffer.
    pub mpdu: Mpdu,
    /// Completed MSDU-end metadata decoded only from the terminal buffer.
    pub msdu: Msdu,
}

// Fixed byte-array slicing is bounded by the validated descriptor prefix.
fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], Error> {
    bytes
        .get(offset..offset + N)
        .and_then(|value| value.try_into().ok())
        .ok_or(Error::Truncated)
}

fn le16(bytes: &[u8], offset: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(field(bytes, offset)?))
}

fn le32(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(field(bytes, offset)?))
}

/// Update the completed MSDU length in the reassembled first buffer
/// before making its new streaming DMA mapping visible to REO.
///
/// # Errors
/// Requires a complete compact prefix, terminal completion and valid
/// nonzero 14-bit frame length.
pub fn set_reassembled_length(bytes: &mut [u8], length: u16) -> Result<(), Error> {
    if length == 0 || length > 0x3fff {
        return Err(Error::InvalidLength);
    }
    let prefix = bytes
        .first_chunk_mut::<DESCRIPTOR_BYTES>()
        .ok_or(Error::Truncated)?;
    if prefix[47] & 128 == 0 {
        return Err(Error::Incomplete);
    }
    let word = u32::from_le_bytes(field(prefix, 16)?);
    prefix[16..20].copy_from_slice(&((word & !0x3fff) | u32::from(length)).to_le_bytes());
    Ok(())
}

impl Metadata {
    /// Decode from two CPU-synchronized buffers (which may be identical).
    ///
    /// # Errors
    /// Requires complete compact prefixes and the terminal MSDU-done bit.
    /// No intermediate MSDU-end fields are interpreted.
    pub fn decode(first: &[u8], last: &[u8]) -> Result<Self, Error> {
        let first = first
            .first_chunk::<DESCRIPTOR_BYTES>()
            .ok_or(Error::Truncated)?;
        let last = last
            .first_chunk::<DESCRIPTOR_BYTES>()
            .ok_or(Error::Truncated)?;
        let completion = le32(last, 44)?;
        if completion & (1 << 31) == 0 {
            return Err(Error::Incomplete);
        }
        let end = Msdu {
            flags: le16(last, 10)?,
            length_offsets: le32(last, 16)?,
            protocol: le32(last, 20)?,
            rate: RateSample(le32(last, 24)?),
            phy_metadata: le32(last, 36)?,
            status: le32(last, 40)?,
            completion,
            source_link: ((le32(last, 0)? >> 22) & 7) as u8,
            source_peer: le16(last, 8)?,
            source_index: le16(last, 12)?,
            destination_index_or_peer: le16(last, 14)?,
            flow_hash: le32(last, 28)?,
            timestamp_high: le32(last, 32)?,
        };
        let header = Mpdu {
            packet_number: field(first, 52)?,
            info2: le32(first, 68)?,
            peer_metadata: le32(first, 72)?,
            ppdu_id: le16(first, 78)?,
            ast_index: le16(first, 80)?,
            peer_id: le16(first, 82)?,
            validity: le32(first, 84)?,
            info5: le32(first, 88)?,
            info6: le32(first, 92)?,
            frame_control: le16(first, 96)?,
            duration: le16(first, 98)?,
            addresses: [
                field(first, 100)?,
                field(first, 106)?,
                field(first, 112)?,
                field(first, 120)?,
            ],
            sequence_control: le16(first, 118)?,
            qos_control: le16(first, 126)?,
        };
        Ok(Self {
            mpdu: header,
            msdu: end,
        })
    }
}
