// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Compact QCN9274-family RX descriptors used by IPQ5332 and QCN6432.
//!
//! The descriptor layout is tied to the selected RXDMA qword masks.
//! Only MPDU-start metadata from the first buffer and MSDU-end metadata
//! from the completed terminal buffer are valid (Wave 7 patch 737).

use crate::rx_msdu::End;

pub const MSDU_END_BYTES: usize = 48;
pub const MPDU_START_BYTES: usize = 80;
pub const DESCRIPTOR_BYTES_U16: u16 = 128;
pub const DESCRIPTOR_BYTES: usize = MSDU_END_BYTES + MPDU_START_BYTES;
const _: () = assert!(DESCRIPTOR_BYTES == DESCRIPTOR_BYTES_U16 as usize);
pub const MPDU_START_MASK: u16 = 0x0ffc;
pub const MSDU_END_MASK: u32 = 0x0001_3441;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Truncated,
    Incomplete,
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
    rate: u32,
    pub phy_metadata: u32,
    status: u32,
    completion: u32,
    pub source_link: u8,
    pub source_peer: u16,
    pub source_index: u16,
    pub destination_index_or_peer: u16,
    pub flow_hash: u32,
    pub timestamp_high: u32,
}

impl Msdu {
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

    #[must_use = "retain final MSDU position flags and TID"]
    pub const fn flags(self) -> u16 {
        self.flags
    }

    #[must_use = "retain L3 and L4 offsets as well as payload length"]
    pub const fn length_offsets(self) -> u32 {
        self.length_offsets
    }

    #[must_use = "retain final decap, protocol and mesh status"]
    pub const fn protocol(self) -> u32 {
        self.protocol
    }

    #[must_use = "retain final RSSI, modulation and spatial-stream bitmap"]
    pub const fn rate(self) -> u32 {
        self.rate
    }

    #[must_use = "retain all hardware error and checksum bits"]
    pub const fn status(self) -> u32 {
        self.status
    }

    #[must_use = "retain final decryption and completion status"]
    pub const fn completion(self) -> u32 {
        self.completion
    }

    #[must_use = "identify first MSDU in the MPDU"]
    pub const fn first(self) -> bool {
        self.flags & (1 << 12) != 0
    }

    #[must_use = "identify last MSDU in the MPDU"]
    pub const fn last(self) -> bool {
        self.flags & (1 << 13) != 0
    }

    #[must_use = "route by completed TID"]
    pub const fn tid(self) -> u8 {
        ((self.flags >> 3) & 15) as u8
    }

    #[must_use = "retain DS address roles"]
    pub const fn is_from_ds(self) -> bool {
        self.flags & (1 << 14) != 0
    }

    #[must_use = "retain DS address roles"]
    pub const fn is_to_ds(self) -> bool {
        self.flags & (1 << 2) != 0
    }

    #[must_use = "classify multicast/broadcast delivery"]
    pub const fn multicast(self) -> bool {
        self.flags & (1 << 9) != 0
    }

    #[must_use = "select the hardware decapsulation format"]
    pub const fn decap(self) -> u8 {
        ((self.protocol >> 8) & 3) as u8
    }

    #[must_use = "handle mesh-control bytes during decapsulation"]
    pub const fn mesh(self) -> bool {
        self.protocol & (1 << 22) != 0
    }

    #[must_use = "classify the received PHY packet"]
    pub const fn packet_type(self) -> u8 {
        ((self.rate >> 8) & 15) as u8
    }

    #[must_use = "decode the guard interval"]
    pub const fn guard_interval(self) -> u8 {
        ((self.rate >> 12) & 3) as u8
    }

    #[must_use = "decode the modulation and coding index"]
    pub const fn mcs(self) -> u8 {
        ((self.rate >> 14) & 15) as u8
    }

    #[must_use = "decode the hardware bandwidth index"]
    pub const fn bandwidth(self) -> u8 {
        ((self.rate >> 18) & 7) as u8
    }

    #[must_use = "count the spatial streams in the hardware bitmap"]
    pub const fn spatial_streams(self) -> u32 {
        ((self.rate >> 24) & 127).count_ones()
    }

    #[must_use = "report failed IP checksum independently of L4"]
    pub const fn ip_checksum_failed(self) -> bool {
        self.status & (1 << 19) != 0
    }

    #[must_use = "report failed TCP/UDP checksum independently of IP"]
    pub const fn l4_checksum_failed(self) -> bool {
        self.status & (1 << 18) != 0
    }

    #[must_use = "retain the original decryption status code"]
    pub const fn decrypt_status(self) -> u8 {
        ((self.completion >> 10) & 7) as u8
    }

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

/// First-buffer MPDU-start metadata. Validity bits govern the use of
/// captured header and crypto fields, independently of terminal MSDU status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mpdu {
    pub packet_number: [u8; 16],
    info2: u32,
    pub peer_metadata: u32,
    pub ppdu_id: u16,
    pub ast_index: u16,
    pub peer_id: u16,
    validity: u32,
    info5: u32,
    pub frame_control: u16,
    pub duration: u16,
    pub addresses: [[u8; 6]; 4],
    pub sequence_control: u16,
    pub qos_control: u16,
}

impl Mpdu {
    #[must_use = "validate captured header and encryption fields before use"]
    pub const fn validity(self) -> u32 {
        self.validity
    }

    #[must_use = "retain crypto key and decap metadata"]
    pub const fn info5(self) -> u32 {
        self.info5
    }

    #[must_use = "match hardware encryption type or OPEN for invalid crypto metadata"]
    pub const fn encryption(self) -> u8 {
        if self.validity & (1 << 9) == 0 {
            7
        } else {
            ((self.info2 >> 2) & 15) as u8
        }
    }

    #[must_use = "interpret sequence control only when hardware marks it valid"]
    pub const fn sequence_valid(self) -> bool {
        self.validity & (1 << 6) != 0
    }

    #[must_use = "interpret captured frame control only when valid"]
    pub const fn frame_control_valid(self) -> bool {
        self.validity & 1 != 0
    }

    #[must_use = "retain the captured MPDU sequence field"]
    pub const fn sequence(self) -> u16 {
        (self.validity >> 20) as u16
    }

    #[must_use = "use transmitter address only if hardware marks it valid"]
    pub const fn address2_valid(self) -> bool {
        self.validity & (1 << 3) != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    pub mpdu: Mpdu,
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
            rate: le32(last, 24)?,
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
