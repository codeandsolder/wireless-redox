// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire schema and topology order from ath12k/qmi.{c,h}, backports-7.2.
//! Host capability advertisement and WSI-ordered hardware link allocation.

use core::num::NonZeroU64;

use crate::qmi::{Error as WireError, Header, Kind, MessageId};

pub const MAX_CHIPS: usize = 3;
pub const MAX_LINKS_PER_CHIP: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chip {
    pub id: u8,
    pub wsi_index: u8,
    pub radios: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ChipCount,
    InvalidChip(u8),
    InvalidWsi(u8),
    InvalidRadioCount(u8),
    DuplicateChip(u8),
    DuplicateWsi(u8),
    UnknownLocalChip(u8),
}

/// Hardware link identities in the firmware's chip-table order.
///
/// WSI order determines the base of each chip's hardware-link range, not
/// the order in which the devices were discovered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Topology {
    count: u8,
    table: [[u8; 6]; MAX_CHIPS],
}

impl Topology {
    /// Build a complete group from its reported physical capabilities.
    ///
    /// # Errors
    /// Requires one to three distinct chips, a permutation of WSI indices,
    /// and one or two radio links per chip. No incomplete group is published.
    pub fn new(chips: &[Chip]) -> Result<Self, Error> {
        if chips.is_empty() || chips.len() > MAX_CHIPS {
            return Err(Error::ChipCount);
        }
        let count = u8::try_from(chips.len()).map_err(|_| Error::ChipCount)?;
        let mut table = [[0; 6]; MAX_CHIPS];
        for (index, chip) in chips.iter().enumerate() {
            if chip.id == u8::MAX {
                return Err(Error::InvalidChip(chip.id));
            }
            if chip.wsi_index >= count {
                return Err(Error::InvalidWsi(chip.wsi_index));
            }
            if !(1..=MAX_LINKS_PER_CHIP).contains(&chip.radios) {
                return Err(Error::InvalidRadioCount(chip.radios));
            }
            for previous in &chips[..index] {
                if previous.id == chip.id {
                    return Err(Error::DuplicateChip(chip.id));
                }
                if previous.wsi_index == chip.wsi_index {
                    return Err(Error::DuplicateWsi(chip.wsi_index));
                }
            }
        }
        for (record, chip) in table.iter_mut().zip(chips) {
            let base: u8 = chips
                .iter()
                .filter(|other| other.wsi_index < chip.wsi_index)
                .map(|other| other.radios)
                .sum();
            *record = [chip.id, chip.radios, base, 0, 1, 0];
            if chip.radios == MAX_LINKS_PER_CHIP {
                record[3] = base + 1;
                record[5] = 1;
            }
        }
        Ok(Self { count, table })
    }

    /// Look up the contiguous hardware-link IDs for a discovered chip.
    #[must_use = "use the negotiated link identities for subsequent routing"]
    pub fn hardware_links(&self, chip: u8) -> Option<&[u8]> {
        self.table[..usize::from(self.count)]
            .iter()
            .find(|record| record[0] == chip)
            .map(|record| &record[2..2 + usize::from(record[1])])
    }

    /// Select a local member of the shared topology for advertisement.
    ///
    /// # Errors
    /// The local chip must be a member of this group.
    pub fn member(
        &self,
        local_chip: u8,
        group: u8,
        max_peers: u16,
    ) -> Result<MloMember<'_>, Error> {
        self.hardware_links(local_chip)
            .ok_or(Error::UnknownLocalChip(local_chip))?;
        Ok(MloMember {
            topology: self,
            local_chip,
            group,
            max_peers,
        })
    }
}

/// A host capability advertisement for a validated member of an MLO group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloMember<'a> {
    topology: &'a Topology,
    local_chip: u8,
    group: u8,
    max_peers: u16,
}

/// Platform inputs used by the original ath12k host-capability request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostCapabilities<'a> {
    pub memory_mode: u8,
    pub calibration_done: u8,
    pub host_loads_m3: bool,
    pub internal_sleep_clock: bool,
    pub features: Option<NonZeroU64>,
    pub mlo: Option<MloMember<'a>>,
}

impl HostCapabilities<'_> {
    /// Encode the complete host capability request.
    ///
    /// Unused optional fields are absent rather than transmitted as zero.
    /// The MLO table always occupies all three six-byte wire records.
    ///
    /// # Errors
    /// Rejects insufficient output space without changing the buffer.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, WireError> {
        let clients = 1u32.to_le_bytes();
        let memory_mode = [self.memory_mode];
        let calibration_done = [self.calibration_done];
        let features = self.features.map(NonZeroU64::get).map(u64::to_le_bytes);
        let (mlo_chip, mlo_group, mlo_peers, mlo_count, mlo_table) =
            self.mlo
                .map_or(([0; 2], [0], [0; 2], [0], &[][..]), |member| {
                    (
                        u16::from(member.local_chip).to_le_bytes(),
                        [member.group],
                        member.max_peers.to_le_bytes(),
                        [member.topology.count],
                        member.topology.table.as_flattened().as_slice(),
                    )
                });
        let present = self.mlo.is_some();
        let fields: [(u8, Option<&[u8]>); 14] = [
            (0x10, Some(&clients)),
            (0x13, self.internal_sleep_clock.then_some(&[0x0e])),
            (0x14, Some(&[1])),
            (0x16, self.host_loads_m3.then_some(&[1])),
            (0x17, self.host_loads_m3.then_some(&[1])),
            (0x1a, Some(&calibration_done)),
            (0x1c, Some(&memory_mode)),
            (0x21, present.then_some(&[1])),
            (0x22, present.then_some(&mlo_chip)),
            (0x23, present.then_some(&mlo_group)),
            (0x24, present.then_some(&mlo_peers)),
            (0x25, present.then_some(&mlo_count)),
            (0x26, present.then_some(mlo_table)),
            (0x27, features.as_ref().map(<[u8; 8]>::as_slice)),
        ];
        let payload_len: usize = fields
            .iter()
            .filter_map(|(_, value)| value.map(|bytes| 3 + bytes.len()))
            .sum();
        let header = Header {
            kind: Kind::Request,
            transaction,
            message: MessageId::HOST_CAPABILITY,
        }
        .encode(payload_len)?;
        let total = 7 + payload_len;
        let bytes = output.get_mut(..total).ok_or(WireError::BufferTooShort)?;
        let (prefix, mut body) = bytes.split_at_mut(7);
        prefix.copy_from_slice(&header);
        for (tag, value) in fields {
            if let Some(value) = value {
                let (tlv, rest) = body.split_at_mut(3 + value.len());
                let [lo, hi] = u16::try_from(value.len())
                    .map_err(|_| WireError::PayloadTooLong)?
                    .to_le_bytes();
                tlv[..3].copy_from_slice(&[tag, lo, hi]);
                tlv[3..].copy_from_slice(value);
                body = rest;
            }
        }
        Ok(total)
    }
}
