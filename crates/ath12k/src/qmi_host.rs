// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire schema and topology order from ath12k/qmi.{c,h}, backports-7.2.
//! Host capability advertisement and WSI-ordered hardware link allocation.

use core::num::NonZeroU64;

use crate::qmi::{Error as WireError, Header, Kind, MessageId, encode_fields};

/// Maximum number of physical chips advertised by the WLFW MLO schema.
pub const MAX_CHIPS: usize = 3;
/// Maximum hardware radio links advertised by one physical chip.
pub const MAX_LINKS_PER_CHIP: u8 = 2;

/// Discovered physical chip and its position in the hardware-link topology.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chip {
    /// Firmware chip identifier, distinct from descriptor device index.
    pub id: u8,
    /// Chip position in WSI ordering.
    pub wsi_index: u8,
    /// Number of radio links on this chip.
    pub radios: u8,
}

/// Failure to construct a representable MLO chip topology.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The physical chip count is outside the supported range.
    ChipCount,
    /// Chip identifier collides with the reserved invalid value.
    InvalidChip(u8),
    /// WSI position lies outside the group.
    InvalidWsi(u8),
    /// Radio count is outside the supported per-chip range.
    InvalidRadioCount(u8),
    /// Firmware chip identifier occurs more than once.
    DuplicateChip(u8),
    /// WSI position occurs more than once.
    DuplicateWsi(u8),
    /// Local chip is not present in the validated topology.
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
    /// Firmware memory profile selector.
    pub memory_mode: u8,
    /// Calibration state advertised to firmware.
    pub calibration_done: u8,
    /// Whether the host driver supplies the M3 image rather than remoteproc.
    pub host_loads_m3: bool,
    /// Whether the platform provides the internal sleep clock.
    pub internal_sleep_clock: bool,
    /// Optional host feature bitmap.
    pub features: Option<NonZeroU64>,
    /// Optional platform name, encoded as bounded firmware bytes.
    pub platform_name: Option<&'a [u8]>,
    /// Validated local member of the shared MLO topology, when enabled.
    pub mlo: Option<MloMember<'a>>,
}

impl HostCapabilities<'_> {
    /// Encode the complete host capability request.
    ///
    /// Unused optional fields are absent rather than transmitted as zero.
    /// The MLO table always occupies all three six-byte wire records.
    ///
    /// # Errors
    /// Rejects invalid platform strings or insufficient output space.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, WireError> {
        if self
            .platform_name
            .is_some_and(|name| name.len() > 64 || name.contains(&0))
        {
            return Err(WireError::LengthMismatch);
        }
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
                        member.topology.table.as_flattened(),
                    )
                });
        let present = self.mlo.is_some();
        let fields: [(u8, Option<&[u8]>); 15] = [
            (0x10, Some(&clients)),
            (0x13, self.internal_sleep_clock.then_some(&[0x0e])),
            (0x14, Some(&[1])),
            (0x16, self.host_loads_m3.then_some(&[1])),
            (0x17, self.host_loads_m3.then_some(&[1])),
            (0x1a, Some(&calibration_done)),
            (0x1c, Some(&memory_mode)),
            (0x1e, self.platform_name),
            (0x21, present.then_some(&[1])),
            (0x22, present.then_some(&mlo_chip)),
            (0x23, present.then_some(&mlo_group)),
            (0x24, present.then_some(&mlo_peers)),
            (0x25, present.then_some(&mlo_count)),
            (0x26, present.then_some(mlo_table)),
            (0x27, features.as_ref().map(<[u8; 8]>::as_slice)),
        ];
        encode_fields(
            Header {
                kind: Kind::Request,
                transaction,
                message: MessageId::HOST_CAPABILITY,
            },
            &fields,
            output,
        )
    }
}
