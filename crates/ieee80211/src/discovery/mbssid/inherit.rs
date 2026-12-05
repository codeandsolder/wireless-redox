// SPDX-License-Identifier: GPL-2.0-only
//! cfg80211 IE inheritance with complete original fragment extents.

use super::{
    Error,
    wire::{Group, Groups},
};
use crate::element::ElementId;

pub(super) const CAPABILITY: ElementId = ElementId::Standard(83);
pub(super) const INDEX: ElementId = ElementId::Standard(85);
pub(super) const MULTIPLE: ElementId = ElementId::Standard(71);
const NON_INHERITANCE: ElementId = ElementId::Extension(56);
const MULTI_LINK: ElementId = ElementId::Extension(107);

#[derive(Default)]
struct Keys([u64; 8]);

impl Keys {
    const fn insert(&mut self, key: ElementId) -> bool {
        let n = Self::number(key);
        let bit = 1u64 << (n % 64);
        let previous = self.0[n / 64] & bit != 0;
        self.0[n / 64] |= bit;
        previous
    }

    const fn number(key: ElementId) -> usize {
        match key {
            ElementId::Standard(id) => id as usize,
            ElementId::Extension(id) => 256 + id as usize,
        }
    }

    const fn contains(&self, key: ElementId) -> bool {
        let n = Self::number(key);
        self.0[n / 64] & (1u64 << (n % 64)) != 0
    }

    fn from_groups(bytes: &[u8]) -> Self {
        let mut keys = Self::default();
        for group in Groups::new(bytes) {
            keys.insert(group.key);
        }
        keys
    }
}

#[derive(Default)]
struct Exclusions<'a> {
    ordinary: &'a [u8],
    extension: &'a [u8],
}

impl<'a> Exclusions<'a> {
    fn parse(child: &'a [u8]) -> Result<Self, Error> {
        let Some(element) = Groups::new(child).find(|g| g.key == NON_INHERITANCE) else {
            return Ok(Self::default());
        };
        let (_, payload) = element
            .first
            .payload
            .split_first()
            .ok_or(Error::NonInheritance)?;
        let (&ordinary_len, remainder) = payload.split_first().ok_or(Error::NonInheritance)?;
        let (ordinary, remainder) = remainder
            .split_at_checked(usize::from(ordinary_len))
            .ok_or(Error::NonInheritance)?;
        let (&extension_len, remainder) = remainder.split_first().ok_or(Error::NonInheritance)?;
        let extension = remainder
            .get(..usize::from(extension_len))
            .ok_or(Error::NonInheritance)?;
        Ok(Self {
            ordinary,
            extension,
        })
    }

    fn inherited(&self, key: ElementId) -> bool {
        match key {
            MULTIPLE | MULTI_LINK => false,
            ElementId::Standard(id) => !self.ordinary.contains(&id),
            ElementId::Extension(id) => !self.extension.contains(&id),
        }
    }
}

/// Original Basic MLE common-information size and MLD-ID interpretation.
fn mld_id(group: Group<'_>) -> Option<u8> {
    let (_, body) = group.first.payload.split_first()?;
    let (control, common) = body.split_first_chunk::<2>()?;
    let control = u16::from_le_bytes(*control);
    if control & 7 != 0 || control & 0x0200 == 0 {
        return None;
    }
    let mut offset = 7usize;
    for (flag, size) in [(0x10, 1), (0x20, 1), (0x40, 2), (0x80, 2), (0x100, 2)] {
        if control & flag != 0 {
            offset += size;
        }
    }
    let required = offset + 1 + if control & 0x0400 != 0 { 2 } else { 0 };
    let common_len = usize::from(*common.first()?);
    if common_len < required || common_len > common.len() {
        return None;
    }
    common.get(offset).copied()
}

/// Reconstruct in original Linux order: inherited parent occurrences stay
/// in place, an overridden type emits all profile occurrences at the first
/// parent position, and profile-only types append in profile wire order.
/// Each callback receives one whole, already checked IE/fragment extent.
pub(super) fn emit(
    parent: &[u8],
    child: &[u8],
    index: u8,
    mut output: impl FnMut(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let exclusions = Exclusions::parse(child)?;
    let child_keys = Keys::from_groups(child);
    let mut parent_keys = Keys::default();
    for group in Groups::new(parent) {
        let seen = parent_keys.insert(group.key);
        if (!child_keys.contains(group.key) && exclusions.inherited(group.key))
            || (group.key == MULTI_LINK && mld_id(group) == Some(index))
        {
            output(group.bytes)?;
        } else if !seen && child_keys.contains(group.key) {
            for replacement in Groups::new(child).filter(|child| child.key == group.key) {
                output(replacement.bytes)?;
            }
        }
    }
    for group in Groups::new(child) {
        if group.key != CAPABILITY
            && group.key != NON_INHERITANCE
            && !parent_keys.contains(group.key)
        {
            output(group.bytes)?;
        }
    }
    Ok(())
}
