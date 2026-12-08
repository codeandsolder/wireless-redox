// SPDX-License-Identifier: GPL-2.0-only
//! Common owned wiphy report storage. Hardware-specific capability and
//! current regulatory projections are supplied by their original owners.

use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::{
        self,
        replies::{self, Capability, Frequency, RolePhy},
    },
    runtime::production::WiphyReport,
};

/// Small owned capability bytes. Exact native HE/EHT/legacy fields fit
/// in this representation; unknown future/vendor fields are not truncated.
pub(super) struct OwnedCapability {
    kind: u16,
    len: usize,
    bytes: [u8; 32],
}

impl OwnedCapability {
    fn new(kind: u16, bytes: &[u8]) -> Result<Self> {
        let mut owned = Self {
            kind,
            len: bytes.len(),
            bytes: [0; 32],
        };
        owned
            .bytes
            .get_mut(..bytes.len())
            .ok_or(EINVAL)?
            .copy_from_slice(bytes);
        Ok(owned)
    }

    fn view(&self) -> Capability<'_> {
        Capability {
            kind: self.kind,
            bytes: &self.bytes[..self.len],
        }
    }
}

pub(super) fn add(caps: &mut KVVec<OwnedCapability>, kind: u16, bytes: &[u8]) -> Result {
    caps.push(OwnedCapability::new(kind, bytes)?, GFP_KERNEL)?;
    Ok(())
}

pub(super) struct RoleData {
    pub(super) roles: u16,
    pub(super) caps: KVVec<OwnedCapability>,
}

pub(super) struct BandData {
    pub(super) index: u16,
    pub(super) closed: KVVec<Frequency>,
    pub(super) rates: KVVec<replies::Rate>,
    pub(super) legacy: KVVec<OwnedCapability>,
    pub(super) roles: KVVec<RoleData>,
}

/// Immutable capability storage, allocated before wiphy publication.
/// Per-query temporary descriptors borrow these original bytes; they
/// never form references into movable/self-owned allocations.
pub(super) struct Report {
    bands: KVVec<BandData>,
}

impl Report {
    pub(super) fn new(bands: KVVec<BandData>) -> Self {
        Self { bands }
    }

    #[inline(never)]
    pub(super) fn with<R>(
        &self,
        channels: Option<&[KVVec<Frequency>]>,
        consume: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        // Three flat temporary metadata buffers, not a heap allocation
        // per nested role or capability. The original byte/row arrays
        // never move or get copied; descriptors are scoped to this call.
        let caps_count = self
            .bands
            .iter()
            .map(|band| {
                band.legacy.len() + band.roles.iter().map(|role| role.caps.len()).sum::<usize>()
            })
            .sum();
        let roles_count = self.bands.iter().map(|band| band.roles.len()).sum();
        let mut caps =
            KVVec::with_capacity(caps_count, GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
        for band in &self.bands {
            for cap in Iterator::chain(
                band.legacy.iter(),
                band.roles.iter().flat_map(|role| role.caps.iter()),
            ) {
                caps.push_within_capacity(cap.view())
                    .map_err(|_| dispatch::Error::NO_MEMORY)?;
            }
        }
        let mut roles = KVVec::with_capacity(roles_count, GFP_KERNEL)
            .map_err(|_| dispatch::Error::NO_MEMORY)?;
        let mut cap_offset = 0;
        for band in &self.bands {
            cap_offset += band.legacy.len();
            for role in &band.roles {
                let end = cap_offset + role.caps.len();
                roles
                    .push_within_capacity(RolePhy {
                        roles: role.roles,
                        capabilities: caps.get(cap_offset..end).ok_or(dispatch::Error::STALE)?,
                    })
                    .map_err(|_| dispatch::Error::NO_MEMORY)?;
                cap_offset = end;
            }
        }
        let active = channels;
        if active.is_some_and(|rows| rows.len() != self.bands.len()) {
            return Err(dispatch::Error::STALE);
        }
        let mut bands = KVVec::with_capacity(self.bands.len(), GFP_KERNEL)
            .map_err(|_| dispatch::Error::NO_MEMORY)?;
        cap_offset = 0;
        let mut role_offset = 0;
        for (i, band) in self.bands.iter().enumerate() {
            let frequencies = active
                .and_then(|rows| rows.get(i))
                .map_or(band.closed.as_slice(), |rows| rows.as_slice());
            // Only matching physical inventory can supply live channels.
            if frequencies.len() != band.closed.len()
                || frequencies
                    .iter()
                    .zip(band.closed.iter())
                    .any(|(a, b)| a.khz != b.khz)
            {
                return Err(dispatch::Error::STALE);
            }
            let legacy_end = cap_offset + band.legacy.len();
            let role_end = role_offset + band.roles.len();
            bands
                .push_within_capacity(replies::Band {
                    index: band.index,
                    frequencies,
                    rates: band.rates.as_slice(),
                    capabilities: caps
                        .get(cap_offset..legacy_end)
                        .ok_or(dispatch::Error::STALE)?,
                    roles: roles
                        .get(role_offset..role_end)
                        .ok_or(dispatch::Error::STALE)?,
                })
                .map_err(|_| dispatch::Error::NO_MEMORY)?;
            cap_offset = legacy_end + band.roles.iter().map(|role| role.caps.len()).sum::<usize>();
            role_offset = role_end;
        }
        consume(WiphyReport {
            bands: bands.as_slice(),
        })
    }
}
