// SPDX-License-Identifier: GPL-2.0-only
//! Independent IE owners and exact source-revision dependencies.

use super::{
    Cache, Contents, Fixed, Frame, Id, Key, Metadata, Name, Retired, Slot, Update, compatible,
};
use crate::dispatch::{Error, Result};
use core::num::NonZeroU64;
use wireless_ieee80211::discovery::{self, Kind, Observation, Ssid, mbssid};

/// Exact directly observed advertisement revision, distinct from BSS identity.
///
/// Replacement invalidates this token for new profile admissions, even if the
/// timestamp, BSSID, SSID and storage slot are unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    pub(super) id: Id,
    kind: Kind,
    revision: NonZeroU64,
}

impl Source {
    /// Original transmitting BSS.
    #[must_use = "identify the original source record"]
    pub const fn id(self) -> Id {
        self.id
    }

    /// Original received frame subtype.
    #[must_use = "identify the exact source advertisement"]
    pub const fn kind(self) -> Kind {
        self.kind
    }

    /// Non-reused direct observation revision.
    #[must_use = "distinguish source refreshes even at the same timestamp"]
    pub const fn revision(self) -> NonZeroU64 {
        self.revision
    }
}

/// Exact source and profile locator of a reconstructed IE owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Provenance {
    /// Direct advertisement from which the IEs were reconstructed.
    pub source: Source,
    /// Exact profile location, index, indicator and BSSID in that revision.
    pub identity: mbssid::Identity,
}

/// Distinguish actually received advertisements from reconstructed profiles.
#[derive(Clone, Copy, Debug)]
pub enum Origin<'a> {
    /// The original actually received frame.
    Transmitted(Source),
    /// Independently owned reconstructed IEs, backed by an exact original
    /// source revision, not the transmitting BSS's most recent frame.
    Reconstructed {
        /// Source revision and locator.
        provenance: Provenance,
        /// Original received frame view, including its unmodified IE stream.
        observation: Observation<'a>,
    },
}

/// Common advertisement view for selection, association and scan dumps.
///
/// The BSSID, capability and IEs describe the selected BSS. TSF, interval,
/// transmitter and receiver describe the original received advertisement.
#[derive(Clone, Copy, Debug)]
pub struct Advertisement<'a> {
    /// Metadata of this exact original received frame, not the latest BSS update.
    pub metadata: &'a Metadata,
    /// Original advertisement subtype.
    pub kind: Kind,
    /// Selected BSSID (nontransmitted BSSID for a reconstructed profile).
    pub bssid: [u8; 6],
    /// Actual transmitting station address.
    pub transmitter: [u8; 6],
    /// Actual receiving address.
    pub receiver: [u8; 6],
    /// Original TSF timestamp.
    pub timestamp: u64,
    /// Original beacon interval.
    pub interval_tu: u16,
    /// Selected BSS capability.
    pub capability: u16,
    /// Selected BSS SSID.
    pub ssid: Ssid<'a>,
    /// Original or reconstructed IE extent, borrowed from its sole owner.
    pub ies: &'a [u8],
    /// Whether this advertisement was received or reconstructed.
    pub origin: Origin<'a>,
}

impl<'a> Advertisement<'a> {
    const fn direct(source: Source, observation: Observation<'a>, metadata: &'a Metadata) -> Self {
        Self {
            metadata,
            kind: observation.kind,
            bssid: observation.bssid,
            transmitter: observation.transmitter,
            receiver: observation.receiver,
            timestamp: observation.timestamp,
            interval_tu: observation.interval_tu,
            capability: observation.capability,
            ssid: observation.ssid,
            ies: observation.ies,
            origin: Origin::Transmitted(source),
        }
    }

    fn derived(
        provenance: Provenance,
        observation: Observation<'a>,
        metadata: &'a Metadata,
        capability: u16,
        ies: &'a [u8],
    ) -> Option<Self> {
        Some(Self {
            metadata,
            kind: observation.kind,
            bssid: provenance.identity.bssid,
            transmitter: observation.transmitter,
            receiver: observation.receiver,
            timestamp: observation.timestamp,
            interval_tu: observation.interval_tu,
            capability,
            ssid: discovery::ssid(ies).ok()?,
            ies,
            origin: Origin::Reconstructed {
                provenance,
                observation,
            },
        })
    }

    /// Exact received source revision, including a reconstructed profile's parent.
    #[must_use = "qualify the actual original observation"]
    pub const fn source(&self) -> Source {
        match self.origin {
            Origin::Transmitted(source) => source,
            Origin::Reconstructed { provenance, .. } => provenance.source,
        }
    }
}

/// Internal O(1) location of a retained direct source. On replacement all
/// dependents are redirected to the archived slot in the same mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Location {
    Current,
    Archived(usize),
}

#[derive(Clone, Copy, Debug)]
pub(super) enum FrameOrigin {
    Direct {
        revision: NonZeroU64,
        refs: usize,
    },
    Derived {
        provenance: Provenance,
        location: Location,
        length: usize,
        capability: u16,
    },
}

impl FrameOrigin {
    pub(super) const fn provenance(self) -> Option<Provenance> {
        match self {
            Self::Derived { provenance, .. } => Some(provenance),
            Self::Direct { .. } => None,
        }
    }

    pub(super) const fn referenced_source(self, id: Id, kind: Kind) -> Option<Source> {
        match self {
            Self::Direct { revision, refs } if refs != 0 => Some(Source { id, kind, revision }),
            _ => None,
        }
    }

    pub(super) const fn unreferenced(self) -> bool {
        matches!(self, Self::Direct { refs: 0, .. })
    }

    const fn source(self, id: Id, kind: Kind) -> Option<Source> {
        match self {
            Self::Direct { revision, .. } => Some(Source { id, kind, revision }),
            Self::Derived { .. } => None,
        }
    }
}

#[derive(Debug)]
pub(super) struct Archive<T> {
    source: Source,
    pub(super) frame: Frame<T>,
}

impl<T: AsRef<[u8]>, S: AsRef<[Slot<T>]> + AsMut<[Slot<T>]>> Cache<T, S> {
    /// Retrieve the exact current direct source revision. A reconstructed
    /// profile cannot masquerade as an independently received frame.
    #[must_use = "admit profiles only from this exact direct revision"]
    pub fn source(&self, id: Id, kind: Kind) -> Option<Source> {
        self.entry(id)?.frame(kind)?.origin.source(id, kind)
    }

    /// Enumerate profiles from the exact current direct observation.
    /// # Errors
    /// Stale or foreign revision, closed cache or invalid retained source.
    pub fn profiles(
        &self,
        source: Source,
        support: mbssid::Support,
    ) -> Result<mbssid::Profiles<'_>> {
        if self.closed {
            return Err(Error::NO_DEVICE);
        }
        let frame = self
            .source_frame(source, Location::Current)
            .ok_or(Error::STALE)?;
        let observation = Observation::parse(frame.owner.as_ref()).map_err(|_| Error::PROTOCOL)?;
        Ok(mbssid::Profiles::new(observation, support))
    }

    fn source_frame(&self, source: Source, location: Location) -> Option<&Frame<T>> {
        match location {
            Location::Current => {
                let frame = self.entry(source.id)?.frame(source.kind)?;
                (frame.origin.source(source.id, source.kind) == Some(source)).then_some(frame)
            }
            Location::Archived(slot) => match &self.slots.as_ref().get(slot)?.0 {
                Contents::Archived(archive) if archive.source == source => Some(&archive.frame),
                _ => None,
            },
        }
    }

    fn source_frame_mut(&mut self, source: Source, location: Location) -> Option<&mut Frame<T>> {
        match location {
            Location::Current => {
                let frame = self.entry_mut(source.id)?.frame_mut(source.kind).as_mut()?;
                (frame.origin.source(source.id, source.kind) == Some(source)).then_some(frame)
            }
            Location::Archived(slot) => match &mut self.slots.as_mut().get_mut(slot)?.0 {
                Contents::Archived(archive) if archive.source == source => Some(&mut archive.frame),
                _ => None,
            },
        }
    }

    fn source_refs_mut(&mut self, origin: FrameOrigin) -> Option<&mut usize> {
        let FrameOrigin::Derived {
            provenance,
            location,
            ..
        } = origin
        else {
            return None;
        };
        let frame = self.source_frame_mut(provenance.source, location)?;
        match &mut frame.origin {
            FrameOrigin::Direct { refs, .. } => Some(refs),
            FrameOrigin::Derived { .. } => None,
        }
    }

    pub(super) fn pin(&mut self, origin: FrameOrigin) {
        if let Some(refs) = self.source_refs_mut(origin) {
            *refs += 1;
        }
    }

    pub(super) fn unpin(&mut self, origin: FrameOrigin) {
        if let Some(refs) = self.source_refs_mut(origin) {
            *refs -= 1;
        }
    }

    pub(super) fn archive(&mut self, source: Source, slot: usize, frame: Frame<T>) {
        // The source token was obtained before replacing the direct frame.
        // Keep ownership even if eviction released the final dependent.
        for entry in self.slots.as_mut().iter_mut().filter_map(|s| s.0.as_mut()) {
            for child in entry.beacon.iter_mut().chain(entry.probe.iter_mut()) {
                if let FrameOrigin::Derived {
                    provenance,
                    location,
                    ..
                } = &mut child.origin
                    && provenance.source == source
                {
                    *location = Location::Archived(slot);
                }
            }
        }
        self.slots.as_mut()[slot].0 = Contents::Archived(Archive { source, frame });
    }

    /// Retire one archived direct source whose last reconstructed owner has
    /// been replaced or retired. Returns its original owner outside the lock.
    /// Archives are also reclaimed by insertion, expiry and drain; they never
    /// appear as scan records or association candidates.
    pub fn reclaim_source(&mut self) -> Option<Retired<T>> {
        let slot = self.slots.as_ref().iter().position(|s| s.0.reclaimable())?;
        self.retire_at(slot)
    }

    pub(super) fn compatible_profile(&mut self, id: Id, provenance: Provenance) -> bool {
        let Some(entry) = self.entry(id) else {
            return false;
        };
        let parent = Some(provenance.source.id);
        // All reconstructed advertisements of one BSS must agree on their
        // transmitting record. Replaying a different locator in the exact
        // same revision is also a collision, not a replacement.
        let same_source = entry
            .beacon
            .iter()
            .chain(entry.probe.iter())
            .filter_map(|f| f.origin.provenance())
            .all(|p| {
                p.source.id == provenance.source.id
                    && (p.source != provenance.source || p.identity == provenance.identity)
            });
        if !same_source
            || !compatible(entry.profile_parent(), parent)
            || !compatible(
                entry
                    .parent
                    .and_then(|id| self.entry(id))
                    .and_then(super::Entry::profile_parent),
                parent,
            )
            || (entry.children != 0
                && self
                    .entries()
                    .any(|e| e.parent == Some(id) && !compatible(e.profile_parent(), parent)))
        {
            return false;
        }
        !self.would_cycle(id, provenance.source.id)
    }

    pub(super) fn advertisement<'a>(
        &'a self,
        id: Id,
        kind: Kind,
        frame: &'a Frame<T>,
    ) -> Option<Advertisement<'a>> {
        match frame.origin {
            FrameOrigin::Direct { .. } => Some(Advertisement::direct(
                frame.origin.source(id, kind)?,
                Observation::parse(frame.owner.as_ref()).ok()?,
                &frame.metadata,
            )),
            FrameOrigin::Derived {
                provenance,
                location,
                length,
                capability,
            } => {
                let original = self.source_frame(provenance.source, location)?;
                Advertisement::derived(
                    provenance,
                    Observation::parse(original.owner.as_ref()).ok()?,
                    &original.metadata,
                    capability,
                    frame.owner.as_ref().get(..length)?,
                )
            }
        }
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>, S: AsRef<[Slot<T>]> + AsMut<[Slot<T>]>> Cache<T, S> {
    /// Materialize and admit one profile from the exact current direct
    /// revision into the supplied independently owned IE storage. The
    /// caller decides whether the frontend has qualified MBSSID support.
    /// The source and derived owner use the same allocation type but have
    /// distinct extents; no synthetic management frame is constructed.
    ///
    /// # Errors
    /// Closed cache, stale source, unsupported/malformed profile, source
    /// collision, cyclic dependency, insufficient scratch or cache pressure.
    /// Returns the original IE allocation on failure (its bytes may have
    /// been modified by materialization), without publishing a record.
    pub fn inform_profile(
        &mut self,
        source: Source,
        offset: usize,
        support: mbssid::Support,
        mut owner: T,
        scratch: &mut [u8],
    ) -> core::result::Result<Update<T>, (Error, T)> {
        let prepared = self.prepare_profile(source, offset, support, owner.as_mut(), scratch);
        let (key, metadata, origin) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => return Err((error, owner)),
        };
        self.admit(
            key,
            Frame {
                owner,
                metadata,
                origin,
            },
        )
    }

    fn prepare_profile(
        &self,
        source: Source,
        offset: usize,
        support: mbssid::Support,
        output: &mut [u8],
        scratch: &mut [u8],
    ) -> Result<(Key, super::Metadata, FrameOrigin)> {
        let profiles = self.profiles(source, support)?;
        let metadata = self
            .source_frame(source, Location::Current)
            .ok_or(Error::STALE)?
            .metadata;
        let profile = profiles
            .filter_map(core::result::Result::ok)
            .find(|p| p.offset() == offset)
            .ok_or(Error::NO_ENTRY)?;
        let derived = profile.materialize(scratch, output).map_err(|error| {
            if error == mbssid::Error::Capacity {
                Error::NO_SPACE
            } else {
                Error::INVALID
            }
        })?;
        let key = Key {
            bssid: derived.identity.bssid,
            name: Name::from_parts(derived.ssid, derived.ies)?,
            kind: derived.source.kind,
            fixed: Fixed {
                capability: derived.capability,
                interval_tu: derived.source.interval_tu,
            },
        };
        let origin = FrameOrigin::Derived {
            provenance: Provenance {
                source,
                identity: derived.identity,
            },
            location: Location::Current,
            length: derived.ies.len(),
            capability: derived.capability,
        };
        Ok((key, metadata, origin))
    }
}
