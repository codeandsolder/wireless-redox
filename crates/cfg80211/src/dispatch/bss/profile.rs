// SPDX-License-Identifier: GPL-2.0-only
//! Advertisement ownership: original frame bytes or derived IE bytes.

use super::{Cache, Error, Frame, Id, Incoming, Metadata, Name, Result, Slot, Update};
use core::num::NonZeroU64;
use wireless_ieee80211::discovery::{Kind, Observation, Ssid, mbssid, parse_ssid};

/// Exact per-advertisement provenance. Derived IE bytes never masquerade
/// as an actual received frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provenance {
    /// Actually received frame, qualified by its cache-local revision.
    Transmitted {
        /// Monotonic observation revision, never reused for this wiphy.
        revision: NonZeroU64,
    },
    /// Independently reconstructed nontransmitted BSSID advertisement.
    Nontransmitted {
        /// Retained transmitting BSS record.
        source: Id,
        /// Exact direct frame revision used to reconstruct the IEs.
        revision: NonZeroU64,
        /// Original MBSSID profile position and address derivation.
        profile: mbssid::Identity,
    },
}

/// Borrowed advertisement with explicit original or derived provenance.
#[derive(Clone, Copy, Debug)]
pub struct Advertisement<'a> {
    /// Subtype of the actual source frame.
    pub kind: Kind,
    /// Advertised or derived BSSID.
    pub bssid: [u8; 6],
    /// Original transmitting station, not the derived BSSID.
    pub transmitter: [u8; 6],
    /// Original receiver address.
    pub receiver: [u8; 6],
    /// TSF of the source frame.
    pub timestamp: u64,
    /// Beacon interval of the source frame.
    pub interval_tu: u16,
    /// Capability of this BSS, including nontransmitted capability.
    pub capability: u16,
    /// SSID decoded from the retained IE extent.
    pub ssid: Ssid<'a>,
    /// Borrowed original or reconstructed IE extent.
    pub ies: &'a [u8],
    /// Receive metadata of the exact source observation.
    pub metadata: Metadata,
    /// Whether this advertisement was transmitted or reconstructed.
    pub provenance: Provenance,
}

/// Opaque locator qualified by an exact retained direct frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileToken {
    source: Id,
    kind: Kind,
    revision: NonZeroU64,
    locator: mbssid::Locator,
}

impl ProfileToken {
    /// Transmitting cache record used for this profile.
    #[must_use = "retain the exact source BSS"]
    pub const fn source(self) -> Id {
        self.source
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Snapshot {
    kind: Kind,
    transmitter: [u8; 6],
    receiver: [u8; 6],
    timestamp: u64,
    interval_tu: u16,
    capability: u16,
    length: usize,
    source: Id,
    revision: NonZeroU64,
    identity: mbssid::Identity,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Form {
    Direct(NonZeroU64),
    Profile(Snapshot),
}

impl Form {
    pub(super) const fn source(self) -> Option<Id> {
        match self {
            Self::Direct(_) => None,
            Self::Profile(p) => Some(p.source),
        }
    }

    pub(super) const fn origin(self) -> Option<[u8; 6]> {
        match self {
            Self::Direct(_) => None,
            Self::Profile(p) => Some(p.identity.transmitted),
        }
    }
}

impl<T: AsRef<[u8]>> Frame<T> {
    pub(super) fn advertisement(&self) -> Option<Advertisement<'_>> {
        let metadata = self.metadata;
        match self.form {
            Form::Direct(revision) => {
                let obs = Observation::parse(self.owner.as_ref()).ok()?;
                Some(Advertisement {
                    kind: obs.kind,
                    bssid: obs.bssid,
                    transmitter: obs.transmitter,
                    receiver: obs.receiver,
                    timestamp: obs.timestamp,
                    interval_tu: obs.interval_tu,
                    capability: obs.capability,
                    ssid: obs.ssid,
                    ies: obs.ies,
                    metadata,
                    provenance: Provenance::Transmitted { revision },
                })
            }
            Form::Profile(p) => {
                let ies = self.owner.as_ref().get(..p.length)?;
                Some(Advertisement {
                    kind: p.kind,
                    bssid: p.identity.bssid,
                    transmitter: p.transmitter,
                    receiver: p.receiver,
                    timestamp: p.timestamp,
                    interval_tu: p.interval_tu,
                    capability: p.capability,
                    ssid: parse_ssid(ies).ok()?,
                    ies,
                    metadata,
                    provenance: Provenance::Nontransmitted {
                        source: p.source,
                        revision: p.revision,
                        profile: p.identity,
                    },
                })
            }
        }
    }
}

impl<T: AsRef<[u8]>, S: AsRef<[Slot<T>]> + AsMut<[Slot<T>]>> Cache<T, S> {
    /// Enumerate profiles from a retained direct beacon/probe revision.
    /// The caller qualifies frontend MBSSID support before enumeration.
    ///
    /// # Errors
    /// Foreign/stale BSS, missing direct frame, or malformed profile.
    pub fn profiles(
        &self,
        source: Id,
        kind: Kind,
        support: mbssid::Support,
    ) -> Result<impl Iterator<Item = Result<ProfileToken>> + '_> {
        let entry = self.entry(source).ok_or(Error::NO_ENTRY)?;
        let frame = entry.frame(kind).ok_or(Error::NO_ENTRY)?;
        let Form::Direct(revision) = frame.form else {
            return Err(Error::INVALID);
        };
        let observation = Observation::parse(frame.owner.as_ref()).map_err(|_| Error::PROTOCOL)?;
        Ok(
            mbssid::Profiles::new(observation, support).map(move |profile| {
                profile
                    .map(|p| ProfileToken {
                        source,
                        kind,
                        revision,
                        locator: p.locator(),
                    })
                    .map_err(|_| Error::INVALID)
            }),
        )
    }

    /// Reconstruct and publish one profile in independently owned IE storage.
    /// Source metadata and fixed fields are taken only from the exact retained
    /// direct frame. Scratch/output may be modified on failure; ownership is
    /// always returned. No caller-supplied BSSID or source metadata is trusted.
    ///
    /// # Errors
    /// Closed cache, stale source revision, malformed profile, inadequate
    /// scratch/output, conflicting provenance, cycle or no available slot.
    pub fn inform_profile(
        &mut self,
        token: ProfileToken,
        mut owner: T,
        scratch: &mut [u8],
    ) -> core::result::Result<Update<T>, (Error, T)>
    where
        T: AsMut<[u8]>,
    {
        if self.closed {
            return Err((Error::NO_DEVICE, owner));
        }
        let output = owner.as_mut();
        let output_ptr = output.as_ptr();
        let (snapshot, name, metadata) = match self.materialize_profile(token, output, scratch) {
            Ok(value) => value,
            Err(error) => return Err((error, owner)),
        };
        // AsRef and AsMut must address the same owned storage, as for an
        // ordinary packet owner. Reject inconsistent readable extents.
        let readable = owner.as_ref();
        if readable.len() < snapshot.length || readable.as_ptr() != output_ptr {
            return Err((Error::INVALID, owner));
        }
        self.admit(Incoming {
            bssid: snapshot.identity.bssid,
            name,
            kind: snapshot.kind,
            fixed: super::Fixed {
                capability: snapshot.capability,
                interval_tu: snapshot.interval_tu,
            },
            frame: Frame {
                owner,
                metadata,
                form: Form::Profile(snapshot),
            },
        })
    }

    fn materialize_profile(
        &self,
        token: ProfileToken,
        output: &mut [u8],
        scratch: &mut [u8],
    ) -> Result<(Snapshot, Name, Metadata)> {
        let frame = self
            .entry(token.source)
            .and_then(|e| e.frame(token.kind))
            .ok_or(Error::STALE)?;
        if !matches!(frame.form, Form::Direct(revision) if revision == token.revision) {
            return Err(Error::STALE);
        }
        let obs = Observation::parse(frame.owner.as_ref()).map_err(|_| Error::PROTOCOL)?;
        let derived = token
            .locator
            .resolve(obs)
            .and_then(|profile| profile.materialize(scratch, output))
            .map_err(|error| match error {
                mbssid::Error::Capacity => Error::NO_SPACE,
                _ => Error::INVALID,
            })?;
        if derived.identity.bssid == [0; 6] {
            return Err(Error::INVALID);
        }
        let name = Name::from_ssid(derived.ssid, derived.ies)?;
        Ok((
            Snapshot {
                kind: obs.kind,
                transmitter: obs.transmitter,
                receiver: obs.receiver,
                timestamp: obs.timestamp,
                interval_tu: obs.interval_tu,
                capability: derived.capability,
                length: derived.ies.len(),
                source: token.source,
                revision: token.revision,
                identity: derived.identity,
            },
            name,
            frame.metadata,
        ))
    }
}
