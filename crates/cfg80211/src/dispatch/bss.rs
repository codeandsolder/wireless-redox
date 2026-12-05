// SPDX-License-Identifier: GPL-2.0-only
//! Bounded BSS observation owner. Frame owners are retained without copying.
//!
//! Association takes an exact held reference, never a recyclable cache index.
//! The caller serializes cache mutation and retains its wiphy incarnation.

use super::{Error, Result, station::BssSelection};
use crate::inventory::WiphyId;
use core::num::NonZeroU64;
use wireless_ieee80211::{
    discovery::{Kind, Observation, Ssid},
    element::{ElementId, Elements},
};

/// Normal cfg80211 BSS cache age in milliseconds.
pub const MAX_AGE_MS: u64 = 30_000;

/// Exact BSS observation identity, never reused by this wiphy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Id {
    wiphy: WiphyId,
    serial: NonZeroU64,
}

impl Id {
    /// Original wiphy.
    #[must_use = "retain the exact BSS cache owner"]
    pub const fn wiphy(self) -> WiphyId {
        self.wiphy
    }
    /// Monotonic dump identity.
    #[must_use = "continue dumps after this exact identity"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// Non-copy held reference owned by an association attempt.
#[derive(Debug)]
#[must_use = "release the original held BSS when the association drains"]
pub struct Hold(Id);

impl Hold {
    /// Exact cache identity, valid while this hold remains owned.
    #[must_use = "resolve the original held BSS"]
    pub const fn id(&self) -> Id {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Name {
    Missing,
    Hidden(u8),
    Named([u8; 32], u8),
}
impl Name {
    fn from_observation(obs: &Observation<'_>) -> Result<Self> {
        match obs.ssid {
            Ssid::Missing => Ok(Self::Missing),
            Ssid::Hidden => {
                let length = Elements::new(obs.ies)
                    .filter_map(core::result::Result::ok)
                    .find(|e| e.id == ElementId::Standard(0))
                    .map_or(0, |e| e.payload.len());
                Ok(Self::Hidden(
                    u8::try_from(length).map_err(|_| Error::INVALID)?,
                ))
            }
            Ssid::Named(bytes) => {
                let mut storage = [0; 32];
                storage
                    .get_mut(..bytes.len())
                    .ok_or(Error::INVALID)?
                    .copy_from_slice(bytes);
                Ok(Self::Named(
                    storage,
                    u8::try_from(bytes.len()).map_err(|_| Error::INVALID)?,
                ))
            }
        }
    }
    fn matches(self, ssid: &[u8]) -> bool {
        match self {
            Self::Named(bytes, len) => &bytes[..usize::from(len)] == ssid,
            _ => false,
        }
    }
    const fn hidden_matches(self, other: Self) -> bool {
        match (self, other) {
            (Self::Hidden(a), Self::Named(_, b)) | (Self::Named(_, b), Self::Hidden(a)) => {
                a == 0 || a == b
            }
            _ => false,
        }
    }
}

/// Observation producer metadata; the receive channel is authoritative.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// Actual receive frequency in kHz.
    pub frequency_khz: u32,
    /// Host monotonic timestamp in milliseconds.
    pub seen_ms: u64,
    /// Host boot-time timestamp in nanoseconds.
    pub boottime_ns: Option<u64>,
    /// Signal in mBm, if available.
    pub signal_mbm: Option<i32>,
    /// Optional per-chain dBm values; absent chains have None.
    pub chain_dbm: [Option<i8>; 8],
}

#[derive(Debug)]
struct Frame<T> {
    owner: T,
    metadata: Metadata,
}

#[derive(Debug)]
struct Entry<T> {
    id: Id,
    bssid: [u8; 6],
    name: Name,
    frequency: u32,
    bss_type: u16,
    last: Metadata,
    holds: u32,
    beacon: Option<Frame<T>>,
    probe: Option<Frame<T>>,
}

/// Caller-allocated slot. The cache alone publishes and retires it.
#[derive(Debug)]
pub struct Slot<T>(Option<Entry<T>>);

impl<T> Slot<T> {
    /// Empty slot, with no frame owner.
    #[must_use = "retain the original empty storage"]
    pub const fn empty() -> Self {
        Self(None)
    }
}

/// A borrowed, live cache record.
#[derive(Debug)]
pub struct View<'a> {
    /// Exact record identity.
    pub id: Id,
    /// Most recent producer metadata.
    pub metadata: Metadata,
    /// Preferred observation (probe response when present).
    pub preferred: Observation<'a>,
    /// Separate retained beacon.
    pub beacon: Option<Observation<'a>>,
    /// Whether a probe response is retained.
    pub has_probe: bool,
    /// Whether an association owner holds this record.
    pub held: bool,
}

/// Retired/replaced frame owners. The caller drops or recycles them after
/// releasing the cache lock.
#[derive(Debug)]
pub struct Retired<T> {
    /// First displaced owner.
    pub first: Option<T>,
    /// Second displaced owner.
    pub second: Option<T>,
}
impl<T> Retired<T> {
    const fn empty() -> Self {
        Self {
            first: None,
            second: None,
        }
    }
}

/// Accepted observation and replaced owners.
#[derive(Debug)]
pub struct Update<T> {
    /// Updated record identity.
    pub id: Id,
    /// Owners displaced by the update.
    pub retired: Retired<T>,
}

/// BSS database for one wiphy, using caller-provided storage and exact IDs.
#[derive(Debug)]
pub struct Cache<'a, T> {
    wiphy: WiphyId,
    serial: u64,
    generation: u32,
    slots: &'a mut [Slot<T>],
}

const fn age(now: u64, then: u64) -> u64 {
    now.wrapping_sub(then)
}
const fn recent(now: u64, then: u64) -> bool {
    age(now, then) < MAX_AGE_MS
}
const fn newer(now: u64, then: u64) -> bool {
    age(now, then) < (1u64 << 63)
}

impl<'a, T: AsRef<[u8]>> Cache<'a, T> {
    /// Construct a fresh wiphy cache from empty storage.
    /// # Errors
    /// Nonempty or zero-sized storage.
    pub fn new(wiphy: WiphyId, slots: &'a mut [Slot<T>]) -> Result<Self> {
        if slots.is_empty() || slots.iter().any(|s| s.0.is_some()) {
            return Err(Error::INVALID);
        }
        Ok(Self {
            wiphy,
            serial: 0,
            generation: 0,
            slots,
        })
    }

    /// Current BSS generation for multipart consistency.
    #[must_use = "retain the cache generation for dumps"]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    fn find(&self, id: Id) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.0.as_ref().is_some_and(|e| e.id == id))
    }

    fn retire(entry: Entry<T>) -> Retired<T> {
        Retired {
            first: entry.beacon.map(|f| f.owner),
            second: entry.probe.map(|f| f.owner),
        }
    }

    /// Accept a valid beacon/probe response and retain the original frame.
    /// Exact named identities remain separate even with identical BSSIDs.
    /// A hidden advertisement joins a matching named record only if unique;
    /// a subsequent directed probe may reveal the original hidden record.
    /// # Errors
    /// Invalid observation, stale timestamp, or no unheld eviction candidate.
    /// Returns the original frame owner on failure.
    pub fn inform(
        &mut self,
        owner: T,
        metadata: Metadata,
    ) -> core::result::Result<Update<T>, (Error, T)> {
        let Ok(parsed) = Observation::parse(owner.as_ref()) else {
            return Err((Error::INVALID, owner));
        };
        if super::attributes::primary(metadata.frequency_khz).is_err() {
            return Err((Error::INVALID, owner));
        }
        let name = match Name::from_observation(&parsed) {
            Ok(n) => n,
            Err(e) => return Err((e, owner)),
        };
        let bssid = parsed.bssid;
        let kind = parsed.kind;
        let bss_type = parsed.capability & 3;
        let matching = self.matching(bssid, metadata.frequency_khz, bss_type, name, kind);
        if let Some(index) = matching {
            return self.replace_frame(index, kind, name, owner, metadata);
        }
        let slot = self.slots.iter().position(|s| s.0.is_none()).or_else(|| {
            self.slots
                .iter()
                .enumerate()
                .filter_map(|(i, s)| {
                    s.0.as_ref()
                        .filter(|e| e.holds == 0 && newer(metadata.seen_ms, e.last.seen_ms))
                        .map(|e| (i, age(metadata.seen_ms, e.last.seen_ms)))
                })
                .max_by_key(|(_, age)| *age)
                .map(|(i, _)| i)
        });
        let Some(index) = slot else {
            return Err((Error::NO_SPACE, owner));
        };
        let Some(serial) = self.serial.checked_add(1).and_then(NonZeroU64::new) else {
            return Err((Error::NO_SPACE, owner));
        };
        let id = Id {
            wiphy: self.wiphy,
            serial,
        };
        self.serial = serial.get();
        let frame = Frame { owner, metadata };
        let (beacon, probe) = match kind {
            Kind::Beacon => (Some(frame), None),
            Kind::ProbeResponse => (None, Some(frame)),
        };
        let entry = Entry {
            id,
            bssid,
            name,
            frequency: metadata.frequency_khz,
            bss_type,
            last: metadata,
            holds: 0,
            beacon,
            probe,
        };
        let retired = self.slots[index]
            .0
            .replace(entry)
            .map_or_else(Retired::empty, Self::retire);
        self.generation = self.generation.wrapping_add(1);
        Ok(Update { id, retired })
    }

    /// Retire one expired unheld record, returning original frame owners.
    /// A scan with FLUSH may pass a scan-start cutoff rather than normal age.
    pub fn expire(&mut self, now: u64, flush_before: Option<u64>) -> Option<Retired<T>> {
        let slot = self.slots.iter_mut().find(|s| {
            s.0.as_ref().is_some_and(|e| {
                e.holds == 0
                    && ((newer(now, e.last.seen_ms) && !recent(now, e.last.seen_ms))
                        || flush_before.is_some_and(|cutoff| {
                            cutoff != e.last.seen_ms && newer(cutoff, e.last.seen_ms)
                        }))
            })
        })?;
        let entry = slot.0.take()?;
        self.generation = self.generation.wrapping_add(1);
        Some(Self::retire(entry))
    }

    /// Resolve a live or held record; never expose stale unheld observations.
    #[must_use = "use the original retained advertisement"]
    pub fn view(&self, id: Id, now: u64) -> Option<View<'_>> {
        let entry = self.slots.get(self.find(id)?)?.0.as_ref()?;
        if entry.holds == 0 && !recent(now, entry.last.seen_ms) {
            return None;
        }
        let preferred = entry.probe.as_ref().or(entry.beacon.as_ref())?;
        Some(View {
            id,
            metadata: entry.last,
            preferred: Observation::parse(preferred.owner.as_ref()).ok()?,
            beacon: entry
                .beacon
                .as_ref()
                .and_then(|b| Observation::parse(b.owner.as_ref()).ok()),
            has_probe: entry.probe.is_some(),
            held: entry.holds != 0,
        })
    }

    /// Choose an eligible matching ESS BSS and retain it. Exact selectors
    /// override hints. If there are multiple candidates, use exact hint
    /// matches first and then measured signal; no address-only reassociation.
    /// # Errors
    /// No eligible BSS or reference count exhausted.
    pub fn select(
        &mut self,
        selection: BssSelection<'_>,
        now: u64,
        eligible: impl Fn(&View<'_>) -> bool,
    ) -> Result<Hold> {
        let id = self
            .slots
            .iter()
            .filter_map(|s| s.0.as_ref())
            .filter(|e| {
                e.bss_type == 1
                    && e.name.matches(selection.ssid)
                    && recent(now, e.last.seen_ms)
                    && selection.bssid.is_none_or(|b| b == e.bssid)
                    && selection.frequency_khz.is_none_or(|f| f == e.frequency)
                    && self.view(e.id, now).is_some_and(|view| eligible(&view))
            })
            .max_by_key(|e| {
                (
                    u8::from(selection.bssid_hint == Some(e.bssid))
                        + u8::from(selection.frequency_hint_khz == Some(e.frequency)),
                    e.last.signal_mbm.unwrap_or(i32::MIN),
                    core::cmp::Reverse(age(now, e.last.seen_ms)),
                )
            })
            .map(|e| e.id)
            .ok_or(Error::NO_ENTRY)?;
        self.hold(id, now)
    }

    /// Retain the exact already selected cache record.
    /// # Errors
    /// Foreign, expired or missing BSS, or exhausted reference count.
    pub fn hold(&mut self, id: Id, now: u64) -> Result<Hold> {
        let index = self.find(id).ok_or(Error::NO_ENTRY)?;
        let entry = self.slots[index].0.as_mut().ok_or(Error::NO_ENTRY)?;
        if entry.holds == 0 && !recent(now, entry.last.seen_ms) {
            return Err(Error::NO_ENTRY);
        }
        entry.holds = entry.holds.checked_add(1).ok_or(Error::NO_SPACE)?;
        Ok(Hold(id))
    }

    /// Release the original non-copy hold after association drains.
    /// # Errors
    /// Foreign cache or stale reference; returns the original hold.
    pub fn release(&mut self, hold: Hold) -> core::result::Result<(), (Error, Hold)> {
        let Some(index) = self.find(hold.0) else {
            return Err((Error::STALE, hold));
        };
        let Some(entry) = self.slots[index].0.as_mut() else {
            return Err((Error::STALE, hold));
        };
        let Some(count) = entry.holds.checked_sub(1) else {
            return Err((Error::STALE, hold));
        };
        entry.holds = count;
        Ok(())
    }

    /// Next live BSS identity after a committed dump cursor, even when
    /// occupied slot indices are recycled by eviction.
    #[must_use = "continue using the monotonic BSS identity"]
    pub fn next(&self, after: Option<u64>, now: u64) -> Option<Id> {
        self.slots
            .iter()
            .filter_map(|s| s.0.as_ref())
            .filter(|e| {
                (e.holds != 0 || recent(now, e.last.seen_ms))
                    && after.is_none_or(|n| e.id.serial.get() > n)
            })
            .min_by_key(|e| e.id.serial)
            .map(|e| e.id)
    }

    /// Retire one unheld entry during wiphy teardown. Repeat until empty;
    /// held entries must first drain their original association owners.
    pub fn drain(&mut self) -> Option<Retired<T>> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.0.as_ref().is_some_and(|e| e.holds == 0))?;
        let entry = slot.0.take()?;
        self.generation = self.generation.wrapping_add(1);
        Some(Self::retire(entry))
    }

    /// Whether all frame owners and references have drained.
    #[must_use = "do not retire wiphy storage while BSS references survive"]
    pub fn drained(&self) -> bool {
        self.slots.iter().all(|s| s.0.is_none())
    }
}

impl<T: AsRef<[u8]>> Cache<'_, T> {
    fn matching(
        &self,
        bssid: [u8; 6],
        frequency: u32,
        bss_type: u16,
        name: Name,
        kind: Kind,
    ) -> Option<usize> {
        let matches =
            |e: &Entry<T>| e.bssid == bssid && e.frequency == frequency && e.bss_type == bss_type;
        let exact = self
            .slots
            .iter()
            .position(|s| s.0.as_ref().is_some_and(|e| matches(e) && e.name == name));
        exact.or_else(|| {
            if kind == Kind::ProbeResponse && matches!(name, Name::Hidden(_)) {
                return None;
            }
            let mut candidates = self.slots.iter().enumerate().filter(|(_, s)| {
                s.0.as_ref()
                    .is_some_and(|e| matches(e) && e.name.hidden_matches(name))
            });
            let first = candidates.next().map(|(i, _)| i)?;
            candidates.next().is_none().then_some(first)
        })
    }

    fn replace_frame(
        &mut self,
        index: usize,
        kind: Kind,
        name: Name,
        owner: T,
        metadata: Metadata,
    ) -> core::result::Result<Update<T>, (Error, T)> {
        let Some(entry) = self.slots[index].0.as_mut() else {
            return Err((Error::PROTOCOL, owner));
        };
        let previous = match kind {
            Kind::Beacon => &mut entry.beacon,
            Kind::ProbeResponse => &mut entry.probe,
        };
        if previous
            .as_ref()
            .is_some_and(|p| !newer(metadata.seen_ms, p.metadata.seen_ms))
        {
            return Err((Error::STALE, owner));
        }
        let retired = Retired {
            first: previous.replace(Frame { owner, metadata }).map(|f| f.owner),
            second: None,
        };
        if matches!(name, Name::Named(..)) {
            entry.name = name;
        }
        if newer(metadata.seen_ms, entry.last.seen_ms) {
            entry.last = metadata;
        }
        self.generation = self.generation.wrapping_add(1);
        Ok(Update {
            id: entry.id,
            retired,
        })
    }
}
