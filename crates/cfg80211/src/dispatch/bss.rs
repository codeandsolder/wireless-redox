// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-owning BSS database with exact hidden-beacon relationships.
//!
//! The caller serializes cache mutation. Each transmitted frame has exactly
//! one owner; named probe entries borrow beacon IEs from their original hidden
//! beacon record. Reconstructed advertisements own only their IE allocation
//! and pin the precise received source revision independently. See pinned backports 7.2 net/wireless/scan.c.

mod profile;
use super::{Error, Result, station::BssSelection};
use crate::inventory::WiphyId;
use core::num::{NonZeroU64, NonZeroUsize};
pub use profile::{Advertisement, Origin, Provenance, Source};
use profile::{Archive, FrameOrigin};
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
    slot: usize,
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
    fn from_parts(ssid: Ssid<'_>, ies: &[u8]) -> Result<Self> {
        match ssid {
            Ssid::Missing => Ok(Self::Missing),
            Ssid::Hidden => {
                let length = Elements::new(ies)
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

    const fn length(self) -> Option<u8> {
        match self {
            Self::Missing => None,
            Self::Hidden(n) | Self::Named(_, n) => Some(n),
        }
    }

    const fn hides(self, other: Self) -> bool {
        match (self, other.length()) {
            (Self::Hidden(n), Some(m)) => n == 0 || n == m,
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
    origin: FrameOrigin,
}

#[derive(Clone, Copy, Debug)]
struct Fixed {
    capability: u16,
    interval_tu: u16,
}

#[derive(Clone, Copy, Debug)]
struct Key {
    bssid: [u8; 6],
    name: Name,
    kind: Kind,
    fixed: Fixed,
}

fn compatible(a: Option<Id>, b: Option<Id>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

#[derive(Debug)]
struct Entry<T> {
    id: Id,
    bssid: [u8; 6],
    name: Name,
    frequency: u32,
    fixed: Fixed,
    last: Metadata,
    holds: u32,
    /// A probe-only entry may reference a separate hidden beacon.
    parent: Option<Id>,
    /// Original nontransmitted membership survives an exact direct update,
    /// independently of the per-frame source revision references.
    transmitted: Option<Id>,
    /// Hidden children and nontransmitted member records pin this record.
    children: usize,
    /// Intrusive temporary reachability stack, cleared before returning.
    walk: Option<usize>,
    previous: Option<NonZeroUsize>,
    next: Option<NonZeroUsize>,
    beacon: Option<Frame<T>>,
    probe: Option<Frame<T>>,
}

impl<T> Entry<T> {
    fn same_radio(&self, bssid: [u8; 6], frequency: u32) -> bool {
        self.bssid == bssid && self.frequency == frequency
    }

    const fn removable(&self) -> bool {
        self.holds == 0 && self.children == 0
    }

    const fn visible(&self, now: u64) -> bool {
        !self.removable() || recent(now, self.last.seen_ms)
    }

    const fn frame(&self, kind: Kind) -> Option<&Frame<T>> {
        match kind {
            Kind::Beacon => self.beacon.as_ref(),
            Kind::ProbeResponse => self.probe.as_ref(),
        }
    }

    const fn frame_mut(&mut self, kind: Kind) -> &mut Option<Frame<T>> {
        match kind {
            Kind::Beacon => &mut self.beacon,
            Kind::ProbeResponse => &mut self.probe,
        }
    }

    const fn profile_parent(&self) -> Option<Id> {
        self.transmitted
    }

    const fn parents(&self) -> [Option<Id>; 2] {
        [self.parent, self.transmitted]
    }

    fn retire(self) -> Retired<T> {
        Retired {
            first: self.beacon.map(|f| f.owner),
            second: self.probe.map(|f| f.owner),
        }
    }
}

/// Caller-allocated slot. The cache alone publishes and retires it.
#[derive(Debug)]
pub struct Slot<T>(Contents<T>);

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "caller-owned fixed slots share the same bounded capacity for live records and archived direct revisions; boxing would allocate under the cache lock"
)]
enum Contents<T> {
    Empty,
    Live(Entry<T>),
    Archived(Archive<T>),
}

impl<T> Contents<T> {
    const fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    const fn as_ref(&self) -> Option<&Entry<T>> {
        match self {
            Self::Live(entry) => Some(entry),
            _ => None,
        }
    }

    const fn as_mut(&mut self) -> Option<&mut Entry<T>> {
        match self {
            Self::Live(entry) => Some(entry),
            _ => None,
        }
    }

    const fn reclaimable(&self) -> bool {
        matches!(self, Self::Archived(archive) if archive.frame.origin.unreferenced())
    }
}

impl<T> Slot<T> {
    /// Empty slot, with no frame owner.
    #[must_use = "retain the original empty storage"]
    pub const fn empty() -> Self {
        Self(Contents::Empty)
    }
}

/// A borrowed, live cache record.
#[derive(Debug)]
pub struct View<'a> {
    /// Exact record identity.
    pub id: Id,
    /// Most recent producer metadata of this record, not its parent.
    pub metadata: Metadata,
    /// Most recently accepted capability field, independent of preferred IE source.
    pub capability: u16,
    /// Most recently accepted beacon interval.
    pub interval_tu: u16,
    /// Preferred observation (probe response when present).
    pub preferred: Advertisement<'a>,
    /// Separate retained beacon, possibly borrowed from its hidden parent.
    pub beacon: Option<Advertisement<'a>>,
    /// Exact original hidden-beacon record, when this is a probe member.
    pub hidden_beacon: Option<Id>,
    /// Exact transmitting record membership, also retained across direct
    /// observations of this BSS. Distinct from a hidden-beacon relation.
    pub transmitted_bss: Option<Id>,
    /// Whether a probe response is retained.
    pub has_probe: bool,
    /// Whether an association owner holds this record.
    pub held: bool,
}

impl<'a> View<'a> {
    /// Latest actual advertisement for this exact BSSID and receive channel.
    /// The preferred probe remains available independently for selection and
    /// dumps. A newer beacon must not make an older probe's IEs appear fresh.
    #[must_use = "qualify the selected original advertisement"]
    pub fn latest(&self) -> &Advertisement<'a> {
        self.beacon
            .as_ref()
            .filter(|beacon| {
                beacon.bssid == self.preferred.bssid
                    && beacon.metadata.frequency_khz == self.preferred.metadata.frequency_khz
                    && newer(beacon.metadata.seen_ms, self.preferred.metadata.seen_ms)
                    && (beacon.metadata.seen_ms != self.preferred.metadata.seen_ms
                        || beacon.source().revision() > self.preferred.source().revision())
            })
            .unwrap_or(&self.preferred)
    }
}

/// Retired/replaced direct frame or derived IE owners. The caller drops or recycles them after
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

/// Non-copy identity state retained if an empty cache is reallocated for
/// the same original wiphy. Never restart its serial or generation counters.
#[derive(Debug)]
pub struct Counters {
    wiphy: WiphyId,
    serial: u64,
    revision: u64,
    generation: u32,
}

/// BSS database for one wiphy, owning its allocation container.
///
/// Slots hold either a live record or a retained historical source revision.
/// Historical sources consume the same bounded capacity, but are never
/// visible as separate BSS records.
#[derive(Debug)]
pub struct Cache<T, S> {
    counters: Counters,
    closed: bool,
    slots: S,
    head: Option<NonZeroUsize>,
    tail: Option<NonZeroUsize>,
    marker: core::marker::PhantomData<T>,
}

const fn age(now: u64, then: u64) -> u64 {
    now.wrapping_sub(then)
}

/// Exact wrap-safe expiry rule, including the still-valid boundary instant.
#[must_use = "use the original monotonic expiry decision"]
pub const fn recent(now: u64, then: u64) -> bool {
    age(now, then) <= MAX_AGE_MS
}

const fn newer(now: u64, then: u64) -> bool {
    age(now, then) < (1u64 << 63)
}

impl<T: AsRef<[u8]>, S: AsRef<[Slot<T>]> + AsMut<[Slot<T>]>> Cache<T, S> {
    /// Construct the sole cache for a newly registered wiphy.
    /// # Errors
    /// Nonempty or zero-sized storage; returns the original allocation.
    pub fn new(wiphy: WiphyId, slots: S) -> core::result::Result<Self, (Error, S)> {
        Self::resume(
            Counters {
                wiphy,
                serial: 0,
                revision: 0,
                generation: 0,
            },
            slots,
        )
        .map_err(|(error, _, slots)| (error, slots))
    }

    /// Restore the original counters after a closed and drained cache was
    /// dismantled. The replacement storage may have a different capacity.
    /// # Errors
    /// Nonempty or zero-sized storage; returns both original owners.
    pub fn resume(
        counters: Counters,
        slots: S,
    ) -> core::result::Result<Self, (Error, Counters, S)> {
        if slots.as_ref().is_empty() || slots.as_ref().iter().any(|s| !s.0.is_empty()) {
            return Err((Error::INVALID, counters, slots));
        }
        Ok(Self {
            counters,
            closed: false,
            slots,
            head: None,
            tail: None,
            marker: core::marker::PhantomData,
        })
    }

    /// Current BSS generation for multipart consistency.
    #[must_use = "retain the cache generation for dumps"]
    pub const fn generation(&self) -> u32 {
        self.counters.generation
    }

    /// Stop new observations and association holds; release and drain remain legal.
    pub const fn close(&mut self) {
        self.closed = true;
    }

    /// Recover original allocation and counters only after admission closes
    /// and all frame owners and association references have drained.
    /// # Errors
    /// Returns the original cache if still open or occupied.
    pub fn into_empty(self) -> core::result::Result<(Counters, S), Self> {
        if !self.closed || !self.drained() {
            return Err(self);
        }
        Ok((self.counters, self.slots))
    }

    fn linked(&self, slot: Option<NonZeroUsize>) -> Option<&Entry<T>> {
        self.slots.as_ref().get(slot?.get() - 1)?.0.as_ref()
    }

    fn linked_mut(&mut self, slot: NonZeroUsize) -> Option<&mut Entry<T>> {
        self.slots.as_mut().get_mut(slot.get() - 1)?.0.as_mut()
    }

    fn entries_from(&self, slot: Option<NonZeroUsize>) -> impl Iterator<Item = &Entry<T>> {
        core::iter::successors(self.linked(slot), |e| self.linked(e.next))
    }

    fn entries(&self) -> impl Iterator<Item = &Entry<T>> {
        self.entries_from(self.head)
    }

    fn find(&self, id: Id) -> Option<usize> {
        self.entry(id).map(|_| id.slot)
    }

    fn entry(&self, id: Id) -> Option<&Entry<T>> {
        self.slots
            .as_ref()
            .get(id.slot)?
            .0
            .as_ref()
            .filter(|e| e.id == id)
    }

    const fn changed(&mut self) {
        self.counters.generation = self.counters.generation.wrapping_add(1);
    }

    fn entry_mut(&mut self, id: Id) -> Option<&mut Entry<T>> {
        self.slots
            .as_mut()
            .get_mut(id.slot)?
            .0
            .as_mut()
            .filter(|e| e.id == id)
    }

    fn retire_at(&mut self, index: usize) -> Option<Retired<T>> {
        let contents = &self.slots.as_ref().get(index)?.0;
        if contents.reclaimable() {
            if let Contents::Archived(archive) =
                core::mem::replace(&mut self.slots.as_mut()[index].0, Contents::Empty)
            {
                return Some(Retired {
                    first: Some(archive.frame.owner),
                    second: None,
                });
            }
            return None;
        }
        let entry = contents.as_ref()?;
        if !entry.removable() {
            return None;
        }
        let (previous, next, parents) = (entry.previous, entry.next, entry.parents());
        let Contents::Live(entry) =
            core::mem::replace(&mut self.slots.as_mut()[index].0, Contents::Empty)
        else {
            return None;
        };
        for frame in entry.beacon.iter().chain(entry.probe.iter()) {
            self.unpin(frame.origin);
        }
        for parent in parents.into_iter().flatten() {
            if let Some(parent) = self.entry_mut(parent) {
                parent.children -= 1;
            }
        }
        if let Some(previous) = previous {
            self.linked_mut(previous)?.next = next;
        } else {
            self.head = next;
        }
        if let Some(next) = next {
            self.linked_mut(next)?.previous = previous;
        } else {
            self.tail = previous;
        }
        Some(entry.retire())
    }

    /// Accept a valid beacon/probe response and retain the original frame.
    /// Exact SSID identities are separate; an original hidden beacon can
    /// supply beacon IEs to several probe-only records without copying.
    /// # Errors
    /// Closed cache, invalid observation, stale timestamp, or no eviction candidate.
    /// Returns the original frame owner on failure.
    pub fn inform(
        &mut self,
        owner: T,
        metadata: Metadata,
    ) -> core::result::Result<Update<T>, (Error, T)> {
        self.inform_for(None, owner, metadata)
    }

    /// Record a live advertisement on the selected association's held BSS.
    /// A delayed management frame cannot create a record or update a different
    /// SSID on the same radio. Retain the actual new frame and its receive time.
    ///
    /// # Errors
    /// As for [`Self::inform`], or the held record no longer matches.
    pub fn inform_held(
        &mut self,
        id: Id,
        owner: T,
        metadata: Metadata,
    ) -> core::result::Result<Update<T>, (Error, T)> {
        self.inform_for(Some(id), owner, metadata)
    }

    fn inform_for(
        &mut self,
        held: Option<Id>,
        owner: T,
        metadata: Metadata,
    ) -> core::result::Result<Update<T>, (Error, T)> {
        if self.closed {
            return Err((Error::NO_DEVICE, owner));
        }
        let Ok(parsed) = Observation::parse(owner.as_ref()) else {
            return Err((Error::INVALID, owner));
        };
        if super::attributes::primary(metadata.frequency_khz).is_err() {
            return Err((Error::INVALID, owner));
        }
        let name = match Name::from_parts(parsed.ssid, parsed.ies) {
            Ok(n) => n,
            Err(e) => return Err((e, owner)),
        };
        let Some(revision) = self
            .counters
            .revision
            .checked_add(1)
            .and_then(NonZeroU64::new)
        else {
            return Err((Error::NO_SPACE, owner));
        };
        let key = Key {
            bssid: parsed.bssid,
            name,
            kind: parsed.kind,
            fixed: Fixed {
                capability: parsed.capability,
                interval_tu: parsed.interval_tu,
            },
        };
        let frame = Frame {
            owner,
            metadata,
            origin: FrameOrigin::Direct { revision, refs: 0 },
        };
        let result = if let Some(id) = held {
            let Some(index) = self.find(id).filter(|&index| {
                self.slots.as_ref()[index].0.as_ref().is_some_and(|entry| {
                    entry.holds != 0
                        && entry.same_radio(key.bssid, metadata.frequency_khz)
                        && entry.name == key.name
                })
            }) else {
                return Err((Error::NO_ENTRY, frame.owner));
            };
            self.replace_frame(index, key, frame)?
        } else {
            self.admit(key, frame)?
        };
        self.counters.revision = revision.get();
        Ok(result)
    }

    fn admit(&mut self, key: Key, frame: Frame<T>) -> core::result::Result<Update<T>, (Error, T)> {
        let metadata = frame.metadata;
        let frequency = metadata.frequency_khz;
        if let Some(index) = self.slots.as_ref().iter().position(|s| {
            s.0.as_ref()
                .is_some_and(|e| e.same_radio(key.bssid, frequency) && e.name == key.name)
        }) {
            return self.replace_frame(index, key, frame);
        }
        let source = frame.origin.provenance().map(|p| p.source.id);
        let parent = if key.kind == Kind::ProbeResponse {
            self.hidden_parent(key.bssid, frequency, key.name, source)
        } else {
            None
        };
        let Some(index) = self.insertion_slot(metadata.seen_ms, [parent, source]) else {
            return Err((Error::NO_SPACE, frame.owner));
        };
        let Some(serial) = self
            .counters
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
        else {
            return Err((Error::NO_SPACE, frame.owner));
        };
        let Some(slot) = index.checked_add(1).and_then(NonZeroUsize::new) else {
            return Err((Error::NO_SPACE, frame.owner));
        };
        let retired = if self.slots.as_ref()[index].0.is_empty() {
            Retired::empty()
        } else {
            let Some(retired) = self.retire_at(index) else {
                return Err((Error::PROTOCOL, frame.owner));
            };
            retired
        };
        let id = Id {
            wiphy: self.counters.wiphy,
            serial,
            slot: index,
        };
        self.counters.serial = serial.get();
        self.pin(frame.origin);
        let (beacon, probe) = match key.kind {
            Kind::Beacon => (Some(frame), None),
            Kind::ProbeResponse => (None, Some(frame)),
        };
        self.slots.as_mut()[index].0 = Contents::Live(Entry {
            id,
            bssid: key.bssid,
            name: key.name,
            frequency,
            fixed: key.fixed,
            last: metadata,
            holds: 0,
            parent,
            transmitted: source,
            children: 0,
            walk: None,
            previous: self.tail,
            next: None,
            beacon,
            probe,
        });
        if let Some(tail) = self.tail {
            if let Some(last) = self.linked_mut(tail) {
                last.next = Some(slot);
            }
        } else {
            self.head = Some(slot);
        }
        self.tail = Some(slot);
        for parent in [parent, source].into_iter().flatten() {
            if let Some(root) = self.entry_mut(parent) {
                root.children += 1;
            }
        }
        if key.kind == Kind::Beacon {
            self.attach_children(index);
        }
        self.changed();
        Ok(Update { id, retired })
    }

    fn insertion_slot(&self, now: u64, exclude: [Option<Id>; 2]) -> Option<usize> {
        self.slots
            .as_ref()
            .iter()
            .position(|s| s.0.is_empty())
            .or_else(|| self.slots.as_ref().iter().position(|s| s.0.reclaimable()))
            .or_else(|| {
                self.slots
                    .as_ref()
                    .iter()
                    .enumerate()
                    .filter_map(|(i, s)| {
                        s.0.as_ref()
                            .filter(|e| {
                                e.removable()
                                    && !exclude.contains(&Some(e.id))
                                    && newer(now, e.last.seen_ms)
                            })
                            .map(|e| (i, age(now, e.last.seen_ms), e.id.serial))
                    })
                    .max_by_key(|(_, age, serial)| (*age, *serial))
                    .map(|(i, _, _)| i)
            })
    }

    fn hidden_parent(
        &self,
        bssid: [u8; 6],
        frequency: u32,
        name: Name,
        source: Option<Id>,
    ) -> Option<Id> {
        // Original reference tries zero-length first, then equal-length hidden SSID.
        self.entries()
            .filter(|e| {
                e.same_radio(bssid, frequency)
                    && e.parent.is_none()
                    && e.beacon.is_some()
                    && e.name.hides(name)
                    && compatible(e.profile_parent(), source)
            })
            .min_by_key(|e| e.name.length())
            .map(|e| e.id)
    }

    // Mark all exact ancestors using an intrusive stack rather than recursion
    // or a caller-dependent allocation. Marks never survive an operation.
    fn mark_ancestors(&mut self, root: Id) {
        const END: usize = usize::MAX;
        let Some(entry) = self.entry_mut(root) else {
            return;
        };
        entry.walk = Some(END);
        let mut head = root.slot;
        while head != END {
            let Some(entry) = self.slots.as_ref()[head].0.as_ref() else {
                break;
            };
            let next = entry.walk.unwrap_or(END);
            let parents = entry.parents();
            head = next;
            for parent in parents.into_iter().flatten() {
                if let Some(entry) = self.entry_mut(parent)
                    && entry.walk.is_none()
                {
                    entry.walk = Some(head);
                    head = parent.slot;
                }
            }
        }
    }

    fn clear_marks(&mut self) {
        for entry in self.slots.as_mut().iter_mut().filter_map(|s| s.0.as_mut()) {
            entry.walk = None;
        }
    }

    fn would_cycle(&mut self, child: Id, parent: Id) -> bool {
        if child == parent {
            return true;
        }
        if self
            .entry(parent)
            .is_some_and(|e| e.parents() == [None, None])
        {
            return false;
        }
        self.mark_ancestors(parent);
        let cycle = self.entry(child).is_some_and(|e| e.walk.is_some());
        self.clear_marks();
        cycle
    }

    fn attach_children(&mut self, index: usize) {
        let Some(root) = self.slots.as_ref()[index].0.as_ref() else {
            return;
        };
        let (id, bssid, frequency, name, source) = (
            root.id,
            root.bssid,
            root.frequency,
            root.name,
            root.profile_parent(),
        );
        if !matches!(name, Name::Hidden(_)) || root.parent.is_some() {
            return;
        }
        let mark = root.parents() != [None, None];
        if mark {
            self.mark_ancestors(id);
        }
        let mut attached = 0;
        for child in self.slots.as_mut().iter_mut().filter_map(|s| s.0.as_mut()) {
            if child.id != id
                && child.walk.is_none()
                && child.same_radio(bssid, frequency)
                && child.parent.is_none()
                && child.beacon.is_none()
                && child.probe.is_some()
                && name.hides(child.name)
                && compatible(source, child.profile_parent())
            {
                child.parent = Some(id);
                attached += 1;
            }
        }
        if mark {
            self.clear_marks();
        }
        if let Some(root) = self.entry_mut(id) {
            root.children += attached;
        }
    }

    fn replace_frame(
        &mut self,
        index: usize,
        key: Key,
        frame: Frame<T>,
    ) -> core::result::Result<Update<T>, (Error, T)> {
        let Some(entry) = self.slots.as_ref()[index].0.as_ref() else {
            return Err((Error::PROTOCOL, frame.owner));
        };
        let id = entry.id;
        let metadata = frame.metadata;
        if key.kind == Kind::Beacon && entry.parent.is_some() {
            return Err((Error::INVALID, frame.owner));
        }
        let previous = entry.frame(key.kind);
        if previous.is_some_and(|p| !newer(metadata.seen_ms, p.metadata.seen_ms)) {
            return Err((Error::STALE, frame.owner));
        }
        let preserve = previous.and_then(|p| p.origin.referenced_source(id, key.kind));
        if let Some(provenance) = frame.origin.provenance()
            && !self.compatible_profile(id, provenance)
        {
            return Err((Error::INVALID, frame.owner));
        }
        let source = frame.origin.provenance().map(|p| p.source.id);
        let archive = if let Some(revision) = preserve {
            let Some(slot) = self.insertion_slot(metadata.seen_ms, [Some(id), source]) else {
                return Err((Error::NO_SPACE, frame.owner));
            };
            Some((slot, revision))
        } else {
            None
        };
        let mut retired = Retired::empty();
        if let Some((slot, _)) = archive
            && !self.slots.as_ref()[slot].0.is_empty()
        {
            let Some(owners) = self.retire_at(slot) else {
                return Err((Error::PROTOCOL, frame.owner));
            };
            retired = owners;
        }
        self.pin(frame.origin);
        let Some(entry) = self.entry_mut(id) else {
            return Err((Error::PROTOCOL, frame.owner));
        };
        let new_membership = entry.transmitted.is_none() && source.is_some();
        if new_membership {
            entry.transmitted = source;
        }
        let old = entry.frame_mut(key.kind).replace(frame);
        if newer(metadata.seen_ms, entry.last.seen_ms) {
            entry.last = metadata;
            entry.fixed = key.fixed;
        }
        if new_membership && let Some(root) = source.and_then(|id| self.entry_mut(id)) {
            root.children += 1;
        }
        if let Some(old) = old {
            if let Some((slot, revision)) = archive {
                self.archive(revision, slot, old);
            } else {
                self.unpin(old.origin);
                retired.first = Some(old.owner);
            }
        }
        if key.kind == Kind::Beacon {
            self.attach_children(index);
        }
        self.changed();
        Ok(Update { id, retired })
    }

    /// Retire one expired unheld, unreferenced record, returning original
    /// frame owners. A FLUSH scan may supply an additional scan-start cutoff.
    pub fn expire(&mut self, now: u64, flush_before: Option<u64>) -> Option<Retired<T>> {
        if let Some(retired) = self.reclaim_source() {
            return Some(retired);
        }
        let index = self.slots.as_ref().iter().position(|s| {
            s.0.as_ref().is_some_and(|e| {
                e.removable()
                    && ((newer(now, e.last.seen_ms) && !recent(now, e.last.seen_ms))
                        || flush_before.is_some_and(|cutoff| {
                            cutoff != e.last.seen_ms && newer(cutoff, e.last.seen_ms)
                        }))
            })
        })?;
        let retired = self.retire_at(index)?;
        self.changed();
        Some(retired)
    }

    /// Resolve a live or retained record and its original shared beacon.
    #[must_use = "use the original retained advertisement"]
    pub fn view(&self, id: Id, now: u64) -> Option<View<'_>> {
        self.view_entry(self.entry(id)?, now)
    }

    fn view_entry<'a>(&'a self, entry: &'a Entry<T>, now: u64) -> Option<View<'a>> {
        if !entry.visible(now) {
            return None;
        }
        let (preferred, kind) = entry
            .probe
            .as_ref()
            .map(|f| (f, Kind::ProbeResponse))
            .or_else(|| entry.beacon.as_ref().map(|f| (f, Kind::Beacon)))?;
        let beacon_entry = if entry.beacon.is_some() {
            Some(entry)
        } else {
            entry.parent.and_then(|id| self.entry(id))
        };
        let beacon =
            beacon_entry.and_then(|e| self.advertisement(e.id, Kind::Beacon, e.beacon.as_ref()?));
        Some(View {
            id: entry.id,
            metadata: entry.last,
            capability: entry.fixed.capability,
            interval_tu: entry.fixed.interval_tu,
            preferred: self.advertisement(entry.id, kind, preferred)?,
            beacon,
            hidden_beacon: entry.parent,
            transmitted_bss: entry.transmitted,
            has_probe: entry.probe.is_some(),
            held: entry.holds != 0,
        })
    }

    /// Choose an eligible matching ESS BSS and retain it. Exact selectors
    /// override hints. The caller qualifies the actual MLD/security evidence. Return the
    /// selected qualification with the exact hold, not a second selection.
    /// # Errors
    /// Closed cache, no eligible BSS or reference count exhausted.
    pub fn select<Q>(
        &mut self,
        selection: BssSelection<'_>,
        now: u64,
        mut eligible: impl FnMut(&View<'_>) -> Option<Q>,
    ) -> Result<(Hold, Q)> {
        if self.closed {
            return Err(Error::NO_DEVICE);
        }
        let (id, _, qualified) = self
            .slots
            .as_ref()
            .iter()
            .filter_map(|s| s.0.as_ref())
            .filter(|e| {
                e.fixed.capability & 3 == 1
                    && e.name.matches(selection.ssid)
                    && (e.holds != 0 || recent(now, e.last.seen_ms))
                    && selection.bssid.is_none_or(|b| b == e.bssid)
                    && selection.frequency_khz.is_none_or(|f| f == e.frequency)
            })
            .filter_map(|e| {
                let view = self.view_entry(e, now)?;
                let qualified = eligible(&view)?;
                let score = (
                    u8::from(selection.bssid_hint == Some(e.bssid))
                        + u8::from(selection.frequency_hint_khz == Some(e.frequency)),
                    e.last.signal_mbm.unwrap_or(i32::MIN),
                    core::cmp::Reverse(age(now, e.last.seen_ms)),
                );
                Some((e.id, score, qualified))
            })
            .max_by_key(|(_, score, _)| *score)
            .ok_or(Error::NO_ENTRY)?;
        Ok((self.hold(id, now)?, qualified))
    }

    /// Retain the exact already selected cache record.
    /// # Errors
    /// Closed cache, foreign/expired/missing BSS, or exhausted reference count.
    pub fn hold(&mut self, id: Id, now: u64) -> Result<Hold> {
        if self.closed {
            return Err(Error::NO_DEVICE);
        }
        let index = self.find(id).ok_or(Error::NO_ENTRY)?;
        let entry = self.slots.as_mut()[index]
            .0
            .as_mut()
            .ok_or(Error::NO_ENTRY)?;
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
        let Some(entry) = self.slots.as_mut()[index].0.as_mut() else {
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
    /// An exact retained cursor advances directly; an evicted cursor resumes
    /// at the next greater serial. Foreign wiphy cursors never select a record.
    #[must_use = "continue using the monotonic BSS identity"]
    pub fn next(&self, after: Option<Id>, now: u64) -> Option<Id> {
        let start = match after {
            Some(id) if id.wiphy != self.counters.wiphy => return None,
            Some(id) => self.entry(id).map_or(self.head, |e| e.next),
            None => self.head,
        };
        self.entries_from(start)
            .find(|e| e.visible(now) && after.is_none_or(|id| e.id.serial > id.serial))
            .map(|e| e.id)
    }

    /// Close admission and retire one unheld, unreferenced record during
    /// teardown. Repeat until empty; held children protect their parent.
    pub fn drain(&mut self) -> Option<Retired<T>> {
        self.close();
        if let Some(retired) = self.reclaim_source() {
            return Some(retired);
        }
        let index = self
            .slots
            .as_ref()
            .iter()
            .position(|s| s.0.as_ref().is_some_and(Entry::removable))?;
        let retired = self.retire_at(index)?;
        self.changed();
        Some(retired)
    }

    /// Whether all frame owners and references have drained.
    #[must_use = "do not retire wiphy storage while BSS references survive"]
    pub fn drained(&self) -> bool {
        self.slots.as_ref().iter().all(|slot| slot.0.is_empty())
    }
}
