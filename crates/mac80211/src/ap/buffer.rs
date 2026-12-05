// SPDX-License-Identifier: GPL-2.0-only
//! Bounded radio-wide AP packet storage, independent of physical TX ownership.
//!
//! The caller serializes access with station/TIM/beacon state. One arena holds
//! normal, group and filtered packets; reserving a packet retains its slot and
//! credit until definite acceptance. No payload copies or internal allocations.

mod arena;
mod pressure;

use core::{
    marker::PhantomData,
    num::{NonZeroU32, NonZeroU64},
};

use super::{BeaconIdentity, Error, lifecycle::Association, power_save::Ac};

/// Caller-owned, consistently indexed storage for an arena.
pub trait Storage<T>: AsRef<[T]> + AsMut<[T]> {}

impl<T, S: AsRef<[T]> + AsMut<[T]>> Storage<T> for S {}

/// Original mac80211 normal plus group power-save buffering threshold.
pub const TOTAL_MAX_TX_BUFFER: usize = 512;
/// Original per-station per-AC normal and filtered limit.
pub const STA_MAX_TX_BUFFER: usize = 64;
/// Original aggregate group limit per AP interface.
pub const AP_MAX_BC_BUFFER: usize = 128;
/// Original station cleanup period in seconds.
pub const CLEANUP_SECONDS: u64 = 10;

/// Calculate the reference station expiry interval in caller clock ticks.
///
/// The reference rounds down to whole seconds before multiplying by HZ.
/// Wide arithmetic preserves the intended formula for large legal inputs.
#[must_use = "use the negotiated station expiry interval"]
pub const fn expiry_ticks(listen_interval: u16, beacon_interval_tu: u16, hz: NonZeroU32) -> u64 {
    let seconds = (listen_interval as u64) * (beacon_interval_tu as u64) * 32 / 15_625;
    let seconds = if seconds < CLEANUP_SECONDS {
        CLEANUP_SECONDS
    } else {
        seconds
    };
    seconds * (hz.get() as u64)
}

/// Strict wrap-safe expiry, equivalent to `time_after` for ordered timestamps.
/// Durations and observations must be separated by less than half the clock
/// domain; a future timestamp does not expire.
#[must_use = "apply the expiry decision to the exact queued head"]
pub const fn expired(now: u64, queued_at: u64, timeout: u64) -> bool {
    let age = now.wrapping_sub(queued_at);
    age > timeout && age < (1_u64 << 63)
}

/// Independent normal/group and filtered storage budgets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Normal and group packets, including privately reserved owners.
    pub normal: usize,
    /// Separate bounded pool of filtered retry credits. This is not included
    /// in Linux's `total_ps_buffered` statistic or its pressure eviction.
    pub filtered: usize,
}

/// Owner qualified by the original AP association or beacon incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Eight station queues, one normal and one filtered per AC.
    Station(Association),
    /// Group queue for one beacon producer. All producers of one AP share
    /// the aggregate per-interface group limit and one pressure victim.
    Group(BeaconIdentity),
}

/// Non-reusable registration in a particular radio arena.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerId {
    epoch: NonZeroU64,
    serial: NonZeroU64,
    index: usize,
}

/// Logical FIFO class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// Host-buffered unicast.
    Normal(Ac),
    /// Driver-filtered retry, independent of normal/group pressure.
    Filtered(Ac),
    /// Host-buffered multicast or broadcast.
    Group,
}

impl Class {
    const fn filtered(self) -> bool {
        matches!(self, Self::Filtered(_))
    }

    const fn index(self) -> usize {
        match self {
            Self::Normal(ac) => ac_index(ac),
            Self::Filtered(ac) => ac_index(ac) + 4,
            Self::Group => 0,
        }
    }

    const fn from_index(index: usize, kind: Kind) -> Self {
        match kind {
            Kind::Group(_) => Self::Group,
            Kind::Station(_) if index < 4 => Self::Normal(AC_ORDER[index]),
            Kind::Station(_) => Self::Filtered(AC_ORDER[index - 4]),
        }
    }
}

const AC_ORDER: [Ac; 4] = [Ac::Voice, Ac::Video, Ac::BestEffort, Ac::Background];

const fn ac_index(ac: Ac) -> usize {
    match ac {
        Ac::Voice => 0,
        Ac::Video => 1,
        Ac::BestEffort => 2,
        Ac::Background => 3,
    }
}

/// Exact queue registration and class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueId {
    owner: OwnerId,
    class: Class,
}

impl QueueId {
    /// Original registered owner.
    #[must_use = "qualify the affected station or group"]
    pub const fn owner(self) -> OwnerId {
        self.owner
    }

    /// Original queue class.
    #[must_use = "use the original FIFO class"]
    pub const fn class(self) -> Class {
        self.class
    }
}

/// Queue ownership counts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    /// Packets still in the software FIFO.
    pub queued: usize,
    /// Packets reserved for publication but still charged here.
    pub held: usize,
}

impl Counts {
    /// Total occupied credits.
    #[must_use = "account queued and held credits"]
    pub const fn pending(self) -> usize {
        self.queued + self.held
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct List {
    first: Option<usize>,
    last: Option<usize>,
    count: usize,
}

#[derive(Clone, Copy, Debug, Default)]
struct Queue {
    queued: List,
    held: List,
}

impl Queue {
    const fn counts(self) -> Counts {
        Counts {
            queued: self.queued.count,
            held: self.held.count,
        }
    }
}

/// Caller-allocated metadata for one station or group registration.
#[derive(Debug, Default)]
pub struct OwnerSlot {
    id: Option<OwnerId>,
    kind: Option<Kind>,
    closing: bool,
    group_previous: Option<usize>,
    group_next: Option<usize>,
    queues: [Queue; 8],
}

#[derive(Debug)]
enum State<P> {
    Free,
    Queued(P),
    Held(Reservation),
}

/// One packet or retained reservation in the shared arena.
#[derive(Debug)]
pub struct PacketSlot<P> {
    state: State<P>,
    next: Option<usize>,
    prev: Option<usize>,
    order: u64,
    queued_at: u64,
}

impl<P> Default for PacketSlot<P> {
    fn default() -> Self {
        Self {
            state: State::Free,
            next: None,
            prev: None,
            order: 0,
            queued_at: 0,
        }
    }
}

/// Exact held slot, invalidated on either commit or restore.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    queue: QueueId,
    serial: NonZeroU64,
    index: usize,
}

impl Reservation {
    /// Original source queue.
    #[must_use = "restore or commit the exact original queue"]
    pub const fn queue(self) -> QueueId {
        self.queue
    }
}

/// Original packet and its private buffering credit.
#[derive(Debug)]
#[must_use = "retain the original packet with its exact reservation"]
pub struct Reserved<P> {
    packet: P,
    reservation: Reservation,
}

impl<P> Reserved<P> {
    /// Move the original packet and receipt into the staging owner.
    #[must_use = "retain both original owners"]
    pub fn into_parts(self) -> (P, Reservation) {
        (self.packet, self.reservation)
    }
}

/// Original evicted, expired or drained packet for disposal outside locks.
#[derive(Debug)]
#[must_use = "retire or transfer the original packet"]
pub struct Removed<P> {
    /// Exact affected queue, used to update live TIM state.
    pub queue: QueueId,
    /// Original packet owner.
    pub packet: P,
    /// Original timestamp, including across rollback.
    pub queued_at: u64,
}

/// Rejected admission or restoration retains the incoming original owner.
#[derive(Debug)]
pub struct Rejected<P> {
    /// Failure reason.
    pub reason: Error,
    /// Incoming packet.
    pub packet: P,
}

/// Invalid construction preserves caller storage.
#[derive(Debug)]
pub struct InvalidStorage<O, S> {
    /// Original owner slots.
    pub owners: O,
    /// Original packet slots.
    pub packets: S,
}

/// Owned radio-wide packet arena. All metadata and packet slots are supplied
/// by the caller before admission starts.
#[derive(Debug)]
pub struct Pool<P, O, S> {
    epoch: NonZeroU64,
    serial: u64,
    limits: Limits,
    owners: O,
    packets: S,
    free: Option<usize>,
    normal: usize,
    filtered: usize,
    packet_type: PhantomData<P>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Index {
    owner: usize,
    queue: usize,
}

impl<P, O, S> Pool<P, O, S>
where
    O: AsRef<[OwnerSlot]> + AsMut<[OwnerSlot]>,
    S: AsRef<[PacketSlot<P>]> + AsMut<[PacketSlot<P>]>,
{
    /// Take ownership of empty storage and independent credit limits.
    /// Use a fresh epoch whenever creating or reconstructing a radio.
    ///
    /// # Errors
    /// Returns both original arenas for invalid capacity or occupied slots.
    pub fn new(
        epoch: NonZeroU64,
        limits: Limits,
        owners: O,
        mut packets: S,
    ) -> Result<Self, InvalidStorage<O, S>> {
        if limits.normal > TOTAL_MAX_TX_BUFFER
            || limits
                .normal
                .checked_add(limits.filtered)
                .is_none_or(|n| n > packets.as_ref().len())
            || owners.as_ref().iter().any(|slot| slot.id.is_some())
            || packets
                .as_ref()
                .iter()
                .any(|slot| !matches!(slot.state, State::Free))
        {
            return Err(InvalidStorage { owners, packets });
        }
        let mut free = None;
        for (index, slot) in packets.as_mut().iter_mut().enumerate().rev() {
            slot.next = free;
            slot.prev = None;
            free = Some(index);
        }
        Ok(Self {
            epoch,
            serial: 0,
            limits,
            owners,
            packets,
            free,
            normal: 0,
            filtered: 0,
            packet_type: PhantomData,
        })
    }

    /// Total normal/group credits, including reservations.
    #[must_use = "use the actual normal/group occupancy"]
    pub const fn normal(&self) -> usize {
        self.normal
    }

    /// Independent filtered retry credits.
    #[must_use = "use the separate filtered occupancy"]
    pub const fn filtered(&self) -> usize {
        self.filtered
    }

    fn next_serial(&mut self) -> Result<NonZeroU64, Error> {
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        Ok(serial)
    }

    fn owner_index(&self, id: OwnerId) -> Result<usize, Error> {
        self.owners
            .as_ref()
            .get(id.index)
            .filter(|slot| slot.id == Some(id))
            .map(|_| id.index)
            .ok_or(Error::Stale)
    }

    fn index(&self, id: QueueId) -> Result<Index, Error> {
        let owner = self.owner_index(id.owner)?;
        let kind = self.owners.as_ref()[owner].kind.ok_or(Error::Stale)?;
        if matches!(kind, Kind::Group(_)) != matches!(id.class, Class::Group) {
            return Err(Error::State);
        }
        Ok(Index {
            owner,
            queue: id.class.index(),
        })
    }

    fn queue(&self, index: Index) -> &Queue {
        &self.owners.as_ref()[index.owner].queues[index.queue]
    }

    fn queue_mut(&mut self, index: Index) -> &mut Queue {
        &mut self.owners.as_mut()[index.owner].queues[index.queue]
    }

    fn queue_id(&self, index: Index) -> Result<QueueId, Error> {
        let owner = &self.owners.as_ref()[index.owner];
        Ok(QueueId {
            owner: owner.id.ok_or(Error::Stale)?,
            class: Class::from_index(index.queue, owner.kind.ok_or(Error::Stale)?),
        })
    }

    /// Register the original peer or group, with no per-peer packet allocation.
    ///
    /// # Errors
    /// Duplicate, exhausted identity, or no free registration slot.
    pub fn register(&mut self, kind: Kind) -> Result<OwnerId, Error> {
        if self
            .owners
            .as_ref()
            .iter()
            .any(|slot| slot.kind == Some(kind))
        {
            return Err(Error::Busy);
        }
        let index = self
            .owners
            .as_ref()
            .iter()
            .position(|slot| slot.id.is_none())
            .ok_or(Error::Buffer)?;
        let id = OwnerId {
            epoch: self.epoch,
            serial: self.next_serial()?,
            index,
        };
        // Registration is cold-path; join only producers of the same AP.
        let group_previous = match kind {
            Kind::Group(beacon) => self.owners.as_ref().iter().position(|slot| {
                matches!(slot.kind, Some(Kind::Group(other)) if other.link().interface() == beacon.link().interface())
                    && slot.group_next.is_none()
            }),
            Kind::Station(_) => None,
        };
        let owners = self.owners.as_mut();
        if let Some(previous) = group_previous {
            owners[previous].group_next = Some(index);
        }
        owners[index] = OwnerSlot {
            id: Some(id),
            kind: Some(kind),
            group_previous,
            ..OwnerSlot::default()
        };
        Ok(id)
    }

    /// Resolve an exact owner.
    ///
    /// # Errors
    /// Stale registration.
    pub fn kind(&self, owner: OwnerId) -> Result<Kind, Error> {
        self.owners.as_ref()[self.owner_index(owner)?]
            .kind
            .ok_or(Error::Stale)
    }

    /// Qualify a queue under its original owner.
    ///
    /// # Errors
    /// Stale registration or incompatible class.
    pub fn qualify(&self, owner: OwnerId, class: Class) -> Result<QueueId, Error> {
        let id = QueueId { owner, class };
        self.index(id)?;
        Ok(id)
    }

    /// Snapshot of queued and held owners.
    ///
    /// # Errors
    /// Stale or incompatible queue.
    pub fn counts(&self, id: QueueId) -> Result<Counts, Error> {
        Ok(self.queue(self.index(id)?).counts())
    }

    /// Close admission and new reservations without discarding owners.
    ///
    /// # Errors
    /// Stale registration.
    pub fn close(&mut self, id: OwnerId) -> Result<(), Error> {
        let index = self.owner_index(id)?;
        self.owners.as_mut()[index].closing = true;
        Ok(())
    }

    /// Whether all queues under an owner have drained.
    ///
    /// # Errors
    /// Stale registration.
    pub fn drained(&self, id: OwnerId) -> Result<bool, Error> {
        Ok(self.owners.as_ref()[self.owner_index(id)?]
            .queues
            .iter()
            .all(|q| q.counts().pending() == 0))
    }

    /// Retire the closed, drained registration after external producer fencing.
    ///
    /// # Errors
    /// Stale, open or still retaining an owner.
    pub fn retire(&mut self, id: OwnerId) -> Result<(), Error> {
        let index = self.owner_index(id)?;
        if !self.owners.as_ref()[index].closing || !self.drained(id)? {
            return Err(Error::Busy);
        }
        let owners = self.owners.as_mut();
        let previous = owners[index].group_previous;
        let next = owners[index].group_next;
        if let Some(previous) = previous {
            owners[previous].group_next = next;
        }
        if let Some(next) = next {
            owners[next].group_previous = previous;
        }
        owners[index] = OwnerSlot::default();
        Ok(())
    }

    /// Expire one queued station owner using the original filtered/normal
    /// per-AC head checks. Held owners never expire while in physical staging.
    /// Repeat until None and recalculate the station TIM under serialization.
    ///
    /// # Errors
    /// Stale or non-station registration.
    pub fn expire_next(
        &mut self,
        owner: OwnerId,
        now: u64,
        timeout: u64,
    ) -> Result<Option<Removed<P>>, Error> {
        let index = self.owner_index(owner)?;
        if !matches!(self.owners.as_ref()[index].kind, Some(Kind::Station(_))) {
            return Err(Error::State);
        }
        for ac in 0..4 {
            for queue in [ac + 4, ac] {
                let key = Index {
                    owner: index,
                    queue,
                };
                if self.queue(key).queued.first.is_some_and(|slot| {
                    expired(now, self.packets.as_ref()[slot].queued_at, timeout)
                }) {
                    return self.remove_head(key);
                }
            }
        }
        Ok(None)
    }
}
