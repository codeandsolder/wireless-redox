// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free AP power-save queue ownership.
//!
//! The caller provides one radio-wide arena and serialization. Driver/TXQ frames
//! remain with their original owners until the requested release is completed.

use super::{
    AccessCategories, BeaconClock, BeaconIdentity, BeaconTicket, Error,
    buffer::{
        Class, Counts, Kind, OwnerId, OwnerSlot, PacketSlot, Pool, QueueId, Rejected, Removed,
        Reservation, Storage,
    },
    lifecycle::Association,
};

/// Exact group packet reservation scoped to the queue and advertised beacon.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GroupTicket {
    queue: OwnerId,
    beacon: BeaconTicket,
    serial: u64,
}

/// Original packet removed from the FIFO but retaining its reserved slot.
#[derive(Debug)]
#[must_use = "retain the original packet with its exact group ticket"]
pub struct GroupPacket<P> {
    packet: P,
    ticket: GroupTicket,
}

impl<P> GroupPacket<P> {
    /// Move the original packet and receipt into the staging owner.
    #[must_use = "retain both the packet and its exact group ticket"]
    pub fn into_parts(self) -> (P, GroupTicket) {
        (self.packet, self.ticket)
    }
}

/// Non-copyable terminal capability carried by one original physical owner.
#[derive(Debug)]
#[must_use = "commit and retire the original packet, or roll back before publication"]
pub struct GroupReceipt {
    ticket: GroupTicket,
}

impl GroupReceipt {
    /// Identify the same reservation at the physical producer boundary.
    #[must_use = "use the exact reservation identity"]
    pub const fn ticket(&self) -> GroupTicket {
        self.ticket
    }
}

#[derive(Clone, Copy, Debug)]
struct ActiveGroup {
    ticket: GroupTicket,
    armed: bool,
    reservation: Reservation,
}

/// WMM category in descending transmission priority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ac {
    /// Voice.
    Voice,
    /// Video.
    Video,
    /// Best effort.
    BestEffort,
    /// Background.
    Background,
}

impl Ac {
    const ORDER: [Self; 4] = [Self::Voice, Self::Video, Self::BestEffort, Self::Background];

    const fn index(self) -> usize {
        match self {
            Self::Voice => 0,
            Self::Video => 1,
            Self::BestEffort => 2,
            Self::Background => 3,
        }
    }

    const fn tids(self) -> u16 {
        match self {
            Self::Voice => 0xc0,
            Self::Video => 0x30,
            Self::BestEffort => 0x09,
            Self::Background => 0x06,
        }
    }

    const fn null_tid(self) -> u8 {
        match self {
            Self::Voice => 7,
            Self::Video => 5,
            Self::BestEffort => 3,
            Self::Background => 1,
        }
    }
}

/// Distinguish normal software-buffered packets and hardware-filtered retries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueKind {
    /// Packet buffered while a peer slept.
    Buffered,
    /// Previously attempted packet filtered by the hardware.
    Filtered,
}

/// Negotiated U-APSD maximum service period length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaxService {
    /// Unlimited negotiated period, bounded by the reference service cap (128).
    Unlimited,
    /// Two frames.
    Two,
    /// Four frames.
    Four,
    /// Six frames.
    Six,
}

impl MaxService {
    const fn limit(self) -> usize {
        match self {
            Self::Unlimited => 128,
            Self::Two => 2,
            Self::Four => 4,
            Self::Six => 6,
        }
    }
}

/// Source of one power-save response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trigger {
    /// Legacy PS-Poll, exactly one frame.
    Poll,
    /// A trigger-enabled `QoS` traffic category.
    Uapsd(Ac),
}

/// Unique service-period identity, scoped to the station incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceTicket {
    peer: Association,
    owner: OwnerId,
    serial: u64,
}

/// Selected response owner and header policy. The adapter must request
/// terminal TX status; a non-`QoS` final U-APSD frame needs a `QoS` Null EOSP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response {
    /// Host transferred frames into the caller's batch, in priority order.
    Host {
        /// Number of frames transferred.
        count: usize,
        /// Whether another buffered frame remains in eligible host queues.
        more_data: bool,
    },
    /// Firmware/TXQ must release its original owners, not host-buffered frames.
    External {
        /// Eligible TIDs; PS-Poll selects exactly one highest-priority TID.
        tids: u16,
        /// Maximum requested frames.
        limit: usize,
        /// Host-side `MoreData` requirement; external owner adds its own state.
        more_data: bool,
    },
    /// No frame available; send a Null response with terminal status.
    Null {
        /// TID for `QoS` Null (U-APSD) or response classification.
        tid: u8,
    },
}

/// Required terminal `QoS` Null after a definite partial U-APSD publication.
/// The adapter must request actual terminal status, or fence the producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TerminalNull {
    /// `QoS` TID for the trigger access category.
    pub tid: u8,
    /// Set `MoreData` when eligible host frames remain buffered.
    pub more_data: bool,
}

/// Service response with an exact terminal completion identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Service {
    /// Identity that must accompany terminal TX status.
    pub ticket: ServiceTicket,
    /// Poll or U-APSD response policy.
    pub trigger: Trigger,
    /// Selected frame ownership source.
    pub response: Response,
}

/// Independent owner of each station power-save responsibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerSaveOwner {
    /// Shared native MAC.
    Host,
    /// Firmware or hardware offload.
    Firmware,
}

/// Explicit responsibility split; hardware sleep events do not imply
/// autonomous service-period handling or autonomous TIM construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StationPolicy {
    /// Producer of station sleep transitions.
    pub sleep: PowerSaveOwner,
    /// Owner of buffering and service-period dispatch.
    pub service: PowerSaveOwner,
    /// Owner of station TIM indications.
    pub tim: PowerSaveOwner,
}

#[derive(Clone, Copy, Debug)]
struct ActiveService {
    service: Service,
    phase: ServicePhase,
    external: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServicePhase {
    Reserved,
    Armed,
    Committed,
}

/// An original packet reserved for one exact service period. Queue position
/// and identity remain private so cancellation cannot restore foreign owners.
#[derive(Debug)]
pub struct ServicePacket<P> {
    ticket: ServiceTicket,
    ordinal: usize,
    reservation: Reservation,
    packet: P,
}

impl<P> ServicePacket<P> {
    /// Inspect the original packet while preparing transmission.
    pub const fn packet(&self) -> &P {
        &self.packet
    }

    /// Access original packet metadata before publication.
    pub const fn packet_mut(&mut self) -> &mut P {
        &mut self.packet
    }

    /// Move the original owner through staging while retaining its private
    /// service metadata. Map it back on a definite publication failure.
    pub fn map<Q>(self, f: impl FnOnce(P) -> Q) -> ServicePacket<Q> {
        ServicePacket {
            ticket: self.ticket,
            ordinal: self.ordinal,
            reservation: self.reservation,
            packet: f(self.packet),
        }
    }

    /// Transfer the packet to the accepting transport. Keep the service
    /// transaction open until the accepted prefix is known and every
    /// definitely rejected suffix owner has been restored.
    pub fn into_packet(self) -> P {
        self.packet
    }
}

/// Header and completion policy for one host-owned response packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FramePolicy {
    /// Set More Data in the outgoing header.
    pub more_data: bool,
    /// Set EOSP in the `QoS` header.
    pub eosp: bool,
    /// Terminal action after the packet.
    pub completion: FrameCompletion,
}

/// How this packet participates in service-period completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameCompletion {
    /// Other packets in the batch follow.
    Continue,
    /// Request terminal status on this packet.
    Terminal,
    /// Append a terminal `QoS` Null after a non-QoS U-APSD packet.
    AppendQosNull,
}

impl Service {
    const fn host_count(self) -> usize {
        match self.response {
            Response::Host { count, .. } => count,
            _ => 0,
        }
    }

    /// Calculate the reference header policy for the selected packet.
    #[must_use = "the returned header policy must be applied"]
    pub const fn frame_policy(self, index: usize, qos: bool) -> Option<FramePolicy> {
        let Response::Host { count, more_data } = self.response else {
            return None;
        };
        if index >= count {
            return None;
        }
        let last = index + 1 == count;
        let uapsd = matches!(self.trigger, Trigger::Uapsd(_));
        let append_qos_null = last && uapsd && !qos;
        Some(FramePolicy {
            more_data: more_data || !last || append_qos_null,
            eosp: last && uapsd && qos,
            completion: if append_qos_null {
                FrameCompletion::AppendQosNull
            } else if last {
                FrameCompletion::Terminal
            } else {
                FrameCompletion::Continue
            },
        })
    }
}

const fn highest_tid(tids: u16) -> u16 {
    // TID 0 belongs to BE, above TIDs 1 and 2.
    if tids & 0xf8 != 0 {
        1 << (tids.ilog2())
    } else if tids & 1 != 0 {
        1
    } else if tids != 0 {
        1 << (tids.ilog2())
    } else {
        0
    }
}

/// Station power-save owner. Peer generations must not repeat within the
/// interface; external queue-presence updates belong to this exact peer.
#[derive(Debug)]
pub struct Station {
    peer: Association,
    serial: u64,
    asleep: bool,
    delivery: AccessCategories,
    max_service: MaxService,
    owner: OwnerId,
    driver_tids: u16,
    txq_tids: u16,
    service: Option<ActiveService>,
    policy: StationPolicy,
}

impl Station {
    /// Register a peer in the shared radio-wide packet arena.
    ///
    /// # Errors
    /// Duplicate peer, exhausted identity, or no available registration.
    pub fn new<P>(
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        peer: Association,
        policy: StationPolicy,
        delivery: AccessCategories,
        max_service: MaxService,
    ) -> Result<Self, Error> {
        let owner = pool.register(Kind::Station(peer))?;
        Ok(Self {
            peer,
            serial: 0,
            asleep: false,
            delivery,
            max_service,
            owner,
            driver_tids: 0,
            txq_tids: 0,
            service: None,
            policy,
        })
    }

    /// Exact arena registration for pressure victim and TIM routing.
    #[must_use = "qualify the original station registration"]
    pub const fn owner(&self) -> OwnerId {
        self.owner
    }

    /// Exact AP association served by this original arena registration.
    #[must_use = "route TIM and station events by exact association"]
    pub const fn association(&self) -> Association {
        self.peer
    }

    /// Actual last admitted sleep state, not inferred from queue occupancy.
    #[must_use = "use actual peer sleep evidence"]
    pub const fn asleep(&self) -> bool {
        self.asleep
    }

    /// Whether ordinary scheduler TX may be handed to the physical
    /// producer. Firmware-owned buffering accepts packets while asleep;
    /// a host-owned service period must retain its exclusive dispatch.
    #[must_use = "keep ordinary traffic outside an active host service period"]
    pub const fn ordinary_tx(&self) -> bool {
        matches!(self.policy.service, PowerSaveOwner::Firmware)
            || (!self.asleep && self.service.is_none())
    }

    /// Change the station sleep state. Existing packets remain owned; wake
    /// drainage is explicit and must wait for an outstanding service status.
    ///
    /// # Errors
    /// Returns an error for a stale association or wrong sleep-event producer.
    pub fn set_asleep(
        &mut self,
        peer: Association,
        source: PowerSaveOwner,
        asleep: bool,
    ) -> Result<(), Error> {
        if peer != self.peer {
            return Err(Error::Stale);
        }
        if source != self.policy.sleep {
            return Err(Error::Offload);
        }
        self.asleep = asleep;
        Ok(())
    }

    /// Set external queue presence for the exact station incarnation.
    ///
    /// # Errors
    /// Returns an error for a stale station identity.
    pub fn set_external(&mut self, peer: Association, driver: u16, txq: u16) -> Result<(), Error> {
        if self.peer != peer {
            return Err(Error::Stale);
        }
        self.driver_tids = driver & 0xff;
        self.txq_tids = txq & 0xff;
        Ok(())
    }

    /// Whether any frame should be advertised in the station's TIM bit.
    ///
    /// # Errors
    /// Stale or foreign radio arena registration.
    pub fn tim_pending<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<Option<bool>, Error> {
        if self.policy.tim == PowerSaveOwner::Firmware {
            return Ok(None);
        }
        let host = self.host_mask(pool, true)?;
        Ok(Some(
            self.asleep
                && host
                    .union(AccessCategories::from_tids(
                        self.driver_tids | self.txq_tids,
                    ))
                    .indicates(self.delivery),
        ))
    }

    fn queue<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ac: Ac,
        kind: QueueKind,
    ) -> Result<QueueId, Error> {
        let class = match kind {
            QueueKind::Buffered => Class::Normal(ac),
            QueueKind::Filtered => Class::Filtered(ac),
        };
        pool.qualify(self.owner, class)
    }

    fn counts<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ac: Ac,
    ) -> Result<Counts, Error> {
        let normal = pool.counts(self.queue(pool, ac, QueueKind::Buffered)?)?;
        let filtered = pool.counts(self.queue(pool, ac, QueueKind::Filtered)?)?;
        Ok(Counts {
            queued: normal.queued + filtered.queued,
            held: normal.held + filtered.held,
        })
    }

    fn host_mask<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        held: bool,
    ) -> Result<AccessCategories, Error> {
        let mut mask = 0;
        for ac in Ac::ORDER {
            let counts = self.counts(pool, ac)?;
            if counts.queued != 0 || (held && counts.held != 0) {
                mask |= 1 << ac.index();
            }
        }
        Ok(AccessCategories(mask))
    }

    /// Admit into the shared radio arena, returning all pressure victims
    /// for exact live TIM updates and disposal outside the caller's lock.
    ///
    /// # Errors
    /// Awake, offloaded, stale/closed registration or unavailable capacity.
    /// The original incoming packet is returned intact.
    pub fn buffer<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ac: Ac,
        kind: QueueKind,
        packet: P,
        queued_at: u64,
        removed: &mut [Option<Removed<P>>],
    ) -> Result<usize, Rejected<P>> {
        let queue = if !self.asleep || self.policy.service != PowerSaveOwner::Host {
            Err(Error::State)
        } else {
            self.queue(pool, ac, kind)
        };
        match queue {
            Ok(queue) => pool.admit(queue, packet, queued_at, removed),
            Err(reason) => Err(Rejected { reason, packet }),
        }
    }

    fn pop_next<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<Option<Removed<P>>, Error> {
        for ac in Ac::ORDER {
            for kind in [QueueKind::Filtered, QueueKind::Buffered] {
                if let Some(packet) = pool.pop(self.queue(pool, ac, kind)?)? {
                    return Ok(Some(packet));
                }
            }
        }
        Ok(None)
    }

    /// Drain one buffered owner after waking and retiring any active service.
    ///
    /// # Errors
    /// Stale registration or unresolved private reservation.
    pub fn wake_next<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<Option<Removed<P>>, Error> {
        if self.asleep || self.service.is_some() {
            return Ok(None);
        }
        self.pop_next(pool)
    }

    /// Whether all host buffers and service-period owners have retired.
    ///
    /// # Errors
    /// Stale registration.
    pub fn drained<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<bool, Error> {
        Ok(pool.drained(self.owner)? && self.service.is_none())
    }

    /// Close packet admission before joining service and station producers.
    ///
    /// # Errors
    /// Stale registration.
    pub fn close<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<(), Error> {
        pool.close(self.owner)
    }

    /// Drain one host-buffered owner after station admission and service
    /// producers have been closed and synchronized by the caller.
    ///
    /// # Errors
    /// Stale registration or unresolved private reservation.
    pub fn retire_next<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<Option<Removed<P>>, Error> {
        if self.service.is_some() {
            return Ok(None);
        }
        self.pop_next(pool)
    }

    /// Retire the closed registration after every service and owner drains.
    ///
    /// # Errors
    /// Stale, unclosed or still busy registration.
    pub fn retire<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<(), Error> {
        if self.service.is_some() {
            return Err(Error::Busy);
        }
        pool.retire(self.owner)
    }

    /// Expire one queued normal or filtered packet at its original timestamp.
    ///
    /// # Errors
    /// Stale registration.
    pub fn expire_next<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        now: u64,
        timeout: u64,
    ) -> Result<Option<Removed<P>>, Error> {
        pool.expire_next(self.owner, now, timeout)
    }

    /// Select and transfer a complete PS response batch. The caller must
    /// provide empty storage large enough for the negotiated service period
    /// (or all eligible host frames for unlimited service). External and
    /// host owners are never mixed in one service period.
    ///
    /// # Errors
    /// Returns an error for a stale/invalid trigger, active service, or
    /// insufficient batch storage. No packet is transferred on error.
    pub fn trigger<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        trigger: Trigger,
        output: &mut [Option<ServicePacket<P>>],
    ) -> Result<Service, Error> {
        if self.policy.service != PowerSaveOwner::Host {
            return Err(Error::Offload);
        }
        if !self.asleep || self.service.is_some() {
            return Err(Error::State);
        }
        pool.preflight_reservations(self.owner, 0)?;
        pool.validate_held(self.owner, 0)?;
        let (eligible, limit) = self.eligibility(trigger)?;
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let ticket = ServiceTicket {
            peer: self.peer,
            owner: self.owner,
            serial,
        };
        let response = self.select(pool, eligible, limit, trigger, ticket, output)?;
        self.serial = serial;
        let service = Service {
            ticket,
            trigger,
            response,
        };
        self.service = Some(ActiveService {
            service,
            phase: ServicePhase::Reserved,
            external: self.external_eligible(eligible),
        });
        Ok(service)
    }

    const fn eligibility(&self, trigger: Trigger) -> Result<(u8, usize), Error> {
        Ok(match trigger {
            Trigger::Poll => (
                if self.delivery.0 == 15 {
                    15
                } else {
                    !self.delivery.0 & 15
                },
                1,
            ),
            Trigger::Uapsd(ac) => {
                if self.delivery.0 & (1 << ac.index()) == 0 {
                    return Err(Error::AccessCategories);
                }
                (self.delivery.0, self.max_service.limit())
            }
        })
    }

    fn external_eligible(&self, eligible: u8) -> u16 {
        let tids = Ac::ORDER
            .iter()
            .filter(|ac| eligible & (1 << ac.index()) != 0)
            .fold(0, |mask, ac| mask | ac.tids());
        (self.driver_tids | self.txq_tids) & tids
    }

    fn choose<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        eligible: u8,
        limit: usize,
        trigger: Trigger,
    ) -> Result<Response, Error> {
        let external = self.driver_tids | self.txq_tids;
        let mut external_selected = 0;
        let mut host_count = 0_usize;
        let mut null_tid = None;
        for ac in Ac::ORDER {
            if eligible & (1 << ac.index()) == 0 {
                continue;
            }
            null_tid.get_or_insert_with(|| ac.null_tid());
            let queued = self.counts(pool, ac)?.queued;
            if host_count == 0 {
                external_selected |= external & ac.tids();
            }
            if external_selected == 0 {
                host_count += queued.min(limit - host_count);
            }
            if queued > 0 && (external_selected != 0 || host_count == limit) {
                break;
            }
        }
        if external_selected != 0 {
            let more_data = self.host_mask(pool, false)?.0 & eligible != 0
                || (trigger == Trigger::Poll && external_selected.count_ones() > 1);
            return Ok(Response::External {
                tids: if trigger == Trigger::Poll {
                    highest_tid(external_selected)
                } else {
                    external_selected
                },
                limit,
                more_data,
            });
        }
        if host_count == 0 {
            return Ok(Response::Null {
                tid: null_tid.ok_or(Error::State)?,
            });
        }
        Ok(Response::Host {
            count: host_count,
            more_data: false,
        })
    }

    fn select<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        eligible: u8,
        limit: usize,
        trigger: Trigger,
        ticket: ServiceTicket,
        output: &mut [Option<ServicePacket<P>>],
    ) -> Result<Response, Error> {
        let response = self.choose(pool, eligible, limit, trigger)?;
        let Response::Host {
            count: host_count, ..
        } = response
        else {
            return Ok(response);
        };
        let slots = output.get_mut(..host_count).ok_or(Error::Buffer)?;
        if slots.iter().any(Option::is_some) {
            return Err(Error::Buffer);
        }
        pool.preflight_reservations(self.owner, host_count)?;
        let mut ordinal = 0;
        for ac in Ac::ORDER {
            if eligible & (1 << ac.index()) == 0 {
                continue;
            }
            for kind in [QueueKind::Filtered, QueueKind::Buffered] {
                let queue = self.queue(pool, ac, kind)?;
                while ordinal < host_count {
                    let Some(reserved) = pool.reserve(queue)? else {
                        break;
                    };
                    let (packet, reservation) = reserved.into_parts();
                    slots[ordinal] = Some(ServicePacket {
                        ticket,
                        ordinal,
                        reservation,
                        packet,
                    });
                    ordinal += 1;
                }
            }
        }
        let more_data = self.host_mask(pool, false)?.0 & eligible != 0;
        Ok(Response::Host {
            count: host_count,
            more_data,
        })
    }

    fn service_in_phase(
        &self,
        ticket: ServiceTicket,
        phase: ServicePhase,
    ) -> Result<Service, Error> {
        self.service
            .filter(|active| active.service.ticket == ticket && active.phase == phase)
            .map(|active| active.service)
            .ok_or(Error::Stale)
    }

    /// Arm the complete response before the physical producer becomes visible.
    /// Host batches require preflight of every packet and any appended EOSP
    /// Null. Hold serialization through producer update and commit/rollback.
    ///
    /// # Errors
    /// Stale ticket, closed service or changed queue/header policy. A Busy
    /// result leaves the batch reserved for cancellation and reselection.
    pub fn arm_service<P>(
        &mut self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ticket: ServiceTicket,
    ) -> Result<(), Error> {
        let service = self.service_in_phase(ticket, ServicePhase::Reserved)?;
        if !self.asleep {
            return Err(Error::State);
        }
        pool.preflight_reservations(self.owner, 0)?;
        pool.validate_held(self.owner, service.host_count())?;
        let (eligible, limit) = self.eligibility(service.trigger)?;
        let current = match service.response {
            Response::Host { count, .. } => {
                if self
                    .service
                    .is_none_or(|active| active.external != self.external_eligible(eligible))
                {
                    return Err(Error::Busy);
                }
                Response::Host {
                    count,
                    more_data: self.host_mask(pool, false)?.0 & eligible != 0,
                }
            }
            _ => self.choose(pool, eligible, limit, service.trigger)?,
        };
        // Headers may already be staged. Never silently change the original
        // service policy; return every original owner on cancel and reselect.
        if current != service.response {
            return Err(Error::Busy);
        }
        if let Some(active) = self.service.as_mut() {
            active.phase = ServicePhase::Armed;
        }
        Ok(())
    }

    /// Undo arming only after proof that no part of the batch became visible.
    /// Held capacity and original packet metadata remain available for retry
    /// or cancellation. A partial/uncertain publication must instead retain
    /// the service and all uncertain owners until real terminal/fenced recovery.
    ///
    /// # Errors
    /// Stale ticket or service not armed.
    pub fn rollback_service(&mut self, ticket: ServiceTicket) -> Result<(), Error> {
        self.service_in_phase(ticket, ServicePhase::Armed)?;
        if let Some(active) = self.service.as_mut() {
            active.phase = ServicePhase::Reserved;
        }
        Ok(())
    }

    /// Commit acceptance of the complete service response.
    /// Release reserved queue capacity only after the actual producer update.
    /// The adapter owns every original packet and the terminal EOSP/Null.
    ///
    /// # Errors
    /// Stale ticket or service not armed.
    pub fn commit_service<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ticket: ServiceTicket,
    ) -> Result<(), Error> {
        let service = self.service_in_phase(ticket, ServicePhase::Armed)?;
        pool.validate_held(self.owner, service.host_count())?;
        self.commit_held(pool)
    }

    fn commit_held<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<(), Error> {
        pool.commit_owner(self.owner)?;
        if let Some(active) = self.service.as_mut() {
            active.phase = ServicePhase::Committed;
        }
        Ok(())
    }

    /// Recover from a definitely incomplete host U-APSD publication.
    /// The caller must prove that every suffix owner and the terminal
    /// frame were never visible, and return the full batch with exactly the
    /// accepted prefix slots empty. A full accepted data prefix is valid
    /// only when the required appended `QoS` Null was not accepted.
    /// Restore the suffix ahead of newer arrivals, retain the service
    /// identity and require a real terminal `QoS` Null.
    ///
    /// # Errors
    /// Stale, non-host/non-U-APSD service, invalid prefix or incomplete batch.
    /// Neither the batch nor queue ownership changes on error.
    pub fn commit_partial_service<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ticket: ServiceTicket,
        accepted: usize,
        batch: &mut [Option<ServicePacket<P>>],
    ) -> Result<TerminalNull, Error> {
        let service = self.service_in_phase(ticket, ServicePhase::Armed)?;
        let (Response::Host { count, .. }, Trigger::Uapsd(ac)) =
            (service.response, service.trigger)
        else {
            return Err(Error::State);
        };
        if accepted == 0 || accepted > count {
            return Err(Error::State);
        }
        pool.validate_held(self.owner, count)?;
        let slots = batch.get_mut(..count).ok_or(Error::Buffer)?;
        if slots.iter().enumerate().any(|(ordinal, slot)| {
            if ordinal < accepted {
                slot.is_some()
            } else {
                slot.as_ref()
                    .is_none_or(|frame| frame.ticket != ticket || frame.ordinal != ordinal)
            }
        }) {
            return Err(Error::Stale);
        }
        Self::restore_batch(pool, &mut slots[accepted..])?;
        self.commit_held(pool)?;
        Ok(TerminalNull {
            tid: ac.null_tid(),
            more_data: self.host_mask(pool, true)?.0 & self.delivery.0 != 0,
        })
    }

    /// Cancel an unpublished service, restoring every original packet in FIFO
    /// order, including ahead of traffic that arrived after reservation.
    ///
    /// # Errors
    /// Returns an error for a stale ticket or incomplete/reordered batch;
    /// neither the batch nor queue ownership changes on error.
    pub fn cancel_service<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ticket: ServiceTicket,
        batch: &mut [Option<ServicePacket<P>>],
    ) -> Result<(), Error> {
        let service = self.service_in_phase(ticket, ServicePhase::Reserved)?;
        let count = service.host_count();
        pool.validate_held(self.owner, count)?;
        let slots = batch.get_mut(..count).ok_or(Error::Buffer)?;
        if slots.iter().enumerate().any(|(ordinal, slot)| {
            slot.as_ref()
                .is_none_or(|frame| frame.ticket != ticket || frame.ordinal != ordinal)
        }) {
            return Err(Error::Stale);
        }
        Self::restore_batch(pool, slots)?;
        self.service = None;
        Ok(())
    }

    fn restore_batch<P>(
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        slots: &mut [Option<ServicePacket<P>>],
    ) -> Result<(), Error> {
        for frame in slots.iter().flatten() {
            pool.validate_reservation(frame.reservation)?;
        }
        for slot in slots.iter_mut().rev() {
            if let Some(frame) = slot.take() {
                let ServicePacket {
                    ticket,
                    ordinal,
                    reservation,
                    packet,
                } = frame;
                if let Err(rejected) = pool.restore(reservation, packet) {
                    *slot = Some(ServicePacket {
                        ticket,
                        ordinal,
                        reservation,
                        packet: rejected.packet,
                    });
                    return Err(rejected.reason);
                }
            }
        }
        Ok(())
    }

    /// Retire an exact committed service period after actual terminal TX
    /// status (including the required Null after partial publication), or
    /// external proof that all physical producers are fenced.
    ///
    /// # Errors
    /// Returns an error for unrelated or unpublished service evidence.
    pub fn finish_service(&mut self, ticket: ServiceTicket) -> Result<(), Error> {
        self.service_in_phase(ticket, ServicePhase::Committed)?;
        self.service = None;
        Ok(())
    }
}
/// Group-addressed queue bound to exactly one active beacon producer.
#[derive(Debug)]
pub struct GroupQueue {
    identity: BeaconIdentity,
    owner: OwnerId,
    serial: u64,
    queue: QueueId,
    active: Option<ActiveGroup>,
    outstanding: usize,
}

impl GroupQueue {
    /// Register one host group producer in the shared radio arena.
    ///
    /// # Errors
    /// Offloaded/closed beacon, duplicate registration or exhausted storage.
    pub fn new<P>(
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        clock: &BeaconClock,
    ) -> Result<Self, Error> {
        if clock.group_owner() != super::GroupOwner::Host {
            return Err(Error::Offload);
        }
        if !clock.accepting {
            return Err(Error::State);
        }
        let identity = clock.identity();
        let owner = pool.register(Kind::Group(identity))?;
        let queue = pool.qualify(owner, Class::Group)?;
        Ok(Self {
            identity,
            owner,
            serial: 0,
            queue,
            active: None,
            outstanding: 0,
        })
    }

    /// Exact radio arena registration.
    #[must_use = "route pressure and teardown by original registration"]
    pub const fn owner(&self) -> OwnerId {
        self.owner
    }

    /// Whether a group-addressed packet is waiting for an advertised DTIM.
    ///
    /// # Errors
    /// Stale registration.
    pub fn pending<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<bool, Error> {
        Ok(pool.counts(self.queue)?.pending() != 0)
    }

    /// Whether every queued, reserved and physical packet owner has retired.
    ///
    /// # Errors
    /// Stale registration.
    pub fn drained<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<bool, Error> {
        Ok(!self.pending(pool)? && self.active.is_none() && self.outstanding == 0)
    }

    /// Admit one group packet, retaining original pressure victims.
    ///
    /// # Errors
    /// Stale/closed beacon or arena capacity; returns original incoming owner.
    pub fn push<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        clock: &BeaconClock,
        packet: P,
        queued_at: u64,
        removed: &mut [Option<Removed<P>>],
    ) -> Result<usize, Rejected<P>> {
        if self.identity != clock.identity() || !clock.accepting {
            return Err(Rejected {
                reason: Error::Stale,
                packet,
            });
        }
        pool.admit(self.queue, packet, queued_at, removed)
    }

    /// Close group admission before joining physical producers.
    ///
    /// # Errors
    /// Stale registration.
    pub fn close<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<(), Error> {
        pool.close(self.owner)
    }

    /// Retire the closed group after all physical and buffered owners drain.
    ///
    /// # Errors
    /// Stale, open or still busy registration.
    pub fn retire<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<(), Error> {
        if !self.drained(pool)? {
            return Err(Error::Busy);
        }
        pool.retire(self.owner)
    }

    /// Reserve one packet in its exact advertised DTIM window.
    /// A reservation retains capacity and does not close the delivery window.
    ///
    /// # Errors
    /// Stale window, outstanding reservation, or identity exhaustion.
    pub fn reserve<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        clock: &mut BeaconClock,
        beacon: BeaconTicket,
    ) -> Result<Option<GroupPacket<P>>, Error> {
        if self.identity != clock.identity() || !clock.group_allowed(beacon) {
            return Err(Error::Stale);
        }
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        pool.preflight_reservations(self.owner, 0)?;
        pool.validate_held(self.owner, 0)?;
        if pool.counts(self.queue)?.queued == 0 {
            clock.finish_group(beacon)?;
            return Ok(None);
        }
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let (packet, reservation) = pool.reserve(self.queue)?.ok_or(Error::State)?.into_parts();
        self.serial = serial;
        let ticket = GroupTicket {
            queue: self.owner,
            beacon,
            serial,
        };
        self.active = Some(ActiveGroup {
            ticket,
            armed: false,
            reservation,
        });
        Ok(Some(GroupPacket { packet, ticket }))
    }

    fn check(&self, ticket: GroupTicket, armed: bool) -> Result<Reservation, Error> {
        let active = self
            .active
            .filter(|active| active.ticket == ticket)
            .ok_or(Error::Stale)?;
        if active.armed != armed {
            return Err(Error::Busy);
        }
        Ok(active.reservation)
    }

    /// Validate the still-live window and final `MoreData` bit.
    ///
    /// # Errors
    /// Stale reservation/window or already armed.
    pub fn validate_publication<P>(
        &self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        clock: &BeaconClock,
        ticket: GroupTicket,
    ) -> Result<bool, Error> {
        pool.validate_reservation(self.check(ticket, false)?)?;
        pool.preflight_reservations(self.owner, 0)?;
        if self.identity != clock.identity() || !clock.group_allowed(ticket.beacon) {
            return Err(Error::Stale);
        }
        Ok(pool.counts(self.queue)?.queued != 0)
    }

    /// Arm a group packet before producer visibility, returning its exact
    /// terminal owner and current `MoreData` policy. Apply the header and
    /// commit or rollback while serialized against new arrivals and beacons.
    ///
    /// # Errors
    /// Stale window, active phase mismatch or counter exhaustion.
    pub fn arm<P>(
        &mut self,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        clock: &BeaconClock,
        ticket: GroupTicket,
    ) -> Result<(GroupReceipt, bool), Error> {
        let more = self.validate_publication(pool, clock, ticket)?;
        self.outstanding = self.outstanding.checked_add(1).ok_or(Error::Exhausted)?;
        if let Some(active) = self.active.as_mut() {
            active.armed = true;
        }
        Ok((GroupReceipt { ticket }, more))
    }

    /// Confirm accepted (or possibly visible) publication, freeing the
    /// reserved slot. A replaced DTIM is never reopened or closed here.
    /// The original physical owner retains the non-copyable terminal receipt.
    ///
    /// # Errors
    /// Stale or unarmed reservation.
    pub fn commit<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        clock: &mut BeaconClock,
        ticket: GroupTicket,
    ) -> Result<(), Error> {
        pool.commit(self.check(ticket, true)?)?;
        self.active = None;
        if pool.counts(self.queue)?.queued == 0 && clock.group_allowed(ticket.beacon) {
            clock.finish_group(ticket.beacon)?;
        }
        Ok(())
    }

    /// Cancel a private reservation, restoring FIFO even after the advertised
    /// window is replaced. The restored owner awaits the next valid DTIM.
    ///
    /// # Errors
    /// Returns the unchanged packet on foreign or armed reservation.
    pub fn cancel<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ticket: GroupTicket,
        packet: P,
    ) -> Result<(), (Error, P)> {
        let reservation = match self.check(ticket, false) {
            Ok(reservation) => reservation,
            Err(reason) => return Err((reason, packet)),
        };
        pool.restore(reservation, packet)
            .map_err(|r| (r.reason, r.packet))?;
        self.active = None;
        Ok(())
    }

    /// Restore a definitely never-visible physical owner after the adapter
    /// joins all producer work. Ambiguous publication must instead commit and
    /// retain the receipt until terminal evidence or a proven device fence.
    ///
    /// # Errors
    /// Returns the unchanged receipt and packet on stale or unarmed input.
    pub fn rollback_unpublished<P>(
        &mut self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        receipt: GroupReceipt,
        packet: P,
    ) -> Result<(), (Error, GroupReceipt, P)> {
        let reservation = match self.check(receipt.ticket, true) {
            Ok(reservation) => reservation,
            Err(reason) => return Err((reason, receipt, packet)),
        };
        if let Err(rejected) = pool.restore(reservation, packet) {
            return Err((rejected.reason, receipt, rejected.packet));
        }
        self.outstanding -= 1;
        self.active = None;
        Ok(())
    }

    /// Retire the exact original physical owner once, after terminal evidence.
    /// The non-copyable receipt travels with the original packet, not a segment.
    ///
    /// # Errors
    /// Returns the receipt on wrong queue or uncommitted reservation.
    pub fn complete(&mut self, receipt: GroupReceipt) -> Result<(), (Error, GroupReceipt)> {
        if receipt.ticket.queue != self.owner || receipt.ticket.beacon.incarnation != self.identity
        {
            return Err((Error::Stale, receipt));
        }
        if self
            .active
            .is_some_and(|active| active.ticket == receipt.ticket)
        {
            return Err((Error::Busy, receipt));
        }
        if self.outstanding == 0 {
            return Err((Error::Stale, receipt));
        }
        self.outstanding -= 1;
        Ok(())
    }

    /// Drain one retained software owner after external admission closure.
    /// Join the outstanding reservation before draining its FIFO successors.
    ///
    /// # Errors
    /// Stale registration or unresolved private reservation.
    pub fn retire_next<P>(
        &self,
        pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<Option<Removed<P>>, Error> {
        if self.active.is_some() {
            return Ok(None);
        }
        pool.pop(self.queue)
    }
}
