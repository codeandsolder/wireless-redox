// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free AP power-save queue ownership.
//!
//! The caller provides queue storage and serialization. Driver/TXQ frames
//! remain with their original owners until the requested release is completed.

use super::{AccessCategories, BeaconClock, BeaconTicket, Error, lifecycle::Association};

/// A FIFO using caller-owned packet slots. No payload copies occur.
#[derive(Debug)]
pub struct Queue<'a, P> {
    slots: &'a mut [Option<P>],
    head: usize,
    len: usize,
    held: usize,
}

impl<'a, P> Queue<'a, P> {
    /// Bind empty caller-provided storage.
    ///
    /// # Errors
    /// Returns an error if any slot already owns a packet.
    pub fn new(slots: &'a mut [Option<P>]) -> Result<Self, Error> {
        if slots.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        Ok(Self {
            slots,
            head: 0,
            len: 0,
            held: 0,
        })
    }

    /// Number of buffered packets.
    #[must_use = "the returned length is not otherwise used"]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no buffered packets.
    #[must_use = "the returned predicate is not otherwise used"]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Transfer one packet to the FIFO, or return it if the FIFO is full.
    ///
    /// # Errors
    /// Returns the original packet when no slot is available.
    pub fn push(&mut self, packet: P) -> Result<(), P> {
        if self.len + self.held == self.slots.len() {
            return Err(packet);
        }
        let tail = (self.head + self.len) % self.slots.len();
        self.slots[tail] = Some(packet);
        self.len += 1;
        Ok(())
    }

    /// Transfer the oldest buffered packet to the caller.
    #[must_use = "the returned packet owner requires retirement"]
    pub const fn pop(&mut self) -> Option<P> {
        if self.len == 0 {
            return None;
        }
        let packet = self.slots[self.head].take();
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        packet
    }
    fn reserve_pop(&mut self) -> Option<P> {
        let packet = self.pop()?;
        self.held += 1;
        Some(packet)
    }

    fn restore(&mut self, packet: P) {
        self.head = (self.head + self.slots.len() - 1) % self.slots.len();
        self.slots[self.head] = Some(packet);
        self.len += 1;
        self.held -= 1;
    }

    const fn commit(&mut self) {
        self.held = 0;
    }

    const fn pending(&self) -> bool {
        self.len != 0 || self.held != 0
    }

    /// Enqueue with the reference drop-oldest policy, returning the displaced
    /// owner. Reserved capacity cannot be evicted.
    ///
    /// # Errors
    /// Returns the incoming packet if there is no evictable capacity.
    pub fn push_evict(&mut self, packet: P) -> Result<Option<P>, P> {
        if self.len + self.held < self.slots.len() {
            self.push(packet)?;
            return Ok(None);
        }
        let Some(old) = self.pop() else {
            return Err(packet);
        };
        self.push(packet)?;
        Ok(Some(old))
    }
}

/// A multicast owner and its `MoreData` header policy.
#[derive(Debug)]
pub struct GroupPacket<P> {
    /// Original packet owner.
    pub packet: P,
    /// Another buffered multicast packet remains.
    pub more_data: bool,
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
    published: bool,
}

/// An original packet reserved for one exact service period. Queue position
/// and identity remain private so cancellation cannot restore foreign owners.
#[derive(Debug)]
pub struct ServicePacket<P> {
    ticket: ServiceTicket,
    ordinal: usize,
    ac: Ac,
    kind: QueueKind,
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

    /// Transfer the packet to the accepted transport. The caller must commit
    /// the service reservation before consuming the batch.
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
pub struct Station<'a, P> {
    peer: Association,
    serial: u64,
    asleep: bool,
    delivery: AccessCategories,
    max_service: MaxService,
    normal: [Queue<'a, P>; 4],
    filtered: [Queue<'a, P>; 4],
    driver_tids: u16,
    txq_tids: u16,
    service: Option<ActiveService>,
    policy: StationPolicy,
}

impl<'a, P> Station<'a, P> {
    /// Construct a station with caller-owned queue storage.
    #[must_use = "the returned station is not otherwise used"]
    pub const fn new(
        peer: Association,
        policy: StationPolicy,
        delivery: AccessCategories,
        max_service: MaxService,
        normal: [Queue<'a, P>; 4],
        filtered: [Queue<'a, P>; 4],
    ) -> Self {
        Self {
            peer,
            serial: 0,
            asleep: false,
            delivery,
            max_service,
            normal,
            filtered,
            driver_tids: 0,
            txq_tids: 0,
            service: None,
            policy,
        }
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
    #[must_use = "the returned indication is not otherwise used"]
    pub fn tim_pending(&self) -> Option<bool> {
        if self.policy.tim == PowerSaveOwner::Firmware {
            return None;
        }
        Some(
            self.asleep
                && self
                    .host_mask()
                    .union(AccessCategories::from_tids(
                        self.driver_tids | self.txq_tids,
                    ))
                    .indicates(self.delivery),
        )
    }

    fn host_mask(&self) -> AccessCategories {
        let mut mask = 0;
        for ac in Ac::ORDER {
            let index = ac.index();
            if self.normal[index].pending() || self.filtered[index].pending() {
                mask |= 1 << index;
            }
        }
        AccessCategories(mask)
    }

    /// Buffer a packet while the station is sleeping, retaining filtered
    /// retries separately so they are delivered before new buffered frames.
    ///
    /// # Errors
    /// Returns the unchanged packet if awake or the selected queue is full.
    pub fn buffer(&mut self, ac: Ac, kind: QueueKind, packet: P) -> Result<(), P> {
        if !self.asleep || self.policy.service != PowerSaveOwner::Host {
            return Err(packet);
        }
        match kind {
            QueueKind::Buffered => self.normal[ac.index()].push(packet),
            QueueKind::Filtered => self.filtered[ac.index()].push(packet),
        }
    }

    /// Buffer normal traffic, returning the displaced oldest owner if full.
    ///
    /// # Errors
    /// Returns the incoming owner when admission is closed or no slot can be evicted.
    pub fn buffer_evict(&mut self, ac: Ac, packet: P) -> Result<Option<P>, P> {
        if !self.asleep || self.policy.service != PowerSaveOwner::Host {
            return Err(packet);
        }
        self.normal[ac.index()].push_evict(packet)
    }

    fn pop_ac(&mut self, ac: Ac) -> Option<P> {
        self.filtered[ac.index()]
            .pop()
            .or_else(|| self.normal[ac.index()].pop())
    }

    /// Drain one buffered owner after waking and retiring any active service.
    #[must_use = "the returned packet owner requires retirement"]
    pub fn wake_next(&mut self) -> Option<P> {
        if self.asleep || self.service.is_some() {
            return None;
        }
        Ac::ORDER.into_iter().find_map(|ac| self.pop_ac(ac))
    }

    /// Drain one host-buffered owner after station admission and service
    /// producers have been closed and synchronized by the caller.
    #[must_use = "the returned packet owner requires retirement"]
    pub fn retire_next(&mut self) -> Option<P> {
        Ac::ORDER.into_iter().find_map(|ac| self.pop_ac(ac))
    }

    /// Select and transfer a complete PS response batch. The caller must
    /// provide empty storage large enough for the negotiated service period
    /// (or all eligible host frames for unlimited service). External and
    /// host owners are never mixed in one service period.
    ///
    /// # Errors
    /// Returns an error for a stale/invalid trigger, active service, or
    /// insufficient batch storage. No packet is transferred on error.
    pub fn trigger(
        &mut self,
        trigger: Trigger,
        output: &mut [Option<ServicePacket<P>>],
    ) -> Result<Service, Error> {
        if self.policy.service != PowerSaveOwner::Host {
            return Err(Error::Offload);
        }
        if !self.asleep || self.service.is_some() {
            return Err(Error::State);
        }
        let (eligible, limit) = match trigger {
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
        };
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let ticket = ServiceTicket {
            peer: self.peer,
            serial,
        };
        let response = self.select(eligible, limit, trigger, ticket, output)?;
        self.serial = serial;
        let service = Service {
            ticket,
            trigger,
            response,
        };
        self.service = Some(ActiveService {
            service,
            published: false,
        });
        Ok(service)
    }

    fn select(
        &mut self,
        eligible: u8,
        limit: usize,
        trigger: Trigger,
        ticket: ServiceTicket,
        output: &mut [Option<ServicePacket<P>>],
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
            let queued = self.normal[ac.index()].len() + self.filtered[ac.index()].len();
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
            let more_data = self.host_mask().0 & eligible != 0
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
        let slots = output.get_mut(..host_count).ok_or(Error::Buffer)?;
        if slots.iter().any(Option::is_some) {
            return Err(Error::Buffer);
        }
        let mut ordinal = 0;
        for ac in Ac::ORDER {
            if eligible & (1 << ac.index()) == 0 {
                continue;
            }
            for kind in [QueueKind::Filtered, QueueKind::Buffered] {
                let queue = self.queue_mut(ac, kind);
                while ordinal < host_count {
                    let Some(packet) = queue.reserve_pop() else {
                        break;
                    };
                    slots[ordinal] = Some(ServicePacket {
                        ticket,
                        ordinal,
                        ac,
                        kind,
                        packet,
                    });
                    ordinal += 1;
                }
            }
        }
        let more_data = Ac::ORDER.into_iter().any(|ac| {
            eligible & (1 << ac.index()) != 0
                && (!self.normal[ac.index()].is_empty() || !self.filtered[ac.index()].is_empty())
        });
        Ok(Response::Host {
            count: host_count,
            more_data,
        })
    }

    const fn queue_mut(&mut self, ac: Ac, kind: QueueKind) -> &mut Queue<'a, P> {
        match kind {
            QueueKind::Buffered => &mut self.normal[ac.index()],
            QueueKind::Filtered => &mut self.filtered[ac.index()],
        }
    }

    fn reserved(&self, ticket: ServiceTicket) -> Result<Service, Error> {
        self.service
            .filter(|active| active.service.ticket == ticket && !active.published)
            .map(|active| active.service)
            .ok_or(Error::Stale)
    }

    /// Confirm accepted ownership of a complete service response.
    /// This releases reserved queue capacity; cancellation can no longer
    /// restore the original owners. The adapter retains the submitted batch.
    ///
    /// # Errors
    /// Returns an error for an unrelated or already published reservation.
    pub fn publish_service(&mut self, ticket: ServiceTicket) -> Result<(), Error> {
        self.reserved(ticket)?;
        for queue in self.normal.iter_mut().chain(self.filtered.iter_mut()) {
            queue.commit();
        }
        if let Some(active) = self.service.as_mut() {
            active.published = true;
        }
        Ok(())
    }

    /// Cancel an unpublished service, restoring every original packet in FIFO
    /// order, including ahead of traffic that arrived after reservation.
    ///
    /// # Errors
    /// Returns an error for a stale ticket or incomplete/reordered batch;
    /// neither the batch nor queue ownership changes on error.
    pub fn cancel_service(
        &mut self,
        ticket: ServiceTicket,
        batch: &mut [Option<ServicePacket<P>>],
    ) -> Result<(), Error> {
        let service = self.reserved(ticket)?;
        let count = match service.response {
            Response::Host { count, .. } => count,
            _ => 0,
        };
        let slots = batch.get_mut(..count).ok_or(Error::Buffer)?;
        if slots.iter().enumerate().any(|(ordinal, slot)| {
            slot.as_ref()
                .is_none_or(|frame| frame.ticket != ticket || frame.ordinal != ordinal)
        }) {
            return Err(Error::Stale);
        }
        for slot in slots.iter_mut().rev() {
            if let Some(frame) = slot.take() {
                self.queue_mut(frame.ac, frame.kind).restore(frame.packet);
            }
        }
        self.service = None;
        Ok(())
    }

    /// Retire an exact published service period after terminal TX status.
    ///
    /// # Errors
    /// Returns an error for unrelated or unpublished service evidence.
    pub fn finish_service(&mut self, ticket: ServiceTicket) -> Result<(), Error> {
        if !self
            .service
            .is_some_and(|active| active.service.ticket == ticket && active.published)
        {
            return Err(Error::Stale);
        }
        self.service = None;
        Ok(())
    }
}
/// Group-addressed queue bound to exactly one active beacon producer.
#[derive(Debug)]
pub struct GroupQueue<'a, P> {
    identity: super::BeaconIdentity,
    queue: Queue<'a, P>,
}

impl<'a, P> GroupQueue<'a, P> {
    /// Bind host-owned storage to a running link's group delivery contract.
    ///
    /// # Errors
    /// Returns an error if firmware owns group buffering or storage is nonempty.
    pub fn new(clock: &BeaconClock, storage: &'a mut [Option<P>]) -> Result<Self, Error> {
        if clock.group_owner() != super::GroupOwner::Host {
            return Err(Error::Offload);
        }
        if !clock.accepting {
            return Err(Error::State);
        }
        Ok(Self {
            identity: clock.identity(),
            queue: Queue::new(storage)?,
        })
    }

    /// Whether a group-addressed packet is waiting for an advertised DTIM.
    #[must_use = "the returned indication is not otherwise used"]
    pub const fn pending(&self) -> bool {
        !self.queue.is_empty()
    }

    /// Buffer one packet for this incarnation.
    ///
    /// # Errors
    /// Returns the original packet if admission is closed or storage is full.
    pub fn push(&mut self, clock: &BeaconClock, packet: P) -> Result<(), P> {
        if self.identity != clock.identity() || !clock.accepting {
            return Err(packet);
        }
        self.queue.push(packet)
    }

    /// Buffer with drop-oldest semantics, returning any displaced owner.
    ///
    /// # Errors
    /// Returns the incoming packet if admission is closed or capacity is zero.
    pub fn push_evict(&mut self, clock: &BeaconClock, packet: P) -> Result<Option<P>, P> {
        if self.identity != clock.identity() || !clock.accepting {
            return Err(packet);
        }
        self.queue.push_evict(packet)
    }

    /// Release a group-addressed packet only in its exact advertised DTIM
    /// window. Closing an empty window prevents stale receipts from opening
    /// future queues.
    #[must_use = "the returned packet owner requires retirement"]
    pub fn release(
        &mut self,
        clock: &mut BeaconClock,
        ticket: BeaconTicket,
    ) -> Option<GroupPacket<P>> {
        if self.identity != clock.identity() || !clock.group_allowed(ticket) {
            return None;
        }
        let packet = self.queue.pop();
        let more_data = !self.queue.is_empty();
        if !more_data {
            // Serialized ownership and group_allowed above guarantee this ticket.
            let _ = clock.finish_group(ticket);
        }
        packet.map(|packet| GroupPacket { packet, more_data })
    }

    /// Transfer one retained owner after admission and delivery are closed.
    #[must_use = "the returned packet owner requires retirement"]
    pub const fn retire_next(&mut self) -> Option<P> {
        self.queue.pop()
    }
}
