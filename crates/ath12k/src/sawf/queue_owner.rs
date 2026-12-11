// SPDX-License-Identifier: GPL-2.0-only
//! Peer-wide default queue programming and ordered report ownership.
//!
//! The stock map/unmap command has no independent TID selector. Retain the
//! entire observed map, and never turn a missing report into an unmapped TID.

use core::{num::NonZeroU64, ops::DerefMut};
use wireless_mac80211::service_policy::{
    self, Authority, Operation, OperationKind, Phase, Slot, Ticket as PolicyTicket,
};

use super::{Binding, ClassId, Mapping, Qualification, Report, class_owner};
use crate::{
    peer::Registry,
    platform_lifecycle::{DevicesDrained, Inventory},
    transport::{BootIdentity, ControlTicket},
};

/// Qualified report delivery semantics for the exact loaded image.
/// No default assumption about unsequenced firmware responses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    /// Original independent queue feature and units qualification.
    pub qualification: Qualification,
    /// Map/unmap and report execute in order; one complete response per
    /// request, no unsolicited or delayed duplicate report after completion.
    pub ordered_report: bool,
    /// Independently verified mutation isolation between distinct classes.
    /// Without it, a peer may retain only one firmware class.
    pub class_local_mutation: bool,
}

/// Rejected queue operation or response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wire projection or peer registry error.
    Projection(super::Error),
    /// Original shared operation is stale.
    Policy(service_policy::Error),
    /// Original global class dependency rejected.
    Class(class_owner::Error),
    /// Foreign or retired association, boot, query or owner.
    Identity,
    /// A peer-wide operation or incompatible class is outstanding.
    Busy,
    /// Firmware state is not known to be safe to reuse.
    Uncertain,
    /// No available caller storage or serial space.
    Full,
    /// No qualified ordered report protocol.
    Unsupported,
    /// Admission closed.
    Closed,
}

impl From<super::Error> for Error {
    fn from(error: super::Error) -> Self {
        Self::Projection(error)
    }
}

/// One original peer-wide command, retained through actual publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    owner: NonZeroU64,
    boot: BootIdentity,
    serial: NonZeroU64,
    slot: usize,
}

impl Ticket {
    /// Original physical producer.
    #[must_use = "use the original boot transport"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }
}

/// Original typed observation stamped at receive, not deferred dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    stamp: ControlTicket,
    report: Report,
}

impl Observation {
    pub(crate) const fn new(stamp: ControlTicket, report: Report) -> Self {
        Self { stamp, report }
    }

    /// Raw normalized report; does not establish a matching transaction.
    #[must_use = "correlate with the retained query"]
    pub const fn report(self) -> Report {
        self.report
    }
}

/// Actual state of the peer-wide programming operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No retained mapping owner.
    Absent,
    /// A baseline query is required before a mutation.
    Baseline,
    /// A map or unmap must be published.
    Change,
    /// A post-mutation query is required.
    Query,
    /// Exact command retained, not yet published.
    Prepared,
    /// Original query published; wait for its full report.
    Awaiting,
    /// Definitive observed mapping, not shared admission.
    Observed,
    /// Uncertain state; no reuse until original producer fence.
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Baseline,
    Map,
    Unmap,
    VerifyMap,
    VerifyUnmap,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Ready(Step),
    Prepared(Step, Ticket),
    Awaiting(Step, u64),
    Observed,
    Uncertain,
}

/// Retain all original class consumers and the complete peer map.
/// The active operation identifies the class currently being changed.
#[derive(Debug)]
struct Peer {
    binding: Binding,
    revision: u64,
    class: ClassId,
    consumers: [Option<class_owner::Consumer>; 8],
    active_tid: usize,
    operation: Operation,
    stage: Stage,
    mappings: Option<[Mapping; 8]>,
    observed: u64,
    inflight: [u32; 8],
}

impl Peer {
    fn current(&self, registry: &Registry<'_>) -> Result<(), Error> {
        let route = self.binding.route;
        if registry.live_link(route.link).map_err(super::Error::from)? != route
            || registry
                .tx_revision(route.link)
                .map_err(super::Error::from)?
                != self.revision
            || !registry
                .associated(route.link)
                .map_err(super::Error::from)?
        {
            return Err(Error::Identity);
        }
        Ok(())
    }

    const fn state(&self) -> State {
        match self.stage {
            Stage::Ready(Step::Baseline) => State::Baseline,
            Stage::Ready(Step::Map | Step::Unmap) => State::Change,
            Stage::Ready(Step::VerifyMap | Step::VerifyUnmap) => State::Query,
            Stage::Prepared(..) => State::Prepared,
            Stage::Awaiting(..) => State::Awaiting,
            Stage::Observed => State::Observed,
            Stage::Uncertain => State::Uncertain,
        }
    }
}

/// Evidence for the observed default queue of an active shared contract.
/// It is not a dynamic MSDUQ assignment or a packet publication receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DefaultTx {
    owner: NonZeroU64,
    slot: usize,
    consumer: class_owner::Consumer,
    observed: u64,
    tid: wireless_ieee80211::qos::Tid,
}

impl DefaultTx {
    /// Original classified TID; stock default queues use this TID directly.
    #[must_use = "preserve the actual packet classification"]
    pub const fn tid(self) -> wireless_ieee80211::qos::Tid {
        self.tid
    }

    /// The observed firmware class, not an explicit dynamic queue override.
    #[must_use = "retain the original class identity"]
    pub const fn class(self) -> ClassId {
        self.consumer.class()
    }
}

/// One original skb or whole TSO aggregate, committed at TCL publication.
/// Not clonable: the existing upper packet owner retains it until terminal
/// retirement or the original physical fence.
#[derive(Debug)]
#[must_use = "retain until the original packet owner retires"]
pub struct PacketReceipt<T> {
    pub(crate) selection: T,
}

/// Exclusive preflight of a packet publication under peer and policy
/// serialization. Dropping it after a failed descriptor write is a no-op.
#[must_use = "commit only from the successful descriptor publication callback"]
#[derive(Debug)]
pub struct PacketPublication<'a, T> {
    count: &'a mut u32,
    next: u32,
    selection: T,
}

impl<'a, T: Copy> PacketPublication<'a, T> {
    pub(crate) fn reserve(count: &'a mut u32, selection: T) -> Result<Self, Error> {
        let next = count.checked_add(1).ok_or(Error::Full)?;
        Ok(Self {
            count,
            next,
            selection,
        })
    }

    /// Commit exactly once for the original skb/aggregate.
    pub const fn commit(self) -> PacketReceipt<T> {
        *self.count = self.next;
        PacketReceipt {
            selection: self.selection,
        }
    }
}

/// A rejected retirement returns the original unique receipt.
#[derive(Debug)]
pub struct PacketRetirementError<T> {
    /// Reason for rejection.
    pub reason: Error,
    /// Original still-owned packet receipt.
    pub receipt: PacketReceipt<T>,
}

/// Receipt for one original default-queue packet.
pub type TxReceipt = PacketReceipt<DefaultTx>;
/// Publication guard for one original default-queue packet.
pub type TxPublication<'a> = PacketPublication<'a, DefaultTx>;
/// Rejected default-queue packet retirement.
pub type TxRetirementError = PacketRetirementError<DefaultTx>;

/// Bounded caller-allocated peer-wide queue storage.
#[derive(Debug, Default)]
pub struct PeerSlot(Option<Peer>);

/// One owner of the default queue protocol per qualified physical boot.
/// All operations serialize with the group peer registry and shared policy.
#[derive(Debug)]
pub struct Table<S> {
    identity: NonZeroU64,
    profile: Profile,
    inventory: Inventory,
    slots: S,
    serial: u64,
    closed: bool,
}

pub(crate) struct Publication<'a> {
    peer: &'a mut Peer,
    step: Step,
}

impl Publication<'_> {
    pub(crate) const fn commit(self, through: u64) {
        self.peer.stage = match self.step {
            Step::Map => Stage::Ready(Step::VerifyMap),
            Step::Unmap => Stage::Ready(Step::VerifyUnmap),
            query => Stage::Awaiting(query, through),
        };
    }

    pub(crate) const fn cancel(self) {
        self.peer.stage = Stage::Ready(self.step);
    }
}

impl<S: DerefMut<Target = [PeerSlot]>> Table<S> {
    /// Create a boot-owned table only after report ordering is qualified.
    ///
    /// # Errors
    /// Unsupported profile, foreign inventory or nonempty storage.
    pub fn new(
        identity: NonZeroU64,
        profile: Profile,
        inventory: Inventory,
        slots: S,
    ) -> Result<Self, Error> {
        if !profile.qualification.queues || !profile.ordered_report {
            return Err(Error::Unsupported);
        }
        if !inventory.contains(profile.qualification.boot)
            || slots.iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Identity);
        }
        Ok(Self {
            identity,
            profile,
            inventory,
            slots,
            serial: 0,
            closed: false,
        })
    }

    /// Original firmware producer.
    #[must_use = "preserve the original transport"]
    pub const fn boot(&self) -> BootIdentity {
        self.profile.qualification.boot
    }

    const fn active(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    fn index(&self, binding: Binding) -> Option<usize> {
        self.slots.iter().position(|slot| {
            slot.0.as_ref().is_some_and(|p| {
                p.binding.route.boot == binding.route.boot
                    && (p.binding.route.link == binding.route.link
                        || p.binding.route.peer.peer == binding.route.peer.peer)
            })
        })
    }

    fn entry<A: DerefMut<Target = [Slot]>>(
        &self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        binding: Binding,
        operation: Operation,
    ) -> Result<(ClassId, usize), Error> {
        let entry = authority.operation_view(operation).map_err(Error::Policy)?;
        let class = binding.check(self.profile.qualification, registry, entry)?;
        Ok((class, usize::from(entry.flow.tid.get())))
    }

    /// Join the original class and peer mapping to a real shared attempt.
    /// Distinct classes may coexist only with qualified class-local mutation.
    /// The class dependency is retained until actual terminal map retirement.
    ///
    /// # Errors
    /// Foreign or stale shared/class owner, busy peer or conflicting mapping.
    pub fn begin<A, C, U>(
        &mut self,
        authority: &Authority<A>,
        classes: &mut class_owner::Table<C, U>,
        registry: &mut Registry<'_>,
        binding: Binding,
        operation: Operation,
        consumer: class_owner::Consumer,
    ) -> Result<State, Error>
    where
        A: DerefMut<Target = [Slot]>,
        C: DerefMut<Target = [class_owner::ClassSlot]>,
        U: DerefMut<Target = [class_owner::ConsumerSlot]>,
    {
        self.active()?;
        let (class, tid) = self.entry(authority, registry, binding, operation)?;
        let policy = operation.ticket();
        if classes.boot() != self.boot() || consumer.policy() != policy || consumer.class() != class
        {
            return Err(Error::Identity);
        }
        if let Some(index) = self.index(binding) {
            let peer = self.slots[index].0.as_mut().ok_or(Error::Identity)?;
            peer.current(registry)?;
            if peer.binding != binding || peer.stage != Stage::Observed {
                return Err(Error::Busy);
            }
            match operation.kind() {
                OperationKind::Install => {
                    let before = peer.mappings.ok_or(Error::Identity)?;
                    if peer.consumers[tid].is_some() {
                        return Err(Error::Busy);
                    }
                    let already = before[tid] == Mapping::Mapped(class);
                    if !already
                        && (before[tid] != Mapping::Unmapped
                            || peer.consumers.iter().flatten().any(|c| c.class() == class)
                            || !self.profile.class_local_mutation)
                    {
                        return Err(Error::Busy);
                    }
                    let hold = classes
                        .retain_queue(consumer, binding)
                        .map_err(Error::Class)?;
                    peer.consumers[tid] = Some(consumer);
                    if !already {
                        peer.class = class;
                        peer.active_tid = tid;
                        peer.operation = operation;
                        peer.stage = Stage::Ready(Step::Map);
                    }
                    hold.commit();
                }
                OperationKind::Remove => {
                    if peer.inflight[tid] != 0 {
                        return Err(Error::Busy);
                    }
                    if peer.consumers[tid] != Some(consumer) {
                        return Err(Error::Identity);
                    }
                    if peer
                        .consumers
                        .iter()
                        .flatten()
                        .filter(|c| c.class() == class)
                        .count()
                        > 1
                    {
                        let release = classes.release_queue(consumer).map_err(Error::Class)?;
                        peer.consumers[tid] = None;
                        release.commit();
                    } else {
                        peer.class = class;
                        peer.active_tid = tid;
                        peer.operation = operation;
                        peer.stage = Stage::Ready(Step::Unmap);
                    }
                }
            }
            return Ok(peer.state());
        }
        self.begin_peer(classes, registry, binding, operation, consumer, tid)
    }

    // Keep creation of the large eight-consumer record out of the existing
    // peer mutation path, including when monomorphized into the kernel.
    #[inline(never)]
    fn begin_peer<C, U>(
        &mut self,
        classes: &mut class_owner::Table<C, U>,
        registry: &mut Registry<'_>,
        binding: Binding,
        operation: Operation,
        consumer: class_owner::Consumer,
        tid: usize,
    ) -> Result<State, Error>
    where
        C: DerefMut<Target = [class_owner::ClassSlot]>,
        U: DerefMut<Target = [class_owner::ConsumerSlot]>,
    {
        let class = consumer.class();
        if operation.kind() != OperationKind::Install {
            return Err(Error::Identity);
        }
        let index = self
            .slots
            .iter()
            .position(|slot| slot.0.is_none())
            .ok_or(Error::Full)?;
        let revision = registry
            .tx_revision(binding.route.link)
            .map_err(super::Error::from)?;
        let hold = classes
            .retain_queue(consumer, binding)
            .map_err(Error::Class)?;
        registry
            .retain_sawf_queues(binding.route, revision, super::QueueKind::Default)
            .map_err(super::Error::from)?;
        let mut consumers = [None; 8];
        consumers[tid] = Some(consumer);
        self.slots[index].0 = Some(Peer {
            binding,
            revision,
            class,
            consumers,
            active_tid: tid,
            operation,
            stage: Stage::Ready(Step::Baseline),
            mappings: None,
            observed: 0,
            inflight: [0; 8],
        });
        hold.commit();
        Ok(State::Baseline)
    }

    /// Inspect actual retained queue state for this original association.
    #[must_use = "do not infer shared admission from a queue observation"]
    pub fn state(&self, binding: Binding) -> State {
        self.index(binding)
            .and_then(|i| self.slots[i].0.as_ref())
            .filter(|p| p.binding == binding)
            .map_or(State::Absent, Peer::state)
    }

    /// Prepare one command for the original pending operation. Query all
    /// eight TIDs, as in stock host map/unmap, rather than fabricating a
    /// TID-selective mutation. No output is changed on failure.
    ///
    /// # Errors
    /// Stale attempt, foreign peer, busy lane or insufficient extent.
    pub fn prepare<A: DerefMut<Target = [Slot]>>(
        &mut self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        binding: Binding,
        limit: usize,
        out: &mut [u8],
    ) -> Result<(Ticket, usize), Error> {
        self.active()?;
        let index = self.index(binding).ok_or(Error::Identity)?;
        let peer = self.slots[index].0.as_mut().ok_or(Error::Identity)?;
        peer.current(registry)?;
        if peer.binding != binding {
            return Err(Error::Identity);
        }
        let Stage::Ready(step) = peer.stage else {
            return Err(Error::Busy);
        };
        let entry = authority
            .operation_view(peer.operation)
            .map_err(Error::Policy)?;
        let command = match step {
            Step::Map => super::QueueCommand::Map,
            Step::Unmap => super::QueueCommand::Unmap,
            _ => super::QueueCommand::Report(u8::MAX),
        };
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Full)?;
        let bytes = super::queue_command(
            self.profile.qualification,
            registry,
            binding,
            entry,
            command,
            limit,
            out,
        )?;
        let ticket = Ticket {
            owner: self.identity,
            boot: self.profile.qualification.boot,
            serial,
            slot: index,
        };
        peer.stage = Stage::Prepared(step, ticket);
        self.serial = serial.get();
        Ok((ticket, bytes))
    }

    fn exact(&mut self, ticket: Ticket) -> Result<(&mut Peer, Step), Error> {
        if ticket.owner != self.identity || ticket.boot != self.boot() {
            return Err(Error::Identity);
        }
        let peer = self
            .slots
            .get_mut(ticket.slot)
            .and_then(|slot| slot.0.as_mut())
            .ok_or(Error::Identity)?;
        let Stage::Prepared(step, actual) = peer.stage else {
            return Err(Error::Identity);
        };
        if actual != ticket {
            return Err(Error::Identity);
        }
        Ok((peer, step))
    }

    pub(crate) fn target(&mut self, ticket: Ticket) -> Result<crate::transport::VifTarget, Error> {
        Ok(self.exact(ticket)?.0.binding.route.spec.vif)
    }

    pub(crate) fn authorize<A: DerefMut<Target = [Slot]>>(
        &mut self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        ticket: Ticket,
    ) -> Result<Publication<'_>, Error> {
        self.active()?;
        let (peer, step) = self.exact(ticket)?;
        peer.current(registry)?;
        authority
            .operation_view(peer.operation)
            .map_err(Error::Policy)?;
        Ok(Publication { peer, step })
    }

    pub(crate) fn cancellation(&mut self, ticket: Ticket) -> Result<Publication<'_>, Error> {
        let (peer, step) = self.exact(ticket)?;
        Ok(Publication { peer, step })
    }

    /// Consume a genuine ingress-stamped, complete response after the
    /// original query's CE commit. Prepublication or unrelated reports
    /// cannot authorize a transition. A conflicting complete map retains
    /// the peer dependency and quarantines the affected mapping.
    ///
    /// # Errors
    /// Stale source, incomplete or unexpected report.
    pub fn observe<A, C, U>(
        &mut self,
        authority: &Authority<A>,
        classes: &mut class_owner::Table<C, U>,
        registry: &mut Registry<'_>,
        observation: Observation,
    ) -> Result<State, Error>
    where
        A: DerefMut<Target = [Slot]>,
        C: DerefMut<Target = [class_owner::ClassSlot]>,
        U: DerefMut<Target = [class_owner::ConsumerSlot]>,
    {
        self.active()?;
        if observation.stamp.boot() != self.boot() {
            return Err(Error::Identity);
        }
        let index = self
            .slots
            .iter()
            .position(|slot| {
                slot.0
                    .as_ref()
                    .is_some_and(|p| p.binding.route.peer.peer == observation.report.peer())
            })
            .ok_or(Error::Identity)?;
        let peer = self.slots[index].0.as_mut().ok_or(Error::Identity)?;
        peer.current(registry)?;
        let Stage::Awaiting(step, through) = peer.stage else {
            return Err(Error::Busy);
        };
        if observation.stamp.sequence() <= through {
            return Err(Error::Identity);
        }
        authority
            .operation_view(peer.operation)
            .map_err(Error::Policy)?;
        let Some(mappings) = observation.report.complete() else {
            peer.stage = Stage::Uncertain;
            return Err(Error::Uncertain);
        };
        let valid = match step {
            Step::Baseline => mappings.iter().all(|m| *m == Mapping::Unmapped),
            Step::VerifyMap => {
                let before = peer.mappings.ok_or(Error::Identity)?;
                mappings[peer.active_tid] == Mapping::Mapped(peer.class)
                    && mappings.iter().zip(before).all(|(after, old)| {
                        *after == old
                            || (old == Mapping::Unmapped && *after == Mapping::Mapped(peer.class))
                    })
            }
            Step::VerifyUnmap => {
                let before = peer.mappings.ok_or(Error::Identity)?;
                mappings.iter().zip(before).all(|(after, old)| {
                    *after
                        == if old == Mapping::Mapped(peer.class) {
                            Mapping::Unmapped
                        } else {
                            old
                        }
                })
            }
            Step::Map | Step::Unmap => false,
        };
        if !valid {
            peer.stage = Stage::Uncertain;
            return Err(Error::Uncertain);
        }
        match step {
            Step::Baseline => {
                peer.mappings = Some(mappings);
                peer.stage = Stage::Ready(Step::Map);
                Ok(State::Change)
            }
            Step::VerifyMap => {
                peer.mappings = Some(mappings);
                peer.observed = observation.stamp.sequence();
                peer.stage = Stage::Observed;
                Ok(State::Observed)
            }
            Step::VerifyUnmap => {
                let consumer = peer.consumers[peer.active_tid].ok_or(Error::Identity)?;
                let release = classes.release_queue(consumer).map_err(Error::Class)?;
                if peer.consumers.iter().flatten().count() == 1 {
                    registry
                        .release_sawf_queues(
                            peer.binding.route,
                            peer.revision,
                            super::QueueKind::Default,
                        )
                        .map_err(super::Error::from)?;
                    self.slots[index].0 = None;
                    release.commit();
                    Ok(State::Absent)
                } else {
                    peer.consumers[peer.active_tid] = None;
                    peer.mappings = Some(mappings);
                    peer.observed = observation.stamp.sequence();
                    peer.stage = Stage::Observed;
                    release.commit();
                    Ok(State::Observed)
                }
            }
            _ => Err(Error::Identity),
        }
    }

    /// Exact observed mapping for a retained shared consumer. Uncertain
    /// or in-flight state cannot authorize TX queue use.
    #[must_use = "queue mapping is not service performance or acceptance"]
    pub fn mapped(
        &self,
        registry: &Registry<'_>,
        binding: Binding,
        tid: wireless_ieee80211::qos::Tid,
        policy: PolicyTicket,
    ) -> Option<ClassId> {
        let peer = self.slots.get(self.index(binding)?)?.0.as_ref()?;
        if self.closed
            || peer.binding != binding
            || peer.stage != Stage::Observed
            || peer.current(registry).is_err()
            || peer
                .consumers
                .get(usize::from(tid.get()))
                .copied()
                .flatten()
                .map(class_owner::Consumer::policy)
                != Some(policy)
        {
            return None;
        }
        match peer.mappings?.get(usize::from(tid.get()))? {
            Mapping::Mapped(class) => Some(*class),
            Mapping::Unmapped => None,
        }
    }

    /// Select only an observed default queue with actual shared acceptance.
    ///
    /// # Errors
    /// Closed, stale route, non-active policy or absent mapping.
    pub fn select_tx<A: DerefMut<Target = [Slot]>>(
        &self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        binding: Binding,
        policy: PolicyTicket,
    ) -> Result<DefaultTx, Error> {
        self.active()?;
        let entry = authority.view(policy).map_err(Error::Policy)?;
        let class = binding.check(self.profile.qualification, registry, entry)?;
        if entry.phase != Phase::Active || entry.accepted.is_none() {
            return Err(Error::Busy);
        }
        let tid = entry.flow.tid;
        if self.mapped(registry, binding, tid, policy) != Some(class) {
            return Err(Error::Identity);
        }
        let slot = self.index(binding).ok_or(Error::Identity)?;
        let peer = self.slots[slot].0.as_ref().ok_or(Error::Identity)?;
        let consumer = peer.consumers[usize::from(tid.get())].ok_or(Error::Identity)?;
        Ok(DefaultTx {
            owner: self.identity,
            slot,
            consumer,
            observed: peer.observed,
            tid,
        })
    }

    /// Revalidate the exact selection immediately before TCL publication.
    /// No counter changes until the real packet accounting callback.
    ///
    /// # Errors
    /// Stale observation, association or shared acceptance; counter exhaustion.
    pub fn authorize_tx<A: DerefMut<Target = [Slot]>>(
        &mut self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        binding: Binding,
        selection: DefaultTx,
    ) -> Result<TxPublication<'_>, Error> {
        if self.select_tx(authority, registry, binding, selection.consumer.policy())? != selection {
            return Err(Error::Identity);
        }
        let peer = self.slots[selection.slot]
            .0
            .as_mut()
            .ok_or(Error::Identity)?;
        let count = &mut peer.inflight[usize::from(selection.tid.get())];
        PacketPublication::reserve(count, selection)
    }

    /// Release the original packet obligation, even after admission closes
    /// or the map becomes uncertain. A newer unrelated mapping cannot
    /// consume the original receipt.
    ///
    /// # Errors
    /// Wrong owner/consumer or no outstanding publication.
    pub fn retire_tx(&mut self, receipt: TxReceipt) -> Result<(), TxRetirementError> {
        let selection = receipt.selection;
        let result = if selection.owner == self.identity {
            self.slots
                .get_mut(selection.slot)
                .and_then(|slot| slot.0.as_mut())
                .filter(|peer| {
                    peer.consumers[usize::from(selection.tid.get())] == Some(selection.consumer)
                })
                .ok_or(Error::Identity)
                .and_then(|peer| {
                    let count = &mut peer.inflight[usize::from(selection.tid.get())];
                    *count = count.checked_sub(1).ok_or(Error::Identity)?;
                    Ok(())
                })
        } else {
            Err(Error::Identity)
        };
        result.map_err(|reason| PacketRetirementError { reason, receipt })
    }

    /// Abandon an original install only before any mutation or in-flight
    /// query. A completed all-unmapped baseline is equally safe.
    ///
    /// # Errors
    /// Foreign association, outstanding query or possible mutation.
    pub fn abandon_unmapped<C, U>(
        &mut self,
        classes: &mut class_owner::Table<C, U>,
        registry: &mut Registry<'_>,
        binding: Binding,
    ) -> Result<(), Error>
    where
        C: DerefMut<Target = [class_owner::ClassSlot]>,
        U: DerefMut<Target = [class_owner::ConsumerSlot]>,
    {
        let index = self.index(binding).ok_or(Error::Identity)?;
        let peer = self.slots[index].0.as_mut().ok_or(Error::Identity)?;
        peer.current(registry)?;
        if peer.binding != binding
            || !matches!(peer.stage, Stage::Ready(Step::Baseline | Step::Map))
        {
            return Err(Error::Busy);
        }
        let consumer = peer.consumers[peer.active_tid].ok_or(Error::Identity)?;
        let release = classes.release_queue(consumer).map_err(Error::Class)?;
        if peer.consumers.iter().flatten().count() == 1 {
            registry
                .release_sawf_queues(peer.binding.route, peer.revision, super::QueueKind::Default)
                .map_err(super::Error::from)?;
            self.slots[index].0 = None;
        } else {
            peer.consumers[peer.active_tid] = None;
            peer.stage = Stage::Observed;
        }
        release.commit();
        Ok(())
    }

    /// Lost response or uncertain mutation: preserve all original peer
    /// and class dependencies. Do not retry an unsequenced query.
    ///
    /// # Errors
    /// Foreign association or no outstanding operation.
    pub fn uncertain(&mut self, binding: Binding) -> Result<(), Error> {
        let index = self.index(binding).ok_or(Error::Identity)?;
        let peer = self.slots[index].0.as_mut().ok_or(Error::Identity)?;
        if peer.binding != binding || matches!(peer.stage, Stage::Observed | Stage::Prepared(..)) {
            return Err(Error::Identity);
        }
        peer.stage = Stage::Uncertain;
        Ok(())
    }

    /// Close admission before retiring the physical producer.
    pub const fn close(&mut self) {
        self.closed = true;
    }

    /// Retire the entire table only after original group and command owners
    /// are drained; the peer registry retires its dependencies at that fence.
    ///
    /// # Errors
    /// Foreign group or epoch.
    pub fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Error> {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(Error::Identity);
        }
        self.closed = true;
        for slot in self.slots.iter_mut() {
            slot.0 = None;
        }
        Ok(())
    }
}
