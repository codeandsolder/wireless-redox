// SPDX-License-Identifier: GPL-2.0-only
//! Bounded incarnation-qualified admission and programming transactions.

use super::model::{
    self, AIRTIME_PER_SECOND, Advice, Assessment, Capacity, Contract, Delegation, Flow,
    Observation, Policy, Pressure, RateEvidence, Resource, Window,
};
use crate::telemetry::{Clock, Stamp};
use core::{num::NonZeroU64, ops::DerefMut};

/// Exact retained contract incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    resource: Resource,
    epoch: NonZeroU64,
    serial: NonZeroU64,
    slot: usize,
}

/// Exact operation, independent of the lifetime of the retained contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Operation {
    ticket: Ticket,
    attempt: NonZeroU64,
    kind: OperationKind,
}

impl Operation {
    /// Retained contract identity.
    #[must_use = "qualify the asynchronous operation"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Requested action.
    #[must_use = "do not confuse installation and removal"]
    pub const fn kind(self) -> OperationKind {
        self.kind
    }
}

/// Actual action to be performed by the selected owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationKind {
    /// Install the desired service contract.
    Install,
    /// Remove the original contract.
    Remove,
}

/// Result of a host or firmware installation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Install {
    /// Exact contract actually accepted by the selected owner.
    Accepted(Contract),
    /// Definitively not installed.
    Rejected,
    /// Unknown physical/programming outcome; must fence or remove.
    Unknown,
}

/// Result of the actual removal operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Removal {
    /// Definitively absent; the resource obligation can retire.
    Removed,
    /// Definitively unchanged.
    Rejected,
    /// Unknown physical/programming outcome; retain obligation.
    Unknown,
}

/// State of the original contract. Requested/uncertain are not accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Installation issued but not confirmed.
    Installing,
    /// Definitively accepted by the selected owner.
    Active,
    /// Outcome uncertain; no host boost and no silent fallback.
    Uncertain,
    /// Removal issued; still retains the original resource obligation.
    Removing,
}

/// Returned on invalid or unqualified requests and lifecycle events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wrong resource/clock, invalid evidence or future sample.
    Invalid,
    /// Stale ticket, duplicate callback or superseded measurement.
    Stale,
    /// Flow already has a retained contract, or operation pending.
    Busy,
    /// Fixed storage or incarnation space exhausted.
    Full,
    /// Capacity/rate evidence not qualified.
    Unqualified,
    /// Requested or retained demands exceed qualified capacity.
    Overloaded,
}

#[derive(Debug)]
struct Entry {
    ticket: Ticket,
    flow: Flow,
    desired: Contract,
    accepted: Option<Contract>,
    delegation: Delegation,
    phase: Phase,
    // Preserve pre-removal state on a definitive rejection.
    before_remove: Option<Phase>,
    attempt: NonZeroU64,
    window: Window,
    rate: Option<RateEvidence>,
    advised: Option<Stamp>,
}

impl Entry {
    const fn view(&self) -> EntryView {
        EntryView {
            ticket: self.ticket,
            flow: self.flow,
            desired: self.desired,
            accepted: self.accepted,
            delegation: self.delegation,
            phase: self.phase,
        }
    }

    fn share(&self, now: Stamp, policy: Policy) -> Option<u64> {
        let rate = self.rate.filter(|rate| rate.fresh(now, policy))?;
        let demand = match (self.phase, self.accepted) {
            (Phase::Active, Some(accepted)) => accepted.load_bps(),
            // During an unresolved transition reserve at least both the
            // desired and the last accepted envelope.
            (_, Some(accepted)) => self.desired.load_bps().max(accepted.load_bps()),
            (_, None) => self.desired.load_bps(),
        };
        Some(rate.share(demand, policy))
    }

    const fn operation(&self, kind: OperationKind) -> Operation {
        Operation {
            ticket: self.ticket,
            attempt: self.attempt,
            kind,
        }
    }
}

/// A snapshot of desired, accepted and currently retained ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntryView {
    /// Original retained contract.
    pub ticket: Ticket,
    /// Original station/TID.
    pub flow: Flow,
    /// Exact request.
    pub desired: Contract,
    /// Last definitively accepted contract, not current activity proof.
    pub accepted: Option<Contract>,
    /// Exclusive enforcement owner.
    pub delegation: Delegation,
    /// Current lifecycle phase.
    pub phase: Phase,
}

/// Caller-allocated storage. A slot never owns packets or DMA credits.
#[derive(Debug, Default)]
pub struct Slot(Option<Entry>);

/// One bounded radio contention authority, movable with its storage.
/// Caller serializes it with actual association/firmware owner changes.
#[derive(Debug)]
pub struct Authority<S> {
    resource: Resource,
    epoch: NonZeroU64,
    clock: Clock,
    policy: Policy,
    serial: u64,
    last_now: Option<Stamp>,
    capacity: Option<Capacity>,
    slots: S,
}

impl<S: DerefMut<Target = [Slot]>> Authority<S> {
    /// Create an empty authority with a fresh, non-reused epoch.
    ///
    /// # Errors
    /// Retains and returns original storage if it is occupied.
    pub fn new(
        resource: Resource,
        epoch: NonZeroU64,
        clock: Clock,
        policy: Policy,
        slots: S,
    ) -> Result<Self, S> {
        if slots.iter().any(|slot| slot.0.is_some()) {
            return Err(slots);
        }
        Ok(Self {
            resource,
            epoch,
            clock,
            policy,
            serial: 0,
            last_now: None,
            capacity: None,
            slots,
        })
    }

    fn check_now(&self, now: Stamp) -> Result<(), Error> {
        if now.clock != self.clock
            || self
                .last_now
                .is_some_and(|last| now.elapsed_ns(last).is_none())
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn entry(&self, ticket: Ticket) -> Result<&Entry, Error> {
        if ticket.resource != self.resource || ticket.epoch != self.epoch {
            return Err(Error::Stale);
        }
        self.slots
            .get(ticket.slot)
            .and_then(|s| s.0.as_ref())
            .filter(|e| e.ticket == ticket)
            .ok_or(Error::Stale)
    }

    fn entry_mut(&mut self, ticket: Ticket) -> Result<&mut Entry, Error> {
        let index = self.entry(ticket)?.ticket.slot;
        self.slots[index].0.as_mut().ok_or(Error::Stale)
    }

    fn clear(&mut self, ticket: Ticket, now: Stamp) {
        self.slots[ticket.slot].0 = None;
        self.last_now = Some(now);
    }

    /// Publish measured resource capacity or explicit loss of qualification.
    /// No replacement with an older or future observation.
    ///
    /// # Errors
    /// Invalid resource/clock/extent or stale observation.
    pub fn capacity(&mut self, observation: Capacity, now: Stamp) -> Result<(), Error> {
        self.check_now(now)?;
        if observation.resource != self.resource
            || observation
                .available_us_per_second
                .is_some_and(|available| available > AIRTIME_PER_SECOND)
            || now.elapsed_ns(observation.at).is_none()
        {
            return Err(Error::Invalid);
        }
        if self
            .capacity
            .is_some_and(|old| observation.at.elapsed_ns(old.at).is_none_or(|ns| ns == 0))
        {
            return Err(Error::Stale);
        }
        self.capacity = Some(observation);
        self.last_now = Some(now);
        Ok(())
    }

    fn limit(&self, now: Stamp) -> Option<u32> {
        let c = self.capacity?;
        now.elapsed_ns(c.at)
            .filter(|age| *age <= self.policy.max_age_ns())?;
        Some(self.policy.limit(c.available_us_per_second?))
    }

    fn assess(&self, now: Stamp, additional: Option<u64>) -> Assessment {
        let mut known = additional.unwrap_or(0);
        let mut unknown = 0usize;
        for entry in self.slots.iter().filter_map(|s| s.0.as_ref()) {
            let share = entry.share(now, self.policy);
            if let Some(share) = share {
                known = known.saturating_add(share);
            }
            if share.is_none()
                || entry.phase == Phase::Uncertain
                || entry.before_remove == Some(Phase::Uncertain)
            {
                unknown = unknown.saturating_add(1);
            }
        }
        let limit = self.limit(now);
        let pressure = match limit {
            Some(limit) if known > u64::from(limit) || (limit == 0 && unknown != 0) => {
                Pressure::Overloaded
            }
            Some(_) if unknown == 0 => Pressure::WithinBudget,
            _ => Pressure::Unqualified,
        };
        Assessment {
            limit_us_per_second: limit,
            known_demand_us_per_second: known,
            unknown,
            pressure,
        }
    }

    /// Inspect retained obligations using only current evidence.
    ///
    /// # Errors
    /// Invalid or backwards time.
    pub fn assessment(&self, now: Stamp) -> Result<Assessment, Error> {
        self.check_now(now)?;
        Ok(self.assess(now, None))
    }

    /// Request service admission using an actual initial observation of this
    /// flow. Reserve the demand before asking the exclusive owner to install.
    /// This does not constitute acceptance, packet admission or TX permission.
    ///
    /// # Errors
    /// Duplicate flow, invalid/stale/missing evidence, overcommit or full arena.
    pub fn request(
        &mut self,
        flow: Flow,
        desired: Contract,
        delegation: Delegation,
        observation: Observation,
        now: Stamp,
    ) -> Result<Operation, Error> {
        self.check_now(now)?;
        if self
            .slots
            .iter()
            .any(|s| s.0.as_ref().is_some_and(|e| e.flow == flow))
        {
            return Err(Error::Busy);
        }
        if !observation.valid(self.resource, self.clock, flow, now) {
            return Err(Error::Invalid);
        }
        let window = observation.window().ok_or(Error::Invalid)?;
        if !window.fresh(now, self.policy) {
            return Err(Error::Unqualified);
        }
        let rate = observation.rate(self.policy).ok_or(Error::Unqualified)?;
        let share = rate.share(desired.load_bps(), self.policy);
        match self.assess(now, Some(share)).pressure {
            Pressure::WithinBudget => (),
            Pressure::Overloaded => return Err(Error::Overloaded),
            Pressure::Unqualified => return Err(Error::Unqualified),
        }
        let slot = self
            .slots
            .iter()
            .position(|s| s.0.is_none())
            .ok_or(Error::Full)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Full)?;
        let ticket = Ticket {
            resource: self.resource,
            epoch: self.epoch,
            serial,
            slot,
        };
        let entry = Entry {
            ticket,
            flow,
            desired,
            accepted: None,
            delegation,
            phase: Phase::Installing,
            before_remove: None,
            attempt: NonZeroU64::MIN,
            window,
            rate: Some(rate),
            advised: None,
        };
        let operation = entry.operation(OperationKind::Install);
        self.serial = serial.get();
        self.slots[slot].0 = Some(entry);
        self.last_now = Some(now);
        Ok(operation)
    }

    fn operation(
        &self,
        operation: Operation,
        phase: Phase,
        kind: OperationKind,
    ) -> Result<(), Error> {
        let entry = self.entry(operation.ticket)?;
        if entry.phase != phase || entry.operation(kind) != operation {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Record the actual installation outcome. An accepted but larger
    /// effective envelope is retained and reported as overload; it must
    /// never be treated as rejected if firmware actually accepted it.
    ///
    /// # Errors
    /// Foreign or stale operation, invalid time.
    pub fn finish_install(
        &mut self,
        operation: Operation,
        result: Install,
        now: Stamp,
    ) -> Result<(), Error> {
        self.check_now(now)?;
        self.operation(operation, Phase::Installing, OperationKind::Install)?;
        match result {
            Install::Rejected => self.clear(operation.ticket, now),
            Install::Accepted(actual) => {
                let entry = self.entry_mut(operation.ticket)?;
                entry.accepted = Some(actual);
                entry.phase = Phase::Active;
            }
            Install::Unknown => self.entry_mut(operation.ticket)?.phase = Phase::Uncertain,
        }
        self.last_now = Some(now);
        Ok(())
    }

    /// Update actual observed performance of this exact retained contract.
    /// Intervals must not overlap; samples from reused station slots or old
    /// clock/device epochs are not accepted.
    ///
    /// # Errors
    /// Invalid evidence, backwards time or stale identity/interval.
    pub fn observe(
        &mut self,
        ticket: Ticket,
        observation: Observation,
        now: Stamp,
    ) -> Result<(), Error> {
        self.check_now(now)?;
        let entry = self.entry(ticket)?;
        if !observation.valid(self.resource, self.clock, entry.flow, now) {
            return Err(Error::Invalid);
        }
        if observation.start.elapsed_ns(entry.window.end).is_none() {
            return Err(Error::Stale);
        }
        let window = observation.window().ok_or(Error::Invalid)?;
        let policy = self.policy;
        let entry = self.entry_mut(ticket)?;
        if let Some(rate) = observation.rate(policy) {
            entry.rate = Some(rate);
        } else if observation.failed_service(policy) {
            // Known attempted service with zero ACKed payload invalidates
            // the prior efficiency estimate. Idle is different from failure.
            entry.rate = None;
        }
        entry.window = window;
        entry.advised = None;
        self.last_now = Some(now);
        Ok(())
    }

    /// Inspect actual retained desired/accepted ownership.
    ///
    /// # Errors
    /// Stale identity.
    pub fn view(&self, ticket: Ticket) -> Result<EntryView, Error> {
        Ok(self.entry(ticket)?.view())
    }

    /// Inspect a still-pending programming operation, including its exact
    /// attempt. A contract ticket alone cannot authorize an old retry.
    ///
    /// # Errors
    /// Foreign, completed or superseded operation.
    pub fn operation_view(&self, operation: Operation) -> Result<EntryView, Error> {
        let phase = match operation.kind {
            OperationKind::Install => Phase::Installing,
            OperationKind::Remove => Phase::Removing,
        };
        self.operation(operation, phase, operation.kind)?;
        self.view(operation.ticket)
    }

    /// Request cancellation/removal from the actual owner. A pending
    /// installation must first resolve, or be retired by a proven fence.
    ///
    /// # Errors
    /// Stale identity, pending operation, invalid time or attempt exhaustion.
    pub fn remove(&mut self, ticket: Ticket, now: Stamp) -> Result<Operation, Error> {
        self.check_now(now)?;
        let entry = self.entry_mut(ticket)?;
        if !matches!(entry.phase, Phase::Active | Phase::Uncertain) {
            return Err(Error::Busy);
        }
        entry.attempt = entry
            .attempt
            .get()
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Full)?;
        entry.before_remove = Some(entry.phase);
        entry.phase = Phase::Removing;
        let operation = entry.operation(OperationKind::Remove);
        self.last_now = Some(now);
        Ok(operation)
    }

    /// Resolve actual removal. A definitive rejection restores the previous
    /// state; unknown outcome never silently enables host advice.
    ///
    /// # Errors
    /// Stale operation or invalid time.
    pub fn finish_remove(
        &mut self,
        operation: Operation,
        result: Removal,
        now: Stamp,
    ) -> Result<(), Error> {
        self.check_now(now)?;
        self.operation(operation, Phase::Removing, OperationKind::Remove)?;
        match result {
            Removal::Removed => self.clear(operation.ticket, now),
            Removal::Rejected | Removal::Unknown => {
                let entry = self.entry_mut(operation.ticket)?;
                let prior = entry.before_remove.take().ok_or(Error::Stale)?;
                entry.phase = if result == Removal::Rejected {
                    prior
                } else {
                    Phase::Uncertain
                };
            }
        }
        self.last_now = Some(now);
        Ok(())
    }

    /// Retire the exact original contract after an actual peer/device fence
    /// proves every service programming operation and firmware owner absent.
    /// This is not a cancellation acknowledgment or packet retirement.
    ///
    /// # Errors
    /// Stale identity or invalid time.
    pub fn retire_after_fence(&mut self, ticket: Ticket, now: Stamp) -> Result<(), Error> {
        self.check_now(now)?;
        self.entry(ticket)?;
        self.clear(ticket, now);
        Ok(())
    }

    /// Detach original storage after all obligations are retired. Construct
    /// a new authority with a fresh epoch before reusing it.
    ///
    /// # Errors
    /// Empty slot or still retained obligations; leaves ownership unchanged.
    pub fn take_empty(slot: &mut Option<Self>) -> Result<S, Error> {
        let authority = slot.as_ref().ok_or(Error::Stale)?;
        if authority.slots.iter().any(|s| s.0.is_some()) {
            return Err(Error::Busy);
        }
        Ok(slot.take().ok_or(Error::Stale)?.slots)
    }

    /// Issue one bounded host hint per fresh observation window, alongside
    /// performance metrics for every retained contract. One O(n) admission
    /// scan and one O(n) emission pass per control interval, never per packet.
    /// No new hint is produced by replaying the same observation. Caller
    /// consumes advice in the existing scheduler at most once; it is not
    /// authorization to send or a reservation of an actual packet.
    ///
    /// # Errors
    /// Invalid or backwards time.
    pub fn advise_round(
        &mut self,
        now: Stamp,
        mut emit: impl FnMut(EntryView, Advice),
    ) -> Result<Assessment, Error> {
        self.check_now(now)?;
        let assessment = self.assess(now, None);
        let policy = self.policy;
        for entry in self.slots.iter_mut().filter_map(|s| s.0.as_mut()) {
            let advice = entry.advice(now, policy, assessment.pressure);
            if advice.extra_airtime_us != 0 {
                entry.advised = advice.window_end;
            }
            emit(entry.view(), advice);
        }
        self.last_now = Some(now);
        Ok(assessment)
    }
}

impl Entry {
    fn advice(&self, now: Stamp, policy: Policy, pressure: Pressure) -> Advice {
        let fresh = self.window.fresh(now, policy);
        let measured = fresh.then_some(self.window.metrics);
        let targets = self.accepted.unwrap_or(self.desired).targets();
        let urgency = measured.map_or(0, |metrics| model::urgency(metrics, targets));
        let extra_airtime_us = if self.phase == Phase::Active
            && self.delegation == Delegation::Host
            && pressure == Pressure::WithinBudget
            && fresh
            && self.advised != Some(self.window.end)
        {
            self.share(now, policy)
                .zip(self.rate)
                .map_or(0, |(share, rate)| {
                    model::boost(self.window, rate, share, policy, targets, urgency)
                })
        } else {
            0
        };
        Advice {
            measured,
            pressure,
            urgency_permille: urgency,
            extra_airtime_us,
            burst_bytes: targets.burst_bytes,
            window_end: fresh.then_some(self.window.end),
        }
    }
}
