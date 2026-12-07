// SPDX-License-Identifier: GPL-2.0-only
//! Transactional local advertisement and physical-chain transitions.
use core::num::{NonZeroU16, NonZeroU64};

use crate::telemetry::Stamp;

use super::{Capabilities, Error, Identity, Mode, Signal, Smps, Width};

/// Qualified hardware envelope. Shared-chain allocation is still owned by RF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hardware {
    /// Available receive chains.
    pub rx: NonZeroU16,
    /// Available transmit chains.
    pub tx: NonZeroU16,
    /// Maximum supported PPDU width.
    pub width: Width,
    /// Dynamic receive-chain wake is qualified.
    pub dynamic_wake: bool,
}

/// Exact applied or proposed physical chain state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chains {
    /// Receive chains enabled without a wake exchange.
    pub idle_rx: NonZeroU16,
    /// Receive chains ready after a qualified wake exchange.
    pub ready_rx: NonZeroU16,
    /// Enabled transmit chains.
    pub tx: NonZeroU16,
    /// Qualified receive PPDU width.
    pub width: Width,
    /// Dynamic wake mechanism enabled.
    pub dynamic_wake: bool,
}

impl Chains {
    fn valid(self, hw: Hardware) -> bool {
        self.idle_rx.get() & !self.ready_rx.get() == 0
            && self.ready_rx.get() & !hw.rx.get() == 0
            && self.tx.get() & !hw.tx.get() == 0
            && self.width <= hw.width
            && (!self.dynamic_wake || hw.dynamic_wake)
    }

    fn covers(self, caps: Capabilities, mode: Mode) -> bool {
        if self.width < mode.width {
            return false;
        }
        // A wide-width signalling value can map to a different actual NSS.
        // Cover every usable narrower width, not just the widest PPDU.
        for width in [Width::W20, Width::W40, Width::W80, Width::Wide] {
            if let Some(rx) = caps.receive(mode, width) {
                let need = u32::from(rx.get());
                if self.idle_rx.get().count_ones() < need
                    && (mode.smps != Smps::Dynamic
                        || !self.dynamic_wake
                        || self.ready_rx.get().count_ones() < need)
                {
                    return false;
                }
            }
            if let Some(tx) = caps.transmit(mode, width)
                && self.tx.get().count_ones() < u32::from(tx.get())
            {
                return false;
            }
        }
        true
    }
}

/// Current externally qualified physical and service constraints.
///
/// The revision must change on retune, allocation/topology change or invalidated
/// service admission. Work is issued only while the link can perform it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Constraints {
    /// Exact link incarnation.
    pub identity: Identity,
    /// Nonreused external constraint revision.
    pub revision: NonZeroU64,
    /// Link is awake and allowed to exchange management/control frames.
    pub awake: bool,
    /// RF, shared chain allocation and residency are compatible with the request.
    pub rf_ready: bool,
    /// DTIM/TWT and all admitted service constraints permit the transition.
    pub service_ready: bool,
}

impl Constraints {
    const fn ready(self) -> bool {
        self.awake && self.rf_ready && self.service_ready
    }
}

/// Requested transition, including a bridge that covers both promises.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    /// Optional single notification. Compose multiple changes sequentially.
    pub signal: Option<Signal>,
    /// Pre-notification chain state covering old and new advertised modes.
    pub prepare: Chains,
    /// Final physical state covering the new advertised mode.
    pub target: Chains,
}

/// Work delegated to the original physical or action-TX owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Apply exact physical chain state.
    Apply(Chains),
    /// Publish notification and join all affected peer obligations and TXOP
    /// boundaries. A local enqueue or DMA completion is insufficient.
    Notify(Signal),
}

/// Nonreused work receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Work {
    /// Exact original link owner.
    pub identity: Identity,
    /// Unique physical/action operation attempt.
    pub serial: u64,
    /// Actual operation to perform.
    pub operation: Operation,
}

/// Qualified outcome after joining the original operation producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Exact physical application or complete peer notification confirmed.
    Confirmed,
    /// Original work joined and proved never applied/visible.
    NeverVisible,
    /// Application or peer visibility cannot be established (including no ACK).
    Unknown,
}

/// Inspectable local ownership, independent of peer TX NSS limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Requested transition, retained while original work is outstanding.
    pub requested: Option<Request>,
    /// Last confirmed advertised mode, not a prediction.
    pub advertised: Mode,
    /// Last confirmed physical state, not a prediction.
    pub applied: Chains,
    /// Work serial that established the advertised mode.
    pub advertised_generation: u64,
    /// Work serial that established the physical state.
    pub applied_generation: u64,
    /// No new work permitted; hardware/peer state may be uncertain.
    pub closed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Prepare,
    Notify,
    Final,
    Rollback,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    request: Request,
    mode: Mode,
    old: Chains,
    constraints: NonZeroU64,
    start: Stamp,
    timeout_ns: NonZeroU64,
    phase: Phase,
    work: Work,
}

/// Single serialized physical-link transition owner.
#[derive(Debug)]
pub struct Authority {
    identity: Identity,
    caps: Capabilities,
    hw: Hardware,
    snapshot: Snapshot,
    pending: Option<Pending>,
    serial: u64,
    last: Stamp,
    changed: Stamp,
}

impl Authority {
    /// Initialize from confirmed association and hardware state.
    ///
    /// # Errors
    /// Invalid identity or inconsistent advertised/physical envelope.
    pub fn new(
        identity: Identity,
        caps: Capabilities,
        hw: Hardware,
        mode: Mode,
        chains: Chains,
        now: Stamp,
    ) -> Result<Self, Error> {
        if !identity.valid(false)
            || !caps.supports(mode)
            || !chains.valid(hw)
            || !chains.covers(caps, mode)
        {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            identity,
            caps,
            hw,
            snapshot: Snapshot {
                requested: None,
                advertised: mode,
                applied: chains,
                advertised_generation: 0,
                applied_generation: 0,
                closed: false,
            },
            pending: None,
            serial: 0,
            last: now,
            changed: now,
        })
    }

    /// Current requested, advertised and applied state.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn snapshot(&self) -> Snapshot {
        self.snapshot
    }

    /// Outstanding exact work, including a closed owner awaiting a fence.
    #[must_use = "retain the original work identity until its producer is joined"]
    pub fn pending_work(&self) -> Option<Work> {
        self.pending.map(|pending| pending.work)
    }

    /// Check the transaction deadline even if no completion is received.
    /// Returns remaining nanoseconds, or no deadline when no work is pending.
    ///
    /// # Errors
    /// Invalid clock, closed owner or elapsed deadline (which closes the owner).
    pub fn remaining(&mut self, now: Stamp) -> Result<Option<u64>, Error> {
        if self.snapshot.closed {
            return Err(Error::Closed);
        }
        self.clock(now)?;
        let Some(p) = self.pending else {
            return Ok(None);
        };
        let elapsed = now.elapsed_ns(p.start).ok_or(Error::Time)?;
        if elapsed >= p.timeout_ns.get() {
            self.close();
            return Err(Error::Time);
        }
        Ok(Some(p.timeout_ns.get() - elapsed))
    }

    fn gate(&self, constraints: Constraints) -> Result<(), Error> {
        if self.snapshot.closed {
            return Err(Error::Closed);
        }
        if constraints.identity != self.identity {
            return Err(Error::Stale);
        }
        if !constraints.ready() {
            return Err(Error::Blocked);
        }
        Ok(())
    }

    fn clock(&mut self, now: Stamp) -> Result<(), Error> {
        if now.elapsed_ns(self.last).is_none() {
            return Err(Error::Time);
        }
        self.last = now;
        Ok(())
    }

    fn issue(&mut self, mut p: Pending, phase: Phase, operation: Operation) -> Result<Work, Error> {
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        self.serial = serial;
        p.phase = phase;
        p.work = Work {
            identity: self.identity,
            serial,
            operation,
        };
        self.pending = Some(p);
        Ok(p.work)
    }

    const fn done(&mut self) {
        self.pending = None;
        self.snapshot.requested = None;
    }

    fn after_prepare(&mut self, p: Pending) -> Result<Option<Work>, Error> {
        if let Some(signal) = p.request.signal {
            self.issue(p, Phase::Notify, Operation::Notify(signal))
                .map(Some)
        } else {
            self.finalize(p)
        }
    }

    fn finalize(&mut self, p: Pending) -> Result<Option<Work>, Error> {
        if self.snapshot.applied == p.request.target {
            self.done();
            Ok(None)
        } else {
            self.issue(p, Phase::Final, Operation::Apply(p.request.target))
                .map(Some)
        }
    }

    pub(super) fn qualify_request(&self, request: Request) -> Result<Mode, Error> {
        let mode = match request.signal {
            Some(signal) => self.caps.update(self.snapshot.advertised, signal)?,
            None => self.snapshot.advertised,
        };
        if !request.prepare.valid(self.hw)
            || !request.target.valid(self.hw)
            || !request.prepare.covers(self.caps, self.snapshot.advertised)
            || !request.prepare.covers(self.caps, mode)
            || !request.target.covers(self.caps, mode)
        {
            return Err(Error::Unsupported);
        }
        Ok(mode)
    }

    pub(super) const fn changed(&self) -> Stamp {
        self.changed
    }

    pub(super) fn admit_advice(&self, constraints: Constraints) -> Result<(), Error> {
        self.gate(constraints)?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Begin a single-notification or purely physical transition.
    ///
    /// # Errors
    /// Stale, blocked, busy or closed owner, invalid clock or incompatible
    /// bridge/target, or exhausted receipt sequence.
    pub fn begin(
        &mut self,
        request: Request,
        constraints: Constraints,
        now: Stamp,
        timeout_ns: NonZeroU64,
    ) -> Result<Option<Work>, Error> {
        self.gate(constraints)?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        self.clock(now)?;
        // Reserve space for every possible operation, including rollback.
        self.serial.checked_add(3).ok_or(Error::Exhausted)?;
        let mode = self.qualify_request(request)?;
        let p = Pending {
            request,
            mode,
            old: self.snapshot.applied,
            constraints: constraints.revision,
            start: now,
            timeout_ns,
            phase: Phase::Prepare,
            work: Work {
                identity: self.identity,
                serial: self.serial,
                operation: Operation::Apply(request.prepare),
            },
        };
        self.snapshot.requested = Some(request);
        if request.prepare == self.snapshot.applied {
            self.after_prepare(p)
        } else {
            self.issue(p, Phase::Prepare, Operation::Apply(request.prepare))
                .map(Some)
        }
    }

    /// Validate exact outstanding work immediately before publication.
    ///
    /// # Errors
    /// Foreign work, invalidated constraint revision, blocked link, closed owner
    /// or expired/invalid time. A changed constraint revision closes the owner.
    pub fn validate(
        &mut self,
        work: Work,
        constraints: Constraints,
        now: Stamp,
    ) -> Result<(), Error> {
        self.check_work(work, constraints, now)?;
        self.gate(constraints)
    }

    fn check_work(
        &mut self,
        work: Work,
        constraints: Constraints,
        now: Stamp,
    ) -> Result<(), Error> {
        if self.snapshot.closed {
            return Err(Error::Closed);
        }
        let p = self.pending.ok_or(Error::Stale)?;
        if p.work != work || constraints.identity != self.identity {
            return Err(Error::Stale);
        }
        if constraints.revision != p.constraints {
            self.close();
            return Err(Error::Stale);
        }
        self.clock(now)?;
        if now
            .elapsed_ns(p.start)
            .is_none_or(|ns| ns >= p.timeout_ns.get())
        {
            self.close();
            return Err(Error::Time);
        }
        Ok(())
    }

    /// Confirm joined work and return the next operation, if any.
    ///
    /// A rejected notification rolls the bridge back when necessary. A
    /// rejected final reduction leaves the confirmed safe bridge in place.
    /// Unknown outcomes close the owner until a fresh fenced incarnation.
    ///
    /// # Errors
    /// Stale receipt, expired or changed constraints, invalid time or closed owner.
    pub fn finish(
        &mut self,
        work: Work,
        outcome: Outcome,
        constraints: Constraints,
        now: Stamp,
    ) -> Result<Option<Work>, Error> {
        // Completion evidence remains valid if the link went to sleep. The
        // next operation cannot be published until validate() admits it.
        self.check_work(work, constraints, now)?;
        let p = self.pending.ok_or(Error::Stale)?;
        match outcome {
            Outcome::Unknown => {
                self.close();
                Ok(None)
            }
            Outcome::NeverVisible => {
                if p.phase == Phase::Notify && self.snapshot.applied != p.old {
                    self.issue(p, Phase::Rollback, Operation::Apply(p.old))
                        .map(Some)
                } else {
                    self.done();
                    Ok(None)
                }
            }
            Outcome::Confirmed => {
                self.changed = now;
                match work.operation {
                    Operation::Apply(chains) => {
                        self.snapshot.applied = chains;
                        self.snapshot.applied_generation = work.serial;
                    }
                    Operation::Notify(_) => {
                        self.snapshot.advertised = p.mode;
                        self.snapshot.advertised_generation = work.serial;
                    }
                }
                match p.phase {
                    Phase::Prepare => self.after_prepare(p),
                    Phase::Notify => self.finalize(p),
                    Phase::Final | Phase::Rollback => {
                        self.done();
                        Ok(None)
                    }
                }
            }
        }
    }

    /// Close on link teardown, retune or uncertain hardware state. Keep the
    /// original work receipt until the producer is actually joined.
    pub const fn close(&mut self) {
        self.snapshot.closed = true;
    }

    /// Retire the closed owner after the original producers have been fenced.
    ///
    /// # Errors
    /// The owner is still open.
    pub const fn fenced(&mut self) -> Result<(), Error> {
        if !self.snapshot.closed {
            return Err(Error::Busy);
        }
        self.done();
        Ok(())
    }
}
