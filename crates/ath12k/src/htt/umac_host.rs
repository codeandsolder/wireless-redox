// SPDX-License-Identifier: BSD-3-Clause-Clear
//! Sequencing of the original host owners across the paired UMAC handshake.
//!
//! The backend owns all physical resources. This cursor owns ordering,
//! deadline enforcement and at-most-once successful stage operations.
//! It never manufactures a terminal DMA fence.

use core::num::NonZeroU64;

use super::umac_recovery::{Setup, Stage, StagePermit};

/// Progress of an original host operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress<T> {
    /// This operation completed on the exact member.
    Complete(T),
    /// An actual producer or completion event will wake the owner.
    AwaitEvent,
    /// The original monotonic timer should wake at this time.
    WakeAt(u64),
}

/// One pass through the host stage cursor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advance {
    /// Both members have met every requirement for this stage.
    pub complete: bool,
    /// Earliest requested absolute monotonic wake, if any.
    pub wake_ns: Option<u64>,
}

impl Advance {
    fn wake(&mut self, ns: u64) {
        self.wake_ns = Some(self.wake_ns.map_or(ns, |old| old.min(ns)));
    }

    fn record<T>(&mut self, progress: Progress<T>, now: u64) -> Option<T> {
        match progress {
            Progress::Complete(value) => {
                // A previously visited member can now cross a barrier.
                self.wake(now);
                Some(value)
            }
            Progress::AwaitEvent => None,
            Progress::WakeAt(ns) => {
                self.wake(ns);
                None
            }
        }
    }
}

/// Operations on the original retained owners.
///
/// The caller serializes the pair and retains all original DMA resources.
/// Successful callbacks must represent the actual requested operation;
/// pending callbacks retain their progress and arrange an event or timer.
/// All failures permanently invalidate the sequence.
pub trait Operations {
    /// Backend failure, including uncertainty about ownership or hardware.
    type Error;

    /// Read the same monotonic clock as the firmware pair and worker timer.
    ///
    /// # Errors
    /// The clock is unavailable.
    fn now_ns(&mut self) -> Result<u64, Self::Error>;

    /// Pause and join both original callback sets. Admitted producer
    /// leases may still need returning by the following pre-reset work.
    ///
    /// # Errors
    /// Original admission or callback join failed.
    fn join(&mut self, permit: &StagePermit) -> Result<(), Self::Error>;

    /// Stop/join external producers and reconcile host-owned staged work.
    ///
    /// # Errors
    /// The original producer could not be joined or reconciled.
    fn pre_reset(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error>;

    /// Check whether all original producer leases have returned.
    ///
    /// # Errors
    /// The original pause is no longer valid.
    fn drained(&mut self, permit: &StagePermit) -> Result<bool, Self::Error>;

    /// Disable all original rings for this member and return the maximum
    /// hardware-qualified earliest reconstruction time. Do not clear any
    /// descriptor ownership or reset any ring yet.
    ///
    /// # Errors
    /// Original ring disable failed or is uncertain.
    fn disable(&mut self, permit: &StagePermit) -> Result<Progress<u64>, Self::Error>;

    /// Deliver old detached terminal TX owners to their real upper owner.
    /// Both members finish before either shared packet pool is reconciled.
    ///
    /// # Errors
    /// Retained local completion ownership was inconsistent.
    fn retire_detached(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error>;

    /// Verify the actual external and firmware producer exclusion for
    /// this member after both disables and the common settling interval.
    /// No still-published packet may be retired until BOTH pass.
    ///
    /// # Errors
    /// Original producer exclusion could not be established.
    fn exclude(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
    ) -> Result<Progress<()>, Self::Error>;

    /// Reobserve the exact held physical exclusion for both members.
    /// This is a readback of the independently established fence, not
    /// another stop operation and not a replacement for continuous
    /// producer exclusion. External and firmware producers must remain
    /// excluded even after the host rings are reconstructed.
    ///
    /// # Errors
    /// Either original exclusion is lost, uncertain or unavailable.
    fn verify_excluded(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
    ) -> Result<(), Self::Error>;

    /// Transfer the remaining original TX owners after both physical
    /// exclusions, retaining rejected handoffs and the live cookie epoch.
    ///
    /// # Errors
    /// Original packet ownership or upper handoff failed.
    fn retire_published(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error>;

    /// Join the upper terminal, packet and link owners after both native
    /// TX inventories have transferred. Neither ring is reconstructed
    /// until both upper reconciliations complete.
    ///
    /// # Errors
    /// Original packet or link reconciliation failed.
    fn reconcile(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
    ) -> Result<Progress<()>, Self::Error>;

    /// Clear copied completion state and reclaim old exception/link claims
    /// in their original shared bank inventory. Both packet inventories
    /// must already be reconciled, including cross-radio references.
    ///
    /// # Errors
    /// Local packet or original link claim reconciliation failed.
    fn reconcile_local(&mut self, permit: &StagePermit) -> Result<(), Self::Error>;

    /// Reconstruct the original rings after both ownership reconciliations.
    ///
    /// # Errors
    /// Original physical reconstruction failed.
    fn restore(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
    ) -> Result<Progress<()>, Self::Error>;

    /// Repopulate the original RX service after both physical namespaces
    /// are reconstructed. Reuse retained packet owners and the qualified
    /// refill authority rather than publishing a new cookie namespace.
    ///
    /// # Errors
    /// Original refill state or publication could not be established.
    fn repopulate(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error>;

    /// Reconcile original REO tickets after both physical namespaces have
    /// been reconstructed; completion requires no original tickets pending.
    ///
    /// # Errors
    /// Original upper owner or exact acknowledgment failed.
    fn reconcile_reo(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error>;

    /// Restore the original peer/TID state after both command namespaces
    /// are reconciled, before either post-reset-start acknowledgement.
    ///
    /// # Errors
    /// Original peer state or its recovery publication failed.
    fn restore_peers(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error>;

    /// Verify both original members before either completion operation.
    ///
    /// # Errors
    /// The retained hardware configuration could not be established.
    fn verify_retained(&mut self, permit: &StagePermit) -> Result<(), Self::Error>;

    /// Reopen the original REO namespace and restore external services.
    /// The pair still holds all ordinary producer admission closed.
    ///
    /// # Errors
    /// The original namespace or external service cannot be restored.
    fn complete(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error>;

    /// Resume the original paired packet admissions and callback sets.
    ///
    /// # Errors
    /// Original service readmission failed.
    fn resume(&mut self, permit: &StagePermit) -> Result<(), Self::Error>;
}

/// Failure of the original host-stage sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Foreign serial/member or out-of-order stage.
    Authority,
    /// Monotonic time regressed.
    Clock,
    /// Original stage deadline expired.
    Deadline,
    /// Original backend operation failed.
    Backend(E),
    /// This sequence was permanently invalidated.
    Faulted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Epoch {
    setups: [Setup; 2],
    serial: NonZeroU64,
}

impl Epoch {
    fn member(self, permit: &StagePermit) -> Option<usize> {
        self.setups
            .iter()
            .position(|&s| s == permit.setup())
            .filter(|&i| self.setups[1 - i] == permit.peer())
    }
}

#[derive(Debug, Default)]
struct Pre {
    done: [bool; 2],
    drained: bool,
}

#[derive(Debug, Default)]
struct Reset {
    disabled: [Option<u64>; 2],
    detached: [bool; 2],
    excluded: [bool; 2],
    published: [bool; 2],
    reconciled: [bool; 2],
    local: [bool; 2],
    restored: [bool; 2],
    repopulated: [bool; 2],
    reo: [bool; 2],
    peers: [bool; 2],
}

#[derive(Debug, Default)]
struct Complete {
    done: [bool; 2],
    resumed: bool,
}

#[derive(Debug, Default)]
enum Phase {
    #[default]
    Idle,
    Pre(Pre),
    Reset(Reset),
    Complete(Complete),
    Faulted,
}

/// Original paired host sequence. Retains successful operations across
/// asynchronous member passes and rejects reuse after an uncertain error.
#[derive(Debug, Default)]
pub struct Sequence {
    epoch: Option<Epoch>,
    phase: Phase,
    last_ns: Option<u64>,
}

impl Sequence {
    /// Permanently refuse further host operations.
    pub const fn invalidate(&mut self) {
        self.phase = Phase::Faulted;
    }

    /// Retire the completed same-boot serial after both original firmware
    /// final ACKs have cleared, retaining the original identity and clock.
    ///
    /// # Errors
    /// The host has not finished restoring both members.
    pub const fn recovered(&mut self) -> Result<(), Error<core::convert::Infallible>> {
        if !matches!(&self.phase, Phase::Complete(complete) if complete.resumed) {
            self.invalidate();
            return Err(Error::Authority);
        }
        self.phase = Phase::Idle;
        Ok(())
    }

    fn clock<O: Operations>(
        &mut self,
        permit: &StagePermit,
        ops: &mut O,
    ) -> Result<u64, Error<O::Error>> {
        let now = ops.now_ns().map_err(Error::Backend)?;
        if self.last_ns.is_some_and(|last| now < last) {
            return Err(Error::Clock);
        }
        self.last_ns = Some(now);
        if now >= permit.deadline_ns() {
            return Err(Error::Deadline);
        }
        Ok(now)
    }

    fn operation<O: Operations, T>(
        &mut self,
        permit: &StagePermit,
        ops: &mut O,
        action: impl FnOnce(&mut O) -> Result<T, O::Error>,
    ) -> Result<(T, u64), Error<O::Error>> {
        self.clock(permit, ops)?;
        let value = action(ops).map_err(Error::Backend)?;
        Ok((value, self.clock(permit, ops)?))
    }

    fn excluded_operation<O: Operations, T>(
        &mut self,
        permit: &StagePermit,
        ops: &mut O,
        ready: u64,
        action: impl FnOnce(&mut O) -> Result<T, O::Error>,
    ) -> Result<(T, u64), Error<O::Error>> {
        self.operation(permit, ops, |ops| ops.verify_excluded(permit, ready))?;
        let (value, _) = self.operation(permit, ops, action)?;
        let ((), now) = self.operation(permit, ops, |ops| ops.verify_excluded(permit, ready))?;
        Ok((value, now))
    }

    fn member<E>(&mut self, permit: &StagePermit, idle: bool) -> Result<usize, Error<E>> {
        if idle {
            if permit.stage() != Stage::PreReset {
                return Err(Error::Authority);
            }
            if let Some(epoch) = self.epoch {
                if permit.serial() <= epoch.serial || epoch.member(permit).is_none() {
                    return Err(Error::Authority);
                }
                self.epoch = Some(Epoch {
                    serial: permit.serial(),
                    ..epoch
                });
            } else {
                if permit.setup() == permit.peer() {
                    return Err(Error::Authority);
                }
                self.epoch = Some(Epoch {
                    setups: [permit.setup(), permit.peer()],
                    serial: permit.serial(),
                });
            }
        }
        let epoch = self.epoch.ok_or(Error::Authority)?;
        if epoch.serial != permit.serial() {
            return Err(Error::Authority);
        }
        epoch.member(permit).ok_or(Error::Authority)
    }

    /// Advance one exact paired host request. Neither member is reported
    /// complete until the whole current stage's barriers are satisfied.
    ///
    /// # Errors
    /// Invalid permits, regressed or expired time, and failed/uncertain
    /// operations permanently invalidate this sequence.
    pub fn advance<O: Operations>(
        &mut self,
        permit: &StagePermit,
        ops: &mut O,
    ) -> Result<Advance, Error<O::Error>> {
        // Any early error leaves this original cursor faulted.
        let phase = core::mem::replace(&mut self.phase, Phase::Faulted);
        if matches!(phase, Phase::Faulted) {
            return Err(Error::Faulted);
        }
        let index = self.member(permit, matches!(phase, Phase::Idle))?;
        self.clock(permit, ops)?;
        let mut out = Advance {
            complete: false,
            wake_ns: None,
        };
        self.phase = match (permit.stage(), phase) {
            (Stage::PreReset, Phase::Idle) => {
                self.operation(permit, ops, |ops| ops.join(permit))?;
                self.pre(Pre::default(), index, permit, ops, &mut out)?
            }
            (Stage::PreReset, Phase::Pre(pre)) => self.pre(pre, index, permit, ops, &mut out)?,
            (Stage::PostResetStart, Phase::Pre(pre)) if pre.drained => {
                self.reset(Reset::default(), index, permit, ops, &mut out)?
            }
            (Stage::PostResetStart, Phase::Reset(reset)) => {
                self.reset(reset, index, permit, ops, &mut out)?
            }
            (Stage::PostResetComplete, Phase::Reset(reset)) if reset.peers == [true; 2] => {
                self.operation(permit, ops, |ops| ops.verify_retained(permit))?;
                self.complete(Complete::default(), index, permit, ops, &mut out)?
            }
            (Stage::PostResetComplete, Phase::Complete(complete)) => {
                self.complete(complete, index, permit, ops, &mut out)?
            }
            _ => return Err(Error::Authority),
        };
        Ok(out)
    }

    /// Confirm the original completed stage at the firmware ACK boundary.
    /// No completed host operation may be replayed. A failed readback or
    /// expired/foreign permit permanently invalidates the cursor.
    ///
    /// # Errors
    /// Invalid or incomplete stage, lost exclusion, or invalid clock.
    pub fn verify_ready<O: Operations>(
        &mut self,
        permit: &StagePermit,
        ops: &mut O,
    ) -> Result<(), Error<O::Error>> {
        let phase = core::mem::replace(&mut self.phase, Phase::Faulted);
        self.member(permit, false)?;
        self.clock(permit, ops)?;
        match (&phase, permit.stage()) {
            (Phase::Pre(pre), Stage::PreReset) if pre.drained => {
                if !self.operation(permit, ops, |ops| ops.drained(permit))?.0 {
                    return Err(Error::Authority);
                }
            }
            (Phase::Reset(reset), Stage::PostResetStart) if reset.peers == [true; 2] => {
                let [Some(a), Some(b)] = reset.disabled else {
                    return Err(Error::Authority);
                };
                self.operation(permit, ops, |ops| ops.verify_excluded(permit, a.max(b)))?;
            }
            (Phase::Complete(complete), Stage::PostResetComplete) if complete.resumed => {}
            _ => return Err(Error::Authority),
        }
        self.phase = phase;
        Ok(())
    }

    #[inline(never)]
    fn pre<O: Operations>(
        &mut self,
        mut pre: Pre,
        index: usize,
        permit: &StagePermit,
        ops: &mut O,
        out: &mut Advance,
    ) -> Result<Phase, Error<O::Error>> {
        if !pre.done[index] {
            let (progress, now) = self.operation(permit, ops, |ops| ops.pre_reset(permit))?;
            pre.done[index] = out.record(progress, now).is_some();
        }
        if pre.done == [true; 2] && !pre.drained {
            pre.drained = self.operation(permit, ops, |ops| ops.drained(permit))?.0;
        }
        out.complete = pre.drained;
        Ok(Phase::Pre(pre))
    }

    #[inline(never)]
    fn reset<O: Operations>(
        &mut self,
        mut reset: Reset,
        index: usize,
        permit: &StagePermit,
        ops: &mut O,
        out: &mut Advance,
    ) -> Result<Phase, Error<O::Error>> {
        if reset.disabled[index].is_none() {
            let (progress, now) = self.operation(permit, ops, |ops| ops.disable(permit))?;
            reset.disabled[index] = out.record(progress, now);
        }
        let [Some(a), Some(b)] = reset.disabled else {
            return Ok(Phase::Reset(reset));
        };
        let ready = a.max(b);
        if ready >= permit.deadline_ns() {
            return Err(Error::Deadline);
        }
        if self.clock(permit, ops)? < ready {
            out.wake(ready);
            return Ok(Phase::Reset(reset));
        }
        if !reset.detached[index] {
            let (progress, now) = self.operation(permit, ops, |ops| ops.retire_detached(permit))?;
            reset.detached[index] = out.record(progress, now).is_some();
        }
        if reset.detached != [true; 2] {
            return Ok(Phase::Reset(reset));
        }
        if !reset.excluded[index] {
            let (progress, now) = self.operation(permit, ops, |ops| ops.exclude(permit, ready))?;
            reset.excluded[index] = out.record(progress, now).is_some();
        }
        if reset.excluded != [true; 2] {
            return Ok(Phase::Reset(reset));
        }
        if !reset.published[index] {
            let (progress, now) =
                self.excluded_operation(permit, ops, ready, |ops| ops.retire_published(permit))?;
            reset.published[index] = out.record(progress, now).is_some();
        }
        if reset.published != [true; 2] {
            return Ok(Phase::Reset(reset));
        }
        if !reset.reconciled[index] {
            let (progress, now) =
                self.excluded_operation(permit, ops, ready, |ops| ops.reconcile(permit, ready))?;
            reset.reconciled[index] = out.record(progress, now).is_some();
        }
        if reset.reconciled != [true; 2] {
            return Ok(Phase::Reset(reset));
        }
        if !reset.local[index] {
            let ((), now) =
                self.excluded_operation(permit, ops, ready, |ops| ops.reconcile_local(permit))?;
            reset.local[index] = true;
            out.wake(now);
        }
        if reset.local != [true; 2] {
            return Ok(Phase::Reset(reset));
        }
        if !reset.restored[index] {
            let (progress, now) =
                self.excluded_operation(permit, ops, ready, |ops| ops.restore(permit, ready))?;
            reset.restored[index] = out.record(progress, now).is_some();
        }
        if reset.restored != [true; 2] {
            return Ok(Phase::Reset(reset));
        }
        if !reset.repopulated[index] {
            let (progress, now) =
                self.excluded_operation(permit, ops, ready, |ops| ops.repopulate(permit))?;
            reset.repopulated[index] = out.record(progress, now).is_some();
        }
        if reset.repopulated != [true; 2] {
            return Ok(Phase::Reset(reset));
        }
        if !reset.reo[index] {
            let (progress, now) =
                self.excluded_operation(permit, ops, ready, |ops| ops.reconcile_reo(permit))?;
            reset.reo[index] = out.record(progress, now).is_some();
        }
        if reset.reo != [true; 2] {
            return Ok(Phase::Reset(reset));
        }
        if !reset.peers[index] {
            let (progress, now) =
                self.excluded_operation(permit, ops, ready, |ops| ops.restore_peers(permit))?;
            reset.peers[index] = out.record(progress, now).is_some();
        }
        out.complete = reset.peers == [true; 2];
        Ok(Phase::Reset(reset))
    }

    #[inline(never)]
    fn complete<O: Operations>(
        &mut self,
        mut complete: Complete,
        index: usize,
        permit: &StagePermit,
        ops: &mut O,
        out: &mut Advance,
    ) -> Result<Phase, Error<O::Error>> {
        if !complete.done[index] {
            let (progress, now) = self.operation(permit, ops, |ops| ops.complete(permit))?;
            complete.done[index] = out.record(progress, now).is_some();
        }
        if complete.done == [true; 2] && !complete.resumed {
            self.operation(permit, ops, |ops| ops.resume(permit))?;
            complete.resumed = true;
        }
        out.complete = complete.resumed;
        Ok(Phase::Complete(complete))
    }
}
