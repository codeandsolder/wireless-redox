// SPDX-License-Identifier: GPL-2.0-only
//! Prospective physical context reservation and explicit retuning fence.
//!
//! Old grants and prospective replacements may coexist as storage owners,
//! never as simultaneous incompatible permissions. Admission is closed before
//! the old producers are joined; new permission opens only after actual tune
//! acknowledgment and fresh regulatory validation.

use super::{
    Admission, CacState, Context, ContextId, Error, Grant, Operation, Owner, PolicyProvider,
    Record, Request, Ticket,
};

/// Exact physical context transition, scoped to the radio incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetuneId(ContextId);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Staged,
    Draining,
    Armed,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Retuning {
    target: Context,
    phase: Phase,
}

impl Retuning {
    pub(super) fn prospective(self, record: &Record) -> bool {
        record.grant.context.id == self.target.id
    }

    pub(super) const fn armed(self) -> bool {
        matches!(self.phase, Phase::Armed)
    }

    pub(super) fn retiring(self, record: &Record) -> bool {
        self.phase != Phase::Staged && !self.prospective(record)
    }
}

impl<P: PolicyProvider> Owner<'_, P> {
    pub(super) fn admissible(&self, record: &Record, now: u64) -> bool {
        record.live(now)
            && self.state.policy_open
            && !self.state.closed
            && self
                .state
                .retune
                .is_none_or(|change| !change.prospective(record) && !change.retiring(record))
    }

    fn retune(&self, id: RetuneId) -> Result<Retuning, Error> {
        self.state
            .retune
            .filter(|change| change.target.id == id.0)
            .ok_or(Error::Stale)
    }

    fn require_phase(&self, id: RetuneId, phase: Phase) -> Result<Retuning, Error> {
        let change = self.retune(id)?;
        if change.phase != phase {
            return Err(Error::Busy);
        }
        Ok(change)
    }

    fn check_retune(&mut self, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        if self.state.retune.is_some() {
            return Err(Error::Busy);
        }
        let mut old = self
            .grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .peekable();
        if old.peek().is_none()
            || old.any(|record| {
                !record.live(now) || matches!(record.cac, CacState::Reserved | CacState::Started(_))
            })
        {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Evaluate a hypothetical retune against the current RF authority.
    ///
    /// Advances the authority clock but allocates no context, ticket or
    /// grant. Other logical producers, announcement, actual retuning,
    /// capacity and monitoring still require their real transaction.
    ///
    /// # Errors
    /// Concurrent transition, absent live context, policy, evidence or DFS.
    pub fn preview_retune(&mut self, request: Request, now: u64) -> Result<Admission, Error> {
        self.check_retune(now)?;
        Ok(self.resolve_request(request, now)?.admission)
    }

    /// Reserve a prospective context and its first logical producer.
    ///
    /// The first request establishes the actual target tuning geometry.
    /// Additional compatible producers may be staged before arming.
    /// No prospective grant authorizes reception or transmission yet;
    /// the original admitted producers can continue during announcement.
    ///
    /// # Errors
    /// No existing live context, concurrent change, invalid target or
    /// inadequate grant capacity.
    pub fn begin_retune(&mut self, request: Request, now: u64) -> Result<(RetuneId, Grant), Error> {
        self.check_retune(now)?;
        let resolved = self.resolve_request(request, now)?;
        let grant = self.allocate_grant(request, resolved, None)?;
        self.state.retune = Some(Retuning {
            target: grant.context,
            phase: Phase::Staged,
        });
        Ok((RetuneId(grant.context.id), grant))
    }

    /// Stage another logical producer sharing the prospective physical context.
    ///
    /// # Errors
    /// Foreign or armed transition, incompatible geometry, exclusive CAC,
    /// invalid regulatory request or exhausted storage.
    pub fn stage_retune(
        &mut self,
        id: RetuneId,
        request: Request,
        now: u64,
    ) -> Result<Grant, Error> {
        self.advance(now)?;
        let change = self.require_phase(id, Phase::Staged)?;
        if matches!(request.operation, Operation::Cac(_))
            || change.target.channel.compatible(request.channel) != Some(change.target.channel)
            || self
                .grants
                .iter()
                .filter_map(|slot| slot.0.as_ref())
                .any(|record| {
                    change.prospective(record)
                        && (!record.live(now)
                            || matches!(record.cac, CacState::Reserved | CacState::Started(_)))
                })
        {
            return Err(Error::Busy);
        }
        let resolved = self.resolve_request(request, now)?;
        self.allocate_grant(request, resolved, Some(change.target))
    }

    fn recheck_target(&self, change: Retuning, record: &Record, now: u64) -> Result<(), Error> {
        if !change.prospective(record) || !record.live(now) {
            return Err(Error::Stale);
        }
        let resolved = self.resolve_request(record.grant.request, now)?;
        if resolved.admission != record.grant.admission || resolved.dfs_mask != record.dfs_mask {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn recheck_targets(&self, change: Retuning, now: u64) -> Result<(), Error> {
        let mut found = false;
        for record in self
            .grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(|record| change.prospective(record))
        {
            self.recheck_target(change, record, now)?;
            found = true;
        }
        if !found {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Inspect an exact prospective grant for staging and inventory checks.
    ///
    /// This does not authorize hardware reception, monitoring or transmission.
    /// Those require the ordinary live-grant validation after commit.
    ///
    /// # Errors
    /// Foreign, stale, revoked, expired or no longer admissible target.
    pub fn prospective_grant(
        &mut self,
        id: RetuneId,
        ticket: Ticket,
        now: u64,
    ) -> Result<&Grant, Error> {
        self.advance(now)?;
        let change = self.retune(id)?;
        let record = self.record(ticket)?;
        self.recheck_target(change, record, now)?;
        Ok(&record.grant)
    }

    /// Revalidate a replacement immediately before physical retune publication.
    /// This is not permission to transmit or start receive producers.
    ///
    /// # Errors
    /// The original context has not drained, or the target is no longer valid.
    pub fn prepared_retune_grant(
        &mut self,
        id: RetuneId,
        ticket: Ticket,
        now: u64,
    ) -> Result<&Grant, Error> {
        self.advance(now)?;
        let change = self.require_phase(id, Phase::Armed)?;
        self.recheck_targets(change, now)?;
        let record = self.record(ticket)?;
        self.recheck_target(change, record, now)?;
        Ok(&record.grant)
    }

    /// Close all original admission before joining the old physical producers.
    ///
    /// Old grant storage and actual detector ownership remain until individual
    /// drain acknowledgments. No replacement can be published at this stage.
    ///
    /// # Errors
    /// Foreign/armed transition or invalidated target policy.
    pub fn arm_retune(&mut self, id: RetuneId, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let mut change = self.require_phase(id, Phase::Staged)?;
        self.recheck_targets(change, now)?;
        change.phase = Phase::Draining;
        self.state.retune = Some(change);
        Ok(())
    }

    fn old_drained(&self, change: Retuning) -> bool {
        self.grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .all(|record| change.prospective(record))
    }

    /// Authorize the physical retune only after all original producers drain.
    ///
    /// The platform must keep TX/RX publication gated through the tune
    /// acknowledgment. This is not permission to start beacon/packet DMA.
    ///
    /// # Errors
    /// Stale transition, outstanding original owners or invalidated target.
    pub fn prepare_retune(&mut self, id: RetuneId, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let mut change = self.require_phase(id, Phase::Draining)?;
        if !self.old_drained(change) {
            return Err(Error::Busy);
        }
        self.recheck_targets(change, now)?;
        change.phase = Phase::Armed;
        self.state.retune = Some(change);
        Ok(())
    }

    /// Commit after the actual physical context change was acknowledged.
    ///
    /// Keep producers gated if validation fails. A DFS target additionally
    /// requires actual continuous detector acknowledgment before any TX.
    ///
    /// # Errors
    /// Stale or unprepared transaction, expired or revoked target evidence.
    pub fn commit_retune(&mut self, id: RetuneId, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let change = self.require_phase(id, Phase::Armed)?;
        self.recheck_targets(change, now)?;
        self.state.retune = None;
        Ok(())
    }

    fn remove_targets(&mut self, change: Retuning) {
        self.state.persistence_dirty = true;
        for slot in &mut *self.grants {
            if slot
                .0
                .as_ref()
                .is_some_and(|record| change.prospective(record))
            {
                slot.0 = None;
            }
        }
        self.state.retune = None;
    }

    /// Cancel before closing original admission or exposing target hardware.
    ///
    /// # Errors
    /// Foreign or already armed transition.
    pub fn cancel_retune(&mut self, id: RetuneId, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let change = self.require_phase(id, Phase::Staged)?;
        self.remove_targets(change);
        Ok(())
    }

    /// Abandon a closed transition after actual old and target producer drain.
    ///
    /// A rejected or ambiguous retune cannot resurrect an old grant. After
    /// physical fencing the platform can reserve a new context and restart
    /// affected logical owners with fresh identities.
    ///
    /// # Errors
    /// Foreign transition or outstanding old producer owners.
    pub fn abandon_retune_fenced(&mut self, id: RetuneId, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let change = self.retune(id)?;
        if change.phase == Phase::Staged || !self.old_drained(change) {
            return Err(Error::Busy);
        }
        self.remove_targets(change);
        Ok(())
    }
}
