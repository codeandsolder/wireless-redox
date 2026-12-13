// SPDX-License-Identifier: GPL-2.0-only
//! Retained direct-switch recovery in the original paired firmware epoch.

use super::{
    AstSelection, Backend, Error, InitialIndices, OperationError, Owner, Phase, PortPhase,
    PortStorage, TxBuffer, TxPool,
};
use crate::{
    cookie_pool::Storage,
    htt::umac_recovery::{Completed, Setup, Stage, StagePermit},
};
use core::num::NonZeroU64;

/// Retained same-boot recovery of the original backend.
pub trait RecoveryBackend: Backend {
    /// Rebuild the original WLAN and EDMA cursors without replacing any
    /// mappings, register journals, VP reservations or cookie namespace.
    /// Both original members' physical exclusion and shared RX owner
    /// reconciliation must have completed for this exact permit. Clear
    /// stale AST overrides and restore original VP fields while routes
    /// remain closed. Local stop acknowledgment is not sufficient.
    ///
    /// # Errors
    /// Foreign or expired permit, incomplete exclusion, or ambiguous restore.
    fn recover(
        &mut self,
        context: &mut Self::Context<'_>,
        permit: &StagePermit,
    ) -> Result<InitialIndices, Self::Error>;

    /// Restart the same node after paired ring reconstruction and fresh
    /// refill. Revalidate physical authority and keep external route
    /// admission closed until the upper group readmits it.
    ///
    /// # Errors
    /// Foreign or expired permit, missing reconstruction or ambiguous enable.
    fn restart(
        &mut self,
        context: &mut Self::Context<'_>,
        permit: &StagePermit,
    ) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EpochStatus {
    Reconciling,
    Joined,
    Consumed,
    Completed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RecoveryEpoch {
    local: Setup,
    peer: Setup,
    serial: NonZeroU64,
    status: EpochStatus,
}

impl RecoveryEpoch {
    const fn new(permit: &StagePermit) -> Self {
        Self {
            local: permit.setup(),
            peer: permit.peer(),
            serial: permit.serial(),
            status: EpochStatus::Consumed,
        }
    }

    fn same_pair(self, other: Self) -> bool {
        self.local == other.local && self.peer == other.peer
    }

    fn matches(self, permit: &StagePermit) -> bool {
        let other = Self::new(permit);
        self.same_pair(other) && self.serial == other.serial
    }

    fn accepts(self, next: Self) -> bool {
        self.same_pair(next)
            && match self.status {
                EpochStatus::Reconciling => self.serial == next.serial,
                EpochStatus::Joined | EpochStatus::Consumed => false,
                EpochStatus::Completed => self.serial < next.serial,
            }
    }
}

impl<B: Backend, T, S: Storage<TxBuffer<T>>, P: PortStorage> Owner<B, T, S, P> {
    /// Reconcile a bounded prefix of the original dedicated TX pool.
    /// Both physical producer exclusions must be held. This never rebases
    /// a ring: the paired coordinator must first join shared RX ownership.
    /// No old cookie epoch or VP identity is recreated.
    ///
    /// # Errors
    /// Wrong phase, foreign/stale permit, outstanding detached owners,
    /// incomplete exclusion or rejected retirement.
    pub fn reconcile_recovery_tx(
        &mut self,
        context: &mut B::Context<'_>,
        permit: &StagePermit,
        slots_per_pass: usize,
        retire: impl FnMut(TxBuffer<T>) -> Result<(), TxBuffer<T>>,
    ) -> Result<bool, OperationError<B::Error>> {
        if self.phase != Phase::Fenced
            || self.cleaning != 0
            || self.rx_uncertain
            || self.tx.as_deref().is_none_or(|tx| tx.reset_retired)
            || slots_per_pass == 0
        {
            return Err(Error::Phase.into());
        }
        let epoch = RecoveryEpoch::new(permit);
        if permit.stage() != Stage::PostResetStart
            || epoch.local.boot() != self.boot
            || !self.group.contains(epoch.peer.boot())
            || epoch.local.boot().device == epoch.peer.boot().device
            || self.group.boots().iter().flatten().count() != 2
            || self.recovery.is_some_and(|prior| !prior.accepts(epoch))
        {
            return Err(Error::Identity.into());
        }
        // Latch the attempted epoch and close ordinary operations before
        // any fallible transfer. Only a successful bounded prefix permits
        // another pass at this exact original permit.
        self.recovery = Some(epoch);
        self.phase = Phase::Faulted;
        self.verify_recovery_fence(context)?;
        let joined = self
            .tx
            .as_deref_mut()
            .ok_or(Error::Missing)?
            .pool
            .reconcile_tx(permit, slots_per_pass, retire)
            .map_err(OperationError::Ownership)?;
        self.verify_recovery_fence(context)?;
        if joined && !self.packets_joined() {
            return Err(Error::Phase.into());
        }
        self.recovery.as_mut().ok_or(Error::Missing)?.status = if joined {
            EpochStatus::Joined
        } else {
            EpochStatus::Reconciling
        };
        self.phase = Phase::Fenced;
        Ok(joined)
    }

    /// Reconstruct the stopped node after BOTH members have reconciled
    /// their old TX, shared RX and detached completion owners. The caller
    /// holds the original physical exclusions throughout this operation.
    ///
    /// # Errors
    /// Missing exact TX join, foreign permit, lost fence or failed restore.
    pub fn restore_recovery(
        &mut self,
        context: &mut B::Context<'_>,
        permit: &StagePermit,
    ) -> Result<(), OperationError<B::Error>>
    where
        B: RecoveryBackend,
    {
        if self.phase != Phase::Fenced || !self.packets_joined() {
            return Err(Error::Phase.into());
        }
        if permit.stage() != Stage::PostResetStart
            || !self
                .recovery
                .is_some_and(|epoch| epoch.status == EpochStatus::Joined && epoch.matches(permit))
        {
            return Err(Error::Identity.into());
        }
        self.recovery.as_mut().ok_or(Error::Missing)?.status = EpochStatus::Consumed;
        self.phase = Phase::Faulted;
        self.verify_recovery_fence(context)?;
        // Every old route projection and AST transaction is invalidated,
        // including an installed AP port with no search slot.
        let revision = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = revision.get();
        for state in self
            .ports_mut()
            .iter_mut()
            .filter_map(|slot| slot.0.as_mut())
        {
            state.route_revision = revision;
            if state.phase != PortPhase::Detaching {
                state.phase = if state.port.search().is_some() {
                    PortPhase::Closed
                } else {
                    PortPhase::Installed(AstSelection::Clear)
                };
            }
        }
        let result = self.backend()?.recover(context, permit);
        let reply = self.operation(result)?;
        let rings = self.rings;
        if self.backend()?.rings() != Some(&rings) {
            return Err(Error::Identity.into());
        }
        self.initial = Some((
            self.rings.tcl.words(reply.tcl_head)?,
            self.rings.reo.words(reply.reo_tail)?,
        ));
        self.phase = Phase::Recovering;
        Ok(())
    }

    fn verify_recovery_fence(
        &mut self,
        context: &mut B::Context<'_>,
    ) -> Result<(), OperationError<B::Error>> {
        let result = self.backend()?.fenced(context);
        if self.operation(result)? {
            Ok(())
        } else {
            Err(Error::Phase.into())
        }
    }

    /// Whether this exact original post-reset-start still owns the
    /// stopped, reconstructed node's refill transaction.
    #[must_use = "qualify the retained refill operation"]
    pub fn recovery_prepared(&self, permit: &StagePermit) -> bool {
        self.phase == Phase::Recovering
            && permit.stage() == Stage::PostResetStart
            && self.recovery.is_some_and(|epoch| epoch.matches(permit))
    }

    /// Consume the exact retained recovery at paired post-reset-complete.
    /// Fresh RXFILL owners must already have been published; the backend
    /// verifies the actual prefix and both original producer authorities.
    ///
    /// # Errors
    /// Missing fresh refill, foreign stage/serial, or failed restart.
    pub fn restart(
        &mut self,
        context: &mut B::Context<'_>,
        permit: &StagePermit,
    ) -> Result<(), OperationError<B::Error>>
    where
        B: RecoveryBackend,
    {
        if self.phase != Phase::Recovering || self.tx.as_deref().is_none_or(TxPool::empty) {
            return Err(Error::Phase.into());
        }
        if permit.stage() != Stage::PostResetComplete
            || !self.recovery.is_some_and(|epoch| epoch.matches(permit))
        {
            return Err(Error::Identity.into());
        }
        self.phase = Phase::Faulted;
        let result = self.backend()?.restart(context, permit);
        self.operation(result)?;
        self.phase = Phase::RecoveryStarted;
        Ok(())
    }

    /// Readmit ordinary node operations only once both original firmware
    /// members consumed their final acknowledgements. External forwarding
    /// still requires the original upper route qualification.
    ///
    /// # Errors
    /// Foreign or stale completion, or no successful retained restart.
    pub fn readmit(&mut self, completed: Completed) -> Result<(), Error> {
        if self.phase != Phase::RecoveryStarted {
            return Err(Error::Phase);
        }
        let epoch = self.recovery.as_mut().ok_or(Error::Missing)?;
        if !completed.contains(epoch.local, epoch.peer, epoch.serial) {
            return Err(Error::Identity);
        }
        epoch.status = EpochStatus::Completed;
        self.phase = Phase::Running;
        Ok(())
    }
}
