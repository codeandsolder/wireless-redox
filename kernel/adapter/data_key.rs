// SPDX-License-Identifier: GPL-2.0-only
//! Retained process-context firmware key transaction for one native peer.
//! The upper MAC must close and drain the original packet/key users before
//! beginning. Only terminal WMI and REO receipts can reopen that gate.

use super::{ce, hif_start::Runtime, htc, monitor_control::now_ms};
use kernel::prelude::*;
use wireless_ath12k::{
    htc_ingress,
    key_program::{self, LinkStep, QueueStep, Transaction},
    peer::Single,
    reo::{self, Allocation, Tid},
    reo_peer::{COUNT, Ready},
    transport::{self, RetirementError},
    wmi_key,
};
use wireless_mac80211::rx_security::{Keys, Operation, Outcome, Scope};

const RESPONSE_MS: u64 = 5_000;

struct Steps(KVVec<QueueStep>);

impl AsRef<[QueueStep]> for Steps {
    fn as_ref(&self) -> &[QueueStep] {
        self.0.as_slice()
    }
}

impl AsMut<[QueueStep]> for Steps {
    fn as_mut(&mut self) -> &mut [QueueStep] {
        self.0.as_mut_slice()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Again,
    Wait,
    Finished(Outcome),
}

/// Original transaction owner, retained until finalization or group fence.
#[must_use = "retain through every terminal command receipt"]
pub(super) struct Owner {
    single: Single,
    ready: Ready,
    tx: Transaction<[Option<LinkStep>; 1], Steps>,
    current: KVVec<Allocation>,
    mapped: Option<htc::Pending>,
    unmapped: Option<RetirementError>,
    awaiting: Option<(wmi_key::Ticket, u64)>,
    aborting: bool,
}

impl Owner {
    #[inline(never)]
    pub(super) fn begin<P: htc::Protocol, K>(
        runtime: &Runtime<'_, P>,
        single: Single,
        arena: &ce::ReoArena,
        keys: &mut Keys<K>,
        operation: Operation,
    ) -> Result<KBox<Self>> {
        let output = KBox::new_uninit(GFP_KERNEL)?;
        let ready = arena.witness().map_err(|_| EBUSY)?;
        if arena.peer().link != single.link() || arena.peer().station != single.station() {
            return Err(EINVAL);
        }
        let pairwise = matches!(operation.identity().scope, Scope::Pairwise { .. });
        let mut current = KVVec::with_capacity(COUNT, GFP_KERNEL)?;
        let mut steps = KVVec::with_capacity(COUNT, GFP_KERNEL)?;
        if pairwise {
            for tid in (0..=16).filter_map(Tid::new) {
                let allocation = arena.queue(tid).ok_or(EBUSY)?.allocation();
                steps.push(QueueStep::new(allocation), GFP_KERNEL)?;
            }
        }
        // Allocation and storage preparation happen before group ingress.
        let tx = runtime.controller.peers().with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            runtime.lookup.validate_peer(peers, ready)?;
            Transaction::new(
                peers,
                single.station(),
                keys,
                operation,
                [None],
                Steps(steps),
            )
            .map_err(|_| EINVAL)
        })?;
        // Reserve scratch capacity for actual inventory revalidation at finish.
        current.clear();
        Ok(output.write(Self {
            single,
            ready,
            tx,
            current,
            mapped: None,
            unmapped: None,
            awaiting: None,
            aborting: false,
        }))
    }

    pub(super) fn abort(&mut self) {
        self.aborting = true;
        self.tx.abort();
    }

    fn retire_wmi(&mut self, receipt: Option<wmi_key::Receipt>) -> Result {
        self.tx.retire_wmi(receipt.ok_or(EIO)?).map_err(|_| EINVAL)
    }

    pub(super) fn expects_wmi(&self, receipt: wmi_key::Receipt) -> bool {
        self.awaiting.map(|(ticket, _)| ticket) == Some(receipt.ticket())
    }

    pub(super) fn wmi_complete(&mut self, receipt: wmi_key::Receipt) -> Result {
        if !self.expects_wmi(receipt) {
            return Err(EINVAL);
        }
        self.retire_wmi(Some(receipt))?;
        self.awaiting = None;
        Ok(())
    }

    pub(super) fn reo_complete(
        &mut self,
        arena: &mut ce::ReoArena,
        completion: &reo::Completion<reo::Ticket>,
    ) -> Result {
        let queue = (0..=16)
            .filter_map(Tid::new)
            .find(|tid| {
                arena
                    .queue(*tid)
                    .is_some_and(|queue| queue.allocation().id() == completion.owner.allocation())
            })
            .and_then(|tid| arena.queue_mut(tid))
            .ok_or(EINVAL)?;
        self.tx
            .complete_reo(queue, completion, now_ms())
            .map_err(|_| EINVAL)
    }

    pub(super) fn reo_recovery_abort(
        &mut self,
        arena: &mut ce::ReoArena,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        receipt: &reo::RecoveryAbort<reo::Ticket>,
    ) -> Result {
        let allocation = receipt.aborted().owner.allocation();
        let queue = (0..=16)
            .filter_map(Tid::new)
            .find(|tid| {
                arena
                    .queue(*tid)
                    .is_some_and(|queue| queue.allocation().id() == allocation)
            })
            .and_then(|tid| arena.queue_mut(tid))
            .ok_or(EINVAL)?;
        self.tx
            .abort_reo(queue, permit, receipt, now_ms())
            .map_err(|_| EINVAL)?;
        self.abort();
        Ok(())
    }

    #[inline(never)]
    fn publish<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result<Progress> {
        let pending = self.mapped.as_mut().ok_or(EIO)?;
        let Some(htc::Ticket::Key(ticket)) = pending.ticket() else {
            return Err(EIO);
        };
        if self.aborting {
            let receipt = runtime.controller.cancel(pending).map_err(|_| EIO)?;
            self.retire_wmi(receipt)?;
        } else {
            if !runtime
                .controller
                .publish(runtime.hif, pending)
                .map_err(|_| EIO)?
            {
                return Ok(Progress::Wait);
            }
            self.awaiting = Some((ticket, now_ms().saturating_add(RESPONSE_MS)));
        }
        self.mapped = None;
        Ok(Progress::Again)
    }

    #[inline(never)]
    fn prepare<P: htc::Protocol, K: AsRef<[u8]>>(
        &mut self,
        runtime: &Runtime<'_, P>,
        keys: &Keys<K>,
    ) -> Result<Progress> {
        match runtime
            .controller
            .prepare_key(&mut self.tx, keys, self.single.link())
        {
            Ok(pending) => {
                self.mapped = Some(pending);
                Ok(Progress::Again)
            }
            Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                transport::Error::NoCredits { .. }
                | transport::Error::Key(key_program::Error::Wmi(wmi_key::Error::Busy)),
            ))) => Ok(Progress::Wait),
            Err(htc::PrepareError::Mapping {
                reason,
                retirement,
                cancelled_key,
            }) => {
                self.unmapped = retirement;
                if let Some(receipt) = cancelled_key {
                    self.retire_wmi(Some(receipt))?;
                }
                Err(reason)
            }
            Err(_) => Err(EIO),
        }
    }

    #[inline(never)]
    fn program_reo<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        arena: &mut ce::ReoArena,
        allocation: Allocation,
    ) -> Result<Progress> {
        let queue = arena.queue_mut(allocation.tid()).ok_or(EBUSY)?;
        if queue.allocation() != allocation {
            return Err(EINVAL);
        }
        runtime.radio.command(|command| {
            let ring = command.ring()?;
            ring.refresh().map_err(|_| EIO)?;
            match self.tx.stage_reo(
                ring,
                queue,
                now_ms().saturating_mul(1_000_000),
                |io, slot, bytes| io.write(slot, 0, bytes),
            ) {
                Ok(()) => {
                    ring.publish();
                    Ok(Progress::Again)
                }
                Err(key_program::StageError::Queue(reo::QueueStageError::Submit(error)))
                    if matches!(
                        error.reason,
                        reo::StageFailure::State(reo::Error::RingFull | reo::Error::SlotBusy)
                    ) =>
                {
                    Ok(Progress::Wait)
                }
                Err(_) => Err(EIO),
            }
        })
    }

    #[inline(never)]
    fn finish<P: htc::Protocol, K>(
        &mut self,
        runtime: &Runtime<'_, P>,
        arena: &ce::ReoArena,
        keys: &mut Keys<K>,
    ) -> Result<Progress> {
        self.current.clear();
        if matches!(self.tx.operation().identity().scope, Scope::Pairwise { .. }) {
            for tid in (0..=16).filter_map(Tid::new) {
                self.current
                    .push(arena.queue(tid).ok_or(EBUSY)?.allocation(), GFP_KERNEL)?;
            }
        }
        let result = runtime.controller.peers().with_peers(|peers| {
            let peers = peers.ok_or(ENODEV)?;
            runtime.lookup.validate_peer(peers, self.ready)?;
            self.tx
                .finish(peers, keys, self.current.as_slice())
                .map(Progress::Finished)
                .map_err(|_| EIO)
        });
        if result.is_err() || matches!(result, Ok(Progress::Finished(Outcome::Unknown))) {
            runtime
                .controller
                .key_programming_fault(self.tx.operation());
        }
        result
    }

    pub(super) fn advance<P: htc::Protocol, K: AsRef<[u8]>>(
        &mut self,
        runtime: &Runtime<'_, P>,
        arena: &mut ce::ReoArena,
        keys: &mut Keys<K>,
    ) -> Result<Progress> {
        if let Some(retirement) = self.unmapped.take() {
            match runtime.controller.cancel_unmapped(retirement.reservation) {
                Ok(receipt) => self.retire_wmi(receipt)?,
                Err(failed) => {
                    self.unmapped = Some(failed);
                    return Err(EIO);
                }
            }
            return Ok(Progress::Again);
        }
        if self.mapped.is_some() {
            return self.publish(runtime);
        }
        if let Some((ticket, deadline)) = self.awaiting {
            if now_ms() >= deadline
                && let Some(receipt) = runtime
                    .controller
                    .key_timeout_if_pending(ticket)
                    .map_err(|_| EIO)?
            {
                self.wmi_complete(receipt)?;
                return Err(ETIMEDOUT);
            }
            return Ok(Progress::Wait);
        }
        runtime.check_reo_deadline(arena, now_ms())?;
        match self.tx.progress() {
            key_program::Progress::Wmi(link) if link == self.single.link() => {
                self.prepare(runtime, keys)
            }
            key_program::Progress::Wmi(_) => Err(EINVAL),
            key_program::Progress::Reo(allocation) => self.program_reo(runtime, arena, allocation),
            key_program::Progress::Awaiting => Ok(Progress::Wait),
            key_program::Progress::Finish => self.finish(runtime, arena, keys),
        }
    }

    pub(super) fn fail_fenced<K>(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::Quiesced,
        keys: &mut Keys<K>,
    ) -> Result {
        self.tx.fail_quiesced(proof, keys).map_err(|_| EINVAL)?;
        self.mapped = None;
        self.unmapped = None;
        self.awaiting = None;
        Ok(())
    }
}
