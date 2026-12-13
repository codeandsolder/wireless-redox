// SPDX-License-Identifier: GPL-2.0-only
//! Original upper REO owner reconciliation after same-boot reconstruction.

use super::{Owner, Runtime, htc, now_ms};
use kernel::prelude::*;
use wireless_ath12k::{htt::umac_recovery::StagePermit, reo};

impl Owner {
    /// Restore one original attached QoS TID in the retained arena.
    /// True means one TID was restored; false means this original peer
    /// has no remaining descriptor work. Do not reopen normal admission.
    ///
    /// # Safety
    /// The group holds both matching post-reset requests, producer
    /// exclusion, old packet/REO owner reconciliation and the original
    /// upper peer serialization. The authenticated host key and replay
    /// state remains retained, independent of the reset hardware PN.
    #[inline(never)]
    pub(crate) unsafe fn restore_reo_for_recovery<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        permit: &StagePermit,
    ) -> Result<bool> {
        self.check_boot(runtime)?;
        if permit.setup().boot() != self.boot
            || permit.stage() != wireless_ath12k::htt::umac_recovery::Stage::PostResetStart
        {
            return Err(EINVAL);
        }
        let Some(arena) = self.queues.as_deref_mut() else {
            return Ok(false);
        };
        if self.retired || arena.peer().link != self.single.link() {
            return Err(EINVAL);
        }
        runtime.controller.peers().with_peers(|peers| {
            // SAFETY: inherited paired exclusion and original upper
            // peer serialization; lookup verifies actual coherent slots.
            unsafe {
                runtime
                    .lookup
                    .restore_peer_next(permit, peers.ok_or(ENODEV)?, arena)
            }
        })
    }

    /// Apply a retained recovery receipt to its exact upper owner.
    /// The group process owner serializes the original peer/VDEV/key
    /// inventory and calls this outside completion-ring locks. Only
    /// acknowledge the command slot after this succeeds.
    #[inline(never)]
    pub(crate) fn reo_recovery_abort(
        &mut self,
        permit: &StagePermit,
        receipt: &reo::RecoveryAbort<reo::Ticket>,
    ) -> Result {
        let ticket = receipt.aborted().owner;
        if permit.setup().boot() != self.boot || ticket.allocation().boot != self.boot {
            return Err(EINVAL);
        }
        match ticket.operation() {
            reo::Operation::ConfigureReplay { .. } => self
                .key
                .as_deref_mut()
                .ok_or(ENODEV)?
                .reo_recovery_abort(self.queues.as_deref_mut().ok_or(ENODEV)?, permit, receipt),
            reo::Operation::ConfigureBlockAck { .. } | reo::Operation::ObserveBlockAck { .. } => {
                self.ba_recovery_abort(permit, receipt)
            }
            reo::Operation::Delete { .. } | reo::Operation::Flush { .. } => {
                if !self.drained {
                    return Err(EBUSY);
                }
                self.queues
                    .as_deref_mut()
                    .ok_or(ENODEV)?
                    .abort_for_recovery(permit, receipt, now_ms())
                    .map_err(|_| EINVAL)
            }
        }
    }
}
