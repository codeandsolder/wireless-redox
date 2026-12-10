// SPDX-License-Identifier: GPL-2.0-only
//! Original upper REO owner reconciliation after same-boot reconstruction.

use super::{Owner, now_ms};
use kernel::prelude::*;
use wireless_ath12k::{htt::umac_recovery::StagePermit, reo};

impl Owner {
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
