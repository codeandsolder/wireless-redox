// SPDX-License-Identifier: GPL-2.0-only
//! Reconcile the original radio-wide upper REO ownership inventory.

use super::{Accounting, Data, Runtime, htc};
use crate::data_peer;
use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    time::{ClockSource, Monotonic},
};
use wireless_ath12k::{
    htt::umac_recovery::{Setup, Stage, StagePermit},
    reo,
};

impl Accounting {
    /// Walk the original stable BSS/peer slots, including vacant slots.
    /// Starting at a retained index does not rescan preceding owners.
    pub(super) fn physical_owners_from(
        &mut self,
        offset: usize,
    ) -> impl Iterator<Item = Option<&mut data_peer::Owner>> {
        let local = offset.min(self.bsses.len());
        let remote = offset
            .saturating_sub(self.bsses.len())
            .min(self.peers.len());
        Iterator::chain(
            self.bsses[local..]
                .iter_mut()
                .map(|slot| slot.as_mut().and_then(|bss| bss.local_mut())),
            self.peers[remote..]
                .iter_mut()
                .map(|slot| slot.as_mut().map(|peer| peer.control.owners().0)),
        )
    }

    fn physical_slots(&self) -> Result<usize> {
        self.bsses
            .len()
            .checked_add(self.peers.len())
            .ok_or(EOVERFLOW)
    }
}

/// A cursor over the original upper owner inventory, not another peer
/// registry. The original Core and paired recovery exclude topology changes.
#[derive(Clone, Copy)]
pub(super) struct Cursor {
    local: Setup,
    peer: Setup,
    serial: NonZeroU64,
    next: usize,
    faulted: bool,
}

impl Cursor {
    fn new(permit: &StagePermit) -> Self {
        Self {
            local: permit.setup(),
            peer: permit.peer(),
            serial: permit.serial(),
            next: 0,
            faulted: false,
        }
    }

    fn bind(&mut self, permit: &StagePermit, end: usize) -> Result {
        if self.faulted
            || self.local != permit.setup()
            || self.peer != permit.peer()
            || self.next > end
            || permit.serial() < self.serial
        {
            return Err(EINVAL);
        }
        if permit.serial() != self.serial {
            if self.next != end {
                return Err(EBUSY);
            }
            *self = Self::new(permit);
        }
        Ok(())
    }
}

impl Data {
    pub(super) fn reo_owner(
        &mut self,
        allocation: reo::AllocationId,
    ) -> Result<&mut data_peer::Owner> {
        if allocation.boot != self.boot {
            return Err(EINVAL);
        }
        self.accounting
            .physical_owners_from(0)
            .flatten()
            .find(|owner| owner.owns_reo(allocation))
            .ok_or(ENODEV)
    }

    /// Retire the exact original upper command obligation, not a new
    /// completion or a newly allocated peer.
    pub(in super::super) fn reo_recovery_abort(
        &mut self,
        permit: &StagePermit,
        receipt: &reo::RecoveryAbort<reo::Ticket>,
    ) -> Result {
        if self.closed
            || permit.setup().boot() != self.boot
            || permit.stage() != Stage::PostResetStart
        {
            return Err(EINVAL);
        }
        let ticket = receipt.aborted().owner;
        if matches!(ticket.operation(), reo::Operation::Flush { .. })
            && let Some(arena) = self.flush_owner(ticket.allocation())
        {
            return arena
                .abort_for_recovery(permit, receipt, crate::monitor_control::now_ms())
                .map_err(|_| EINVAL);
        }
        self.reo_owner(ticket.allocation())?
            .reo_recovery_abort(permit, receipt)
    }

    /// Bounded restoration of the original peer/TID owners. Keep the
    /// original Core lock and HIF resource lease during each pass, and
    /// do not reopen host admission before paired completion.
    ///
    /// # Safety
    /// The caller holds the paired physical exclusion and original upper
    /// command admission closed, both REO namespaces have been rebuilt
    /// and all exact abort receipts reconciled. The peer arenas cannot
    /// change between passes under that original recovery authority.
    #[inline(never)]
    pub(in super::super) unsafe fn restore_reo_for_recovery<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        permit: &StagePermit,
    ) -> Result<bool> {
        if self.closed
            || runtime.controller.boot() != self.boot
            || permit.setup().boot() != self.boot
            || permit.stage() != Stage::PostResetStart
        {
            return Err(EINVAL);
        }
        let attached = self.accounting.physical_slots()?;
        let end = attached.checked_add(self.flushes.len()).ok_or(EOVERFLOW)?;
        let cursor = self.reo_restore.get_or_insert_with(|| Cursor::new(permit));
        cursor.bind(permit, end)?;
        // An unsuccessful operation cannot repeat a prefix of restored
        // physical descriptors. Only an observed successful pass advances.
        cursor.faulted = true;
        for _ in 0..32 {
            if u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)? >= permit.deadline_ns() {
                return Err(ETIMEDOUT);
            }
            if cursor.next == end {
                break;
            }
            if cursor.next >= attached {
                if let Some(arena) = self.flushes[cursor.next - attached].as_deref_mut() {
                    // The station ID may already identify a different peer.
                    // Check the real lookup has no references to this arena.
                    // No detached queue can be reinstalled or rewritten.
                    let restored = runtime.controller.peers().with_peers(|peers| {
                        // SAFETY: same exclusion as the attached owner below.
                        unsafe {
                            runtime.lookup.restore_peer_next(permit, peers.ok_or(ENODEV)?, arena)
                        }
                    })?;
                    if restored {
                        return Err(EIO);
                    }
                }
            } else if let Some(owner) = self
                .accounting
                .physical_owners_from(cursor.next)
                .next()
                .flatten()
            {
                // SAFETY: inherited paired physical and upper ownership
                // contract; the original peer arena verifies its exact
                // coherent lookup/reference before restoring each TID.
                if unsafe { owner.restore_reo_for_recovery(runtime, permit) }? {
                    continue;
                }
            }
            cursor.next += 1;
        }
        cursor.faulted = false;
        Ok(cursor.next == end)
    }
}
