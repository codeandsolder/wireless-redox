// SPDX-License-Identifier: GPL-2.0-only
//! Cache-only REO retirement for stations that no longer own a lookup slot.

use super::{Data, Outcome, Runtime, Single, exact_peer, htc, reo};
use crate::{ce::ReoArena, hif_start::REO_TIMEOUT_MS, monitor_control::now_ms};
use kernel::prelude::*;

impl Data {
    /// Full inventory falls back to the original synchronous drain. Never
    /// take the arena out of its peer before reserving independent storage.
    pub(in super::super) fn defer_flushes(&mut self, identity: Single) -> Outcome<bool> {
        let Some(slot) = self.flushes.iter_mut().find(|slot| slot.is_none()) else {
            return Ok(false);
        };
        let peer = exact_peer(&mut self.accounting.peers, identity)?;
        *slot = peer.control.owners().0.take_flushes();
        Ok(slot.is_some())
    }

    pub(super) fn flush_owner(&mut self, allocation: reo::AllocationId) -> Option<&mut ReoArena> {
        self.flushes
            .iter_mut()
            .flatten()
            .find(|arena| arena.allocation_tid(allocation).is_some())
            .map(|arena| &mut **arena)
    }

    /// Service at most one peer's worth of commands per pass. Each ticket
    /// retains its own deadline while awaiting the physical status ring.
    #[inline(never)]
    pub(in super::super) fn advance_flushes<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result<Option<u64>> {
        if self.closed || self.boot != runtime.controller.boot() {
            return Err(ENODEV);
        }
        let now = now_ms();
        let mut budget = wireless_ath12k::reo_peer::COUNT;
        let mut next = None;
        for slot in self.flushes.iter_mut() {
            let Some(arena) = slot.as_deref_mut() else {
                continue;
            };
            if arena.drained() {
                drop(arena.reclaim().ok_or(EIO)?);
                *slot = None;
                continue;
            }
            let mut deadline = arena.flush_deadline(REO_TIMEOUT_MS).ok_or(EIO)?;
            while deadline <= now && budget != 0 {
                if !runtime.advance_reo(arena, now)? {
                    // The command ring is busy or a status already left it.
                    deadline = now.saturating_add(1);
                    break;
                }
                budget -= 1;
                deadline = arena.flush_deadline(REO_TIMEOUT_MS).ok_or(EIO)?;
            }
            next = Some(next.unwrap_or(u64::MAX).min(deadline));
        }
        Ok(next)
    }
}
