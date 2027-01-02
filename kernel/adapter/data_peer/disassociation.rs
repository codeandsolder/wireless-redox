// SPDX-License-Identifier: GPL-2.0-only
//! Retire the original association's queues without deleting its peer map.

use super::{Owner, Phase, Progress, Purpose, Runtime, Snapshot, ce, htc, now_ms, retry};
use kernel::prelude::*;

impl Owner {
    /// Move only the cache-flush tail of a remote deletion. Admission is
    /// closed, every original reference is unlinked and all queue deletions
    /// have completed. The recipient retains the actual DMA allocation.
    pub(crate) fn take_flushes(&mut self) -> Option<KBox<ce::ReoArena>> {
        if self.purpose != Purpose::Remote || !self.closing || !self.drained {
            return None;
        }
        self.queues
            .as_ref()?
            .flush_deadline(crate::hif_start::REO_TIMEOUT_MS)?;
        self.queues.take()
    }

    /// Start association retirement while retaining the live map for key
    /// removal. The AP frontend closes its original admission before calling.
    pub(crate) fn begin_disassociation<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result {
        let state = self.snapshot(runtime)?;
        if self.purpose != Purpose::Remote
            || self.closing
            || self.disassociating
            || self.drained
            || self.retired
            || self.key.is_some()
            || self.ba.is_some()
            || self.mapped.is_some()
            || self.unmapped.is_some()
            || self.awaiting.is_some()
            || state.busy
            || !state.associated
            || !matches!(state.phase, Phase::Mapped | Phase::Live)
        {
            return Err(EBUSY);
        }
        self.disassociating = true;
        Ok(())
    }

    /// Drive the same real detach/flush/reclaim path as peer deletion.
    /// None means every queue allocation has been returned.
    pub(super) fn retire_queues<P: htc::Protocol>(
        &mut self,
        runtime: &mut Runtime<'_, P>,
    ) -> Result<Option<Progress>> {
        if let Some(queues) = self.queues.as_deref_mut() {
            let now = now_ms();
            if runtime.detach_reo(queues, now)? || runtime.advance_reo(queues, now)? {
                return Ok(Some(Progress::Again));
            }
            if !queues.drained() {
                return Ok(Some(retry()));
            }
            drop(queues.reclaim().ok_or(EIO)?);
            self.queues = None;
        }
        Ok(None)
    }

    pub(super) fn advance_disassociation<P: htc::Protocol>(
        &mut self,
        runtime: &mut Runtime<'_, P>,
        state: Snapshot,
    ) -> Result<Progress> {
        if !self.drained {
            return Ok(Progress::Drain);
        }
        if state.phase != Phase::Mapped || state.associated || state.busy {
            return Err(EIO);
        }
        if let Some(progress) = self.retire_queues(runtime)? {
            return Ok(progress);
        }
        self.disassociating = false;
        self.drained = false;
        Ok(Progress::Disassociated)
    }
}
