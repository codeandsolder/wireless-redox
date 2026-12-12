// SPDX-License-Identifier: GPL-2.0-only
//! Paired reversible cache diagnostic. A failure on one original member
//! must not strand the other member's successfully blocked cache.

use super::{CacheFlush, CacheProgress, CacheRestore, RestoreProgress};
use crate::dp_hw::observation::ReoCacheBlock;

/// Failure of one original member. Retained until physical retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeFailure<E> {
    /// Original command, status, mapping or readback failure.
    Access(E),
    /// Backend did not finish within the original monotonic deadline.
    Deadline,
    /// Receipt did not identify this member or original cache state.
    Foreign,
}

/// Terminal outcome of an individual original member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberResult<E> {
    /// Exact flush and unblock succeeded; original block state restored.
    Restored(CacheRestore),
    /// Original owners are still retained after this failure.
    Failed {
        /// Successful flush, if obtained before the failure.
        flush: Option<CacheFlush>,
        /// Why the original diagnostic failed.
        reason: ProbeFailure<E>,
    },
    /// A previously successful restoration lost its revalidation.
    Invalidated {
        /// Exact historical restoration, including the original flush.
        restoration: CacheRestore,
        /// Why the original restoration could no longer be confirmed.
        reason: ProbeFailure<E>,
    },
}

#[derive(Clone, Copy, Debug)]
enum Member<E> {
    Flushing,
    Flushed(CacheFlush),
    Terminal(MemberResult<E>),
}

/// Pair-wide progress. No outcome grants a terminal DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeProgress {
    /// One or more original flush/unblock operations remain pending.
    Waiting,
    /// Both original members restored their own cache state.
    Restored,
    /// Both members reached terminal outcomes, at least one failed.
    /// Successful peer restoration is retained and inspectable.
    Failed,
}

/// Exact original pair and bounded flush/restore transaction. Once one
/// member returns a successful flush, the restoration phase will still
/// run for that member even when its peer fails or times out.
#[derive(Debug)]
pub struct CacheProbe<E> {
    original: [ReoCacheBlock; 2],
    members: [Member<E>; 2],
    flush_deadline: u64,
    restore_budget: u64,
    restore_deadline: Option<u64>,
}

impl<E: Copy> CacheProbe<E> {
    /// Capture both original unblocked words before either command.
    /// A separate restore budget allows rollback after a peer timeout.
    ///
    /// Returns None for an invalid/duplicate member or empty budget.
    #[must_use = "retain both original cache baselines and fixed deadlines"]
    pub fn new(
        original: [ReoCacheBlock; 2],
        flush_deadline: u64,
        restore_budget: u64,
    ) -> Option<Self> {
        if original[0].boot().device == original[1].boot().device
            || original
                .iter()
                .any(|sample| sample.entire_blocked() != Some(false))
            || restore_budget == 0
        {
            return None;
        }
        Some(Self {
            original,
            members: [Member::Flushing; 2],
            flush_deadline,
            restore_budget,
            restore_deadline: None,
        })
    }

    /// Original pre-publication physical samples.
    #[must_use = "recheck the original physical baseline"]
    pub const fn original(&self) -> [ReoCacheBlock; 2] {
        self.original
    }

    /// Original member's terminal outcome, including partial-pair success.
    #[must_use = "inspect the retained original member outcome"]
    pub fn result(&self, member: usize) -> Option<&MemberResult<E>> {
        match self.members.get(member)? {
            Member::Terminal(result) => Some(result),
            _ => None,
        }
    }

    /// Current terminal pair receipt, if both were restored.
    #[must_use = "require both original restored receipts"]
    pub fn restored(&self) -> Option<[&CacheRestore; 2]> {
        match [self.result(0)?, self.result(1)?] {
            [MemberResult::Restored(a), MemberResult::Restored(b)] => Some([a, b]),
            _ => None,
        }
    }

    const fn failure(flush: Option<CacheFlush>, reason: ProbeFailure<E>) -> Member<E> {
        Member::Terminal(MemberResult::Failed { flush, reason })
    }

    /// Reobserve both restored original lanes and compare exact receipts.
    ///
    /// The caller joins the actual status snapshot and rechecks the
    /// physical readback/source cursor under the original group barrier.
    /// Any failed revalidation is terminal, even if a later sample agrees.
    /// Historical successful receipts remain inspectable.
    #[must_use = "do not progress to OFF after failed paired revalidation"]
    pub fn revalidate(
        &mut self,
        mut observe: impl FnMut(usize) -> Result<CacheRestore, E>,
    ) -> bool {
        if self.restored().is_none() {
            return false;
        }
        for (index, member) in self.members.iter_mut().enumerate() {
            let Member::Terminal(MemberResult::Restored(previous)) = *member else {
                continue;
            };
            let reason = match observe(index) {
                Ok(current) if current == previous => continue,
                Ok(_) => ProbeFailure::Foreign,
                Err(error) => ProbeFailure::Access(error),
            };
            *member = Member::Terminal(MemberResult::Invalidated {
                restoration: previous,
                reason,
            });
        }
        self.restored().is_some()
    }

    /// Advance each still-pending original member at most once.
    /// Flushes finish (success or failure) before any unblocks start.
    /// Unblocks each receive a fresh, shared, bounded deadline. Never
    /// restart a terminal member or extend an existing deadline.
    #[inline(never)]
    pub fn advance(
        &mut self,
        now: u64,
        mut flush: impl FnMut(usize, ReoCacheBlock, u64) -> Result<CacheProgress, E>,
        mut restore: impl FnMut(usize, u64) -> Result<RestoreProgress, E>,
    ) -> ProbeProgress {
        if self.members.iter().any(|m| matches!(m, Member::Flushing)) {
            for (index, member) in self.members.iter_mut().enumerate() {
                if !matches!(member, Member::Flushing) {
                    continue;
                }
                let original = self.original[index];
                *member = if now >= self.flush_deadline {
                    Self::failure(None, ProbeFailure::Deadline)
                } else {
                    match flush(index, original, self.flush_deadline) {
                        Ok(CacheProgress::Waiting) => Member::Flushing,
                        Ok(CacheProgress::Complete(receipt))
                            if receipt.boot() == original.boot() =>
                        {
                            Member::Flushed(receipt)
                        }
                        Ok(CacheProgress::Complete(_)) => {
                            Self::failure(None, ProbeFailure::Foreign)
                        }
                        Err(error) => Self::failure(None, ProbeFailure::Access(error)),
                    }
                };
            }
            // Start the restore budget from the next actual monotonic
            // pass, not from before a potentially slow flush pass.
            return ProbeProgress::Waiting;
        }
        if self.members.iter().any(|m| matches!(m, Member::Flushed(_))) {
            let deadline = *self
                .restore_deadline
                .get_or_insert_with(|| now.saturating_add(self.restore_budget));
            for (index, member) in self.members.iter_mut().enumerate() {
                let Member::Flushed(flush) = *member else {
                    continue;
                };
                *member = if now >= deadline {
                    Self::failure(Some(flush), ProbeFailure::Deadline)
                } else {
                    match restore(index, deadline) {
                        Ok(RestoreProgress::Waiting) => Member::Flushed(flush),
                        Ok(RestoreProgress::Complete(receipt))
                            if receipt.flush() == flush
                                && receipt.original() == self.original[index] =>
                        {
                            Member::Terminal(MemberResult::Restored(receipt))
                        }
                        Ok(RestoreProgress::Complete(_)) => {
                            Self::failure(Some(flush), ProbeFailure::Foreign)
                        }
                        Err(error) => Self::failure(Some(flush), ProbeFailure::Access(error)),
                    }
                };
            }
        }
        if self.restored().is_some() {
            ProbeProgress::Restored
        } else if self
            .members
            .iter()
            .all(|member| matches!(member, Member::Terminal(_)))
        {
            ProbeProgress::Failed
        } else {
            ProbeProgress::Waiting
        }
    }
}
