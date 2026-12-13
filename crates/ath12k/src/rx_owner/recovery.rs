// SPDX-License-Identifier: GPL-2.0-only
//! Retain the original RX cookies and DMA mappings across paired UMAC reset.

use super::{Buffer, Mapping, Pool, REFILL_BYTES};
use crate::{
    cookie_pool::Storage,
    htt::umac_recovery::{Stage, StagePermit},
    srng::{Slot, Source, SourceIo},
    srng_hw::restore::Error,
};
use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Selecting,
    Ready,
    Posting,
    Complete,
    Faulted,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Cursor {
    serial: NonZeroU64,
    capacity: u32,
    next: usize,
    kept: u32,
    posted: u32,
    phase: Phase,
}

/// Progress republishing the original retained RX buffer inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Repost {
    /// More original slots need visiting.
    More,
    /// Exact number of original buffers successfully republished.
    Complete(u32),
}

impl<T, S: Storage<Buffer<T>>> Pool<T, S> {
    fn recovery_cursor<E>(
        &self,
        permit: &StagePermit,
        capacity: u32,
        begin: bool,
    ) -> Result<Cursor, Error<E>> {
        if permit.setup().boot() != self.boot()
            || permit.stage() != Stage::PostResetStart
            || capacity == 0
        {
            return Err(Error::Authority);
        }
        let serial = permit.serial();
        if let Some(old) = self.recovery {
            if old.phase == Phase::Faulted {
                return Err(Error::Faulted);
            }
            if old.serial == serial && old.capacity == capacity {
                return Ok(old);
            }
            if !begin || old.phase != Phase::Complete || serial <= old.serial {
                return Err(Error::Authority);
            }
        } else if !begin {
            return Err(Error::Authority);
        }
        Ok(Cursor {
            serial,
            capacity,
            next: 0,
            kept: 0,
            posted: 0,
            phase: Phase::Selecting,
        })
    }

    /// Select the first ring-capacity original refill owners. Surplus and
    /// streaming reinjection owners are transferred to caller scratch,
    /// never dropped while holding the pool lock. One call visits at most
    /// `slots_per_pass` slots, and stops before exceeding scratch capacity.
    ///
    /// Backend contract: both members' physical producers and old upper
    /// references are reconciled; there may be no late completions or
    /// ordinary reservations. This is not a terminal pool retirement.
    ///
    /// # Errors
    /// Wrong recovery stage/serial, stale reservation or occupied scratch.
    /// Even on failure the caller retains every returned owner.
    pub fn reconcile_refill(
        &mut self,
        permit: &StagePermit,
        capacity: u32,
        slots_per_pass: usize,
        scratch: &mut [Option<Buffer<T>>],
    ) -> Result<bool, Error<core::convert::Infallible>> {
        let mut cursor = self.recovery_cursor(permit, capacity, true)?;
        if cursor.phase != Phase::Selecting {
            return Ok(true);
        }
        if slots_per_pass == 0 || scratch.is_empty() || scratch.iter().any(Option::is_some) {
            return Err(Error::Ownership);
        }
        self.recovery = Some(Cursor {
            phase: Phase::Faulted,
            ..cursor
        });
        let count = self.slots.slot_count();
        let end = cursor.next.saturating_add(slots_per_pass).min(count);
        let mut output = scratch.iter_mut();
        while cursor.next < end {
            let entry = self
                .slots
                .recovery_slot(cursor.next)
                .map_err(|_| Error::Ownership)?;
            if let Some((identity, buffer)) = entry {
                if matches!(buffer.mapping, Mapping::Refill(_)) && cursor.kept < capacity {
                    cursor.kept += 1;
                } else {
                    let Some(slot) = output.next() else {
                        break;
                    };
                    let (_, owner) = self
                        .slots
                        .claim_published(identity.boot, identity.cookie, |_| true)
                        .map_err(|_| Error::Ownership)?;
                    *slot = Some(owner);
                }
            }
            cursor.next += 1;
        }
        if cursor.next == count {
            cursor.next = 0;
            cursor.phase = Phase::Ready;
        }
        self.recovery = Some(cursor);
        Ok(cursor.phase == Phase::Ready)
    }

    /// Repost the selected owners into the physically reconstructed ring.
    /// Retain the same cookie, host serial and mapped address; do not
    /// reserve new slots or perform a terminal claim. Bound each call's
    /// work by the number of visited slots, not the number of live owners.
    ///
    /// Backend contract: both original common refill rings are restored,
    /// firmware/external producers remain excluded, and all old packet
    /// references are reconciled. The writer must not publish the head.
    ///
    /// # Errors
    /// Wrong stage/serial, unexpected ring movement, inconsistent retained
    /// ownership or descriptor write failure. No uncertain batch is
    /// published or replayed; all remaining mapped owners stay retained.
    pub fn repost_refill<B: SourceIo, E>(
        &mut self,
        permit: &StagePermit,
        ring: &mut Source<B>,
        slots_per_pass: usize,
        mut write: impl FnMut(&mut B, Slot, &[u8; REFILL_BYTES]) -> Result<(), E>,
    ) -> Result<Repost, Error<E>> {
        let capacity = ring.geometry().capacity();
        let mut cursor = self.recovery_cursor(permit, capacity, false)?;
        if cursor.phase == Phase::Complete {
            return Ok(Repost::Complete(cursor.posted));
        }
        if !matches!(cursor.phase, Phase::Ready | Phase::Posting) {
            return Err(Error::Authority);
        }
        self.recovery = Some(Cursor {
            phase: Phase::Faulted,
            ..cursor
        });
        if slots_per_pass == 0
            || ring.geometry().stride_words() != 2
            || ring.staged() != 0
            || ring.outstanding() != cursor.posted
            || ring.consumed() != 0
            || ring.refresh().map_err(|_| Error::Readback)? != 0
        {
            return Err(Error::Readback);
        }
        let count = self.slots.slot_count();
        let end = cursor.next.saturating_add(slots_per_pass).min(count);
        for index in cursor.next..end {
            let Some((identity, buffer)) = self
                .slots
                .recovery_slot(index)
                .map_err(|_| Error::Ownership)?
            else {
                continue;
            };
            let Mapping::Refill(window) = buffer.mapping else {
                return Err(Error::Ownership);
            };
            if cursor.posted >= cursor.kept {
                return Err(Error::Ownership);
            }
            let wire = window
                .refill(identity.cookie, self.managers.refill())
                .map_err(|_| Error::Ownership)?;
            if !ring
                .stage(|io, slot| write(io, slot, &wire))
                .map_err(Error::Access)?
            {
                return Err(Error::Ownership);
            }
            cursor.posted += 1;
        }
        cursor.next = end;
        if end == count && cursor.posted != cursor.kept {
            return Err(Error::Ownership);
        }
        ring.publish();
        cursor.phase = if end == count {
            Phase::Complete
        } else {
            Phase::Posting
        };
        self.recovery = Some(cursor);
        Ok(if cursor.phase == Phase::Complete {
            Repost::Complete(cursor.posted)
        } else {
            Repost::More
        })
    }
}
