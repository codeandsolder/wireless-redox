// SPDX-License-Identifier: GPL-2.0-only
//! Single outstanding transaction per exact peer/link. Physical DMA
//! retirement is independent of command status and feedback completeness.

use super::{Control, Error, Feedback, Geometry, MAX_SEGMENT_BYTES, Report, Result, SEGMENTS};
use crate::telemetry::{Scope, Stamp};
use core::num::NonZeroU64;

/// Exact peer, channel and capability incarnations. The transport must
/// distinguish every retune, association replacement and capability change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Original device/radio/interface/link/peer incarnation.
    pub scope: Scope,
    /// Association incarnation, distinct from a reusable peer table index.
    pub association: NonZeroU64,
    /// Channel/residency generation.
    pub channel: NonZeroU64,
    /// Negotiated capability generation.
    pub capability: NonZeroU64,
    /// Nonreused owner incarnation across destruction/recreation.
    pub owner: NonZeroU64,
}

impl Identity {
    pub(super) const fn valid(self) -> bool {
        self.scope.interface.is_some() && self.scope.link.is_some() && self.scope.peer.is_some()
    }
}

/// A host-qualified sounding request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    /// Exact peer and channel configuration.
    pub identity: Identity,
    /// Expected report geometry, independently determined before submission.
    pub geometry: Geometry,
    /// Original submission time, in a qualified monotonic clock.
    pub started: Stamp,
    /// Maximum time to wait for complete feedback and command status.
    pub timeout_ns: NonZeroU64,
}

/// Exact transaction identity, not merely the six-bit on-air dialog token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    identity: Identity,
    serial: NonZeroU64,
}

impl Ticket {
    /// Exact original incarnation.
    #[must_use = "match the original incarnation"]
    pub const fn identity(self) -> Identity {
        self.identity
    }
    /// Nonreused serial within the owner incarnation.
    #[must_use = "match the nonreused transaction serial"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// Physical command completion evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Device confirms command success; feedback may still be in flight.
    Success,
    /// Device confirms no feedback will be uploaded.
    NoFeedback,
    /// Command rejected by the device.
    Rejected,
    /// Device result cannot be established; physical retirement still needed.
    Unknown,
}

/// Terminal logical outcome, independent of physical retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
    /// Complete, length-qualified feedback and successful command status.
    Measured,
    /// Device completed without an upload.
    NoFeedback,
    /// Device rejected the operation.
    Rejected,
    /// Outcome uncertain or received data inconsistent with the request.
    Invalid,
    /// Deadline elapsed before complete evidence.
    Timeout,
    /// Caller cancelled or retired the peer/channel.
    Cancelled,
}

#[derive(Debug)]
struct Transaction<T> {
    ticket: Ticket,
    request: Request,
    segments: [Option<T>; SEGMENTS],
    count: Option<u8>,
    received: u8,
    bytes: usize,
    status: Option<Status>,
    end: Option<End>,
    dma_retired: bool,
}

impl<T> Transaction<T> {
    fn expire(&mut self, now: Stamp) -> Result<bool> {
        let elapsed = now.elapsed_ns(self.request.started).ok_or(Error::Clock)?;
        if self.end.is_none() && elapsed >= self.request.timeout_ns.get() {
            self.end = Some(End::Timeout);
            return Ok(true);
        }
        Ok(false)
    }

    const fn evaluate(&mut self) {
        if self.end.is_some() {
            return;
        }
        match self.status {
            Some(Status::NoFeedback) => {
                self.end = Some(if self.received == 0 {
                    End::NoFeedback
                } else {
                    End::Invalid
                });
            }
            Some(Status::Rejected) => self.end = Some(End::Rejected),
            Some(Status::Unknown) => self.end = Some(End::Invalid),
            Some(Status::Success) => {
                if let Some(count) = self.count {
                    let mask = u8::MAX >> (8 - count);
                    if self.received == mask {
                        self.end = Some(if self.bytes == self.request.geometry.len() {
                            End::Measured
                        } else {
                            End::Invalid
                        });
                    } else if self.dma_retired {
                        self.end = Some(End::Invalid);
                    }
                } else if self.dma_retired {
                    self.end = Some(End::Invalid);
                }
            }
            None => {}
        }
    }
}

/// A retired transaction and all accepted segment owners. Non-measured
/// outcomes never expose a normalized report; the caller can recycle owners.
#[derive(Debug)]
pub struct Completion<T> {
    /// Original transaction identity.
    ticket: Ticket,
    /// Logical outcome.
    end: End,
    /// Original physical status, if received before retirement.
    status: Option<Status>,
    /// Original request and clock.
    request: Request,
    segments: [Option<T>; SEGMENTS],
    count: Option<u8>,
}

impl<T: AsRef<[u8]>> Completion<T> {
    /// Original transaction identity.
    #[must_use = "match the completed transaction"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }
    /// Terminal logical outcome.
    #[must_use = "handle the terminal logical outcome"]
    pub const fn end(&self) -> End {
        self.end
    }
    /// Original physical status.
    #[must_use = "inspect the physical completion status"]
    pub const fn status(&self) -> Option<Status> {
        self.status
    }
    /// Original request.
    #[must_use = "inspect the original sounding request"]
    pub const fn request(&self) -> Request {
        self.request
    }
    /// Borrow the complete report in wire order without copying packet bytes.
    ///
    /// # Errors
    /// The transaction did not produce a qualified complete measurement.
    pub fn report(&self) -> Result<Report<'_>> {
        if self.end != End::Measured {
            return Err(Error::State);
        }
        let count = usize::from(self.count.ok_or(Error::State)?);
        let mut segments = [&[][..]; SEGMENTS];
        for (index, dst) in segments.iter_mut().take(count).enumerate() {
            *dst = self.segments[count - index - 1]
                .as_ref()
                .ok_or(Error::State)?
                .as_ref();
        }
        Report::new(self.request.geometry, segments)
    }

    /// Return all accepted owners, indexed by remaining-segments field.
    #[must_use = "return the accepted receive buffer owners"]
    pub fn into_segments(self) -> [Option<T>; SEGMENTS] {
        self.segments
    }
}

/// Bounded sounding owner. Callers serialize with the peer, topology and
/// DMA transport owners. Destroy/recreate only after the actual DMA fence.
#[derive(Debug)]
pub struct Owner<T> {
    identity: Identity,
    serial: u64,
    active: Option<Transaction<T>>,
}

impl<T: AsRef<[u8]>> Owner<T> {
    /// Initialize an idle owner for a unique peer/channel incarnation.
    ///
    /// # Errors
    /// Scope lacks interface, link or peer incarnation.
    pub const fn new(identity: Identity) -> Result<Self> {
        if !identity.valid() {
            return Err(Error::Invalid);
        }
        Ok(Self {
            identity,
            serial: 0,
            active: None,
        })
    }

    /// Reserve exactly one sounding transaction. Reused dialog tokens do not
    /// identify asynchronous transport completions; use the returned ticket.
    ///
    /// # Errors
    /// Foreign identity, conflicting operation or exhausted serial.
    pub fn begin(&mut self, request: Request) -> Result<Ticket> {
        if request.identity != self.identity {
            return Err(Error::Stale);
        }
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let ticket = Ticket {
            identity: self.identity,
            serial,
        };
        self.serial = serial.get();
        self.active = Some(Transaction {
            ticket,
            request,
            segments: [const { None }; SEGMENTS],
            count: None,
            received: 0,
            bytes: 0,
            status: None,
            end: None,
            dma_retired: false,
        });
        Ok(ticket)
    }

    fn transaction(&mut self, ticket: Ticket) -> Result<&mut Transaction<T>> {
        self.active
            .as_mut()
            .filter(|tx| tx.ticket == ticket)
            .ok_or(Error::Stale)
    }

    /// Admit a standard-qualified segment and transfer its payload owner.
    /// On any failure, return the original owner untouched. Fragments may
    /// arrive out of order; the first segment establishes the total count.
    /// The transport qualifies each actual MPDU and its negotiated limit.
    /// Each payload is a consecutive octet range of the standard logical
    /// report (compressed field followed by MU-exclusive field, if any).
    /// DMA descriptor fragments within one MPDU are not report segments.
    ///
    /// # Errors
    /// Stale ticket, mismatched invariant fields, malformed length,
    /// contradictory first marker, duplicate or retired transport.
    pub fn segment(
        &mut self,
        ticket: Ticket,
        control: Control,
        owner: T,
        now: Stamp,
    ) -> core::result::Result<(), (Error, T)> {
        let tx = match self.transaction(ticket) {
            Ok(tx) => tx,
            Err(error) => return Err((error, owner)),
        };
        if let Err(error) = tx.expire(now) {
            return Err((error, owner));
        }
        if tx.dma_retired || tx.end.is_some() {
            return Err((Error::State, owner));
        }
        if control.profile != tx.request.geometry.profile() {
            return Err((Error::Stale, owner));
        }
        let index = usize::from(control.remaining);
        if index >= SEGMENTS {
            return Err((Error::Invalid, owner));
        }
        let bit = 1_u8 << index;
        if tx.received & bit != 0 {
            return Err((Error::Busy, owner));
        }
        let count = control.remaining + 1;
        let cqi = control.profile.feedback() == Feedback::Cqi;
        if cqi && (control.first || control.remaining != 0) {
            return Err((Error::Invalid, owner));
        }
        let first = control.first || cqi;
        if first {
            if tx.count.is_some() || tx.received >= bit {
                return Err((Error::Invalid, owner));
            }
        } else if tx.count.is_some_and(|total| count >= total) || count == 8 {
            return Err((Error::Invalid, owner));
        }
        let len = owner.as_ref().len();
        if len == 0 || len > MAX_SEGMENT_BYTES || tx.bytes + len > tx.request.geometry.len() {
            return Err((Error::Length, owner));
        }
        if first {
            tx.count = Some(count);
        }
        tx.bytes += len;
        tx.received |= bit;
        tx.segments[index] = Some(owner);
        tx.evaluate();
        Ok(())
    }

    /// Record the physical command result. Does not retire DMA.
    ///
    /// # Errors
    /// Foreign or duplicate completion.
    pub fn status(&mut self, ticket: Ticket, status: Status, now: Stamp) -> Result<()> {
        let tx = self.transaction(ticket)?;
        if tx.status.is_some() {
            return Err(Error::Busy);
        }
        tx.expire(now)?;
        tx.status = Some(status);
        tx.evaluate();
        Ok(())
    }

    /// Record a definitive transport fence: no more uploads for this ticket.
    /// Calling this for a mere command completion would violate ownership.
    ///
    /// # Errors
    /// Foreign or duplicate fence.
    pub fn dma_retired(&mut self, ticket: Ticket) -> Result<()> {
        let tx = self.transaction(ticket)?;
        if tx.dma_retired {
            return Err(Error::Busy);
        }
        tx.dma_retired = true;
        tx.evaluate();
        Ok(())
    }

    /// Cancel logical feedback, including already completed but not retired
    /// feedback when the link/channel is being removed. Retain all owners
    /// until the real DMA fence.
    ///
    /// # Errors
    /// Foreign transaction.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<()> {
        self.transaction(ticket)?.end = Some(End::Cancelled);
        Ok(())
    }

    /// Expire an unfinished transaction using the existing qualified clock.
    ///
    /// # Errors
    /// Foreign transaction or ambiguous/incompatible clock.
    pub fn expire(&mut self, ticket: Ticket, now: Stamp) -> Result<bool> {
        self.transaction(ticket)?.expire(now)
    }

    /// Missing segment bitmap for a report poll. Bit zero denotes the last
    /// segment; before the first arrives all eight possible bits are
    /// considered. A terminal or physically retired transaction needs none.
    /// This does not authorize a retransmission or extend the deadline.
    ///
    /// # Errors
    /// Foreign transaction.
    pub fn missing_segments(&mut self, ticket: Ticket) -> Result<u8> {
        let tx = self.transaction(ticket)?;
        if tx.end.is_some() || tx.dma_retired {
            return Ok(0);
        }
        Ok((u8::MAX >> (8 - tx.count.unwrap_or(8))) & !tx.received)
    }

    /// Return terminal state, if established, without transferring owners.
    ///
    /// # Errors
    /// Foreign transaction.
    pub fn outcome(&mut self, ticket: Ticket) -> Result<Option<End>> {
        Ok(self.transaction(ticket)?.end)
    }

    /// Transfer all accepted owners only after terminal state and actual DMA
    /// retirement. A late old completion cannot affect the next transaction.
    ///
    /// # Errors
    /// Foreign transaction, missing logical outcome or missing DMA fence.
    pub fn finish(&mut self, ticket: Ticket) -> Result<Completion<T>> {
        let tx = self.transaction(ticket)?;
        if !tx.dma_retired || tx.end.is_none() {
            return Err(Error::State);
        }
        let tx = self.active.take().ok_or(Error::State)?;
        Ok(Completion {
            ticket,
            end: tx.end.ok_or(Error::State)?,
            status: tx.status,
            request: tx.request,
            segments: tx.segments,
            count: tx.count,
        })
    }

    /// Replace the peer/channel identity only when all old owners retired.
    /// Serial continuity is retained even if the caller changes generation.
    ///
    /// # Errors
    /// Existing transaction or incomplete identity.
    pub const fn reconfigure(&mut self, identity: Identity) -> Result<()> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        if !identity.valid() {
            return Err(Error::Invalid);
        }
        self.identity = identity;
        Ok(())
    }
}
