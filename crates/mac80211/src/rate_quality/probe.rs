// SPDX-License-Identifier: GPL-2.0-only
//! Bounded advisory probing with exact context and generation ownership.
//!
//! The actual packet scheduler owns eligibility, BA, PN and publication.
//! Probe reservations consume an advisory budget, never grant transmission.

use super::{ChainDomain, Direction, Key, Window};
use crate::telemetry::Stamp;
use core::num::{NonZeroU32, NonZeroU64};

/// Explicit rate-control delegation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delegation {
    /// Firmware is the rate authority. No host probe can be issued.
    Firmware,
    /// Host rate probing has independently been qualified.
    Host,
}

/// Caller-selected probe limits, not vendor defaults.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Minimum same-NSS interval in nanoseconds.
    pub same_nss_ns: NonZeroU64,
    /// Minimum alternate-NSS interval in nanoseconds.
    pub alternate_nss_ns: NonZeroU64,
    /// Maximum outstanding duration in nanoseconds.
    pub timeout_ns: NonZeroU64,
    /// Maximum original MPDUs reserved for this probe.
    pub budget: NonZeroU32,
    /// Minimum actual attempts for assessment.
    pub min_attempts: NonZeroU32,
    /// Minimum independent attempted originals (retries cannot increase this).
    pub min_originals: NonZeroU32,
    /// Minimum success ratio in parts per thousand.
    pub min_success_permille: u16,
}

/// Probe receipt, not a TX grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    epoch: NonZeroU64,
    serial: NonZeroU64,
    key: Key,
}

impl Ticket {
    /// Exact candidate context.
    #[must_use = "retain the qualified rate-quality result"]
    pub const fn key(self) -> Key {
        self.key
    }

    /// Probe identity, for correlation at the original TX owner.
    #[must_use = "retain the qualified rate-quality result"]
    pub const fn identity(self) -> (NonZeroU64, NonZeroU64) {
        (self.epoch, self.serial)
    }
}

/// Probe lifecycle errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Host control is not qualified.
    Delegated,
    /// Invalid candidate, missing NSS or policy.
    Invalid,
    /// Outstanding probe or insufficient interval.
    Busy,
    /// Stale receipt or mismatched completion evidence.
    Stale,
    /// Probe budget exhausted.
    Budget,
    /// Identifier space exhausted.
    Exhausted,
}

/// Probe result; insufficient evidence cannot promote a rate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Assessment {
    /// Success threshold met.
    Passed,
    /// Qualified evidence below threshold.
    Failed,
    /// No qualified denominator or too few attempts.
    Unknown,
}

/// Complete original correlated probe evidence, not background traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    /// Exact receipt carried through the original packet owner.
    pub ticket: Ticket,
    /// Number of original MPDUs accounted for by this complete report.
    pub originals: NonZeroU32,
    /// Originals with actual RF attempt evidence, excluding filtered/aborted.
    pub attempted_originals: Option<NonZeroU32>,
    /// Qualified observations of only these probe transmissions.
    pub evidence: Window,
}

#[derive(Clone, Copy, Debug)]
struct Active {
    ticket: Ticket,
    start: Stamp,
    policy: Policy,
    reserved: u32,
}

impl Active {
    fn live(&self, now: Stamp) -> bool {
        now.elapsed_ns(self.start)
            .is_some_and(|n| n < self.policy.timeout_ns.get())
    }
}

/// Per-serialized-control-owner probe state. Reinitialization requires
/// a new externally allocated epoch; fencing never reuses a receipt.
#[derive(Debug)]
pub struct Authority {
    epoch: NonZeroU64,
    serial: u64,
    active: Option<Active>,
    context: Option<Key>,
    last_issue: Option<Stamp>,
    last_same: Option<Stamp>,
    last_alternate: Option<Stamp>,
}

impl Authority {
    /// Create a probe authority for a unique controller incarnation.
    #[must_use = "retain the qualified rate-quality result"]
    pub const fn new(epoch: NonZeroU64) -> Self {
        Self {
            epoch,
            serial: 0,
            active: None,
            context: None,
            last_issue: None,
            last_same: None,
            last_alternate: None,
        }
    }

    /// Issue advisory probe receipt only for a legal externally admitted rate.
    ///
    /// # Errors
    /// Delegated, invalid context, active probe, interval or exhaustion.
    pub fn begin(
        &mut self,
        delegation: Delegation,
        base: Key,
        candidate: Key,
        now: Stamp,
        policy: Policy,
    ) -> Result<Ticket, Error> {
        if delegation != Delegation::Host {
            return Err(Error::Delegated);
        }
        if policy.min_success_permille > 1000
            || policy.min_originals > policy.budget
            || self.context.is_some_and(|k| {
                (Key {
                    rate: base.rate,
                    ..k
                }) != base
            })
            || base.rate == candidate.rate
            || !base.valid()
            || !candidate.valid()
            || !matches!(base.chains, ChainDomain::Applied(_))
            || base.direction != Direction::Tx
            || (Key {
                rate: candidate.rate,
                ..base
            }) != candidate
        {
            return Err(Error::Invalid);
        }
        let alternate =
            base.rate.nss.ok_or(Error::Invalid)? != candidate.rate.nss.ok_or(Error::Invalid)?;
        if self.last_issue.is_some_and(|s| now.elapsed_ns(s).is_none()) {
            return Err(Error::Stale);
        }
        self.expire(now);
        let (last, interval) = if alternate {
            (&mut self.last_alternate, policy.alternate_nss_ns)
        } else {
            (&mut self.last_same, policy.same_nss_ns)
        };
        if self.active.is_some()
            || last.is_some_and(|s| now.elapsed_ns(s).is_none_or(|n| n < interval.get()))
        {
            return Err(Error::Busy);
        }
        let serial = NonZeroU64::new(self.serial.checked_add(1).ok_or(Error::Exhausted)?)
            .ok_or(Error::Exhausted)?;
        let ticket = Ticket {
            epoch: self.epoch,
            serial,
            key: candidate,
        };
        self.serial = serial.get();
        self.context = Some(base);
        self.last_issue = Some(now);
        self.active = Some(Active {
            ticket,
            start: now,
            policy,
            reserved: 0,
        });
        *last = Some(now);
        Ok(ticket)
    }

    /// Consume the advisory probe budget before the real TX owner accepts
    /// new originals. Repeated attempts never consume original-MPDU budget.
    ///
    /// # Errors
    /// Delegation lost, stale receipt, changed context or insufficient budget.
    pub fn reserve(
        &mut self,
        delegation: Delegation,
        ticket: Ticket,
        current: Key,
        originals: NonZeroU32,
        now: Stamp,
    ) -> Result<(), Error> {
        if delegation != Delegation::Host {
            return Err(Error::Delegated);
        }
        let active = self
            .active
            .as_mut()
            .filter(|a| a.ticket == ticket && ticket.key == current && a.live(now))
            .ok_or(Error::Stale)?;
        let reserved = active
            .reserved
            .checked_add(originals.get())
            .ok_or(Error::Budget)?;
        if reserved > active.policy.budget.get() {
            return Err(Error::Budget);
        }
        active.reserved = reserved;
        Ok(())
    }

    /// Assess a complete correlated probe, never infer ACKs of its members.
    /// The immutable issue-time policy applies even if tuning changes later.
    ///
    /// # Errors
    /// Receipt mismatch, invalid or expired interval, or incorrect context.
    pub fn finish(&mut self, completion: &Completion, now: Stamp) -> Result<Assessment, Error> {
        let active = self
            .active
            .filter(|a| a.ticket == completion.ticket && a.live(now))
            .ok_or(Error::Stale)?;
        let evidence = &completion.evidence;
        if evidence.key != active.ticket.key
            || completion.originals.get() != active.reserved
            || evidence.start.elapsed_ns(active.start).is_none()
            || super::validate(evidence, now, active.policy.timeout_ns).is_err()
        {
            return Err(Error::Stale);
        }
        if completion
            .attempted_originals
            .is_some_and(|n| n > completion.originals)
        {
            return Err(Error::Invalid);
        }
        let result = match (evidence.counts.success, completion.attempted_originals) {
            (Some(f), Some(originals))
                if f.count > u64::from(originals.get())
                    || f.total.get() < u64::from(originals.get()) =>
            {
                return Err(Error::Invalid);
            }
            (Some(f), Some(originals))
                if originals >= active.policy.min_originals
                    && f.total.get() >= u64::from(active.policy.min_attempts.get()) =>
            {
                if f.permille()
                    .is_some_and(|p| p >= active.policy.min_success_permille)
                {
                    Assessment::Passed
                } else {
                    Assessment::Failed
                }
            }
            _ => Assessment::Unknown,
        };
        self.active = None;
        Ok(result)
    }

    /// Cancel the exact outstanding receipt. Old completions cannot retire
    /// subsequent probes. This does not cancel actual TX ownership.
    #[must_use = "retain the qualified rate-quality result"]
    pub fn cancel(&mut self, ticket: Ticket) -> bool {
        if self.active.is_none_or(|a| a.ticket != ticket) {
            return false;
        }
        self.active = None;
        true
    }

    /// Retire an expired receipt. An ambiguous clock domain requires a fence,
    /// not a successful probe result or implicit clock conversion.
    pub fn expire(&mut self, now: Stamp) {
        if self.active.is_some_and(|a| {
            now.elapsed_ns(a.start)
                .is_some_and(|age| age >= a.policy.timeout_ns.get())
        }) {
            self.active = None;
        }
    }

    /// Fence outstanding work and clear interval history when context changes.
    pub const fn fence(&mut self) {
        self.context = None;
        self.active = None;
        self.last_issue = None;
        self.last_same = None;
        self.last_alternate = None;
    }
}
