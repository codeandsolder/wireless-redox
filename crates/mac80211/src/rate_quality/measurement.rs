// SPDX-License-Identifier: GPL-2.0-only
//! Explicit attribution and denominators from the original measurement owner.

use super::{Error, Rate};
use crate::{
    telemetry::{Scope, Stamp, Unit},
    tx_scheduler::Priority,
};
use core::num::{NonZeroU32, NonZeroU64};

/// Current link and peer context; generations are original owner incarnations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Exact peer and selected link scope.
    pub scope: Scope,
    /// Actual classified TID and AC.
    pub priority: Priority,
    /// Association incarnation.
    pub association: NonZeroU64,
    /// Physical channel/width/puncturing generation.
    pub channel: NonZeroU64,
    /// Actual chain/SMPS generation.
    pub chains: NonZeroU64,
    /// Qualified beamforming state generation.
    pub sounding: NonZeroU64,
}

impl Identity {
    pub(super) const fn valid(self) -> bool {
        self.scope.interface.is_some()
            && self.scope.link.is_some()
            && self.scope.peer.is_some()
            && self.priority.tid.get() < 8
    }
}

/// Original payload-size class, not an average of a mixed aggregate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SizeClass {
    /// Every member belongs to this explicitly qualified inclusive range.
    Bounded {
        /// Minimum original MSDU payload bytes.
        min: NonZeroU32,
        /// Maximum original MSDU payload bytes.
        max: NonZeroU32,
    },
    /// Mixed or unknown payload geometry.
    Mixed,
}

impl SizeClass {
    pub(super) const fn valid(self) -> bool {
        match self {
            Self::Bounded { min, max } => min.get() <= max.get(),
            Self::Mixed => true,
        }
    }
}

/// One independent rate and size stratum within a measurement stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key {
    /// Actual normalized rate report.
    pub rate: Rate,
    /// Original MSDU size class.
    pub size: SizeClass,
}

/// One canonical producer and accounting granularity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    /// Producer incarnation, including counter reset.
    pub producer: NonZeroU64,
    /// Packet or aggregate ownership (never both for the same payload).
    pub unit: Unit,
}

/// Qualification of the reported rate attribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Attribution {
    /// All attempts and delivered payload attributed to this exact rate.
    Exact,
    /// Disjoint actual per-rate slice of a multi-rate attempt chain.
    Slice,
    /// Only final reported rate; cannot attribute earlier retries or airtime.
    FinalOnly,
}

/// Explicit lower and upper elapsed-time bounds in nanoseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Duration {
    /// Measured bound, with independent timing uncertainty.
    Measured {
        /// Inclusive lower bound.
        lower: NonZeroU64,
        /// Inclusive upper bound.
        upper: NonZeroU64,
    },
    /// Inferred bound; never qualifies a measured comparison.
    Inferred {
        /// Inclusive lower estimate.
        lower: NonZeroU64,
        /// Inclusive upper estimate.
        upper: NonZeroU64,
    },
}

impl Duration {
    pub(super) const fn bounds(self) -> (u64, u64, bool) {
        match self {
            Self::Measured { lower, upper } => (lower.get(), upper.get(), true),
            Self::Inferred { lower, upper } => (lower.get(), upper.get(), false),
        }
    }

    pub(super) const fn valid(self) -> bool {
        let (lower, upper, _) = self.bounds();
        lower <= upper
    }
}

/// Original independent counts; None means no qualified denominator.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    /// Actual data MPDU attempts, including retransmissions.
    pub attempts: Option<u64>,
    /// Actual failed data MPDU attempts, independent of RTS failure.
    pub failed_attempts: Option<u64>,
    /// Actual retransmitted data MPDU attempts.
    pub retries: Option<u64>,
    /// Attempted payload bytes, including repeated attempts.
    pub attempted_bytes: Option<u64>,
    /// Unique acknowledged original payload bytes, never derived from ACK count.
    pub delivered_bytes: Option<u64>,
    /// Original MSDU count represented by this report (not MPDU count).
    pub msdus: Option<u64>,
    /// Acknowledged terminal data units (packet or aggregate members).
    pub acked: Option<u64>,
    /// Failed terminal data units with qualified ACK/BA evidence.
    pub no_ack: Option<u64>,
    /// Filtered terminal units, not PER observations.
    pub filtered: Option<u64>,
    /// Aborted terminal units, not PER observations.
    pub aborted: Option<u64>,
    /// RTS failures, not data MPDU attempts.
    pub rts_failed: Option<u64>,
    /// Terminal units with unknown ACK/BA evidence.
    pub unknown: Option<u64>,
}

impl Counts {
    pub(super) fn valid(self) -> bool {
        fn bounded(n: Option<u64>, d: Option<u64>) -> bool {
            n.zip(d).is_none_or(|(n, d)| n <= d)
        }
        bounded(self.failed_attempts, self.attempts)
            && bounded(self.retries, self.attempts)
            && bounded(self.delivered_bytes, self.attempted_bytes)
            && (self.attempts != Some(0) || self.attempted_bytes.is_none_or(|n| n == 0))
    }
}

/// A disjoint rate-attributed part of an original observation window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Exact reported stratum.
    pub key: Key,
    /// Whether all relevant values actually belong to this rate.
    pub attribution: Attribution,
    /// Independent original counters.
    pub counts: Counts,
    /// Rate-attributed TX airtime, including only qualified attempts.
    pub airtime: Option<Duration>,
    /// Exclusive backlogged service duration, only if independently measured.
    /// Omit for a mixed-rate window or overlapping MU user airtime.
    pub service: Option<Duration>,
}

impl Sample {
    pub(super) fn comparison_qualified(&self) -> bool {
        self.attribution == Attribution::Exact
            && self.airtime.is_some_and(|d| d.bounds().2)
            && self.counts.attempts.is_some_and(|n| n > 0)
            && self.counts.failed_attempts.is_some()
            && self.counts.delivered_bytes.is_some()
    }

    pub(super) fn validate(&self) -> Result<(), Error> {
        self.key.rate.validate()?;
        if !self.key.size.valid()
            || !self.counts.valid()
            || self.airtime.is_some_and(|d| !d.valid())
            || self.service.is_some_and(|d| !d.valid())
            || self.attribution == Attribution::FinalOnly
                && (self.airtime.is_some()
                    || self.service.is_some()
                    || self.counts.attempts.is_some()
                    || self.counts.attempted_bytes.is_some()
                    || self.counts.failed_attempts.is_some()
                    || self.counts.retries.is_some())
            || self.attribution == Attribution::Slice && self.service.is_some()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

/// Complete nonoverlapping producer window, with disjoint samples.
///
/// Multiple samples must not count the same original delivered bytes or
/// attempt twice. The original owner supplies this qualification, not an
/// aggregate-derived synthetic packet receipt.
#[derive(Clone, Copy, Debug)]
pub struct Window<'a> {
    /// Original source identity.
    pub source: Source,
    /// Exact link and peer generations.
    pub identity: Identity,
    /// Increasing producer window sequence, not a recyclable ring index.
    pub sequence: NonZeroU64,
    /// Window start.
    pub start: Stamp,
    /// Window end.
    pub end: Stamp,
    /// Distinct rate/size strata.
    pub samples: &'a [Sample],
}
