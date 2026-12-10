// SPDX-License-Identifier: GPL-2.0-only
//! Rate-attributed measurements and bounded advisory probing.
//!
//! The original TX owner qualifies attribution, deduplication, hardware
//! capabilities and resource admission. This module owns only evidence and
//! probe budgets, never packet, rate-control firmware or RF resources.

mod estimator;
mod measurement;
mod probe;
mod rate;

pub use estimator::{Estimate, History, Metric, Slot};
pub use measurement::{
    Attribution, Counts, Duration, Identity, Key, Sample, SizeClass, Source, Window,
};
pub use probe::{Budget, Candidate, Control, Decision, Probe, ProbeClass, ProbeLimits, Trial};
pub use rate::{Allocation, Coding, Field, Format, Guard, Mode, Rate, Ru, Width};

/// Invalid or unqualified measurement or probe operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid geometry, counter relationship or qualification.
    Invalid,
    /// Foreign identity, duplicate or overlapping measurement.
    Stale,
    /// Incompatible clock, ambiguous interval or future observation.
    Clock,
    /// Caller-provided storage or trial budget is exhausted.
    Full,
    /// Arithmetic result is not representable.
    Overflow,
    /// Not enough qualified evidence for the requested decision.
    Unmeasured,
    /// A physical or firmware owner has not qualified host control.
    Unqualified,
    /// Trial is already active or has outstanding reserved work.
    Busy,
}
