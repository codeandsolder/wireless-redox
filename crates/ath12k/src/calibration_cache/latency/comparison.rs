// SPDX-License-Identifier: GPL-2.0-only
//! Compare two original reports without assuming missing rows are zeros.
//!
//! The target emits at most the first eight flagged types in each group,
//! in type order. Invocations are counted before calibration completes;
//! producer fields can be sampled at different points in an operation.
//! Only observed arithmetic differences are exposed, not rates, inferred
//! wraps, completed switches, or cache-hit estimates.

use super::{Group, GroupKind, Operation, ROW_CAPACITY, Report, Row};
use crate::calibration_cache::{CounterScope, Error};

/// An original report associated with an independently qualified counter
/// incarnation. The owner must start a new incarnation on initialization,
/// loss of continuity or an ambiguous reset.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    report: Report<'a>,
    scope: CounterScope,
}

impl<'a> Snapshot<'a> {
    /// Bind an original report to a capture-owned counter incarnation.
    /// The scope must identify the report's physical radio. It is not
    /// inferred from the firmware boot, cookie or the counter values.
    ///
    /// # Errors
    /// Rejects a scope identifying a different physical radio.
    pub fn new(report: Report<'a>, scope: CounterScope) -> Result<Self, Error> {
        if scope.radio != report.context.radio {
            return Err(Error::DifferentStream);
        }
        Ok(Self { report, scope })
    }

    /// Original report, including both its timestamp and configuration.
    #[must_use = "retain original report provenance"]
    pub const fn report(self) -> Report<'a> {
        self.report
    }

    /// Compare only same-image, same-radio, same-incarnation observations
    /// with forward timestamps in the same original clock domain. The RF
    /// configuration may differ: these counters accumulate across switches.
    ///
    /// # Errors
    /// Rejects unrelated counter streams or unordered collection times.
    pub fn since<'b>(self, earlier: Snapshot<'b>) -> Result<Comparison<'b, 'a>, Error> {
        if self.scope != earlier.scope || self.report.profile != earlier.report.profile {
            return Err(Error::DifferentStream);
        }
        let now = self.report.context.stamp;
        let old = earlier.report.context.stamp;
        let ticks = now.ticks.wrapping_sub(old.ticks);
        if now.clock != old.clock || ticks == 0 || ticks >= 1_u64 << 63 {
            return Err(Error::Unordered);
        }
        Ok(Comparison {
            before: earlier.report,
            after: self.report,
        })
    }
}

/// Both original reports in capture order. No allocation or mutation.
#[derive(Clone, Copy, Debug)]
pub struct Comparison<'a, 'b> {
    before: Report<'a>,
    after: Report<'b>,
}

impl<'a, 'b> Comparison<'a, 'b> {
    /// Earlier original observation.
    #[must_use = "retain original observation provenance"]
    pub const fn before(self) -> Report<'a> {
        self.before
    }

    /// Later original observation.
    #[must_use = "retain original observation provenance"]
    pub const fn after(self) -> Report<'b> {
        self.after
    }

    /// Compare the four independent calibration groups.
    pub fn groups(self) -> impl ExactSizeIterator<Item = GroupComparison<'a, 'b>> {
        self.before
            .groups()
            .zip(self.after.groups())
            .map(|(before, after)| GroupComparison { before, after })
    }
}

/// Observability of a calibration type in one original report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Presence {
    /// Original emitted row, with all fields intact.
    Emitted(Row),
    /// Not emitted within the inspected type prefix. This is not a
    /// zero-valued row, nor proof that no calibration was in progress.
    NotEmitted,
    /// The group was full and this type follows its final emitted row.
    /// The producer may have omitted it due to the eight-row cap.
    BeyondCapacity,
}

/// Union of emitted types from two observations of the same group.
#[derive(Clone, Copy, Debug)]
pub struct GroupComparison<'a, 'b> {
    before: Group<'a>,
    after: Group<'b>,
}

impl GroupComparison<'_, '_> {
    /// Original fixed group identity.
    #[must_use = "identify the original calibration group"]
    pub const fn kind(self) -> GroupKind {
        self.before.kind
    }

    /// Iterate only types emitted in at least one observation. Merge the
    /// original ordered prefixes rather than pairing rows by array position.
    pub fn rows(self) -> impl Iterator<Item = RowComparison> {
        let mut before = self.before.rows().peekable();
        let mut after = self.after.rows().peekable();
        let before_full = before.len() == ROW_CAPACITY;
        let after_full = after.len() == ROW_CAPACITY;
        core::iter::from_fn(move || {
            let kind = match (before.peek(), after.peek()) {
                (Some(a), Some(b)) => a.calibration_type.min(b.calibration_type),
                (Some(a), None) => a.calibration_type,
                (None, Some(b)) => b.calibration_type,
                (None, None) => return None,
            };
            let old = if before
                .peek()
                .is_some_and(|row| row.calibration_type == kind)
            {
                Presence::Emitted(before.next()?)
            } else if before_full && before.peek().is_none() {
                Presence::BeyondCapacity
            } else {
                Presence::NotEmitted
            };
            let new = if after.peek().is_some_and(|row| row.calibration_type == kind) {
                Presence::Emitted(after.next()?)
            } else if after_full && after.peek().is_none() {
                Presence::BeyondCapacity
            } else {
                Presence::NotEmitted
            };
            Some(RowComparison {
                calibration_type: kind,
                before: old,
                after: new,
            })
        })
    }
}

/// Corresponding original rows, including missing/capacity-limited evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RowComparison {
    /// Original type index.
    pub calibration_type: u32,
    /// Earlier observation.
    pub before: Presence,
    /// Later observation.
    pub after: Presence,
}

/// Observed nondecreasing arithmetic difference of one cumulative field.
/// A decrease is retained explicitly; it is not guessed to be a wrap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Difference {
    /// Later value minus earlier value, if nondecreasing.
    Nondecreasing(u32),
    /// Values decreased; wrap, reset or a non-atomic sample are unresolved.
    Decreased {
        /// Earlier observed value.
        before: u32,
        /// Later observed value.
        after: u32,
    },
}

impl Difference {
    const fn between(before: u32, after: u32) -> Self {
        match after.checked_sub(before) {
            Some(change) => Self::Nondecreasing(change),
            None => Self::Decreased { before, after },
        }
    }
}

/// Arithmetic changes of the cumulative fields, not proof of actual
/// increments. Full counter wraps and non-atomic collection may be
/// undetectable. Invocations and histogram updates are independent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObservedDifferences {
    /// Invocation count; not a completion count.
    pub invocations: Difference,
    /// Accumulated recorded calibration microseconds.
    pub total_us: Difference,
    /// Per-bin count changes, only when both histogram intervals agree.
    pub histogram: Option<[Difference; 3]>,
    /// Accumulated fault statistic.
    pub fault_total: Difference,
}

impl RowComparison {
    /// Named category of the original shared type, if the firmware labels it.
    #[must_use = "retain the original index for unnamed categories"]
    pub const fn operation(self) -> Option<Operation> {
        Operation::from_index(self.calibration_type)
    }

    /// Compare cumulative fields only when both original rows are emitted.
    /// An absent row never supplies an implicit zero baseline. Min, max
    /// and last are retained in the original rows, not treated as counters.
    #[must_use = "distinguish absent or ambiguous counter evidence"]
    pub fn observed_differences(self) -> Option<ObservedDifferences> {
        let (Presence::Emitted(before), Presence::Emitted(after)) = (self.before, self.after)
        else {
            return None;
        };
        let histogram = (before.histogram_interval_us == after.histogram_interval_us).then(|| {
            core::array::from_fn(|i| Difference::between(before.histogram[i], after.histogram[i]))
        });
        Some(ObservedDifferences {
            invocations: Difference::between(before.count, after.count),
            total_us: Difference::between(before.total_us, after.total_us),
            histogram,
            fault_total: Difference::between(before.fault_total, after.fault_total),
        })
    }
}
