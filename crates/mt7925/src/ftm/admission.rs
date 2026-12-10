// SPDX-License-Identifier: GPL-2.0-only
//! Match the two independently delivered RX records within an owned latch.
//!
//! Delivery-time skew is not a hardware timestamp difference. The caller
//! must independently retain the unchanged physical latch, route, device
//! epoch, and frame/session/peer identity until admission completes.

use core::num::{NonZeroU8, NonZeroU64};

/// The observed hardware report selector precedes its RX-vector sequence.
pub(crate) const fn vector_for_selector(selector: u8) -> Option<NonZeroU8> {
    match selector {
        0 => None,
        255 => Some(NonZeroU8::MIN),
        value => NonZeroU8::new(value + 1),
    }
}

/// A candidate frame/report pair, after independent peer/session filtering.
///
/// Counts retain duplicate evidence instead of silently replacing earlier
/// records for a wrapping vector. All times are from one monotonic domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// RX vector of the frame (zero is not a valid sequence).
    pub vector: u8,
    /// Selector from the timing report.
    pub selector: u8,
    /// Host arrival time of the frame.
    pub frame_ns: u64,
    /// Host arrival time of the report.
    pub report_ns: u64,
    /// Number of eligible frames observed for this vector.
    pub frames: u8,
    /// Number of eligible reports observed for this vector.
    pub reports: u8,
}

/// Bounded admission of a single still-held physical latch.
///
/// Starting a new window requires a new independently verified route/latch
/// ownership interval. A window is not itself an engine-owner receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LatchWindow {
    route_start: u64,
    observation: u64,
    deadline: u64,
}

impl LatchWindow {
    /// Retain the actual route start and first observation of this latch.
    ///
    /// The caller sets its bounded hold policy; overflow or an observation
    /// preceding route establishment cannot produce a window.
    #[must_use = "do not admit a report outside its latch lifetime"]
    pub fn new(route_ns: u64, observed_ns: u64, budget: NonZeroU64) -> Option<Self> {
        if observed_ns < route_ns {
            return None;
        }
        Some(Self {
            route_start: route_ns,
            observation: observed_ns,
            deadline: observed_ns.checked_add(budget.get())?,
        })
    }

    /// Identify exactly one eligible frame/report vector.
    ///
    /// Either host arrival order is valid. Both records must be in the
    /// current route lifetime and available before the latch deadline.
    /// No arbitrary inter-arrival threshold is imposed. Reject multiple
    /// matching vectors and duplicate records rather than guessing which
    /// record produced the held latch. The platform must still verify that
    /// the same latch and route remain owned before any measurement write.
    #[must_use = "reject absent or ambiguous report identity"]
    pub fn select(
        self,
        now_ns: u64,
        candidates: impl IntoIterator<Item = Candidate>,
    ) -> Option<NonZeroU8> {
        if now_ns < self.observation || now_ns >= self.deadline {
            return None;
        }
        let mut selected = None;
        for candidate in candidates {
            let Some(vector) = vector_for_selector(candidate.selector) else {
                continue;
            };
            if vector.get() != candidate.vector
                || candidate.frames == 0
                || candidate.reports == 0
                || !(self.route_start..=now_ns).contains(&candidate.frame_ns)
                || !(self.route_start..=now_ns).contains(&candidate.report_ns)
            {
                continue;
            }
            if candidate.frames != 1 || candidate.reports != 1 || selected.is_some() {
                return None;
            }
            selected = Some(vector);
        }
        selected
    }
}

/// Validate a pair of full PHY reads bracketed by the active RMAC latch.
///
/// A status read only after the PHY registers can associate an older
/// counter with a newly asserted report. A consistent bracket excludes
/// that observed race and detects changing timing words during capture.
/// This is a snapshot-coherence check, not a proof of report identity:
/// the caller must separately own the route and match the RX records.
#[must_use = "do not admit a torn or unasserted timing snapshot"]
pub fn coherent_phy_snapshot(
    before: u32,
    first: super::PhyTimingInput,
    second: super::PhyTimingInput,
    after: u32,
) -> Option<super::PhyTimingInput> {
    const LATCH: u32 = 0xf000_0000;
    (before & LATCH == LATCH && after & LATCH == LATCH && first == second).then_some(first)
}
