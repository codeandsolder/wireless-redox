// SPDX-License-Identifier: GPL-2.0-only
//! Explicit units, evidence and conservative admission arithmetic.

use core::num::{NonZeroU32, NonZeroU64, NonZeroU128};
use wireless_ieee80211::qos::Tid;

use crate::{
    telemetry::{Clock, Stamp},
    wide_math,
};

/// Microseconds of airtime per second (one fully occupied contention domain).
pub const AIRTIME_PER_SECOND: u32 = 1_000_000;
const NANOS_PER_SECOND: NonZeroU128 = NonZeroU128::MIN.saturating_add(999_999_999);
const PERMILLE: NonZeroU128 = NonZeroU128::MIN.saturating_add(999);

/// One qualified shared airtime resource.
///
/// Simultaneous independent radios use separate authorities; mutually exclusive links use their actual
/// common contention/residency resource, not separate fictitious capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resource {
    /// Device incarnation, including reset.
    pub device: NonZeroU64,
    /// Non-reused identity of the qualified contention resource.
    pub domain: NonZeroU64,
}

/// Original station/TID ownership within the authority's resource.
/// MLD link IDs are deliberately absent; routing remains with MAC ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flow {
    /// Original interface incarnation.
    pub interface: NonZeroU64,
    /// Original peer incarnation.
    pub peer: NonZeroU64,
    /// Actual classified TID, after WMM admission.
    pub tid: Tid,
}

/// Optional service goals. These describe targets, not guaranteed TX times.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Targets {
    /// Minimum acknowledged payload bits per second, zero for no rate target.
    pub minimum_bps: u64,
    /// Target maximum gap between services while continuously backlogged.
    pub interval_us: Option<NonZeroU32>,
    /// Maximum additional payload bytes requested in one advisory service.
    pub burst_bytes: Option<NonZeroU32>,
    /// Target maximum software queue age, in microseconds.
    pub delay_us: Option<NonZeroU32>,
}

/// Desired or definitively accepted traffic envelope. A latency-only request
/// still requires a qualified load estimate: it is not free airtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Contract {
    load_bps: NonZeroU64,
    targets: Targets,
}

impl Contract {
    /// Construct a contract with a nonzero offered-load budget. Minimum
    /// requested goodput cannot exceed that budget.
    #[must_use = "retain only a validated traffic envelope"]
    pub const fn new(load_bps: NonZeroU64, targets: Targets) -> Option<Self> {
        if targets.minimum_bps > load_bps.get() {
            None
        } else {
            Some(Self { load_bps, targets })
        }
    }

    /// Offered payload bits per second used for feasibility accounting.
    #[must_use = "account the entire offered-load budget"]
    pub const fn load_bps(self) -> NonZeroU64 {
        self.load_bps
    }

    /// Original requested or accepted service goals.
    #[must_use = "preserve the actual targets"]
    pub const fn targets(self) -> Targets {
        self.targets
    }
}

/// Exactly one scheduler owns optional service enforcement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delegation {
    /// Existing host MAC scheduler consumes bounded advisory hints.
    Host,
    /// Qualified firmware service-class programming; host does not boost.
    Firmware {
        /// Exact qualified service-class identity (opaque to shared MAC).
        class: NonZeroU32,
    },
}

/// Explicit resource headroom. Unknown capacity invalidates prior evidence
/// immediately; zero means measured no available airtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capacity {
    /// Original measurement resource.
    pub resource: Resource,
    /// Time at which the capacity estimate was measured.
    pub at: Stamp,
    /// Available airtime in microseconds per second after unrelated traffic,
    /// channel/residency restrictions and radio overhead have been accounted.
    /// None means no qualified current estimate (e.g. after a channel change).
    pub available_us_per_second: Option<u32>,
}

/// Qualified observed interval for one exact peer/TID. The adapter must
/// aggregate original terminal owners once, not DMA/token or segment counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Measured contention resource.
    pub resource: Resource,
    /// Exact original station/TID.
    pub flow: Flow,
    /// Beginning of the complete observation interval.
    pub start: Stamp,
    /// End of the complete observation interval.
    pub end: Stamp,
    /// Acknowledged payload bytes in that interval. None is unknown.
    pub acked_bytes: Option<u64>,
    /// Actual measured airtime including retries. None is unknown.
    pub airtime_us: Option<u64>,
    /// Actual software FIFO payload backlog at end, excluding DMA/firmware.
    pub queued_bytes: u64,
    /// Time of oldest queued original owner, if known.
    pub oldest: Option<Stamp>,
    /// Most recent actual service of the flow, if known.
    pub last_service: Option<Stamp>,
}

/// Measured performance, independent of desired or accepted targets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metrics {
    /// Actual acknowledged payload bits per second, or unknown.
    pub goodput_bps: Option<u64>,
    /// Actual airtime use, microseconds per second, or unknown.
    pub airtime_us_per_second: Option<u32>,
    /// Software queue occupancy in bytes.
    pub queued_bytes: u64,
    /// Oldest queued packet's age at observation end, in microseconds.
    pub oldest_us: Option<u64>,
    /// Time since latest actual service at observation end, in microseconds.
    pub service_gap_us: Option<u64>,
}

impl Observation {
    pub(super) fn interval_ns(self) -> Option<u64> {
        self.end.elapsed_ns(self.start).filter(|ns| *ns != 0)
    }

    pub(super) fn valid(self, resource: Resource, clock: Clock, flow: Flow, now: Stamp) -> bool {
        self.resource == resource
            && self.flow == flow
            && self.end.clock == clock
            && now.elapsed_ns(self.end).is_some()
            && self.interval_ns().is_some_and(|ns| {
                self.airtime_us
                    .is_none_or(|us| u128::from(us) * 1000 <= u128::from(ns))
            })
            && !matches!((self.acked_bytes, self.airtime_us), (Some(bytes), Some(0)) if bytes != 0)
            && (self.queued_bytes != 0 || self.oldest.is_none())
            && self
                .oldest
                .is_none_or(|at| self.end.elapsed_ns(at).is_some())
            && self
                .last_service
                .is_none_or(|at| self.end.elapsed_ns(at).is_some())
    }

    /// Return actual performance for a valid observation, never infer missing
    /// bytes, airtime or time correlation from other fields.
    #[must_use = "distinguish unknown from measured zero"]
    pub fn metrics(self) -> Option<Metrics> {
        self.window().map(|window| window.metrics)
    }

    pub(super) fn window(self) -> Option<Window> {
        if !self.valid(self.resource, self.end.clock, self.flow, self.end) {
            return None;
        }
        let interval_ns = self.interval_ns()?;
        let ns = NonZeroU128::new(u128::from(interval_ns))?;
        Some(Window {
            end: self.end,
            interval_ns,
            airtime_us: self.airtime_us,
            metrics: Metrics {
                goodput_bps: self.acked_bytes.and_then(|bytes| {
                    u64::try_from(wide_math::div(
                        u128::from(bytes) * 8 * NANOS_PER_SECOND.get(),
                        ns,
                    ))
                    .ok()
                }),
                airtime_us_per_second: self.airtime_us.and_then(|us| {
                    u32::try_from(wide_math::div(u128::from(us) * NANOS_PER_SECOND.get(), ns)).ok()
                }),
                queued_bytes: self.queued_bytes,
                oldest_us: self
                    .oldest
                    .and_then(|at| self.end.elapsed_ns(at))
                    .map(|ns| ns / 1000),
                service_gap_us: self
                    .last_service
                    .and_then(|at| self.end.elapsed_ns(at))
                    .map(|ns| ns / 1000),
            },
        })
    }

    pub(super) fn rate(self, policy: Policy) -> Option<RateEvidence> {
        if self.interval_ns()? < policy.min_sample_ns() {
            return None;
        }
        Some(RateEvidence {
            at: self.end,
            acked_bytes: NonZeroU64::new(self.acked_bytes?)?,
            airtime_us: NonZeroU64::new(self.airtime_us?)?,
        })
    }

    pub(super) fn failed_service(self, policy: Policy) -> bool {
        self.interval_ns()
            .is_some_and(|ns| ns >= policy.min_sample_ns())
            && matches!((self.acked_bytes, self.airtime_us), (Some(0), Some(us)) if us > 0)
    }
}

// Validated compact observation retained instead of raw repeated clock,
// resource and flow identities. All metrics are calculated exactly once.
#[derive(Clone, Copy, Debug)]
pub(super) struct Window {
    pub(super) end: Stamp,
    interval_ns: u64,
    airtime_us: Option<u64>,
    pub(super) metrics: Metrics,
}

impl Window {
    pub(super) fn fresh(self, now: Stamp, policy: Policy) -> bool {
        now.elapsed_ns(self.end)
            .is_some_and(|ns| ns <= policy.max_age_ns())
            && self.interval_ns >= policy.min_sample_ns()
    }
}

// Latest qualified non-idle rate measurement. Idle/missing intervals do
// not invent a fresh rate; it retains the original sample timestamp.
#[derive(Clone, Copy, Debug)]
pub(super) struct RateEvidence {
    pub(super) at: Stamp,
    acked_bytes: NonZeroU64,
    airtime_us: NonZeroU64,
}

impl RateEvidence {
    pub(super) fn fresh(self, now: Stamp, policy: Policy) -> bool {
        now.elapsed_ns(self.at)
            .is_some_and(|ns| ns <= policy.max_age_ns())
    }

    // Required share rounded upward from acknowledged payload per measured
    // airtime, including explicit rate margin. Saturation is known overload.
    pub(super) fn share(self, demand: NonZeroU64, policy: Policy) -> u64 {
        let bits =
            NonZeroU128::from(self.acked_bytes).saturating_mul(NonZeroU128::MIN.saturating_add(7));
        let us = u128::from(self.airtime_us.get());
        let scaled = (u128::from(demand.get()) * us)
            .saturating_mul(PERMILLE.get() + u128::from(policy.margin_permille));
        u64::try_from(wide_math::ceil(scaled, bits.saturating_mul(PERMILLE))).unwrap_or(u64::MAX)
    }

    fn burst(self, bytes: NonZeroU32) -> u128 {
        wide_math::ceil(
            u128::from(bytes.get()) * u128::from(self.airtime_us.get()),
            NonZeroU128::from(self.acked_bytes),
        )
    }
}

/// Tunable, bounded admission policy. No configuration implies a reserved
/// fraction of the unqualified physical PHY rate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    min_sample_us: NonZeroU32,
    max_age_us: NonZeroU32,
    margin_permille: u16,
    best_effort_permille: u16,
    max_boost_us: NonZeroU32,
}

impl Policy {
    /// Set evidence age/length, conservative rate margin and explicit
    /// uncontracted-traffic headroom. Margin is 0–1000 permille; headroom
    /// must be nonzero and less than 1000. Boost is capped per advisory window.
    #[must_use = "retain only the validated policy"]
    pub const fn new(
        min_sample_us: NonZeroU32,
        max_age_us: NonZeroU32,
        margin_permille: u16,
        best_effort_permille: u16,
        max_boost_us: NonZeroU32,
    ) -> Option<Self> {
        if margin_permille > 1000 || best_effort_permille == 0 || best_effort_permille >= 1000 {
            None
        } else {
            Some(Self {
                min_sample_us,
                max_age_us,
                margin_permille,
                best_effort_permille,
                max_boost_us,
            })
        }
    }

    pub(super) const fn max_age_ns(self) -> u64 {
        self.max_age_us.get() as u64 * 1000
    }

    pub(super) const fn min_sample_ns(self) -> u64 {
        self.min_sample_us.get() as u64 * 1000
    }

    pub(super) const fn limit(self, available: u32) -> u32 {
        // Available has already been checked <= AIRTIME_PER_SECOND.
        available * (1000 - self.best_effort_permille as u32) / 1000
    }

    pub(super) const fn max_boost_us(self) -> u32 {
        self.max_boost_us.get()
    }
}

/// Feasibility of currently retained obligations, not an SLA guarantee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pressure {
    /// Current qualified capacity covers retained point estimates and margin.
    WithinBudget,
    /// Known retained demands exceed available capacity.
    Overloaded,
    /// Some required evidence is absent, invalid or stale.
    Unqualified,
}

/// Aggregate resource assessment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Assessment {
    /// Known capacity for contracted traffic, after best-effort reserve.
    pub limit_us_per_second: Option<u32>,
    /// Sum of known demands (lower bound when unknown flows remain).
    pub known_demand_us_per_second: u64,
    /// Number of retained contracts with unknown rate or ownership outcome.
    pub unknown: usize,
    /// Current feasibility status.
    pub pressure: Pressure,
}

/// Scheduling advice, not a reservation or independent packet scheduler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advice {
    /// Latest measured goodput, airtime and queue evidence, if fresh.
    pub measured: Option<Metrics>,
    /// Current resource feasibility.
    pub pressure: Pressure,
    /// Maximum target pressure (0–1000), independent of available boost.
    pub urgency_permille: u16,
    /// Bounded additional airtime hint for the latest observation window.
    /// The existing MAC scheduler must still enforce all its own gates and
    /// consume the issued hint at most once while the observation is current
    /// and fresh. Discard on newer observations or admission changes; no
    /// AQL credit is created.
    pub extra_airtime_us: u32,
    /// Maximum desired additional payload bytes for this service, if set.
    pub burst_bytes: Option<NonZeroU32>,
    /// End of the unique observation window for deduplication by the caller.
    pub window_end: Option<Stamp>,
}

fn ratio(value: u64, target: NonZeroU32) -> u16 {
    u16::try_from(
        wide_math::div(
            u128::from(value) * PERMILLE.get(),
            NonZeroU128::from(target),
        )
        .min(PERMILLE.get()),
    )
    .unwrap_or(1000)
}

pub(super) fn urgency(metrics: Metrics, targets: Targets) -> u16 {
    if metrics.queued_bytes == 0 {
        return 0;
    }
    let age = metrics
        .oldest_us
        .zip(targets.delay_us)
        .map_or(0, |(age, target)| ratio(age, target));
    // Idle time before the oldest still queued packet is not evidence
    // of missed service. Use only a measured backlogged interval.
    let gap = metrics
        .service_gap_us
        .zip(metrics.oldest_us)
        .zip(targets.interval_us)
        .map_or(0, |((gap, age), target)| ratio(gap.min(age), target));
    let deficit = metrics.goodput_bps.map_or(0, |actual| {
        let Some(target) = NonZeroU64::new(targets.minimum_bps) else {
            return 0;
        };
        u16::try_from(wide_math::div(
            u128::from(target.get().saturating_sub(actual)) * PERMILLE.get(),
            NonZeroU128::from(target),
        ))
        .unwrap_or(1000)
    });
    age.max(gap).max(deficit)
}

pub(super) fn boost(
    window: Window,
    rate: RateEvidence,
    share: u64,
    policy: Policy,
    targets: Targets,
    urgency: u16,
) -> u32 {
    let Some(used) = window.airtime_us else {
        return 0;
    };
    let allowed = wide_math::div(
        u128::from(share) * u128::from(window.interval_ns),
        NANOS_PER_SECOND,
    )
    .saturating_sub(u128::from(used));
    let burst = targets
        .burst_bytes
        .map_or(u128::MAX, |bytes| rate.burst(bytes));
    let scaled = wide_math::div(
        allowed.min(burst).min(u128::from(policy.max_boost_us())) * u128::from(urgency),
        PERMILLE,
    );
    u32::try_from(scaled).unwrap_or_else(|_| policy.max_boost_us())
}
