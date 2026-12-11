// SPDX-License-Identifier: GPL-2.0-only
//! Actual MCU query brackets and the original shared clock estimator.
//!
//! The raw report alone is not evidence that the firmware sampled the
//! associated BSS clock during the exchange.

use wireless_mac80211::{
    clock_correlation::{self, Class, CrossTime, Domain, Mapping, Pair, Sample},
    telemetry::Stamp,
    twt::{self, TimeRange},
};

use super::{Associated, TsfBinding, TsfReport};

/// Raw query evidence with the original host monotonic bracket.
///
/// Constructed only from a successfully matched firmware transaction.
/// The bracket is not yet a simultaneous clock observation: firmware
/// sampling semantics and the associated TSF domain must be qualified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    pub(super) binding: TsfBinding,
    pub(super) report: TsfReport,
    pub(super) host: Domain,
    pub(super) before: Stamp,
    pub(super) after: Stamp,
}

impl Observation {
    /// Retained raw response.
    #[must_use = "retain actual firmware counter and selectors"]
    pub const fn report(self) -> TsfReport {
        self.report
    }

    /// Original host-monotonic sampling bounds, not a midpoint.
    #[must_use = "retain the entire query interval"]
    pub const fn bracket(self) -> [Stamp; 2] {
        [self.before, self.after]
    }

    /// Exact BSS owner of this transaction.
    #[must_use = "reject observations of replaced BSS configurations"]
    pub const fn binding(self) -> TsfBinding {
        self.binding
    }
}

/// Query clock qualification or projection failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// Different association, BSS or actual selector.
    Stale,
    /// Wrong clock class, epoch or tick rate.
    Domain,
    /// Shared clock correlation rejected the observation/projection.
    Correlation(clock_correlation::Error),
    /// The projected interval is not a valid shared TWT time range.
    Schedule(twt::Error),
}

/// An independently qualified query sampling contract for one associated link.
///
/// No second estimator or clock epoch allocator exists here. The original
/// physical clock owner must establish that the target firmware samples
/// this exact BSS TSF between publication and response, and allocate a
/// fresh clock domain after reset, association change or clock step.
/// Until then keep only raw observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Qualified {
    associated: Associated,
    pair: Pair,
    firmware_radio: u8,
}

impl Qualified {
    /// Bind an independently established TSF/host clock pair.
    /// # Errors
    /// Foreign clock class, scope, tick rate or firmware radio selector.
    pub fn new(associated: Associated, pair: Pair, firmware_radio: u8) -> Result<Self, Failure> {
        let scope = associated.scope();
        let Class::Tsf { radio, link } = pair.source().class else {
            return Err(Failure::Domain);
        };
        if radio.device != scope.device
            || radio.radio != scope.radio
            || link != scope.link
            || pair.source().clock.hz.get() != 1_000_000
            || !matches!(pair.target().class, Class::HostMonotonic(_))
        {
            return Err(Failure::Domain);
        }
        if firmware_radio >= 3
            || associated
                .bss()
                .radio
                .is_some_and(|radio| radio != firmware_radio)
        {
            return Err(Failure::Stale);
        }
        Ok(Self {
            associated,
            pair,
            firmware_radio,
        })
    }

    /// Directed pair for the shared estimator.
    #[must_use = "use the original TSF-to-host mapping"]
    pub const fn pair(self) -> Pair {
        self.pair
    }

    /// Admit one observed exchange into the existing shared estimator.
    ///
    /// `current` must be reconstructed from the live association producer
    /// and shared MLME under their original gates. The compensation and
    /// uncertainty are independently established measurement bounds, not
    /// assumed command latency. Include one full TSF tick on either side
    /// of the reported integer counter, independent of host uncertainty.
    /// # Errors
    /// Stale source, mismatched host/firmware selector or invalid bracket.
    pub fn sample(
        self,
        current: Associated,
        observation: Observation,
        compensation_ns: i64,
        uncertainty_ns: u64,
    ) -> Result<Sample, Failure> {
        if current != self.associated
            || observation.binding != current.bss()
            || observation.report.radio_selector != self.firmware_radio
        {
            return Err(Failure::Stale);
        }
        if observation.host != self.pair.target() {
            return Err(Failure::Domain);
        }
        let source = Stamp {
            clock: self.pair.source().clock,
            ticks: observation.report.ticks,
        };
        let mut sample = Sample::bracket(
            source,
            observation.before,
            observation.after,
            compensation_ns,
            uncertainty_ns,
        )
        .map_err(Failure::Correlation)?;
        sample.source = CrossTime::around(source, 0, 1000);
        sample.source.tick_bounds().map_err(Failure::Correlation)?;
        sample.target.tick_bounds().map_err(Failure::Correlation)?;
        Ok(sample)
    }

    /// Project the full live host time interval to the associated TSF.
    ///
    /// This is a schedule prediction only, never actual wakefulness or
    /// RF admission. Requalify the original clock epoch after a step/reset.
    /// # Errors
    /// Replaced association/clock, invalid or expired mapping.
    pub fn range(
        self,
        current: Associated,
        mapping: Mapping,
        now: CrossTime,
    ) -> Result<TimeRange, Failure> {
        if current != self.associated {
            return Err(Failure::Stale);
        }
        if mapping.pair() != self.pair {
            return Err(Failure::Domain);
        }
        let [earliest, latest] = mapping
            .project_back(now)
            .and_then(CrossTime::tick_bounds)
            .map_err(Failure::Correlation)?;
        TimeRange::new(earliest, latest).map_err(Failure::Schedule)
    }
}
