// SPDX-License-Identifier: GPL-2.0-only
//! Bounded host-owned timer adaptation. No RF, BA, TXQ, or TWT grants.

use super::{Authority, Publication};
use crate::{
    mu_edca::{Control, Error, Identity, Record, Result, elapsed},
    telemetry::Stamp,
};
use core::num::{NonZeroU8, NonZeroU64};

/// Actual common-window per-AC observations. All fractions use a qualified
/// denominator and are expressed in parts per thousand, not PHY estimates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Load {
    /// Observed UL demand pressure.
    pub uplink_permille: u16,
    /// Successful UL `QoS` payload served by qualifying triggers.
    pub triggered_permille: u16,
    /// Actual DL MU/OFDMA airtime fraction.
    pub downlink_mu_permille: u16,
    /// Legacy share of active contending stations.
    pub legacy_permille: u16,
    /// HE station queue-to-terminal p99 latency.
    pub he_p99_us: u64,
    /// Oldest qualified HE backlog's service gap.
    pub he_gap_us: u64,
}

impl Load {
    const fn valid(self) -> bool {
        self.uplink_permille <= 1000
            && self.triggered_permille <= 1000
            && self.downlink_mu_permille <= 1000
            && self.legacy_permille <= 1000
    }
}

/// One complete report from the original AP link, after actual publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Exact link and owner.
    pub identity: Identity,
    /// Confirmed beacon/physical generation over the complete window.
    pub generation: u64,
    /// Nonreused source serial.
    pub serial: u64,
    /// Beginning of the common window.
    pub start: Stamp,
    /// End of the common window.
    pub end: Stamp,
    /// Actual AC measurements; missing evidence is never fabricated.
    pub load: [Option<Load>; 4],
}

/// Per-AC safety envelope. Thresholds must come from the caller's qualified
/// workload and service policy, not undocumented firmware constants.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Envelope {
    /// Minimum permitted timer in eight-TU units.
    pub min_timer: NonZeroU8,
    /// Maximum permitted timer in eight-TU units.
    pub max_timer: NonZeroU8,
    /// Triggered UL success below this value relaxes the penalty.
    pub relax_below: u16,
    /// Triggered UL success at or above this value permits tightening.
    pub tighten_above: u16,
    /// Minimum UL pressure before tightening.
    pub min_uplink: u16,
    /// Minimum DL MU airtime fraction before tightening.
    pub min_downlink_mu: u16,
    /// Minimum active legacy contention share before tightening.
    pub min_legacy: u16,
    /// Maximum acceptable HE p99 delay before relaxing.
    pub max_he_p99_us: u64,
    /// Maximum acceptable HE service gap before relaxing.
    pub max_he_gap_us: u64,
}

impl Envelope {
    const fn valid(self) -> bool {
        self.min_timer.get() <= self.max_timer.get()
            && self.relax_below < self.tighten_above
            && self.tighten_above <= 1000
            && self.min_uplink <= 1000
            && self.min_downlink_mu <= 1000
            && self.min_legacy <= 1000
    }

    fn adjust(self, record: Record, load: Load) -> Result<Record> {
        let old = record.timer().get();
        if old < self.min_timer.get() || old > self.max_timer.get() || !load.valid() {
            return Err(Error::Invalid);
        }
        // A service breach takes priority over any contention benefit.
        // Tightening requires actual successful triggered service, UL
        // demand, DL MU utilization and a legacy contention population.
        let timer = if load.he_p99_us > self.max_he_p99_us
            || load.he_gap_us > self.max_he_gap_us
            || load.triggered_permille < self.relax_below
        {
            old.saturating_sub(1).max(self.min_timer.get())
        } else if load.triggered_permille >= self.tighten_above
            && load.uplink_permille >= self.min_uplink
            && load.downlink_mu_permille >= self.min_downlink_mu
            && load.legacy_permille >= self.min_legacy
        {
            old.saturating_add(1).min(self.max_timer.get())
        } else {
            old
        };
        Record::new(
            record.aifsn(),
            record.ecw_min(),
            record.ecw_max(),
            record.acm(),
            NonZeroU8::new(timer).ok_or(Error::Invalid)?,
        )
    }
}

/// Host policy, with actual publication dwell and qualified sampling bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Maximum age of complete measurement.
    pub max_age_ns: NonZeroU64,
    /// Minimum measurement duration.
    pub min_window_ns: NonZeroU64,
    /// Minimum dwell after the last actual publication.
    pub min_dwell_ns: NonZeroU64,
    /// Independent per-AC envelopes; None disables adaptation for that AC.
    pub envelopes: [Option<Envelope>; 4],
}

impl Authority {
    /// Evaluate a fresh report and reserve a complete host-owned update
    /// only when it changes the advertised timer table.
    ///
    /// Does not update the current count or physical state before actual
    /// joined publication. At most one timer unit per AC per transaction;
    /// no automatic AIFSN=0 transition or AP contention change. The
    /// caller still qualifies regulatory limits, peer capability, actual
    /// service schedules and beacon/application ownership.
    ///
    /// # Errors
    /// Stale/malformed report, foreign generation, wrong ownership or
    /// outstanding transaction.
    pub fn adapt(
        &mut self,
        policy: &Policy,
        report: &Observation,
        now: Stamp,
    ) -> Result<Option<Publication>> {
        if self.control != Control::Host || self.closed || self.uncertain || self.pending.is_some()
        {
            return Err(Error::Busy);
        }
        let (current, changed) = self.confirmed().ok_or(Error::Busy)?;
        if report.identity != self.identity || report.generation != current.generation {
            return Err(Error::Stale);
        }
        if report.serial <= self.suggestion_serial {
            return Err(Error::Stale);
        }
        elapsed(now, self.time)?;
        let dwell = elapsed(now, changed)?;
        let age = elapsed(now, report.end)?;
        let duration = elapsed(report.end, report.start)?;
        elapsed(report.start, changed)?;
        if policy
            .envelopes
            .iter()
            .flatten()
            .any(|envelope| !envelope.valid())
            || report.load.iter().flatten().any(|load| !load.valid())
        {
            return Err(Error::Invalid);
        }
        if dwell < policy.min_dwell_ns.get()
            || age > policy.max_age_ns.get()
            || duration < policy.min_window_ns.get()
        {
            return Ok(None);
        }
        let Some(mut records) = self.current.mu else {
            return Ok(None);
        };
        for (index, record) in records.iter_mut().enumerate() {
            if let (Some(envelope), Some(load)) = (policy.envelopes[index], report.load[index]) {
                *record = envelope.adjust(*record, load)?;
            }
        }
        if Some(records) == self.current.mu {
            self.suggestion_serial = report.serial;
            self.time = now;
            return Ok(None);
        }
        let publication = self.begin_host(
            super::Config {
                mu: Some(records),
                ..self.current
            },
            now,
        )?;
        self.suggestion_serial = report.serial;
        Ok(Some(publication))
    }
}
