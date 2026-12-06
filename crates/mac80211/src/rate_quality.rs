// SPDX-License-Identifier: GPL-2.0-only
//! Rate-quality evidence for firmware-owned or explicitly qualified host RA.
//!
//! The driver correlates original reports before ingestion. A series uses one
//! accounting source and granularity: overlapping packet and PPDU reports
//! must not be added together. This module owns neither TX nor BA state.

use crate::telemetry::{Scope, Stamp, Unit};
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ieee80211::qos::Tid;

pub mod chain;
mod metrics;
pub mod probe;
pub mod signal;
pub use metrics::{ByteAirtime, Counts, Fraction, Metric, Metrics};

/// Normalized PHY family, independent of vendor rate indexes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phy {
    /// Direct-sequence legacy rate.
    Dsss,
    /// Legacy OFDM rate.
    Ofdm,
    /// High throughput.
    Ht,
    /// Very high throughput.
    Vht,
    /// High efficiency.
    He,
    /// Extremely high throughput.
    Eht,
}

/// PHY rate index in its appropriate namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Index {
    /// Legacy rate in 100 kbit/s units.
    Legacy(NonZeroU32),
    /// Per-stream MCS (not an HT combined MCS/NSS index).
    Mcs(u8),
    /// HT duplicate or unequal-modulation MCS (combined indices 32–76).
    HtSpecial(u8),
}

/// Actual transmission scheduling context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Single-user PPDU.
    Su,
    /// Multi-user spatial multiplexing.
    MuMimo,
    /// OFDMA downlink or uplink allocation.
    Ofdma,
    /// Simultaneous frequency and spatial multiplexing.
    Combined,
    /// Trigger-based uplink.
    Trigger,
}

/// Observed allocation, not permission to transmit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Allocation {
    /// Full channel width in MHz.
    Channel(NonZeroU32),
    /// RU shape in tones. Distinct multi-RU shapes must not alias.
    Ru {
        /// First RU size in tones (largest component first).
        primary: NonZeroU32,
        /// Additional RU component in tones, if present.
        secondary: Option<NonZeroU32>,
    },
}

/// Preamble format when reported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// Legacy long preamble.
    LegacyLong,
    /// Legacy short preamble.
    LegacyShort,
    /// HT mixed format.
    HtMixed,
    /// HT greenfield.
    HtGreenfield,
    /// VHT.
    Vht,
    /// HE single-user.
    HeSu,
    /// HE extended range.
    HeExtended,
    /// HE multi-user.
    HeMu,
    /// HE trigger-based.
    HeTrigger,
    /// EHT multi-user format (including one-user PPDUs).
    EhtMu,
    /// EHT trigger-based.
    EhtTrigger,
}

/// Complete rate evidence key. Missing fields are kept distinct from known
/// values; notably an absent GI must never be treated as a normal GI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    /// Observed preamble format, independently of MU allocation.
    pub format: Option<Format>,
    /// PHY family.
    pub phy: Phy,
    /// Legacy bitrate or per-stream MCS.
    pub index: Index,
    /// Spatial streams, if reported.
    pub nss: Option<NonZeroU32>,
    /// Guard interval in nanoseconds.
    pub gi_ns: Option<NonZeroU32>,
    /// Actual channel width, independent of RU size.
    pub width_mhz: Option<NonZeroU32>,
    /// Actual allocation.
    pub allocation: Option<Allocation>,
    /// Scheduling context.
    pub mode: Option<Mode>,
    /// LDPC coding indication.
    pub ldpc: Option<bool>,
    /// STBC indication.
    pub stbc: Option<bool>,
    /// Dual carrier modulation indication.
    pub dcm: Option<bool>,
    /// Beamforming indication.
    pub beamformed: Option<bool>,
}

impl Rate {
    /// Reject mismatched index namespaces and impossible per-stream MCS.
    /// Full PHY legality remains with capability and PHY geometry owners.
    #[must_use = "retain the qualified rate-quality result"]
    pub const fn valid(self) -> bool {
        if !matches!(
            (self.phy, self.format),
            (_, None)
                | (
                    Phy::Dsss | Phy::Ofdm,
                    Some(Format::LegacyLong | Format::LegacyShort)
                )
                | (Phy::Ht, Some(Format::HtMixed | Format::HtGreenfield))
                | (Phy::Vht, Some(Format::Vht))
                | (
                    Phy::He,
                    Some(Format::HeSu | Format::HeExtended | Format::HeMu | Format::HeTrigger)
                )
                | (Phy::Eht, Some(Format::EhtMu | Format::EhtTrigger))
        ) || matches!(self.allocation, Some(Allocation::Ru { primary, secondary: Some(secondary) }) if primary.get() < secondary.get())
        {
            return false;
        }
        match (self.phy, self.index) {
            (Phy::Dsss | Phy::Ofdm, Index::Legacy(_)) => true,
            (Phy::Ht, Index::Mcs(mcs)) => mcs <= 7,
            (Phy::Ht, Index::HtSpecial(mcs)) => mcs >= 32 && mcs <= 76,
            (Phy::Vht, Index::Mcs(mcs)) => mcs <= 9,
            (Phy::He, Index::Mcs(mcs)) => mcs <= 11,
            (Phy::Eht, Index::Mcs(mcs)) => mcs <= 15,
            _ => false,
        }
    }
}

/// Local viewpoint of the observed transmission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Local transmit.
    Tx,
    /// Local receive.
    Rx,
}

/// Original traffic classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Traffic {
    /// Known QoS TID.
    Qos(Tid),
    /// Known non-QoS traffic.
    NonQos,
    /// Classification unavailable.
    Unknown,
}

/// Qualified payload-size class, never reconstructed from a mean.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SizeClass {
    /// All original payload sizes lie in the inclusive interval.
    Range {
        /// Minimum original payload size in bytes.
        min: u32,
        /// Maximum original payload size in bytes.
        max: u32,
    },
    /// Known mixed size classes.
    Mixed,
    /// Original sizes unavailable.
    Unknown,
}

/// Exact rate measurement domain; no second mutable peer registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key {
    /// Original device/radio/interface/link/peer incarnation.
    pub scope: Scope,
    /// Original traffic classification.
    pub traffic: Traffic,
    /// Local TX or RX viewpoint.
    pub direction: Direction,
    /// Channel configuration incarnation.
    pub channel: NonZeroU64,
    /// Active chain configuration incarnation.
    pub chains: NonZeroU64,
    /// Sounding state incarnation, if relevant and qualified.
    pub sounding: Option<NonZeroU64>,
    /// Actual reported PHY rate.
    pub rate: Rate,
    /// Qualified payload-size class.
    pub size_class: SizeClass,
}

impl Key {
    /// Structural measurement-domain validation, not RF admission.
    #[must_use = "retain the qualified rate-quality result"]
    pub const fn valid(self) -> bool {
        self.rate.valid()
            && self.scope.peer.is_some()
            && self.scope.interface.is_some()
            && self.scope.link.is_some()
            && !matches!(self.size_class, SizeClass::Range { min, max } if min > max)
    }
}

/// One disjoint observation interval, already correlated by its producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    /// Exact measurement domain.
    pub key: Key,
    /// Source incarnation including counter reset and correlation epoch.
    pub source: NonZeroU64,
    /// Packet or aggregate granularity.
    pub unit: Unit,
    /// Opening timestamp.
    pub start: Stamp,
    /// Closing timestamp.
    pub end: Stamp,
    /// Counts for this interval only, not cumulative firmware totals.
    pub counts: Counts,
    /// Maximum timing uncertainty in nanoseconds.
    pub uncertainty_ns: Option<u64>,
}

/// Evidence rejection without mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid rate, peer scope, count or clock interval.
    Invalid,
    /// Different key, source or granularity.
    Domain,
    /// Overlapping, old, future or ambiguous timestamp.
    Stale,
    /// Count arithmetic overflow.
    Overflow,
}

/// Immutable, independently aged evidence for one rate and context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Exact measurement domain.
    pub key: Key,
    /// Original accounting source incarnation.
    pub source: NonZeroU64,
    /// Packet or aggregate accounting granularity.
    pub unit: Unit,
    /// Clock used by every metric's first and last tick.
    pub last_end: Stamp,
    /// Only fresh, independently qualified metrics.
    pub metrics: Metrics,
}

/// Bounded, allocation-free owner of one rate/size/context series.
/// Pool each metric independently and retain its actual sampled intervals.
/// The caller allocates one instance per candidate or retires it with its
/// authoritative peer/channel/source generation.
#[derive(Debug)]
pub struct Series {
    evidence: Snapshot,
    horizon_ns: NonZeroU64,
}

impl Series {
    /// Start a series from one qualified interval.
    ///
    /// # Errors
    /// Invalid evidence, future timestamps or an interval exceeding the horizon.
    pub fn new(window: &Window, now: Stamp, horizon_ns: NonZeroU64) -> Result<Self, Error> {
        let duration = validate(window, now, horizon_ns)?;
        let mut metrics = Metrics::default();
        metrics.observe(window, duration, now, horizon_ns)?;
        Ok(Self {
            evidence: Snapshot {
                key: window.key,
                source: window.source,
                unit: window.unit,
                last_end: window.end,
                metrics,
            },
            horizon_ns,
        })
    }

    /// Pool a nonoverlapping interval. Absent metrics leave their own previous
    /// qualified evidence untouched; they do not get a fabricated zero or
    /// freshness update. All updates are transactional on overflow.
    ///
    /// # Errors
    /// Invalid, incompatible or stale evidence, or overflowing counters.
    pub fn observe(&mut self, next: &Window, now: Stamp) -> Result<(), Error> {
        let duration = validate(next, now, self.horizon_ns)?;
        if self.evidence.key != next.key
            || self.evidence.source != next.source
            || self.evidence.unit != next.unit
        {
            return Err(Error::Domain);
        }
        if next.start.elapsed_ns(self.evidence.last_end).is_none() {
            return Err(Error::Stale);
        }
        self.evidence
            .metrics
            .observe(next, duration, now, self.horizon_ns)?;
        self.evidence.last_end = next.end;
        Ok(())
    }

    /// Fresh pooled evidence only. Expired individual metrics are absent.
    #[must_use = "retain the qualified rate-quality result"]
    pub fn snapshot(&self, now: Stamp) -> Option<Snapshot> {
        if now.elapsed_ns(self.evidence.last_end)? > self.horizon_ns.get() {
            return None;
        }
        let mut snapshot = self.evidence.clone();
        snapshot.metrics.expire(now, self.horizon_ns);
        Some(snapshot)
    }
}

fn validate(window: &Window, now: Stamp, horizon: NonZeroU64) -> Result<NonZeroU64, Error> {
    if !window.key.valid() || !window.counts.valid() {
        return Err(Error::Invalid);
    }
    let duration = window
        .end
        .elapsed_ns(window.start)
        .and_then(NonZeroU64::new)
        .ok_or(Error::Invalid)?;
    if now.elapsed_ns(window.end).is_none()
        || now
            .elapsed_ns(window.start)
            .is_none_or(|n| n > horizon.get())
    {
        return Err(Error::Stale);
    }
    Ok(duration)
}
