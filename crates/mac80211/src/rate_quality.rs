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
mod point_history;
pub use point_history::{PointHistory, PointSlot};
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
    /// Trigger-based uplink with unknown exact frequency/spatial organization.
    Trigger,
}

/// Shared exact PHY allocation shape, including multi-RU and punctured channels.
/// Observation is not permission to transmit or proof of the actual RU position.
pub use wireless_ieee80211::phy::Allocation;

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
    pub fn valid(self) -> bool {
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
        ) || self.allocation.is_some_and(|allocation| match allocation {
            Allocation::Full(_) => false,
            _ => {
                !matches!(self.phy, Phy::He | Phy::Eht)
                    || allocation.tones(self.phy == Phy::Eht).is_err()
            }
        }) {
            return false;
        }
        match (self.phy, self.index) {
            (Phy::Dsss | Phy::Ofdm, Index::Legacy(_)) => true,
            (Phy::Ht, Index::Mcs(mcs)) => mcs <= 7,
            (Phy::Ht, Index::HtSpecial(mcs)) => (32..=76).contains(&mcs),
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
    /// Known `QoS` TID.
    Qos(Tid),
    /// Known non-`QoS` traffic.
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

/// Exact physical allocation and operating-mode provenance.
///
/// The original PHY owner may reuse a layout ID only for the same signaled
/// allocation and peer grouping. Unknown layout is distinct from any
/// independently qualified layout; it cannot qualify host mode selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayoutContext {
    /// Actual allocation/signaling table generation.
    pub geometry: NonZeroU64,
    /// Exact signaled layout identity, including spatial grouping.
    pub layout: NonZeroU64,
    /// Canonical occupied 26-tone resource positions per 80 MHz block.
    pub resource: [u64; 4],
    /// Exact peer association.
    pub association: NonZeroU64,
    /// Actual negotiated capability generation.
    pub capability: NonZeroU64,
    /// Original operating-mode owner incarnation.
    pub mode_owner: NonZeroU64,
    /// Original operating-mode revision.
    pub mode_revision: u64,
}

/// Chain qualification of a rate measurement.
///
/// Firmware-managed envelopes can contain changing physical chain
/// selections. They are useful for descriptive firmware statistics but
/// never identify an applied chain configuration for host control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainDomain {
    /// Actual, independently qualified applied chain generation.
    Applied(NonZeroU64),
    /// Original acknowledged firmware configuration.
    FirmwareManaged {
        /// Nonreused configuration incarnation in the source device epoch.
        revision: NonZeroU64,
        /// Programmed TX stream ceiling, not a physical chain mask.
        tx_streams: u8,
        /// Programmed RX stream ceiling, not a physical chain mask.
        rx_streams: u8,
    },
}

impl ChainDomain {
    fn valid(self, direction: Direction, rate: Rate) -> bool {
        match self {
            Self::Applied(_) => true,
            Self::FirmwareManaged {
                tx_streams,
                rx_streams,
                ..
            } => {
                let ceiling = match direction {
                    Direction::Tx => tx_streams,
                    Direction::Rx => rx_streams,
                };
                (1..=8).contains(&tx_streams)
                    && (1..=8).contains(&rx_streams)
                    && rate.nss.is_none_or(|nss| nss.get() <= u32::from(ceiling))
            }
        }
    }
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
    /// Actual applied chain generation or distinct firmware-managed domain.
    pub chains: ChainDomain,
    /// Sounding state incarnation, if relevant and qualified.
    pub sounding: Option<NonZeroU64>,
    /// Exact physical allocation and operating-mode context, when qualified.
    pub layout: Option<LayoutContext>,
    /// Actual reported PHY rate.
    pub rate: Rate,
    /// Qualified payload-size class.
    pub size_class: SizeClass,
}

impl Key {
    /// Structural measurement-domain validation, not RF admission.
    #[must_use = "retain the qualified rate-quality result"]
    pub fn valid(self) -> bool {
        self.rate.valid()
            && self.chains.valid(self.direction, self.rate)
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

/// One original discrete observation, not an interval of RF activity.
///
/// The source assigns a nonreused sequence in its serialized observation
/// order. Equal clock ticks are permitted for distinct observations.
/// A point contributes measured counts but no elapsed-time coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Point {
    /// Exact measurement domain.
    pub key: Key,
    /// Original producer incarnation, including reset/correlation epoch.
    pub source: NonZeroU64,
    /// Original accounting granularity.
    pub unit: Unit,
    /// Strictly increasing source observation sequence.
    pub sequence: NonZeroU64,
    /// Original observation timestamp.
    pub at: Stamp,
    /// Independent counts for this original observation.
    pub counts: Counts,
    /// Maximum timing uncertainty, if qualified.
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
    /// Caller provided empty observation history storage.
    Capacity,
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
    /// Number of retained, fresh original observation intervals.
    pub intervals: usize,
    /// Number of retained, fresh original point observations.
    pub points: usize,
    /// At least one otherwise fresh observation was evicted for capacity.
    pub history_truncated: bool,
    /// Only fresh, independently qualified metrics.
    pub metrics: Metrics,
}

#[derive(Clone, Copy, Debug)]
struct Sample {
    start_tick: u64,
    end_tick: u64,
    duration_ns: u64,
    counts: Counts,
    uncertainty_ns: Option<u64>,
}

impl Sample {
    const fn new(window: &Window, duration_ns: NonZeroU64) -> Self {
        Self {
            start_tick: window.start.ticks,
            end_tick: window.end.ticks,
            duration_ns: duration_ns.get(),
            counts: window.counts,
            uncertainty_ns: window.uncertainty_ns,
        }
    }

    const fn point(point: &Point) -> Self {
        Self {
            start_tick: point.at.ticks,
            end_tick: point.at.ticks,
            duration_ns: 0,
            counts: point.counts,
            uncertainty_ns: point.uncertainty_ns,
        }
    }

    fn fresh(&self, now: Stamp, horizon: NonZeroU64) -> bool {
        fresh(self.start_tick, now, horizon)
    }
}

fn fresh(tick: u64, now: Stamp, horizon: NonZeroU64) -> bool {
    now.elapsed_ns(Stamp { ticks: tick, ..now })
        .is_some_and(|age| age <= horizon.get())
}

/// Caller-allocated slot in a rate's bounded observation history.
///
/// The series owns access to the storage. The slot is not a packet owner.
#[derive(Clone, Copy, Debug, Default)]
pub struct Slot(Option<Sample>);

/// Bounded, allocation-free owner of one rate/size/context series.
///
/// Ingestion is constant-time except for amortized expiry of observations.
/// Only policy readers replay the bounded history to independently pool
/// fresh metrics. Capacity pressure is explicit; expired counts never
/// acquire a new timestamp. No allocator or per-station registry is used.
#[derive(Debug)]
pub struct Series<S> {
    storage: S,
    key: Key,
    source: NonZeroU64,
    unit: Unit,
    last_end: Stamp,
    // None denotes nonoverlapping intervals. A point series never mixes
    // with an interval series, even when both use the same source ID.
    last_sequence: Option<NonZeroU64>,
    horizon_ns: NonZeroU64,
    head: usize,
    len: usize,
    capacity_loss: Option<u64>,
}

const fn advance(index: usize, offset: usize, capacity: usize) -> usize {
    let tail = capacity - index;
    if offset >= tail {
        offset - tail
    } else {
        index + offset
    }
}

impl<S: AsRef<[Slot]> + AsMut<[Slot]>> Series<S> {
    /// Start a series with caller-owned, nonempty history storage.
    ///
    /// # Errors
    /// Invalid evidence, future timestamps, insufficient history capacity,
    /// or an interval exceeding the horizon.
    pub fn new(
        storage: S,
        window: &Window,
        now: Stamp,
        horizon_ns: NonZeroU64,
    ) -> Result<Self, Error> {
        let duration = validate(window, now, horizon_ns)?;
        Self::begin(
            storage,
            window.key,
            (window.source, window.unit),
            (window.end, None),
            horizon_ns,
            &Sample::new(window, duration),
        )
    }

    /// Start a separate history of discrete source observations.
    ///
    /// # Errors
    /// Invalid or stale evidence, or insufficient history capacity.
    pub fn new_point(
        storage: S,
        point: &Point,
        now: Stamp,
        horizon_ns: NonZeroU64,
    ) -> Result<Self, Error> {
        validate_point(point, now, horizon_ns)?;
        Self::begin(
            storage,
            point.key,
            (point.source, point.unit),
            (point.at, Some(point.sequence)),
            horizon_ns,
            &Sample::point(point),
        )
    }

    fn begin(
        mut storage: S,
        key: Key,
        (source, unit): (NonZeroU64, Unit),
        (last_end, last_sequence): (Stamp, Option<NonZeroU64>),
        horizon_ns: NonZeroU64,
        sample: &Sample,
    ) -> Result<Self, Error> {
        let slot = storage.as_mut().first_mut().ok_or(Error::Capacity)?;
        slot.0 = Some(*sample);
        Ok(Self {
            storage,
            key,
            source,
            unit,
            last_end,
            last_sequence,
            horizon_ns,
            head: 0,
            len: 1,
            capacity_loss: None,
        })
    }

    fn sample(&self, offset: usize) -> Result<&Sample, Error> {
        let slots = self.storage.as_ref();
        slots
            .get(advance(self.head, offset, slots.len()))
            .and_then(|slot| slot.0.as_ref())
            .ok_or(Error::Invalid)
    }

    fn expired(&self, now: Stamp) -> Result<usize, Error> {
        let mut count = 0;
        while count < self.len && !self.sample(count)?.fresh(now, self.horizon_ns) {
            count += 1;
        }
        Ok(count)
    }

    /// Retain a nonoverlapping interval without mixing source granularity.
    /// Drop expired whole intervals; if the caller's capacity is exhausted,
    /// evict the oldest interval and report the loss in subsequent snapshots.
    ///
    /// # Errors
    /// Invalid, incompatible or stale evidence.
    pub fn observe(&mut self, next: &Window, now: Stamp) -> Result<(), Error> {
        let duration = validate(next, now, self.horizon_ns)?;
        self.domain(next.key, next.source, next.unit)?;
        if self.last_sequence.is_some() {
            return Err(Error::Domain);
        }
        if next.start.elapsed_ns(self.last_end).is_none() {
            return Err(Error::Stale);
        }
        self.append(&Sample::new(next, duration), next.end, now)
    }

    /// Retain a discrete original observation in source order.
    ///
    /// Duplicate or older sequences and reversed timestamps are rejected
    /// without mutation. Equal timestamps for different sequences are
    /// accepted. Point counts never acquire artificial interval coverage.
    ///
    /// # Errors
    /// Invalid, incompatible, duplicate or stale evidence.
    pub fn observe_point(&mut self, next: &Point, now: Stamp) -> Result<(), Error> {
        validate_point(next, now, self.horizon_ns)?;
        self.domain(next.key, next.source, next.unit)?;
        let previous = self.last_sequence.ok_or(Error::Domain)?;
        if next.sequence <= previous || next.at.elapsed_ns(self.last_end).is_none() {
            return Err(Error::Stale);
        }
        self.append(&Sample::point(next), next.at, now)?;
        self.last_sequence = Some(next.sequence);
        Ok(())
    }

    fn domain(&self, key: Key, source: NonZeroU64, unit: Unit) -> Result<(), Error> {
        if self.key != key || self.source != source || self.unit != unit {
            return Err(Error::Domain);
        }
        Ok(())
    }

    fn append(&mut self, sample: &Sample, end: Stamp, now: Stamp) -> Result<(), Error> {
        let capacity = self.storage.as_ref().len();
        let expired = self.expired(now)?;
        let mut head = advance(self.head, expired, capacity);
        let mut len = self.len - expired;
        let mut capacity_loss = self
            .capacity_loss
            .filter(|tick| fresh(*tick, now, self.horizon_ns));
        if len == capacity {
            capacity_loss = Some(self.sample(expired)?.start_tick);
            head = advance(head, 1, capacity);
            len -= 1;
        }
        let slot = self
            .storage
            .as_mut()
            .get_mut(advance(head, len, capacity))
            .ok_or(Error::Invalid)?;
        slot.0 = Some(*sample);
        self.head = head;
        self.len = len + 1;
        self.capacity_loss = capacity_loss;
        self.last_end = end;
        Ok(())
    }

    /// Replay fresh whole observations.
    ///
    /// Missing measurements do not erase or refresh independently available
    /// evidence. A ratio is pooled only from observations containing both
    /// numerator and denominator.
    ///
    /// # Errors
    /// The sum of individually valid counts exceeds its representation.
    pub fn snapshot(&self, now: Stamp) -> Result<Option<Snapshot>, Error> {
        if now
            .elapsed_ns(self.last_end)
            .is_none_or(|age| age > self.horizon_ns.get())
        {
            return Ok(None);
        }
        let expired = self.expired(now)?;
        let observations = self.len - expired;
        if observations == 0 {
            return Ok(None);
        }
        let mut metrics = Metrics::default();
        for offset in expired..self.len {
            metrics.observe(self.sample(offset)?)?;
        }
        Ok(Some(Snapshot {
            key: self.key,
            source: self.source,
            unit: self.unit,
            last_end: self.last_end,
            intervals: if self.last_sequence.is_none() {
                observations
            } else {
                0
            },
            points: if self.last_sequence.is_some() {
                observations
            } else {
                0
            },
            history_truncated: self
                .capacity_loss
                .is_some_and(|tick| fresh(tick, now, self.horizon_ns)),
            metrics,
        }))
    }
}

fn validate(window: &Window, now: Stamp, horizon: NonZeroU64) -> Result<NonZeroU64, Error> {
    if !window.key.valid() || !window.counts.valid(window.unit) {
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

fn validate_point(point: &Point, now: Stamp, horizon: NonZeroU64) -> Result<(), Error> {
    if !point.key.valid()
        || !point.counts.valid(point.unit)
        || point
            .counts
            .packet_ack
            .is_some_and(|ack| ack.total.get() != 1)
    {
        return Err(Error::Invalid);
    }
    if now
        .elapsed_ns(point.at)
        .is_none_or(|age| age > horizon.get())
    {
        return Err(Error::Stale);
    }
    Ok(())
}
