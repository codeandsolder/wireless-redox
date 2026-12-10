// SPDX-License-Identifier: GPL-2.0-only
//! Bounded discrete histories across changing rate/size/source domains.
//!
//! Original packets may finish in a different order than their reports.
//! Keep observations in clock order and never pool different source keys.

use super::{Error, Key, Metrics, Point, Sample, Snapshot, fresh, validate_point};
use crate::telemetry::{Stamp, Unit};
use core::num::NonZeroU64;

/// Caller-owned storage for one original discrete observation.
#[derive(Clone, Copy, Debug, Default)]
pub struct PointSlot(Option<Point>);

/// Shared bounded history for one existing link/peer owner.
///
/// Unlike a single-domain Series, capacity is shared between rates,
/// size classes and original sources. Insertion and snapshot are linear
/// in the caller's bounded storage, independent of station inventory size.
/// Out-of-order terminal delivery does not lose fresh original reports.
#[derive(Debug)]
pub struct PointHistory<S> {
    storage: S,
    len: usize,
    horizon_ns: NonZeroU64,
    last_now: Stamp,
    // Any older/equal tick may have lost its original sequence to eviction.
    discarded_through: Option<u64>,
}

impl<S: AsRef<[PointSlot]> + AsMut<[PointSlot]>> PointHistory<S> {
    /// Start a new history for an original monotonic clock.
    ///
    /// # Errors
    /// Empty storage.
    pub fn new(storage: S, now: Stamp, horizon_ns: NonZeroU64) -> Result<Self, Error> {
        if storage.as_ref().is_empty() {
            return Err(Error::Capacity);
        }
        Ok(Self {
            storage,
            len: 0,
            horizon_ns,
            last_now: now,
            discarded_through: None,
        })
    }

    /// Retire the history after the original producer has drained or the
    /// link configuration owner has changed. Reuse its allocation.
    pub const fn clear(&mut self) {
        self.len = 0;
        self.discarded_through = None;
    }

    /// Store a fresh original point, or record capacity loss if it is
    /// older than every retained sample in a full history.
    ///
    /// Different sources may share ticks. A source's sequence and clock
    /// order must agree. Replay is rejected across all exact rate keys,
    /// including after capacity eviction (through the discarded tick).
    ///
    /// # Errors
    /// Invalid or stale evidence, inconsistent clock order, or replay.
    pub fn observe(&mut self, point: &Point, now: Stamp) -> Result<bool, Error> {
        validate_point(point, now, self.horizon_ns)?;
        if now.elapsed_ns(self.last_now).is_none() {
            return Err(Error::Stale);
        }
        let age = now.ticks.wrapping_sub(point.at.ticks);
        let mut loss = self
            .discarded_through
            .filter(|tick| fresh(*tick, now, self.horizon_ns));
        if loss.is_some_and(|tick| age >= now.ticks.wrapping_sub(tick)) {
            return Err(Error::Stale);
        }
        let slots = self.storage.as_ref();
        let expired = slots[..self.len]
            .iter()
            .take_while(|slot| {
                slot.0
                    .as_ref()
                    .is_none_or(|p| !fresh(p.at.ticks, now, self.horizon_ns))
            })
            .count();
        let live = &slots[expired..self.len];
        for old in live.iter().filter_map(|slot| slot.0.as_ref()) {
            if old.source == point.source {
                let old_age = now.ticks.wrapping_sub(old.at.ticks);
                if old.sequence == point.sequence
                    || (old.sequence < point.sequence && old_age < age)
                    || (old.sequence > point.sequence && old_age > age)
                {
                    return Err(Error::Stale);
                }
            }
        }
        let mut drop = expired;
        if live.len() == slots.len() {
            let oldest = live[0].0.as_ref().ok_or(Error::Invalid)?.at.ticks;
            if age >= now.ticks.wrapping_sub(oldest) {
                self.discarded_through = Some(point.at.ticks);
                self.last_now = now;
                return Ok(false);
            }
            loss = Some(oldest);
            drop += 1;
        }
        let slots = self.storage.as_mut();
        let len = self.len - drop;
        slots.copy_within(drop..self.len, 0);
        let index = slots[..len].partition_point(|slot| {
            slot.0
                .as_ref()
                .is_some_and(|p| now.ticks.wrapping_sub(p.at.ticks) >= age)
        });
        slots.copy_within(index..len, index + 1);
        slots[index].0 = Some(*point);
        self.len = len + 1;
        self.last_now = now;
        self.discarded_through = loss;
        Ok(true)
    }

    /// Fresh observations in original chronological order, across exact
    /// domains. Readers can discover available keys without a second index.
    ///
    /// # Errors
    /// Foreign or regressed clock.
    pub fn points(&self, now: Stamp) -> Result<impl Iterator<Item = &Point>, Error> {
        if now.elapsed_ns(self.last_now).is_none() {
            return Err(Error::Stale);
        }
        Ok(self.storage.as_ref()[..self.len]
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(move |point| fresh(point.at.ticks, now, self.horizon_ns)))
    }

    /// Select the newest fresh matching observation without inventing a
    /// total order across independent sources.
    ///
    /// The projection selects the relevant domains and comparable value.
    /// Within a source, the original sequence orders equal-clock reports.
    /// Across sources, equally recent reports must agree. Capacity loss
    /// through the newest selected tick also makes the answer unknown.
    ///
    /// # Errors
    /// Foreign or regressed clock.
    pub fn latest<T: Copy + Eq>(
        &self,
        now: Stamp,
        project: impl Fn(&Point) -> Option<T>,
    ) -> Result<Option<T>, Error> {
        if now.elapsed_ns(self.last_now).is_none() {
            return Err(Error::Stale);
        }
        let points = &self.storage.as_ref()[..self.len];
        let Some(newest) = points
            .iter()
            .rev()
            .filter_map(|slot| slot.0.as_ref())
            .find(|point| fresh(point.at.ticks, now, self.horizon_ns) && project(point).is_some())
        else {
            return Ok(None);
        };
        let tick = newest.at.ticks;
        if self.discarded_through.is_some_and(|lost| {
            fresh(lost, now, self.horizon_ns)
                && now.ticks.wrapping_sub(lost) <= now.ticks.wrapping_sub(tick)
        }) {
            return Ok(None);
        }
        // Only the equal-tick suffix/prefix range is relevant. This reader
        // does not mutate the history or create an ordering between clocks.
        let age = now.ticks.wrapping_sub(tick);
        let start = points.partition_point(|slot| {
            slot.0
                .as_ref()
                .is_some_and(|point| now.ticks.wrapping_sub(point.at.ticks) > age)
        });
        let end = points.partition_point(|slot| {
            slot.0
                .as_ref()
                .is_some_and(|point| now.ticks.wrapping_sub(point.at.ticks) >= age)
        });
        let tied = points.get(start..end).ok_or(Error::Invalid)?;
        let mut selected = None;
        for point in tied.iter().filter_map(|slot| slot.0.as_ref()) {
            let Some(value) = project(point) else {
                continue;
            };
            if tied.iter().filter_map(|slot| slot.0.as_ref()).any(|other| {
                other.source == point.source
                    && other.sequence > point.sequence
                    && project(other).is_some()
            }) {
                continue;
            }
            if selected.is_some_and(|previous| previous != value) {
                return Ok(None);
            }
            selected = Some(value);
        }
        Ok(selected)
    }

    /// Pool only one exact domain, original source, and accounting unit.
    /// Capacity loss is conservatively visible even if the evicted sample
    /// belonged to a different domain. No elapsed coverage is invented.
    ///
    /// # Errors
    /// Foreign/regressed clock or count overflow.
    pub fn snapshot(
        &self,
        key: &Key,
        source: NonZeroU64,
        unit: Unit,
        now: Stamp,
    ) -> Result<Option<Snapshot>, Error> {
        let mut metrics = Metrics::default();
        let mut points = 0;
        let mut last_end = None;
        for point in self
            .points(now)?
            .filter(|p| &p.key == key && p.source == source && p.unit == unit)
        {
            metrics.observe(&Sample::point(point))?;
            points += 1;
            last_end = Some(point.at);
        }
        Ok(last_end.map(|last_end| Snapshot {
            key: *key,
            source,
            unit,
            last_end,
            intervals: 0,
            points,
            history_truncated: self
                .discarded_through
                .is_some_and(|tick| fresh(tick, now, self.horizon_ns)),
            metrics,
        }))
    }
}
