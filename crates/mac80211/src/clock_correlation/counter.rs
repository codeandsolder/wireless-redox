// SPDX-License-Identifier: GPL-2.0-only
//! Producer-owned wrap extension. No reset or epoch is inferred from time.

use super::{CrossTime, Error, Interval, Result, math};
use crate::telemetry::{Clock, Stamp};
use core::num::NonZeroU64;

/// A raw counter's original width (1–64 bits) and current extended stamp.
///
/// A producer must observe often enough that forward motion is strictly
/// below half a raw counter period. A reset requires a new clock incarnation;
/// no modular algorithm can identify a reset that looks like normal motion.
#[derive(Debug)]
pub struct Counter {
    stamp: Stamp,
    mask: u64,
    half: u64,
}

const fn geometry(bits: u8) -> Result<(u64, u64)> {
    if bits == 0 || bits > 64 {
        return Err(Error::Invalid);
    }
    let half = 1_u64 << (bits - 1);
    Ok((half | (half - 1), half))
}

const fn modular_delta(start: u64, end: u64, mask: u64) -> Result<u64> {
    if start > mask || end > mask {
        return Err(Error::Invalid);
    }
    Ok(end.wrapping_sub(start) & mask)
}

const fn forward(delta: u64, half: u64) -> Result<u64> {
    if delta >= half {
        Err(Error::Ambiguous)
    } else {
        Ok(delta)
    }
}

impl Counter {
    /// Start or resume from the caller's exact extended timestamp.
    /// # Errors
    /// Counter width outside 1–64 bits.
    pub const fn new(stamp: Stamp, bits: u8) -> Result<Self> {
        let (mask, half) = match geometry(bits) {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        Ok(Self { stamp, mask, half })
    }

    /// Last accepted extended timestamp.
    #[must_use = "retain the original clock incarnation and extended ticks"]
    pub const fn stamp(&self) -> Stamp {
        self.stamp
    }

    const fn delta(&self, raw: u64) -> Result<u64> {
        modular_delta(self.stamp.ticks & self.mask, raw, self.mask)
    }

    /// Resolve a raw value within independently established extended-count
    /// bounds, without advancing any producer or selecting the nearest wrap.
    ///
    /// The inclusive non-wrapping window is in original hardware counts and
    /// must refer to the same qualified counter incarnation as the raw event.
    /// Unlike `near`, the interval need not be centered on a recent anchor:
    /// even a long asymmetric window can identify exactly one congruent count.
    ///
    /// # Errors
    /// Invalid width, raw value or empty window; no matching count inside
    /// the window; or multiple possible wraps.
    pub fn resolve(raw: u64, bits: u8, counts: core::ops::RangeInclusive<u64>) -> Result<u64> {
        let (mask, _) = geometry(bits)?;
        if raw > mask || counts.is_empty() {
            return Err(Error::Invalid);
        }
        let (first, last) = (*counts.start(), *counts.end());
        let delta = modular_delta(first & mask, raw, mask)?;
        let count = first
            .checked_add(delta)
            .filter(|count| *count <= last)
            .ok_or(Error::OutsideValidity)?;
        // A second congruent count exists iff the remaining interval spans
        // a complete raw period. This also handles a full-width counter
        // without representing 2^64 or shifting by 64.
        if last - count > mask {
            return Err(Error::Ambiguous);
        }
        Ok(count)
    }

    /// Resolve the candidate integer count window for a timed occurrence
    /// with an independently qualified scale and latch residual.
    ///
    /// The timestamp's anchor is an absolute, nonwrapping extended
    /// coordinate. The actual occurrence is at
    /// `count * ticks_per_count + residual time`. Intersect the time
    /// interval with all such possible counts, without rounding to the
    /// nearest tick or choosing a raw-counter wrap.
    ///
    /// # Errors
    /// Invalid time interval, arithmetic overflow or no representable
    /// count in the chosen nonwrapping coordinate.
    pub fn occurrence_window(
        time: CrossTime,
        ticks_per_count: NonZeroU64,
        residual_ns: Interval,
    ) -> Result<core::ops::RangeInclusive<u64>> {
        time.tick_bounds()?;
        let anchor = time.anchor();
        let delta = math::integral_ticks(time.ns().sub(residual_ns)?, anchor.clock.hz.get())?;
        let base = i128::from(anchor.ticks);
        let lo = base
            .checked_add(delta.lower())
            .ok_or(Error::Overflow)?
            .max(0);
        let hi = base
            .checked_add(delta.upper())
            .ok_or(Error::Overflow)?
            .min(i128::from(u64::MAX));
        if lo > hi {
            return Err(Error::OutsideValidity);
        }
        let scale = ticks_per_count.get();
        let lo = u64::try_from(lo)
            .map_err(|_| Error::Overflow)?
            .div_ceil(scale);
        let hi = u64::try_from(hi).map_err(|_| Error::Overflow)? / scale;
        if lo > hi {
            return Err(Error::OutsideValidity);
        }
        Ok(lo..=hi)
    }

    /// Bound a monotonic extended counter using independently qualified
    /// elapsed time, relative rate and endpoint measurement residuals.
    ///
    /// The rate is source-clock time per reference-clock time, relative to
    /// the nominal frequency. Residuals are signed source-clock nanoseconds
    /// from each count anchor to its actual sampling instant. Bounds are
    /// outward-rounded in time, then restricted to representable integer
    /// ticks. This does not infer a rate, reset, or maximum sampling gap.
    /// The caller must establish continuity and the elapsed-time interval.
    ///
    /// # Errors
    /// Negative elapsed time, invalid rate, impossible integer count,
    /// or an extended coordinate that might exceed the u64 epoch.
    pub fn forward_window(
        anchor: Stamp,
        elapsed_ns: Interval,
        rate_error_ppb: u32,
        before_residual_ns: Interval,
        after_residual_ns: Interval,
    ) -> Result<core::ops::RangeInclusive<u64>> {
        if elapsed_ns.lower() < 0 {
            return Err(Error::OutOfOrder);
        }
        let rate = i128::from(rate_error_ppb);
        if rate >= math::PPB {
            return Err(Error::Invalid);
        }
        let slope = Interval::new(math::PPB - rate, math::PPB + rate)?;
        let advance = math::product_ppb(elapsed_ns, slope)?
            .sub(after_residual_ns.sub(before_residual_ns)?)?;
        let ticks = math::integral_ticks(advance, anchor.clock.hz.get())?;
        let lo = u64::try_from(ticks.lower().max(0)).map_err(|_| Error::Overflow)?;
        if ticks.upper() < 0 {
            return Err(Error::OutsideValidity);
        }
        let hi = u64::try_from(ticks.upper()).map_err(|_| Error::Overflow)?;
        let lo = anchor.ticks.checked_add(lo).ok_or(Error::Overflow)?;
        let hi = anchor.ticks.checked_add(hi).ok_or(Error::Overflow)?;
        Ok(lo..=hi)
    }

    /// Extend a monotonic producer sample, rejecting ambiguous or backward
    /// raw motion without mutating state.
    /// # Errors
    /// Raw value outside the counter width or motion of at least half a period.
    pub fn observe(&mut self, raw: u64) -> Result<Stamp> {
        let delta = forward(self.delta(raw)?, self.half)?;
        self.stamp.ticks = self.stamp.ticks.wrapping_add(delta);
        Ok(self.stamp)
    }

    // Shared stateless operation for a pair of raw timestamps which are
    // already known to belong to one clock. It assigns no clock identity.
    pub(crate) fn raw_forward_delta(start: u64, end: u64, bits: u8) -> Result<u64> {
        let (mask, half) = geometry(bits)?;
        forward(modular_delta(start, end, mask)?, half)
    }

    /// Resolve an out-of-order hardware event around the most recent anchor.
    /// Does not advance the producer's wrap-extension state.
    /// # Errors
    /// Invalid raw value or exactly half-period separation. Caller must know
    /// the event really lies within half a period of the anchor.
    pub fn near(&self, raw: u64) -> Result<Stamp> {
        let delta = self.delta(raw)?;
        if delta == self.half {
            return Err(Error::Ambiguous);
        }
        let ticks = if delta < self.half {
            self.stamp.ticks.wrapping_add(delta)
        } else {
            self.stamp.ticks.wrapping_sub((self.mask - delta) + 1)
        };
        Ok(Stamp {
            ticks,
            ..self.stamp
        })
    }

    /// Explicit reset to a new incarnation, possibly at a different rate.
    /// # Errors
    /// Reused clock incarnation or raw value outside the original width.
    pub fn restart(&mut self, clock: Clock, raw: u64) -> Result<Stamp> {
        if clock.domain == self.stamp.clock.domain {
            return Err(Error::Clock);
        }
        if raw > self.mask {
            return Err(Error::Invalid);
        }
        self.stamp = Stamp { clock, ticks: raw };
        Ok(self.stamp)
    }
}
