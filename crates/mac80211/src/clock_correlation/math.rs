// SPDX-License-Identifier: GPL-2.0-only
//! Checked outward-rounded signed arithmetic; no floating point or allocation.

use super::{Error, Interval, Result};
use crate::{telemetry::Stamp, wide_math};
use core::num::NonZeroU128;

pub(super) const PPB: i128 = 1_000_000_000;
pub(super) const HALF: u64 = 1 << 63;

pub(super) fn delta_ticks(now: Stamp, base: Stamp) -> Result<i64> {
    if now.clock != base.clock {
        return Err(Error::Clock);
    }
    let raw = now.ticks.wrapping_sub(base.ticks);
    if raw == HALF {
        return Err(Error::Ambiguous);
    }
    Ok(i64::from_ne_bytes(raw.to_ne_bytes()))
}

fn floor_div(value: i128, divisor: i128) -> Result<i128> {
    wide_math::signed_div(value, divisor, false).ok_or(Error::Invalid)
}

pub(super) fn ceil_div(value: i128, divisor: i128) -> Result<i128> {
    wide_math::signed_div(value, divisor, true).ok_or(Error::Invalid)
}

// Decompose before multiplying. The remainder multiplication is bounded by
// the two positive u64 scale operands; use unsigned arithmetic for it.
fn scale(value: i128, mul: u64, div: u64, ceil: bool) -> Result<i128> {
    let divisor = NonZeroU128::new(u128::from(div)).ok_or(Error::Invalid)?;
    let factor = u128::from(mul);
    let (quotient, remainder) = wide_math::div_rem(value.unsigned_abs(), divisor);
    let (fraction, remainder) = wide_math::div_rem(remainder * factor, divisor);
    let magnitude = quotient
        .checked_mul(factor)
        .and_then(|v| v.checked_add(fraction))
        .and_then(|v| v.checked_add(u128::from(remainder != 0 && ceil != (value < 0))))
        .ok_or(Error::Overflow)?;
    wide_math::signed_magnitude(magnitude, value < 0).ok_or(Error::Overflow)
}

pub(super) fn relative_ns(stamp: Stamp, base: Stamp) -> Result<Interval> {
    let delta = i128::from(delta_ticks(stamp, base)?);
    let rate = base.clock.hz.get();
    Interval::new(
        scale(delta, 1_000_000_000, rate, false)?,
        scale(delta, 1_000_000_000, rate, true)?,
    )
}

pub(super) fn relative_ticks(interval: Interval, hz: u64) -> Result<Interval> {
    Interval::new(
        scale(interval.lo, hz, 1_000_000_000, false)?,
        scale(interval.hi, hz, 1_000_000_000, true)?,
    )
}

// Integer ticks contained in a time interval, rather than a covering
// outward-rounded interval of ticks. The time interval is already an
// outward bound; an impossible fractional-only tick interval is empty.
pub(super) fn integral_ticks(interval: Interval, hz: u64) -> Result<Interval> {
    Interval::new(
        scale(interval.lo, hz, 1_000_000_000, true)?,
        scale(interval.hi, hz, 1_000_000_000, false)?,
    )
    .map_err(|_| Error::OutsideValidity)
}

pub(super) fn product_ppb(x: Interval, slope: Interval) -> Result<Interval> {
    let values = [
        x.lo.checked_mul(slope.lo),
        x.lo.checked_mul(slope.hi),
        x.hi.checked_mul(slope.lo),
        x.hi.checked_mul(slope.hi),
    ];
    let mut lo = i128::MAX;
    let mut hi = i128::MIN;
    for value in values {
        let value = value.ok_or(Error::Overflow)?;
        lo = lo.min(value);
        hi = hi.max(value);
    }
    Interval::new(floor_div(lo, PPB)?, ceil_div(hi, PPB)?)
}

pub(super) fn inverse_ppb(y: Interval, slope: Interval) -> Result<Interval> {
    let low = y.lo.checked_mul(PPB).ok_or(Error::Overflow)?;
    let high = y.hi.checked_mul(PPB).ok_or(Error::Overflow)?;
    // Positive slope is guaranteed by the validated oscillator limits.
    Interval::new(
        floor_div(low, if low < 0 { slope.lo } else { slope.hi })?,
        ceil_div(high, if high < 0 { slope.hi } else { slope.lo })?,
    )
}

pub(super) fn wander(x: Interval, rate: u32) -> Result<i128> {
    let extent = x.lo.unsigned_abs().max(x.hi.unsigned_abs());
    let extent = i128::try_from(extent).map_err(|_| Error::Overflow)?;
    ceil_div(
        extent
            .checked_mul(i128::from(rate))
            .ok_or(Error::Overflow)?,
        PPB,
    )
}

pub(super) fn slope_between(x: Interval, y: Interval, prior: Interval) -> Result<(i128, i128)> {
    if x.lo <= 0 {
        // Overlapping source intervals do not establish an ordered baseline.
        return Ok((prior.lo, prior.hi));
    }
    let lo = if y.lo <= 0 {
        prior.lo
    } else {
        floor_div(y.lo.checked_mul(PPB).ok_or(Error::Overflow)?, x.hi)?
    };
    let hi = if y.hi < 0 {
        prior.lo - 1
    } else {
        ceil_div(y.hi.checked_mul(PPB).ok_or(Error::Overflow)?, x.lo)?
    };
    // Preserve impossible constraints, including those caused by an outlier.
    Ok((
        lo.clamp(prior.lo, prior.hi + 1),
        hi.clamp(prior.lo - 1, prior.hi),
    ))
}
