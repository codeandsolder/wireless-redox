// SPDX-License-Identifier: GPL-2.0-only
//! Checked outward-rounded signed arithmetic; no floating point or allocation.

use super::{Error, Interval, Result};
use crate::telemetry::Stamp;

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

pub(super) fn ceil_div(value: i128, divisor: i128) -> Result<i128> {
    let floor = value.div_euclid(divisor);
    floor
        .checked_add(i128::from(value.rem_euclid(divisor) != 0))
        .ok_or(Error::Overflow)
}

// Decompose before multiplying. The remainder multiplication is bounded by
// the two positive u64 scale operands; use unsigned arithmetic for it.
fn scale(value: i128, mul: u64, div: u64, ceil: bool) -> Result<i128> {
    let magnitude = value.unsigned_abs();
    let divisor = u128::from(div);
    let factor = u128::from(mul);
    let remainder = (magnitude % divisor) * factor;
    let magnitude = (magnitude / divisor)
        .checked_mul(factor)
        .and_then(|v| v.checked_add(remainder / divisor))
        .and_then(|v| {
            v.checked_add(u128::from(
                !remainder.is_multiple_of(divisor) && (ceil != (value < 0)),
            ))
        })
        .ok_or(Error::Overflow)?;
    if value < 0 {
        if magnitude == (1_u128 << 127) {
            Ok(i128::MIN)
        } else {
            i128::try_from(magnitude)
                .map(|v| -v)
                .map_err(|_| Error::Overflow)
        }
    } else {
        i128::try_from(magnitude).map_err(|_| Error::Overflow)
    }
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
    Interval::new(lo.div_euclid(PPB), ceil_div(hi, PPB)?)
}

pub(super) fn inverse_ppb(y: Interval, slope: Interval) -> Result<Interval> {
    let low = y.lo.checked_mul(PPB).ok_or(Error::Overflow)?;
    let high = y.hi.checked_mul(PPB).ok_or(Error::Overflow)?;
    // Positive slope is guaranteed by the validated oscillator limits.
    Interval::new(
        low.div_euclid(if low < 0 { slope.lo } else { slope.hi }),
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
        y.lo.checked_mul(PPB)
            .ok_or(Error::Overflow)?
            .div_euclid(x.hi)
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
