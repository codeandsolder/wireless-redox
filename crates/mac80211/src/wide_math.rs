// SPDX-License-Identifier: GPL-2.0-only
//! Wide integer division without kernel-unavailable compiler runtime helpers.
//!
//! Use native 64-bit division for the common path. For a wide numerator,
//! use base-2^32 long division for one small divisor limb; otherwise divide
//! its upper limb first when possible, then subtract aligned divisor
//! multiples. The remaining loop has at most 64 iterations on 64-bit
//! machines. No narrowing of the mathematical result or rounding shortcuts.

use core::num::NonZeroU128;

/// Ordered inclusive endpoints. Keep the native signed width in storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClosedInterval<T> {
    lo: T,
    hi: T,
}

impl<T: Copy> ClosedInterval<T> {
    pub(crate) const fn point(value: T) -> Self {
        Self {
            lo: value,
            hi: value,
        }
    }

    pub(crate) const fn lower(self) -> T {
        self.lo
    }

    pub(crate) const fn upper(self) -> T {
        self.hi
    }
}

// Primitive checked arithmetic and comparisons are const at both widths;
// using one implementation preserves the original narrow storage and avoids
// introducing a generic numeric trait or wide arithmetic in the i64 path.
macro_rules! signed_interval {
    ($signed:ty) => {
        impl ClosedInterval<$signed> {
            pub(crate) const fn new(lo: $signed, hi: $signed) -> Option<Self> {
                if lo <= hi {
                    Some(Self { lo, hi })
                } else {
                    None
                }
            }

            pub(crate) fn add(self, other: Self) -> Option<Self> {
                Some(Self {
                    lo: self.lo.checked_add(other.lo)?,
                    hi: self.hi.checked_add(other.hi)?,
                })
            }

            pub(crate) fn sub(self, other: Self) -> Option<Self> {
                Some(Self {
                    lo: self.lo.checked_sub(other.hi)?,
                    hi: self.hi.checked_sub(other.lo)?,
                })
            }
        }
    };
}

signed_interval!(i64);
signed_interval!(i128);

impl ClosedInterval<i64> {
    pub(crate) const fn midpoint(self) -> i64 {
        i64::midpoint(self.lo, self.hi)
    }

    pub(crate) fn widen(self) -> ClosedInterval<i128> {
        ClosedInterval {
            lo: i128::from(self.lo),
            hi: i128::from(self.hi),
        }
    }
}

impl ClosedInterval<i128> {
    /// The caller can only supply an already ordered interval.
    pub(crate) fn narrow(self) -> Option<ClosedInterval<i64>> {
        Some(ClosedInterval {
            lo: i64::try_from(self.lo).ok()?,
            hi: i64::try_from(self.hi).ok()?,
        })
    }

    /// The i64 centre and u64 radius always fit in i128.
    pub(crate) fn around(center: i64, radius: u64) -> Self {
        let center = i128::from(center);
        let radius = i128::from(radius);
        Self {
            lo: center - radius,
            hi: center + radius,
        }
    }

    pub(crate) const fn contains(self, value: i128) -> bool {
        value >= self.lo && value <= self.hi
    }

    pub(crate) const fn width(self) -> u128 {
        self.hi.abs_diff(self.lo)
    }

    // Separate endpoint overflow from a reversed interval when contracting.
    pub(crate) fn expanded_endpoints(self, amount: i128) -> Option<[i128; 2]> {
        Some([self.lo.checked_sub(amount)?, self.hi.checked_add(amount)?])
    }
}

/// Exact unsigned quotient and remainder for every nonzero divisor.
#[must_use = "retain the exact quotient and remainder"]
pub fn div_rem(numerator: u128, divisor: NonZeroU128) -> (u128, u128) {
    let denominator = divisor.get();
    if numerator < denominator {
        return (0, numerator);
    }
    if denominator.is_power_of_two() {
        return (
            numerator >> denominator.trailing_zeros(),
            numerator & (denominator - 1),
        );
    }
    if let (Ok(n), Ok(d)) = (u64::try_from(numerator), u64::try_from(denominator)) {
        return (u128::from(n / d), u128::from(n % d));
    }

    // Clock frequencies and ppb scale denominators commonly fit u32.
    // Each remainder is less than d, so appending a 32-bit limb fits
    // native u64 and each quotient limb fits 32 bits.
    if let Ok(d) = u32::try_from(denominator) {
        let d = u64::from(d);
        let mut quotient = 0_u128;
        let mut remainder = 0_u64;
        for limb in numerator.to_be_bytes().as_chunks::<4>().0 {
            let word = (remainder << 32) | u64::from(u32::from_be_bytes(*limb));
            quotient = (quotient << 32) | u128::from(word / d);
            remainder = word % d;
        }
        return (quotient, u128::from(remainder));
    }

    let mut quotient = 0;
    let mut remainder = numerator;
    // A one-limb denominator may produce a two-limb quotient. Divide the
    // high limb natively, leaving less than denominator * 2^64.
    if let (Ok(high), Ok(d)) = (u64::try_from(numerator >> 64), u64::try_from(denominator)) {
        quotient = u128::from(high / d) << 64;
        remainder -= quotient * denominator;
    }
    if remainder < denominator {
        return (quotient, remainder);
    }
    // A two-limb divisor already has a quotient of at most 64 bits.
    // After the upper-limb division above, both cases have the same bound.
    let shift = (denominator.leading_zeros() - remainder.leading_zeros()).min(63);
    let mut multiple = denominator << shift;
    let mut bit = 1_u128 << shift;
    while bit != 0 {
        if remainder >= multiple {
            remainder -= multiple;
            quotient |= bit;
        }
        bit >>= 1;
        multiple >>= 1;
    }
    (quotient, remainder)
}

/// Unsigned quotient rounded toward zero.
#[must_use = "retain the exact integer quotient"]
pub fn div(numerator: u128, divisor: NonZeroU128) -> u128 {
    div_rem(numerator, divisor).0
}

/// Unsigned quotient rounded upward, without overflowing numerator + divisor.
#[must_use = "preserve upward integer rounding"]
pub fn ceil(numerator: u128, divisor: NonZeroU128) -> u128 {
    let (quotient, remainder) = div_rem(numerator, divisor);
    // For nonzero remainder, the quotient is strictly below u128::MAX.
    quotient + u128::from(remainder != 0)
}

/// Convert a signed magnitude with exact handling of the negative limit.
#[must_use = "handle signed representability"]
pub fn signed_magnitude(magnitude: u128, negative: bool) -> Option<i128> {
    if negative && magnitude == 1_u128 << 127 {
        Some(i128::MIN)
    } else {
        let value = i128::try_from(magnitude).ok()?;
        Some(if negative { -value } else { value })
    }
}

/// Signed division by a positive denominator, rounded in the selected
/// direction. None denotes a nonpositive denominator.
#[must_use = "handle signed rounding and invalid denominators"]
pub fn signed_div(value: i128, divisor: i128, round_up: bool) -> Option<i128> {
    let divisor = NonZeroU128::new(u128::try_from(divisor).ok()?)?;
    let (quotient, remainder) = div_rem(value.unsigned_abs(), divisor);
    signed_magnitude(
        quotient + u128::from(remainder != 0 && round_up != (value < 0)),
        value < 0,
    )
}

#[cfg(test)]
mod tests;
