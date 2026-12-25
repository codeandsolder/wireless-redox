// SPDX-License-Identifier: GPL-2.0-only
//! Wide integer division without kernel-unavailable compiler runtime helpers.
//!
//! Use native 64-bit division for the common path. For a wide numerator,
//! use base-2^32 long division for one small divisor limb; otherwise divide
//! its upper limb first when possible, then subtract aligned divisor
//! multiples. The remaining loop has at most 64 iterations on 64-bit
//! machines. No narrowing of the mathematical result or rounding shortcuts.

use core::num::NonZeroU128;

mod interval;

/// Ordered inclusive endpoints. Keep the native signed width in storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClosedInterval<T> {
    lo: T,
    hi: T,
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
