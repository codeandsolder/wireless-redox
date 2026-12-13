// SPDX-License-Identifier: GPL-2.0-only
//! Checked closed intervals independent of measurement units.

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
