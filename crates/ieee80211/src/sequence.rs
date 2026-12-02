// SPDX-License-Identifier: GPL-2.0-only
//! Sequence control and 12-bit serial-number arithmetic.
//!
//! Derived from Linux include/linux/ieee80211.h (see docs/reference.md).
//! The half-range case is deliberately not a total order.

/// A modulo-4096 sequence number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Sequence(u16);

impl Sequence {
    /// Modulus of the twelve-bit sequence-number space.
    pub const MODULUS: u16 = 4096;
    /// Mask selecting the twelve sequence-number bits.
    pub const MASK: u16 = Self::MODULUS - 1;
    /// Half the sequence space, beyond which ordering is ambiguous.
    pub const HALF_RANGE: u16 = Self::MODULUS / 2;

    /// Reduce a serial number modulo the sequence space.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn new(raw: u16) -> Self {
        Self(raw & Self::MASK)
    }

    /// Return the normalized twelve-bit sequence number.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The forward distance from this serial number to another.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn distance_to(self, other: Self) -> u16 {
        other.0.wrapping_sub(self.0) & Self::MASK
    }

    /// Advance modulo the sequence space.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn advance(self, count: u16) -> Self {
        Self::new(self.0.wrapping_add(count))
    }

    /// Strict serial-number comparison within a half-window.
    /// Exactly opposite serial numbers compare false in both directions.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn precedes(self, other: Self) -> bool {
        let d = self.distance_to(other);
        d != 0 && d < Self::HALF_RANGE
    }

    /// Linux's inclusive sequence comparison, including the half-range tie.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn precedes_or_equal(self, other: Self) -> bool {
        self.distance_to(other) <= Self::HALF_RANGE
    }
}

/// Sequence Control field, with 12-bit sequence and four-bit fragment number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SequenceControl(u16);

impl SequenceControl {
    /// Decode the little-endian Sequence Control field.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn from_wire(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// Return None for a fragment number outside 0..=15.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn new(sequence: Sequence, fragment: u8) -> Option<Self> {
        if fragment > 15 {
            return None;
        }
        Some(Self((sequence.get() << 4) | fragment as u16))
    }

    /// Sequence-number component of Sequence Control.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn sequence(self) -> Sequence {
        Sequence::new(self.0 >> 4)
    }

    /// Four-bit fragment-number component of Sequence Control.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn fragment(self) -> u8 {
        self.0.to_le_bytes()[0] & 15
    }

    /// Encode the combined sequence and fragment fields in wire order.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }
}
