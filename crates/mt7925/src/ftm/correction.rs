// SPDX-License-Identifier: GPL-2.0-only
//! Original timestamp-lane correction, without claiming physical calibration.
//!
//! The optional table branch consumes coefficients from the current device
//! and mode. No captured firmware table is installed as a default calibration.

use super::{COUNTER_MASK, Pair, PhyTimingInput, TimingInput, fine::FineEstimate};

/// Counter source and format selected by the original report processor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecondLane {
    /// Ordinary coarse/fractional PHY counter.
    Ordinary(PhyTimingInput),
    /// Alternate workspace counter (+0x134/+0x138) for format one.
    Alternate {
        /// Original 48-bit alternate counter, not the ordinary coarse source.
        counter: u64,
        /// Original byte at workspace +0x10f; zero selects the larger offset.
        role: u8,
    },
}

impl SecondLane {
    fn before_table(self, fine: FineEstimate) -> Option<u64> {
        match self {
            Self::Ordinary(phy) => phy.second_before_table(fine),
            Self::Alternate { counter, role } => {
                if counter > COUNTER_MASK {
                    return None;
                }
                let offset = if role == 0 { 0x2_3280 } else { 0x1_1940 };
                let magnitude = u32::try_from(fine.scaled_ticks().unsigned_abs()).ok()?;
                // e0060860..086c subtracts a positive 32-bit magnitude.
                // e006091c..0932 instead adds the ZERO-EXTENDED 32-bit
                // difference times four (SRLI 30 produces the high word).
                // A raw negative estimate that scales to zero still takes
                // the negative branch. Do not normalize these two paths.
                let second = if fine.raw() < 0 {
                    counter.wrapping_sub(u64::from(offset + magnitude) * 4)
                } else {
                    counter.wrapping_add(u64::from(magnitude.wrapping_sub(offset)) * 4)
                };
                Some(second & COUNTER_MASK)
            }
        }
    }
}

/// Three halfwords selected from the current calibration-table image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableCoefficients {
    /// T1: additional second-lane subtraction.
    pub second: u16,
    /// T2: first-lane addition.
    pub first: u16,
    /// T3: subtraction from the retained bias accumulator.
    pub bias: u16,
}

impl TableCoefficients {
    /// Select a coefficient triplet from the recovered three-column table
    /// geometry. The caller supplies the actual table images; their physical
    /// calibration and epoch provenance remain external to this arithmetic.
    #[must_use = "do not invent coefficients for missing table entries"]
    pub fn select(
        width: u8,
        mode: u8,
        second: &[u16],
        first: &[[u16; 3]],
        bias: &[u16],
    ) -> Option<Self> {
        let w = usize::from(width);
        Some(Self {
            second: *second.get(w)?,
            first: *first.get(usize::from(mode))?.get(w)?,
            bias: *bias.get(w)?,
        })
    }
}

/// Original optional table gate, not evidence that the tables are calibrated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TableAdjustment {
    /// The firmware bypasses the table unless its raw gate equals one.
    Disabled,
    /// Explicit coefficients selected for this input.
    Enabled(TableCoefficients),
}

impl TableAdjustment {
    /// Decode the original gate; enabled correction needs actual coefficients.
    #[must_use = "retain the original gate and reject missing enabled coefficients"]
    pub const fn from_gate(gate: u8, coefficients: Option<TableCoefficients>) -> Option<Self> {
        if gate == 1 {
            match coefficients {
                Some(values) => Some(Self::Enabled(values)),
                None => None,
            }
        } else {
            Some(Self::Disabled)
        }
    }
}

/// Calculated workspace values and next bias; not a committed or calibrated pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimestampCorrection {
    /// Original two lane values reduced to 48 bits.
    pub pair: Pair,
    /// Bias to retain after the optional table step, in original signed i32 form.
    pub next_bias: i32,
}

impl TimestampCorrection {
    /// Reproduce e00607da..e00608de and both second-lane branches.
    ///
    /// The optional bias wraps at 32 bits before being sign-extended into
    /// the second-lane subtraction. Its sum with T1 is wider than i32.
    /// The caller must commit bias and pair only for the owning report;
    /// this function neither sets the firmware ready flag nor qualifies a
    /// physical ranging observation.
    #[must_use = "retain both lane values and the next bias for the owning report"]
    pub fn calculate(
        input: TimingInput,
        source: SecondLane,
        fine: FineEstimate,
        table: TableAdjustment,
        retained_bias: i32,
    ) -> Option<Self> {
        if input.input_ticks > COUNTER_MASK {
            return None;
        }
        let mut pair = Pair {
            first: input.first_before_table(),
            second: source.before_table(fine)?,
        };
        let mut next_bias = retained_bias;
        if let TableAdjustment::Enabled(values) = table {
            next_bias = retained_bias.wrapping_sub(i32::from(values.bias));
            pair.first = pair.first.wrapping_add(u64::from(values.first)) & COUNTER_MASK;
            let subtraction = i64::from(next_bias) + i64::from(values.second);
            pair.second = pair.second.wrapping_add_signed(-subtraction) & COUNTER_MASK;
        }
        Some(Self { pair, next_bias })
    }
}
