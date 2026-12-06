// SPDX-License-Identifier: GPL-2.0-only
//! Common-window occupancy measurements and bounded opportunity estimates.

use super::{Bounds, Error};
use crate::regulatory::ChannelDef;
use core::num::NonZeroU32;

/// One synchronized observation of clear 20 MHz subchannels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pattern {
    /// Clear bits in the survey geometry's nominal subchannel order.
    pub clear: u16,
    /// Number of common observation units with precisely this pattern.
    pub units: NonZeroU32,
}

/// Qualified measurements from the same observation window.
///
/// Only the original measurement producer can convert calibrated spectral
/// reports or CCA observations to comparable clear/busy evidence. Raw FFT
/// energy or independent dwell windows are not synchronized patterns.
#[derive(Clone, Copy, Debug)]
pub enum Samples<'a> {
    /// Marginal clear counts, with None for unsurveyed subchannels.
    /// Each known count uses the same denominator and window.
    Marginal(&'a [Option<u32>]),
    /// Joint clear patterns, sorted by strictly increasing mask.
    Joint {
        /// Bits actually observed simultaneously; others are unknown.
        observed: u16,
        /// Disjoint pattern histogram covering the entire denominator.
        patterns: &'a [Pattern],
    },
}

pub(super) struct Survey<'a> {
    pub(super) geometry: ChannelDef,
    pub(super) total: NonZeroU32,
    pub(super) primary: u16,
    pub(super) observed: u16,
    clear: [u32; 16],
    patterns: Option<&'a [Pattern]>,
}

impl<'a> Survey<'a> {
    pub(super) fn new(
        geometry: ChannelDef,
        total: NonZeroU32,
        samples: Samples<'a>,
    ) -> Result<Self, Error> {
        if geometry.punctured() != 0 {
            return Err(Error::Invalid);
        }
        let count = geometry.nominal_subchannels().count();
        let nominal = u16::MAX >> (16 - count);
        let primary = geometry
            .nominal_subchannels()
            .position(|sub| sub.primary)
            .ok_or(Error::Invalid)?;
        let mut survey = Self {
            geometry,
            total,
            primary: 1 << primary,
            observed: 0,
            clear: [0; 16],
            patterns: None,
        };
        match samples {
            Samples::Marginal(values) => {
                if values.len() != count {
                    return Err(Error::Invalid);
                }
                for (i, clear) in values.iter().copied().enumerate() {
                    if let Some(clear) = clear {
                        if clear > total.get() {
                            return Err(Error::Invalid);
                        }
                        survey.observed |= 1 << i;
                        survey.clear[i] = clear;
                    }
                }
            }
            Samples::Joint { observed, patterns } => {
                if observed & !nominal != 0 {
                    return Err(Error::Invalid);
                }
                let mut sum = 0_u32;
                let mut previous = None;
                for pattern in patterns {
                    if pattern.clear & !observed != 0
                        || previous.is_some_and(|p| p >= pattern.clear)
                    {
                        return Err(Error::Invalid);
                    }
                    previous = Some(pattern.clear);
                    sum = sum.checked_add(pattern.units.get()).ok_or(Error::Invalid)?;
                    if sum > total.get() {
                        return Err(Error::Invalid);
                    }
                }
                if sum != total.get() {
                    return Err(Error::Invalid);
                }
                survey.observed = observed;
                survey.patterns = Some(patterns);
            }
        }
        Ok(survey)
    }

    /// Map an actual occupied geometry by absolute center frequency,
    /// not by the candidate's potentially different bitmap coordinates.
    pub(super) fn mask(&self, channel: ChannelDef) -> Option<u16> {
        if channel.primary() != self.geometry.primary() {
            return None;
        }
        let mut mask = 0;
        for sub in channel.subchannels() {
            let index = self
                .geometry
                .nominal_subchannels()
                .position(|nominal| nominal.center_khz == sub.center_khz)?;
            mask |= 1 << index;
        }
        (mask & self.primary != 0 && mask & !self.observed == 0).then_some(mask)
    }

    fn marginal_bounds(&self, mask: u16) -> (u64, u64) {
        let mut busy = 0_u64;
        let mut upper = self.total.get();
        let mut bits = mask;
        while bits != 0 {
            let clear = self.clear[bits.trailing_zeros() as usize];
            busy += u64::from(self.total.get() - clear);
            upper = upper.min(clear);
            bits &= bits - 1;
        }
        (
            u64::from(self.total.get()).saturating_sub(busy),
            u64::from(upper),
        )
    }

    pub(super) fn score(&self, masks: &[u16]) -> Bounds {
        let (low, high) = self.patterns.map_or_else(
            || {
                // The masks are nested, smallest first. Write the maximum
                // usable width as a sum of incremental widths times the
                // indicator that each complete mask is clear. Frechet bounds
                // apply independently to each nonnegative term; no assumed
                // independence and no double-counting narrower alternatives.
                let (mut low, mut high, mut prior_width) = (0, 0, 0);
                for &mask in masks {
                    let width = u64::from(mask.count_ones());
                    let increment = width - prior_width;
                    let (l, h) = self.marginal_bounds(mask);
                    low += increment * l;
                    high += increment * h;
                    prior_width = width;
                }
                (low, high)
            },
            |patterns| {
                let sum = patterns
                    .iter()
                    .map(|pattern| {
                        let width = masks
                            .iter()
                            .rev()
                            .find(|mask| pattern.clear & **mask == **mask)
                            .map_or(0, |mask| mask.count_ones());
                        u64::from(width) * u64::from(pattern.units.get())
                    })
                    .sum::<u64>();
                (sum, sum)
            },
        );
        let total = u64::from(self.total.get());
        // One subchannel = 20 MHz, scaled in thousandths of a MHz.
        Bounds {
            lower: u32::try_from(low * 20_000 / total).unwrap_or(u32::MAX),
            upper: u32::try_from((high * 20_000).div_ceil(total)).unwrap_or(u32::MAX),
        }
    }
}

#[cfg(test)]
mod tests;
