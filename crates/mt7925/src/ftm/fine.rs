// SPDX-License-Identifier: GPL-2.0-only
//! Recovered MT7925 PHY fine timestamp estimator arithmetic.
//!
//! The August 2026 estimator consumes complete hardware sample prefixes.
//! This module does not own the hardware measurement engine or establish
//! the validity of a ranging exchange. Provenance and qualification:
//! docs/qualification/features/219-mt7925-fine.md.

/// Signed result of the original PHY fine estimator, before multiplication
/// by 50/64.
///
/// This is a raw device-specific correction, not the shared
/// calibrated ranging uncertainty or proof of measurement ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FineEstimate(i16);

impl FineEstimate {
    /// Explicit zero correction, for pre-fine diagnostic arithmetic.
    pub const ZERO: Self = Self(0);

    /// Accept the signed 14-bit estimator domain, not a scaled magnitude.
    #[must_use = "retain the signed estimator result"]
    pub const fn new(value: i16) -> Option<Self> {
        if value >= -8192 && value <= 8191 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Reproduce the firmware's running signed average across estimator passes.
    ///
    /// The outer loop executes `(paths >> 2) + 1` times. Each intermediate
    /// division truncates toward zero, so a single division of the sum
    /// at the end is not equivalent. The path byte is the raw workspace
    /// count, not a claim that those RF paths have been qualified.
    #[must_use = "retain the averaged correction only for a complete pass sequence"]
    pub fn average_passes(paths: u8, passes: &[Self]) -> Option<Self> {
        if passes.len() != usize::from(paths >> 2) + 1 {
            return None;
        }
        let mut average = 0_i32;
        for (index, pass) in passes.iter().enumerate() {
            let previous = i32::try_from(index).ok()?;
            average = (previous * average + i32::from(pass.raw())) / (previous + 1);
        }
        Self::new(i16::try_from(average).ok()?)
    }

    /// The original signed estimate.
    #[must_use = "preserve the unscaled signed estimator output"]
    pub const fn raw(self) -> i16 {
        self.0
    }

    /// Apply the firmware's magnitude-first 50/64 scaling, then restore sign.
    /// Both signs truncate toward zero; an arithmetic shift of the signed
    /// product would round negative nonmultiples in the wrong direction.
    #[must_use = "use the correction in nominal 250 ps workspace ticks"]
    pub fn scaled_ticks(self) -> i64 {
        i64::from(self.0) * 50 / 64
    }
}

/// One decoded complex sample from the PHY fine-estimator engine.
///
/// Each component has a signed ten-bit mantissa and signed five-bit
/// exponent, with a bias of three and saturation to +/-16383. Component
/// order is the low and high fifteen-bit field of the engine result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FineComplexSample {
    low: i16,
    high: i16,
}

impl FineComplexSample {
    /// Construct a sample from already decoded, range-checked components.
    #[must_use = "reject components outside the engine saturation range"]
    pub const fn new(low: i16, high: i16) -> Option<Self> {
        if low >= -16383 && low <= 16383 && high >= -16383 && high <= 16383 {
            Some(Self { low, high })
        } else {
            None
        }
    }

    /// Decode the low thirty bits of a result from the PHY sample register.
    ///
    /// The upper two register bits are not part of the estimator sample.
    #[must_use = "retain both signed complex components"]
    pub fn decode(word: u32) -> Self {
        Self {
            low: decode_fine_component(word),
            high: decode_fine_component(word >> 15),
        }
    }

    /// Components in register field order.
    #[must_use = "preserve the signed component order"]
    pub const fn components(self) -> [i16; 2] {
        [self.low, self.high]
    }

    /// Sum of squared components across the four sample groups of a candidate.
    ///
    /// The engine's saturation bound guarantees the sum fits in a u32.
    #[must_use = "retain the candidate power for fine-estimator weighting"]
    pub fn candidate_power(samples: [Self; 4]) -> u32 {
        samples
            .into_iter()
            .map(|sample| {
                let low = i32::from(sample.low).unsigned_abs();
                let high = i32::from(sample.high).unsigned_abs();
                low * low + high * high
            })
            .sum()
    }
}

fn decode_fine_component(word: u32) -> i16 {
    // Both fields are independently signed. The maximum left shift is 18,
    // so the intermediate remains within an i32 even before saturation.
    let mantissa = i32::from_ne_bytes(((word & 0x3ff) << 22).to_ne_bytes()) >> 22;
    let exponent = i32::from_ne_bytes(((word & 0x7c00) << 17).to_ne_bytes()) >> 27;
    let shift = exponent + 3;
    let value = if shift >= 0 {
        mantissa << shift
    } else {
        mantissa >> -shift
    };
    // This conversion is exact after clamping, including negative values.
    let bytes = value.clamp(-16383, 16383).to_le_bytes();
    i16::from_le_bytes([bytes[0], bytes[1]])
}

/// A delay candidate and the power of its four complex samples.
///
/// The delay is the signed halfword held in the estimator's candidate
/// array, after the engine's initial magnitude conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FineDelayCandidate {
    /// Candidate delay in the estimator's phase domain.
    pub delay: i16,
    /// Sum of squared complex sample components.
    pub power: u32,
}

impl FineDelayCandidate {
    /// Decode the five indexed engine words belonging to one candidate.
    #[must_use = "retain the delay and its corresponding sample power"]
    pub fn from_engine_words([delay, a, b, c, d]: [u32; 5]) -> Self {
        // e0061da0: bit 13 selects the negative-magnitude conversion.
        // Otherwise the firmware stores the original low halfword.
        let delay = if delay & 0x2000 == 0 {
            delay
        } else {
            0x4000 - (delay & 0x3fff)
        };
        let bytes = delay.to_le_bytes();
        Self {
            delay: i16::from_le_bytes([bytes[0], bytes[1]]),
            power: FineComplexSample::candidate_power([a, b, c, d].map(FineComplexSample::decode)),
        }
    }
}

// Forty-two original coefficients at August DLM 0x02217e68, in six
// rows with stride seven. The power-ratio bucket addresses columns 0..5.
const FINE_WEIGHT: [[i32; 7]; 6] = [
    [64, 47, 26, 0, 0, 0, 0],
    [64, 53, 47, 26, 0, 0, 0],
    [64, 58, 53, 47, 26, 0, 0],
    [64, 64, 63, 58, 53, 47, 26],
    [64, 64, 64, 64, 63, 58, 53],
    [64, 64, 64, 64, 64, 64, 63],
];

/// Reproduce the August firmware's per-stage delay selection.
///
/// Uses the circular phase difference, the 384-unit earlier-candidate
/// acceptance window, and the original power-ratio weighting table.
/// `earliest_only` selects the unweighted earliest accepted delay.
/// The mode byte is the original workspace +0x10d value, not a host
/// bandwidth enumeration. The output is the signed 16-bit intermediate;
/// it is not an authenticated or calibrated fine correction.
///
/// Returns `None` if the stage has no candidates or exceeds the
/// sixteen entries in the hardware candidate array.
#[must_use = "use the result only with the corresponding estimator stage"]
pub fn select_fine_delay(
    candidates: &[FineDelayCandidate],
    mode: u8,
    earliest_only: bool,
) -> Option<i16> {
    let (first, rest) = candidates.split_first()?;
    if candidates.len() > 16 {
        return None;
    }
    let mut earliest = i32::from(first.delay);
    let mut earliest_power = first.power;
    let mut next = 0;
    let mut next_power = 0;
    let mut selected = earliest;
    let shift = if mode <= 4 { 7 - mode } else { 0 };
    for candidate in rest {
        let mut delay = i32::from(candidate.delay);
        let difference = delay - earliest;
        if difference > 2047 {
            delay -= 4096;
        } else if difference < -2048 {
            delay += 4096;
        }
        if delay < earliest - 384 {
            continue;
        }
        if delay < earliest {
            next = earliest;
            next_power = earliest_power;
            earliest = delay;
            earliest_power = candidate.power;
        } else if delay < next {
            next = delay;
            next_power = candidate.power;
        }
        let delta = next - earliest;
        let coefficient = if earliest_only {
            64
        } else {
            // RV32 left shifts intentionally discard high bits. A negative
            // shifted delay is compared unsigned and selects the last row.
            let row = (delta >> shift).cast_unsigned().min(5) as usize;
            let column = (1..=5)
                .filter(|&bit| next_power >= earliest_power.wrapping_shl(bit))
                .count();
            FINE_WEIGHT[row][column]
        };
        selected = next - ((coefficient * delta) >> 6);
    }
    let bytes = selected.to_le_bytes();
    Some(i16::from_le_bytes([bytes[0], bytes[1]]))
}

// Original 64-entry phase-distribution table at DLM 0x02217f44.
const FINE_DISTRIBUTION_WEIGHTS: [u32; 64] = [
    64, 64, 64, 64, 64, 64, 64, 64, 63, 63, 63, 63, 63, 62, 62, 62, 62, 61, 61, 61, 60, 60, 59, 59,
    59, 58, 58, 57, 57, 56, 56, 55, 54, 54, 53, 53, 52, 52, 51, 50, 50, 49, 48, 48, 47, 46, 45, 45,
    44, 43, 42, 42, 41, 40, 39, 39, 38, 37, 36, 36, 35, 34, 33, 32,
];
const FINE_DISTRIBUTION_POSITIONS: [i32; 16] = [
    -1203, -532, 0, 423, 758, 1024, 1235, 1403, 1536, 1642, 1725, 1792, 1845, 1887, 1920, 1946,
];

fn estimator_signed_phase(delay: i16) -> i32 {
    let delay = i32::from(delay);
    if delay & 0x2000 != 0 {
        delay | !0x3fff
    } else {
        delay
    }
}

/// Evaluate the recovered per-stage phase-distribution score.
///
/// The last candidate has already been replaced with the selected delay,
/// as in the firmware workspace after delay selection. The calculation
/// uses bandwidth-dependent bin spacing and a fixed 64-entry kernel.
/// A positive score sets the estimator's sticky earliest-only flag.
/// The low-energy sentinel is the original positive value 64536, not a
/// successful fine measurement or a physical error bound.
#[must_use = "use the score in the estimator convergence decision"]
pub fn fine_phase_distribution(
    candidates: &[FineDelayCandidate],
    selected: i16,
    mode: u8,
) -> Option<i32> {
    if candidates.is_empty() || candidates.len() > 16 {
        return None;
    }
    let (stride, scale) = match mode {
        1 => (2, 128),
        2 => (1, 64),
        3 => (1, 32),
        _ => (4, 256),
    };
    let selected = estimator_signed_phase(selected);
    let mut bins = [0_u32; 16];
    let mut total = 0_u32;
    for candidate in candidates {
        let delay = estimator_signed_phase(candidate.delay) - selected;
        let power = candidate.power >> 4;
        for (index, bin) in bins.iter_mut().enumerate().step_by(stride) {
            let center = i32::try_from(index).ok()? * 64;
            let position = ((delay - center).unsigned_abs() * 64 / scale).min(127) as usize;
            let weight = if position < 64 {
                FINE_DISTRIBUTION_WEIGHTS[position]
            } else {
                64 - FINE_DISTRIBUTION_WEIGHTS[127 - position]
            };
            let contribution = power.wrapping_mul(weight);
            *bin = bin.wrapping_add(contribution);
            total = total.wrapping_add(contribution);
        }
    }
    if total < 4096 {
        return Some(64_536);
    }
    let scale = total >> 12;
    let score = bins
        .into_iter()
        .zip(FINE_DISTRIBUTION_POSITIONS)
        .step_by(stride)
        .fold(0_i32, |sum, (power, position)| {
            sum.wrapping_add(position.wrapping_mul((power / scale).cast_signed()))
        });
    Some(score >> 12)
}

/// Power-weighted mean displacement of the *prior* stage's candidates.
///
/// The current stage's last entry is intentionally excluded. An empty
/// prior stage or zero total power yields zero, as in the firmware.
#[must_use = "retain the spread used to decide whether another stage is required"]
pub fn fine_prior_spread(candidates: &[FineDelayCandidate]) -> Option<u32> {
    let (_, prior) = candidates.split_last()?;
    if candidates.len() > 16 {
        return None;
    }
    let Some(minimum) = prior.iter().map(|candidate| candidate.delay).min() else {
        return Some(0);
    };
    let (sum, power) = prior
        .iter()
        .fold((0_u64, 0_u64), |(sum, power), candidate| {
            let displacement = (i32::from(candidate.delay) - i32::from(minimum)).unsigned_abs();
            let weight = u64::from(candidate.power);
            (sum + u64::from(displacement) * weight, power + weight)
        });
    u32::try_from(sum.checked_div(power).unwrap_or(0)).ok()
}

/// Energy inputs to the fine-estimator stage termination rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FineStageEnergy {
    /// Stage-dependent threshold derived from the initial hardware power.
    pub threshold: u32,
    /// Initial hardware power less the current stage's measured strength.
    pub remaining: u32,
    /// Previous stage's measured strength.
    pub previous: u32,
}

/// Decide whether the recovered fine estimator would collect another stage.
///
/// The sticky flag must include the current distribution result. Modes
/// 0..=4 have defined firmware threshold multipliers. Sixteen collected
/// candidates exhaust the firmware's stage budget regardless of power.
/// This arithmetic alone does not qualify a hardware transaction.
#[must_use = "do not execute an unbounded estimator stage sequence"]
pub fn fine_should_continue(
    candidates: &[FineDelayCandidate],
    mode: u8,
    earliest_only: bool,
    energy: FineStageEnergy,
) -> Option<bool> {
    let spread = fine_prior_spread(candidates)?;
    fine_continuation(candidates.len(), mode, earliest_only, energy, spread)
}

const FINE_THRESHOLD_MULTIPLIERS: [u32; 5] = [8, 11, 16, 22, 32];

fn fine_continuation(
    count: usize,
    mode: u8,
    earliest_only: bool,
    energy: FineStageEnergy,
    spread: u32,
) -> Option<bool> {
    let multiplier = *FINE_THRESHOLD_MULTIPLIERS.get(usize::from(mode))?;
    if count == 16 {
        return Some(false);
    }
    let minimum = if earliest_only {
        energy.threshold >> 2
    } else {
        energy.threshold
    };
    if energy.remaining < minimum {
        return Some(false);
    }
    let limit = energy
        .threshold
        .wrapping_sub(energy.previous)
        .wrapping_mul(multiplier);
    Some(energy.remaining <= limit && spread <= 256)
}

// e0061be8: original DLM multiplier and shift entries at 6, 8 and 9.
const fn fine_stage_threshold(initial: u32, stage: usize, earliest_only: bool) -> u32 {
    if earliest_only {
        initial >> 5
    } else if stage <= 2 {
        initial >> 4
    } else {
        initial.wrapping_mul(5) >> 7
    }
}

// e0061816: signed 13-bit mantissa, signed six-bit exponent plus one.
// The product is signed and the hardware routine saturates to 28 bits.
fn fine_residual_strength(word: u32, gain: u32) -> Option<u32> {
    let mantissa = i32::from_ne_bytes(((word & 0x1fff) << 19).to_ne_bytes()) >> 19;
    let exponent = i32::from_ne_bytes(((word & 0x7e000) << 13).to_ne_bytes()) >> 26;
    let shift = exponent + 1;
    let product = i64::from(mantissa) * i64::from(gain);
    let value = if shift >= 0 {
        product << shift
    } else {
        product >> -shift
    };
    u32::try_from(value.clamp(0, 0x0fff_ffff)).ok()
}

/// One completed arithmetic stage of the August fine estimator.
///
/// This carries internal diagnostics, not calibrated range or a hardware
/// ownership receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FineStageResult {
    /// Selected signed intermediate delay.
    pub selected: i16,
    /// Recovered phase-distribution score.
    pub distribution: i32,
    /// Power-weighted spread of the prior candidate prefix.
    pub spread: u32,
    /// Recovered stage strength.
    pub strength: u32,
    /// Threshold, remaining and prior-stage strength.
    pub energy: FineStageEnergy,
    /// Sticky earliest-only state after the current distribution.
    pub earliest_only: bool,
    /// Whether a new hardware measurement stage is required.
    pub continue_search: bool,
}

/// Arithmetic state of one fine-estimator pass, independent of hardware IO.
///
/// A caller must supply the entire freshly measured candidate prefix at
/// each stage, not append a new candidate to old power/sample data. The
/// firmware rereads all candidates after each engine iteration. Construct
/// a new search for every pass and retain hardware ownership separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FineSearch {
    mode: u8,
    initial: u32,
    gain: u32,
    previous: u32,
    stages: usize,
    earliest_only: bool,
    completed: Option<i16>,
}

impl FineSearch {
    /// Start a pass using the raw 0x830a5e6c initial-power register and
    /// 0x830a5e18 gain register (band-relative offsets). The firmware reads
    /// the low 30 and low 10 bits respectively.
    ///
    /// Only the five modes with defined continuation coefficients are
    /// accepted. Mode is workspace +0x10d, not a public bandwidth enum.
    #[must_use = "start a new arithmetic search for each owned hardware pass"]
    pub fn from_registers(mode: u8, initial_word: u32, gain_word: u32) -> Option<Self> {
        FINE_THRESHOLD_MULTIPLIERS.get(usize::from(mode))?;
        Some(Self {
            mode,
            initial: initial_word & 0x3fff_ffff,
            gain: gain_word & 0x3ff,
            previous: 0,
            stages: 0,
            earliest_only: false,
            completed: None,
        })
    }

    const fn accepts(self, count: usize) -> bool {
        self.completed.is_none() && self.stages < 16 && count == self.stages + 1
    }

    /// Apply delay selection and evaluate a newly collected candidate prefix.
    ///
    /// From stage one onward, the packed residual-power word is the raw
    /// first word of the 0x830a5e9c bank. Stage zero instead uses the first
    /// candidate's complex-sample power, so the residual word is ignored.
    /// No state is changed if the stage is out of order or the pass is done.
    #[must_use = "follow the completed stage's continuation decision"]
    pub fn advance(
        &mut self,
        candidates: &[FineDelayCandidate],
        residual_word: u32,
    ) -> Option<FineStageResult> {
        if !self.accepts(candidates.len()) {
            return None;
        }
        let selected = select_fine_delay(candidates, self.mode, self.earliest_only)?;
        let mut storage = [FineDelayCandidate { delay: 0, power: 0 }; 16];
        let prefix = storage.get_mut(..candidates.len())?;
        prefix.copy_from_slice(candidates);
        prefix.last_mut()?.delay = selected;
        self.advance_selected(prefix, residual_word)
    }

    /// Replay the continuation decision from a captured *post-selection*
    /// firmware workspace. The last delay must already contain the selected
    /// value, as written by the firmware. This entry point cannot establish
    /// the freshness, ownership or correctness of delay selection itself.
    #[must_use = "keep diagnostic replay distinct from hardware ownership"]
    pub fn advance_selected(
        &mut self,
        candidates: &[FineDelayCandidate],
        residual_word: u32,
    ) -> Option<FineStageResult> {
        if !self.accepts(candidates.len()) {
            return None;
        }
        let selected = candidates.last()?.delay;
        let threshold = fine_stage_threshold(self.initial, self.stages, self.earliest_only);
        let strength = if self.stages == 0 {
            // Gain is ten bits; even the full u32 power domain fits after shift.
            u32::try_from((u64::from(candidates.first()?.power) * u64::from(self.gain)) >> 11)
                .ok()?
        } else {
            fine_residual_strength(residual_word, self.gain)?
        };
        let energy = FineStageEnergy {
            threshold,
            remaining: self.initial.wrapping_sub(strength),
            previous: self.previous,
        };
        let distribution = fine_phase_distribution(candidates, selected, self.mode)?;
        let earliest_only = self.earliest_only || distribution > 0;
        let spread = fine_prior_spread(candidates)?;
        let continue_search =
            fine_continuation(candidates.len(), self.mode, earliest_only, energy, spread)?;
        self.previous = strength;
        self.earliest_only = earliest_only;
        self.stages += 1;
        if !continue_search {
            self.completed = Some(selected);
        }
        Some(FineStageResult {
            selected,
            distribution,
            spread,
            strength,
            energy,
            earliest_only,
            continue_search,
        })
    }

    /// A signed 14-bit estimate is available only after the stage search
    /// terminates. An out-of-domain intermediate is not a correction.
    #[must_use = "do not scale an incomplete or out-of-domain estimate"]
    pub fn estimate(self) -> Option<FineEstimate> {
        FineEstimate::new(self.completed?)
    }
}
