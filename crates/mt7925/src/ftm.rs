// SPDX-License-Identifier: GPL-2.0-only
//! FTM diagnostics and raw timing reports recovered from the MT7925 August 2026 image.
//!
//! The RAM snapshot is an internal firmware format. The NAN completion
//! decoder is a separate, firmware-produced unified MCU event. Neither
//! qualifies a host ranging request, session identity, or RF activation.
//! See docs/qualification/features/219-mt7925-mcu.md and
//! docs/qualification/features/219-mt7925-implementation.md and
//! docs/qualification/features/219-mt7925-selector.md and
//! docs/qualification/features/219-mt7925-tmr-route.md for provenance.

use wireless_ieee80211::{
    element::ElementId,
    ranging::{ErrorField, ErrorKind, Ftm, TICK_PS, TIMESTAMP_BITS},
    scatter::Span,
};
use wireless_mac80211::{
    clock_correlation::Class,
    ranging::{
        Bounds, Counter, ExchangeId, FineCorrection, Observation, ReportState, Role, Validity,
    },
    telemetry::Stamp,
};

use crate::{
    rx::{self, PacketKind},
    session::Event,
    tlv,
};

/// Unified NAN event containing the recovered FTM completion tag.
pub const NAN_EVENT_ID: u8 = 0x56;
/// `FTM_DONE` tag in the unified NAN event (not a command tag).
pub const NAN_FTM_DONE_TAG: u16 = 12;

/// Malformed NAN completion envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NanCompletionError {
    /// Missing NAN event prefix, wrong known record extent or duplicate report.
    Geometry,
    /// Malformed TLV stream, including unrelated TLVs in this event.
    Wire(tlv::Error),
}

impl From<tlv::Error> for NanCompletionError {
    fn from(error: tlv::Error) -> Self {
        Self::Wire(error)
    }
}

/// One firmware-produced NAN `FTM_DONE` notification, without host attribution.
///
/// The recovered initiator completion callback copies the peer address and
/// forty bytes from its NAN peer record. These bytes are not qualified as
/// a host session result, distance, status or calibrated timestamps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NanCompletion<'a> {
    /// Peer MAC copied by the firmware callback, not a session identifier.
    pub peer: [u8; 6],
    /// Original bytes between the MAC and the report, not written by the callback.
    pub opaque: [u8; 2],
    /// Original report structure (peer record +0x28), with unresolved semantics.
    pub report: [u8; 40],
    /// Entire original event, including its prefix and any other TLVs.
    pub event: Event<'a>,
}

/// Decode a NAN `FTM_DONE` report without consuming a solicited command.
///
/// The August firmware's event producer allocates one 48-byte payload with
/// an inclusive TLV length of 52. Validate the complete TLV stream and keep
/// all original data. Other event IDs, legacy or solicited packets and NAN
/// events without this tag convey no FTM observation.
///
/// # Errors
/// Truncated prefix or TLV, wrong report length or duplicate completion tag.
pub fn decode_nan_completion(
    event: Event<'_>,
) -> Result<Option<NanCompletion<'_>>, NanCompletionError> {
    if event.id != NAN_EVENT_ID || event.options & 6 != 6 {
        return Ok(None);
    }
    let mut input = event.payload.get(4..).ok_or(NanCompletionError::Geometry)?;
    let mut completion = None;
    while !input.is_empty() {
        let (record, rest) = tlv::split(input)?;
        input = rest;
        if record.tag != NAN_FTM_DONE_TAG {
            continue;
        }
        let body = <&[u8; 48]>::try_from(record.body).map_err(|_| NanCompletionError::Geometry)?;
        if completion
            .replace(NanCompletion {
                peer: array(body, 0),
                opaque: array(body, 6),
                report: array(body, 8),
                event,
            })
            .is_some()
        {
            return Err(NanCompletionError::Geometry);
        }
    }
    Ok(completion)
}

/// Start address of the captured firmware data region.
pub const REGION_BASE: u32 = 0x0220_0000;
/// Smallest region prefix containing all decoded fields.
pub const REGION_MIN_LEN: usize = 0x6_7e50;

const PEER: usize = 0x6_77d8;
const WORK: usize = 0x5_d994;
const CONTROL: usize = 0x6_79d8;
const COUNTER_BITS: u8 = TIMESTAMP_BITS;
const COUNTER_MASK: u64 = (1_u64 << COUNTER_BITS) - 1;

/// Scale used by the recovered responder's on-air FTM serializer.
pub const REPORTING_SCALE: u64 = 250;

/// Nominal stored-counter period implied by the on-air conversion, in ps.
/// This is not a calibrated oscillator rate or a timestamp uncertainty.
pub const NOMINAL_STORED_TICK_PS: u64 = REPORTING_SCALE * TICK_PS as u64;

/// Firmware state names recovered from its indexed string table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Null context.
    Null,
    /// Idle.
    Idle,
    /// Initiator setup.
    Initiator,
    /// Scan.
    Scan,
    /// Initiator channel request.
    RequestChannel,
    /// Initiator channel setup.
    SetChannel,
    /// Initiator negotiation.
    Negotiate,
    /// Initiator burst.
    Burst,
    /// Initiator measurement.
    Measure,
    /// Initiator scheduling.
    Schedule,
    /// Initiator termination.
    Terminate,
    /// Responder setup.
    Responder,
    /// Responder scheduling.
    ResponderSchedule,
    /// Responder measurement.
    ResponderMeasure,
    /// Timing measurement done.
    Done,
    /// Initiator search.
    Search,
    /// Initiator inactive.
    Inactive,
    /// Initiator listen.
    Listen,
    /// Original code outside the recovered string table.
    Unknown(u32),
}

impl State {
    /// Decode the state word without discarding unknown values.
    #[must_use = "retain the original diagnostic evidence"]
    pub const fn decode(code: u32) -> Self {
        match code {
            0 => Self::Null,
            1 => Self::Idle,
            2 => Self::Initiator,
            3 => Self::Scan,
            4 => Self::RequestChannel,
            5 => Self::SetChannel,
            6 => Self::Negotiate,
            7 => Self::Burst,
            8 => Self::Measure,
            9 => Self::Schedule,
            10 => Self::Terminate,
            11 => Self::Responder,
            12 => Self::ResponderSchedule,
            13 => Self::ResponderMeasure,
            14 => Self::Done,
            15 => Self::Search,
            16 => Self::Inactive,
            17 => Self::Listen,
            other => Self::Unknown(other),
        }
    }
}

/// Firmware operating role, separate from the current state-machine step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// No role in the idle captures.
    None,
    /// Responder mode.
    Responder,
    /// Initiator mode.
    Initiator,
    /// Uninterpreted original role word.
    Unknown(u32),
}

impl Mode {
    const fn decode(code: u32) -> Self {
        match code {
            0 => Self::None,
            1 => Self::Responder,
            2 => Self::Initiator,
            other => Self::Unknown(other),
        }
    }

    const fn accepts(self, roles: [Role; 2]) -> bool {
        matches!(
            (self, roles),
            (Self::Initiator, [Role::T2, Role::T3] | [Role::T3, Role::T2])
                | (Self::Responder, [Role::T1, Role::T4] | [Role::T4, Role::T1])
        )
    }
}

/// Two stored 48-bit values in peer-context order, not necessarily
/// chronological order.
///
/// The nominal reporting scale is known, but their
/// clock incarnation, actual rate and correction provenance are external.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pair {
    /// First value (peer context +0xb2/+0xb4).
    pub first: u64,
    /// Second value (peer context +0xb8/+0xbc).
    pub second: u64,
}

impl Pair {
    /// Apply the recovered nominal FTM reporting scale, reducing each result
    /// to the six on-air timestamp octets. This is diagnostic arithmetic:
    /// it does not qualify an oscillator, undo corrections, or infer validity.
    /// The multiplication is not invertible across a report-counter wrap.
    ///
    /// # Errors
    /// Either stored value exceeds the recovered 48-bit field.
    pub const fn reporting_ticks(self) -> Result<Self, Error> {
        if self.first > COUNTER_MASK || self.second > COUNTER_MASK {
            return Err(Error::InvalidPair);
        }
        Ok(Self {
            first: (self.first * REPORTING_SCALE) & COUNTER_MASK,
            second: (self.second * REPORTING_SCALE) & COUNTER_MASK,
        })
    }
}

/// The most recent received classic FTM fixed feedback, copied into the
/// firmware peer context.
///
/// It may be stale or have a zero follow-up token.
/// A diagnostic snapshot is not the original frame or a session receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivedFeedback {
    /// Original current dialog token, including zero.
    pub dialog: u8,
    /// Original previous-exchange token, including zero.
    pub follow_up: u8,
    /// Peer-reported TOD and TOA, in standard picosecond reporting units.
    pub timestamps: Pair,
    /// Original TOD and TOA error words, including TOD continuity and reserved bits.
    pub errors: [ErrorField; 2],
}

impl ReceivedFeedback {
    /// Compare the stored fixed fields with an independently captured frame
    /// parsed by the common IEEE 802.11 decoder. Zero follow-up is not a
    /// measurement even if its reserved timestamp fields match.
    ///
    /// This compares bytes only: peer, incarnation, age, replay and validity
    /// checks still belong to the existing shared ranging session.
    #[must_use = "a match is diagnostic evidence, not exchange ownership"]
    pub fn matches_frame(self, frame: Ftm<'_>) -> bool {
        let bytes = frame.fixed();
        let tod = self.timestamps.first.to_le_bytes();
        let toa = self.timestamps.second.to_le_bytes();
        self.timestamps.first <= COUNTER_MASK
            && self.timestamps.second <= COUNTER_MASK
            && bytes[2] == self.dialog
            && bytes[3] == self.follow_up
            && bytes[4..10] == tod[..6]
            && bytes[10..16] == toa[..6]
            && bytes[16..18] == self.errors[0].to_wire()
            && bytes[18..20] == self.errors[1].to_wire()
    }
}

/// Original initiator estimator bookkeeping, not a calibrated measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EstimatorDiagnostics {
    /// Negotiated measurement-count field used for burst termination.
    pub frames_per_burst: u16,
    /// Remaining burst count, as retained by the firmware.
    pub remaining_bursts: u16,
    /// Last processed remote dialog token.
    pub last_dialog: u8,
    /// Last processed remote follow-up token.
    pub last_follow_up: u8,
    /// Last processed remote TOD and TOA. No independent validity flag.
    pub last_remote: Pair,
    /// Raw firmware estimate, before any physical qualification.
    pub estimate: u32,
    /// Processed frames in the current burst, including rejected estimates.
    pub processed: u32,
    /// Estimates accepted by the firmware's internal positive-value filter.
    pub accepted: u32,
    /// Accumulator of the first four accepted estimates, not a running sum.
    pub initial_sum: u32,
}

/// Original single-peer context from a diagnostic capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer {
    /// Raw active flag; firmware lookup treats nonzero as active.
    pub active: u8,
    /// Peer selector used by the firmware lookup.
    pub selector: u8,
    /// Original peer address bytes.
    pub address: [u8; 6],
    /// Last retained nine-byte FTM Parameters element payload. The responder
    /// can modify this state after negotiation; no presence or age is inferred.
    pub parameters: [u8; 9],
    /// Pending result selector; zero is also used after completion.
    pub pending: u8,
    /// Committed pair flag (one denotes a valid stored pair).
    pub valid: u8,
    /// Raw pending bookkeeping flag.
    pub pending_flag: u8,
    /// Most recently stored pair, even when invalid.
    pub current: Pair,
    /// Earlier pair retained by the firmware, without an independent validity flag.
    pub previous: Pair,
    /// Original responder dialog token in the outgoing frame context.
    pub tx_dialog: u8,
    /// Original responder follow-up token in the outgoing frame context.
    pub tx_follow_up: u8,
    /// Received remote frame fields, separate from the local timing pair.
    pub received: ReceivedFeedback,
    /// Internal initiator bookkeeping for offline comparison and diagnosis.
    pub estimator: EstimatorDiagnostics,
}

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

/// Retained timing correction inputs from the hardware result workspace.
///
/// These are post-processing values, not the original signed input record.
/// In particular, the firmware can replace signed correction fields with
/// magnitudes, so the original sign cannot be inferred from these alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkspaceCorrection {
    /// Original classification at workspace +0x108; one selects another path.
    pub format: u8,
    /// Shift count used for the coarse fractional correction (+0x10c).
    pub width_shift: u8,
    /// Original coarse 48-bit value (+0x12c/+0x130).
    pub coarse: u64,
    /// Alternate source for format one (+0x134/+0x138).
    pub alternate: u64,
    /// Retained fractional input (+0x116) after sign handling.
    pub fraction: i16,
    /// Retained scaled fine correction (+0xd2) after sign handling.
    pub fine: i16,
    /// Last signed estimator output (+0xd0), not necessarily the average.
    pub last_fine_estimate: i16,
    /// Original path-count byte (+0x16c), controlling estimator repetitions.
    pub fine_paths: u8,
    /// Raw global calibration-table enable byte (one enables the table path).
    pub table_state: u8,
    /// Retained correction accumulator (+0x14c), after any table update.
    pub table_bias: i32,
}

// Shared non-alternate-format arithmetic. Signed corrections are in the
// recovered nominal 250 ps workspace units; the coarse counter is 6.25 ns.
fn coarse_with_corrections(coarse: u64, fraction: i64, width: u8, fine: i64) -> u64 {
    let fraction = fraction * i64::from(200_u32 >> (width & 31));
    (coarse * 25).wrapping_add_signed(-38_400 + fraction + fine) & COUNTER_MASK
}

impl WorkspaceCorrection {
    /// Recover the candidate pre-scaling signed estimate for a single-pass
    /// result. The outer estimator iterates through `paths >> 2` inclusive;
    /// after more than one pass the last estimate is not necessarily the
    /// averaged input to timestamp correction.
    ///
    /// The magnitude must reproduce the retained scaled result. This checks
    /// internal consistency only, not freshness or hardware estimator success.
    #[must_use = "reject an ambiguous or inconsistent retained fine estimate"]
    pub fn single_pass_fine(self) -> Option<FineEstimate> {
        if !(1..=3).contains(&self.fine_paths) {
            return None;
        }
        let estimate = FineEstimate::new(self.last_fine_estimate)?;
        (estimate.scaled_ticks().abs() == i64::from(self.fine)).then_some(estimate)
    }

    /// Reconstruct the four possible sign combinations of the non-format-one,
    /// table-disabled coarse correction path at 0xe006093a..0xe0060a70.
    ///
    /// The firmware overwrites signed inputs with magnitudes; ordering is
    /// (+fraction,+fine), (+fraction,-fine), (-fraction,+fine),
    /// (-fraction,-fine). All candidates are reduced to 48 bits. Equality
    /// to a stored workspace value is diagnostic arithmetic, not evidence
    /// of freshness, calibrated accuracy, or a valid exchange.
    ///
    /// The alternate-format and enabled-table paths have different inputs;
    /// do not apply this expression to either of them.
    #[must_use = "keep sign ambiguity and calibration provenance"]
    pub fn coarse_candidates(self) -> Option<[u64; 4]> {
        if self.format == 1 || self.table_state == 1 || self.coarse > COUNTER_MASK {
            return None;
        }
        let fraction = i64::from(self.fraction);
        let fine = i64::from(self.fine);
        Some([
            coarse_with_corrections(self.coarse, fraction, self.width_shift, fine),
            coarse_with_corrections(self.coarse, fraction, self.width_shift, -fine),
            coarse_with_corrections(self.coarse, -fraction, self.width_shift, fine),
            coarse_with_corrections(self.coarse, -fraction, self.width_shift, -fine),
        ])
    }
}

/// Original hardware timing-result workspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Workspace {
    /// Address used in the initiator's peer lookup.
    pub address: [u8; 6],
    /// Raw error/status byte checked before committing the pair.
    pub status: u8,
    /// Original completion selector.
    pub selector: u8,
    /// Pair-ready flag (one is required by the consumer).
    pub ready: u8,
    /// Pair in the order in which the consumer copies it into the peer context.
    pub pair: Pair,
    /// Original correction inputs, without inferring their calibration validity.
    pub correction: WorkspaceCorrection,
}

impl Workspace {
    /// Whether this result passes the observed selector, ready and status
    /// gates. This is not proof of commit: the firmware also checks timing
    /// consistency and peer ownership. A capture is not an event.
    #[must_use = "retain the original diagnostic evidence"]
    pub const fn matches_pending(self, pending: u8) -> bool {
        self.selector == pending && self.ready == 1 && self.status == 0
    }
}

/// Decoded diagnostic state from one captured RAM region.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Engine state.
    pub state: State,
    /// Engine role.
    pub mode: Mode,
    /// Original global selector word; idle capture contains 255.
    pub selector: u32,
    /// Original peer context.
    pub peer: Peer,
    /// Most recent hardware result workspace, not necessarily committed.
    pub workspace: Workspace,
}

/// Diagnostic decode or qualified projection failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Region does not contain every required field.
    Truncated,
    /// No valid committed pair.
    InvalidPair,
    /// Peer, selector, role, clock or logical scope mismatch.
    Identity,
}

/// Independently established correction and error information for one value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimestampEvidence {
    /// Qualified on-air role of this specific stored value.
    pub role: Role,
    /// Signed uncertainty relative to the stored tick.
    pub uncertainty_ps: Bounds,
    /// Fine correction provenance.
    pub fine: FineCorrection,
    /// Group-delay correction provenance.
    pub state: ReportState,
}

/// External evidence binding a coherent diagnostic capture to one exchange.
/// The firmware selector alone is insufficient to identify an exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Evidence {
    /// Original exchange owner, including reset, peer, channel and session identity.
    pub exchange: ExchangeId,
    /// Independently qualified native 48-bit counter and clock incarnation.
    pub counter: Counter,
    /// Address of the independently correlated peer.
    pub peer: [u8; 6],
    /// Expected original peer selector.
    pub selector: u8,
    /// Evidence in peer-context value order, not chronological order.
    pub timestamps: [TimestampEvidence; 2],
}

impl Snapshot {
    /// Decode a byte region starting at [`REGION_BASE`] for the recovered
    /// August 2026 firmware layout. The capture owner must identify the
    /// firmware revision and ensure the region is coherent.
    ///
    /// # Errors
    /// The region is too short to contain the recovered structures.
    pub fn decode(region: &[u8]) -> Result<Self, Error> {
        if region.len() < REGION_MIN_LEN {
            return Err(Error::Truncated);
        }
        let peer = &region[PEER..];
        let work = &region[WORK..];
        let control = &region[CONTROL..];
        Ok(Self {
            state: State::decode(word(control, 0x470)),
            mode: Mode::decode(word(control, 0x5c)),
            selector: word(control, 0x474),
            peer: Peer {
                active: peer[0],
                selector: peer[8],
                address: array(peer, 0x2a),
                parameters: [
                    peer[0x52], peer[0x53], peer[0x54], peer[0x56], peer[0x57], peer[0x58],
                    peer[0x59], peer[0x5a], peer[0x5b],
                ],
                pending: peer[0xa8],
                valid: peer[0xa9],
                pending_flag: peer[0xaf],
                current: Pair {
                    first: ticks(peer, 0xb4, 0xb2),
                    second: ticks(peer, 0xbc, 0xb8),
                },
                previous: Pair {
                    first: ticks(peer, 0xd4, 0xd2),
                    second: ticks(peer, 0xdc, 0xd8),
                },
                tx_dialog: peer[0xb0],
                tx_follow_up: peer[0xb1],
                received: ReceivedFeedback {
                    dialog: peer[0x108],
                    follow_up: peer[0x109],
                    timestamps: Pair {
                        first: ticks(peer, 0x10c, 0x10a),
                        second: ticks(peer, 0x114, 0x110),
                    },
                    errors: [
                        ErrorField::from_wire(array(peer, 0x118), ErrorKind::Tod),
                        ErrorField::from_wire(array(peer, 0x11a), ErrorKind::Toa),
                    ],
                },
                estimator: EstimatorDiagnostics {
                    frames_per_burst: u16::from_le_bytes(array(peer, 0xaa)),
                    remaining_bursts: u16::from_le_bytes(array(peer, 0xac)),
                    last_dialog: peer[0x128],
                    last_follow_up: peer[0x129],
                    last_remote: Pair {
                        first: ticks(peer, 0x12c, 0x12a),
                        second: ticks(peer, 0x134, 0x130),
                    },
                    estimate: word(peer, 0x160),
                    processed: word(peer, 0x170),
                    accepted: word(peer, 0x174),
                    initial_sum: word(peer, 0x178),
                },
            },
            workspace: Workspace {
                address: array(work, 0x119),
                status: work[0x114],
                selector: work[0x126],
                ready: work[0x14a],
                pair: Pair {
                    first: ticks(work, 0x144, 0x148),
                    second: ticks(work, 0x13c, 0x140),
                },
                correction: WorkspaceCorrection {
                    format: work[0x108],
                    width_shift: work[0x10c],
                    coarse: ticks(work, 0x12c, 0x130),
                    alternate: ticks(work, 0x134, 0x138),
                    fraction: i16::from_le_bytes(array(work, 0x116)),
                    fine: i16::from_le_bytes(array(work, 0xd2)),
                    last_fine_estimate: i16::from_le_bytes(array(work, 0xd0)),
                    fine_paths: work[0x16c],
                    table_state: region[0x3_00a1],
                    table_bias: i32::from_le_bytes(array(work, 0x14c)),
                },
            },
        })
    }

    /// Compare the recorded remote FTM fields against an actual incoming
    /// frame, including the original transmitter. This is a read-only
    /// diagnostic consistency check, not session correlation.
    #[must_use = "a matching record does not establish freshness or validity"]
    pub fn matches_received_feedback(&self, frame: Ftm<'_>) -> bool {
        self.mode == Mode::Initiator
            && self.peer.active != 0
            && self.selector == u32::from(self.peer.selector)
            && self.peer.address == frame.header().addresses.transmitter
            && self.peer.received.matches_frame(frame)
    }

    /// Check that the retained initiator parameter bytes and fixed feedback
    /// match a single independently captured FTM response. Reject missing,
    /// duplicate, wrong-sized, or malformed elements, including a malformed
    /// trailing element. A match does not establish negotiated validity or
    /// freshness; the session owner must correlate the original exchange.
    #[must_use = "parameter equality alone does not establish negotiated validity"]
    pub fn matches_received_parameters(&self, frame: Ftm<'_>) -> bool {
        if !self.matches_received_feedback(frame) {
            return false;
        }
        let mut matched = false;
        for result in frame.elements() {
            let Ok(element) = result else {
                return false;
            };
            if element.id == ElementId::Standard(206) {
                if matched || element.payload != self.peer.parameters {
                    return false;
                }
                matched = true;
            }
        }
        matched
    }

    /// Convert a committed pair to shared ranging observations, using only
    /// externally established exchange, clock, roles and correction evidence.
    /// This does not consume an exchange or guarantee capture freshness; the
    /// existing session owner must perform that correlation and deduplication.
    /// No on-air role, frequency, uncertainty, or correction is inferred.
    ///
    /// # Errors
    /// No valid peer pair, mismatched peer/selector/role, incomplete scope
    /// or counter that is not a 48-bit local radio/device clock.
    pub fn observations(self, evidence: &Evidence) -> Result<[Observation; 2], Error> {
        if self.peer.active == 0 || self.peer.valid != 1 {
            return Err(Error::InvalidPair);
        }
        let scope = evidence.exchange.scope;
        let domain = evidence.counter.domain();
        let local = match domain.class {
            Class::Tsf { radio, link } => {
                radio.device == scope.device
                    && radio.radio == scope.radio
                    && (link.is_none() || link == scope.link)
            }
            Class::PacketCounter { radio, .. } => {
                radio.device == scope.device && radio.radio == scope.radio
            }
            Class::WlanGlobal(device) => device == scope.device,
            _ => false,
        };
        if self.peer.address != evidence.peer
            || self.peer.selector != evidence.selector
            || self.selector != u32::from(evidence.selector)
            || !self
                .mode
                .accepts([evidence.timestamps[0].role, evidence.timestamps[1].role])
            || scope.interface.is_none()
            || scope.link.is_none()
            || scope.peer.is_none()
            || evidence.counter.bits() != COUNTER_BITS
            || !local
        {
            return Err(Error::Identity);
        }
        let pair = self.peer.current;
        if pair.first > COUNTER_MASK || pair.second > COUNTER_MASK {
            return Err(Error::InvalidPair);
        }
        let make = |ticks, t: &TimestampEvidence| Observation {
            exchange: evidence.exchange,
            role: t.role,
            counter: evidence.counter,
            reported: Stamp {
                clock: domain.clock,
                ticks,
            },
            validity: Validity::Valid,
            uncertainty_ps: t.uncertainty_ps,
            fine: t.fine,
            state: t.state,
        };
        Ok([
            make(pair.first, &evidence.timestamps[0]),
            make(pair.second, &evidence.timestamps[1]),
        ])
    }
}

fn array<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    core::array::from_fn(|index| bytes[offset + index])
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(array(bytes, offset))
}

fn ticks(bytes: &[u8], low: usize, high: usize) -> u64 {
    u64::from(word(bytes, low)) | (u64::from(u16::from_le_bytes(array(bytes, high))) << 32)
}

/// Checked prefix of the internal receive-side timing record consumed by
/// the recovered firmware functions. Not the host's MCU event layout.
///
/// Retains the raw hardware value and metadata before the firmware's
/// correction arithmetic. Its rate, origin, role and relationship to the
/// two corrected workspace values are not assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimingInput {
    /// Word inspected for the optional field at offset 0x0e.
    pub flags: u16,
    /// Original completion selector (byte 4), copied to workspace +0x126.
    pub selector: u8,
    /// Original byte at offset 5, masked by the firmware arithmetic.
    pub code: u8,
    /// Original 16-bit metadata word at offset 6.
    pub metadata: u16,
    /// Original selector/header word at offset 8.
    pub header: u16,
    /// Address reconstructed by firmware from offsets 0x0c and 0x10.
    pub address: [u8; 6],
    /// Original optional 16-bit field, if bit 10 in flags is set.
    pub optional: Option<u16>,
    /// Original 48-bit input value at offsets 0x14/0x18.
    pub input_ticks: u64,
    /// Original metadata word at offset 0x1c.
    pub timing_metadata: u32,
    /// Four original bytes at 0x24, scattered into workspace +0x151..+0x154.
    /// Their individual physical meaning is not independently established.
    pub trailing_metadata: [u8; 4],
}

impl TimingInput {
    /// Length of the recovered prefix, not necessarily the complete record.
    pub const PREFIX_LEN: usize = 0x28;

    /// Candidate RX-vector sequence observed for this report on the August
    /// MT7925 firmware. The hardware counter cycles through 1..=255, not
    /// 0..=255. A report selector of zero has no qualified correlation.
    ///
    /// The selector alone cannot identify a session, peer, retry or epoch.
    #[must_use = "correlate with independently retained frame and session identity"]
    pub const fn rx_vector_candidate(self) -> Option<core::num::NonZeroU8> {
        match self.selector {
            0 => None,
            255 => Some(core::num::NonZeroU8::MIN),
            selector => core::num::NonZeroU8::new(selector + 1),
        }
    }

    /// Recovered first-lane computation before optional calibration-table
    /// correction (0xe00607da..0xe006082c). This is in nominal workspace
    /// ticks, not a calibrated timestamp or proof of its on-air role.
    #[must_use = "retain uncalibrated timing separately from observations"]
    pub fn first_before_table(self) -> u64 {
        let mean = u32::midpoint(
            u32::from(self.code & 0x3f),
            (self.timing_metadata >> 8) & 0x3f,
        );
        // The firmware uses a 32-bit modular multiply and logical shift.
        let delay = mean.wrapping_sub(3).wrapping_mul(33) >> 2;
        let flag_delay = (self.timing_metadata & 1) << 2;
        self.input_ticks
            .wrapping_sub(u64::from(delay) + u64::from(flag_delay))
            & COUNTER_MASK
    }

    /// Read only the fields whose locations are established by the original
    /// firmware's parser and timestamp computation.
    ///
    /// # Errors
    /// The input does not contain the whole recovered prefix.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < Self::PREFIX_LEN {
            return Err(Error::Truncated);
        }
        let flags = u16::from_le_bytes(array(bytes, 2));
        let address = [
            bytes[0xc],
            bytes[0xd],
            bytes[0x10],
            bytes[0x11],
            bytes[0x12],
            bytes[0x13],
        ];
        Ok(Self {
            flags,
            selector: bytes[4],
            code: bytes[5],
            metadata: u16::from_le_bytes(array(bytes, 6)),
            header: u16::from_le_bytes(array(bytes, 8)),
            address,
            optional: (flags & (1 << 10) != 0).then(|| u16::from_le_bytes(array(bytes, 0xe))),
            input_ticks: ticks(bytes, 0x14, 0x18),
            timing_metadata: word(bytes, 0x1c),
            trailing_metadata: array(bytes, 0x24),
        })
    }
}

/// Invalid raw hardware timing report, as distinct from the MCU event envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimingReportError {
    /// The fixed timing-input prefix is incomplete.
    Truncated,
    /// The receive descriptor does not identify a hardware timing report.
    PacketType,
    /// The descriptor byte count does not equal the complete logical packet extent.
    Length,
}

/// Validated raw type-4 `RX_TMR` packet, with the original borrowed wire bytes.
///
/// Two real host captures establish a 48-byte record; only its first 40
/// bytes have a recovered layout. Preserve all remaining bytes rather than
/// assigning unqualified meanings or treating them as a second timestamp.
/// A valid packet does not establish a ranging session or calibrated pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimingReport<'a> {
    input: TimingInput,
    raw: Span<'a>,
}

impl<'a> TimingReport<'a> {
    /// Validate the complete logical packet extent and decode its known prefix.
    ///
    /// # Errors
    /// Truncated prefix, wrong receive packet type, or inconsistent byte count.
    pub fn parse(raw: Span<'a>) -> Result<Self, TimingReportError> {
        let header = raw.read::<4>(0).map_err(|_| TimingReportError::Truncated)?;
        if rx::classify(u32::from_le_bytes(header)) != PacketKind::TimingReport {
            return Err(TimingReportError::PacketType);
        }
        let length = usize::from(u16::from_le_bytes([header[0], header[1]]));
        if length != raw.len() {
            return Err(TimingReportError::Length);
        }
        let prefix = raw
            .read::<{ TimingInput::PREFIX_LEN }>(0)
            .map_err(|_| TimingReportError::Truncated)?;
        let input = TimingInput::decode(&prefix).map_err(|_| TimingReportError::Truncated)?;
        Ok(Self { input, raw })
    }

    /// Recovered timing input, prior to correction and session attribution.
    #[must_use = "retain the original report selector and timing metadata"]
    pub const fn input(self) -> TimingInput {
        self.input
    }

    /// Original packet, including the still opaque trailing bytes.
    #[must_use = "preserve the complete hardware record"]
    pub const fn raw(self) -> Span<'a> {
        self.raw
    }
}

/// Original latched PHY input registers, before firmware fine correction.
///
/// Read in order from 0x83080cb0..0x83080cc8 (band zero) or
/// 0x83090cb0..0x83090cc8 (band one), and 0x83081000/0x83091000.
/// A coherent capture must precede the RMAC timing-report acknowledgement.
/// No validity, freshness, identity or calibration is inferred by decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhyTimingInput {
    /// Seven consecutive hardware words retained without interpretation loss.
    pub words: [u32; 7],
    /// Original PHY configuration/width word.
    pub width_config: u32,
}

impl PhyTimingInput {
    /// Firmware classification selecting the alternate second-lane path.
    #[must_use = "do not apply the coarse path to the alternate format"]
    pub const fn alternate_format(self) -> bool {
        self.words[3] & (1 << 22) != 0
    }

    /// Coarse counter used by the non-alternate-format path, prior to scaling.
    #[must_use = "retain the original coarse counter"]
    pub fn coarse(self) -> u64 {
        u64::from(self.words[4]) | (u64::from(self.words[5] & 0x7ff) << 32)
    }

    /// Raw 15-bit fractional field extracted by ROM 0x84564c.
    #[must_use = "preserve the fraction before firmware sign handling"]
    pub const fn fraction_bits(self) -> u16 {
        ((self.words[2] >> 8) & 0x7fff) as u16
    }

    /// Shift count selected by the firmware for the fractional correction.
    #[must_use = "retain the bandwidth-dependent shift"]
    pub const fn width_shift(self) -> u8 {
        ((self.width_config >> 24) & 0xf) as u8
    }

    /// Second-lane coarse computation including the supplied signed fine
    /// estimate, before optional calibration-table correction.
    ///
    /// The firmware interprets bit 10 as the sign, extending from that bit
    /// only when it is set. Unlike the workspace's later magnitude, the
    /// latched register retains the sign. Return no value for the alternate
    /// format, whose calculation uses a different counter.
    #[must_use = "the result is not a calibrated timestamp"]
    pub fn second_before_table(self, fine: FineEstimate) -> Option<u64> {
        if self.alternate_format() {
            return None;
        }
        let bits = self.fraction_bits();
        let fraction = if bits & 0x400 != 0 {
            i64::from(bits & 0x7ff) - 0x800
        } else {
            i64::from(bits)
        };
        Some(coarse_with_corrections(
            self.coarse(),
            fraction,
            self.width_shift(),
            fine.scaled_ticks(),
        ))
    }
}
