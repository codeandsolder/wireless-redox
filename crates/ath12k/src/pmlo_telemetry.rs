// SPDX-License-Identifier: GPL-2.0-only
//! Read-only ESP/PMLO and preferred-link diagnostics.
//!
//! The collector must qualify the image, original namespace, radio and
//! observation clock. Embedded ordinals are not live dictionary IDs.
//! Firmware estimates are not measured packet service or RF admission.

use core::num::NonZeroU64;

/// Boot-qualified PMLO flight recorder ingress.
pub mod collector;

use crate::{
    ce_hw::Chip,
    diagnostic_catalog::{Identifier, Profile, Release},
    transport::Radio,
};
use wireless_mac80211::{telemetry::Stamp, tx_scheduler::Ac};

/// Decode or counter-correlation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Record does not belong to this identified catalog.
    UnknownIdentifier,
    /// Argument count disagrees with the original descriptor.
    ArgumentCount,
    /// Invalid firmware AC selector.
    InvalidAc,
    /// Packed and independently logged AC bytes disagree.
    PackedMismatch,
    /// Capture radio or chip does not agree with the record.
    WrongRadio,
    /// Counter stream or clock does not match.
    DifferentStream,
    /// Collection order cannot be established.
    Unordered,
    /// Counter decreased; a new incarnation is required.
    Discontinuity,
}

/// A firmware percentage word, with the original bits preserved.
///
/// Values outside 0..=100 are not a qualified fraction (e.g. arithmetic
/// underflow or an invalid denominator). They are not silently clamped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Percent(pub u32);

impl Percent {
    /// Convert a valid integer percentage to parts per thousand.
    #[must_use = "do not replace invalid observations with a valid fraction"]
    pub fn permille(self) -> Option<u16> {
        if self.0 <= 100 {
            u16::try_from(self.0 * 10).ok()
        } else {
            None
        }
    }
}

/// Four AC values in original Qualcomm BE, BK, VI, VO order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PerAc<T>([T; 4]);

impl<T: Copy> PerAc<T> {
    /// Return the value for a shared Linux-order access category.
    #[must_use = "use the explicitly mapped access category"]
    pub const fn get(self, ac: Ac) -> T {
        self.0[match ac {
            Ac::BestEffort => 0,
            Ac::Background => 1,
            Ac::Video => 2,
            Ac::Voice => 3,
        }]
    }

    /// Retain the original diagnostic ordering.
    #[must_use = "retain the original BE/BK/VI/VO order"]
    pub const fn wire_order(self) -> [T; 4] {
        self.0
    }
}

const fn ac(index: u32) -> Result<Ac, Error> {
    match index {
        0 => Ok(Ac::BestEffort),
        1 => Ok(Ac::Background),
        2 => Ok(Ac::Video),
        3 => Ok(Ac::Voice),
        _ => Err(Error::InvalidAc),
    }
}

/// Measured hardware-counter inputs of one ESP calculation window.
///
/// The log prints only low words of the internal 64-bit accumulators.
/// The cycle and CCA fields are not assumed to be microseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelCounters {
    /// Raw cycle count low word.
    pub cycles: u32,
    /// Raw CCA busy low word.
    pub cca_busy: u32,
    /// Transmit microseconds low word.
    pub tx_us: u32,
    /// Reported pre-RX microseconds low word.
    pub pre_rx_us: u32,
    /// Own receive microseconds low word.
    pub own_rx_us: u32,
}

/// Firmware-derived channel fractions, not independent additive counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelFractions {
    /// Free channel.
    pub free: Percent,
    /// Own RX airtime.
    pub own_rx: Percent,
    /// Own TX airtime.
    pub own_tx: Percent,
    /// Other BSS receive airtime.
    pub obss_rx: Percent,
    /// In-BSS airtime.
    pub in_bss: Percent,
    /// Non-Wi-Fi busy fraction.
    pub non_wifi: Percent,
}

/// Direction of the original traffic model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Downlink.
    Downlink,
    /// Uplink.
    Uplink,
}

/// Direction-specific calculation inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PayloadModel {
    /// Original direction.
    pub direction: Direction,
    /// Original AC.
    pub ac: Ac,
    /// Effective busy-channel input, before adjustment.
    pub effective_busy_raw: u32,
    /// Payload ratio in original firmware units.
    pub payload_ratio_raw: u32,
    /// TXOP or RXOP overhead in original firmware units.
    pub overhead_raw: u32,
}

/// Per-AC traffic and scheduling-window inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Load {
    /// Original AC.
    pub ac: Ac,
    /// Effective uplink station-count model.
    pub effective_ul_raw: u32,
    /// Overall AC uplink duration, raw.
    pub ac_ul_duration_raw: u32,
    /// Non-AC uplink duration, raw.
    pub non_ac_ul_duration_raw: u32,
    /// Reported associated station count.
    pub associated_stations: u32,
    /// Hardware queue idle time (descriptor explicitly says milliseconds).
    pub queue_idle_ms: u32,
}

/// Per-AC busy-channel calculation inputs, in original firmware units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BusyModel {
    /// Original AC.
    pub ac: Ac,
    /// Downlink airtime input.
    pub dl_airtime_raw: u32,
    /// Busy channel uplink.
    pub busy_ul_raw: u32,
    /// Effective busy channel uplink.
    pub effective_busy_ul_raw: u32,
    /// Busy channel downlink.
    pub busy_dl_raw: u32,
    /// Effective busy channel downlink.
    pub effective_busy_dl_raw: u32,
}

/// Scheduler's latency accumulator, reset at a calculation boundary.
///
/// A sample report and end-window report may refer to the same samples.
/// Never sum or difference these reports as lifetime counters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Latency {
    /// Original AC.
    pub ac: Ac,
    /// Current sample, if this is the per-sample diagnostic.
    pub sample_raw: Option<u32>,
    /// Total latency in the firmware's native accumulator units.
    pub total_raw: u32,
    /// Number of samples in the current window.
    pub samples: u32,
    /// Firmware-reported arithmetic average, in the same native units.
    pub average_raw: u32,
}

impl Latency {
    /// An average with a nonzero sample denominator, in native units.
    #[must_use = "zero samples do not establish measured latency"]
    pub const fn average(self) -> Option<u32> {
        if self.samples == 0 {
            None
        } else {
            Some(self.average_raw)
        }
    }
}

/// Preferred-link scheduling event counters, not elapsed times.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreferredLink {
    /// Secondary link scheduled.
    pub secondary_scheduled: u32,
    /// Preferred-link timeouts.
    pub preferred_timeout: u32,
    /// Preferred-link scheduling-delay IPC events.
    pub schedule_delay_ipc: u32,
    /// Preferred-link timeout IPC events.
    pub timeout_ipc: u32,
}

/// Qualified counter observation with an independently established epoch.
///
/// The collector must exclude reset, counter wrap and collection loss
/// between observations of one incarnation. Decreases are rejected rather
/// than interpreted as wrap; the static read path alone cannot prove
/// absence of an unobserved reset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreferredSnapshot {
    /// Exact diagnostic catalog.
    pub profile: Profile,
    /// Physical radio and counter owner.
    pub radio: Radio,
    /// Non-reused counter incarnation.
    pub generation: NonZeroU64,
    /// Original capture timestamp.
    pub stamp: Stamp,
    /// Original event counts.
    pub counts: PreferredLink,
}

impl PreferredSnapshot {
    /// Difference two observations of the same qualified counter incarnation.
    ///
    /// # Errors
    /// Different identity, non-forward time, or any decreasing counter.
    pub fn since(self, earlier: Self) -> Result<PreferredLink, Error> {
        if self.profile != earlier.profile
            || self.radio != earlier.radio
            || self.generation != earlier.generation
            || self.stamp.clock != earlier.stamp.clock
        {
            return Err(Error::DifferentStream);
        }
        let ticks = self.stamp.ticks.wrapping_sub(earlier.stamp.ticks);
        if ticks == 0 || ticks >= 1_u64 << 63 {
            return Err(Error::Unordered);
        }
        let sub = |a: u32, b: u32| a.checked_sub(b).ok_or(Error::Discontinuity);
        Ok(PreferredLink {
            secondary_scheduled: sub(
                self.counts.secondary_scheduled,
                earlier.counts.secondary_scheduled,
            )?,
            preferred_timeout: sub(
                self.counts.preferred_timeout,
                earlier.counts.preferred_timeout,
            )?,
            schedule_delay_ipc: sub(
                self.counts.schedule_delay_ipc,
                earlier.counts.schedule_delay_ipc,
            )?,
            timeout_ipc: sub(self.counts.timeout_ipc, earlier.counts.timeout_ipc)?,
        })
    }
}

/// Firmware estimator branch, not an observed traffic class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EstimateCase {
    /// Original ST branch; the diagnostic does not expand the acronym.
    St,
    /// Original LT branch.
    Lt,
    /// Original HT branch.
    Ht,
    /// Original `MT_1` branch.
    Mt1,
    /// Original `MT_2` branch.
    Mt2,
}

/// Original model detail, preserving context not explicit in the record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModelDetail {
    /// Traffic imbalance; stock does not include an explicit AC.
    Imbalance {
        /// Original AC when present.
        ac: Option<Ac>,
        /// Active downlink stations.
        active_dl: u32,
        /// Effective uplink count.
        effective_ul: u32,
        /// Uplink asymmetry.
        asymmetry_ul: u32,
        /// Downlink asymmetry.
        asymmetry_dl: u32,
    },
    /// CBR adjustment to the channel model.
    Cbr {
        /// Original AC.
        ac: Ac,
        /// Adjusted free-channel estimate.
        free: Percent,
        /// Previous active downlink stations.
        active_dl: u32,
        /// Effective uplink stations.
        effective_ul: u32,
    },
    /// Model branch result; the log omits the AC.
    Estimate {
        /// Original branch.
        case: EstimateCase,
        /// Estimated airtime.
        airtime: Percent,
        /// Other original words in descriptor order.
        inputs: [u32; 3],
        /// Number of present input words.
        count: u8,
    },
    /// Stock latency-based airtime calculation, not a latency measurement.
    StockLatencyCalculation([u32; 5]),
    /// WBE estimated airtime, idle availability and OBSS inputs.
    WbeLatencyInputs([u32; 3]),
    /// WBE estimator inputs including explicit override settings.
    WbeLatencyOverrides([u32; 5]),
    /// WBE latency-based estimator outcome.
    WbeLatencyResult {
        /// Firmware diagnostic explicitly labels the latency input microseconds.
        latency_us: u32,
        /// Result of the latency-based available-airtime model, raw.
        availability_raw: u32,
    },
    /// WBE channel-latency sliding-window sample before adjustment.
    WbeLatencySample(u32),
    /// WBE sliding-window accumulator count and sum.
    WbeLatencyAccumulator([u32; 2]),
    /// WBE channel latency after sliding-window adjustment.
    WbeLatencySmoothed(u32),
    /// WBE OBSS moving average inputs (new, previous, sum, average, count).
    WbeObssAverage([u32; 5]),
    /// WBE first nine raw OBSS history words.
    WbeObssHistoryFirst([u32; 9]),
    /// WBE final six raw OBSS history words.
    WbeObssHistoryLast([u32; 6]),
    /// WBE per-AC traffic condition, error margin and asymmetric clients.
    WbeTrafficCondition {
        /// Original AC.
        ac: Ac,
        /// Condition, margin, UL asymmetric and DL asymmetric counts.
        words: [u32; 4],
    },
    /// WBE original direction, calculation site, and two average words.
    WbeAverages {
        /// Direction.
        direction: Direction,
        /// True for the second descriptor site.
        second: bool,
        /// Absolute and moving averages.
        words: [u32; 2],
    },
    /// WBE per-peer duration model; peer ID is not a host identity.
    WbePeerDuration {
        /// Original direction.
        direction: Direction,
        /// True for the second descriptor site.
        second: bool,
        /// Duration, average, raw peer ID, moving average.
        words: [u32; 4],
    },
    /// WBE moving receive and transmit duration per peer.
    WbePeerAverages([u32; 2]),
}

/// Original diagnostic content, not a host scheduling decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record {
    /// Measured input counter words (window-local).
    ChannelCounters(ChannelCounters),
    /// Firmware-computed channel fractions.
    ChannelFractions(ChannelFractions),
    /// Direction-specific per-AC model inputs.
    PayloadModel(PayloadModel),
    /// Per-AC load inputs.
    Load(Load),
    /// Per-AC busy-channel model inputs.
    BusyModel(BusyModel),
    /// Active downlink station count for one AC.
    ActiveDownlink(Ac, u32),
    /// Firmware-derived downlink airtime fraction, redundant packed word checked.
    DownlinkAirtime(PerAc<Percent>),
    /// Firmware average channel-access latency in original units.
    AverageChannelLatency(PerAc<u32>),
    /// Non-AC in-BSS airtime model (UL, DL), raw.
    NonAcAirtime([u32; 2]),
    /// Predicted available airtime, distinct from the downlink airtime model.
    EstimatedAirtime(PerAc<Percent>),
    /// WBE packed direction-specific payload ratio model, raw.
    PayloadRatios(Direction, PerAc<u32>),
    /// Timer update; value is the configured interval in milliseconds.
    TimerUpdate {
        /// Original thread selector.
        thread: u32,
        /// Configured interval; zero may disable an update.
        interval_ms: u32,
    },
    /// Scheduler latency sample or end-window accumulator.
    Latency(Latency),
    /// Preferred-link event counts.
    PreferredLink(PreferredLink),
    /// Internal estimator details.
    Detail(ModelDetail),
}

/// Independently qualified capture context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// Original boot-qualified radio; not inferred from a firmware index.
    pub radio: Radio,
    /// Independently identified chip.
    pub chip: Chip,
    /// Original collection time.
    pub stamp: Stamp,
    /// Collector-assigned calculation-window identity, if established.
    pub window: Option<NonZeroU64>,
}

/// A decoded observation retaining its source and original context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Original exact catalog.
    pub profile: Profile,
    /// Original identifier and namespace.
    pub identifier: Identifier,
    /// Original qualified capture context.
    pub context: Context,
    /// Decoded content.
    pub record: Record,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Esp(u32),
    WbeExtra(u32),
    Window,
    Sample,
    Preferred,
}

fn kind(profile: Profile, id: u32) -> Result<Kind, Error> {
    let (start, end, window, sample, preferred) = match (profile.chip(), profile.release()) {
        (Chip::Ipq5332, Release::Stock) => (6723, 6742, 6396, 6453, 6655),
        (Chip::Qcn6432, Release::Stock) => (6972, 6991, 6637, 6695, 6898),
        (Chip::Ipq5332, Release::Wbe) => (6144, 6183, 5804, 5861, 6069),
        (Chip::Qcn6432, Release::Wbe) => (6386, 6425, 6038, 6096, 6305),
    };
    if id == window {
        Ok(Kind::Window)
    } else if id == sample {
        Ok(Kind::Sample)
    } else if id == preferred {
        Ok(Kind::Preferred)
    } else if (start..=end).contains(&id) {
        let i = id - start;
        if profile.release() == Release::Stock {
            Ok(Kind::Esp(i))
        } else {
            // Shared descriptors retain their semantics but not ordinal offsets.
            Ok(match i {
                4 => Kind::Esp(0),
                5 => Kind::Esp(1),
                15..=23 => Kind::Esp(i - 13),
                30..=35 => Kind::Esp(i - 18),
                38..=39 => Kind::Esp(i - 20),
                _ => Kind::WbeExtra(i),
            })
        }
    } else {
        Err(Error::UnknownIdentifier)
    }
}

fn packed(packed: u32, values: [u32; 4]) -> Result<PerAc<Percent>, Error> {
    if packed.to_le_bytes().map(u32::from) != values {
        return Err(Error::PackedMismatch);
    }
    Ok(PerAc(values.map(Percent)))
}

const fn estimate(case: EstimateCase, airtime: u32, inputs: [u32; 3], count: u8) -> Record {
    Record::Detail(ModelDetail::Estimate {
        case,
        airtime: Percent(airtime),
        inputs,
        count,
    })
}

fn array<const N: usize>(words: &[u32]) -> Result<[u32; N], Error> {
    words.try_into().map_err(|_| Error::ArgumentCount)
}

const fn check_pdev(context: Context, pdev: u32) -> Result<(), Error> {
    if context.radio.firmware_pdev == pdev {
        Ok(())
    } else {
        Err(Error::WrongRadio)
    }
}

fn decode_inputs(kind: u32, words: &[u32]) -> Result<Record, Error> {
    Ok(match (kind, words) {
        (0, &[cycles, cca_busy, tx_us, pre_rx_us, own_rx_us]) => {
            Record::ChannelCounters(ChannelCounters {
                cycles,
                cca_busy,
                tx_us,
                pre_rx_us,
                own_rx_us,
            })
        }
        (1, &[free, own_rx, own_tx, obss_rx, in_bss, non_wifi]) => {
            Record::ChannelFractions(ChannelFractions {
                free: Percent(free),
                own_rx: Percent(own_rx),
                own_tx: Percent(own_tx),
                obss_rx: Percent(obss_rx),
                in_bss: Percent(in_bss),
                non_wifi: Percent(non_wifi),
            })
        }
        (2, &[active_dl, effective_ul, up, down]) => Record::Detail(ModelDetail::Imbalance {
            ac: None,
            active_dl,
            effective_ul,
            asymmetry_ul: up,
            asymmetry_dl: down,
        }),
        (2, &[index, active_dl, effective_ul, up, down]) => {
            Record::Detail(ModelDetail::Imbalance {
                ac: Some(ac(index)?),
                active_dl,
                effective_ul,
                asymmetry_ul: up,
                asymmetry_dl: down,
            })
        }
        (3 | 4, &[index, busy, ratio, overhead]) => Record::PayloadModel(PayloadModel {
            direction: if kind == 3 {
                Direction::Downlink
            } else {
                Direction::Uplink
            },
            ac: ac(index)?,
            effective_busy_raw: busy,
            payload_ratio_raw: ratio,
            overhead_raw: overhead,
        }),
        (5, &[index, free, active_dl, effective_ul]) => Record::Detail(ModelDetail::Cbr {
            ac: ac(index)?,
            free: Percent(free),
            active_dl,
            effective_ul,
        }),
        (
            6,
            &[
                index,
                effective_ul_raw,
                ac_ul_duration_raw,
                non_ac_ul_duration_raw,
                associated_stations,
                queue_idle_ms,
            ],
        ) => Record::Load(Load {
            ac: ac(index)?,
            effective_ul_raw,
            ac_ul_duration_raw,
            non_ac_ul_duration_raw,
            associated_stations,
            queue_idle_ms,
        }),
        (
            7,
            &[
                index,
                dl_airtime_raw,
                uplink,
                effective_up,
                downlink,
                effective_down,
            ],
        ) => Record::BusyModel(BusyModel {
            ac: ac(index)?,
            dl_airtime_raw,
            busy_ul_raw: uplink,
            effective_busy_ul_raw: effective_up,
            busy_dl_raw: downlink,
            effective_busy_dl_raw: effective_down,
        }),
        _ => return Err(Error::ArgumentCount),
    })
}

fn decode_esp(kind: u32, words: &[u32], context: Context) -> Result<Record, Error> {
    Ok(match (kind, words) {
        (0..=7, _) => return decode_inputs(kind, words),
        (8, &[airtime, dl, free]) => estimate(EstimateCase::St, airtime, [dl, free, 0], 2),
        (9, &[airtime, free, sampling]) => {
            estimate(EstimateCase::Lt, airtime, [free, sampling, 0], 2)
        }
        (10, &[airtime, dl, free, sampling]) => {
            estimate(EstimateCase::Ht, airtime, [dl, free, sampling], 3)
        }
        (11, _) => Record::Detail(ModelDetail::StockLatencyCalculation(array(words)?)),
        (12, &[airtime, in_bss, active]) => {
            estimate(EstimateCase::Mt1, airtime, [in_bss, active, 0], 2)
        }
        (13, &[airtime, free, sampling]) => {
            estimate(EstimateCase::Mt2, airtime, [free, sampling, 0], 2)
        }
        (14, &[index, count]) => Record::ActiveDownlink(ac(index)?, count),
        (15, &[pdev, word, be, bk, vi, vo]) => {
            check_pdev(context, pdev)?;
            Record::DownlinkAirtime(packed(word, [be, bk, vi, vo])?)
        }
        (16, _) => Record::AverageChannelLatency(PerAc(array(words)?)),
        (17, _) => Record::NonAcAirtime(array(words)?),
        (18, _) => Record::EstimatedAirtime(PerAc(array::<4>(words)?.map(Percent))),
        (19, &[thread, pdev, interval_ms]) => {
            check_pdev(context, pdev)?;
            Record::TimerUpdate {
                thread,
                interval_ms,
            }
        }
        _ => return Err(Error::ArgumentCount),
    })
}

fn decode_wbe(kind: u32, words: &[u32]) -> Result<Record, Error> {
    let model = match (kind, words) {
        (0, _) => ModelDetail::WbeObssAverage(array(words)?),
        (1, _) => ModelDetail::WbeObssHistoryFirst(array(words)?),
        (2, _) => ModelDetail::WbeObssHistoryLast(array(words)?),
        (3, &[index, condition, margin, up, down]) => ModelDetail::WbeTrafficCondition {
            ac: ac(index)?,
            words: [condition, margin, up, down],
        },
        (6..=9, _) => ModelDetail::WbeAverages {
            direction: if kind.is_multiple_of(2) {
                Direction::Downlink
            } else {
                Direction::Uplink
            },
            second: kind >= 8,
            words: array(words)?,
        },
        (10 | 11 | 13 | 14, _) => ModelDetail::WbePeerDuration {
            direction: if matches!(kind, 10 | 13) {
                Direction::Uplink
            } else {
                Direction::Downlink
            },
            second: kind >= 13,
            words: array(words)?,
        },
        (12, _) => ModelDetail::WbePeerAverages(array(words)?),
        (24, &[sample]) => ModelDetail::WbeLatencySample(sample),
        (25, _) => ModelDetail::WbeLatencyAccumulator(array(words)?),
        (26, &[sample]) => ModelDetail::WbeLatencySmoothed(sample),
        (27, _) => ModelDetail::WbeLatencyInputs(array(words)?),
        (28, _) => ModelDetail::WbeLatencyOverrides(array(words)?),
        (29, &[latency_us, availability_raw]) => ModelDetail::WbeLatencyResult {
            latency_us,
            availability_raw,
        },
        (36 | 37, _) => {
            return Ok(Record::PayloadRatios(
                if kind == 36 {
                    Direction::Downlink
                } else {
                    Direction::Uplink
                },
                PerAc(array(words)?),
            ));
        }
        _ => return Err(Error::ArgumentCount),
    };
    Ok(Record::Detail(model))
}

impl Observation {
    /// Decode original normalized diagnostic arguments from a qualified collector.
    ///
    /// # Errors
    /// Unknown namespace, record, argument count, AC, or radio; inconsistent
    /// packed data. No missing observations or time units are synthesized.
    pub fn decode(
        profile: Profile,
        identifier: Identifier,
        context: Context,
        words: &[u32],
    ) -> Result<Self, Error> {
        if context.chip != profile.chip() {
            return Err(Error::WrongRadio);
        }
        let id = profile
            .number(identifier)
            .map_err(|_| Error::UnknownIdentifier)?;
        let kind = kind(profile, id)?;
        let record = match (kind, words) {
            (Kind::Esp(2), words)
                if words.len()
                    != if profile.release() == Release::Stock {
                        4
                    } else {
                        5
                    } =>
            {
                return Err(Error::ArgumentCount);
            }
            (Kind::Esp(i), words) => decode_esp(i, words, context)?,
            (Kind::WbeExtra(i), words) => decode_wbe(i, words)?,
            (Kind::Sample, &[index, sample, total_raw, samples, average_raw]) => {
                Record::Latency(Latency {
                    ac: ac(index)?,
                    sample_raw: Some(sample),
                    total_raw,
                    samples,
                    average_raw,
                })
            }
            (Kind::Window, &[index, total_raw, samples, average_raw]) => Record::Latency(Latency {
                ac: ac(index)?,
                sample_raw: None,
                total_raw,
                samples,
                average_raw,
            }),
            (
                Kind::Preferred,
                &[
                    secondary_scheduled,
                    preferred_timeout,
                    schedule_delay_ipc,
                    timeout_ipc,
                ],
            ) => Record::PreferredLink(PreferredLink {
                secondary_scheduled,
                preferred_timeout,
                schedule_delay_ipc,
                timeout_ipc,
            }),
            _ => return Err(Error::ArgumentCount),
        };
        Ok(Self {
            profile,
            identifier,
            context,
            record,
        })
    }

    /// Form a counter snapshot only from the preferred-link counter record.
    ///
    /// The caller qualifies the non-reused counter incarnation.
    #[must_use = "preserve the distinction between counter and window observations"]
    pub const fn preferred_snapshot(self, generation: NonZeroU64) -> Option<PreferredSnapshot> {
        if let Record::PreferredLink(counts) = self.record {
            Some(PreferredSnapshot {
                profile: self.profile,
                radio: self.context.radio,
                generation,
                stamp: self.context.stamp,
                counts,
            })
        } else {
            None
        }
    }
}

/// Original stock wire record with its independent host observation context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapturedObservation {
    flight: wireless_mac80211::telemetry::FirmwareDiagnostic,
    /// Typed PMLO diagnostic.
    pub observation: Observation,
    /// Unconverted original firmware timestamp.
    pub firmware_timestamp: crate::diagnostic_catalog::wire::Timestamp,
    /// Original log level.
    pub level: u8,
    /// Original firmware VDEV index, not a radio or host interface identity.
    pub vdev: u8,
    /// Firmware-reported loss for the enclosing batch.
    pub dropped: u32,
}

impl CapturedObservation {
    /// Original dictionary record, distinct from measured service telemetry.
    #[must_use = "export the original qualified diagnostic"]
    pub const fn flight_event(self) -> wireless_mac80211::telemetry::Event {
        wireless_mac80211::telemetry::Event::FirmwareDiagnostic(self.flight)
    }

    /// Decode a dictionary-qualified stock message from the original radio.
    /// Unrelated dictionary messages are not PMLO observations.
    ///
    /// # Errors
    /// The context disagrees with the original physical identity, or a PMLO
    /// argument schema or value is invalid. No capture window or counter
    /// incarnation is inferred from message order.
    pub fn decode(
        message: crate::diagnostic_catalog::wire::QualifiedMessage<'_>,
        context: Context,
    ) -> Result<Option<Self>, Error> {
        use crate::diagnostic_catalog::wire::Kind as WireKind;

        let profile = message.profile();
        if context.radio != message.radio() || context.chip != profile.chip() {
            return Err(Error::WrongRadio);
        }
        let original = message.record();
        let id = u32::from(original.id);
        if kind(profile, id).is_err() {
            return Ok(None);
        }
        let (chunks, tail) = original.payload.as_chunks::<4>();
        // Stock PMLO schemas contain at most six 32-bit i/I arguments.
        let mut words = [0; 6];
        let output = words
            .get_mut(..chunks.len())
            .filter(|_| tail.is_empty())
            .ok_or(Error::ArgumentCount)?;
        for (dst, src) in output.iter_mut().zip(chunks) {
            *dst = u32::from_le_bytes(*src);
        }
        let WireKind::Message { level, vdev } = original.kind else {
            return Err(Error::UnknownIdentifier);
        };
        let (bits, timestamp) = match original.timestamp {
            crate::diagnostic_catalog::wire::Timestamp::Short(value) => (24, u64::from(value)),
            crate::diagnostic_catalog::wire::Timestamp::Extended(value) => (56, value),
        };
        let flight = wireless_mac80211::telemetry::FirmwareDiagnostic::new(
            message.flight_catalog(),
            original.id,
            u16::from(level) | (u16::from(vdev) << 3),
            bits,
            timestamp,
            output,
        )
        .map_err(|_| Error::ArgumentCount)?;
        Ok(Some(Self {
            flight,
            observation: Observation::decode(
                profile,
                Identifier::DictionaryId(id),
                context,
                output,
            )?,
            firmware_timestamp: original.timestamp,
            level,
            vdev,
            dropped: message.dropped(),
        }))
    }
}
