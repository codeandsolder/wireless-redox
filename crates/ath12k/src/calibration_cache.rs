// SPDX-License-Identifier: GPL-2.0-only
//! Read-only channel-switch timing and calibration-cache diagnostics.
//!
//! The upstream HTT type-76 layout is a reference format, not a declaration
//! of Wave 7 firmware support. Diagnostic arguments are normalized words from
//! an independently identified firmware image and validated capture decoder.
//! Neither source is an authorization to skip calibration or transmit.

use core::num::NonZeroU64;

use crate::{ce_hw::Chip, transport::Radio};
use wireless_mac80211::telemetry::Stamp;

/// Upstream reference statistics type, not a negotiated target capability.
pub const REFERENCE_STATS_TYPE: u8 = 76;
/// Upstream reference statistics TLV tag.
pub const REFERENCE_STATS_TAG: u16 = 213;
/// Maximum number of successful switch records retained by the reference.
pub const HISTORY_CAPACITY: u8 = 10;
const RECORD_BYTES: usize = 36;
/// Size of the fixed reference TLV body (excluding TLV header).
pub const REFERENCE_BODY_BYTES: usize = (HISTORY_CAPACITY as usize) * RECORD_BYTES + 4;

/// Parse or correlation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A fixed-format body is incomplete.
    Truncated,
    /// Firmware image and chip do not match a known diagnostic catalog.
    UnknownImage,
    /// Identifier does not occur in the selected diagnostic catalog/namespace.
    UnknownIdentifier,
    /// Exact normalized argument count does not match the descriptor.
    ArgumentCount,
    /// Capture context does not match the firmware catalog chip.
    WrongChip,
    /// A snapshot belongs to a different counter incarnation.
    DifferentStream,
    /// Snapshot timestamps cannot establish forward order.
    Unordered,
    /// Counter decreased without a separately qualified new incarnation.
    CounterDiscontinuity,
    /// Overlapping records disagree despite matching counter identity.
    HistoryDiscontinuity,
}

const fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

/// Channel-switch record in the upstream reference format.
///
/// Timing fields are in microseconds. TPC includes CTL; module intervals
/// may overlap, so they must not be summed to reconstruct total duration.
/// A zero value is preserved and does not establish a cache hit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwitchTiming {
    /// Primary channel frequency in MHz.
    pub primary_mhz: u16,
    /// Bandwidth center frequency in MHz.
    pub center_mhz: u16,
    /// Raw firmware PHY mode.
    pub phy_mode: u8,
    /// Raw TX chain mask.
    pub tx_chain_mask: u8,
    /// Raw RX chain mask.
    pub rx_chain_mask: u8,
    /// Raw switching profile, not a cache validity result.
    pub switch_profile: u8,
    /// Total switch duration.
    pub total_us: u32,
    /// Calibration module duration.
    pub calibration_us: u32,
    /// INI module duration.
    pub ini_us: u32,
    /// Combined TPC and CTL duration.
    pub tpc_and_ctl_us: u32,
    /// Miscellaneous module duration.
    pub miscellaneous_us: u32,
    /// CTL module duration.
    pub ctl_us: u32,
    /// Uninterpreted reserved word.
    pub reserved: u32,
}

impl SwitchTiming {
    const fn decode(bytes: &[u8]) -> Self {
        let frequency = word(bytes, 0).to_le_bytes();
        let profile = word(bytes, 4).to_le_bytes();
        Self {
            primary_mhz: u16::from_le_bytes([frequency[0], frequency[1]]),
            center_mhz: u16::from_le_bytes([frequency[2], frequency[3]]),
            phy_mode: profile[0],
            tx_chain_mask: profile[1],
            rx_chain_mask: profile[2],
            switch_profile: profile[3],
            total_us: word(bytes, 8),
            calibration_us: word(bytes, 12),
            ini_us: word(bytes, 16),
            tpc_and_ctl_us: word(bytes, 20),
            miscellaneous_us: word(bytes, 24),
            ctl_us: word(bytes, 28),
            reserved: word(bytes, 32),
        }
    }
}

/// Borrowed fixed-format reference snapshot.
#[derive(Clone, Copy, Debug)]
pub struct SwitchStats<'a> {
    records: &'a [u8],
    count: u32,
    trailing: &'a [u8],
}

impl<'a> SwitchStats<'a> {
    /// Decode the reference body, preserving any extension bytes.
    ///
    /// # Errors
    /// Returns an error if the fixed body is incomplete.
    pub fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let (fixed, trailing) = body
            .split_at_checked(REFERENCE_BODY_BYTES)
            .ok_or(Error::Truncated)?;
        let (records, count) = fixed.split_at((HISTORY_CAPACITY as usize) * RECORD_BYTES);
        Ok(Self {
            records,
            count: word(count, 0),
            trailing,
        })
    }

    /// Total successful switches reported by the original counter.
    #[must_use = "use the counter to qualify retained history"]
    pub const fn count(self) -> u32 {
        self.count
    }

    /// Bytes beyond the known reference format.
    #[must_use = "preserve unqualified extension bytes"]
    pub const fn trailing(self) -> &'a [u8] {
        self.trailing
    }

    /// Valid retained records, oldest first; unused slots are never exposed.
    pub fn records(self) -> impl DoubleEndedIterator<Item = SwitchTiming> + ExactSizeIterator + 'a {
        let count = self.count.min(u32::from(HISTORY_CAPACITY)) as usize;
        self.records[..count * RECORD_BYTES]
            .as_chunks::<RECORD_BYTES>()
            .0
            .iter()
            .map(|record| SwitchTiming::decode(record))
    }
}

/// Identity of a switch counter, assigned by its qualified capture owner.
///
/// A fresh generation is required after reset, collection loss, or ambiguous
/// wrap. A firmware pdev index by itself is not a counter identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CounterScope {
    /// Acknowledged physical radio incarnation.
    pub radio: Radio,
    /// Unique counter incarnation in this radio.
    pub generation: NonZeroU64,
}

/// Original observation of the reference-format history.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<'a> {
    /// Qualified counter incarnation.
    pub scope: CounterScope,
    /// Time of collection, not an individual switch timestamp.
    pub stamp: Stamp,
    /// Retained switch history.
    pub stats: SwitchStats<'a>,
}

/// Newly observed retained records and number no longer available.
#[derive(Clone, Copy, Debug)]
pub struct Delta<'a> {
    stats: SwitchStats<'a>,
    skip: usize,
    /// Successful switches missing from the retained window.
    pub lost: u32,
}

impl<'a> Delta<'a> {
    /// Newly observed records in chronological order.
    pub fn records(self) -> impl DoubleEndedIterator<Item = SwitchTiming> + ExactSizeIterator + 'a {
        self.stats.records().skip(self.skip)
    }
}

impl<'a> Snapshot<'a> {
    /// Compare two snapshots of the same qualified counter.
    ///
    /// Matching retained overlap is checked before any new records are
    /// returned. An ambiguous decrease is not guessed to be a wrap.
    ///
    /// # Errors
    /// Returns an error for a different stream, non-forward collection time,
    /// decreasing count, or inconsistent retained overlap.
    pub fn since(self, earlier: Self) -> Result<Delta<'a>, Error> {
        if self.scope != earlier.scope {
            return Err(Error::DifferentStream);
        }
        let ticks = self.stamp.ticks.wrapping_sub(earlier.stamp.ticks);
        if self.stamp.clock != earlier.stamp.clock || ticks == 0 || ticks >= 1_u64 << 63 {
            return Err(Error::Unordered);
        }
        let advance = self
            .stats
            .count
            .checked_sub(earlier.stats.count)
            .ok_or(Error::CounterDiscontinuity)?;
        let retained = self.stats.records().len();
        let new = advance.min(u32::from(HISTORY_CAPACITY));
        let overlap = retained - new as usize;
        let previous = earlier.stats.records();
        let previous_len = previous.len();
        if overlap > previous_len
            || !previous
                .skip(previous_len - overlap)
                .eq(self.stats.records().take(overlap))
        {
            return Err(Error::HistoryDiscontinuity);
        }
        Ok(Delta {
            stats: self.stats,
            skip: overlap,
            lost: advance - new,
        })
    }
}

/// Diagnostic identifier namespace of an independently qualified capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Identifier {
    /// Dictionary-validated stock firmware log identifier.
    DictionaryId(u32),
    /// Embedded descriptor ordinal (not a proven live firmware log ID).
    EmbeddedOrdinal(u32),
}

/// Exact known firmware diagnostic catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    chip: Chip,
    release: Release,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Release {
    Stock,
    Wbe,
}

// Order: RXDCO, Comb, current temperature, synopsis temperature, calibration
// counts, switch site 1, switch site 2, PAPRD. Source descriptor exports are
// indexed by the exact firmware image, not by a guessed universal ID.
const STOCK_PD1: [u32; 8] = [7398, 7403, 7481, 7483, 7372, 9527, 9530, 7366];
const STOCK_PD2: [u32; 8] = [7659, 7664, 7742, 7744, 7633, 9800, 9803, 7627];
const WBE_PD1: [u32; 8] = [6864, 6870, 6955, 6957, 6834, 9349, 9352, 6828];
const WBE_PD2: [u32; 8] = [7118, 7124, 7209, 7211, 7088, 9621, 9624, 7082];

impl Profile {
    /// Select a catalog using an independently measured exact SHA-256 digest.
    ///
    /// # Errors
    /// Unknown image, mismatched chip or noncanonical digest.
    pub fn from_digest(chip: Chip, digest: &str) -> Result<Self, Error> {
        let release = match (chip, digest) {
            (Chip::Ipq5332, "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2")
            | (Chip::Qcn6432, "fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4") => {
                Release::Stock
            }
            (Chip::Ipq5332, "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c")
            | (Chip::Qcn6432, "5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1") => {
                Release::Wbe
            }
            _ => return Err(Error::UnknownImage),
        };
        Ok(Self { chip, release })
    }

    /// Physical chip belonging to the catalog.
    #[must_use = "bind diagnostic records to their physical chip"]
    pub const fn chip(self) -> Chip {
        self.chip
    }

    fn index(self, identifier: Identifier) -> Result<usize, Error> {
        let ((Release::Stock, Identifier::DictionaryId(id))
        | (Release::Wbe, Identifier::EmbeddedOrdinal(id))) = (self.release, identifier)
        else {
            return Err(Error::UnknownIdentifier);
        };
        let ids = match (self.chip, self.release) {
            (Chip::Ipq5332, Release::Stock) => STOCK_PD1,
            (Chip::Qcn6432, Release::Stock) => STOCK_PD2,
            (Chip::Ipq5332, Release::Wbe) => WBE_PD1,
            (Chip::Qcn6432, Release::Wbe) => WBE_PD2,
        };
        ids.iter()
            .position(|candidate| *candidate == id)
            .ok_or(Error::UnknownIdentifier)
    }
}

const fn signed(word: u32) -> i32 {
    i32::from_ne_bytes(word.to_ne_bytes())
}

/// Raw firmware result code; no pass/fail meaning is assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Validity {
    /// Reported zero (distinct from missing).
    Zero,
    /// Reported one.
    One,
    /// Other raw result, including future or categorical codes.
    Other(i32),
}

impl Validity {
    const fn decode(word: u32) -> Self {
        match signed(word) {
            0 => Self::Zero,
            1 => Self::One,
            other => Self::Other(other),
        }
    }
}

/// RXDCO cache pin-validation diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rxdco {
    /// Raw firmware PHY identifier.
    pub phy: i32,
    /// Raw chain index.
    pub chain: i32,
    /// Raw database index.
    pub database: i32,
    /// Raw validation result.
    pub result: Validity,
    /// Raw pin-test bit mask.
    pub pin_test_mask: u32,
}

/// Combined calibration cache diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Combined {
    /// Raw table index.
    pub table: i32,
    /// Raw chain index.
    pub chain: i32,
    /// Raw chain index offset.
    pub chain_offset: i32,
    /// Reported combined index (not recalculated).
    pub reported_chain: i32,
    /// Raw test result, including categorical values.
    pub result: Validity,
    /// Raw temperature validity result.
    pub temperature_result: Validity,
}

/// Temperature comparison site.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemperatureSite {
    /// Current calibration temperature.
    Current,
    /// Saved synopsis entry, with original index.
    Synopsis(i32),
}

/// Reported temperature comparison and threshold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Temperature {
    /// Source of the stored temperature.
    pub site: TemperatureSite,
    /// Latest raw thermal reading.
    pub latest: i32,
    /// Stored raw calibration temperature.
    pub saved: i32,
    /// Reported hysteresis threshold in degrees Celsius.
    pub hysteresis_c: i32,
}

/// Firmware calibration counters for a raw profile and calibration type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counts {
    /// Raw calibration profile.
    pub profile: i32,
    /// Raw calibration type.
    pub calibration_type: i32,
    /// Reported trigger count.
    pub triggered: i32,
    /// Reported failure count.
    pub failed: i32,
    /// Reported fast-switch count.
    pub fast_switch: i32,
    /// Reported fast-switch failure count.
    pub fast_switch_failed: i32,
}

/// Distinct end-to-end timing log sites; phase meaning is not established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SwitchSite {
    /// First source descriptor.
    First,
    /// Second source descriptor.
    Second,
}

/// End-to-end firmware switch timing diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndToEnd {
    /// Original logging site.
    pub site: SwitchSite,
    /// Raw VDEV ID, not an incarnation.
    pub vdev: i32,
    /// Reported total firmware switch time in microseconds.
    pub duration_us: u32,
    /// Reported page fault count.
    pub page_faults: i32,
}

/// PAPRD/DPD channel-change diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Paprd {
    /// Raw PHY ID.
    pub phy: i32,
    /// Raw home-channel indicator.
    pub home: i32,
    /// Raw current channel.
    pub channel: i32,
    /// Raw calibration channel.
    pub calibration_channel: i32,
    /// Raw timer state.
    pub timer_active: i32,
    /// Raw DPD state machine state.
    pub dpd_state: i32,
    /// Raw validity result.
    pub valid: Validity,
    /// Raw PAPRD status.
    pub status: i32,
    /// WBE extra time word; units and clock domain are not established.
    pub current_time_raw: Option<u32>,
}

/// Typed projection of normalized target diagnostic arguments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Diagnostic {
    /// RXDCO cache validation.
    Rxdco(Rxdco),
    /// Combined calibration cache validation.
    Combined(Combined),
    /// Temperature comparison.
    Temperature(Temperature),
    /// Calibration counters.
    Counts(Counts),
    /// End-to-end channel switch timing.
    Switch(EndToEnd),
    /// PAPRD/DPD state.
    Paprd(Paprd),
}

/// Independently established observation provenance, not inferred from a log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// Boot-qualified physical radio.
    pub radio: Radio,
    /// Chip identified by the collection owner.
    pub chip: Chip,
    /// Physical PHY incarnation if independently resolved.
    pub phy: Option<NonZeroU64>,
    /// Board data incarnation if independently resolved.
    pub board: Option<NonZeroU64>,
    /// RF configuration incarnation if independently resolved.
    pub configuration: Option<NonZeroU64>,
    /// Calibration incarnation if independently resolved.
    pub calibration: Option<NonZeroU64>,
    /// Original capture timestamp in its own clock domain.
    pub stamp: Stamp,
}

/// A typed diagnostic retaining its original identity and observation context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Exact known catalog.
    pub profile: Profile,
    /// Original identifier and namespace.
    pub identifier: Identifier,
    /// Original capture context.
    pub context: Context,
    /// Decoded arguments.
    pub diagnostic: Diagnostic,
}

impl Observation {
    /// Decode independently qualified normalized diagnostic arguments.
    ///
    /// # Errors
    /// Returns an error for mismatched chip, unknown identifier/namespace,
    /// or wrong argument count. No validity or timestamp is synthesized.
    pub fn decode(
        profile: Profile,
        identifier: Identifier,
        context: Context,
        words: &[u32],
    ) -> Result<Self, Error> {
        if context.chip != profile.chip() {
            return Err(Error::WrongChip);
        }
        let index = profile.index(identifier)?;
        let diagnostic = match (index, words) {
            (0, &[phy, chain, database, result, pins]) => Diagnostic::Rxdco(Rxdco {
                phy: signed(phy),
                chain: signed(chain),
                database: signed(database),
                result: Validity::decode(result),
                pin_test_mask: pins,
            }),
            (1, &[table, chain, offset, combined, result, temperature]) => {
                Diagnostic::Combined(Combined {
                    table: signed(table),
                    chain: signed(chain),
                    chain_offset: signed(offset),
                    reported_chain: signed(combined),
                    result: Validity::decode(result),
                    temperature_result: Validity::decode(temperature),
                })
            }
            (2, &[latest, saved, hysteresis]) => Diagnostic::Temperature(Temperature {
                site: TemperatureSite::Current,
                latest: signed(latest),
                saved: signed(saved),
                hysteresis_c: signed(hysteresis),
            }),
            (3, &[latest, entry, saved, hysteresis]) => Diagnostic::Temperature(Temperature {
                site: TemperatureSite::Synopsis(signed(entry)),
                latest: signed(latest),
                saved: signed(saved),
                hysteresis_c: signed(hysteresis),
            }),
            (4, &[profile, kind, triggered, failed, fcs, fcs_failed]) => {
                Diagnostic::Counts(Counts {
                    profile: signed(profile),
                    calibration_type: signed(kind),
                    triggered: signed(triggered),
                    failed: signed(failed),
                    fast_switch: signed(fcs),
                    fast_switch_failed: signed(fcs_failed),
                })
            }
            (5 | 6, &[vdev, duration, faults]) => Diagnostic::Switch(EndToEnd {
                site: if index == 5 {
                    SwitchSite::First
                } else {
                    SwitchSite::Second
                },
                vdev: signed(vdev),
                duration_us: duration,
                page_faults: signed(faults),
            }),
            (
                7,
                &[
                    phy,
                    home,
                    channel,
                    cal,
                    timer,
                    state,
                    valid,
                    status,
                    ref tail @ ..,
                ],
            ) if (profile.release == Release::Stock && tail.is_empty())
                || (profile.release == Release::Wbe && tail.len() == 1) =>
            {
                Diagnostic::Paprd(Paprd {
                    phy: signed(phy),
                    home: signed(home),
                    channel: signed(channel),
                    calibration_channel: signed(cal),
                    timer_active: signed(timer),
                    dpd_state: signed(state),
                    valid: Validity::decode(valid),
                    status: signed(status),
                    current_time_raw: tail.first().copied(),
                })
            }
            _ => return Err(Error::ArgumentCount),
        };
        Ok(Self {
            profile,
            identifier,
            context,
            diagnostic,
        })
    }
}
