// SPDX-License-Identifier: GPL-2.0-only
//! Read-only channel-switch timing and calibration-cache diagnostics.
//!
//! The upstream HTT type-76 layout is a reference format, not a declaration
//! of Wave 7 firmware support. Diagnostic arguments are normalized words from
//! an independently identified firmware image and validated capture decoder.
//! Neither source is an authorization to skip calibration or transmit.

pub mod exchange;
pub mod latency;
pub mod retention;

use core::num::NonZeroU64;

use crate::{
    ce_hw::Chip,
    diagnostic_catalog::{Identifier, Profile, Release},
    transport::Radio,
};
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

#[derive(Clone, Copy, Eq, PartialEq)]
enum Site {
    Rxdco,
    Combined,
    CurrentTemperature,
    SynopsisTemperature,
    Counts,
    SwitchFirst,
    SwitchSecond,
    Paprd,
    HalSwitch,
    HalStages,
    WalStages,
    SaveHome,
    SavePrimary20,
    SaveS2w,
    SaveScan,
    DecisionChannel,
    DecisionDtim,
    DecisionScanFirst,
    DecisionScanSecond,
    FailureDtim,
    FailureHome,
    FailureAgileScan,
    FailureScan,
    Retention(retention::Site),
}

// Image-local IDs: stock IPQ5332, stock QCN6432, WBE IPQ5332,
// WBE QCN6432. Embedded ordinals are never accepted as dictionary IDs.
const SITES: [(Site, [u32; 4]); 23] = [
    (Site::Rxdco, [7398, 7659, 6864, 7118]),
    (Site::Combined, [7403, 7664, 6870, 7124]),
    (Site::CurrentTemperature, [7481, 7742, 6955, 7209]),
    (Site::SynopsisTemperature, [7483, 7744, 6957, 7211]),
    (Site::Counts, [7372, 7633, 6834, 7088]),
    (Site::SwitchFirst, [9527, 9800, 9349, 9621]),
    (Site::SwitchSecond, [9530, 9803, 9352, 9624]),
    (Site::Paprd, [7366, 7627, 6828, 7082]),
    (Site::HalSwitch, [658, 660, 687, 690]),
    (Site::HalStages, [659, 661, 688, 691]),
    (Site::WalStages, [4538, 4745, 3748, 3951]),
    (Site::SaveHome, [3463, 3671, 3291, 3495]),
    (Site::SavePrimary20, [3465, 3673, 3293, 3497]),
    (Site::SaveS2w, [3467, 3675, 3295, 3499]),
    (Site::SaveScan, [3468, 3676, 3296, 3500]),
    (Site::DecisionChannel, [7321, 7582, 6782, 7036]),
    (Site::DecisionDtim, [7336, 7597, 6797, 7051]),
    (Site::DecisionScanFirst, [7339, 7600, 6800, 7054]),
    (Site::DecisionScanSecond, [7343, 7604, 6804, 7058]),
    (Site::FailureDtim, [8478, 8742, 8100, 8357]),
    (Site::FailureHome, [8481, 8745, 8104, 8361]),
    (Site::FailureAgileScan, [8483, 8747, 8106, 8363]),
    (Site::FailureScan, [8484, 8748, 8107, 8364]),
];

fn site(profile: Profile, identifier: Identifier) -> Result<Site, Error> {
    let id = profile
        .number(identifier)
        .map_err(|_| Error::UnknownIdentifier)?;
    let image = match (profile.chip(), profile.release()) {
        (Chip::Ipq5332, Release::Stock) => 0,
        (Chip::Qcn6432, Release::Stock) => 1,
        (Chip::Ipq5332, Release::Wbe) => 2,
        (Chip::Qcn6432, Release::Wbe) => 3,
    };
    SITES
        .iter()
        .find_map(|(site, ids)| (ids[image] == id).then_some(*site))
        .or_else(|| retention::lookup(image, id).map(Site::Retention))
        .ok_or(Error::UnknownIdentifier)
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

/// HAL switch summary, with original signed words. The duration unit and
/// clock of this particular logging site are not inferred from other sites.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HalSwitch {
    /// PHY channel-switch duration.
    pub phy: i32,
    /// Transmit reset duration.
    pub transmit_reset: i32,
    /// Total switch duration.
    pub total: i32,
    /// PHY page faults.
    pub phy_page_faults: i32,
    /// Total page faults.
    pub total_page_faults: i32,
}

/// HAL channel-switch phase observations in the firmware's raw timebase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HalStages {
    /// Home-channel work.
    pub home_channel: i32,
    /// MAC work.
    pub mac: i32,
    /// HAL PHY clock reset.
    pub phy_clock_reset: i32,
    /// MAC MTU work.
    pub mac_mtu: i32,
    /// Apply-DSS mutex unlock.
    pub dss_unlock: i32,
}

/// WAL channel-change phases in the firmware's raw timebase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WalStages {
    /// DPD/spectral abort.
    pub dpd_abort_spectral: i32,
    /// TX abort.
    pub tx_abort: i32,
    /// RX suspend.
    pub rx_suspend: i32,
    /// Power management pre-switch.
    pub pm_pre: i32,
    /// HAL channel switch.
    pub hal_switch: i32,
    /// Power management post-switch.
    pub pm_post: i32,
    /// RX resume.
    pub rx_resume: i32,
    /// TX resume.
    pub tx_resume: i32,
    /// DPD/spectral resume.
    pub dpd_resume_spectral: i32,
}

/// Original firmware save path; the reported flags retain their raw meaning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SavePath {
    /// Home-channel save.
    Home {
        /// Combined IQ calibration flag.
        combined_iq: Validity,
    },
    /// Primary-20 save.
    Primary20,
    /// S2W save (firmware name).
    S2w {
        /// Combined IQ calibration flag.
        combined_iq: Validity,
    },
    /// Scan save.
    Scan {
        /// Current scan calibration success field.
        calibration_success: Validity,
    },
}

/// PHY RRI/RFA save observation. A saved slot alone is not a cache hit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Save {
    /// Raw PHY identifier.
    pub phy: i32,
    /// Raw save/restore slot index.
    pub index: i32,
    /// Raw RRI save success field.
    pub success: Validity,
    /// RXDCO calibration flag, in the path-specific control object.
    pub rxdco: Validity,
    /// Original logging path and path-specific fields.
    pub path: SavePath,
}

/// Distinct scan calibration decision sites, even when format strings match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanDecisionSite {
    /// Earlier source line.
    First,
    /// Later source line.
    Second,
}

/// Calibration control decisions, not actual completion or RF authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Normal channel-switch calibration control.
    Channel {
        /// Overall calibration flag.
        overall: Validity,
        /// Combined IQ flag.
        combined_iq: Validity,
        /// RXDCO flag.
        rxdco: Validity,
        /// PDC flag.
        pdc: Validity,
        /// RX spur flag.
        rx_spur: Validity,
        /// WBE PDET flag; absent in stock diagnostic.
        pdet: Option<Validity>,
    },
    /// DTIM primary-20 control.
    Dtim {
        /// DTIM RXDCO flag.
        rxdco: Validity,
    },
    /// Scan calibration control.
    Scan {
        /// Original source site.
        site: ScanDecisionSite,
        /// Raw scan slot index.
        index: i32,
        /// Scan RXDCO flag.
        rxdco: Validity,
    },
}

/// Calibration decision with its original firmware calling context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CalibrationDecision {
    /// Raw PHY identifier.
    pub phy: i32,
    /// Raw firmware calling context.
    pub calling_context: i32,
    /// Path-specific flags.
    pub decision: Decision,
}

/// Explicit firmware FCS failure site. No failure event is not success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FcsFailure {
    /// DTIM W2S fast calibration rejected.
    Dtim {
        /// Raw PHY identifier.
        phy: i32,
        /// RXDCO calibration flag.
        rxdco: Validity,
    },
    /// Home fast channel-switch eligibility rejected.
    Home {
        /// Raw PHY identifier.
        phy: i32,
        /// TPC calibration flag.
        tpc: Validity,
        /// RXDCO calibration flag.
        rxdco: Validity,
        /// Combined IQ flag.
        combined_iq: Validity,
        /// INI reload flag.
        reload_ini: Validity,
        /// Home2 flag.
        home2: Validity,
    },
    /// Agile scan eligibility rejected.
    AgileScan {
        /// Raw PHY identifier.
        phy: i32,
        /// Raw scan calibration flag.
        scan: Validity,
        /// Raw INI reload flag.
        reload_ini: Validity,
    },
    /// Scan eligibility rejected.
    Scan {
        /// Raw PHY identifier.
        phy: i32,
        /// Raw scan calibration flag.
        scan: Validity,
        /// Raw TPC calibration flag.
        tpc: Validity,
        /// Raw INI reload flag.
        reload_ini: Validity,
    },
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
    /// HAL switch summary.
    HalSwitch(HalSwitch),
    /// HAL switch phases.
    HalStages(HalStages),
    /// WAL switch phases.
    WalStages(WalStages),
    /// RRI/RFA save state.
    Save(Save),
    /// Calibration control flags.
    Decision(CalibrationDecision),
    /// Explicit FCS failure.
    FcsFailure(FcsFailure),
    /// Register retention and fast-switch eligibility observations.
    Retention(retention::Diagnostic),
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
        let site = site(profile, identifier)?;
        let diagnostic = match site {
            Site::Rxdco
            | Site::Combined
            | Site::CurrentTemperature
            | Site::SynopsisTemperature
            | Site::Counts
            | Site::SwitchFirst
            | Site::SwitchSecond
            | Site::Paprd => decode_base(site, profile.release(), words)?,
            Site::HalSwitch | Site::HalStages | Site::WalStages => decode_timing(site, words)?,
            Site::SaveHome
            | Site::SavePrimary20
            | Site::SaveS2w
            | Site::SaveScan
            | Site::DecisionChannel
            | Site::DecisionDtim
            | Site::DecisionScanFirst
            | Site::DecisionScanSecond
            | Site::FailureDtim
            | Site::FailureHome
            | Site::FailureAgileScan
            | Site::FailureScan => decode_control(site, profile.release(), words)?,
            Site::Retention(site) => {
                Diagnostic::Retention(retention::decode(site, profile.release(), words)?)
            }
        };
        Ok(Self {
            profile,
            identifier,
            context,
            diagnostic,
        })
    }
}

fn decode_base(site: Site, release: Release, words: &[u32]) -> Result<Diagnostic, Error> {
    Ok(match (site, words) {
        (Site::Rxdco, &[phy, chain, database, result, pins]) => Diagnostic::Rxdco(Rxdco {
            phy: signed(phy),
            chain: signed(chain),
            database: signed(database),
            result: Validity::decode(result),
            pin_test_mask: pins,
        }),
        (Site::Combined, &[table, chain, offset, combined, result, temperature]) => {
            Diagnostic::Combined(Combined {
                table: signed(table),
                chain: signed(chain),
                chain_offset: signed(offset),
                reported_chain: signed(combined),
                result: Validity::decode(result),
                temperature_result: Validity::decode(temperature),
            })
        }
        (Site::CurrentTemperature, &[latest, saved, hysteresis]) => {
            Diagnostic::Temperature(Temperature {
                site: TemperatureSite::Current,
                latest: signed(latest),
                saved: signed(saved),
                hysteresis_c: signed(hysteresis),
            })
        }
        (Site::SynopsisTemperature, &[latest, entry, saved, hysteresis]) => {
            Diagnostic::Temperature(Temperature {
                site: TemperatureSite::Synopsis(signed(entry)),
                latest: signed(latest),
                saved: signed(saved),
                hysteresis_c: signed(hysteresis),
            })
        }
        (Site::Counts, &[profile, kind, triggered, failed, fcs, fcs_failed]) => {
            Diagnostic::Counts(Counts {
                profile: signed(profile),
                calibration_type: signed(kind),
                triggered: signed(triggered),
                failed: signed(failed),
                fast_switch: signed(fcs),
                fast_switch_failed: signed(fcs_failed),
            })
        }
        (Site::SwitchFirst | Site::SwitchSecond, &[vdev, duration, faults]) => {
            Diagnostic::Switch(EndToEnd {
                site: if site == Site::SwitchFirst {
                    SwitchSite::First
                } else {
                    SwitchSite::Second
                },
                vdev: signed(vdev),
                duration_us: duration,
                page_faults: signed(faults),
            })
        }
        (
            Site::Paprd,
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
        ) if (release == Release::Stock && tail.is_empty())
            || (release == Release::Wbe && tail.len() == 1) =>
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
    })
}

const fn decode_timing(site: Site, words: &[u32]) -> Result<Diagnostic, Error> {
    Ok(match (site, words) {
        (Site::HalSwitch, &[phy, tx, total, phy_pf, total_pf]) => {
            Diagnostic::HalSwitch(HalSwitch {
                phy: signed(phy),
                transmit_reset: signed(tx),
                total: signed(total),
                phy_page_faults: signed(phy_pf),
                total_page_faults: signed(total_pf),
            })
        }
        (Site::HalStages, &[home, mac, clock, mtu, unlock]) => Diagnostic::HalStages(HalStages {
            home_channel: signed(home),
            mac: signed(mac),
            phy_clock_reset: signed(clock),
            mac_mtu: signed(mtu),
            dss_unlock: signed(unlock),
        }),
        (
            Site::WalStages,
            &[
                abort,
                tx,
                rx,
                pre,
                hal,
                post,
                rx_resume,
                tx_resume,
                dpd_resume,
            ],
        ) => Diagnostic::WalStages(WalStages {
            dpd_abort_spectral: signed(abort),
            tx_abort: signed(tx),
            rx_suspend: signed(rx),
            pm_pre: signed(pre),
            hal_switch: signed(hal),
            pm_post: signed(post),
            rx_resume: signed(rx_resume),
            tx_resume: signed(tx_resume),
            dpd_resume_spectral: signed(dpd_resume),
        }),
        _ => return Err(Error::ArgumentCount),
    })
}

fn decode_control(site: Site, release: Release, words: &[u32]) -> Result<Diagnostic, Error> {
    Ok(match (site, words) {
        (Site::SaveHome | Site::SaveS2w | Site::SaveScan, &[phy, slot, saved, rx, extra]) => {
            Diagnostic::Save(Save {
                phy: signed(phy),
                index: signed(slot),
                success: Validity::decode(saved),
                rxdco: Validity::decode(rx),
                path: match site {
                    Site::SaveHome => SavePath::Home {
                        combined_iq: Validity::decode(extra),
                    },
                    Site::SaveS2w => SavePath::S2w {
                        combined_iq: Validity::decode(extra),
                    },
                    Site::SaveScan => SavePath::Scan {
                        calibration_success: Validity::decode(extra),
                    },
                    _ => return Err(Error::ArgumentCount),
                },
            })
        }
        (Site::SavePrimary20, &[phy, slot, saved, rx]) => Diagnostic::Save(Save {
            phy: signed(phy),
            index: signed(slot),
            success: Validity::decode(saved),
            rxdco: Validity::decode(rx),
            path: SavePath::Primary20,
        }),
        (Site::DecisionChannel, &[phy, calling, all, iq, rx, pdc, spur, ref tail @ ..])
            if (release == Release::Stock && tail.is_empty())
                || (release == Release::Wbe && tail.len() == 1) =>
        {
            Diagnostic::Decision(CalibrationDecision {
                phy: signed(phy),
                calling_context: signed(calling),
                decision: Decision::Channel {
                    overall: Validity::decode(all),
                    combined_iq: Validity::decode(iq),
                    rxdco: Validity::decode(rx),
                    pdc: Validity::decode(pdc),
                    rx_spur: Validity::decode(spur),
                    pdet: tail.first().copied().map(Validity::decode),
                },
            })
        }
        (Site::DecisionDtim, &[phy, calling, rx]) => Diagnostic::Decision(CalibrationDecision {
            phy: signed(phy),
            calling_context: signed(calling),
            decision: Decision::Dtim {
                rxdco: Validity::decode(rx),
            },
        }),
        (Site::DecisionScanFirst | Site::DecisionScanSecond, &[phy, calling, slot, rx]) => {
            Diagnostic::Decision(CalibrationDecision {
                phy: signed(phy),
                calling_context: signed(calling),
                decision: Decision::Scan {
                    site: if site == Site::DecisionScanFirst {
                        ScanDecisionSite::First
                    } else {
                        ScanDecisionSite::Second
                    },
                    index: signed(slot),
                    rxdco: Validity::decode(rx),
                },
            })
        }
        (Site::FailureDtim, &[phy, rx]) => Diagnostic::FcsFailure(FcsFailure::Dtim {
            phy: signed(phy),
            rxdco: Validity::decode(rx),
        }),
        (Site::FailureHome, &[phy, tpc, rx, iq, ini, home]) => {
            Diagnostic::FcsFailure(FcsFailure::Home {
                phy: signed(phy),
                tpc: Validity::decode(tpc),
                rxdco: Validity::decode(rx),
                combined_iq: Validity::decode(iq),
                reload_ini: Validity::decode(ini),
                home2: Validity::decode(home),
            })
        }
        (Site::FailureAgileScan, &[phy, scan, ini]) => {
            Diagnostic::FcsFailure(FcsFailure::AgileScan {
                phy: signed(phy),
                scan: Validity::decode(scan),
                reload_ini: Validity::decode(ini),
            })
        }
        (Site::FailureScan, &[phy, scan, tpc, ini]) => Diagnostic::FcsFailure(FcsFailure::Scan {
            phy: signed(phy),
            scan: Validity::decode(scan),
            tpc: Validity::decode(tpc),
            reload_ini: Validity::decode(ini),
        }),
        _ => return Err(Error::ArgumentCount),
    })
}
