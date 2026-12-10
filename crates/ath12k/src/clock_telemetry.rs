// SPDX-License-Identifier: GPL-2.0-only
//! HTT MLO timing reports and explicitly qualified clock observations.
//!
//! The raw firmware indication does not establish a clock mapping. Its
//! signedness, direction, correction and measurement uncertainty must be
//! established for the running firmware before any sample is admitted.

use crate::{dp_hw, htc::Endpoint, monitor_telemetry, srng_hw, transport, wbm, wmi};
use core::num::{NonZeroU16, NonZeroU64};
use wireless_mac80211::{
    clock_correlation::{
        self, Boundary, Class, CrossTime, Direction, Domain, Estimator, Interval, Limits, Mapping,
        PacketTimestamp, Pair, Radio, Sample, Slot, Workspace,
    },
    telemetry::Stamp,
};

/// Target-to-host MLO timestamp offset indication identifier.
pub const MLO_OFFSET_ID: u8 = 0x28;
/// Explicit TSF/`QTimer` capture request, in the WMI transmit direction.
pub const SNAPSHOT_COMMAND_ID: u32 = 0x5012;
/// Encoded WMI request including its four-byte message header.
pub const SNAPSHOT_COMMAND_BYTES: usize = 24;
/// Firmware TSF/`QTimer` capture event, in the WMI receive direction.
pub const SNAPSHOT_EVENT_ID: u32 = 0x5005;
/// Firmware service advertising TSF synchronization support, not qualification.
pub const SNAPSHOT_SERVICE: u16 = 372;
const SNAPSHOT_TAG: wmi::Tag = wmi::Tag(0x18b);

/// Timing wire or qualification failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed WMI message or TLV sequence.
    Wmi(wmi::Error),
    /// Missing or repeated fixed snapshot record.
    Record,
    /// The fixed-size firmware report has the wrong length.
    Length,
    /// The payload is not an MLO timing indication.
    Message,
    /// Packet timestamp evidence does not match the qualified source or ticks.
    Packet,
    /// Firmware boot, radio selector or frequency does not match.
    Identity,
    /// Clock type, incarnation or nominal rate does not match.
    Clock,
    /// Offset cannot be represented unambiguously in the clock domain.
    Offset,
    /// Original hardware counter width, magnitude or exact coordinate does not match.
    Counter,
    /// Shared clock interval validation failed.
    Correlation(clock_correlation::Error),
}

impl From<clock_correlation::Error> for Error {
    fn from(error: clock_correlation::Error) -> Self {
        Self::Correlation(error)
    }
}

/// Exact firmware selector from the indication header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selector {
    /// One-hot HTT physical device mask, independent of the WMI PDEV ID.
    pub pdev_mask: u8,
    /// Firmware chip index, not a host device identity.
    pub chip: u8,
}

/// Original eight little-endian HTT words, including reserved bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloOffset {
    words: [u32; 8],
}

impl MloOffset {
    /// Parse the complete packed ath12k HTT MLO offset indication.
    ///
    /// The packed host structure and its producer disagree on the offset
    /// word ordering on Wave7. Keep both original words; a qualified
    /// binding supplies the producer-specific layout.
    ///
    /// # Errors
    /// Rejects any other message type or length.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: &[u8; 32] = bytes.try_into().map_err(|_| Error::Length)?;
        if bytes[0] != MLO_OFFSET_ID {
            return Err(Error::Message);
        }
        let (chunks, _) = bytes.as_chunks::<4>();
        let mut words = [0; 8];
        for (word, chunk) in words.iter_mut().zip(chunks) {
            *word = u32::from_le_bytes(*chunk);
        }
        Ok(Self { words })
    }

    /// Retain the original report for diagnostics and firmware qualification.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn words(self) -> [u32; 8] {
        self.words
    }

    /// Firmware routing identity.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn selector(self) -> Selector {
        Selector {
            pdev_mask: ((self.words[0] >> 8) & 3) as u8,
            chip: ((self.words[0] >> 10) & 3) as u8,
        }
    }

    /// Reported MAC block frequency in MHz; zero is unqualified.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn mac_frequency_mhz(self) -> u16 {
        (self.words[0] >> 16) as u16
    }

    /// Documented WLAN global sync-interrupt timestamp in microseconds.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn sync_global_us(self) -> u64 {
        (self.words[2] as u64) << 32 | self.words[1] as u64
    }

    /// Raw offset words in original wire order, without interpretation.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn offset_words(self) -> [u32; 2] {
        [self.words[3], self.words[4]]
    }

    /// Assemble the original offset words using an explicitly qualified layout.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn offset_us_bits(self, order: OffsetWordOrder) -> u64 {
        let [first, second] = self.offset_words();
        match order {
            OffsetWordOrder::HighThenLow => (first as u64) << 32 | second as u64,
            OffsetWordOrder::LowThenHigh => (second as u64) << 32 | first as u64,
        }
    }

    /// Original offset clock-tick word, with unresolved signedness.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn offset_clocks_bits(self) -> u32 {
        self.words[5]
    }

    /// Original 16-bit microsecond compensation field.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn compensation_us_bits(self) -> u16 {
        (self.words[6] & 0xffff) as u16
    }

    /// Original ten-bit clock compensation field.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn compensation_clocks_bits(self) -> u16 {
        ((self.words[6] >> 16) & 0x3ff) as u16
    }

    /// Signed microsecond compensation from the firmware's signed halfword.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn compensation_us(self) -> i16 {
        i16::from_le_bytes(self.compensation_us_bits().to_le_bytes())
    }

    /// Full reported software compensation period, without inferred units.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn compensation_timer_bits(self) -> u32 {
        self.words[7]
    }

    /// Low 22 bits programmed into the WBE compensation period register.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn compensation_timer_register_bits(self) -> u32 {
        self.words[7] & 0x003f_ffff
    }
}

/// Independently established origin of the original HTT indication.
/// An early report is boot-bound but has no acknowledged physical radio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// Device boot before its physical radio has been acknowledged.
    Boot(transport::BootIdentity),
    /// Original acknowledged radio; not reconstructed from a wire selector.
    Radio(transport::Radio),
}

/// Original timing indication, without an inferred clock mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivedOffset {
    origin: Origin,
    report: MloOffset,
}

impl ReceivedOffset {
    /// Associate a decoded capture with its independently known origin.
    #[must_use = "retain the original report with its transport origin"]
    pub const fn new(origin: Origin, report: MloOffset) -> Self {
        Self { origin, report }
    }

    /// Host-owned original transport identity, not decoded from the report.
    #[must_use = "retain the original transport origin"]
    pub const fn origin(self) -> Origin {
        self.origin
    }

    /// Exact firmware report, including unqualified fields.
    #[must_use = "retain the original timing evidence"]
    pub const fn report(self) -> MloOffset {
        self.report
    }
}

/// Encode the recovered explicit capture action (4).
///
/// Both periodic-report-only period and flags words are zero. Publication must be
/// authorized by the original transport; this command has no request cookie.
/// The original event is an independent observation, not an ACK.
#[must_use = "publish only through the original live VDEV transport"]
pub const fn snapshot_request(target: transport::VifTarget) -> [u8; SNAPSHOT_COMMAND_BYTES] {
    let vdev = target.vdev.to_le_bytes();
    [
        0x12, 0x50, 0, 0, 0x10, 0, 0x8a, 1, vdev[0], vdev[1], vdev[2], vdev[3], 4, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ]
}

/// Width of the original TSF/`QTimer` snapshot, not an inferred counter width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotCounters {
    /// Explicit constructor contains both low and high words.
    ///
    /// The same constructor serves action 3 (TSF only) and action 4
    /// (additional `QTimer`/TQM refresh); presence does not prove freshness.
    Explicit {
        /// Original TSF counter bits.
        tsf: u64,
        /// Original `QTimer` counter bits.
        qtimer: u64,
    },
    /// Automatic constructor provides only the low words.
    Automatic {
        /// Unextended TSF low word.
        tsf: u32,
        /// Unextended `QTimer` low word.
        qtimer: u32,
    },
}

/// Original snapshot constructor discriminator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotMode {
    /// Explicit event constructor, not the originating command action.
    Explicit,
    /// Automatic low-word report.
    Automatic,
    /// Unqualified constructor or firmware extension.
    Unknown(u32),
}

/// Fixed firmware WMI TSF/`QTimer`/TQM snapshot. No counter rate, simultaneity,
/// clock-domain relationship or validity of the hardware state bit is assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    header: wmi::Header,
    words: [u32; 14],
}

impl Snapshot {
    /// Decode exactly one 56-byte fixed record in the complete WMI event.
    /// Unknown independent TLVs do not change the fixed record's interpretation.
    ///
    /// # Errors
    /// Malformed message, wrong event ID, absent/repeated record or wrong size.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let message = wmi::Message::parse(bytes).map_err(Error::Wmi)?;
        if message.header.id.get() != SNAPSHOT_EVENT_ID {
            return Err(Error::Message);
        }
        let mut records = message.tlvs.iter().filter(|tlv| tlv.tag == SNAPSHOT_TAG);
        let value: &[u8; 56] = records
            .next()
            .ok_or(Error::Record)?
            .value
            .try_into()
            .map_err(|_| Error::Length)?;
        if records.next().is_some() {
            return Err(Error::Record);
        }
        let mut words = [0; 14];
        for (word, chunk) in words.iter_mut().zip(value.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        Ok(Self {
            header: message.header,
            words,
        })
    }

    /// Original WMI header including the independent upper byte.
    #[must_use = "retain the original WMI evidence"]
    pub const fn header(self) -> wmi::Header {
        self.header
    }

    /// All original fixed record words, including unknown words and flags.
    #[must_use = "retain the original snapshot evidence"]
    pub const fn words(self) -> [u32; 14] {
        self.words
    }

    /// Firmware virtual-device selector, not a host VIF incarnation.
    #[must_use = "retain the firmware routing evidence"]
    pub const fn vdev(self) -> u32 {
        self.words[0]
    }

    /// Raw firmware TSF selector; not necessarily valid.
    #[must_use = "retain the firmware routing evidence"]
    pub const fn tsf_id(self) -> u32 {
        self.words[5]
    }

    /// Original TSF/MAC-selector validity word. In the explicit
    /// constructor, only one denotes a valid selector pair. The automatic
    /// producer does not initialize this field.
    #[must_use = "retain the original selector validity evidence"]
    pub const fn tsf_id_valid_bits(self) -> u32 {
        self.words[6]
    }

    /// Raw firmware MAC selector; interpret according to the constructor.
    #[must_use = "retain the firmware routing evidence"]
    pub const fn mac_id(self) -> u32 {
        self.words[7]
    }

    /// Selector evidence from the exact firmware constructor.
    ///
    /// The automatic producer writes the MAC selector but not the TSF ID
    /// or its validity word. The explicit producer writes both selectors
    /// when its validity word is one. Never use uninitialized fields to
    /// establish a clock route.
    #[must_use = "retain only initialized selector evidence"]
    pub const fn selectors(self) -> Option<SnapshotSelectors> {
        match self.mode() {
            SnapshotMode::Explicit if self.tsf_id_valid_bits() == 1 => {
                Some(SnapshotSelectors::Explicit {
                    tsf_id: self.tsf_id(),
                    mac_id: self.mac_id(),
                })
            }
            SnapshotMode::Automatic => Some(SnapshotSelectors::Automatic {
                mac_id: self.mac_id(),
            }),
            _ => None,
        }
    }

    /// Original explicit/automatic discriminator.
    #[must_use = "retain the original snapshot width"]
    pub const fn mode(self) -> SnapshotMode {
        match self.words[8] {
            0 => SnapshotMode::Explicit,
            1 => SnapshotMode::Automatic,
            other => SnapshotMode::Unknown(other),
        }
    }

    /// Return the original TSF/`QTimer` widths for the recovered constructors.
    /// Unknown modes or automatic reports with nonzero highs remain raw only.
    #[must_use = "do not manufacture high words for automatic snapshots"]
    pub const fn counters(self) -> Option<SnapshotCounters> {
        match self.mode() {
            SnapshotMode::Explicit => Some(SnapshotCounters::Explicit {
                tsf: (self.words[2] as u64) << 32 | self.words[1] as u64,
                qtimer: (self.words[4] as u64) << 32 | self.words[3] as u64,
            }),
            SnapshotMode::Automatic if self.words[2] == 0 && self.words[4] == 0 => {
                Some(SnapshotCounters::Automatic {
                    tsf: self.words[1],
                    qtimer: self.words[3],
                })
            }
            _ => None,
        }
    }

    /// Raw WLAN-global TSF words; named by the public WMI ABI but
    /// not explicitly initialized by the examined snapshot constructors.
    #[must_use = "retain raw global counter evidence without inferring validity"]
    pub const fn wlan_global_tsf_bits(self) -> u64 {
        (self.words[10] as u64) << 32 | self.words[9] as u64
    }

    /// Raw TQM words, without a validity or simultaneous-capture assertion.
    /// The examined action 4 producers read a single 32-bit register and
    /// zero-extend it; action 3 can reuse the cached value. No 64-bit
    /// counter width follows from the wire extent.
    #[must_use = "retain raw TQM evidence without interpreting validity"]
    pub const fn tqm_bits(self) -> u64 {
        (self.words[12] as u64) << 32 | self.words[11] as u64
    }

    /// Original hardware-state-derived word, named `use_tqm_timer` by
    /// the public WMI ABI. This selects a reference, not a proof of
    /// a fresh or simultaneous capture.
    #[must_use = "retain the unqualified hardware state"]
    pub const fn use_tqm_timer_bits(self) -> u32 {
        self.words[13]
    }
}

/// Snapshot from the original admitted WMI endpoint. A firmware VDEV or MAC
/// selector cannot establish a host interface incarnation or a request receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivedSnapshot {
    origin: Origin,
    endpoint: Endpoint,
    snapshot: Snapshot,
}

impl ReceivedSnapshot {
    /// Bind original wire evidence to its independently established ingress.
    #[must_use = "retain snapshot provenance"]
    pub const fn new(origin: Origin, endpoint: Endpoint, snapshot: Snapshot) -> Self {
        Self {
            origin,
            endpoint,
            snapshot,
        }
    }

    /// Actual ingress boot or acknowledged physical radio.
    #[must_use = "retain snapshot provenance"]
    pub const fn origin(self) -> Origin {
        self.origin
    }

    /// Actual negotiated WMI receive endpoint.
    #[must_use = "retain snapshot provenance"]
    pub const fn endpoint(self) -> Endpoint {
        self.endpoint
    }

    /// Original firmware snapshot, not a correlated clock sample.
    #[must_use = "retain snapshot provenance"]
    pub const fn snapshot(self) -> Snapshot {
        self.snapshot
    }
}

/// Initialized wire selectors, specific to the snapshot constructor.
///
/// An automatic report carries only a MAC selector. A separately
/// qualified automatic route must identify its TSF domain without
/// borrowing the explicit constructor's selector pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotSelectors {
    /// Explicit report with valid TSF and MAC identifiers.
    Explicit {
        /// Qualified original TSF identifier.
        tsf_id: u32,
        /// Qualified original MAC identifier.
        mac_id: u32,
    },
    /// Automatic report with independently established MAC route.
    Automatic {
        /// Qualified original MAC identifier.
        mac_id: u32,
    },
}

/// Original snapshot selectors, independent of the current VIF lifetime.
///
/// The event has no command-action echo, request cookie or VIF incarnation. These selectors
/// constrain the wire route; they cannot establish a historical interface,
/// prove a command completed, or promote a boot-only report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotRoute {
    /// Actual original acknowledged physical ingress.
    pub ingress: transport::Radio,
    /// Negotiated WMI endpoint of that radio.
    pub endpoint: Endpoint,
    /// Wire VDEV selector, not a host VIF lifetime.
    pub vdev: u32,
    /// Independently qualified constructor and initialized selector evidence.
    pub selectors: SnapshotSelectors,
}

/// Qualified counter coordinates and relative capture-time intervals.
///
/// Supply intervals that cover the independently established relative
/// sampling skew and uncertainty for this particular event. The firmware
/// constructor, hardware-state word and command publication alone do
/// not establish simultaneity, validity or clock rate. Both fields must
/// be independently established as fresh for this exact observation:
/// action 3 can emit the same explicit constructor with cached `QTimer`
/// and TQM; action 4 can emit a zero TSF when its VDEV is inactive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotMeasurement {
    /// Extended TSF coordinate (one count per microsecond).
    pub tsf: CounterCoordinate,
    /// Extended `QTimer` coordinate, with independently qualified exact scale.
    pub qtimer: CounterCoordinate,
    /// TSF source and `QTimer` target capture intervals.
    pub sample: Sample,
}

/// Route- and boot-bound TSF/`QTimer` qualification.
///
/// This binds a specific firmware route to independently established clock
/// incarnations. It does not own request/response matching, independently
/// qualified extension windows or the decision that a particular event is valid for measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotBinding {
    route: SnapshotRoute,
    pair: Pair,
    qtimer_ticks_per_count: NonZeroU64,
}

impl SnapshotBinding {
    /// Bind an original snapshot route to an independent hardware clock pair.
    ///
    /// The TSF domain must be the identified radio's microsecond TSF.
    /// `QTimer` is a separately qualified hardware counter on the same
    /// device; its nominal rate need not equal the TSF rate. Do not select
    /// WLAN-global semantics unless independently established. The exact
    /// `QTimer` coordinate scale is fixed for the clock incarnation.
    ///
    /// # Errors
    /// Control endpoint, foreign or non-hardware clock, wrong TSF rate,
    /// or reused clock incarnation.
    pub fn new(
        route: SnapshotRoute,
        radio: Radio,
        tsf: Domain,
        qtimer: Domain,
        qtimer_ticks_per_count: NonZeroU64,
    ) -> Result<Self, Error> {
        if route.endpoint == Endpoint::CONTROL {
            return Err(Error::Identity);
        }
        let qtimer_owner = match qtimer.class {
            Class::WlanGlobal(device) | Class::DeviceCounter { device, .. } => device,
            Class::PacketCounter { radio, .. } => radio.device,
            _ => return Err(Error::Clock),
        };
        if !matches!(tsf.class, Class::Tsf { radio: owner, .. } if owner == radio)
            || tsf.clock.hz.get() != 1_000_000
            || qtimer_owner != radio.device
        {
            return Err(Error::Clock);
        }
        Ok(Self {
            route,
            pair: Pair::new(tsf, qtimer)?,
            qtimer_ticks_per_count,
        })
    }

    /// Check both original counter fields against an explicitly qualified
    /// sample. Automatic low words require independently extended counts;
    /// explicit full words must agree in all 64 bits. Unknown or malformed
    /// constructors never become measurements.
    ///
    /// # Errors
    /// Foreign route/boot, unqualified constructor, mismatched counter
    /// bits, scale, clock or ambiguous interval.
    pub fn observe(
        self,
        received: ReceivedSnapshot,
        measurement: SnapshotMeasurement,
    ) -> Result<SnapshotObservation, Error> {
        let (tsf, qtimer, bits) = self.wire_counters(received)?;
        self.qualify_measurement(received, measurement, tsf, qtimer, bits)
    }

    /// Resolve both original counters from independent occurrence windows.
    ///
    /// The two references must establish freshness and capture uncertainty
    /// for the exact report independently, and may have different wrap
    /// histories. Neither the command nor the other counter establishes
    /// its window. Explicit fields are checked at full width; automatic
    /// fields require a unique extended count in each window.
    ///
    /// # Errors
    /// Wrong route, domain or scale, missing or ambiguous wrap,
    /// invalid interval or unrepresentable coordinate.
    pub fn resolve_references(
        self,
        received: ReceivedSnapshot,
        tsf_reference: &CounterReference,
        qtimer_reference: &CounterReference,
    ) -> Result<SnapshotObservation, Error> {
        let (tsf, qtimer, bits) = self.wire_counters(received)?;
        if tsf_reference.domain != self.pair.source()
            || qtimer_reference.domain != self.pair.target()
        {
            return Err(Error::Clock);
        }
        if tsf_reference.ticks_per_count != NonZeroU64::MIN
            || qtimer_reference.ticks_per_count != self.qtimer_ticks_per_count
        {
            return Err(Error::Counter);
        }
        let (tsf_coordinate, source) = tsf_reference.resolve(tsf, bits)?;
        let (qtimer_coordinate, target) = qtimer_reference.resolve(qtimer, bits)?;
        self.qualify_measurement(
            received,
            SnapshotMeasurement {
                tsf: tsf_coordinate,
                qtimer: qtimer_coordinate,
                sample: Sample { source, target },
            },
            tsf,
            qtimer,
            bits,
        )
    }

    fn wire_counters(self, received: ReceivedSnapshot) -> Result<(u64, u64, u8), Error> {
        let report = received.snapshot();
        if received.origin() != Origin::Radio(self.route.ingress)
            || received.endpoint() != self.route.endpoint
            || report.vdev() != self.route.vdev
            || report.selectors() != Some(self.route.selectors)
        {
            return Err(Error::Identity);
        }
        match report.counters() {
            Some(SnapshotCounters::Explicit { tsf, qtimer }) => Ok((tsf, qtimer, 64)),
            Some(SnapshotCounters::Automatic { tsf, qtimer }) => {
                Ok((u64::from(tsf), u64::from(qtimer), 32))
            }
            None => Err(Error::Counter),
        }
    }

    fn qualify_measurement(
        self,
        received: ReceivedSnapshot,
        measurement: SnapshotMeasurement,
        tsf: u64,
        qtimer: u64,
        bits: u8,
    ) -> Result<SnapshotObservation, Error> {
        let mask = u64::MAX >> (64 - bits);
        if measurement.tsf.ticks_per_count != NonZeroU64::MIN
            || measurement.qtimer.ticks_per_count != self.qtimer_ticks_per_count
        {
            return Err(Error::Counter);
        }
        validate_snapshot_counter(
            tsf,
            mask,
            measurement.tsf,
            self.pair.source(),
            measurement.sample.source,
        )?;
        validate_snapshot_counter(
            qtimer,
            mask,
            measurement.qtimer,
            self.pair.target(),
            measurement.sample.target,
        )?;
        Ok(SnapshotObservation {
            received,
            pair: self.pair,
            measurement,
        })
    }
}

fn validate_snapshot_counter(
    raw: u64,
    mask: u64,
    coordinate: CounterCoordinate,
    domain: Domain,
    time: CrossTime,
) -> Result<(), Error> {
    if time.anchor().clock != domain.clock {
        return Err(Error::Clock);
    }
    if coordinate.count & mask != raw || coordinate.ticks()? != time.anchor().ticks {
        return Err(Error::Counter);
    }
    time.tick_bounds()?;
    Ok(())
}

/// Original qualified observation; not a response receipt or packet timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SnapshotObservation {
    /// Original radio/endpoint and complete firmware report.
    pub received: ReceivedSnapshot,
    /// Independently qualified clock identities.
    pub pair: Pair,
    /// Both raw-coordinate extensions and uncertainty intervals.
    pub measurement: SnapshotMeasurement,
}

/// Firmware-producer-specific order of the two original offset words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OffsetWordOrder {
    /// Packed declaration and deployed host consumer interpretation.
    HighThenLow,
    /// Ordering supported by independent Wave7 WBE beacon TSF evidence.
    LowThenHigh,
}

/// Firmware-qualified representation of the whole-microsecond offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OffsetEncoding {
    /// Nonnegative magnitude.
    Unsigned,
    /// Signed two's complement.
    TwosComplement,
}

/// Firmware-qualified direction of the whole-microsecond offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OffsetSense {
    /// The report encodes local time minus global time.
    LocalMinusGlobal,
    /// The report encodes global time minus local time.
    GlobalMinusLocal,
}

/// Offset semantics independently established for one firmware producer.
/// Bind the format to the original boot and clock pair, not each report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OffsetFormat {
    /// Qualified ordering, not inferred from the host consumer declaration.
    pub order: OffsetWordOrder,
    /// Qualified whole-microsecond representation.
    pub encoding: OffsetEncoding,
    /// Qualified whole-microsecond direction.
    pub sense: OffsetSense,
}

/// How an independently qualified fractional offset affects the local anchor.
///
/// No sign is inferred from the sign of the whole-microsecond displacement.
/// The producer's clock ticks and reported MHz establish a magnitude only
/// after the fractional field has independently been qualified as such.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FractionalTreatment {
    /// All residual correction, including fractional and periodic effects,
    /// is established externally; do not interpret the raw fractional field.
    External,
    /// Add the independently qualified fractional magnitude.
    Add,
    /// Subtract the independently qualified fractional magnitude.
    Subtract,
    /// The magnitude is qualified, but its direction or prior application
    /// is not. Enclose both signs and zero instead of choosing one.
    EitherDirectionOrApplied,
}

/// Qualified residual correction and measurement error for this report.
///
/// The interval covers all other errors, including compensation timer
/// phase, counter quantization and capture skew, under the caller's
/// independently established measurement assumptions. It is not a
/// calibration inferred from the firmware words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Correction {
    /// Explicit interpretation of the original fractional field.
    pub fractional: FractionalTreatment,
    /// Inclusive residual interval in nanoseconds relative to the integer anchor.
    pub residual_ns: Interval,
}

impl Correction {
    /// Combine the exact rational sub-us magnitude with the qualified
    /// residual interval, rounding each outer endpoint away from the value.
    ///
    /// # Errors
    /// A zero frequency, non-sub-us magnitude under the chosen interpretation,
    /// or overflow while applying the residual bounds.
    pub fn bounds(self, report: MloOffset) -> Result<Interval, Error> {
        let (lo, hi) = if self.fractional == FractionalTreatment::External {
            (0, 0)
        } else {
            let frequency = u64::from(report.mac_frequency_mhz());
            let ticks = u64::from(report.offset_clocks_bits());
            if frequency == 0 || ticks >= frequency {
                return Err(Error::Counter);
            }
            // MHz gives ticks per microsecond. The u32 wire field times
            // 1000 is representable in u64, including its rounding term.
            let ns = ticks * 1000;
            let floor = i128::from(ns / frequency);
            let ceil = i128::from(ns.div_ceil(frequency));
            match self.fractional {
                FractionalTreatment::External => (0, 0),
                FractionalTreatment::Add => (floor, ceil),
                FractionalTreatment::Subtract => (-ceil, -floor),
                FractionalTreatment::EitherDirectionOrApplied => (-ceil, ceil),
            }
        };
        Ok(Interval::new(
            self.residual_ns
                .lower()
                .checked_add(lo)
                .ok_or(clock_correlation::Error::Overflow)?,
            self.residual_ns
                .upper()
                .checked_add(hi)
                .ok_or(clock_correlation::Error::Overflow)?,
        )?)
    }
}

/// Exact boot-bound clock domains for a qualified HTT timing source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    ingress: transport::Radio,
    selector: Selector,
    frequency: NonZeroU16,
    pair: Pair,
    format: OffsetFormat,
}

impl Binding {
    /// Establish the host-owned association of firmware routing to clock IDs.
    ///
    /// Both counters must have qualified microsecond ticks. The reported MAC
    /// block frequency is separate and is not their tick rate. Establish
    /// the producer's offset format and wire selector independently for this boot.
    ///
    /// # Errors
    /// Invalid selector, clock class, rate or reused clock identity.
    pub fn new(
        ingress: transport::Radio,
        selector: Selector,
        frequency: NonZeroU16,
        radio: Radio,
        global: Domain,
        local: Domain,
        format: OffsetFormat,
    ) -> Result<Self, Error> {
        if !matches!(selector.pdev_mask, 1 | 2) || selector.chip > 3 {
            return Err(Error::Identity);
        }
        if global.class != Class::WlanGlobal(radio.device)
            || !matches!(local.class, Class::Tsf { radio: owner, .. } if owner == radio)
            || global.clock.hz.get() != 1_000_000
            || local.clock.hz.get() != 1_000_000
        {
            return Err(Error::Clock);
        }
        Ok(Self {
            ingress,
            selector,
            frequency,
            pair: Pair::new(global, local)?,
            format,
        })
    }

    /// Convert one explicitly qualified report to a shared clock sample.
    ///
    /// The owning transport must supply the actual ingress boot/radio, not
    /// reconstruct it from untrusted report selectors.
    ///
    /// # Errors
    /// Wrong boot, selector, frequency, ambiguous offset or invalid interval.
    pub fn observe(
        self,
        received: ReceivedOffset,
        correction: Correction,
    ) -> Result<Observation, Error> {
        let ReceivedOffset {
            origin: Origin::Radio(ingress),
            report,
        } = received
        else {
            return Err(Error::Identity);
        };
        let selector = report.selector();
        if self.ingress != ingress
            || selector != self.selector
            || report.mac_frequency_mhz() != self.frequency.get()
        {
            return Err(Error::Identity);
        }
        let raw = report.offset_us_bits(self.format.order);
        let delta = match self.format.encoding {
            OffsetEncoding::Unsigned => i64::try_from(raw).map_err(|_| Error::Offset)?,
            OffsetEncoding::TwosComplement => i64::from_ne_bytes(raw.to_ne_bytes()),
        };
        // A displacement of exactly half the modular period has no unique sign.
        if delta == i64::MIN {
            return Err(Error::Offset);
        }
        let delta = match self.format.sense {
            OffsetSense::LocalMinusGlobal => delta,
            OffsetSense::GlobalMinusLocal => -delta,
        };
        let source = Stamp {
            clock: self.pair.source().clock,
            ticks: report.sync_global_us(),
        };
        let target = Stamp {
            clock: self.pair.target().clock,
            ticks: source.ticks.wrapping_add_signed(delta),
        };
        let sample = Sample {
            source: CrossTime::point(source),
            target: CrossTime::new(target, correction.bounds(report)?),
        };
        sample.target.tick_bounds()?;
        Ok(Observation {
            ingress,
            report,
            pair: self.pair,
            format: self.format,
            correction,
            sample,
        })
    }
}

/// Qualified clock observation retaining the raw firmware evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Actual ingress boot and physical radio.
    pub ingress: transport::Radio,
    /// Original indication including unresolved or reserved fields.
    pub report: MloOffset,
    /// Explicit clock-domain association.
    pub pair: Pair,
    /// Independently qualified producer format used to reconstruct the anchor.
    pub format: OffsetFormat,
    /// Explicit fractional and residual interpretation.
    pub correction: Correction,
    /// Shared estimator input with residual uncertainty.
    pub sample: Sample,
}

/// One qualified HTT timing stream and its bounded fitting window.
///
/// Caller-owned storage avoids allocation in the hardware ingress path.
/// A fresh firmware boot, radio or clock incarnation needs a new tracker.
/// Repeated indications for the same synchronization interrupt do not
/// create another independent estimator constraint.
#[derive(Debug)]
pub struct OffsetTracker<S> {
    binding: Binding,
    estimator: Estimator<S>,
    last: Sample,
}

impl<S: AsRef<[Slot]> + AsMut<[Slot]>> OffsetTracker<S> {
    /// Start a new window with its first qualified observation.
    ///
    /// # Errors
    /// Invalid original report, independent correction, clock anchors,
    /// estimator limits or caller storage.
    pub fn new(
        binding: Binding,
        received: ReceivedOffset,
        correction: Correction,
        limits: Limits,
        slots: S,
    ) -> Result<Self, Error> {
        let observation = binding.observe(received, correction)?;
        let sample = observation.sample;
        let mut estimator = Estimator::new(
            observation.pair,
            sample.source.anchor(),
            sample.target.anchor(),
            limits,
            slots,
        )?;
        estimator.push(sample)?;
        Ok(Self {
            binding,
            estimator,
            last: sample,
        })
    }

    /// Admit a new synchronization interrupt, preserving the original
    /// report and complete measurement interval.
    ///
    /// An exact repeated sample is not counted. Different bounds or
    /// displacement for the same interrupt are inconsistent rather than
    /// independent measurements. Rejection leaves the window unchanged.
    ///
    /// # Errors
    /// Wrong route or incarnation, invalid correction, conflicting
    /// observation at the same synchronization coordinate, or out-of-order
    /// sample.
    pub fn push(
        &mut self,
        received: ReceivedOffset,
        correction: Correction,
    ) -> Result<Option<Observation>, Error> {
        let observation = self.binding.observe(received, correction)?;
        let sample = observation.sample;
        if sample.source.anchor() == self.last.source.anchor() {
            if sample == self.last {
                return Ok(None);
            }
            return Err(clock_correlation::Error::Inconsistent.into());
        }
        self.estimator.push(sample)?;
        self.last = sample;
        Ok(Some(observation))
    }

    /// Number of independent synchronization observations in the window.
    #[must_use = "inspect the current fitting window"]
    pub const fn len(&self) -> usize {
        self.estimator.len()
    }

    /// Whether the current window has no observations.
    #[must_use = "inspect the current fitting window"]
    pub const fn is_empty(&self) -> bool {
        self.estimator.is_empty()
    }

    /// Required fitting scratch for a full caller-selected sample window.
    ///
    /// # Errors
    /// The pairwise workspace extent cannot be represented.
    pub fn required_workspace(capacity: usize) -> Result<usize, Error> {
        Ok(Estimator::<S>::required_workspace(capacity)?)
    }

    /// Retire the entire binding and recover its caller-owned sample storage.
    /// A new clock incarnation must initialize a new empty window.
    #[must_use = "reuse or release the retired sample storage"]
    pub fn into_storage(self) -> S {
        self.estimator.into_storage()
    }

    /// Fit the shared uncertainty-aware mapping using caller-owned scratch.
    ///
    /// # Errors
    /// Insufficient independent samples or span, invalid constraints, or
    /// insufficient scratch. The result remains bounded by its validity.
    pub fn fit(&self, scratch: &mut [Workspace]) -> Result<Mapping, Error> {
        Ok(self.estimator.fit(scratch)?)
    }
}

/// Exact hardware field, rather than an inferred common TSF clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketField {
    /// WBE TX common PPDU-start timestamp (64 bits).
    /// The physical route does not establish its TSF/global clock domain.
    PpduStart,
    /// RX monitor PPDU-start timestamp (64 bits).
    MonitorStart,
    /// WLAN/BT timestamp from `RXPCU_PPDU_END_INFO` (64 bits), not TSF.
    MonitorWbTimestamp,
    /// MAC timer captured when PHY asserts RX frame (32 bits).
    MonitorRxFrameAssert,
    /// `TX_MSDU_DETAILS` buffer timestamp carried by TQM/WBM (19 bits).
    TqmBufferTimestamp,
    /// TQM rate-status PPDU transmission TSF, HWSCH-selected start or end (32 bits).
    TqmRateTsf,
}

impl PacketField {
    /// Width of the original wire value, not of its underlying counter.
    #[must_use = "retain the original timestamp width"]
    pub const fn bits(self) -> u8 {
        match self {
            Self::PpduStart | Self::MonitorStart | Self::MonitorWbTimestamp => 64,
            Self::TqmBufferTimestamp => 19,
            Self::TqmRateTsf | Self::MonitorRxFrameAssert => 32,
        }
    }

    /// Direction from the original producer, not the clock interpretation.
    #[must_use = "retain the original packet direction"]
    pub const fn direction(self) -> Direction {
        match self {
            Self::MonitorStart | Self::MonitorWbTimestamp | Self::MonitorRxFrameAssert => {
                Direction::Rx
            }
            Self::PpduStart | Self::TqmBufferTimestamp | Self::TqmRateTsf => Direction::Tx,
        }
    }

    const fn is_completion(self) -> bool {
        matches!(self, Self::TqmBufferTimestamp | Self::TqmRateTsf)
    }

    const fn mask(self) -> u64 {
        u64::MAX >> (64 - self.bits())
    }
}

/// Original destination ring in a specific hardware boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionRing {
    boot: transport::BootIdentity,
    id: u8,
}

impl CompletionRing {
    /// Bind an original TX completion ring, not a radio or selected TX link.
    ///
    /// # Errors
    /// The physical ring is not a TX completion destination in the inventory.
    pub fn new(boot: transport::BootIdentity, id: u8) -> Result<Self, Error> {
        if !dp_hw::RINGS
            .iter()
            .any(|ring| ring.id == id && matches!(ring.role, dp_hw::Role::TxCompletion(_)))
        {
            return Err(Error::Identity);
        }
        Ok(Self { boot, id })
    }

    /// The original ring's device boot, independent of the transmitting link.
    #[must_use = "retain the original ring epoch"]
    pub const fn boot(self) -> transport::BootIdentity {
        self.boot
    }

    /// Physical ring identifier, not the logical TCL index.
    #[must_use = "retain the original completion ring"]
    pub const fn id(self) -> u8 {
        self.id
    }
}

/// Independent hardware provenance of a timing field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketSource {
    /// Radio-local report from the original admitted physical owner.
    Radio(transport::Radio),
    /// Completion ring; neither the transmitter nor its clock is implied.
    Completion(CompletionRing),
}

/// Raw packet timing evidence retained with the original descriptor PPDU
/// identity. RX and TX PPDU identifiers are independent producer domains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketEvidence {
    source: PacketSource,
    field: PacketField,
    ppdu: u32,
    raw: u64,
}

impl PacketEvidence {
    /// Extract the original full WBE PPDU-start word from a common-bearing
    /// report on its validated physical ingress. The separate report-header
    /// timestamp and any peer mapping are not used to reconstruct the count.
    ///
    /// The start counter may be firmware-global or radio-local; only
    /// independent qualification can establish its semantic clock and
    /// physical RF boundary.
    #[must_use = "preserve the original physical report and timing evidence"]
    pub const fn ppdu_start(local: crate::ppdu_telemetry::local::LocalReport<'_>) -> Option<Self> {
        let common = local.common();
        let Some(timing) = common.timing else {
            return None;
        };
        Some(Self {
            source: PacketSource::Radio(local.route().radio),
            field: PacketField::PpduStart,
            ppdu: common.ppdu,
            raw: timing.start(common.start_us),
        })
    }

    /// Extract the requested field from a completed monitor report. Missing
    /// fields remain absent; the PHY's truncated ID is not the descriptor ID.
    #[must_use = "preserve raw packet timestamp evidence and absence"]
    pub const fn monitor(
        ingress: transport::Radio,
        report: monitor_telemetry::Report<'_>,
        field: PacketField,
    ) -> Option<Self> {
        let raw = match field {
            PacketField::MonitorStart => match report.common.start {
                Some(start) => start.timestamp,
                None => return None,
            },
            PacketField::MonitorRxFrameAssert => match report.common.start {
                Some(start) => start.rxframe_assert_timestamp as u64,
                None => return None,
            },
            PacketField::MonitorWbTimestamp => match report.common.timing {
                Some(timing) => timing.wb_timestamp,
                None => return None,
            },
            _ => return None,
        };
        Some(Self {
            source: PacketSource::Radio(ingress),
            field,
            ppdu: report.ppdu,
            raw,
        })
    }

    /// Extract the requested field from an original TQM completion with
    /// valid status. Firmware overlays, internal errors and absent rate
    /// data are not interpreted as timestamps.
    #[must_use = "preserve raw completion timing evidence and absence"]
    pub const fn tqm(
        ring: CompletionRing,
        completion: wbm::Completion,
        field: PacketField,
    ) -> Option<Self> {
        if completion.internal_error() {
            return None;
        }
        let Some(status) = completion.tqm() else {
            return None;
        };
        if !status.details_valid {
            return None;
        }
        let raw = match field {
            PacketField::TqmBufferTimestamp => status.buffer_timestamp as u64,
            PacketField::TqmRateTsf => match status.rate {
                Some(rate) => rate.tsf as u64,
                None => return None,
            },
            _ => return None,
        };
        Some(Self {
            source: PacketSource::Completion(ring),
            field,
            ppdu: status.ppdu,
            raw,
        })
    }

    /// Original report radio or completion ring, not an inferred transmitter.
    #[must_use = "retain packet provenance"]
    pub const fn source(self) -> PacketSource {
        self.source
    }

    /// Original field, including its direction and width.
    #[must_use = "retain packet provenance"]
    pub const fn field(self) -> PacketField {
        self.field
    }

    /// Original producer-local PPDU identity.
    #[must_use = "retain the original descriptor identity"]
    pub const fn ppdu(self) -> u32 {
        self.ppdu
    }

    /// Unextended hardware wire value.
    #[must_use = "retain raw timestamp evidence"]
    pub const fn raw(self) -> u64 {
        self.raw
    }

    /// Resolve an original wire value within an independently established
    /// inclusive extended-count window, without advancing any producer.
    ///
    /// The window is in original hardware counts, before scale conversion.
    /// Its bounds must apply to this occurrence in the qualified counter
    /// incarnation, including any reordering or buffering. A unique
    /// solution may exist even beyond half a raw counter period from an
    /// arbitrary anchor. Never choose the numerically nearest wrap.
    ///
    /// # Errors
    /// Reversed window, no matching count, multiple matching counts, or
    /// a scaled coordinate that cannot be represented.
    pub fn resolve_coordinate(
        self,
        counts: core::ops::RangeInclusive<u64>,
        ticks_per_count: NonZeroU64,
    ) -> Result<CounterCoordinate, Error> {
        CounterCoordinate::resolve(self.raw, self.field.bits(), counts, ticks_per_count)
    }

    fn validate(
        self,
        source: PacketSource,
        field: PacketField,
        domain: Domain,
        raw_count: u64,
        time: CrossTime,
    ) -> Result<(), Error> {
        if self.source != source {
            return Err(Error::Identity);
        }
        if self.field != field || raw_count & field.mask() != self.raw {
            return Err(Error::Packet);
        }
        if time.anchor().clock != domain.clock {
            return Err(Error::Clock);
        }
        time.tick_bounds()?;
        Ok(())
    }
}

/// Exact coordinate of an independently extended hardware counter.
///
/// A hardware count need not be one tick of the shared clock. For example,
/// one count every 1024 microseconds is represented by 1024 ticks of a
/// 1 MHz domain, without rounding 976.5625 Hz to an integer frequency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CounterCoordinate {
    /// Original extended hardware count, before scaling.
    pub count: u64,
    /// Exact number of shared-domain ticks per original count.
    pub ticks_per_count: NonZeroU64,
}

impl CounterCoordinate {
    /// Resolve the unique extended count and ensure its exact scaled
    /// coordinate fits the shared clock, without inventing a wrap.
    ///
    /// # Errors
    /// Invalid or ambiguous reference window, or scaled coordinate overflow.
    pub fn resolve(
        raw: u64,
        bits: u8,
        counts: core::ops::RangeInclusive<u64>,
        ticks_per_count: NonZeroU64,
    ) -> Result<Self, Error> {
        let count = clock_correlation::Counter::resolve(raw, bits, counts)?;
        let coordinate = Self {
            count,
            ticks_per_count,
        };
        coordinate.ticks()?;
        Ok(coordinate)
    }

    /// Translate the original extended count into its exact shared coordinate.
    ///
    /// # Errors
    /// Overflow requires a new qualified counter/clock epoch.
    pub const fn ticks(self) -> Result<u64, Error> {
        match self.count.checked_mul(self.ticks_per_count.get()) {
            Some(ticks) => Ok(ticks),
            None => Err(Error::Offset),
        }
    }
}

/// Independently qualified occurrence-specific bounds for a hardware counter.
///
/// The owner supplies a non-wrapping extended-count interval (in original
/// counts, not nanoseconds), exact scale and clock incarnation. No ring,
/// PPDU ID, host arrival time or nearby packet is sufficient to construct
/// this reference without independent qualification. The residual interval
/// bounds the observation relative to its resolved anchor, not uncertainty
/// in selecting a wrap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CounterReference {
    /// Qualified hardware clock, independent of the completion-ring owner.
    pub domain: Domain,
    /// Inclusive absolute extended-count bounds.
    pub counts: core::ops::RangeInclusive<u64>,
    /// Exact shared clock ticks per original count.
    pub ticks_per_count: NonZeroU64,
    /// Qualified residual time interval relative to the resolved anchor.
    pub residual_ns: Interval,
}

impl CounterReference {
    fn resolve(&self, raw: u64, bits: u8) -> Result<(CounterCoordinate, CrossTime), Error> {
        let coordinate =
            CounterCoordinate::resolve(raw, bits, self.counts.clone(), self.ticks_per_count)?;
        let time = CrossTime::new(
            Stamp {
                clock: self.domain.clock,
                ticks: coordinate.ticks()?,
            },
            self.residual_ns,
        );
        time.tick_bounds()?;
        Ok((coordinate, time))
    }
}

/// Original device-wide TQM reference timestamp register, common to
/// QCA5332 and QCN6432 (UMAC+0x3c000+0x4c4).
pub const TQM_REFERENCE_REGISTER: srng_hw::Register = srng_hw::Register {
    space: srng_hw::Space::Device,
    offset: 0x00a3_c4c4,
};
/// Original UMCMN buffer timestamp resolution selector (UMAC+0x40000+0x168).
pub const BUFFER_RESOLUTION_REGISTER: srng_hw::Register = srng_hw::Register {
    space: srng_hw::Space::Device,
    offset: 0x00a4_0168,
};

/// Exact original hardware read and its enclosing host clock bracket.
///
/// The original powered HIF owner must serialize against reset and provide
/// the actual boot. Only the TQM reference read is bracketed; the separate
/// buffer resolution selector read records configuration, not an
/// event-time or TSF interpretation or a stability guarantee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmReferenceRead {
    /// Actual physical device boot.
    pub boot: transport::BootIdentity,
    /// Original read-only 32-bit TQM reference counter.
    pub raw: u32,
    /// Host timestamp before the hardware read.
    pub before: Stamp,
    /// Host timestamp after the hardware read.
    pub after: Stamp,
    /// Original UMCMN resolution register observed before the timestamp.
    pub resolution_raw: u32,
}

impl TqmReferenceRead {
    /// Read only the original fixed UMAC registers through the existing
    /// powered HIF I/O owner. No selector write, new mapping or command.
    /// The caller's clock callback must sample the same host clock.
    ///
    /// # Errors
    /// Propagates original register access errors without fabricating a read.
    pub fn read<E>(
        boot: transport::BootIdentity,
        mut read: impl FnMut(srng_hw::Register) -> Result<u32, E>,
        mut now: impl FnMut() -> Stamp,
    ) -> Result<Self, E> {
        let resolution_raw = read(BUFFER_RESOLUTION_REGISTER)?;
        let before = now();
        let raw = read(TQM_REFERENCE_REGISTER)?;
        let after = now();
        Ok(Self {
            boot,
            raw,
            before,
            after,
            resolution_raw,
        })
    }

    /// Observed original four-bit resolution selector, not a time unit
    /// or proof that it was unchanged between samples.
    #[must_use = "retain the original configuration observation"]
    pub const fn resolution(self) -> Option<u8> {
        if self.resolution_raw == u32::MAX {
            None
        } else {
            Some((self.resolution_raw & 0xf) as u8)
        }
    }
}

/// Boot-bound mapping of the directly read device TQM reference clock to
/// an independent host monotonic clock.
///
/// No firmware delivery latency, transmitter, buffer timestamp origin, or TSF equivalence is inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmReferenceBinding {
    boot: transport::BootIdentity,
    pair: Pair,
    resolution: u8,
    max_bracket_ns: NonZeroU64,
}

impl TqmReferenceBinding {
    /// Bind an independently identified device counter and host clock.
    ///
    /// The Wave7 physical reads establish the nominal 1 MHz TQM reference
    /// rate; the exact counter and device incarnations and allowed host
    /// bracket are supplied by the existing owner. The buffer resolution
    /// selector is retained, not used as the reference counter's rate.
    ///
    /// # Errors
    /// Foreign clock, non-device counter, non-host monotonic target,
    /// wrong reference rate, invalid selector or reused clock identity.
    pub fn new(
        boot: transport::BootIdentity,
        device: NonZeroU64,
        source: Domain,
        host: Domain,
        resolution: u8,
        max_bracket_ns: NonZeroU64,
    ) -> Result<Self, Error> {
        if !matches!(source.class, Class::DeviceCounter { device: owner, .. } if owner == device)
            || source.clock.hz.get() != 1_000_000
            || !matches!(host.class, Class::HostMonotonic(_))
        {
            return Err(Error::Clock);
        }
        if resolution > 0xf {
            return Err(Error::Counter);
        }
        Ok(Self {
            boot,
            pair: Pair::new(source, host)?,
            resolution,
            max_bracket_ns,
        })
    }

    /// Original physical boot of the reference register.
    #[must_use = "retain the original hardware boot identity"]
    pub const fn boot(self) -> transport::BootIdentity {
        self.boot
    }

    /// The original device and host clock domains.
    #[must_use = "retain both qualified clock domains"]
    pub const fn pair(self) -> Pair {
        self.pair
    }

    fn validate_read(self, reading: TqmReferenceRead) -> Result<CrossTime, Error> {
        if reading.boot != self.boot {
            return Err(Error::Identity);
        }
        if reading.resolution() != Some(self.resolution) {
            return Err(Error::Counter);
        }
        if reading.before.clock != self.pair.target().clock
            || reading.after.clock != self.pair.target().clock
        {
            return Err(Error::Clock);
        }
        // Only the host bracket is needed here; source interpretation
        // is independently established by the reference window.
        let target = Sample::bracket(
            Stamp {
                clock: self.pair.source().clock,
                ticks: 0,
            },
            reading.before,
            reading.after,
            0,
            0,
        )?
        .target;
        if target.ns().upper() > i128::from(self.max_bracket_ns.get()) {
            return Err(clock_correlation::Error::OutsideValidity.into());
        }
        target.tick_bounds()?;
        Ok(target)
    }

    /// Resolve the actual reference count within independent extended
    /// bounds and retain the complete host bracket as an estimator sample.
    ///
    /// The reference's residual interval includes independently established
    /// counter quantization/latching error. No host arrival timestamp or
    /// assumption of zero read latency substitutes for this bracket.
    ///
    /// # Errors
    /// Stale boot, changed selector, wrong domain or scale, missing or
    /// ambiguous wrap, foreign/reversed/too-wide host bracket.
    pub fn observe(
        self,
        reading: TqmReferenceRead,
        reference: &CounterReference,
    ) -> Result<TqmReferenceObservation, Error> {
        let target = self.validate_read(reading)?;
        if reference.domain != self.pair.source() {
            return Err(Error::Clock);
        }
        if reference.ticks_per_count != NonZeroU64::MIN {
            return Err(Error::Counter);
        }
        let (coordinate, source) = reference.resolve(u64::from(reading.raw), 32)?;
        Ok(TqmReferenceObservation {
            reading,
            pair: self.pair,
            coordinate,
            sample: Sample { source, target },
        })
    }
}

/// Direct hardware cross-time sample retaining original raw reference,
/// selector, independent wrap extension and host sampling bracket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmReferenceObservation {
    /// Original hardware and host-time read.
    pub reading: TqmReferenceRead,
    /// Independently qualified directed reference-to-host clock pair.
    pub pair: Pair,
    /// Original count and exact shared coordinate.
    pub coordinate: CounterCoordinate,
    /// Interval sample for the shared estimator.
    pub sample: Sample,
}

/// Independent continuity and measurement constraints for the live TQM
/// reference stream. None of these bounds are inferred from the selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmReferencePolicy {
    /// Maximum absolute relative rate error (device time / host time).
    pub rate_error_ppb: u32,
    /// Maximum host interval between the two outer sampling boundaries.
    pub max_gap_ns: NonZeroU64,
    /// Signed uncertainty of the actual reference latch relative to its
    /// nominal 1-us coordinate, including quantization.
    pub residual_ns: Interval,
}

#[derive(Clone, Copy, Debug)]
struct ReferenceAnchor {
    reading: TqmReferenceRead,
    count: u64,
}

/// One original powered device-reference stream and its bounded estimator.
///
/// The first raw count establishes a *fresh* coordinate origin, not time
/// since reset. The caller owns continuity of power, counter and host
/// incarnations; a reset or lost continuity requires a new binding.
/// Subsequent wraps are solved against physical host-bracket and rate
/// constraints, never by assuming a nearest or single wrap.
#[derive(Debug)]
pub struct TqmReferenceTracker<S> {
    binding: TqmReferenceBinding,
    policy: TqmReferencePolicy,
    last: ReferenceAnchor,
    // Preserve ordering and the most recent constraint without moving
    // the independent anchor forward through repeated quantization.
    latest: TqmReferenceRead,
    estimator: Estimator<S>,
}

impl<S: AsRef<[Slot]> + AsMut<[Slot]>> TqmReferenceTracker<S> {
    /// Start a new independent clock coordinate at its original raw count.
    ///
    /// The caller must allocate a fresh source clock incarnation and supply
    /// independently qualified rate, residual, gap and estimator limits.
    ///
    /// # Errors
    /// Invalid first read, relative rate, measurement interval or storage.
    pub fn new(
        binding: TqmReferenceBinding,
        reading: TqmReferenceRead,
        policy: TqmReferencePolicy,
        limits: Limits,
        slots: S,
    ) -> Result<Self, Error> {
        if policy.rate_error_ppb >= 1_000_000_000 {
            return Err(clock_correlation::Error::Invalid.into());
        }
        let count = u64::from(reading.raw);
        let reference = CounterReference {
            domain: binding.pair().source(),
            counts: count..=count,
            ticks_per_count: NonZeroU64::MIN,
            residual_ns: policy.residual_ns,
        };
        let sample = binding.observe(reading, &reference)?.sample;
        let mut estimator = Estimator::new(
            binding.pair(),
            sample.source.anchor(),
            sample.target.anchor(),
            limits,
            slots,
        )?;
        estimator.push(sample)?;
        Ok(Self {
            binding,
            policy,
            last: ReferenceAnchor { reading, count },
            latest: reading,
            estimator,
        })
    }

    /// Original reference and host clock binding.
    #[must_use = "retain the original reference and host clock binding"]
    pub const fn binding(&self) -> TqmReferenceBinding {
        self.binding
    }

    /// Number of independent extended coordinates in the current window.
    #[must_use = "use the retained independent sample count"]
    pub const fn len(&self) -> usize {
        self.estimator.len()
    }

    /// Whether the estimator has retained any samples.
    #[must_use = "check whether independent samples are retained"]
    pub const fn is_empty(&self) -> bool {
        self.estimator.is_empty()
    }

    /// Last accepted extended count in the chosen coordinate.
    #[must_use = "retain the last accepted extended counter coordinate"]
    pub const fn last_count(&self) -> u64 {
        self.last.count
    }

    fn elapsed_window(
        reading: TqmReferenceRead,
        previous: TqmReferenceRead,
    ) -> Result<Interval, Error> {
        // Compare original host coordinates before outward conversion;
        // a sub-nanosecond overlap must not disappear during rounding.
        if reading.before.ticks < previous.after.ticks {
            return Err(clock_correlation::Error::OutOfOrder.into());
        }
        let earliest = CrossTime::point(reading.before)
            .relative_to(previous.after)?
            .lower();
        let latest = CrossTime::point(reading.after)
            .relative_to(previous.before)?
            .upper();
        Ok(Interval::new(earliest, latest)?)
    }

    fn forward_counts(&self, elapsed: Interval) -> Result<core::ops::RangeInclusive<u64>, Error> {
        Ok(clock_correlation::Counter::forward_window(
            Stamp {
                clock: self.binding.pair().source().clock,
                ticks: self.last.count,
            },
            elapsed,
            self.policy.rate_error_ppb,
            self.policy.residual_ns,
            self.policy.residual_ns,
        )?)
    }

    fn next_reference(&self, reading: TqmReferenceRead) -> Result<CounterReference, Error> {
        let recent = Self::elapsed_window(reading, self.latest)?;
        let independent = Self::elapsed_window(reading, self.last.reading)?;
        if independent.upper() > i128::from(self.policy.max_gap_ns.get()) {
            return Err(clock_correlation::Error::OutsideValidity.into());
        }
        let mut counts = self.forward_counts(independent)?;
        // The latest observation has the same extended count as the
        // independent anchor, but can rule out a conflicting later count.
        if self.latest != self.last.reading {
            let recent_counts = self.forward_counts(recent)?;
            let lower = (*counts.start()).max(*recent_counts.start());
            let upper = (*counts.end()).min(*recent_counts.end());
            if lower > upper {
                return Err(clock_correlation::Error::OutsideValidity.into());
            }
            counts = lower..=upper;
        }
        Ok(CounterReference {
            domain: self.binding.pair().source(),
            counts,
            ticks_per_count: NonZeroU64::MIN,
            residual_ns: self.policy.residual_ns,
        })
    }

    /// Admit a new serialized read; errors do not advance the count or
    /// replace a fitted-window sample. Replays and repeated counts do not
    /// add independent estimator constraints.
    ///
    /// A valid later read of the same count does not advance the continuity
    /// anchor: repeated quantization intervals must not accumulate unbounded
    /// slack. Retain the latest chronological constraint separately;
    /// new reads must satisfy both brackets. No read is silently
    /// re-anchored after lost continuity.
    ///
    /// # Errors
    /// Wrong boot, changed resolution, invalid or overlapping host bracket,
    /// expired continuity horizon, inconsistent or ambiguous extended count.
    pub fn push(
        &mut self,
        reading: TqmReferenceRead,
    ) -> Result<Option<TqmReferenceObservation>, Error> {
        if reading == self.latest {
            return Ok(None);
        }
        self.binding.validate_read(reading)?;
        let reference = self.next_reference(reading)?;
        let observation = self.binding.observe(reading, &reference)?;
        let count = observation.coordinate.count;
        let new_count = count != self.last.count;
        if new_count {
            self.estimator.push(observation.sample)?;
            self.last = ReferenceAnchor { reading, count };
        }
        self.latest = reading;
        Ok(new_count.then_some(observation))
    }

    /// Required preallocated scratch for a full sample window.
    ///
    /// # Errors
    /// Unrepresentable workspace size.
    pub fn required_workspace(capacity: usize) -> Result<usize, Error> {
        Ok(Estimator::<S>::required_workspace(capacity)?)
    }

    /// Fit a bounded reference-to-host mapping in process context.
    ///
    /// # Errors
    /// Insufficient independent samples, incompatible limits or scratch.
    pub fn fit(&self, scratch: &mut [Workspace]) -> Result<Mapping, Error> {
        Ok(self.estimator.fit(scratch)?)
    }
}

/// A hardware counter observation carried by a completion ring.
///
/// Deliberately not a shared packet timestamp: the observed ring and clock
/// are insufficient to establish the actual transmitting radio and boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompletionObservation {
    evidence: PacketEvidence,
    domain: Domain,
    coordinate: CounterCoordinate,
    time: CrossTime,
}

impl CompletionObservation {
    /// Qualify this exact completion observation, not every entry of its ring.
    ///
    /// The independently established domain must apply to this particular
    /// field and occurrence. A ring can contain transmissions from multiple
    /// radios and cannot establish the domain by itself. The supplied time
    /// must include the original low bits and independently extended counter.
    ///
    /// # Errors
    /// Wrong original ring, boot, field, counter bits, clock or interval.
    pub fn qualify(
        ring: CompletionRing,
        evidence: PacketEvidence,
        field: PacketField,
        domain: Domain,
        coordinate: CounterCoordinate,
        time: CrossTime,
    ) -> Result<Self, Error> {
        if !field.is_completion() {
            return Err(Error::Packet);
        }
        if !matches!(
            domain.class,
            Class::Tsf { .. }
                | Class::PacketCounter { .. }
                | Class::WlanGlobal(_)
                | Class::DeviceCounter { .. }
        ) {
            return Err(Error::Clock);
        }
        if coordinate.ticks()? != time.anchor().ticks {
            return Err(Error::Packet);
        }
        evidence.validate(
            PacketSource::Completion(ring),
            field,
            domain,
            coordinate.count,
            time,
        )?;
        Ok(Self {
            evidence,
            domain,
            coordinate,
            time,
        })
    }

    /// Resolve and qualify an occurrence against an independent window.
    ///
    /// Does not infer a clock or extend a counter from completion order;
    /// does not assign a packet owner, frame boundary or terminal result.
    ///
    /// # Errors
    /// Wrong original ring or field, unqualified domain, missing or
    /// ambiguous wrap, scaled coordinate overflow or invalid interval.
    pub fn from_reference(
        ring: CompletionRing,
        evidence: PacketEvidence,
        field: PacketField,
        reference: &CounterReference,
    ) -> Result<Self, Error> {
        if evidence.source() != PacketSource::Completion(ring) {
            return Err(Error::Identity);
        }
        if !field.is_completion() || evidence.field() != field {
            return Err(Error::Packet);
        }
        let (coordinate, time) = reference.resolve(evidence.raw(), field.bits())?;
        Self::qualify(ring, evidence, field, reference.domain, coordinate, time)
    }

    /// Project the original counter observation through a qualified mapping.
    ///
    /// The semantic source domain must match, not just its numeric clock
    /// ID and rate. The resulting interval remains an observation of the
    /// completion counter, not a radio-local packet timestamp.
    ///
    /// # Errors
    /// Foreign clock domain, invalid interval or outside mapping validity.
    pub fn project(self, mapping: &Mapping) -> Result<CrossTime, Error> {
        if mapping.pair().source() != self.domain {
            return Err(Error::Clock);
        }
        Ok(mapping.project(self.time)?)
    }

    /// Original unextended timing field and ring identity.
    #[must_use = "retain original completion provenance"]
    pub const fn evidence(self) -> PacketEvidence {
        self.evidence
    }

    /// Independently qualified counter domain, not the transmitter.
    #[must_use = "retain the qualified counter domain"]
    pub const fn domain(self) -> Domain {
        self.domain
    }

    /// Original count and exact scale, independent of the shared coordinate.
    #[must_use = "retain exact original counter scaling"]
    pub const fn coordinate(self) -> CounterCoordinate {
        self.coordinate
    }

    /// Extended anchor and uncertainty in that counter.
    #[must_use = "retain the qualified counter interval"]
    pub const fn time(self) -> CrossTime {
        self.time
    }
}

/// Independently qualified correspondence between one original WBM
/// buffer timestamp producer and a direct TQM reference coordinate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmBufferBinding {
    reference: TqmReferenceBinding,
    ring: CompletionRing,
    ticks_per_count: NonZeroU64,
    residual_ns: Interval,
}

impl TqmBufferBinding {
    /// Bind an original completion ring to a directly sampled reference.
    ///
    /// The caller must qualify the original buffer producer, observed
    /// resolution selector, scale, phase and stamping residual for the
    /// entire source incarnation. No transmitter, lifetime, or event
    /// boundary is inferred from the ring or resolution register.
    ///
    /// The reference coordinate may begin at any raw 32-bit sample. Its
    /// unknown whole-period offset must be an integer multiple of the
    /// scaled 19-bit buffer period; otherwise the raw buffer value cannot
    /// be resolved in that coordinate. For other clock correspondences
    /// use independently established absolute counts.
    ///
    /// # Errors
    /// Foreign original boot or incompatible raw counter periods.
    pub fn new(
        reference: TqmReferenceBinding,
        ring: CompletionRing,
        ticks_per_count: NonZeroU64,
        residual_ns: Interval,
    ) -> Result<Self, Error> {
        if ring.boot() != reference.boot() {
            return Err(Error::Identity);
        }
        let reference_period = 1_u64 << 32;
        let buffer_period = ticks_per_count
            .get()
            .checked_mul(1 << 19)
            .ok_or(Error::Counter)?;
        if !reference_period.is_multiple_of(buffer_period) {
            return Err(Error::Counter);
        }
        Ok(Self {
            reference,
            ring,
            ticks_per_count,
            residual_ns,
        })
    }

    /// Resolve a buffer observation from a qualified reference mapping
    /// and independently bounded age relative to its host observation.
    ///
    /// The age interval is nonnegative, in *source clock nanoseconds*
    /// between the actual buffer-stamping instant and the host observation
    /// instant. It includes all possible queueing and delivery delay.
    /// It is not derived from PPDU association or WBM arrival ordering.
    /// The returned observation retains the full original stamp residual;
    /// its own projection must respect the mapping validity separately.
    ///
    /// # Errors
    /// Wrong mapping pair or evidence, negative age, unqualified mapping
    /// horizon, impossible or ambiguous wrap, or arithmetic overflow.
    pub fn observe(
        self,
        evidence: PacketEvidence,
        mapping: &Mapping,
        observed: CrossTime,
        age_ns: Interval,
    ) -> Result<CompletionObservation, Error> {
        if evidence.source() != PacketSource::Completion(self.ring) {
            return Err(Error::Identity);
        }
        if evidence.field() != PacketField::TqmBufferTimestamp {
            return Err(Error::Packet);
        }
        if mapping.pair() != self.reference.pair() {
            return Err(Error::Clock);
        }
        if age_ns.lower() < 0 {
            return Err(clock_correlation::Error::Invalid.into());
        }
        let now = mapping.project_back(observed)?;
        let occurrence = CrossTime::new(
            now.anchor(),
            Interval::new(
                now.ns()
                    .lower()
                    .checked_sub(age_ns.upper())
                    .ok_or(Error::Offset)?,
                now.ns()
                    .upper()
                    .checked_sub(age_ns.lower())
                    .ok_or(Error::Offset)?,
            )?,
        );
        let counts = clock_correlation::Counter::occurrence_window(
            occurrence,
            self.ticks_per_count,
            self.residual_ns,
        )?;
        CompletionObservation::from_reference(
            self.ring,
            evidence,
            PacketField::TqmBufferTimestamp,
            &CounterReference {
                domain: self.reference.pair().source(),
                counts,
                ticks_per_count: self.ticks_per_count,
                residual_ns: self.residual_ns,
            },
        )
    }
}

/// Boot-bound qualification of one exact radio-local packet timestamp field.
///
/// The exact scale and clock semantics are fixed for the incarnation.
/// A narrow observation needs an independently established extended
/// coordinate or reference window; the binding checks its original bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketBinding {
    ingress: transport::Radio,
    radio: Radio,
    field: PacketField,
    domain: Domain,
    ticks_per_count: NonZeroU64,
}

impl PacketBinding {
    /// Associate an exact hardware field with its qualified clock domain.
    ///
    /// # Errors
    /// Completion field, host/foreign clock, WB labeled as TSF, or
    /// a PPDU start/WB field not using its original microsecond resolution.
    pub fn new(
        ingress: transport::Radio,
        radio: Radio,
        field: PacketField,
        domain: Domain,
        ticks_per_count: NonZeroU64,
    ) -> Result<Self, Error> {
        if field.is_completion() {
            return Err(Error::Packet);
        }
        if field == PacketField::MonitorWbTimestamp && matches!(domain.class, Class::Tsf { .. }) {
            return Err(Error::Clock);
        }
        if matches!(
            field,
            PacketField::PpduStart | PacketField::MonitorWbTimestamp
        ) && ticks_per_count.get().checked_mul(1_000_000) != Some(domain.clock.hz.get())
        {
            return Err(Error::Clock);
        }
        PacketTimestamp::new(
            radio,
            field.direction(),
            Boundary::Unknown,
            domain,
            CrossTime::point(Stamp {
                clock: domain.clock,
                ticks: 0,
            }),
        )?;
        Ok(Self {
            ingress,
            radio,
            field,
            domain,
            ticks_per_count,
        })
    }

    /// Attach explicit physical boundary and measurement uncertainty to
    /// the original source field. The anchor must be the same raw counter
    /// observation, not a convenient nearby counter or software timestamp.
    ///
    /// # Errors
    /// Stale ingress, wrong field or ticks, foreign clock or ambiguous interval.
    pub fn qualify(
        self,
        evidence: PacketEvidence,
        boundary: Boundary,
        coordinate: CounterCoordinate,
        time: CrossTime,
    ) -> Result<PacketObservation, Error> {
        if coordinate.ticks_per_count != self.ticks_per_count
            || coordinate.ticks()? != time.anchor().ticks
        {
            return Err(Error::Counter);
        }
        evidence.validate(
            PacketSource::Radio(self.ingress),
            self.field,
            self.domain,
            coordinate.count,
            time,
        )?;
        let timestamp = PacketTimestamp::new(
            self.radio,
            self.field.direction(),
            boundary,
            self.domain,
            time,
        )?;
        Ok(PacketObservation {
            evidence,
            coordinate,
            timestamp,
        })
    }

    /// Resolve a radio-local timestamp against an independently qualified
    /// occurrence window using the exact domain and scale of this binding.
    ///
    /// # Errors
    /// Foreign route, field, domain or scale, absent/ambiguous wrap,
    /// invalid interval or unrepresentable coordinate.
    pub fn resolve_reference(
        self,
        evidence: PacketEvidence,
        boundary: Boundary,
        reference: &CounterReference,
    ) -> Result<PacketObservation, Error> {
        if evidence.source() != PacketSource::Radio(self.ingress) {
            return Err(Error::Identity);
        }
        if evidence.field() != self.field {
            return Err(Error::Packet);
        }
        if reference.domain != self.domain {
            return Err(Error::Clock);
        }
        if reference.ticks_per_count != self.ticks_per_count {
            return Err(Error::Counter);
        }
        let (coordinate, time) = reference.resolve(evidence.raw(), self.field.bits())?;
        self.qualify(evidence, boundary, coordinate, time)
    }
}

/// Qualified packet clock observation with the original source evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketObservation {
    /// Actual original hardware timestamp and producer identity.
    pub evidence: PacketEvidence,
    /// Original count and exact shared-domain scale.
    pub coordinate: CounterCoordinate,
    /// Shared qualified timestamp.
    pub timestamp: PacketTimestamp,
}
