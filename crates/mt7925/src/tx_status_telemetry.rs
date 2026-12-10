// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 TXS telemetry for the existing MAC and PID completion owners.
//!
//! The accepted MT7925 record formats are 0 and 1. The wire field masks
//! come from the pinned mt76 Connac3 header, not a second status engine.
//! Timing, power, noise and antenna validity have not been calibrated on
//! this device; raw field codes are not converted into physical units.
//! A record is not an ownership receipt until the existing PID pool matches
//! it and returns the original CPU packet.

use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::regulatory::{Context, ContextId};
use wireless_ieee80211::{channel::Band, qos::Tid, sequence::Sequence};
use wireless_mac80211::{
    rate_quality::{self, Counts, Format, Index, Phy, Traffic},
    telemetry::{Clock, Scope, Stamp, Unit},
};

use crate::{
    legacy::{self, Modulation},
    mac_rx::{Error, Mode, Width},
    mac_txs::{Prefix, Status},
    session::Epoch,
    status::{Outcome, Receipt, ReportTiming, Ticket},
    tx_admission::{Authority, PacketEgress},
};

/// Independent status indicators in word zero, not exclusive outcomes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Indicator {
    /// ACK timeout.
    AckTimeout,
    /// RTS timeout.
    RtsTimeout,
    /// Queue timeout.
    QueueTimeout,
    /// BIP error.
    BipError,
    /// TXOP timeout.
    TxopTimeout,
    /// Power-save flag; not by itself a failure.
    PowerSave,
    /// Block Ack error.
    BlockAckError,
    /// Transmission associated with an A-MPDU.
    Aggregate,
    /// Report requested by the host.
    Host,
    /// Report requested by the MCU.
    Mcu,
}

/// Format-independent, uncalibrated hardware metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Common {
    /// Three-bit TID field; its meaning requires the traffic format.
    pub tid_code: u8,
    /// Original twelve-bit sequence number.
    pub sequence: Sequence,
    /// Four-bit response rate code.
    pub response_rate_code: u8,
    /// RX vector sequence code.
    pub rx_vector_sequence: u8,
    /// Raw TX power field; signedness and scaling are unqualified.
    pub power_code: u8,
    /// Raw beamforming status code.
    pub beamforming_code: u8,
    /// TX delay field; its unit is not qualified.
    pub delay_code: u16,
    /// Fixed-rate flag.
    pub fixed_rate: bool,
    /// Shared-antenna flag.
    pub shared_antenna: bool,
    /// Source code.
    pub source_code: u8,
    /// Last-rate code, not a reconstructed retry chain.
    pub last_rate_code: u8,
    /// Wrapping device timestamp, with no established clock mapping.
    pub timestamp_code: u32,
}

/// Word five through seven in format zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Packet {
    /// Final MPDU bit, not independent proof of packet retirement.
    pub final_mpdu: bool,
    /// Whether the TID field denotes `QoS` traffic.
    pub qos: bool,
    /// Five-bit TX count field. Retry accounting semantics are unqualified.
    pub tx_count: u8,
    /// Raw front-time field, not measured airtime.
    pub front_time_code: u32,
    /// Noise fields in antenna order, with unknown signedness and validity.
    pub noise_codes: [u8; 4],
    /// RCPI fields in antenna order, without qualified antenna validity.
    pub rcpi_codes: [u8; 4],
}

/// Interpretation of an RCPI octet, without claiming a calibrated antenna
/// measurement. Reserved and unavailable codes are not signal strength.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rcpi {
    /// At or below the lower measurement bound.
    BelowRange,
    /// Nominal received power in half-dBm units.
    NominalHalfDbm(i16),
    /// At or above the upper measurement bound.
    AboveRange,
    /// Reserved code, retained for diagnostics.
    Reserved(u8),
    /// No measurement supplied by the device.
    Unavailable,
}

impl Rcpi {
    /// Interpret the IEEE RCPI code domain, not the hardware's antenna mapping.
    #[must_use = "do not convert unavailable or reserved RCPI into power"]
    pub const fn decode(code: u8) -> Self {
        match code {
            0 => Self::BelowRange,
            1..=219 => Self::NominalHalfDbm(code as i16 - 220),
            220 => Self::AboveRange,
            221..=254 => Self::Reserved(code),
            255 => Self::Unavailable,
        }
    }
}

impl Packet {
    /// Interpret individual RCPI codes without assigning a physical antenna
    /// or deriving an aggregate ACK signal from unavailable chains.
    #[must_use = "retain each RCPI observation independently"]
    pub const fn rcpi(self) -> [Rcpi; 4] {
        let [a, b, c, d] = self.rcpi_codes;
        [
            Rcpi::decode(a),
            Rcpi::decode(b),
            Rcpi::decode(c),
            Rcpi::decode(d),
        ]
    }
}

/// Format-one MPDU count and byte fields, with the original wire extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mpdu {
    /// Eight-bit count.
    pub count: u8,
    /// Twenty-four-bit byte field; coverage/retry inclusion is unqualified.
    pub bytes: u32,
}

/// Format-one counters. No inferred success, per-packet ACK, delivered
/// payload, or retry denominator may be derived from these fields alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Aggregate {
    /// MPDU TX fields.
    pub tx: Mpdu,
    /// MPDU fail fields.
    pub fail: Mpdu,
    /// MPDU retry fields.
    pub retry: Mpdu,
}

/// Mutually exclusive interpretation of words five through seven.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Body {
    /// Format zero.
    Packet(Packet),
    /// Format one; not the distinct MT7928/PPDU scaled counter format.
    Aggregate(Aggregate),
}

/// Borrowed wire telemetry, including reports that have no live PID owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report<'a> {
    status: &'a Status,
}

const fn bits(word: u32, shift: u32, mask: u32) -> u8 {
    ((word >> shift) & mask).to_le_bytes()[0]
}

const fn mpdu(word: u32) -> Mpdu {
    Mpdu {
        count: word.to_le_bytes()[3],
        bytes: word & 0x00ff_ffff,
    }
}

impl Status {
    /// Interpret a supported MT7925 record format without attributing it to
    /// a host packet. Formats two and three remain unsupported.
    #[must_use = "preserve unsupported status formats as raw data"]
    pub const fn telemetry(&self) -> Option<Report<'_>> {
        if self.coherent() && self.format <= 1 {
            Some(Report { status: self })
        } else {
            None
        }
    }
}

impl<'a> Report<'a> {
    /// Original wire status, including all unqualified fields.
    #[must_use = "retain the original report provenance"]
    pub const fn status(self) -> &'a Status {
        self.status
    }

    /// Original common record prefix, usable without the format-specific suffix.
    #[must_use = "retain the exact common record bytes"]
    pub const fn prefix(self) -> Prefix {
        self.status.prefix()
    }

    /// Test one independent hardware indicator.
    #[must_use = "do not collapse overlapping status indicators"]
    pub const fn has(self, indicator: Indicator) -> bool {
        self.prefix().has(indicator)
    }

    /// Decode the common hardware metadata, retaining unscaled codes.
    #[must_use = "retain the reported clock and PHY field provenance"]
    pub const fn common(self) -> Common {
        self.prefix().common()
    }
}

impl Prefix {
    /// Test one independent hardware indicator.
    #[must_use = "do not collapse overlapping status indicators"]
    pub const fn has(self, indicator: Indicator) -> bool {
        let bit = match indicator {
            Indicator::AckTimeout => 16,
            Indicator::RtsTimeout => 17,
            Indicator::QueueTimeout => 18,
            Indicator::BipError => 19,
            Indicator::TxopTimeout => 20,
            Indicator::PowerSave => 21,
            Indicator::BlockAckError => 22,
            Indicator::Aggregate => 25,
            Indicator::Host => 15,
            Indicator::Mcu => 14,
        };
        self.raw()[0] & (1 << bit) != 0
    }

    /// Decode the common hardware metadata, retaining unscaled codes.
    #[must_use = "retain the reported clock and PHY field provenance"]
    pub const fn common(self) -> Common {
        let [zero, one, two, three, four] = self.raw();
        let one_bytes = one.to_le_bytes();
        let two_bytes = two.to_le_bytes();
        Common {
            tid_code: bits(zero, 26, 7),
            sequence: Sequence::new(((one >> 20) & 0xfff) as u16),
            response_rate_code: bits(one, 16, 15),
            rx_vector_sequence: one_bytes[1],
            power_code: one_bytes[0],
            beamforming_code: bits(two, 30, 3),
            delay_code: u16::from_le_bytes([two_bytes[0], two_bytes[1]]),
            fixed_rate: three & (1 << 6) != 0,
            shared_antenna: three & (1 << 3) != 0,
            source_code: bits(three, 4, 3),
            last_rate_code: bits(three, 0, 7),
            timestamp_code: four,
        }
    }
}

impl Report<'_> {
    /// Interpret the overlapping format-specific fields exactly once.
    #[must_use = "keep packet and aggregate fields in separate namespaces"]
    pub const fn body(self) -> Body {
        let [_, _, _, _, _, five, six, seven, ..] = self.status.raw;
        if self.status.format == 0 {
            Body::Packet(Packet {
                final_mpdu: five & (1 << 31) != 0,
                qos: five & (1 << 30) != 0,
                tx_count: bits(five, 25, 31),
                front_time_code: five & 0x01ff_ffff,
                noise_codes: six.to_le_bytes(),
                rcpi_codes: seven.to_le_bytes(),
            })
        } else {
            Body::Aggregate(Aggregate {
                tx: mpdu(five),
                fail: mpdu(six),
                retry: mpdu(seven),
            })
        }
    }

    /// A known traffic class is only available from format zero's `QoS` bit.
    #[must_use = "do not assign traffic from an aggregate-only field"]
    pub const fn traffic(self) -> rate_quality::Traffic {
        match self.body() {
            Body::Packet(packet) if packet.qos => match Tid::new(bits(self.status.raw[0], 26, 7)) {
                Some(tid) => rate_quality::Traffic::Qos(tid),
                None => rate_quality::Traffic::Unknown,
            },
            Body::Packet(_) => rate_quality::Traffic::NonQos,
            Body::Aggregate(_) => rate_quality::Traffic::Unknown,
        }
    }
}

/// A report qualified by the original PID ownership completion. This value
/// borrows that completion; it neither retires a token nor owns a station.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Matched<'a> {
    ticket: Ticket,
    report: Report<'a>,
    timing: ReportTiming,
}

impl Receipt {
    /// Obtain telemetry only from a successfully matched report issued by
    /// the original PID owner, never a timeout or fenced cancellation.
    #[must_use = "retain the original station incarnation and allocation"]
    pub fn telemetry(&self) -> Option<Matched<'_>> {
        let Outcome::Reported { status, timing } = self.outcome() else {
            return None;
        };
        Some(Matched {
            ticket: self.ticket(),
            report: status.telemetry()?,
            timing: *timing,
        })
    }
}

/// The original submitter's ACK policy, not a guess from status bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckPolicy {
    /// Original MPDU expected an acknowledgement.
    Required,
    /// Original packet did not request ACK, or eligibility is unknown.
    Unqualified,
}

impl<'a> Matched<'a> {
    /// Original host ticket, including device epoch and station incarnation.
    #[must_use = "attribute the evidence to the exact original owner"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Original supported wire report.
    #[must_use = "retain the exact firmware observation"]
    pub const fn report(self) -> Report<'a> {
        self.report
    }

    /// Original host-side join timing, independent of the raw device
    /// timestamp and unqualified per-packet RF airtime.
    #[must_use = "preserve the original host clock observations"]
    pub const fn timing(self) -> ReportTiming {
        self.timing
    }

    /// Qualified terminal packet ACK, only for format zero with explicit
    /// original ACK eligibility. Aggregate counters and ambiguous error
    /// combinations cannot establish an ACK.
    #[must_use = "unknown acknowledgement is not a successful transmission"]
    pub const fn packet_ack(self, policy: AckPolicy) -> Option<bool> {
        if !matches!(policy, AckPolicy::Required) {
            return None;
        }
        self.report.status.acknowledged()
    }

    /// Only the original acknowledged payload-byte evidence is eligible
    /// for the shared packet estimator. The caller supplies its original
    /// payload length, not a wire MPDU length. No attempt denominator,
    /// retry count or airtime can yet be derived from the status layout.
    #[must_use = "do not mix unqualified counters into packet measurements"]
    pub fn packet_counts(self, policy: AckPolicy, payload_bytes: u64) -> Counts {
        Counts {
            delivered_bytes: self
                .packet_ack(policy)
                .map(|ack| if ack { payload_bytes } else { 0 }),
            ..Counts::default()
        }
    }

    /// Project the observed rate into the common measurement namespace.
    /// The original channel owner supplies the band; the hardware band
    /// index alone does not determine it. No GI, RU position, MU grouping,
    /// coding or beamforming interpretation is fabricated.
    ///
    /// # Errors
    /// Invalid rate or unsupported legacy band/rate code, inconsistent HT
    /// index and NSS, or an unrepresentable observed bandwidth.
    pub fn quality_rate(self, band: Band) -> Result<rate_quality::Rate, Error> {
        quality_rate(self.report.status, band)
    }
}

/// Original shared packet classification and actual RF proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketBinding {
    /// Original logical interface incarnation.
    pub interface: NonZeroU64,
    /// Original shared peer, not the selected firmware WCID.
    pub peer: NonZeroU64,
    /// Original descriptor/queue traffic classification.
    pub traffic: Traffic,
    /// Original payload bytes (excluding Ethernet header and padding).
    pub payload_bytes: u32,
    /// Actual egress RF context resolved from the original proof set.
    pub context: Context,
    /// Original packet's ACK policy.
    pub ack: AckPolicy,
}

/// Immutable, original packet observation with qualified egress attribution.
///
/// Retain this with the existing link owner; it neither authorizes RF nor
/// releases the packet. Missing rate/traffic/egress evidence remains in the
/// raw receipt instead of entering an unrelated rate domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketObservation {
    receipt: Receipt,
    egress: PacketEgress,
    interface: NonZeroU64,
    context: ContextId,
    traffic: Traffic,
    payload_bytes: u32,
    ack: AckPolicy,
}

/// Independently qualified source and original applied-chain configuration.
///
/// The platform must retain the actual applied chain generation across
/// original publication, not substitute a current antenna capability mask.
/// All supplied identities belong to the same original RF/device lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PointSource {
    /// Original device boot epoch.
    pub epoch: Epoch,
    /// Original shared device/reset incarnation.
    pub device: NonZeroU64,
    /// Original host monotonic millisecond clock domain.
    pub clock: NonZeroU64,
    /// Actual applied chain configuration generation for the original packet.
    pub chains: NonZeroU64,
    /// Qualified payload-size class containing the original packet.
    pub size_class: rate_quality::SizeClass,
}

impl PacketObservation {
    /// Bind the original returned PID receipt to the retained admission and
    /// the actual egress proof from the same original packet owner.
    #[must_use = "do not fabricate link, traffic or rate provenance"]
    pub fn new(receipt: Receipt, authority: &Authority, binding: &PacketBinding) -> Option<Self> {
        let matched = receipt.telemetry()?;
        let egress = authority.packet_egress(matched)?;
        if egress.peer != binding.peer
            || egress.primary != binding.context.channel.primary()
            || !matches!(matched.report().body(), Body::Packet(_))
            || matched.report().traffic() != binding.traffic
        {
            return None;
        }
        matched.quality_rate(egress.primary.band).ok()?;
        Some(Self {
            receipt,
            egress,
            interface: binding.interface,
            context: binding.context.id,
            traffic: binding.traffic,
            payload_bytes: binding.payload_bytes,
            ack: binding.ack,
        })
    }

    /// Exact original PID receipt, including the raw firmware status.
    #[must_use = "retain original report evidence"]
    pub const fn receipt(&self) -> &Receipt {
        &self.receipt
    }

    /// Original actual egress and its acknowledged configuration revision.
    #[must_use = "do not attribute MLO fallback to the selected link"]
    pub const fn egress(&self) -> PacketEgress {
        self.egress
    }

    /// Original logical interface incarnation.
    #[must_use = "route to the exact original interface owner"]
    pub const fn interface(&self) -> NonZeroU64 {
        self.interface
    }

    /// Original RF tuning incarnation.
    #[must_use = "do not pool across retuning or radio replacement"]
    pub const fn context(&self) -> ContextId {
        self.context
    }

    /// Project the original report into a discrete shared estimator sample.
    ///
    /// The report's host arrival time is the observation timestamp; neither
    /// the raw firmware clock nor DMA join delay defines an RF interval.
    /// A foreign device epoch or mismatched size class is rejected. The
    /// caller supplies the original qualified chain generation, not a
    /// reconstruction from the current link configuration. Source ordering
    /// comes exclusively from the original PID owner, even on replay.
    #[must_use = "feed only original qualified evidence to the estimator"]
    pub fn point(&self, source: &PointSource) -> Option<rate_quality::Point> {
        let matched = self.receipt.telemetry()?;
        if source.epoch != matched.ticket().station().epoch
            || !matches!(source.size_class, rate_quality::SizeClass::Range { min, max }
                if (min..=max).contains(&self.payload_bytes))
        {
            return None;
        }
        let rate = matched.quality_rate(self.egress.primary.band).ok()?;
        Some(rate_quality::Point {
            key: rate_quality::Key {
                scope: Scope {
                    device: source.device,
                    radio: self.context.radio(),
                    interface: Some(self.interface),
                    link: Some(self.egress.link),
                    peer: Some(self.egress.peer),
                },
                traffic: self.traffic,
                direction: rate_quality::Direction::Tx,
                channel: self.context.serial(),
                chains: source.chains,
                sounding: None,
                layout: None,
                rate,
                size_class: source.size_class,
            },
            source: matched.ticket().station().incarnation,
            unit: Unit::Packet,
            sequence: self.receipt.report_sequence()?,
            at: Stamp {
                clock: Clock {
                    domain: source.clock,
                    hz: NonZeroU64::MIN.saturating_add(999),
                },
                ticks: matched.timing().report_ms,
            },
            counts: matched.packet_counts(self.ack, u64::from(self.payload_bytes)),
            uncertainty_ns: None,
        })
    }
}

fn legacy_rate(mode: Mode, index: u8, band: Band) -> Result<(Phy, Option<Format>, Index), Error> {
    // The 6 GHz band table is an nl80211 representation, not a legacy
    // transmission capability. Never map unknown codes to a fallback rate.
    if !matches!(band, Band::Ghz2 | Band::Ghz5) {
        return Err(Error::Rate);
    }
    let short = mode == Mode::Cck && index & 4 != 0;
    let rate = legacy::rates(band)
        .iter()
        .find(|rate| match (mode, rate.modulation) {
            (Mode::Cck, Modulation::Cck) => {
                u16::from(index) == if short { rate.short() } else { rate.hardware() }
            }
            (Mode::Ofdm, Modulation::Ofdm) => u16::from(index) | 0x100 == rate.hardware(),
            _ => false,
        })
        .ok_or(Error::Rate)?;
    let (phy, format) = if mode == Mode::Cck {
        (
            Phy::Dsss,
            if short {
                Some(Format::LegacyShort)
            } else {
                Some(Format::LegacyLong)
            },
        )
    } else {
        (Phy::Ofdm, None)
    };
    Ok((
        phy,
        format,
        Index::Legacy(NonZeroU32::new(u32::from(rate.bitrate)).ok_or(Error::Rate)?),
    ))
}

fn quality_rate(status: &Status, band: Band) -> Result<rate_quality::Rate, Error> {
    use rate_quality::Mode as Scheduling;
    let rate = status.rate()?;
    if !matches!(band, Band::Ghz2 | Band::Ghz5 | Band::Ghz6)
        || (band == Band::Ghz6 && matches!(rate.mode, Mode::Ht | Mode::HtGreenfield | Mode::Vht))
    {
        return Err(Error::Rate);
    }
    let (phy, format, index, mode) = match rate.mode {
        Mode::Cck | Mode::Ofdm => {
            if rate.streams != 1 {
                return Err(Error::Rate);
            }
            let (phy, format, index) = legacy_rate(rate.mode, rate.index, band)?;
            (phy, format, index, Some(Scheduling::Su))
        }
        Mode::Ht | Mode::HtGreenfield => {
            if rate.streams != rate.index / 8 + 1 {
                return Err(Error::Rate);
            }
            (
                Phy::Ht,
                if rate.mode == Mode::Ht {
                    Some(Format::HtMixed)
                } else {
                    Some(Format::HtGreenfield)
                },
                Index::Mcs(rate.index % 8),
                Some(Scheduling::Su),
            )
        }
        Mode::Vht => (Phy::Vht, Some(Format::Vht), Index::Mcs(rate.index), None),
        Mode::HeSu => (
            Phy::He,
            Some(Format::HeSu),
            Index::Mcs(rate.index),
            Some(Scheduling::Su),
        ),
        Mode::HeExtended => (
            Phy::He,
            Some(Format::HeExtended),
            Index::Mcs(rate.index),
            Some(Scheduling::Su),
        ),
        Mode::HeMu => (Phy::He, Some(Format::HeMu), Index::Mcs(rate.index), None),
        Mode::HeTrigger => (
            Phy::He,
            Some(Format::HeTrigger),
            Index::Mcs(rate.index),
            Some(Scheduling::Trigger),
        ),
        Mode::EhtSu => (
            Phy::Eht,
            Some(Format::EhtMu),
            Index::Mcs(rate.index),
            Some(Scheduling::Su),
        ),
        Mode::EhtMu => (Phy::Eht, Some(Format::EhtMu), Index::Mcs(rate.index), None),
        Mode::EhtTrigger => (
            Phy::Eht,
            Some(Format::EhtTrigger),
            Index::Mcs(rate.index),
            Some(Scheduling::Trigger),
        ),
    };
    let width = match rate.width {
        Width::Mhz20 => 20,
        Width::Mhz40 => 40,
        Width::Mhz80 => 80,
        Width::Mhz160 => 160,
        Width::Mhz320 => 320,
        Width::HeRu106 => return Err(Error::Rate),
    };
    let qualified = rate_quality::Rate {
        format,
        phy,
        index,
        nss: NonZeroU32::new(u32::from(rate.streams)),
        gi_ns: None,
        width_mhz: NonZeroU32::new(width),
        allocation: None,
        mode,
        ldpc: None,
        stbc: Some(rate.stbc),
        dcm: (phy == Phy::He).then_some(rate.dcm),
        beamformed: None,
    };
    if qualified.valid() {
        Ok(qualified)
    } else {
        Err(Error::Rate)
    }
}
