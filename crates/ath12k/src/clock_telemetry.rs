// SPDX-License-Identifier: GPL-2.0-only
//! HTT MLO timing reports and explicitly qualified clock observations.
//!
//! The raw firmware indication does not establish a clock mapping. Its
//! signedness, direction, correction and measurement uncertainty must be
//! established for the running firmware before any sample is admitted.

use crate::transport;
use core::num::NonZeroU16;
use wireless_mac80211::{
    clock_correlation::{
        self, Boundary, Class, CrossTime, Direction, Domain, PacketTimestamp, Pair, Radio, Sample,
    },
    telemetry::Stamp,
};

/// Target-to-host MLO timestamp offset indication identifier.
pub const MLO_OFFSET_ID: u8 = 0x28;

/// Timing wire or qualification failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The fixed-size firmware report has the wrong length.
    Length,
    /// The payload is not an MLO timing indication.
    Message,
    /// Firmware boot, radio selector or frequency does not match.
    Identity,
    /// Clock type, incarnation or nominal rate does not match.
    Clock,
    /// Offset cannot be represented unambiguously in the clock domain.
    Offset,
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
    /// Firmware physical device index, not a host radio identity.
    pub pdev: u8,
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
    /// The packed structure (not the conflicting prose diagram) places
    /// offset-high before offset-low.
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
            pdev: ((self.words[0] >> 8) & 3) as u8,
            chip: ((self.words[0] >> 10) & 7) as u8,
        }
    }

    /// Reported MAC block frequency in MHz; zero is unqualified.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn mac_frequency_mhz(self) -> u16 {
        ((self.words[0] >> 13) & 0xffff) as u16
    }

    /// Documented WLAN global sync-interrupt timestamp in microseconds.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn sync_global_us(self) -> u64 {
        (self.words[2] as u64) << 32 | self.words[1] as u64
    }

    /// Raw 64-bit offset in documented microsecond units, without signedness.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn offset_us_bits(self) -> u64 {
        (self.words[3] as u64) << 32 | self.words[4] as u64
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

    /// Original 22-bit periodic compensation timer field.
    #[must_use = "retain the original firmware timing evidence"]
    pub const fn compensation_timer(self) -> u32 {
        self.words[7] & 0x003f_ffff
    }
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

/// Qualified offset interpretation and residual measurement error.
///
/// The correction must account for the original clock-tick offset and
/// compensation fields, including whether firmware already applied them.
/// The caller must establish these semantics for the exact report and boot;
/// zero adjustment is not an automatic default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interpretation {
    /// Qualified whole-microsecond representation.
    pub encoding: OffsetEncoding,
    /// Qualified whole-microsecond direction.
    pub sense: OffsetSense,
    /// Signed adjustment to the reconstructed local anchor in nanoseconds.
    pub adjustment_ns: i64,
    /// Bound on residual synchronization and conversion error in nanoseconds.
    pub uncertainty_ns: u64,
}

/// Exact boot-bound clock domains for a qualified HTT timing source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    ingress: transport::Radio,
    chip: u8,
    frequency: NonZeroU16,
    pair: Pair,
}

impl Binding {
    /// Establish the host-owned association of firmware routing to clock IDs.
    ///
    /// Both counters must have qualified microsecond ticks. The reported MAC
    /// block frequency is separate and is not their tick rate.
    ///
    /// # Errors
    /// Invalid selector, clock class, rate or reused clock identity.
    pub fn new(
        ingress: transport::Radio,
        chip: u8,
        frequency: NonZeroU16,
        radio: Radio,
        global: Domain,
        local: Domain,
    ) -> Result<Self, Error> {
        if ingress.firmware_pdev > 3 || chip > 7 {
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
            chip,
            frequency,
            pair: Pair::new(global, local)?,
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
        ingress: transport::Radio,
        report: MloOffset,
        interpretation: Interpretation,
    ) -> Result<Observation, Error> {
        let selector = report.selector();
        if self.ingress != ingress
            || u32::from(selector.pdev) != ingress.firmware_pdev
            || selector.chip != self.chip
            || report.mac_frequency_mhz() != self.frequency.get()
        {
            return Err(Error::Identity);
        }
        let raw = report.offset_us_bits();
        let delta = match interpretation.encoding {
            OffsetEncoding::Unsigned => i64::try_from(raw).map_err(|_| Error::Offset)?,
            OffsetEncoding::TwosComplement => i64::from_ne_bytes(raw.to_ne_bytes()),
        };
        // A displacement of exactly half the modular period has no unique sign.
        if delta == i64::MIN {
            return Err(Error::Offset);
        }
        let delta = match interpretation.sense {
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
        let sample = Sample::point(
            source,
            target,
            interpretation.adjustment_ns,
            interpretation.uncertainty_ns,
        );
        sample.target.tick_bounds()?;
        Ok(Observation {
            ingress,
            report,
            pair: self.pair,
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
    /// Shared estimator input with residual uncertainty.
    pub sample: Sample,
}

/// Boot-bound qualification of a raw packet hardware counter.
///
/// Low-word-only observations must first be extended by a qualified
/// shared counter owner; no absent high word is synthesized here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketBinding {
    ingress: transport::Radio,
    radio: Radio,
    domain: Domain,
}

impl PacketBinding {
    /// Associate a qualified packet clock with its actual owning radio.
    ///
    /// # Errors
    /// Host clock or a clock belonging to another radio/device.
    pub fn new(ingress: transport::Radio, radio: Radio, domain: Domain) -> Result<Self, Error> {
        PacketTimestamp::new(
            radio,
            Direction::Rx,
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
            domain,
        })
    }

    /// Attach original packet direction, boundary and measurement uncertainty.
    ///
    /// # Errors
    /// Stale ingress, foreign clock or an ambiguous timestamp interval.
    pub fn qualify(
        self,
        ingress: transport::Radio,
        direction: Direction,
        boundary: Boundary,
        time: CrossTime,
    ) -> Result<PacketTimestamp, Error> {
        if ingress != self.ingress {
            return Err(Error::Identity);
        }
        Ok(PacketTimestamp::new(
            self.radio,
            direction,
            boundary,
            self.domain,
            time,
        )?)
    }
}
