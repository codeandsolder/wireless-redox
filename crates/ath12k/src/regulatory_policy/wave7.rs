// SPDX-License-Identifier: GPL-2.0-only
//! Single-channel Wave7 board qualification, separate from WMI and regdb.
//!
//! The trusted package supplies the original factory key and either measured
//! bounds (v1) or an exact stock power-controller reference (v2/v3/v4). Parsing
//! checks scope and units. The packager must verify provenance and matching
//! firmware. The record never replaces the live country transaction.

use super::{Environment, native::Evidence};
use crate::{
    radio_profile::{BandProfile, Wave7Rf},
    wmi_regulatory::{Country, Modulation},
};
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};

/// Exact length of either integrated little-endian envelope.
pub const RECORD_BYTES: usize = 76;
/// Version 3 and 4 companion envelopes, including both physical antenna masks.
pub const COMPANION_RECORD_BYTES: usize = 84;

const COMPANION_CHANNEL: Channel = Channel {
    band: Band::Ghz5,
    number: 36,
};

/// Failures must leave the entire radio unqualified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unknown version, unrecognized fields, or incomplete provenance.
    Record,
    /// The record belongs to a different factory identity or RF path.
    Board,
    /// Missing country, unsupported channel, or unsupported width/mode.
    Scope,
    /// Inconsistent or unrepresentable power bounds.
    Power,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Board {
    Integrated,
    Companion { antennas: [u32; 2] },
}

/// One qualified Wave7 primary with an all-transmit envelope.
///
/// It applies to every rate, chain, antenna and beamforming state through the given
/// maximum PHY, including beacons, management and control frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    board: Board,
    country: Country,
    operating: rf::ChannelDef,
    maximum: Modulation,
    power: rf::PowerEvidence,
    conducted_mbm: i32,
    eirp_mbm: i32,
    source: [u8; 32],
}

impl Profile {
    /// Match the digest of the complete RF envelope against the exact
    /// lower-case SHA-256 encoded in the independently built module.
    #[must_use = "reject unpinned RF records before parsing"]
    pub fn pins(digest: &[u8; 32], pin: &[u8]) -> bool {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        pin.len() == 64
            && digest != &[0; 32]
            && digest
                .iter()
                .zip(pin.as_chunks::<2>().0)
                .all(|(&byte, pair)| {
                    *pair == [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]]
                })
    }

    /// Parse the trusted package record for this physical integrated radio.
    /// No world fallback or nominal bandwidth spreading credit is allowed.
    ///
    /// # Errors
    /// Malformed, incomplete, unrepresentable or wrong-board evidence.
    pub fn parse(bytes: &[u8], factory: [u8; 16]) -> Result<Self, Error> {
        let bytes: &[u8; RECORD_BYTES] = bytes.try_into().map_err(|_| Error::Record)?;
        if &bytes[..4] != b"W7RF"
            || !matches!(bytes[4], 1 | 2)
            || bytes[7] != 0
            || bytes[10..12] != [0; 2]
        {
            return Err(Error::Record);
        }
        let source = bytes[44..].try_into().map_err(|_| Error::Record)?;
        if source == [0; 32] {
            return Err(Error::Record);
        }
        if factory[..4] != [b'W', b'7', 1, 0] || bytes[12..28] != factory {
            return Err(Error::Board);
        }
        let country = Country::new([bytes[8], bytes[9]]).map_err(|_| Error::Scope)?;
        if country.alpha2() == *b"00" || !(1..=13).contains(&bytes[6]) {
            return Err(Error::Scope);
        }
        let maximum = match bytes[5] {
            1 => Modulation::Ht,
            2 => Modulation::He,
            _ => return Err(Error::Scope),
        };
        let [conducted_mbm, eirp_mbm, third, fourth] = bytes[28..44]
            .as_chunks::<4>()
            .0
            .try_into()
            .map(|words: &[[u8; 4]; 4]| words.map(i32::from_le_bytes))
            .map_err(|_| Error::Record)?;
        // Both the scan list (signed half dBm) and VDEV tuning (whole
        // dBm) must be representable. Never clamp excessive input values.
        let power = if bytes[4] == 1 {
            if !(1..=6350).contains(&conducted_mbm)
                || !(1..=6350).contains(&eirp_mbm)
                || !(0..=fourth).contains(&third)
                || fourth >= eirp_mbm
            {
                return Err(Error::Power);
            }
            rf::PowerEvidence::Measured {
                eirp_gain: fourth,
                antenna_gain: third,
                spectral_spreading: 0,
            }
        } else {
            // Same integrated factory antennas and calibrated per-rate
            // firmware table. The PDEV request uses half-dBm units,
            // derived from the stock mac80211 setting.
            if country.alpha2() != *b"PL" || bytes[6] != 1 {
                return Err(Error::Scope);
            }
            if [eirp_mbm, third, fourth] != [2000, 40, 2]
                || !(100..=eirp_mbm).contains(&conducted_mbm)
                || conducted_mbm % 100 != 0
            {
                return Err(Error::Power);
            }
            rf::PowerEvidence::Calibrated {
                reference_mbm: eirp_mbm,
                antenna_setting_mbi: 0,
            }
        };
        Ok(Self {
            board: Board::Integrated,
            country,
            operating: rf::ChannelDef::new(
                Channel {
                    band: Band::Ghz2,
                    number: u16::from(bytes[6]),
                },
                rf::Width::Mhz20,
                2_407_000 + u32::from(bytes[6]) * 5_000,
                None,
                0,
            )
            .map_err(|_| Error::Scope)?,
            maximum,
            power,
            conducted_mbm,
            eirp_mbm,
            source,
        })
    }

    /// Parse the matching external 5 GHz factory record. Both versions use
    /// primary 5180 MHz in indoor Poland. Version 3 binds HE20 and version
    /// 4 binds HE80 with center 5210 MHz. Each stock observation covers
    /// the lower-rate transmit states of that BSS
    /// and the fixed installation's Polish operating history.
    ///
    /// # Errors
    /// A foreign or incomplete record, unsupported environment, or power
    /// settings beyond the qualified stock reference.
    pub fn parse_companion(bytes: &[u8], factory: [u8; 16]) -> Result<Self, Error> {
        let bytes: &[u8; COMPANION_RECORD_BYTES] = bytes.try_into().map_err(|_| Error::Record)?;
        if &bytes[..4] != b"W7RF" || !matches!(bytes[4], 3 | 4) {
            return Err(Error::Record);
        }
        let (width, center) = match (bytes[4], bytes[5]) {
            (3, 2) => (rf::Width::Mhz20, 5_180_000),
            (4, 3) => (rf::Width::Mhz80, 5_210_000),
            _ => return Err(Error::Scope),
        };
        if &bytes[6..10] != b"\x24\x01PL" {
            return Err(Error::Scope);
        }
        // The original DT RF switch identity, separate from the ART key.
        if bytes[10..12] != [0x53, 0]
            || factory[..4] != [b'W', b'7', 1, 1]
            || bytes[12..28] != factory
        {
            return Err(Error::Board);
        }
        let source = bytes[44..76].try_into().map_err(|_| Error::Record)?;
        if source == [0; 32] {
            return Err(Error::Record);
        }
        let [conducted_mbm, eirp_mbm, stock_half_dbm, antenna_setting_mbi] = bytes[28..44]
            .as_chunks::<4>()
            .0
            .try_into()
            .map(|words: &[[u8; 4]; 4]| words.map(i32::from_le_bytes))
            .map_err(|_| Error::Record)?;
        if !(100..=6350).contains(&eirp_mbm)
            || !(100..=eirp_mbm).contains(&conducted_mbm)
            || conducted_mbm % 100 != 0
            || !(1..=127).contains(&stock_half_dbm)
            || conducted_mbm > stock_half_dbm * 50
            || !(0..=12_750).contains(&antenna_setting_mbi)
            || antenna_setting_mbi % 100 != 0
        {
            return Err(Error::Power);
        }
        let antennas = bytes[76..]
            .as_chunks::<4>()
            .0
            .try_into()
            .map(|words: &[[u8; 4]; 2]| words.map(u32::from_le_bytes))
            .map_err(|_| Error::Record)?;
        if antennas
            .iter()
            .any(|mask| !(1..=8).contains(&mask.count_ones()))
        {
            return Err(Error::Board);
        }
        Ok(Self {
            board: Board::Companion { antennas },
            country: Country::new(*b"PL").map_err(|_| Error::Scope)?,
            operating: rf::ChannelDef::new(COMPANION_CHANNEL, width, center, None, 0)
                .map_err(|_| Error::Scope)?,
            maximum: Modulation::He,
            power: rf::PowerEvidence::Calibrated {
                reference_mbm: eirp_mbm,
                antenna_setting_mbi,
            },
            conducted_mbm,
            eirp_mbm,
            source,
        })
    }

    /// Exact physical front end selected by this record.
    #[must_use = "match the original physical binding before use"]
    pub const fn rf(self) -> Wave7Rf {
        match self.board {
            Board::Integrated => Wave7Rf::Integrated,
            Board::Companion { .. } => Wave7Rf::External5,
        }
    }

    /// Installation environment declared by the attested board record.
    #[must_use = "preserve the installation restriction in host and firmware policy"]
    pub const fn environment(self) -> Environment {
        match self.board {
            Board::Integrated => Environment::Unknown,
            Board::Companion { .. } => Environment::Indoor,
        }
    }

    /// Check that the exact stock direction masks and waveform inventory
    /// survive into the original boot snapshot for the companion radio.
    #[must_use = "do not prepare a country program for a different RF path"]
    pub fn matches_boot(self, path: Wave7Rf, band: &BandProfile) -> bool {
        if path != self.rf() || band.band() != self.operating.primary().band {
            return false;
        }
        match self.board {
            Board::Integrated => true,
            Board::Companion { antennas } => {
                band.antennas == antennas
                    && band.ht.is_some()
                    && band.vht.is_some()
                    && band.he.is_some_and(|he| {
                        self.operating.width() == rf::Width::Mhz20 || he.phy[0] & 4 != 0
                    })
                    && self
                        .channels()
                        .all(|row| band.channels().any(|channel| channel == row.channel))
            }
        }
    }

    /// AP waveform required to qualify the programmed firmware domain.
    #[must_use = "require the qualified startup waveform before installing grants"]
    pub const fn ap_phy(self) -> rf::Phy {
        match self.board {
            Board::Integrated => rf::Phy::Ofdm,
            Board::Companion { .. } => rf::Phy::He,
        }
    }

    /// Exact primary, width and center covered by the installation record.
    #[must_use = "retain the calibrated channel definition"]
    pub const fn operating(self) -> rf::ChannelDef {
        self.operating
    }

    /// Validate the companion AP operating waveform, separately from its
    /// legacy transmit-state coverage and the subsequent live RF grant.
    #[must_use = "reject a wider or non-HE companion BSS"]
    pub fn allows_ap(self, channel: rf::ChannelDef, phy: rf::Phy) -> bool {
        channel == self.operating && (matches!(self.board, Board::Integrated) || phy == rf::Phy::He)
    }

    /// Qualify unresolved journal history for the fixed Polish installation.
    /// Consider both companion switch positions and preserve any detector
    /// exposure in either authority. Fall back to the full physical set if
    /// the two current domains cannot establish coverage of the fixed
    /// installation. Recovered journal entries are retained independently.
    pub fn history_candidates<'a>(
        self,
        host: Option<rf::Source<'a>>,
        firmware: rf::Source<'a>,
    ) -> impl Iterator<Item = Channel> + 'a {
        let board = self.rule();
        let domains = host
            .filter(|&source| covers_companion(source, board) && covers_companion(firmware, board))
            .map(|host| [host, firmware]);
        self.rf().physical_channels().filter(move |channel| {
            matches!(self.board, Board::Companion { .. })
                && domains.is_none_or(|sources| {
                    channel.frequency_khz().is_none_or(|center| {
                        sources.into_iter().any(|source| {
                            source.rules.iter().any(|rule| {
                                rule.start_khz < center + 10_000
                                    && rule.end_khz > center - 10_000
                                    && rule.restrictions.intersects(rf::Restrictions::DFS)
                            })
                        })
                    })
                })
        })
    }

    /// The sole eligible host/firmware country.
    #[must_use = "compare with the acknowledged country"]
    pub const fn country(self) -> Country {
        self.country
    }

    /// Source document fingerprint for package provenance checks.
    #[must_use = "retain the original evidence reference"]
    pub const fn source(&self) -> &[u8; 32] {
        &self.source
    }

    /// Physical rows for every constituent channel. The extra rows enable
    /// a full-bandwidth grant without granting another AP primary.
    pub fn channels(self) -> impl Iterator<Item = rf::RadioChannel> {
        let row = self.channel();
        self.operating.subchannels().filter_map(move |sub| {
            Some(rf::RadioChannel {
                channel: Channel::from_frequency_khz(row.channel.band, sub.center_khz)?,
                ..row
            })
        })
    }

    /// Primary channel ceiling before firmware PHY capability intersection.
    #[must_use = "intersect with the actual boot radio"]
    pub fn channel(self) -> rf::RadioChannel {
        let (restrictions, features) = match self.board {
            Board::Integrated => (rf::Restrictions::NONE, rf::RadioFeatures::CCK),
            Board::Companion { .. } => (rf::Restrictions::INDOOR, rf::RadioFeatures::NONE),
        };
        let width = self.operating.width().segment_khz();
        rf::RadioChannel {
            channel: self.operating.primary(),
            max_bw_khz: width,
            ofdm_bw_khz: width,
            he_bw_khz: if self.maximum == Modulation::He {
                width
            } else {
                0
            },
            eht_bw_khz: 0,
            restrictions,
            features,
            radar_regions: rf::DfsRegions::NONE,
        }
    }

    /// Independent board restriction covering precisely the occupied band.
    #[must_use = "retain the board ceiling alongside firmware and regdb"]
    pub fn rule(self) -> rf::Rule {
        let (span, _) = self.operating.segments();
        let primary = self.channel();
        rf::Rule {
            start_khz: span.low,
            end_khz: span.high,
            max_bw_khz: primary.max_bw_khz,
            auto_bw: false,
            classes: rf::Classes::one(rf::PowerClass::Legacy),
            restrictions: primary.restrictions,
            limits: rf::Limits {
                conducted_mbm: Some(self.conducted_mbm),
                eirp_mbm: Some(self.eirp_mbm),
                ..rf::Limits::default()
            },
            cac_ms: 0,
            wmm: None,
        }
    }

    /// Supply the common worst-case envelope only for covered waveforms.
    #[must_use = "an uncovered waveform must not enter the scan program"]
    pub fn evidence(self, channel: Channel, modulation: Modulation) -> Option<Evidence> {
        (self.channels().any(|row| row.channel == channel)
            && modulation <= self.maximum
            && (matches!(self.board, Board::Integrated) || modulation != Modulation::Cck))
            .then_some(Evidence::AllTx(self.power))
    }
}

fn covers_companion(source: rf::Source<'_>, board: rf::Rule) -> bool {
    source.rules.iter().any(|rule| {
        rule.start_khz <= board.start_khz
            && rule.end_khz >= board.end_khz
            && rule.max_bw_khz >= board.max_bw_khz
            && rule.classes.contains(rf::PowerClass::Legacy)
    })
}
