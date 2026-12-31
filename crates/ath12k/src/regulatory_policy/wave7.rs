// SPDX-License-Identifier: GPL-2.0-only
//! Single-channel Wave7 board qualification, separate from WMI and regdb.
//!
//! The trusted package supplies the original factory key and either measured
//! bounds (v1) or an exact stock power-controller reference (v2). Parsing
//! checks scope and units. The packager must verify provenance and matching
//! firmware. The record never replaces the live country transaction.

use super::native::Evidence;
use crate::wmi_regulatory::{Country, Modulation};
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};

/// Exact length of either little-endian envelope.
pub const RECORD_BYTES: usize = 76;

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

/// One integrated IPQ5332 primary with an all-transmit envelope.
///
/// It applies to every rate, chain, antenna and beamforming state through the given
/// maximum PHY, including beacons, management and control frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    country: Country,
    channel: Channel,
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
            country,
            channel: Channel {
                band: Band::Ghz2,
                number: u16::from(bytes[6]),
            },
            maximum,
            power,
            conducted_mbm,
            eirp_mbm,
            source,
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

    /// Physical ceiling before firmware PHY capability intersection.
    #[must_use = "intersect with the actual boot radio"]
    pub fn channel(self) -> rf::RadioChannel {
        rf::RadioChannel {
            channel: self.channel,
            max_bw_khz: 20_000,
            ofdm_bw_khz: 20_000,
            he_bw_khz: if self.maximum == Modulation::He {
                20_000
            } else {
                0
            },
            eht_bw_khz: 0,
            restrictions: rf::Restrictions::NONE,
            features: rf::RadioFeatures::CCK,
            radar_regions: rf::DfsRegions::NONE,
        }
    }

    /// Independent board restriction covering precisely the occupied 20 MHz.
    #[must_use = "retain the board ceiling alongside firmware and regdb"]
    pub fn rule(self) -> rf::Rule {
        let center = 2_407_000 + u32::from(self.channel.number) * 5_000;
        rf::Rule {
            start_khz: center - 10_000,
            end_khz: center + 10_000,
            max_bw_khz: 20_000,
            auto_bw: false,
            classes: rf::Classes::one(rf::PowerClass::Legacy),
            restrictions: rf::Restrictions::NONE,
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
        (channel == self.channel && modulation <= self.maximum)
            .then_some(Evidence::AllTx(self.power))
    }
}
