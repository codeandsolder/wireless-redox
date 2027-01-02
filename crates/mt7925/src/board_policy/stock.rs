// SPDX-License-Identifier: GPL-2.0-only
//! Stock firmware power control on one HE primary for a single installed MT7925.
//!
//! The connected HE station's `TXPOWER_ALL_RATE_POWER_INFO` response
//! supplies the additional SKU caps in signed half-dBm.
//! These are firmware settings, never physical antenna measurements.

use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};

use crate::{
    capability::Capabilities,
    power::Rates,
    profile::{BandProfile, Mode, Width},
};

use super::Error;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Calibration {
    primary: Channel,
    pub(super) width: Width,
    pub(crate) reg_power_dbm: i32,
    pub(crate) ceiling: i8,
    pub(crate) rates: Rates,
}

// Do not extend a reference to unobserved RU sizes or wider channels.
// The firmware's own CLC, SAR and rate backoffs still apply.
static CHANNEL_1: Calibration = Calibration {
    primary: Channel {
        band: Band::Ghz2,
        number: 1,
    },
    width: Width::Mhz20,
    reg_power_dbm: 20,
    ceiling: 26,
    rates: {
        let mut rates = Rates::uniform(-127);
        rates.cck = [22; 4];
        rates.ofdm = [26; 8];
        rates.mcs[0] = [26; 10];
        rates.he[0] = [13; 12];
        rates.he[1] = [19; 12];
        rates.he[2] = [25; 12];
        rates.he[3] = [26; 12];
        rates
    },
};

// Channel 36, two chains, HE20. The legacy OFDM row and all three
// partial-bandwidth HE rows differ from the 2.4 GHz table. CCK is
// reported by the stock diagnostic but is not encoded for this band.
static CHANNEL_36: Calibration = Calibration {
    primary: Channel {
        band: Band::Ghz5,
        number: 36,
    },
    width: Width::Mhz20,
    reg_power_dbm: 22,
    ceiling: 26,
    rates: {
        let mut rates = Rates::uniform(-127);
        rates.ofdm = [25; 8];
        rates.mcs[0] = [26; 10];
        rates.he[0] = [9; 12];
        rates.he[1] = [15; 12];
        rates.he[2] = [21; 12];
        rates.he[3] = [26; 12];
        rates
    },
};

// The 80 MHz measurement includes the same narrow rows as HE20. Its
// HT40, VHT40, VHT80, HE484 and HE996 maxima are all 14 dBm. Never
// extrapolate a narrow record to the wider entries.
static CHANNEL_36_WIDE: Calibration = Calibration {
    primary: CHANNEL_36.primary,
    width: Width::Mhz80,
    reg_power_dbm: CHANNEL_36.reg_power_dbm,
    ceiling: 28,
    rates: {
        let mut rates = CHANNEL_36.rates;
        rates.mcs[1] = [28; 10];
        rates.mcs[2] = [28; 10];
        rates.he[4] = [28; 12];
        rates.he[5] = [28; 12];
        rates
    },
};

/// Privately provisioned reference for one radio's permanent address.
/// Only the complete stock record can select this profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference {
    address: [u8; 6],
    pub(crate) calibration: &'static Calibration,
}

impl Reference {
    pub(super) fn parse(line: &str, powers: &str) -> Result<Self, Error> {
        let (profile, address) = line.split_once(" 3 3 ").ok_or(Error::Installation)?;
        // Minimum across each supported row, in CCK, OFDM, HT20, VHT20,
        // HE26, HE52, HE106, HE242 order. Reject a different calibration.
        let calibration = match (profile, powers) {
            ("2412 HE20", "22 26 26 26 13 19 25 26") => &CHANNEL_1,
            ("5180 HE20", "37 25 26 26 9 15 21 26") => &CHANNEL_36,
            ("5180 HE80", "37 25 26 26 9 15 21 26 28 28 28 28 28") => &CHANNEL_36_WIDE,
            _ => return Err(Error::Installation),
        };
        let mut mac = [0; 6];
        let mut fields = address.split(':');
        for byte in &mut mac {
            let field = fields
                .next()
                .filter(|v| v.len() == 2 && v.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or(Error::Installation)?;
            *byte = u8::from_str_radix(field, 16).map_err(|_| Error::Installation)?;
        }
        if fields.next().is_some() || mac[0] & 1 != 0 || mac == [0; 6] {
            return Err(Error::Installation);
        }
        Ok(Self {
            address: mac,
            calibration,
        })
    }

    /// The sole primary on which this installation can act as a client.
    #[must_use = "use the channel of the matched power table"]
    pub const fn primary(self) -> Channel {
        self.calibration.primary
    }

    pub(super) fn span(self) -> Option<(u32, u32, i8)> {
        // In both measured geometries the primary is the lowest component.
        let start = self.primary().frequency_khz()?.checked_sub(10_000)?;
        let end = start.checked_add(self.calibration.width.mhz() * 1000)?;
        Some((start, end, self.calibration.ceiling))
    }

    pub(crate) fn component(self, channel: Channel) -> bool {
        let (Some((start, end, _)), Some(freq)) = (self.span(), channel.frequency_khz()) else {
            return false;
        };
        channel.band == self.primary().band
            && (start + 10_000..end).contains(&freq)
            && (freq - start - 10_000).is_multiple_of(20_000)
    }

    pub(super) fn matches(self, caps: Capabilities) -> bool {
        caps.mac == Some(self.address) && caps.phy.antenna_mask() == 3 && caps.phy.supports_he()
    }

    pub(crate) fn matches_band(self, band: BandProfile) -> bool {
        band.band() == self.primary().band
            && band.width() == self.calibration.width
            && band.he_width() == self.calibration.width
            && band.modes().contains(Mode::He)
            && !band.modes().contains(Mode::Eht)
    }

    pub(super) fn power(self, definition: rf::ChannelDef) -> Option<rf::PowerEvidence> {
        let (start, end, _) = self.span()?;
        let (occupied, second) = definition.segments();
        if definition.primary() != self.primary()
            || definition.punctured() != 0
            || second.is_some()
            || occupied.low != start
            || occupied.high > end
        {
            return None;
        }
        Some(rf::PowerEvidence::Calibrated {
            // The intersection of the PL kernel and self-managed firmware
            // rules. The 6 dBi field is the firmware's regulatory setting.
            reference_mbm: self.calibration.reg_power_dbm * 100,
            antenna_setting_mbi: 600,
        })
    }
}
