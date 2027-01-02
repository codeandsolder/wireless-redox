// SPDX-License-Identifier: GPL-2.0-only
//! Stock firmware power control at 2412 MHz for a single installed MT7925.
//!
//! The connected HE20 station's `TXPOWER_ALL_RATE_POWER_INFO` response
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

pub(super) const START: u32 = 2_402_000;
pub(super) const END: u32 = 2_422_000;
pub(crate) const PRIMARY: Channel = Channel {
    band: Band::Ghz2,
    number: 1,
};
pub(crate) const CEILING: i8 = 26;

// Do not extend the reference to unobserved RU sizes or wider channels.
// The firmware's own CLC, SAR and rate backoffs still apply.
pub(crate) static RATES: Rates = {
    let mut rates = Rates::uniform(-127);
    rates.cck = [22; 4];
    rates.ofdm = [26; 8];
    rates.mcs[0] = [26; 10];
    rates.he[0] = [13; 12];
    rates.he[1] = [19; 12];
    rates.he[2] = [25; 12];
    rates.he[3] = [26; 12];
    rates
};

/// Privately provisioned reference for one radio's permanent address.
/// Only the complete stock record can select this profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference([u8; 6]);

impl Reference {
    pub(super) fn parse(line: &str, powers: &str) -> Result<Self, Error> {
        let address = line
            .strip_prefix("2412 HE20 3 3 ")
            .ok_or(Error::Installation)?;
        // Minimum across each supported row, in CCK, OFDM, HT20, VHT20,
        // HE26, HE52, HE106, HE242 order. Reject a different calibration.
        if powers != "22 26 26 26 13 19 25 26" {
            return Err(Error::Installation);
        }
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
        Ok(Self(mac))
    }

    pub(super) fn matches(self, caps: Capabilities) -> bool {
        caps.mac == Some(self.0) && caps.phy.antenna_mask() == 3 && caps.phy.supports_he()
    }
}

pub(crate) fn matches_band(band: BandProfile) -> bool {
    band.band() == Band::Ghz2
        && band.width() == Width::Mhz20
        && band.modes().contains(Mode::He)
        && !band.modes().contains(Mode::Eht)
}

pub(super) fn power(definition: rf::ChannelDef) -> Option<rf::PowerEvidence> {
    (definition.primary() == PRIMARY
        && matches!(definition.width(), rf::Width::Mhz20 | rf::Width::Legacy20))
    .then_some(rf::PowerEvidence::Calibrated {
        // The intersection of the PL kernel and self-managed firmware
        // rules. The 6 dBi field is the firmware's regulatory setting.
        reference_mbm: 2000,
        antenna_setting_mbi: 600,
    })
}
