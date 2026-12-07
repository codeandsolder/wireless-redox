// SPDX-License-Identifier: GPL-2.0-only
//! Translate an already authorized Linux monitor channel into the selected
//! PHY's WMI start parameters. The hardware range is not RF authorization.

use core::num::NonZeroU8;
use wireless_ieee80211::channel::{Band, Channel};

use crate::{
    monitor_control::Tuning,
    radio_profile::BandProfile,
    regulatory_policy::Limits,
    wmi_init::Radio,
    wmi_regulatory::Modulation,
    wmi_vdev::{Channel as WmiChannel, StartProfile},
};

/// Contiguous channel geometry and regulatory limits supplied by cfg80211.
/// Power is in dBm/dBi, matching the original monitor START caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    /// Primary 20 MHz channel, with explicit band.
    pub primary: Channel,
    /// Full channel center in MHz.
    pub center_mhz: u32,
    /// Contiguous bandwidth in MHz.
    pub width_mhz: u16,
    /// Minimum maximum power across occupied channels.
    pub max_power: i32,
    /// Minimum regulatory power limit across occupied channels.
    pub max_reg_power: i32,
    /// Minimum antenna gain limit across occupied channels.
    pub max_antenna_gain: i32,
    /// Any occupied channel is passive-only.
    pub passive: bool,
    /// Any occupied channel requires radar detection.
    pub radar: bool,
}

/// Unsupported or unrepresentable authorized request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unsupported band, bandwidth or channel geometry.
    Geometry,
    /// An occupied channel is outside the physical firmware band.
    HardwareRange,
    /// Firmware chain mask cannot supply a valid stream count.
    Chains,
    /// No PHY mode satisfies both host and firmware restrictions.
    Modulation,
    /// Power cannot be represented in the WMI wire field.
    Power,
}

impl Request {
    /// Intersect the actual firmware limits and negotiated PHY capabilities
    /// with the already validated Linux chandef. Do not select EHT on a
    /// PHY, channel or domain that only permits a preceding generation.
    /// # Errors
    /// A width, mode, geometry or power field cannot be represented.
    pub fn qualified_tuning(
        mut self,
        radio: Radio,
        profile: &BandProfile,
        limits: Limits,
        modulation: Modulation,
        eht: bool,
    ) -> Result<Tuning, Error> {
        if profile.band() != self.primary.band || !profile.supports_width(self.width_mhz) {
            return Err(Error::Geometry);
        }
        self.max_power = self
            .max_power
            .min(i32::from(limits.power_half_dbm).div_euclid(2));
        self.max_reg_power = self
            .max_reg_power
            .min(i32::from(limits.power_half_dbm).div_euclid(2));
        self.max_antenna_gain = self
            .max_antenna_gain
            .min(i32::from(limits.antenna_half_dbi / 2));
        self.passive |= limits.access.passive();
        self.radar |= limits.access.radar();
        let mode = phy_mode(
            profile,
            self.width_mhz,
            modulation.min(limits.modulation),
            eht && limits.eht,
        )
        .ok_or(Error::Modulation)?;
        let mut tuning = self.tuning(radio)?;
        tuning.profile.channel.mode = mode;
        Ok(tuning)
    }

    /// Build the original monitor START profile. cfg80211 must already have
    /// validated the complete chandef against current regulatory rules and
    /// advertised width capabilities; never treat this as authorization.
    ///
    /// # Errors
    /// Unsupported geometry, hardware range, chain count or power.
    pub fn tuning(self, radio: Radio) -> Result<Tuning, Error> {
        let limits = radio.band(self.primary.band).ok_or(Error::HardwareRange)?;
        let mode = match (self.primary.band, self.width_mhz) {
            (Band::Ghz2, 20) => 31,
            (Band::Ghz2, 40) => 32,
            (Band::Ghz5 | Band::Ghz6, 20) => 24,
            (Band::Ghz5 | Band::Ghz6, 40) => 25,
            (Band::Ghz5 | Band::Ghz6, 80) => 26,
            (Band::Ghz5 | Band::Ghz6, 160) => 28,
            (Band::Ghz6, 320) => 30,
            _ => return Err(Error::Geometry),
        };
        let primary = self.primary.frequency_khz().ok_or(Error::Geometry)? / 1000;
        let half = u32::from(self.width_mhz) / 2;
        let edge = half - 10;
        let first = self.center_mhz.checked_sub(edge).ok_or(Error::Geometry)?;
        let last = self.center_mhz.checked_add(edge).ok_or(Error::Geometry)?;
        if primary < first || primary > last || !(primary - first).is_multiple_of(20) {
            return Err(Error::Geometry);
        }
        if !limits.contains(first) || !limits.contains(last) {
            return Err(Error::HardwareRange);
        }
        let streams = limits.streams().ok_or(Error::Chains)?;
        let nss = NonZeroU8::new(streams.tx).ok_or(Error::Chains)?;
        // The channel record stores signed 8-bit power and unsigned gain.
        // Preserve the signed representation rather than truncating.
        let power = |value| {
            i8::try_from(value)
                .map(|p| p.to_le_bytes()[0])
                .map_err(|_| Error::Power)
        };
        Ok(Tuning {
            profile: StartProfile {
                channel: WmiChannel {
                    primary_mhz: primary,
                    center_mhz: self.center_mhz,
                    mode,
                    flags: (u32::from(self.passive) << 7) | (u32::from(self.radar) << 10),
                    max_power: power(self.max_power.min(self.max_reg_power))?,
                    max_reg_power: power(self.max_reg_power)?,
                    max_antenna_gain: u8::try_from(self.max_antenna_gain)
                        .map_err(|_| Error::Power)?,
                },
                streams,
                he_ops: 0,
                cac_duration_ms: 0,
                regdomain: 0,
                punct_bitmap: u32::MAX,
            },
            nss,
        })
    }
}

/// Select the greatest permitted PHY generation with the requested width.
fn phy_mode(profile: &BandProfile, width: u16, modulation: Modulation, eht: bool) -> Option<u8> {
    let band = profile.band();
    let low = band == Band::Ghz2;
    if modulation == Modulation::He {
        if eht && profile.eht.is_some() {
            match (low, width) {
                (true, 20) => return Some(31),
                (true, 40) if profile.he.is_some_and(|he| he.phy[0] & 2 != 0) => return Some(32),
                (false, 20) => return Some(24),
                (false, 40) if profile.he.is_some_and(|he| he.phy[0] & 4 != 0) => return Some(25),
                (false, 80) if profile.he.is_some_and(|he| he.phy[0] & 4 != 0) => return Some(26),
                (false, 160) if profile.he.is_some_and(|he| he.phy[0] & 8 != 0) => return Some(28),
                (false, 320) if profile.eht.is_some_and(|eht| eht.phy[0] & 2 != 0) => {
                    return Some(30);
                }
                _ => {}
            }
        }
        if let Some(he) = profile.he {
            match (low, width) {
                (true, 20) => return Some(21),
                (true, 40) if he.phy[0] & 2 != 0 => return Some(22),
                (false, 20) => return Some(16),
                (false, 40) if he.phy[0] & 4 != 0 => return Some(17),
                (false, 80) if he.phy[0] & 4 != 0 => return Some(18),
                (false, 160) if he.phy[0] & 8 != 0 => return Some(20),
                _ => {}
            }
        }
    }
    if band == Band::Ghz6 {
        return None;
    }
    if modulation >= Modulation::Vht
        && let Some(vht) = profile.vht
    {
        match width {
            20 => return Some(8),
            40 => return Some(9),
            80 => return Some(10),
            160 if vht.cap & 0xc == 4 => return Some(15),
            _ => {}
        }
    }
    if modulation >= Modulation::Ht
        && let Some(ht) = profile.ht
    {
        match (low, width) {
            (false, 20) => return Some(4),
            (true, 20) => return Some(5),
            (false, 40) if ht.cap & 2 != 0 => return Some(6),
            (true, 40) if ht.cap & 2 != 0 => return Some(7),
            _ => {}
        }
    }
    match (low, width, modulation) {
        (true, 20, Modulation::Cck) => Some(2),
        (true, 20, _) => Some(1),
        (false, 20, Modulation::Cck) => None,
        (false, 20, _) => Some(0),
        _ => None,
    }
}
