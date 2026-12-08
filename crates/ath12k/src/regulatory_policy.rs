// SPDX-License-Identifier: GPL-2.0-only
//! Firmware rule intersection, independent of Linux or board ownership.
//!
//! The original ath12k installs `AUTO_BW` for 5/6 GHz rules and applies
//! group bandwidth restrictions; each occupied 20 MHz subchannel must
//! still fit a rule. The 2.4 GHz rules do not use `AUTO_BW`.

use crate::wmi_regulatory::{
    ClientClass, Event, Modulation, PowerClass, Rule, RuleSet, ScanChannel,
};
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::Band;

pub mod native;

const DISABLED: u16 = 1;
const NO_IR: u16 = 1 << 1;
const RADAR: u16 = 1 << 3;
const NO_HT40: u16 = 1 << 4;
const NO_OFDM: u16 = 1 << 6;
const NO_80: u16 = 1 << 7;
const NO_160: u16 = 1 << 8;
const INDOOR: u16 = 1 << 9;
const NO_20: u16 = 1 << 11;
const NO_HE: u32 = 1 << 5;
const NO_EHT: u32 = 1 << 6;

/// Explicit 6 GHz rule family, never a union of unrelated power classes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SixGhz {
    /// No 6 GHz operation.
    Disabled,
    /// AP/monitor power class.
    Ap(PowerClass),
    /// Client operation under the selected AP and client class.
    Client(PowerClass, ClientClass),
}

/// Host environment evidence, separate from the firmware domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Environment {
    /// No assertion of indoor operation.
    Unknown,
    /// Explicit indoor authorization.
    Indoor,
    /// Explicit outdoor operation.
    Outdoor,
}

/// Role and environment used to project the original firmware rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Explicit 6 GHz rule selection.
    pub six_ghz: SixGhz,
    /// Qualified host environment.
    pub environment: Environment,
}

impl Policy {
    /// Original unspecified/monitor AP rule selection.
    pub const MONITOR: Self = Self {
        six_ghz: SixGhz::Ap(PowerClass::Indoor),
        environment: Environment::Unknown,
    };

    const fn set(self, band: Band) -> Option<RuleSet> {
        match band {
            Band::Ghz2 => Some(RuleSet::Ghz2),
            Band::Ghz5 => Some(RuleSet::Ghz5),
            Band::Ghz6 => match self.six_ghz {
                SixGhz::Disabled => None,
                SixGhz::Ap(power) => Some(RuleSet::Ap(power)),
                SixGhz::Client(power, client) => Some(RuleSet::Client(power, client)),
            },
            _ => None,
        }
    }

    /// Intersect every applicable frequency rule over the contiguous channel.
    /// No coverage or prohibited width means no authorization.
    #[must_use = "intersect firmware limits with the original host and board request"]
    pub fn limits(self, event: Event<'_>, band: Band, center: u32, width: u16) -> Option<Limits> {
        let psd_increment = match width {
            20 => 1300,
            40 => 1600,
            80 => 1900,
            160 => 2200,
            320 => 2500,
            _ => return None,
        };
        let raw = self.resolve(event, band, center, width)?;
        Some(Limits {
            power_half_dbm: i16::try_from(
                raw.ceilings
                    .eirp_ceiling(psd_increment)
                    .ok()?
                    .div_euclid(50),
            )
            .ok()?,
            antenna_half_dbi: u16::try_from(raw.ceilings.antenna_gain_mbi?.div_euclid(50)).ok()?,
            access: raw.access,
            modulation: raw.modulation,
            eht: raw.eht,
        })
    }

    /// Keep the original raw power constraints separate from their
    /// legacy nominal-bandwidth projection. Native scan candidates use
    /// actual waveform gain/spreading instead of nominal PSD credit.
    fn resolve(self, event: Event<'_>, band: Band, center: u32, width: u16) -> Option<RawLimits> {
        let set = self.set(band)?;
        let [min, max] = event.bandwidth(set);
        let width_u32 = u32::from(width);
        if !matches!(width, 20 | 40 | 80 | 160 | 320) {
            return None;
        }
        if event.status() != 0
            || width_u32 < min
            || width_u32 > max
            || (band == Band::Ghz2 && width > 40)
            || (band == Band::Ghz5 && width > 160)
        {
            return None;
        }
        let start = center.checked_sub(width_u32 / 2)?;
        let end = center.checked_add(width_u32 / 2)?;
        if band == Band::Ghz2 {
            if !event
                .rules(set)
                .any(|rule| covers(rule, start, end) && rule.max_bw_mhz >= width)
            {
                return None;
            }
        } else {
            // AUTO_BW permits adjacent 20 MHz channels to share a wider
            // allocation, not an individual 20 MHz channel spanning a gap.
            for edge in (start..end).step_by(20) {
                if !event.rules(set).any(|rule| covers(rule, edge, edge + 20)) {
                    return None;
                }
            }
        }
        let mut flags = 0;
        let mut ceilings = rf::Limits::default();
        for rule in event
            .rules(set)
            .filter(|rule| u32::from(rule.start_mhz) < end && u32::from(rule.end_mhz) > start)
        {
            flags |= rule.flags;
            ceilings = ceilings.intersection(rf::Limits {
                eirp_mbm: Some(i32::from(rule.power) * 100),
                antenna_gain_mbi: Some(i32::from(rule.antenna_gain) * 100),
                psd_mbm_mhz: rule
                    .psd_eirp
                    .map(|word| i32::from(i8::from_le_bytes([word.to_le_bytes()[0]])) * 100),
                conducted_mbm: None,
            });
        }
        if flags & (DISABLED | NO_20) != 0
            || width > 20 && flags & NO_HT40 != 0
            || width > 40 && flags & NO_80 != 0
            || width > 80 && flags & NO_160 != 0
            || self.environment == Environment::Outdoor && flags & INDOOR != 0
        {
            return None;
        }
        let modulation = if flags & NO_OFDM != 0 {
            if band != Band::Ghz2 || width != 20 {
                return None;
            }
            Modulation::Cck
        } else if event.phy_bitmap() & NO_HE == 0 {
            Modulation::He
        } else if band == Band::Ghz6 {
            return None;
        } else if band == Band::Ghz2 {
            Modulation::Ht
        } else {
            Modulation::Vht
        };
        if width == 320 && (event.phy_bitmap() & NO_EHT != 0 || modulation != Modulation::He) {
            return None;
        }
        let radar = flags & RADAR != 0;
        let indoor = flags & INDOOR != 0;
        Some(RawLimits {
            ceilings,
            access: match (
                flags & NO_IR != 0 || (indoor && self.environment != Environment::Indoor),
                radar,
            ) {
                (false, false) => Access::Active,
                (false, true) => Access::Radar,
                (true, false) => Access::Passive,
                (true, true) => Access::PassiveRadar,
            },
            modulation,
            eht: event.phy_bitmap() & (NO_EHT | NO_HE) == 0 && modulation == Modulation::He,
        })
    }

    /// Clamp a host/board-qualified 20 MHz scan channel to firmware policy.
    #[must_use = "omit channels without a common firmware/host authorization"]
    pub fn restrict_scan(self, event: Event<'_>, mut channel: ScanChannel) -> Option<ScanChannel> {
        let center = channel.channel.frequency_khz()? / 1000;
        let limits = self.limits(event, channel.channel.band, center, 20)?;
        let power = i8::try_from(limits.power_half_dbm.min(i16::from(i8::MAX))).ok()?;
        channel.reg_power = channel.reg_power.min(power);
        channel.max_power = channel.max_power.min(channel.reg_power);
        channel.antenna_gain = channel
            .antenna_gain
            .min(u8::try_from(limits.antenna_half_dbi.min(u16::from(u8::MAX))).ok()?);
        channel.passive |= limits.access.passive();
        channel.radar |= limits.access.radar();
        channel.modulation = channel.modulation.min(limits.modulation);
        if channel.channel.band == Band::Ghz6 && channel.modulation != Modulation::He {
            return None;
        }
        Some(channel)
    }
}

struct RawLimits {
    ceilings: rf::Limits,
    access: Access,
    modulation: Modulation,
    eht: bool,
}

fn covers(rule: Rule, start: u32, end: u32) -> bool {
    u32::from(rule.start_mhz) <= start && u32::from(rule.end_mhz) >= end
}

/// Independent initiating-radiation and radar restrictions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    /// No radar or passive restriction.
    Active,
    /// Radar monitoring required; initiating radiation may be authorized after CAC.
    Radar,
    /// Initiating radiation prohibited.
    Passive,
    /// Both initiating radiation prohibited and radar monitoring required.
    PassiveRadar,
}

impl Access {
    /// Whether active scanning is prohibited.
    #[must_use = "do not initiate a scan on restricted spectrum"]
    pub const fn passive(self) -> bool {
        !matches!(self, Self::Active)
    }

    /// Whether radar monitoring is required.
    #[must_use = "retain radar restrictions for RF admission"]
    pub const fn radar(self) -> bool {
        matches!(self, Self::Radar | Self::PassiveRadar)
    }

    /// Whether initiation is prohibited even after radar qualification.
    #[must_use = "reject AP initiation independently of CAC"]
    pub const fn initiation_forbidden(self) -> bool {
        matches!(self, Self::Passive | Self::PassiveRadar)
    }
}

/// Most restrictive applicable firmware limits over the whole occupied band.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum EIRP including PSD, in half-dBm units.
    pub power_half_dbm: i16,
    /// Maximum antenna gain in half-dBi units.
    pub antenna_half_dbi: u16,
    /// Exact RF access restrictions.
    pub access: Access,
    /// Highest permitted modulation.
    pub modulation: Modulation,
    /// EHT permitted by the original firmware PHY restriction.
    pub eht: bool,
}
