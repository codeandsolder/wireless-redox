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
pub mod wave7;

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

    /// Selected normalized RF power category for this physical band.
    #[must_use = "retain the normalized physical RF power category"]
    pub const fn power_class(self, band: Band) -> Option<rf::PowerClass> {
        match self.set(band) {
            Some(set) => Some(rule_class(set)),
            None => None,
        }
    }

    /// Normalize the actual selected rule sets for the common RF owner.
    /// Keep the firmware's ordering, classes, restrictions, and raw power
    /// units. Only primaries in the matching published scan program can
    /// participate in the installed radio policy.
    pub fn rules(self, event: Event<'_>) -> impl Iterator<Item = rf::Rule> + '_ {
        [Band::Ghz2, Band::Ghz5, Band::Ghz6]
            .into_iter()
            .filter_map(move |band| self.set(band))
            .flat_map(move |set| normalized(event, set))
    }

    /// Resolve the original ordered firmware rules over the contiguous channel.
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
        let class = self.power_class(band)?;
        let at = |index| normalized_at(event, set, index);
        let mut flags = rf::Restrictions::NONE;
        let mut ceilings = rf::Limits::default();
        for edge in (start..end).step_by(20) {
            let (first, second) = rf::ordered_rules_at(
                at,
                edge.checked_add(10)?.checked_mul(1000)?,
                width_u32 * 1000,
                class,
            )?;
            for rule in [Some(first), second].into_iter().flatten() {
                flags = flags.union(rule.restrictions);
                ceilings = ceilings.intersection(rule.limits);
            }
        }
        if width == 20 && flags.intersects(rf::Restrictions::NO_20)
            || width > 20
                && flags.intersects(
                    rf::Restrictions::NO_HT40_PLUS.union(rf::Restrictions::NO_HT40_MINUS),
                )
            || width > 40 && flags.intersects(rf::Restrictions::NO_80)
            || width > 80 && flags.intersects(rf::Restrictions::NO_160)
        {
            return None;
        }
        let modulation = if flags.intersects(rf::Restrictions::NO_OFDM) {
            if band != Band::Ghz2 || width != 20 {
                return None;
            }
            Modulation::Cck
        } else if !flags.intersects(rf::Restrictions::NO_HE) {
            Modulation::He
        } else if band == Band::Ghz6 {
            return None;
        } else if band == Band::Ghz2 {
            Modulation::Ht
        } else {
            Modulation::Vht
        };
        if width == 320
            && (flags.intersects(rf::Restrictions::NO_EHT) || modulation != Modulation::He)
        {
            return None;
        }
        let radar = flags.intersects(rf::Restrictions::DFS);
        let indoor = flags.intersects(rf::Restrictions::INDOOR);
        Some(RawLimits {
            ceilings,
            access: match (
                flags.intersects(rf::Restrictions::NO_IR)
                    || (indoor && self.environment != Environment::Indoor),
                radar,
            ) {
                (false, false) => Access::Active,
                (false, true) => Access::Radar,
                (true, false) => Access::Passive,
                (true, true) => Access::PassiveRadar,
            },
            modulation,
            eht: !flags.intersects(rf::Restrictions::NO_EHT.union(rf::Restrictions::NO_HE))
                && modulation == Modulation::He,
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

const fn rule_class(set: RuleSet) -> rf::PowerClass {
    match set {
        RuleSet::Ghz2 | RuleSet::Ghz5 => rf::PowerClass::Legacy,
        RuleSet::Ap(power) | RuleSet::Client(power, _) => match power {
            PowerClass::Indoor => rf::PowerClass::Lpi,
            PowerClass::Standard => rf::PowerClass::Standard,
            PowerClass::VeryLow => rf::PowerClass::Vlp,
        },
    }
}

fn normalized(event: Event<'_>, set: RuleSet) -> impl Iterator<Item = rf::Rule> + '_ {
    let [min, max] = event.bandwidth(set);
    let phy = event.phy_bitmap();
    let etsi = event.dfs_region() == 2;
    event
        .rules(set)
        .filter(move |_| event.status() == 0)
        .flat_map(move |rule| {
            let base = project_rule(rule, set, min, max, phy);
            (0..3).filter_map(move |part| weather_segment(base, etsi, part))
        })
}

// Keep the no-allocation lookup's temporaries out of the rule-selection
// caller's kernel stack frame.
#[inline(never)]
fn normalized_at(event: Event<'_>, set: RuleSet, index: usize) -> Option<rf::Rule> {
    normalized(event, set).nth(index)
}

/// Use the original ath12k reg.c conversion: 5/6 GHz `AUTO_BW`,
/// set-wide width flags and ETSI weather radar CAC only in its actual
/// spectral interval. Unlike a blanket CAC or a union of classes, these
/// restrictions are applied to the original selected rules.
#[inline(never)]
fn project_rule(rule: Rule, set: RuleSet, min: u32, max: u32, phy: u32) -> rf::Rule {
    use rf::Restrictions as R;
    let ht40 = R::NO_HT40_PLUS.union(R::NO_HT40_MINUS);
    let mut restrictions = R::NONE;
    for (bit, flag) in [
        (NO_IR, R::NO_IR),
        (RADAR, R::DFS),
        (NO_HT40, ht40),
        (NO_OFDM, R::NO_OFDM),
        (NO_80, R::NO_80),
        (NO_160, R::NO_160),
        (INDOOR, R::INDOOR),
        (NO_20, R::NO_20),
    ] {
        if rule.flags & bit != 0 {
            restrictions = restrictions.union(flag);
        }
    }
    for (bit, flag) in [(NO_HE, R::NO_HE), (NO_EHT, R::NO_EHT)] {
        if phy & bit != 0 {
            restrictions = restrictions.union(flag);
        }
    }
    let cap = max.min(match set {
        RuleSet::Ghz2 => 40,
        RuleSet::Ghz5 => 160,
        _ => 320,
    });
    for (width, flag) in [
        (40, ht40),
        (80, R::NO_80),
        (160, R::NO_160),
        (320, R::NO_320),
    ] {
        if cap < width {
            restrictions = restrictions.union(flag);
        }
    }
    if min > 20 {
        restrictions = restrictions.union(R::NO_20);
    }
    let disabled = rule.flags & DISABLED != 0 || cap < 20 || min > cap;
    let start = u32::from(rule.start_mhz);
    let end = u32::from(rule.end_mhz);
    let bw = if disabled {
        0
    } else {
        u32::from(rule.max_bw_mhz)
            .min(cap)
            .min(if rule.flags & NO_HT40 != 0 { 20 } else { cap })
    };
    rf::Rule {
        start_khz: start * 1000,
        end_khz: end * 1000,
        max_bw_khz: bw.min(end - start) * 1000,
        auto_bw: !disabled && set != RuleSet::Ghz2,
        classes: rf::Classes::one(rule_class(set)),
        restrictions,
        limits: rf::Limits {
            eirp_mbm: Some(i32::from(rule.power) * 100),
            antenna_gain_mbi: Some(i32::from(rule.antenna_gain) * 100),
            psd_mbm_mhz: rule
                .psd_eirp
                .map(|word| i32::from(i8::from_le_bytes([word.to_le_bytes()[0]])) * 100),
            conducted_mbm: None,
        },
        cac_ms: 0,
        wmm: None,
    }
}

fn weather_segment(base: rf::Rule, etsi: bool, part: u8) -> Option<rf::Rule> {
    const LOW: u32 = 5_590_000;
    const HIGH: u32 = 5_650_000;
    if !etsi
        || !base.restrictions.intersects(rf::Restrictions::DFS)
        || base.end_khz <= LOW
        || base.start_khz >= HIGH
    {
        return (part == 0).then_some(base);
    }
    let (low, high, cac_ms) = match part {
        0 => (base.start_khz, base.end_khz.min(LOW), 0),
        1 => (base.start_khz.max(LOW), base.end_khz.min(HIGH), 600_000),
        _ => (base.start_khz.max(HIGH), base.end_khz, 0),
    };
    (low < high).then(|| rf::Rule {
        start_khz: low,
        end_khz: high,
        max_bw_khz: base.max_bw_khz.min(high - low),
        cac_ms,
        ..base
    })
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
