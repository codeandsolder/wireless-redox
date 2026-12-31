// SPDX-License-Identifier: GPL-2.0-only
// Regulatory intersection and WMM semantics derived from backports 7.2
// net/wireless/reg.c (ISC):
// Copyright 2002-2005, Instant802 Networks, Inc.
// Copyright 2005-2006, Devicescape Software, Inc.
// Copyright 2007 Johannes Berg <johannes@sipsolutions.net>
// Copyright 2008-2011 Luis R. Rodriguez <mcgrof@qca.qualcomm.com>
// Copyright 2013-2014 Intel Mobile Communications GmbH
// Copyright 2017 Intel Deutschland GmbH
// Copyright (C) 2018 - 2026 Intel Corporation
//
// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
// ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
// ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
// OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
//! Independent regulatory sources and waveform/power admission.

use wireless_ieee80211::channel::{Band, Channel};

use super::geometry::{ChannelDef, Error, Subchannel, Width, valid_primary};
use super::owner::NetworkGrant;

mod advertisement;

/// 6 GHz power categories are distinct authorities, never interchangeable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerClass {
    /// Conventional 2.4/5 GHz operation.
    Legacy,
    /// Low-power indoor.
    Lpi,
    /// Very-low-power.
    Vlp,
    /// Standard power requiring an applicable AFC grant for initiation.
    Standard,
}

/// Qualified physical installation environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Environment {
    /// Unknown; not sufficient for indoor-only rules.
    Unknown,
    /// Confirmed indoor.
    Indoor,
    /// Confirmed outdoor.
    Outdoor,
}

/// PHY class used for RF admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phy {
    /// DSSS/CCK.
    Cck,
    /// OFDM, HT or VHT.
    Ofdm,
    /// HE.
    He,
    /// EHT.
    Eht,
}

/// Composable rule restrictions (normalized by the source adapter).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Restrictions(u16);

impl Restrictions {
    /// No additional restrictions.
    pub const NONE: Self = Self(0);
    /// No initiating radiation.
    pub const NO_IR: Self = Self(1);
    /// DFS/radar detection required.
    pub const DFS: Self = Self(1 << 1);
    /// Indoor operation only.
    pub const INDOOR: Self = Self(1 << 2);
    /// No OFDM.
    pub const NO_OFDM: Self = Self(1 << 3);
    /// No HE.
    pub const NO_HE: Self = Self(1 << 4);
    /// No EHT.
    pub const NO_EHT: Self = Self(1 << 5);
    /// No upper HT40 extension.
    pub const NO_HT40_PLUS: Self = Self(1 << 6);
    /// No lower HT40 extension.
    pub const NO_HT40_MINUS: Self = Self(1 << 7);
    /// No 80 MHz.
    pub const NO_80: Self = Self(1 << 8);
    /// No 160 MHz.
    pub const NO_160: Self = Self(1 << 9);
    /// No 320 MHz.
    pub const NO_320: Self = Self(1 << 10);
    /// No 20 MHz.
    pub const NO_20: Self = Self(1 << 11);
    /// No client TX (including class-specific restrictions).
    pub const NO_CLIENT: Self = Self(1 << 12);
    /// No outdoor operation; same physical constraint as indoor-only.
    pub const NO_OUTDOOR: Self = Self::INDOOR;
    /// No indoor operation.
    pub const NO_INDOOR: Self = Self(1 << 13);

    /// Union of independent constraints.
    #[must_use = "use the combined capability or restriction mask"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether any of the selected restrictions apply.
    #[must_use = "enforce the returned restriction test"]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    fn width_allowed(self, def: ChannelDef, sub: Subchannel) -> bool {
        let prohibited = match def.width() {
            Width::Legacy20 | Width::Mhz20 => Self::NO_20,
            Width::Mhz40 if sub.primary && def.primary().band != Band::Ghz6 => {
                if def.center_khz() > sub.center_khz {
                    Self::NO_HT40_PLUS
                } else {
                    Self::NO_HT40_MINUS
                }
            }
            Width::Mhz40 => Self::NONE,
            Width::Mhz80 | Width::Mhz80P80 => Self::NO_80,
            Width::Mhz160 => Self::NO_160,
            Width::Mhz320 => Self::NO_320,
        };
        !self.intersects(prohibited)
    }

    const fn phy_allowed(self, phy: Phy) -> bool {
        match phy {
            Phy::Cck => true,
            Phy::Ofdm => !self.intersects(Self::NO_OFDM),
            Phy::He => !self.intersects(Self::NO_OFDM.union(Self::NO_HE)),
            Phy::Eht => !self.intersects(Self::NO_OFDM.union(Self::NO_HE).union(Self::NO_EHT)),
        }
    }
}

/// A class-specific permission mask. Passive reception uses the same class
/// selection as transmission; the caller may explicitly choose any
/// applicable class when listening.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Classes(u8);

impl Classes {
    /// All classes (e.g. class-independent physical board ceiling).
    pub const ALL: Self = Self(0xf);

    /// A single class.
    #[must_use = "use the qualified single-category mask"]
    pub const fn one(class: PowerClass) -> Self {
        Self(1 << class as u8)
    }

    /// Union of permitted classes.
    #[must_use = "use the combined capability or restriction mask"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether a class is permitted.
    #[must_use = "check the required capability before admission"]
    pub const fn contains(self, class: PowerClass) -> bool {
        self.0 & Self::one(class).0 != 0
    }
}

/// Independent EIRP, PSD, antenna gain and conducted-power ceilings.
/// None is absence of that particular constraint, not a power grant.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Limits {
    /// Maximum total EIRP, mBm.
    pub eirp_mbm: Option<i32>,
    /// Maximum EIRP density, mBm/MHz.
    pub psd_mbm_mhz: Option<i32>,
    /// Maximum individual antenna gain, mBi.
    pub antenna_gain_mbi: Option<i32>,
    /// Maximum programmed conducted power, mBm.
    pub conducted_mbm: Option<i32>,
}

fn min_option<T: Ord>(left: Option<T>, right: Option<T>) -> Option<T> {
    match (left, right) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

impl Limits {
    /// Tightest independent ceilings; never widen either input.
    #[must_use = "use the returned tighter common authority"]
    pub fn intersection(self, other: Self) -> Self {
        Self {
            eirp_mbm: min_option(self.eirp_mbm, other.eirp_mbm),
            psd_mbm_mhz: min_option(self.psd_mbm_mhz, other.psd_mbm_mhz),
            antenna_gain_mbi: min_option(self.antenna_gain_mbi, other.antenna_gain_mbi),
            conducted_mbm: min_option(self.conducted_mbm, other.conducted_mbm),
        }
    }

    /// Compute the EIRP ceiling for the actual qualified waveform.
    /// PSD spreading credit is evidence, not the nominal channel width.
    /// This is a calculation only, never an RF grant.
    ///
    /// # Errors
    /// Missing EIRP/PSD authority, negative spreading, or overflow.
    pub fn eirp_ceiling(self, spreading: i32) -> Result<i32, Error> {
        if spreading < 0 {
            return Err(Error::Evidence);
        }
        let density = self
            .psd_mbm_mhz
            .map(|psd| psd.checked_add(spreading).ok_or(Error::Policy))
            .transpose()?;
        min_option(self.eirp_mbm, density).ok_or(Error::Evidence)
    }

    /// Convert the qualified power ceilings to the programmed setting.
    /// This alone does not authorize radiation.
    ///
    /// # Errors
    /// Missing board limit, incompatible antenna evidence or power overflow.
    pub fn conducted(self, power: PowerEvidence) -> Result<i32, Error> {
        let conducted = self.conducted_mbm.ok_or(Error::Evidence)?;
        match power {
            PowerEvidence::Measured {
                antenna_gain,
                eirp_gain,
                spectral_spreading,
            } => {
                if self.antenna_gain_mbi.is_some_and(|max| antenna_gain > max) {
                    return Err(Error::Evidence);
                }
                let eirp = self.eirp_ceiling(spectral_spreading)?;
                Ok(conducted.min(eirp.checked_sub(eirp_gain).ok_or(Error::Policy)?))
            }
            PowerEvidence::Calibrated {
                reference_mbm,
                antenna_setting_mbi,
            } => {
                // A reference program is usable only under its original
                // limits. It supplies no conversion to a different EIRP,
                // antenna or PSD regime, even one that looks stricter.
                if self.eirp_mbm != Some(reference_mbm)
                    || self.antenna_gain_mbi != Some(antenna_setting_mbi)
                    || self.psd_mbm_mhz.is_some()
                    || conducted > reference_mbm
                {
                    return Err(Error::Evidence);
                }
                Ok(conducted)
            }
        }
    }
}

/// Board-qualified power control for the exact waveform and geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerEvidence {
    /// Use actual antenna, array and spectral bounds.
    Measured {
        /// Upper bound of gain from programmed power to EIRP, mBi.
        eirp_gain: i32,
        /// Upper bound of individual antenna gain, mBi.
        antenna_gain: i32,
        /// Minimum spreading relative to the strongest 1 MHz bin, in
        /// hundredths of a dB. Zero gives no credit.
        spectral_spreading: i32,
    },
    /// Reuse an existing calibrated firmware power controller. The
    /// provider must bind the same board, calibration, firmware, country,
    /// channel, waveform and chain configuration to the reference.
    Calibrated {
        /// Original regulatory and controller ceiling in mBm.
        reference_mbm: i32,
        /// Exact firmware antenna setting in mBi. A zero value here
        /// gives no information about the physical antenna gain.
        antenna_setting_mbi: i32,
    },
}

impl PowerEvidence {
    /// PSD conversion credit of the supplied evidence.
    #[must_use = "do not infer credit from the channel width"]
    pub const fn spreading(self) -> i32 {
        match self {
            Self::Measured {
                spectral_spreading, ..
            } => spectral_spreading,
            Self::Calibrated { .. } => 0,
        }
    }

    /// Antenna field for the firmware command after admission.
    #[must_use = "retain the qualified antenna setting"]
    pub fn antenna_setting(self, limits: Limits) -> i32 {
        match self {
            Self::Measured { antenna_gain, .. } => limits.antenna_gain_mbi.unwrap_or(antenna_gain),
            Self::Calibrated {
                antenna_setting_mbi,
                ..
            } => antenna_setting_mbi,
        }
    }
}

/// EDCA ceiling for one access category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Edca {
    /// Minimum contention window.
    pub cw_min: u16,
    /// Maximum contention window.
    pub cw_max: u16,
    /// Maximum burst time in units of 32 microseconds; zero disables bursting.
    pub cot: u16,
    /// Minimum arbitration interframe spacing number.
    pub aifsn: u8,
}

impl Edca {
    const fn valid(self) -> bool {
        self.cw_min > 0
            && self.cw_min <= self.cw_max
            && self.cw_max <= 32767
            && (self.cw_min + 1).is_power_of_two()
            && (self.cw_max + 1).is_power_of_two()
    }

    fn intersection(self, other: Self) -> Self {
        Self {
            cw_min: self.cw_min.max(other.cw_min),
            cw_max: self.cw_max.max(other.cw_max),
            cot: self.cot.min(other.cot),
            aifsn: self.aifsn.max(other.aifsn),
        }
    }
}

/// Independent WMM regulatory limits in VO, VI, BE, BK order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wmm {
    /// Client limits.
    pub client: [Edca; 4],
    /// AP limits.
    pub ap: [Edca; 4],
}

impl Wmm {
    const fn valid(self) -> bool {
        let mut i = 0;
        while i < 4 {
            if !self.client[i].valid() || !self.ap[i].valid() {
                return false;
            }
            i += 1;
        }
        true
    }
}

fn wmm_intersection(a: Option<Wmm>, b: Option<Wmm>) -> Option<Wmm> {
    match (a, b) {
        (Some(a), Some(b)) => Some(Wmm {
            client: core::array::from_fn(|i| a.client[i].intersection(b.client[i])),
            ap: core::array::from_fn(|i| a.ap[i].intersection(b.ap[i])),
        }),
        (a, b) => a.or(b),
    }
}

/// One normalized regulatory rule, including the original `AUTO_BW` bit.
/// Resolve automatic bandwidth against the complete class-specific source
/// before intersection or admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rule {
    /// Inclusive lower spectral edge in kHz.
    pub start_khz: u32,
    /// Inclusive upper spectral edge in kHz.
    pub end_khz: u32,
    /// Maximum contiguous channel bandwidth, kHz.
    pub max_bw_khz: u32,
    /// Whether automatic bandwidth uses adjacent/overlapping source rules.
    pub auto_bw: bool,
    /// Applicable power categories.
    pub classes: Classes,
    /// Independent restrictions.
    pub restrictions: Restrictions,
    /// Power ceilings.
    pub limits: Limits,
    /// Minimum continuous CAC duration in milliseconds when DFS applies;
    /// zero selects the pinned Linux 60-second default.
    pub cac_ms: u32,
    /// Regulatory EDCA limits when supplied.
    pub wmm: Option<Wmm>,
}

impl Rule {
    /// Validate source geometry and DFS evidence.
    #[must_use = "reject invalid regulatory input"]
    pub const fn valid(self) -> bool {
        self.start_khz > 0
            && self.end_khz > self.start_khz
            && (self.auto_bw || self.max_bw_khz <= self.end_khz - self.start_khz)
            && self.classes.0 != 0
            && match self.wmm {
                Some(wmm) => wmm.valid(),
                None => true,
            }
    }

    pub(super) const fn raw_valid(self) -> bool {
        self.valid() && self.max_bw_khz <= self.end_khz - self.start_khz
    }

    /// Pairwise rule intersection, including Linux WMM intersection.
    /// Automatic input bandwidths must have been resolved against their
    /// complete sources. Use [`Source::intersect`] for raw rules.
    /// No overlapping class/range returns None.
    #[must_use = "use the returned tighter common authority"]
    pub fn intersection(self, other: Self) -> Option<Self> {
        if !self.valid() || !other.valid() {
            return None;
        }
        let start = self.start_khz.max(other.start_khz);
        let end = self.end_khz.min(other.end_khz);
        let span = end.checked_sub(start)?;
        let auto_bw = self.auto_bw && other.auto_bw;
        let bw = self.max_bw_khz.min(other.max_bw_khz).min(span);
        let result = Self {
            start_khz: start,
            end_khz: end,
            max_bw_khz: bw,
            auto_bw,
            classes: Classes(self.classes.0 & other.classes.0),
            restrictions: self.restrictions.union(other.restrictions),
            limits: self.limits.intersection(other.limits),
            cac_ms: self.cac_ms.max(other.cac_ms),
            wmm: wmm_intersection(self.wmm, other.wmm),
        };
        result.valid().then_some(result)
    }
}

/// Qualified physical channel capabilities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RadioFeatures(u8);

impl RadioFeatures {
    /// No optional capabilities.
    pub const NONE: Self = Self(0);
    /// CCK/DSSS support.
    pub const CCK: Self = Self(1);
    /// EHT puncturing support.
    pub const PUNCTURING: Self = Self(2);
    /// Noncontiguous 80+80 support.
    pub const NONCONTIGUOUS: Self = Self(4);
    /// Qualified radar detector support.
    pub const RADAR: Self = Self(8);

    /// Union of qualified capabilities.
    #[must_use = "use the combined capability or restriction mask"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether the requested capability is present.
    #[must_use = "check the required capability before admission"]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// DFS regulatory region; unknown or conflicting authority cannot grant CAC
/// or initiating radiation on radar channels.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DfsRegion {
    /// No qualified common region.
    #[default]
    Unset,
    /// FCC domain.
    Fcc,
    /// ETSI domain.
    Etsi,
    /// Japanese domain.
    Jp,
}

impl DfsRegion {
    /// Intersect firmware and kernel regional authority without guessing.
    #[must_use = "use the returned tighter common authority"]
    pub fn intersection(self, other: Self) -> Self {
        if self == other { self } else { Self::Unset }
    }
}

/// Region-specific detector capabilities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DfsRegions(u8);

impl DfsRegions {
    /// No qualified detector region.
    pub const NONE: Self = Self(0);

    /// One explicitly qualified region.
    #[must_use = "use the qualified single-category mask"]
    pub const fn one(region: DfsRegion) -> Self {
        match region {
            DfsRegion::Unset => Self::NONE,
            _ => Self(1 << region as u8),
        }
    }

    /// Combine independently qualified regions.
    #[must_use = "use the combined capability or restriction mask"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether this detector is qualified for a concrete region.
    #[must_use = "check the required capability before admission"]
    pub const fn contains(self, region: DfsRegion) -> bool {
        self.0 & Self::one(region).0 != 0
    }
}

/// Resolved inventory for the exact primary channels advertised by a
/// physical radio, with hardware restrictions separate from domain rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RadioChannel {
    /// Band-qualified channel.
    pub channel: Channel,
    /// Maximum contiguous bandwidth in kHz.
    pub max_bw_khz: u32,
    /// Maximum OFDM/HT/VHT bandwidth, zero if unsupported.
    pub ofdm_bw_khz: u32,
    /// Maximum HE bandwidth, zero if unsupported.
    pub he_bw_khz: u32,
    /// Maximum EHT bandwidth, zero if unsupported.
    pub eht_bw_khz: u32,
    /// Hardware restrictions, including disabled via omission.
    pub restrictions: Restrictions,
    /// Independently qualified physical waveform/detector capabilities.
    pub features: RadioFeatures,
    /// Qualified regional detector modes for this physical channel.
    pub radar_regions: DfsRegions,
}

/// Selection semantics of a regulatory source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Selection {
    Ordered,
    Constraints,
}

/// Independent policy source.
///
/// All sources must authorize every occupied subchannel; a missing rule
/// is never filled in from another source.
/// Kernel, firmware and board each provide their own source, even when
/// a source merely supplies a class-independent explicit ceiling.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    /// Validated normalized rules.
    pub rules: &'a [Rule],
    selection: Selection,
}

impl<'a> Source<'a> {
    /// Linux-style ordered regulatory domain. The first rule covering a
    /// full primary channel is selected; exact adjacent rules can jointly
    /// cover a boundary. Rule order is significant for overlapping alternatives.
    #[must_use = "retain the ordered domain as an independent authority"]
    pub const fn ordered(rules: &'a [Rule]) -> Self {
        Self {
            rules,
            selection: Selection::Ordered,
        }
    }

    /// Conjunctive independent constraints, including partially overlapping
    /// board, SAR, firmware or AFC restrictions. Input order is irrelevant.
    #[must_use = "retain the conjunctive limits as an independent authority"]
    pub const fn constraints(rules: &'a [Rule]) -> Self {
        Self {
            rules,
            selection: Selection::Constraints,
        }
    }

    fn contiguous_span(self, class: PowerClass, rule: Rule) -> u32 {
        let mut start = rule.start_khz;
        let mut end = rule.end_khz;
        loop {
            let before = (start, end);
            for other in self
                .rules
                .iter()
                .filter(|other| other.classes.contains(class))
            {
                if other.start_khz <= end && other.end_khz >= start {
                    start = start.min(other.start_khz);
                    end = end.max(other.end_khz);
                }
            }
            if before == (start, end) {
                return end - start;
            }
        }
    }

    /// Resolve a rule's class-specific contiguous bandwidth. Connected
    /// ranges are joined only within this source and power class; gaps and
    /// restrictions on the selected rule cap the result.
    #[must_use = "enforce the resolved bandwidth ceiling"]
    pub fn effective_bandwidth(self, index: usize, class: PowerClass) -> Option<u32> {
        let rule = *self.rules.get(index)?;
        if !rule.raw_valid() || !rule.classes.contains(class) {
            return None;
        }
        if !rule.auto_bw {
            return Some(rule.max_bw_khz);
        }
        let span = match self.selection {
            Selection::Ordered => ordered_span(&|i| self.rules.get(i).copied(), index, class, rule),
            Selection::Constraints => self.contiguous_span(class, rule),
        };
        Some(limit_auto_bw(span, rule.restrictions))
    }

    /// Intersect two raw rules using their original domain-specific automatic
    /// bandwidth calculations. Results are restricted to the requested class.
    #[must_use = "use the intersected rule or reject incompatible authority"]
    pub fn intersect(
        self,
        index: usize,
        other: Self,
        other_index: usize,
        class: PowerClass,
    ) -> Option<Rule> {
        let a = Rule {
            max_bw_khz: self.effective_bandwidth(index, class)?,
            classes: Classes::one(class),
            ..*self.rules.get(index)?
        };
        let b = Rule {
            max_bw_khz: other.effective_bandwidth(other_index, class)?,
            classes: Classes::one(class),
            ..*other.rules.get(other_index)?
        };
        a.intersection(b)
    }
}

fn limit_auto_bw(mut bw: u32, flags: Restrictions) -> u32 {
    for (restriction, limit) in [
        (Restrictions::NO_320, 160_000),
        (Restrictions::NO_160, 80_000),
        (Restrictions::NO_80, 40_000),
    ] {
        if flags.intersects(restriction) {
            bw = bw.min(limit);
        }
    }
    if flags.intersects(Restrictions::NO_HT40_PLUS) && flags.intersects(Restrictions::NO_HT40_MINUS)
    {
        bw = bw.min(20_000);
    }
    bw
}

fn ordered_span(
    at: &impl Fn(usize) -> Option<Rule>,
    index: usize,
    class: PowerClass,
    rule: Rule,
) -> u32 {
    let mut range = rule;
    for i in (0..index).rev() {
        let Some(previous) = at(i).filter(|r| r.classes.contains(class)) else {
            continue;
        };
        if previous.end_khz < range.start_khz {
            break;
        }
        range = previous;
    }
    let start = range.start_khz;
    range = rule;
    for i in index + 1.. {
        let Some(next) = at(i) else { break };
        if !next.classes.contains(class) {
            continue;
        }
        if next.start_khz > range.end_khz {
            break;
        }
        range = next;
    }
    range.end_khz.saturating_sub(start)
}

fn ordered_covering(
    at: &impl Fn(usize) -> Option<Rule>,
    center: u32,
    class: PowerClass,
) -> Option<(usize, Rule)> {
    let lower = center.checked_sub(10_000)?;
    let upper = center.checked_add(10_000)?;
    for index in 0.. {
        let rule = at(index)?;
        if rule.classes.contains(class) && rule.start_khz <= lower && rule.end_khz >= upper {
            return Some((index, rule));
        }
    }
    None
}

/// Select the original ordered constraints for a physical 20 MHz primary.
///
/// Both materialized Linux domains and lazily decoded firmware rule
/// sequences use this exact selection. The index reader must represent
/// a dense, immutable sequence and return None after its final rule.
/// The full requested contiguous width must fit every selected rule's
/// resolved bandwidth. This is a spectral calculation, not an RF grant.
#[must_use = "use the complete spectral rule intersection"]
pub fn ordered_rules_at(
    at: impl Fn(usize) -> Option<Rule>,
    center_khz: u32,
    width_khz: u32,
    class: PowerClass,
) -> Option<(Rule, Option<Rule>)> {
    let (first, second) = if let Some(first) = ordered_covering(&at, center_khz, class) {
        (first, None)
    } else {
        let left = ordered_covering(&at, center_khz.checked_sub(20_000)?, class)?;
        let right = ordered_covering(&at, center_khz.checked_add(20_000)?, class)?;
        if left.1.end_khz != right.1.start_khz
            || left.1.start_khz > center_khz.checked_sub(10_000)?
            || right.1.end_khz < center_khz.checked_add(10_000)?
        {
            return None;
        }
        (left, Some(right))
    };
    for (index, rule) in [Some(first), second].into_iter().flatten() {
        if !rule.raw_valid() {
            return None;
        }
        let limit = if rule.auto_bw {
            limit_auto_bw(ordered_span(&at, index, class, rule), rule.restrictions)
        } else {
            rule.max_bw_khz
        };
        if limit < width_khz {
            return None;
        }
    }
    Some((first.1, second.map(|(_, rule)| rule)))
}

/// Ownership of the host regulatory domain for one physical radio.
#[derive(Clone, Copy, Debug)]
pub enum HostDomain<'a> {
    /// A kernel-managed radio must additionally obey the global domain.
    Managed(Source<'a>),
    /// The actual acknowledged firmware domain is authoritative for
    /// a self-managed radio. The global nl80211 report is not a
    /// second radio constraint. Firmware and board limits remain required.
    SelfManaged,
}

impl<'a> HostDomain<'a> {
    /// Additional global constraints only for kernel-managed devices.
    #[must_use = "apply global constraints only to kernel-managed devices"]
    pub const fn source(self) -> Option<Source<'a>> {
        match self {
            Self::Managed(source) => Some(source),
            Self::SelfManaged => None,
        }
    }
}

/// Host and board inputs for a firmware scan-list candidate.
///
/// The firmware rule event is deliberately not included: country selection
/// can replace that event before the scan list is programmed. This view
/// cannot issue an RF grant.
#[derive(Clone, Copy, Debug)]
pub struct HostScanPolicy<'a> {
    /// Original physical primary-channel inventory.
    pub channels: &'a [RadioChannel],
    /// Host domain ownership, independent of board constraints.
    pub kernel: HostDomain<'a>,
    /// Independent board/SAR/user limits.
    pub board: Source<'a>,
    /// Qualified installation environment.
    pub environment: Environment,
    /// Host domain DFS region, before firmware intersection.
    pub dfs_region: DfsRegion,
}

/// Owned host/board inputs retained across the original asynchronous
/// firmware country and scan-list transaction. No firmware authority is
/// inferred while that transaction is pending.
#[derive(Debug)]
pub struct OwnedHostScanPolicy<C, S> {
    channels: C,
    kernel: Option<(Selection, S)>,
    board: (Selection, S),
    environment: Environment,
    dfs_region: DfsRegion,
}

fn owned_source<S: AsRef<[Rule]>>(owned: &(Selection, S)) -> Source<'_> {
    Source {
        rules: owned.1.as_ref(),
        selection: owned.0,
    }
}

fn copy_source<S, E>(
    source: Source<'_>,
    copy: &mut impl FnMut(&[Rule]) -> Result<S, E>,
) -> Result<(Selection, S), E> {
    Ok((source.selection, copy(source.rules)?))
}

impl<C: AsRef<[RadioChannel]>, S: AsRef<[Rule]>> OwnedHostScanPolicy<C, S> {
    /// Capture the exact original independent source semantics.
    ///
    /// # Errors
    /// The caller's first storage allocation error.
    pub fn try_copy<E>(
        host: HostScanPolicy<'_>,
        copy_channels: impl FnOnce(&[RadioChannel]) -> Result<C, E>,
        mut copy_rules: impl FnMut(&[Rule]) -> Result<S, E>,
    ) -> Result<Self, E> {
        Ok(Self {
            channels: copy_channels(host.channels)?,
            kernel: host
                .kernel
                .source()
                .map(|source| copy_source(source, &mut copy_rules))
                .transpose()?,
            board: copy_source(host.board, &mut copy_rules)?,
            environment: host.environment,
            dfs_region: host.dfs_region,
        })
    }

    /// Borrow the exact original inputs for the next firmware revision.
    pub fn view(&self) -> HostScanPolicy<'_> {
        HostScanPolicy {
            channels: self.channels.as_ref(),
            kernel: self
                .kernel
                .as_ref()
                .map_or(HostDomain::SelfManaged, |source| {
                    HostDomain::Managed(owned_source(source))
                }),
            board: owned_source(&self.board),
            environment: self.environment,
            dfs_region: self.dfs_region,
        }
    }
}

/// Host-only ceiling and scan restrictions for one 20 MHz waveform.
/// The actual firmware rule revision must still narrow this ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanCeiling {
    /// Combined host and board power limits, still in original units.
    pub limits: Limits,
    /// Host policy requires passive scanning.
    pub passive: bool,
    /// Host policy requires radar observation.
    pub radar: bool,
}

impl HostScanPolicy<'_> {
    /// Resolve a candidate from actual board and applicable host limits.
    /// Use the same rule intersection and geometry as RF admission; do
    /// not substitute a guessed firmware authority or create a grant.
    ///
    /// # Errors
    /// Unsupported waveform/channel, missing or prohibited rule, or
    /// absent board transmit ceiling.
    pub fn ceiling(
        self,
        channel: Channel,
        class: PowerClass,
        phy: Phy,
    ) -> Result<ScanCeiling, Error> {
        let frequency = channel.frequency_khz().ok_or(Error::Geometry)?;
        let width = if phy == Phy::Cck {
            Width::Legacy20
        } else {
            Width::Mhz20
        };
        let request = Request {
            channel: ChannelDef::new(channel, width, frequency, None, 0)?,
            operation: Operation::Listen(class),
            phy,
            power: None,
            expires_ms: u64::MAX,
        };
        let request = Evaluation::from(request);
        check_waveform(request)?;
        let entry = self
            .channels
            .iter()
            .find(|row| row.channel == channel)
            .ok_or(Error::Prohibited)?;
        if !entry.allows(request) {
            return Err(Error::Prohibited);
        }
        let sub = request
            .channel
            .subchannels()
            .next()
            .ok_or(Error::Geometry)?;
        let mut host = Admission {
            restrictions: entry.restrictions,
            ..Admission::default()
        };
        if let Some(kernel) = self.kernel.source() {
            rule_constraints(kernel, request, sub, &mut host)?;
        }
        let mut board = Admission::default();
        rule_constraints(self.board, request, sub, &mut board)?;
        if board.limits.conducted_mbm.is_none() {
            return Err(Error::Evidence);
        }
        merge_admission(&mut host, board);
        check_restrictions(host.restrictions, request, sub, self.environment)?;
        let radar = host.restrictions.intersects(Restrictions::DFS);
        let passive = radar
            || host.restrictions.intersects(Restrictions::NO_IR)
            || (host.restrictions.intersects(Restrictions::INDOOR)
                && self.environment != Environment::Indoor)
            || (host.restrictions.intersects(Restrictions::NO_INDOOR)
                && self.environment != Environment::Outdoor)
            || (class == PowerClass::Lpi && self.environment != Environment::Indoor)
            || class == PowerClass::Standard;
        Ok(ScanCeiling {
            limits: host.limits,
            passive,
            radar,
        })
    }
}

/// Immutable policy snapshot. The upper owner supplies policy replacement
/// only after the country/firmware and board sources have been resolved.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// Explicit physical channel inventory.
    pub channels: &'a [RadioChannel],
    /// Host domain ownership for this physical radio.
    pub kernel: HostDomain<'a>,
    /// Firmware authority.
    pub firmware: Source<'a>,
    /// Board/SAR/user authority.
    pub board: Source<'a>,
    /// Qualified installation environment.
    pub environment: Environment,
    /// Absolute monotonic expiry of this snapshot, milliseconds.
    pub expires_ms: u64,
    /// Qualified DFS region: firmware for self-managed radios, common
    /// host/firmware region for kernel-managed radios.
    pub dfs_region: DfsRegion,
    /// Qualified DFS nonoccupancy interval; never below Linux's 30 min.
    pub nop_ms: u64,
    /// Qualified pre-CAC availability duration without continuous monitoring.
    pub pre_cac_ms: u64,
    /// Current AFC authorization; replacement revokes the old one.
    pub afc: Option<Afc<'a>>,
}

impl Policy<'_> {
    pub(super) fn valid(self) -> bool {
        !self.channels.is_empty()
            && self.nop_ms >= 1_800_000
            && self.channels.iter().enumerate().all(|(i, entry)| {
                entry.max_bw_khz >= 20_000
                    && entry
                        .channel
                        .frequency_khz()
                        .is_some_and(|f| valid_primary(entry.channel.band, f))
                    && !self.channels[..i]
                        .iter()
                        .any(|old| old.channel == entry.channel)
            })
            && self
                .kernel
                .source()
                .into_iter()
                .chain([self.firmware, self.board])
                .all(|source| {
                    !source.rules.is_empty() && source.rules.iter().all(|rule| rule.raw_valid())
                })
    }

    fn radio_channel(self, band: Band, freq: u32) -> Option<RadioChannel> {
        self.channels
            .iter()
            .copied()
            .find(|entry| entry.channel.band == band && entry.channel.frequency_khz() == Some(freq))
    }
}

/// Explicit evidence of a current network's permission for client TX.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkEvidence {
    /// Exact BSSID (or link address) furnishing the authority.
    pub bssid: [u8; 6],
    /// Class and channel actually qualified by the upper MLME.
    pub class: PowerClass,
    /// Exact channel definition.
    pub channel: ChannelDef,
    /// Additional qualified AP-advertised client power limits.
    pub limits: Limits,
    /// Absolute monotonic expiry, milliseconds.
    pub expires_ms: u64,
}

/// AFC result supplied by the qualified location/installation authority.
#[derive(Clone, Copy, Debug)]
pub struct Afc<'a> {
    /// Exact standard-power rules and power limits from that authorization.
    pub rules: &'a [Rule],
    /// Absolute monotonic expiry, milliseconds.
    pub expires_ms: u64,
}

/// Specific RF operation. An existing client network cannot authorize
/// initiating radiation on an unrelated channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Passive reception only.
    Listen(PowerClass),
    /// Continuous radar observation; does not permit TX.
    Cac(PowerClass),
    /// Initiating radiation (AP, active scan, etc.).
    Initiate(PowerClass),
    /// Existing-network client transmission.
    Client(NetworkGrant),
}

impl Operation {
    pub(super) const fn transmitting(self) -> bool {
        matches!(self, Self::Initiate(_) | Self::Client(_))
    }
}

/// Exact RF request and requested duration bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    /// Channel context.
    pub channel: ChannelDef,
    /// Operation-specific authorization.
    pub operation: Operation,
    /// PHY to be used.
    pub phy: Phy,
    /// Qualified waveform power evidence, required for TX.
    pub power: Option<PowerEvidence>,
    /// Requested absolute expiry, milliseconds.
    pub expires_ms: u64,
}

/// Policy evaluation does not carry an ownership token. An actual request
/// must prove its network grant before this projection; candidate selection
/// supplies prospective evidence directly without creating a fictitious
/// grant or consuming a serial.
#[derive(Clone, Copy, Debug)]
pub(super) enum EvaluationOperation {
    Listen(PowerClass),
    Cac(PowerClass),
    Initiate(PowerClass),
    Client(NetworkEvidence),
}

impl EvaluationOperation {
    const fn class(self) -> PowerClass {
        match self {
            Self::Listen(class) | Self::Cac(class) | Self::Initiate(class) => class,
            Self::Client(evidence) => evidence.class,
        }
    }

    const fn transmitting(self) -> bool {
        matches!(self, Self::Initiate(_) | Self::Client(_))
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Evaluation {
    pub(super) channel: ChannelDef,
    pub(super) operation: EvaluationOperation,
    pub(super) phy: Phy,
    pub(super) power: Option<PowerEvidence>,
    pub(super) expires_ms: u64,
}

impl From<Request> for Evaluation {
    fn from(request: Request) -> Self {
        Self {
            channel: request.channel,
            operation: match request.operation {
                Operation::Listen(class) => EvaluationOperation::Listen(class),
                Operation::Cac(class) => EvaluationOperation::Cac(class),
                Operation::Initiate(class) => EvaluationOperation::Initiate(class),
                Operation::Client(network) => EvaluationOperation::Client(network.evidence()),
            },
            phy: request.phy,
            power: request.power,
            expires_ms: request.expires_ms,
        }
    }
}

/// Resolved constraints for the requested waveform.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Admission {
    /// Combined restrictions across all occupied spectrum.
    pub restrictions: Restrictions,
    /// Tightest power limits.
    pub limits: Limits,
    /// Final programmed conducted ceiling, only present for TX.
    pub conducted_mbm: Option<i32>,
    /// Largest required DFS CAC duration.
    pub cac_ms: u32,
    /// Actual common regulatory region for radar channels.
    pub dfs_region: DfsRegion,
    /// Tightest regulatory EDCA limits.
    pub wmm: Option<Wmm>,
    /// Earliest expiry of all relevant authority.
    pub expires_ms: u64,
}

impl Admission {
    fn include(&mut self, rule: Rule) {
        self.restrictions = self.restrictions.union(rule.restrictions);
        self.limits = self.limits.intersection(rule.limits);
        self.cac_ms = self.cac_ms.max(rule.cac_ms);
        self.wmm = wmm_intersection(self.wmm, rule.wmm);
    }
}

fn rule_constraints(
    source: Source<'_>,
    request: Evaluation,
    sub: Subchannel,
    result: &mut Admission,
) -> Result<(), Error> {
    source_constraints(
        source,
        request.channel.width().segment_khz(),
        request.operation.class(),
        sub.center_khz,
        result,
    )
}

// A local primary-channel constraint, used by full admission and the
// per-primary nl80211 bandwidth advertisement. Only the former grants
// permission after checking every occupied subchannel and waveform.
fn source_constraints(
    source: Source<'_>,
    bw: u32,
    class: PowerClass,
    center_khz: u32,
    result: &mut Admission,
) -> Result<(), Error> {
    if source.selection == Selection::Ordered {
        let (first, second) =
            ordered_rules_at(|i| source.rules.get(i).copied(), center_khz, bw, class)
                .ok_or(Error::Prohibited)?;
        result.include(first);
        if let Some(second) = second {
            result.include(second);
        }
        return Ok(());
    }
    let lower = center_khz - 10_000;
    let upper = center_khz + 10_000;
    // Normalized rule sources describe conjunctive restrictions, including
    // those that cover only part of an occupied 20 MHz subchannel. Require
    // continuous coverage and apply every overlapping limit. This also
    // supports adjacent regulatory rules with a boundary inside a channel.
    let applicable = |rule: &Rule| {
        rule.classes.contains(class) && rule.start_khz < upper && rule.end_khz > lower
    };
    for (index, rule) in source
        .rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| applicable(rule))
    {
        if source
            .effective_bandwidth(index, class)
            .is_none_or(|limit| limit < bw)
        {
            return Err(Error::Prohibited);
        }
        result.include(*rule);
    }
    let mut edge = lower;
    while edge < upper {
        let next = source
            .rules
            .iter()
            .filter(|rule| applicable(rule) && rule.start_khz <= edge)
            .map(|rule| rule.end_khz)
            .max()
            .unwrap_or(edge);
        if next <= edge {
            return Err(Error::Prohibited);
        }
        edge = next;
    }
    Ok(())
}

fn check_waveform(request: Evaluation) -> Result<(), Error> {
    let class = request.operation.class();
    let band = request.channel.primary().band;
    if (band == Band::Ghz6) == (class == PowerClass::Legacy)
        || (band == Band::Ghz6 && !matches!(request.phy, Phy::He | Phy::Eht))
        || (request.channel.width() == Width::Legacy20 && matches!(request.phy, Phy::He | Phy::Eht))
        || ((request.channel.punctured() != 0 || request.channel.width() == Width::Mhz320)
            && request.phy != Phy::Eht)
        || (request.phy == Phy::Cck
            && (band != Band::Ghz2 || request.channel.width().segment_khz() != 20_000))
        || (request.channel.primary().frequency_khz() == Some(2_484_000) && request.phy != Phy::Cck)
    {
        return Err(Error::Prohibited);
    }
    Ok(())
}

fn operation_expiry(request: Evaluation, policy: Policy<'_>) -> Result<u64, Error> {
    check_waveform(request)?;
    if request.operation.class() == PowerClass::Lpi
        && policy.environment != Environment::Indoor
        && matches!(
            request.operation,
            EvaluationOperation::Initiate(_) | EvaluationOperation::Cac(_)
        )
    {
        return Err(Error::Prohibited);
    }
    match request.operation {
        EvaluationOperation::Client(network) => {
            let network_channel = network.channel;
            // An AP's exact operating definition authorizes its compatible
            // primary-containing narrower emissions, not another primary
            // or wider/otherwise different tuning. Independently resolve
            // limits for each waveform rather than inheriting wide PSD credit.
            if network_channel.compatible(request.channel) != Some(network_channel) {
                return Err(Error::Evidence);
            }
            Ok(network.expires_ms)
        }
        EvaluationOperation::Initiate(PowerClass::Standard) => {
            let afc = policy.afc.ok_or(Error::Evidence)?;
            Ok(afc.expires_ms)
        }
        _ => Ok(request.expires_ms),
    }
}

fn check_restrictions(
    flags: Restrictions,
    request: Evaluation,
    sub: Subchannel,
    env: Environment,
) -> Result<(), Error> {
    if !flags.width_allowed(request.channel, sub)
        || !flags.phy_allowed(request.phy)
        || (!matches!(request.operation, EvaluationOperation::Listen(_))
            && ((flags.intersects(Restrictions::INDOOR) && env != Environment::Indoor)
                || (flags.intersects(Restrictions::NO_INDOOR) && env != Environment::Outdoor)))
        || (flags.intersects(Restrictions::NO_IR)
            && matches!(request.operation, EvaluationOperation::Initiate(_)))
        || (flags.intersects(Restrictions::NO_CLIENT)
            && matches!(request.operation, EvaluationOperation::Client(_)))
    {
        return Err(Error::Prohibited);
    }
    Ok(())
}

impl RadioChannel {
    const fn phy_width(self, phy: Phy) -> u32 {
        match phy {
            Phy::Cck => {
                if self.features.contains(RadioFeatures::CCK) {
                    20_000
                } else {
                    0
                }
            }
            Phy::Ofdm => self.ofdm_bw_khz,
            Phy::He => self.he_bw_khz,
            Phy::Eht => self.eht_bw_khz,
        }
    }

    const fn allows(self, request: Evaluation) -> bool {
        let bw = request.channel.width().segment_khz();
        self.max_bw_khz >= bw
            && self.phy_width(request.phy) >= bw
            && (request.channel.punctured() == 0
                || self.features.contains(RadioFeatures::PUNCTURING))
            && (request.channel.second_khz().is_none()
                || self.features.contains(RadioFeatures::NONCONTIGUOUS))
    }
}

/// Resolved restrictions and the exact set of radar-observation channels.
/// Bit indices are positions in the occupied subchannel iterator, not the
/// original EHT puncturing bitmap.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Resolved {
    pub(super) admission: Admission,
    pub(super) dfs_mask: u16,
}

impl Policy<'_> {
    pub(super) fn resolve(self, request: Evaluation, now: u64) -> Result<Resolved, Error> {
        let expires_ms = self
            .expires_ms
            .min(request.expires_ms)
            .min(operation_expiry(request, self)?);
        if expires_ms <= now {
            return Err(Error::Evidence);
        }
        let mut resolved = Resolved {
            admission: Admission {
                expires_ms,
                ..Admission::default()
            },
            dfs_mask: 0,
        };
        for (index, sub) in request.channel.subchannels().enumerate() {
            let entry = self
                .radio_channel(request.channel.primary().band, sub.center_khz)
                .ok_or(Error::Prohibited)?;
            if !entry.allows(request) {
                return Err(Error::Prohibited);
            }
            let mut local = Admission {
                restrictions: entry.restrictions,
                ..Admission::default()
            };
            for source in self.kernel.source().into_iter().chain([self.firmware]) {
                rule_constraints(source, request, sub, &mut local)?;
            }
            let mut board = Admission::default();
            rule_constraints(self.board, request, sub, &mut board)?;
            if request.operation.transmitting() && board.limits.conducted_mbm.is_none() {
                return Err(Error::Evidence);
            }
            merge_admission(&mut local, board);
            if matches!(
                request.operation,
                EvaluationOperation::Initiate(PowerClass::Standard)
            ) {
                let afc = self.afc.ok_or(Error::Evidence)?;
                let mut limits = Admission::default();
                rule_constraints(Source::constraints(afc.rules), request, sub, &mut limits)?;
                if limits.limits.eirp_mbm.is_none() && limits.limits.psd_mbm_mhz.is_none() {
                    return Err(Error::Evidence);
                }
                merge_admission(&mut local, limits);
            }
            check_restrictions(local.restrictions, request, sub, self.environment)?;
            if local.restrictions.intersects(Restrictions::DFS) {
                if (!entry.features.contains(RadioFeatures::RADAR)
                    || !entry.radar_regions.contains(self.dfs_region))
                    && matches!(
                        request.operation,
                        EvaluationOperation::Initiate(_) | EvaluationOperation::Cac(_)
                    )
                {
                    return Err(Error::Evidence);
                }
                let (first, second) = request.channel.segments();
                let weather = |range: super::geometry::SpectralRange| {
                    range.low < 5_650_000 && range.high > 5_600_000
                };
                let minimum = if self.dfs_region == DfsRegion::Etsi
                    && (weather(first) || second.is_some_and(weather))
                {
                    600_000
                } else {
                    60_000
                };
                local.cac_ms = local.cac_ms.max(minimum);
                resolved.admission.dfs_region = self.dfs_region;
                resolved.dfs_mask |= 1 << index;
            }
            merge_admission(&mut resolved.admission, local);
        }
        if let EvaluationOperation::Client(network) = request.operation {
            resolved.admission.limits = resolved.admission.limits.intersection(network.limits);
        }
        if request.operation.transmitting() {
            resolved.admission.conducted_mbm = Some(
                resolved
                    .admission
                    .limits
                    .conducted(request.power.ok_or(Error::Evidence)?)?,
            );
        }
        Ok(resolved)
    }
}

fn merge_admission(target: &mut Admission, source: Admission) {
    target.restrictions = target.restrictions.union(source.restrictions);
    target.limits = target.limits.intersection(source.limits);
    target.cac_ms = target.cac_ms.max(source.cac_ms);
    target.wmm = wmm_intersection(target.wmm, source.wmm);
}

/// Provider of an immutable complete regulatory snapshot.
///
/// A kernel implementation can own allocation-backed tables
/// directly; borrowed slices are also supported for static tables and tests.
/// Do not change the returned policy through interior mutability.
pub trait PolicyProvider {
    /// View the currently installed snapshot.
    fn policy(&self) -> Policy<'_>;
}

/// Allocation-backed immutable policy. The platform selects fallible storage;
/// the RF authority retains it across requests without borrowing notifier
/// buffers or leaking tables for a static lifetime.
#[derive(Debug)]
pub struct OwnedPolicy<C, S> {
    channels: C,
    kernel: Option<(Selection, S)>,
    firmware: (Selection, S),
    board: (Selection, S),
    environment: Environment,
    expires_ms: u64,
    dfs_region: DfsRegion,
    nop_ms: u64,
    pre_cac_ms: u64,
    afc: Option<(S, u64)>,
}

impl<C: AsRef<[RadioChannel]>, S: AsRef<[Rule]>> OwnedPolicy<C, S> {
    /// Capture the independent sources, including their selection semantics
    /// and AFC expiry, into storage owned by the platform. This does not grant
    /// RF permission; the authority validates the snapshot at installation.
    ///
    /// # Errors
    /// Returns the first storage construction error.
    pub fn try_copy<E>(
        policy: Policy<'_>,
        copy_channels: impl FnOnce(&[RadioChannel]) -> Result<C, E>,
        mut copy_rules: impl FnMut(&[Rule]) -> Result<S, E>,
    ) -> Result<Self, E> {
        Ok(Self {
            channels: copy_channels(policy.channels)?,
            kernel: policy
                .kernel
                .source()
                .map(|source| copy_source(source, &mut copy_rules))
                .transpose()?,
            firmware: copy_source(policy.firmware, &mut copy_rules)?,
            board: copy_source(policy.board, &mut copy_rules)?,
            environment: policy.environment,
            expires_ms: policy.expires_ms,
            dfs_region: policy.dfs_region,
            nop_ms: policy.nop_ms,
            pre_cac_ms: policy.pre_cac_ms,
            afc: match policy.afc {
                Some(afc) => Some((copy_rules(afc.rules)?, afc.expires_ms)),
                None => None,
            },
        })
    }
}

impl<C: AsRef<[RadioChannel]>, S: AsRef<[Rule]>> PolicyProvider for OwnedPolicy<C, S> {
    fn policy(&self) -> Policy<'_> {
        Policy {
            channels: self.channels.as_ref(),
            kernel: self
                .kernel
                .as_ref()
                .map_or(HostDomain::SelfManaged, |owned| {
                    HostDomain::Managed(owned_source(owned))
                }),
            firmware: owned_source(&self.firmware),
            board: owned_source(&self.board),
            environment: self.environment,
            expires_ms: self.expires_ms,
            dfs_region: self.dfs_region,
            nop_ms: self.nop_ms,
            pre_cac_ms: self.pre_cac_ms,
            afc: self.afc.as_ref().map(|(rules, expires_ms)| Afc {
                rules: rules.as_ref(),
                expires_ms: *expires_ms,
            }),
        }
    }
}

impl PolicyProvider for Policy<'_> {
    fn policy(&self) -> Policy<'_> {
        *self
    }
}
