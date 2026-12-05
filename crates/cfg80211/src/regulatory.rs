// SPDX-License-Identifier: GPL-2.0-only
// Channel geometry derived from backports 7.2 net/wireless/chan.c:
// Copyright 2009 Johannes Berg
// Copyright 2013-2014 Intel Mobile Communications GmbH
// Copyright 2018-2026 Intel Corporation
//! Shared, kernel-independent RF admission. All frequencies are kHz and
//! power/gain quantities are hundredths of a dB. No country database or
//! hardware capabilities are inferred from channel numbering.

use core::num::NonZeroU64;
use wireless_ieee80211::channel::{Band, Channel};

/// Supported channel geometries for the 2.4/5/6 GHz radio families.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Width {
    /// Non-HT 20 MHz.
    Legacy20,
    /// HT or newer 20 MHz.
    Mhz20,
    /// 40 MHz.
    Mhz40,
    /// 80 MHz.
    Mhz80,
    /// Two noncontiguous 80 MHz segments.
    Mhz80P80,
    /// 160 MHz.
    Mhz160,
    /// 320 MHz.
    Mhz320,
}

impl Width {
    /// Width of each contiguous segment, in kHz.
    #[must_use]
    pub const fn segment_khz(self) -> u32 {
        match self {
            Self::Legacy20 | Self::Mhz20 => 20_000,
            Self::Mhz40 => 40_000,
            Self::Mhz80 | Self::Mhz80P80 => 80_000,
            Self::Mhz160 => 160_000,
            Self::Mhz320 => 320_000,
        }
    }
}

/// Invalid or unauthorized RF request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid channel geometry.
    Geometry,
    /// Malformed or missing explicit authority.
    Policy,
    /// Channel, width, role or PHY is prohibited.
    Prohibited,
    /// Environmental, network or AFC authorization is missing or expired.
    Evidence,
    /// DFS requires CAC or is in a nonoccupancy period.
    Dfs,
    /// The physical radio has an incompatible or retiring owner.
    Busy,
    /// Caller-provided capacity exhausted.
    Capacity,
    /// Stale or foreign operation identity.
    Stale,
    /// Time went backwards or arithmetic/identity was exhausted.
    Time,
}

/// Validated channel definition. The low bit in a puncturing bitmap is the
/// lowest 20 MHz subchannel of the first contiguous segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelDef {
    primary: Channel,
    width: Width,
    center: u32,
    second: Option<u32>,
    punctured: u16,
}

/// A 20 MHz occupied subchannel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Subchannel {
    /// Exact center frequency.
    pub center_khz: u32,
    /// Whether this is the primary/control channel.
    pub primary: bool,
}

impl ChannelDef {
    /// Construct a validated 2.4/5/6 GHz definition.
    ///
    /// Hardware channel availability is checked separately by the policy.
    /// # Errors
    /// Invalid band, center, primary, secondary geometry or puncturing.
    pub fn new(
        primary: Channel,
        width: Width,
        center: u32,
        second: Option<u32>,
        punctured: u16,
    ) -> Result<Self, Error> {
        let freq = primary.frequency_khz().ok_or(Error::Geometry)?;
        let bw = width.segment_khz();
        let geometry = Self {
            primary,
            width,
            center,
            second,
            punctured,
        };
        if !valid_center(primary.band, center, width)
            || !valid_primary(primary.band, freq)
            || (primary.band == Band::Ghz2 && bw > 40_000)
            || (width == Width::Mhz320 && primary.band != Band::Ghz6)
            || (freq == 2_484_000 && width != Width::Legacy20)
            || (primary.band == Band::Ghz6 && width == Width::Legacy20)
        {
            return Err(Error::Geometry);
        }
        let start = center - bw / 2 + 10_000;
        let delta = freq.checked_sub(start).ok_or(Error::Geometry)?;
        if delta >= bw || !delta.is_multiple_of(20_000) {
            return Err(Error::Geometry);
        }
        match (width, second) {
            (Width::Mhz80P80, Some(other))
                if valid_center(primary.band, other, width) && center.abs_diff(other) > bw => {}
            (Width::Mhz80P80, _) | (_, Some(_)) => return Err(Error::Geometry),
            _ => {}
        }
        if !valid_puncturing(width, delta / 20_000, punctured)
            || (Self {
                punctured: 0,
                ..geometry
            })
            .subchannels()
            .any(|sub| !valid_primary(primary.band, sub.center_khz))
        {
            return Err(Error::Geometry);
        }
        Ok(geometry)
    }

    /// Primary channel.
    #[must_use]
    pub const fn primary(self) -> Channel {
        self.primary
    }

    /// Channel width.
    #[must_use]
    pub const fn width(self) -> Width {
        self.width
    }

    /// First contiguous center in kHz.
    #[must_use]
    pub const fn center_khz(self) -> u32 {
        self.center
    }

    /// Second contiguous center in kHz, for 80+80.
    #[must_use]
    pub const fn second_khz(self) -> Option<u32> {
        self.second
    }

    /// EHT puncturing bitmap.
    #[must_use]
    pub const fn punctured(self) -> u16 {
        self.punctured
    }

    /// Iterate only unpunctured subchannels, without allocating.
    pub fn subchannels(self) -> impl Iterator<Item = Subchannel> {
        let bw = self.width.segment_khz();
        let n = bw / 20_000;
        let primary = self.primary.frequency_khz();
        [Some(self.center), self.second]
            .into_iter()
            .flatten()
            .enumerate()
            .flat_map(move |(segment, center)| {
                (0..n).filter_map(move |index| {
                    if segment == 0 && self.punctured & (1 << index) != 0 {
                        return None;
                    }
                    let freq = center - bw / 2 + 10_000 + 20_000 * index;
                    Some(Subchannel {
                        center_khz: freq,
                        primary: Some(freq) == primary,
                    })
                })
            })
    }
}

fn valid_primary(band: Band, freq: u32) -> bool {
    Channel::from_frequency_khz(band, freq).is_some()
        && match band {
            Band::Ghz2 => (2_412_000..=2_484_000).contains(&freq),
            // 4.9 GHz special channel mapping and 5 GHz inventory; policy
            // supplies the actual supported primary list.
            Band::Ghz5 => (4_910_000..=5_915_000).contains(&freq),
            Band::Ghz6 => {
                freq == 5_935_000
                    || ((5_955_000..=7_215_000).contains(&freq)
                        && (freq - 5_955_000).is_multiple_of(20_000))
            }
            _ => false,
        }
}

fn valid_center(band: Band, center: u32, width: Width) -> bool {
    let bw = width.segment_khz();
    match band {
        Band::Ghz2 => (2_412_000..=2_484_000).contains(&center),
        Band::Ghz5 => (4_910_000..=5_915_000).contains(&center),
        Band::Ghz6 => {
            if center == 5_935_000 {
                return bw == 20_000;
            }
            let half = bw / 2;
            center >= 5_945_000 + half
                && center <= 7_225_000 - half
                && (center - half - 5_945_000).is_multiple_of(if bw == 320_000 {
                    160_000
                } else {
                    bw
                })
        }
        _ => false,
    }
}

/// Exact Linux EHT puncturing table for a validated primary index.
///
/// The first/only segment's index is counted from its lowest 20 MHz.
/// Non-EHT geometries accept only the zero bitmap.
#[must_use]
pub fn valid_puncturing(width: Width, primary_index: u32, mask: u16) -> bool {
    if primary_index >= width.segment_khz() / 20_000 {
        return false;
    }
    if mask == 0 {
        return true;
    }
    if mask & (1 << primary_index) != 0 {
        return false;
    }
    match width {
        Width::Mhz80 => [0x8, 0x4, 0x2, 0x1].contains(&mask),
        Width::Mhz160 => [
            0x80, 0x40, 0x20, 0x10, 0x8, 0x4, 0x2, 0x1, 0xc0, 0x30, 0xc, 0x3,
        ]
        .contains(&mask),
        Width::Mhz320 => [
            0xc000, 0x3000, 0xc00, 0x300, 0xc0, 0x30, 0xc, 0x3, 0xf000, 0xf00, 0xf0, 0xf, 0xfc00,
            0xf300, 0xf0c0, 0xf030, 0xf00c, 0xf003, 0xc00f, 0x300f, 0xc0f, 0x30f, 0xcf, 0x3f,
        ]
        .contains(&mask),
        _ => false,
    }
}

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
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether any of the selected restrictions apply.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    fn width_allowed(self, def: ChannelDef, sub: Subchannel) -> bool {
        let prohibited = match def.width {
            Width::Legacy20 | Width::Mhz20 => Self::NO_20,
            Width::Mhz40 if sub.primary && def.primary.band != Band::Ghz6 => {
                if def.center > sub.center_khz {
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
    #[must_use]
    pub const fn one(class: PowerClass) -> Self {
        Self(1 << class as u8)
    }

    /// Union of permitted classes.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether a class is permitted.
    #[must_use]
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
    #[must_use]
    pub fn intersection(self, other: Self) -> Self {
        Self {
            eirp_mbm: min_option(self.eirp_mbm, other.eirp_mbm),
            psd_mbm_mhz: min_option(self.psd_mbm_mhz, other.psd_mbm_mhz),
            antenna_gain_mbi: min_option(self.antenna_gain_mbi, other.antenna_gain_mbi),
            conducted_mbm: min_option(self.conducted_mbm, other.conducted_mbm),
        }
    }

    fn conducted(self, power: PowerEvidence) -> Result<i32, Error> {
        if self
            .antenna_gain_mbi
            .is_some_and(|max| power.antenna_gain_mbi > max)
            || power.spreading_mbi < 0
        {
            return Err(Error::Evidence);
        }
        if self.eirp_mbm.is_none() && self.psd_mbm_mhz.is_none() {
            return Err(Error::Evidence);
        }
        let mut conducted = self.conducted_mbm.ok_or(Error::Evidence)?;
        if let Some(eirp) = self.eirp_mbm {
            conducted = conducted.min(eirp.checked_sub(power.eirp_gain_mbi).ok_or(Error::Policy)?);
        }
        if let Some(psd) = self.psd_mbm_mhz {
            let density = psd
                .checked_sub(power.eirp_gain_mbi)
                .and_then(|limit| limit.checked_add(power.spreading_mbi))
                .ok_or(Error::Policy)?;
            Ok(conducted.min(density))
        } else {
            Ok(conducted)
        }
    }
}

/// Board-qualified power conversion for the exact waveform/geometry.
///
/// Values include actual programmed-power convention, antenna/array gain,
/// and minimum spectral spreading relative to the strongest 1 MHz bin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerEvidence {
    /// Upper bound of gain from programmed power to EIRP, mBi.
    pub eirp_gain_mbi: i32,
    /// Upper bound of individual antenna gain, mBi.
    pub antenna_gain_mbi: i32,
    /// Qualified lower bound of spreading gain, hundredths of a dB.
    /// Use zero when no spreading credit is established.
    pub spreading_mbi: i32,
}

/// EDCA ceiling for one access category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Edca {
    /// Minimum contention window.
    pub cw_min: u16,
    /// Maximum contention window.
    pub cw_max: u16,
    /// Maximum channel occupancy time, in the source's normalized unit.
    pub cot: u16,
    /// Minimum arbitration interframe spacing number.
    pub aifsn: u8,
}

impl Edca {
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
    /// Minimum continuous CAC duration in milliseconds when DFS applies.
    pub cac_ms: u32,
    /// Regulatory EDCA limits when supplied.
    pub wmm: Option<Wmm>,
}

impl Rule {
    /// Validate source geometry and DFS evidence.
    #[must_use]
    pub const fn valid(self) -> bool {
        self.start_khz > 0
            && self.end_khz > self.start_khz
            && self.max_bw_khz > 0
            && (self.auto_bw || self.max_bw_khz <= self.end_khz - self.start_khz)
            && self.classes.0 != 0
            && (!self.restrictions.intersects(Restrictions::DFS) || self.cac_ms != 0)
    }

    /// Pairwise rule intersection, including Linux WMM intersection.
    /// Automatic input bandwidths must have been resolved against their
    /// complete sources. Use [`Source::intersect`] for raw rules.
    /// No overlapping class/range returns None.
    #[must_use]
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
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether the requested capability is present.
    #[must_use]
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
    #[must_use]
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
    #[must_use]
    pub const fn one(region: DfsRegion) -> Self {
        match region {
            DfsRegion::Unset => Self::NONE,
            _ => Self(1 << region as u8),
        }
    }

    /// Combine independently qualified regions.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether this detector is qualified for a concrete region.
    #[must_use]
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
}

impl Source<'_> {
    /// Resolve a rule's class-specific contiguous bandwidth. Connected
    /// ranges are joined only within this source and power class; gaps and
    /// restrictions on the selected rule cap the result.
    #[must_use]
    pub fn effective_bandwidth(self, index: usize, class: PowerClass) -> Option<u32> {
        let rule = *self.rules.get(index)?;
        if !rule.valid() || !rule.classes.contains(class) {
            return None;
        }
        if !rule.auto_bw {
            return Some(rule.max_bw_khz);
        }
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
                break;
            }
        }
        let flags = rule.restrictions;
        let mut bw = end - start;
        for (restriction, limit) in [
            (Restrictions::NO_320, 160_000),
            (Restrictions::NO_160, 80_000),
            (Restrictions::NO_80, 40_000),
        ] {
            if flags.intersects(restriction) {
                bw = bw.min(limit);
            }
        }
        if flags.intersects(Restrictions::NO_HT40_PLUS)
            && flags.intersects(Restrictions::NO_HT40_MINUS)
        {
            bw = bw.min(20_000);
        }
        Some(bw)
    }

    /// Intersect two raw rules using their original domain-specific automatic
    /// bandwidth calculations. Results are restricted to the requested class.
    #[must_use]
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

/// Immutable policy snapshot. The upper owner supplies policy replacement
/// only after the country/firmware and board sources have been resolved.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// Explicit physical channel inventory.
    pub channels: &'a [RadioChannel],
    /// Kernel authority.
    pub kernel: Source<'a>,
    /// Firmware authority.
    pub firmware: Source<'a>,
    /// Board/SAR/user authority.
    pub board: Source<'a>,
    /// Qualified installation environment.
    pub environment: Environment,
    /// Absolute monotonic expiry of this snapshot, milliseconds.
    pub expires_ms: u64,
    /// Common qualified kernel/firmware DFS regulatory region.
    pub dfs_region: DfsRegion,
    /// Qualified DFS nonoccupancy interval; never below Linux's 30 min.
    pub nop_ms: u64,
    /// Qualified pre-CAC availability duration without continuous monitoring.
    pub pre_cac_ms: u64,
    /// Current AFC authorization; replacement revokes the old one.
    pub afc: Option<Afc<'a>>,
}

impl Policy<'_> {
    fn valid(self) -> bool {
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
            && [self.kernel, self.firmware, self.board]
                .iter()
                .all(|source| {
                    !source.rules.is_empty() && source.rules.iter().all(|rule| rule.valid())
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
    const fn class(self) -> PowerClass {
        match self {
            Self::Listen(class) | Self::Cac(class) | Self::Initiate(class) => class,
            Self::Client(network) => network.evidence.class,
        }
    }

    const fn transmitting(self) -> bool {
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
    request: Request,
    sub: Subchannel,
    result: &mut Admission,
) -> Result<(), Error> {
    let bw = request.channel.width.segment_khz();
    let class = request.operation.class();
    let lower = sub.center_khz - 10_000;
    let upper = sub.center_khz + 10_000;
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

fn operation_expiry(request: Request, policy: Policy<'_>) -> Result<u64, Error> {
    let class = request.operation.class();
    let band = request.channel.primary.band;
    if (band == Band::Ghz6) == (class == PowerClass::Legacy)
        || (band == Band::Ghz6 && !matches!(request.phy, Phy::He | Phy::Eht))
        || (request.channel.width == Width::Legacy20 && matches!(request.phy, Phy::He | Phy::Eht))
        || ((request.channel.punctured != 0 || request.channel.width == Width::Mhz320)
            && request.phy != Phy::Eht)
        || (request.phy == Phy::Cck
            && (band != Band::Ghz2 || request.channel.width.segment_khz() != 20_000))
        || (request.channel.primary.frequency_khz() == Some(2_484_000) && request.phy != Phy::Cck)
        || (class == PowerClass::Lpi
            && policy.environment != Environment::Indoor
            && matches!(
                request.operation,
                Operation::Initiate(_) | Operation::Cac(_)
            ))
    {
        return Err(Error::Prohibited);
    }
    match request.operation {
        Operation::Client(network) => {
            if network.evidence.channel != request.channel {
                return Err(Error::Evidence);
            }
            Ok(network.evidence.expires_ms)
        }
        Operation::Initiate(PowerClass::Standard) => {
            let afc = policy.afc.ok_or(Error::Evidence)?;
            Ok(afc.expires_ms)
        }
        _ => Ok(request.expires_ms),
    }
}

fn check_restrictions(
    flags: Restrictions,
    request: Request,
    sub: Subchannel,
    env: Environment,
) -> Result<(), Error> {
    if !flags.width_allowed(request.channel, sub)
        || !flags.phy_allowed(request.phy)
        || (!matches!(request.operation, Operation::Listen(_))
            && ((flags.intersects(Restrictions::INDOOR) && env != Environment::Indoor)
                || (flags.intersects(Restrictions::NO_INDOOR) && env != Environment::Outdoor)))
        || (flags.intersects(Restrictions::NO_IR)
            && matches!(request.operation, Operation::Initiate(_)))
        || (flags.intersects(Restrictions::NO_CLIENT)
            && matches!(request.operation, Operation::Client(_)))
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

    const fn allows(self, request: Request) -> bool {
        let bw = request.channel.width.segment_khz();
        self.max_bw_khz >= bw
            && self.phy_width(request.phy) >= bw
            && (request.channel.punctured == 0 || self.features.contains(RadioFeatures::PUNCTURING))
            && (request.channel.second.is_none()
                || self.features.contains(RadioFeatures::NONCONTIGUOUS))
    }
}

/// Resolved restrictions and the exact set of radar-observation channels.
/// Bit indices are positions in the occupied subchannel iterator, not the
/// original EHT puncturing bitmap.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Resolved {
    admission: Admission,
    dfs_mask: u16,
}

impl Policy<'_> {
    fn resolve(self, request: Request, now: u64) -> Result<Resolved, Error> {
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
                .radio_channel(request.channel.primary.band, sub.center_khz)
                .ok_or(Error::Prohibited)?;
            if !entry.allows(request) {
                return Err(Error::Prohibited);
            }
            let mut local = Admission {
                restrictions: entry.restrictions,
                ..Admission::default()
            };
            for source in [self.kernel, self.firmware] {
                rule_constraints(source, request, sub, &mut local)?;
            }
            let mut board = Admission::default();
            rule_constraints(self.board, request, sub, &mut board)?;
            if request.operation.transmitting() && board.limits.conducted_mbm.is_none() {
                return Err(Error::Evidence);
            }
            merge_admission(&mut local, board);
            if matches!(request.operation, Operation::Initiate(PowerClass::Standard)) {
                let afc = self.afc.ok_or(Error::Evidence)?;
                let mut limits = Admission::default();
                rule_constraints(Source { rules: afc.rules }, request, sub, &mut limits)?;
                if limits.limits.eirp_mbm.is_none() && limits.limits.psd_mbm_mhz.is_none() {
                    return Err(Error::Evidence);
                }
                merge_admission(&mut local, limits);
            }
            check_restrictions(local.restrictions, request, sub, self.environment)?;
            if local.restrictions.intersects(Restrictions::DFS) {
                if local.cac_ms == 0
                    || ((!entry.features.contains(RadioFeatures::RADAR)
                        || !entry.radar_regions.contains(self.dfs_region))
                        && matches!(
                            request.operation,
                            Operation::Initiate(_) | Operation::Cac(_)
                        ))
                {
                    return Err(Error::Evidence);
                }
                resolved.dfs_mask |= 1 << index;
            }
            merge_admission(&mut resolved.admission, local);
        }
        if let Operation::Client(network) = request.operation {
            resolved.admission.limits = resolved
                .admission
                .limits
                .intersection(network.evidence.limits);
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

impl PolicyProvider for Policy<'_> {
    fn policy(&self) -> Policy<'_> {
        *self
    }
}

/// DFS availability of a physical subchannel. Time is monotonic milliseconds
/// in the same clock domain across driver recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DfsState {
    /// Requires successful CAC before initiating radiation.
    Usable,
    /// Available while a confirmed continuous monitor is owned.
    Monitoring,
    /// Available until this time without a continuous monitor owner.
    Available {
        /// Absolute pre-CAC expiry.
        until_ms: u64,
    },
    /// Radar observed; no TX or CAC before this time.
    NonOccupancy {
        /// Absolute NOP expiry.
        until_ms: u64,
    },
}

/// Caller-owned DFS storage, retained across firmware/driver resets.
///
/// A slot is allocated to each ever-advertised physical primary; it is
/// never silently reused for a different channel with pending radar history.
#[derive(Clone, Copy, Debug)]
pub struct DfsSlot {
    channel: Option<Channel>,
    state: DfsState,
}

impl DfsSlot {
    /// Unassigned storage.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            channel: None,
            state: DfsState::Usable,
        }
    }

    /// Retained physical channel and its radar history.
    #[must_use]
    pub const fn state(self) -> Option<(Channel, DfsState)> {
        match self.channel {
            Some(channel) => Some((channel, self.state)),
            None => None,
        }
    }
}

/// Opaque authorization from the shared RF owner. Client admission must
/// present a still-installed network grant, not user-supplied BSSID bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkGrant {
    identity: Ticket,
    evidence: NetworkEvidence,
}

impl NetworkGrant {
    /// Exact network evidence originally installed by upper MLME.
    #[must_use]
    pub const fn evidence(self) -> NetworkEvidence {
        self.evidence
    }
}

/// Caller-owned network grant storage.
#[derive(Clone, Copy, Debug)]
pub struct NetworkSlot(Option<NetworkGrant>);

impl NetworkSlot {
    /// Vacant network slot.
    #[must_use]
    pub const fn empty() -> Self {
        Self(None)
    }
}

/// Unique RF/network operation identity, scoped to a physical owner
/// incarnation. It is never reused even after cancellation or expiry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    radio: NonZeroU64,
    serial: NonZeroU64,
    index: usize,
}

/// Outcome of an acknowledged continuous radar observation interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacOutcome {
    /// Radar observation failed or was interrupted.
    Failed,
    /// CAC succeeded and observation has stopped at completion.
    Complete,
    /// CAC succeeded and monitoring remains continuously active.
    Continuous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CacState {
    None,
    Reserved,
    Started(u64),
    Complete,
}

#[derive(Clone, Copy, Debug)]
struct Coverage {
    channel: ChannelDef,
    mask: u16,
}

impl Coverage {
    fn channels(self) -> impl Iterator<Item = Channel> {
        self.channel
            .subchannels()
            .enumerate()
            .filter_map(move |(i, sub)| {
                if self.mask & (1 << i) == 0 {
                    return None;
                }
                Channel::from_frequency_khz(self.channel.primary.band, sub.center_khz)
            })
    }
}

#[derive(Clone, Copy, Debug)]
struct Record {
    grant: Grant,
    dfs_mask: u16,
    cac: CacState,
    monitor_started_ms: Option<u64>,
    revoked: bool,
    nop_ms: u64,
}

impl Record {
    const fn live(&self, now: u64) -> bool {
        !self.revoked && now < self.grant.admission.expires_ms
    }

    const fn coverage(&self) -> Coverage {
        Coverage {
            channel: self.grant.request.channel,
            mask: self.dfs_mask,
        }
    }

    const fn monitoring(&self) -> bool {
        self.monitor_started_ms.is_some()
    }
}

/// Caller-owned RF grant slot. Revocation does not release the occupied
/// slot: the actual producer must be stopped before it can be reused.
#[derive(Clone, Copy, Debug)]
pub struct GrantSlot(Option<Record>);

impl GrantSlot {
    /// Vacant RF slot.
    #[must_use]
    pub const fn empty() -> Self {
        Self(None)
    }
}

/// Reserved RF grant and its original power/EDCA/expiry constraints.
///
/// Revalidate the ticket under the authority's serialization at every
/// admission boundary; these copied constraints alone are not authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    /// Exact reserved producer identity.
    pub ticket: Ticket,
    /// Original exact channel, operation and waveform evidence.
    pub request: Request,
    /// Original limits to program before RF operation.
    pub admission: Admission,
}

/// Shared host authority for one physical RF tuning context.
///
/// The caller serializes state, hardware publication and drain. Multiple logical
/// users may share an identical actual tuned context; independent hardware
/// tuning contexts require separate owners and board-qualified concurrency.
/// Radar history must outlive the firmware epoch.
#[derive(Debug)]
pub struct Owner<'storage, P> {
    radio: NonZeroU64,
    serial: u64,
    now: u64,
    closed: bool,
    policy_open: bool,
    policy: P,
    dfs: &'storage mut [DfsSlot],
    grants: &'storage mut [GrantSlot],
    networks: &'storage mut [NetworkSlot],
}

impl<'storage, P: PolicyProvider> Owner<'storage, P> {
    /// Create an RF authority with a fresh, never-reused radio incarnation.
    /// Existing DFS storage preserves NOP; prior CAC availability is cleared.
    /// Grant and network storage must already be drained and empty.
    /// # Errors
    /// Malformed/expired policy or inadequate/undrained storage.
    pub fn new(
        radio: NonZeroU64,
        now: u64,
        policy: P,
        dfs: &'storage mut [DfsSlot],
        grants: &'storage mut [GrantSlot],
        networks: &'storage mut [NetworkSlot],
    ) -> Result<Self, Error> {
        if grants.is_empty()
            || grants.iter().any(|slot| slot.0.is_some())
            || networks.iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Busy);
        }
        let view = policy.policy();
        validate_policy(view, now)?;
        ensure_dfs_slots(dfs, view.channels)?;
        clear_availability(dfs);
        Ok(Self {
            radio,
            serial: 0,
            now,
            closed: false,
            policy_open: true,
            policy,
            dfs,
            grants,
            networks,
        })
    }

    const fn advance(&mut self, now: u64) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::Time);
        }
        self.now = now;
        Ok(())
    }

    fn next_ticket(&mut self, index: usize) -> Result<Ticket, Error> {
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Time)?;
        self.serial = serial.get();
        Ok(Ticket {
            radio: self.radio,
            serial,
            index,
        })
    }

    fn record(&self, ticket: Ticket) -> Result<&Record, Error> {
        self.grants
            .get(ticket.index)
            .and_then(|slot| slot.0.as_ref())
            .filter(|record| record.grant.ticket == ticket)
            .ok_or(Error::Stale)
    }

    fn record_mut(&mut self, ticket: Ticket) -> Result<&mut Record, Error> {
        self.grants
            .get_mut(ticket.index)
            .and_then(|slot| slot.0.as_mut())
            .filter(|record| record.grant.ticket == ticket)
            .ok_or(Error::Stale)
    }

    fn dfs_slot(&self, channel: Channel) -> Result<DfsSlot, Error> {
        self.dfs
            .iter()
            .copied()
            .find(|slot| slot.channel == Some(channel))
            .ok_or(Error::Policy)
    }

    fn dfs_slot_mut(&mut self, channel: Channel) -> Result<&mut DfsSlot, Error> {
        self.dfs
            .iter_mut()
            .find(|slot| slot.channel == Some(channel))
            .ok_or(Error::Policy)
    }

    fn nop_until(&self, channel: Channel) -> Option<u64> {
        self.dfs
            .iter()
            .filter_map(|slot| {
                let observed = slot.channel?;
                if !spectral_overlap(observed, channel) {
                    return None;
                }
                match slot.state {
                    DfsState::NonOccupancy { until_ms } if until_ms > self.now => Some(until_ms),
                    _ => None,
                }
            })
            .max()
    }

    fn is_monitored(&self, channel: Channel) -> bool {
        self.grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|record| {
                record.live(self.now)
                    && record.monitoring()
                    && record.coverage().channels().any(|c| c == channel)
            })
    }

    /// Effective DFS state at a monotonic time. The owner retains original
    /// history even if the current regulatory snapshot omits the channel.
    /// # Errors
    /// Unknown physical channel or time rollback.
    pub fn dfs_state(&mut self, channel: Channel, now: u64) -> Result<DfsState, Error> {
        self.advance(now)?;
        let state = self.dfs_slot(channel)?.state;
        if let Some(until_ms) = self.nop_until(channel) {
            return Ok(DfsState::NonOccupancy { until_ms });
        }
        Ok(match state {
            _ if self.is_monitored(channel) => DfsState::Monitoring,
            DfsState::Available { until_ms } if until_ms > now => state,
            _ => DfsState::Usable,
        })
    }

    /// Install evidence obtained by the upper MLME. The opaque returned
    /// grant is invalidated on disassociation or explicit withdrawal.
    /// # Errors
    /// Invalid BSSID/class/channel, expired evidence, closed owner or storage exhausted.
    pub fn authorize_network(
        &mut self,
        evidence: NetworkEvidence,
        now: u64,
    ) -> Result<NetworkGrant, Error> {
        self.advance(now)?;
        if self.closed || !self.policy_open || now >= self.policy.policy().expires_ms {
            return Err(Error::Policy);
        }
        if evidence.bssid == [0; 6]
            || evidence.bssid[0] & 1 != 0
            || evidence.expires_ms <= now
            || (evidence.channel.primary.band == Band::Ghz6)
                == (evidence.class == PowerClass::Legacy)
        {
            return Err(Error::Evidence);
        }
        let index = self
            .networks
            .iter()
            .position(|slot| slot.0.is_none_or(|old| old.evidence.expires_ms <= now))
            .ok_or(Error::Capacity)?;
        let grant = NetworkGrant {
            identity: self.next_ticket(index)?,
            evidence,
        };
        self.networks.get_mut(index).ok_or(Error::Capacity)?.0 = Some(grant);
        Ok(grant)
    }

    /// Withdraw an exact MLME authorization. Existing producers become
    /// invalid immediately but still occupy their RF slot until drain.
    /// # Errors
    /// Stale network identity or time rollback.
    pub fn withdraw_network(&mut self, grant: NetworkGrant, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let slot = self
            .networks
            .get_mut(grant.identity.index)
            .filter(|slot| slot.0 == Some(grant))
            .ok_or(Error::Stale)?;
        slot.0 = None;
        for record in self.grants.iter_mut().filter_map(|slot| slot.0.as_mut()) {
            if matches!(record.grant.request.operation, Operation::Client(network) if network == grant)
            {
                record.revoked = true;
            }
        }
        Ok(())
    }

    fn check_dfs(&self, request: Request, dfs_mask: u16) -> Result<(), Error> {
        let initiating = matches!(request.operation, Operation::Initiate(_));
        let cac = matches!(request.operation, Operation::Cac(_));
        if cac && dfs_mask == 0 {
            return Err(Error::Dfs);
        }
        if matches!(request.operation, Operation::Listen(_)) {
            return Ok(());
        }
        for (i, sub) in request.channel.subchannels().enumerate() {
            let channel = Channel::from_frequency_khz(request.channel.primary.band, sub.center_khz)
                .ok_or(Error::Geometry)?;
            let slot = self.dfs_slot(channel)?;
            if self.nop_until(channel).is_some() {
                return Err(Error::Dfs);
            }
            if initiating
                && dfs_mask & (1 << i) != 0
                && !matches!(slot.state, DfsState::Available { until_ms } if until_ms > self.now)
                && !self.is_monitored(channel)
            {
                return Err(Error::Dfs);
            }
        }
        Ok(())
    }

    /// Reserve an RF operation after intersecting all independent policy
    /// sources and the current DFS/network/AFC state. No hardware is
    /// published by this method. The caller must program the returned
    /// limits and serialize publication with revocation.
    /// # Errors
    /// Incompatible context, policy, evidence, DFS, expiry or capacity.
    pub fn request(&mut self, request: Request, now: u64) -> Result<Grant, Error> {
        self.advance(now)?;
        if self.closed || !self.policy_open {
            return Err(Error::Policy);
        }
        if let Operation::Client(network) = request.operation
            && !self
                .networks
                .get(network.identity.index)
                .is_some_and(|slot| slot.0 == Some(network))
        {
            return Err(Error::Stale);
        }
        let policy = self.policy.policy();
        let resolved = policy.resolve(request, now)?;
        let nop_ms = policy.nop_ms;
        self.check_dfs(request, resolved.dfs_mask)?;
        for active in self.grants.iter().filter_map(|slot| slot.0.as_ref()) {
            if !active.live(now)
                || active.grant.request.channel != request.channel
                || matches!(request.operation, Operation::Cac(_))
                || matches!(active.cac, CacState::Reserved | CacState::Started(_))
            {
                return Err(Error::Busy);
            }
        }
        let index = self
            .grants
            .iter()
            .position(|slot| slot.0.is_none())
            .ok_or(Error::Capacity)?;
        let ticket = self.next_ticket(index)?;
        let cac = if matches!(request.operation, Operation::Cac(_)) {
            CacState::Reserved
        } else {
            CacState::None
        };
        let grant = Grant {
            ticket,
            request,
            admission: resolved.admission,
        };
        self.grants.get_mut(index).ok_or(Error::Capacity)?.0 = Some(Record {
            grant,
            dfs_mask: resolved.dfs_mask,
            cac,
            monitor_started_ms: None,
            revoked: false,
            nop_ms,
        });
        Ok(grant)
    }

    /// Revalidate the exact reservation before hardware publication or
    /// packet admission. A listen or CAC reservation never authorizes TX.
    /// # Errors
    /// Stale, revoked or expired operation; TX requested from a receive-only owner.
    pub fn validate(&mut self, ticket: Ticket, transmit: bool, now: u64) -> Result<&Grant, Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !record.live(now) || !self.policy_open || self.closed {
            return Err(Error::Stale);
        }
        if transmit {
            if !record.grant.request.operation.transmitting() {
                return Err(Error::Prohibited);
            }
            if matches!(record.grant.request.operation, Operation::Initiate(_))
                && record.dfs_mask != 0
                && !record.monitoring()
            {
                return Err(Error::Dfs);
            }
        }
        Ok(&record.grant)
    }

    /// Acknowledge actual continuous radar monitoring for an initiating
    /// grant. A reserved grant is not itself proof of monitoring. Verify
    /// that pre-CAC or another confirmed monitor still covers the context
    /// before recording the hardware acknowledgement.
    /// # Errors
    /// Expired/stale reservation, wrong operation, missing DFS authority.
    pub fn monitor_started(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !record.live(now) || record.monitoring() {
            return Err(Error::Stale);
        }
        if !matches!(record.grant.request.operation, Operation::Initiate(_)) || record.dfs_mask == 0
        {
            return Err(Error::Dfs);
        }
        self.check_dfs(record.grant.request, record.dfs_mask)?;
        self.record_mut(ticket)?.monitor_started_ms = Some(now);
        Ok(())
    }

    /// Start the CAC timer only after acknowledgement of continuous radar
    /// observation on this exact reserved context. A request timestamp is
    /// not a hardware-start acknowledgement.
    /// # Errors
    /// Wrong ticket/state or insufficient remaining policy lifetime.
    pub fn cac_started(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record_mut(ticket)?;
        if !record.live(now) || record.cac != CacState::Reserved {
            return Err(Error::Stale);
        }
        if now
            .checked_add(u64::from(record.grant.admission.cac_ms))
            .is_none_or(|end| end >= record.grant.admission.expires_ms)
        {
            record.revoked = true;
            return Err(Error::Evidence);
        }
        record.cac = CacState::Started(now);
        Ok(())
    }

    /// Outcome of actual CAC observation, including whether the detector
    /// remains continuously active after successful completion.
    /// # Errors
    /// Wrong ticket/state, early completion or time rollback.
    pub fn cac_completed(
        &mut self,
        ticket: Ticket,
        outcome: CacOutcome,
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !record.live(now) {
            return Err(Error::Stale);
        }
        let CacState::Started(started) = record.cac else {
            return Err(Error::Stale);
        };
        let success = outcome != CacOutcome::Failed;
        if !success || now - started < u64::from(record.grant.admission.cac_ms) {
            self.record_mut(ticket)?.revoked = true;
            return if success { Err(Error::Dfs) } else { Ok(()) };
        }
        let coverage = record.coverage();
        let until_ms = now.saturating_add(self.policy.policy().pre_cac_ms);
        for channel in coverage.channels() {
            self.dfs_slot_mut(channel)?.state = DfsState::Available { until_ms };
        }
        let record = self.record_mut(ticket)?;
        record.cac = CacState::Complete;
        record.monitor_started_ms = (outcome == CacOutcome::Continuous).then_some(started);
        Ok(())
    }

    /// Record radar from the exact still-retained producer, including a
    /// retiring or expired one. NOP survives snapshot replacement and
    /// firmware recovery; every overlapping RF grant is revoked.
    /// # Errors
    /// Unknown producer, non-DFS context or time rollback.
    pub fn radar(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        let coverage = record.coverage();
        if coverage.mask == 0 {
            return Err(Error::Dfs);
        }
        let until_ms = now.saturating_add(record.nop_ms.max(self.policy.policy().nop_ms));
        for channel in coverage.channels() {
            let slot = self.dfs_slot_mut(channel)?;
            let old = match slot.state {
                DfsState::NonOccupancy { until_ms } => until_ms,
                _ => 0,
            };
            slot.state = DfsState::NonOccupancy {
                until_ms: until_ms.max(old),
            };
        }
        for active in self.grants.iter_mut().filter_map(|slot| slot.0.as_mut()) {
            if overlaps_dfs(active, coverage) {
                active.revoked = true;
            }
        }
        Ok(())
    }

    /// Close admission for an exact grant, retaining the producer owner.
    /// # Errors
    /// Unknown ticket or time rollback.
    pub fn revoke(&mut self, ticket: Ticket, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record_mut(ticket)?;
        record.revoked = true;
        let coverage = record.coverage();
        if record.monitoring() {
            self.finish_monitor(coverage, None)?;
        }
        Ok(())
    }

    fn finish_monitor(&mut self, coverage: Coverage, stopped_ms: Option<u64>) -> Result<(), Error> {
        let pre_cac_ms = self.policy.policy().pre_cac_ms;
        for channel in coverage.channels() {
            if self.is_monitored(channel) {
                continue;
            }
            let slot = self.dfs_slot_mut(channel)?;
            if matches!(slot.state, DfsState::NonOccupancy { .. }) {
                continue;
            }
            slot.state = stopped_ms.map_or(DfsState::Usable, |stopped| DfsState::Available {
                until_ms: stopped.saturating_add(pre_cac_ms),
            });
        }
        Ok(())
    }

    /// Return the producer slot only after physical TX/RX/monitor events,
    /// DMA and callbacks for this ticket have drained. A verified monitor
    /// stop timestamp may retain pre-CAC authority; unknown stop time
    /// supplies no credit. Revoked or expired owners never extend credit.
    /// # Errors
    /// Unknown ticket, invalid stop timestamp or time rollback.
    pub fn release_after_drain(
        &mut self,
        ticket: Ticket,
        stopped_ms: Option<u64>,
        now: u64,
    ) -> Result<(), Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if stopped_ms.is_some_and(|stopped| {
            stopped > now
                || record
                    .monitor_started_ms
                    .is_none_or(|started| stopped < started)
        }) {
            return Err(Error::Time);
        }
        let coverage = record.coverage();
        let monitoring = record.monitoring();
        let stopped = if record.live(now) { stopped_ms } else { None };
        self.grants.get_mut(ticket.index).ok_or(Error::Stale)?.0 = None;
        if monitoring {
            self.finish_monitor(coverage, stopped)?;
        }
        Ok(())
    }

    /// Replace the policy atomically. First revoke all old RF and network
    /// permissions, even if the replacement is malformed or storage is
    /// insufficient. NOP is never discarded. Existing producers still
    /// require physical drain. Returns the old owned policy on success
    /// (the proposed one on failure) for allocation-free caller reuse.
    /// # Errors
    /// Closed authority, rollback, invalid policy or insufficient DFS storage.
    pub fn replace_policy(&mut self, policy: P, now: u64) -> Result<P, (Error, P)> {
        if let Err(error) = self.advance(now) {
            return Err((error, policy));
        }
        if self.closed {
            return Err((Error::Policy, policy));
        }
        self.close_admission();
        let view = policy.policy();
        if let Err(error) =
            validate_policy(view, now).and_then(|()| ensure_dfs_slots(self.dfs, view.channels))
        {
            return Err((error, policy));
        }
        self.policy_open = true;
        Ok(core::mem::replace(&mut self.policy, policy))
    }

    fn close_admission(&mut self) {
        self.policy_open = false;
        for record in self.grants.iter_mut().filter_map(|slot| slot.0.as_mut()) {
            record.revoked = true;
        }
        for slot in &mut *self.networks {
            slot.0 = None;
        }
        clear_availability(self.dfs);
    }

    /// Permanently close this radio incarnation. Retain radar history and
    /// producer identities until drained; allocate a fresh owner identity
    /// for recovery only after all producers have stopped.
    /// # Errors
    /// Time rollback.
    pub fn close(&mut self, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        self.closed = true;
        self.close_admission();
        Ok(())
    }

    /// Earliest retained live grant expiration. The kernel schedules an
    /// expiry event at this absolute time, independently of packet traffic.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(|record| record.live(self.now))
            .map(|record| record.grant.admission.expires_ms)
            .min()
    }

    /// Enumerate producers that must stop and return their owners, including
    /// expired, revoked and policy-replaced grants. Repeated calls return the
    /// same retained tickets until physical drain is acknowledged.
    /// # Errors
    /// Time rollback.
    pub fn retiring(&mut self, now: u64) -> Result<impl Iterator<Item = Ticket> + '_, Error> {
        self.advance(now)?;
        Ok(self
            .grants
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(move |record| !record.live(now))
            .map(|record| record.grant.ticket))
    }

    /// Extend a live reservation under the same immutable policy, waveform,
    /// class and network grant. Does not authorize a policy change or a
    /// resurrection of an expired/revoked producer.
    /// # Errors
    /// Stale ticket, invalid deadline, changed authority or clock rollback.
    pub fn renew(&mut self, ticket: Ticket, expires_ms: u64, now: u64) -> Result<&Grant, Error> {
        self.advance(now)?;
        let record = self.record(ticket)?;
        if !record.live(now) || !self.policy_open || self.closed {
            return Err(Error::Stale);
        }
        let request = Request {
            expires_ms,
            ..record.grant.request
        };
        let resolved = self.policy.policy().resolve(request, now)?;
        let record = self.record_mut(ticket)?;
        if resolved.admission.expires_ms < record.grant.admission.expires_ms {
            return Err(Error::Evidence);
        }
        record.grant.request = request;
        record.grant.admission = resolved.admission;
        Ok(&record.grant)
    }

    /// Whether all RF producers have returned their exact owners.
    #[must_use]
    pub fn drained(&self) -> bool {
        self.grants.iter().all(|slot| slot.0.is_none())
    }
}

fn spectral_overlap(a: Channel, b: Channel) -> bool {
    a.band == b.band
        && a.frequency_khz()
            .zip(b.frequency_khz())
            .is_some_and(|(a, b)| a.abs_diff(b) < 20_000)
}

fn overlaps_dfs(active: &Record, radar: Coverage) -> bool {
    let band = active.grant.request.channel.primary.band;
    radar.channels().any(|channel| {
        channel.band == band
            && active.grant.request.channel.subchannels().any(|sub| {
                Channel::from_frequency_khz(band, sub.center_khz)
                    .is_some_and(|occupied| spectral_overlap(channel, occupied))
            })
    })
}

fn clear_availability(slots: &mut [DfsSlot]) {
    for slot in slots {
        if !matches!(slot.state, DfsState::NonOccupancy { .. }) {
            slot.state = DfsState::Usable;
        }
    }
}

fn validate_policy(policy: Policy<'_>, now: u64) -> Result<(), Error> {
    if !policy.valid()
        || policy.expires_ms <= now
        || policy
            .afc
            .is_some_and(|afc| afc.rules.is_empty() || !afc.rules.iter().all(|rule| rule.valid()))
    {
        return Err(Error::Policy);
    }
    Ok(())
}

fn ensure_dfs_slots(slots: &mut [DfsSlot], channels: &[RadioChannel]) -> Result<(), Error> {
    if slots.iter().enumerate().any(|(i, slot)| {
        slot.channel.is_some() && slots[..i].iter().any(|old| old.channel == slot.channel)
    }) {
        return Err(Error::Policy);
    }
    let missing = channels
        .iter()
        .filter(|entry| !slots.iter().any(|slot| slot.channel == Some(entry.channel)))
        .count();
    if missing > slots.iter().filter(|slot| slot.channel.is_none()).count() {
        return Err(Error::Capacity);
    }
    for entry in channels {
        if !slots.iter().any(|slot| slot.channel == Some(entry.channel)) {
            let slot = slots
                .iter_mut()
                .find(|slot| slot.channel.is_none())
                .ok_or(Error::Capacity)?;
            *slot = DfsSlot {
                channel: Some(entry.channel),
                state: DfsState::Usable,
            };
        }
    }
    Ok(())
}
