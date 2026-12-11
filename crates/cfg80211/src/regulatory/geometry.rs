// SPDX-License-Identifier: GPL-2.0-only
// Channel geometry derived from backports 7.2 net/wireless/chan.c:
// Copyright 2009 Johannes Berg
// Copyright 2013-2014 Intel Mobile Communications GmbH
// Copyright 2018-2026 Intel Corporation
//! Exact band-qualified channel geometry and compatibility.

use wireless_ieee80211::channel::{Band, Channel};

/// Supported channel geometries for the 2.4/5/6 GHz radio families.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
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
    #[must_use = "use the nominal segment width for spectral admission"]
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

/// A nominal contiguous segment in kHz, before puncturing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpectralRange {
    /// Inclusive low edge.
    pub low: u32,
    /// Inclusive high edge.
    pub high: u32,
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
            || geometry
                .nominal_subchannels()
                .any(|sub| !valid_primary(primary.band, sub.center_khz))
        {
            return Err(Error::Geometry);
        }
        Ok(geometry)
    }

    /// Primary channel.
    #[must_use = "use the qualified control channel"]
    pub const fn primary(self) -> Channel {
        self.primary
    }

    /// Channel width.
    #[must_use = "use the validated channel width"]
    pub const fn width(self) -> Width {
        self.width
    }

    /// First contiguous center in kHz.
    #[must_use = "use the validated first segment center"]
    pub const fn center_khz(self) -> u32 {
        self.center
    }

    /// Second contiguous center in kHz, for 80+80.
    #[must_use = "use the validated optional second segment"]
    pub const fn second_khz(self) -> Option<u32> {
        self.second
    }

    /// EHT puncturing bitmap.
    #[must_use = "use the validated puncturing bitmap"]
    pub const fn punctured(self) -> u16 {
        self.punctured
    }

    /// Nominal segments for inventory and interface-combination admission.
    #[must_use = "use the actual nominal tuning ranges for inventory"]
    pub fn segments(self) -> (SpectralRange, Option<SpectralRange>) {
        let half = self.width.segment_khz() / 2;
        let range = |center| SpectralRange {
            low: center - half,
            high: center + half,
        };
        (range(self.center), self.second.map(range))
    }

    /// Common hardware tuning for two Linux-compatible definitions.
    /// Returns the wider definition only when the primary subchannel,
    /// primary segment alignment and puncturing agree.
    #[must_use = "reject incompatible tuning or retain the common geometry"]
    pub fn compatible(self, other: Self) -> Option<Self> {
        if self == other {
            return Some(self);
        }
        if self.primary != other.primary || self.width == other.width {
            return None;
        }
        let (small, large) = if self.width < other.width {
            (self, other)
        } else {
            (other, self)
        };
        if small.width <= Width::Mhz20 {
            return Some(large);
        }
        if small.width == Width::Mhz80P80 {
            return None;
        }
        let target = small.width.segment_khz();
        let mut width = large.width.segment_khz();
        let mut center = large.center;
        let mut punctured = large.punctured;
        let primary = large.primary.frequency_khz()?;
        while width > target {
            let bits = width / 40_000;
            if primary > center {
                center += width / 4;
                punctured >>= bits;
            } else {
                center -= width / 4;
                punctured &= (1 << bits) - 1;
            }
            width /= 2;
        }
        (small.center == center && small.punctured == punctured).then_some(large)
    }

    /// Largest contiguous, unpunctured primary-containing definition
    /// that fits the receiver's actual contiguous width ceiling. This
    /// projects a narrower hardware's tuning from an 80+80, 320 MHz
    /// or punctured AP, without authorizing any RF operation.
    ///
    /// # Errors
    /// The caller's ceiling is not a contiguous 20--320 MHz width or
    /// the original primary cannot be represented.
    pub fn primary_contiguous(self, maximum: Width) -> Result<Self, Error> {
        if matches!(maximum, Width::Legacy20 | Width::Mhz80P80) {
            return Err(Error::Geometry);
        }
        let primary = self.primary.frequency_khz().ok_or(Error::Geometry)?;
        let mut width = self.width.segment_khz();
        let mut center = self.center;
        let mut punctured = self.punctured;
        while width > maximum.segment_khz() || punctured != 0 {
            if width <= 20_000 {
                return Err(Error::Geometry);
            }
            let bits = width / 40_000;
            if primary > center {
                center += width / 4;
                punctured >>= bits;
            } else {
                center -= width / 4;
                punctured &= (1 << bits) - 1;
            }
            width /= 2;
        }
        let selected = match width {
            20_000 if self.width == Width::Legacy20 => Width::Legacy20,
            20_000 => Width::Mhz20,
            40_000 => Width::Mhz40,
            80_000 => Width::Mhz80,
            160_000 => Width::Mhz160,
            320_000 => Width::Mhz320,
            _ => return Err(Error::Geometry),
        };
        Self::new(self.primary, selected, center, None, 0)
    }

    /// Iterate all nominal subchannels in bitmap order, including punctures.
    ///
    /// The second 80 MHz segment, if present, follows the primary segment.
    pub fn nominal_subchannels(self) -> impl Iterator<Item = Subchannel> {
        let bw = self.width.segment_khz();
        let n = bw / 20_000;
        let primary = self.primary.frequency_khz();
        [Some(self.center), self.second]
            .into_iter()
            .flatten()
            .flat_map(move |center| {
                (0..n).map(move |index| {
                    let freq = center - bw / 2 + 10_000 + 20_000 * index;
                    Subchannel {
                        center_khz: freq,
                        primary: Some(freq) == primary,
                    }
                })
            })
    }

    /// Iterate only unpunctured subchannels, without allocating.
    pub fn subchannels(self) -> impl Iterator<Item = Subchannel> {
        self.nominal_subchannels()
            .enumerate()
            .filter_map(move |(index, sub)| (self.punctured & (1 << index) == 0).then_some(sub))
    }
}

pub(super) fn valid_primary(band: Band, freq: u32) -> bool {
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
#[must_use = "reject invalid puncturing bitmaps"]
pub fn valid_puncturing(width: Width, primary_index: u32, mask: u16) -> bool {
    use wireless_ieee80211::phy::{Bandwidth, valid_puncturing};
    if primary_index >= width.segment_khz() / 20_000 {
        return false;
    }
    let bandwidth = match width {
        Width::Mhz20 => Bandwidth::M20,
        Width::Mhz40 => Bandwidth::M40,
        Width::Mhz80 => Bandwidth::M80,
        Width::Mhz160 => Bandwidth::M160,
        Width::Mhz320 => Bandwidth::M320,
        _ => return mask == 0,
    };
    valid_puncturing(bandwidth, primary_index, mask)
}
