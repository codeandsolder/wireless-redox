// SPDX-License-Identifier: GPL-2.0-only
//! Channel-number to center-frequency mapping, independent of regulatory
//! permission or radio capabilities.
//!
//! Derived from Linux net/wireless/util.c `ieee80211_channel_to_freq_khz`
//! (see docs/reference.md). The inverse requires a band and an exact grid point.

/// IEEE 802.11 frequency band.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Band {
    /// 2.4 GHz radio band.
    Ghz2,
    /// 5 GHz band, including the special 4.9 GHz channel mapping.
    Ghz5,
    /// 6 GHz band with its special channel-two frequency.
    Ghz6,
    /// 60 GHz directional multi-gigabit band.
    Ghz60,
    /// Sub-1 GHz channel mapping.
    S1G,
    /// Light communication channel-number mapping.
    LightCommunication,
}

/// Channel number with an explicit band, preventing 2/5/6 GHz ambiguity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    /// Frequency band used to interpret the channel number.
    pub band: Band,
    /// IEEE channel number within that band's grid.
    pub number: u16,
}

impl Channel {
    /// Center frequency in kHz. Not a regulatory-validity test.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub const fn frequency_khz(self) -> Option<u32> {
        let n = self.number as u32;
        if n == 0 {
            return None;
        }
        match self.band {
            Band::Ghz2 | Band::LightCommunication => match n {
                1..=13 => Some(2_407_000 + n * 5_000),
                14 => Some(2_484_000),
                _ => None,
            },
            Band::Ghz5 => {
                let base = if n >= 182 && n <= 196 {
                    4_000_000
                } else {
                    5_000_000
                };
                Some(base + n * 5_000)
            }
            Band::Ghz6 => match n {
                2 => Some(5_935_000),
                1..=253 => Some(5_950_000 + n * 5_000),
                _ => None,
            },
            Band::Ghz60 => match n {
                1..=6 => Some(56_160_000 + n * 2_160_000),
                _ => None,
            },
            Band::S1G => Some(902_000 + n * 500),
        }
    }

    /// Inverse on an exact center-frequency grid in the requested band.
    #[must_use = "the returned protocol value is not otherwise applied"]
    pub fn from_frequency_khz(band: Band, freq: u32) -> Option<Self> {
        fn grid(freq: u32, base: u32, step: u32) -> Option<u16> {
            let delta = freq.checked_sub(base)?;
            if !delta.is_multiple_of(step) {
                return None;
            }
            u16::try_from(delta / step).ok()
        }
        let number = match band {
            Band::Ghz2 | Band::LightCommunication if freq == 2_484_000 => 14,
            Band::Ghz2 | Band::LightCommunication => grid(freq, 2_407_000, 5_000)?,
            Band::Ghz5 if (4_910_000..=4_980_000).contains(&freq) => grid(freq, 4_000_000, 5_000)?,
            Band::Ghz5 => grid(freq, 5_000_000, 5_000)?,
            Band::Ghz6 if freq == 5_935_000 => 2,
            Band::Ghz6 => grid(freq, 5_950_000, 5_000)?,
            Band::Ghz60 => grid(freq, 56_160_000, 2_160_000)?,
            Band::S1G => grid(freq, 902_000, 500)?,
        };
        let channel = Self { band, number };
        (channel.frequency_khz() == Some(freq)).then_some(channel)
    }
}

/// Union of 20 MHz primary-channel spectrum intervals in kHz.
///
/// Input is the physical 2.4/5/6 GHz channel inventory in ascending
/// frequency order. Touching or overlapping intervals merge; gaps remain.
/// This describes physical geometry, not regulatory permission or support
/// for any particular wider channel.
pub fn spectral_ranges_20mhz(
    channels: impl Iterator<Item = Channel>,
) -> impl Iterator<Item = (u32, u32)> {
    let mut centers = channels.filter_map(Channel::frequency_khz).peekable();
    core::iter::from_fn(move || {
        let first = centers.next()?;
        let low = first - 10_000;
        let mut high = first + 10_000;
        while let Some(&next) = centers.peek() {
            if next - 10_000 > high {
                break;
            }
            high = high.max(next + 10_000);
            let _ = centers.next();
        }
        Some((low, high))
    })
}
