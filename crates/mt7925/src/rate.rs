// SPDX-License-Identifier: GPL-2.0-only
//! Normalize the common Connac3 rate fields without creating a completion
//! record or inferring missing TX parameters from a received packet.

use core::num::NonZeroU32;
use wireless_ieee80211::{
    channel::Band,
    phy::{Allocation, Bandwidth},
};
use wireless_mac80211::rate_quality::{self, Format, Index, Phy};

use crate::{
    legacy::{self, Modulation},
    mac_rx::{self, Error, Mode, Width},
    mac_txs::Rate,
};

impl mac_rx::Phy {
    /// Normalize this receive vector for an observed link rate. Only a
    /// single-user HE PPDU identifies a full HE allocation here.
    ///
    /// # Errors
    /// The band or descriptor fields are inconsistent or unsupported.
    pub fn quality_rate(self, band: Band) -> Result<rate_quality::Rate, Error> {
        let mut rate = normalized(
            Rate {
                mode: self.mode,
                index: self.rate,
                streams: self.streams,
                width: self.width,
                stbc: self.stbc != 0,
                dcm: self.dcm,
            },
            band,
        )?;
        rate.gi_ns = match (rate.phy, self.gi) {
            (Phy::Ht | Phy::Vht | Phy::He | Phy::Eht, 0) => NonZeroU32::new(800),
            (Phy::Ht | Phy::Vht, 1) => NonZeroU32::new(400),
            (Phy::He | Phy::Eht, 1) => NonZeroU32::new(1600),
            (Phy::He | Phy::Eht, 2) => NonZeroU32::new(3200),
            _ => None,
        };
        if self.mode == Mode::HeSu {
            rate.allocation = Some(Allocation::Full(match self.width {
                Width::Mhz20 => Bandwidth::M20,
                Width::Mhz40 => Bandwidth::M40,
                Width::Mhz80 => Bandwidth::M80,
                Width::Mhz160 => Bandwidth::M160,
                Width::Mhz320 | Width::HeRu106 => return Err(Error::Rate),
            }));
        }
        Ok(rate)
    }

    /// Strongest measured power in mBm and per-chain dBm. Exclude antennas
    /// outside the hardware mask and unavailable or reserved RCPI codes.
    #[must_use = "use only the measured active chains"]
    pub fn received_power(self, antennas: u8) -> Option<(i32, [Option<i8>; 8])> {
        let samples = |index: usize| {
            let value = *self.rcpi.get(index)?;
            (antennas & (1 << index) != 0 && value <= 220).then_some(i16::from(value) - 220)
        };
        let best = (0..self.rcpi.len()).filter_map(samples).max()?;
        let chains = core::array::from_fn(|i| i8::try_from(samples(i)?.div_euclid(2)).ok());
        Some((i32::from(best) * 50, chains))
    }
}

fn legacy_rate(mode: Mode, index: u8, band: Band) -> Result<(Phy, Option<Format>, Index), Error> {
    // The 6 GHz band table is an nl80211 representation, not a legacy
    // transmission capability. Never map unknown codes to a fallback rate.
    if !matches!(band, Band::Ghz2 | Band::Ghz5) {
        return Err(Error::Rate);
    }
    let short = mode == Mode::Cck && index & 4 != 0;
    let rate = legacy::rates(band)
        .iter()
        .find(|rate| match (mode, rate.modulation) {
            (Mode::Cck, Modulation::Cck) => {
                u16::from(index) == if short { rate.short() } else { rate.hardware() }
            }
            (Mode::Ofdm, Modulation::Ofdm) => u16::from(index) | 0x100 == rate.hardware(),
            _ => false,
        })
        .ok_or(Error::Rate)?;
    let (phy, format) = if mode == Mode::Cck {
        (
            Phy::Dsss,
            if short {
                Some(Format::LegacyShort)
            } else {
                Some(Format::LegacyLong)
            },
        )
    } else {
        (Phy::Ofdm, None)
    };
    Ok((
        phy,
        format,
        Index::Legacy(NonZeroU32::new(u32::from(rate.bitrate)).ok_or(Error::Rate)?),
    ))
}

/// Normalize the rate fields shared by RX and TX descriptors.
///
/// # Errors
/// The band or descriptor fields are inconsistent or unsupported.
pub fn normalized(rate: Rate, band: Band) -> Result<rate_quality::Rate, Error> {
    use rate_quality::Mode as Scheduling;
    if !matches!(band, Band::Ghz2 | Band::Ghz5 | Band::Ghz6)
        || (band == Band::Ghz6 && matches!(rate.mode, Mode::Ht | Mode::HtGreenfield | Mode::Vht))
    {
        return Err(Error::Rate);
    }
    let (phy, format, index, mode) = match rate.mode {
        Mode::Cck | Mode::Ofdm => {
            if rate.streams != 1 {
                return Err(Error::Rate);
            }
            let (phy, format, index) = legacy_rate(rate.mode, rate.index, band)?;
            (phy, format, index, Some(Scheduling::Su))
        }
        Mode::Ht | Mode::HtGreenfield => {
            if rate.streams != rate.index / 8 + 1 {
                return Err(Error::Rate);
            }
            (
                Phy::Ht,
                if rate.mode == Mode::Ht {
                    Some(Format::HtMixed)
                } else {
                    Some(Format::HtGreenfield)
                },
                Index::Mcs(rate.index % 8),
                Some(Scheduling::Su),
            )
        }
        Mode::Vht => (Phy::Vht, Some(Format::Vht), Index::Mcs(rate.index), None),
        Mode::HeSu => (
            Phy::He,
            Some(Format::HeSu),
            Index::Mcs(rate.index),
            Some(Scheduling::Su),
        ),
        Mode::HeExtended => (
            Phy::He,
            Some(Format::HeExtended),
            Index::Mcs(rate.index),
            Some(Scheduling::Su),
        ),
        Mode::HeMu => (Phy::He, Some(Format::HeMu), Index::Mcs(rate.index), None),
        Mode::HeTrigger => (
            Phy::He,
            Some(Format::HeTrigger),
            Index::Mcs(rate.index),
            Some(Scheduling::Trigger),
        ),
        Mode::EhtSu => (
            Phy::Eht,
            Some(Format::EhtMu),
            Index::Mcs(rate.index),
            Some(Scheduling::Su),
        ),
        Mode::EhtMu => (Phy::Eht, Some(Format::EhtMu), Index::Mcs(rate.index), None),
        Mode::EhtTrigger => (
            Phy::Eht,
            Some(Format::EhtTrigger),
            Index::Mcs(rate.index),
            Some(Scheduling::Trigger),
        ),
    };
    let width = match rate.width {
        Width::Mhz20 => 20,
        Width::Mhz40 => 40,
        Width::Mhz80 => 80,
        Width::Mhz160 => 160,
        Width::Mhz320 => 320,
        Width::HeRu106 => return Err(Error::Rate),
    };
    let qualified = rate_quality::Rate {
        format,
        phy,
        index,
        nss: NonZeroU32::new(u32::from(rate.streams)),
        gi_ns: None,
        width_mhz: NonZeroU32::new(width),
        allocation: None,
        mode,
        ldpc: None,
        stbc: Some(rate.stbc),
        dcm: (phy == Phy::He).then_some(rate.dcm),
        beamformed: None,
    };
    if qualified.valid() {
        Ok(qualified)
    } else {
        Err(Error::Rate)
    }
}
