// SPDX-License-Identifier: GPL-2.0-only
//! Qualified multi-radio topology and concurrency report, derived from
//! `nl80211_put_radios` and `nl80211_put_ifcomb_data` in `OpenWrt` backports 7.2.

use super::{NEST, roles};
use crate::{
    inventory::{Physical, ProfileSource, capability::Combination},
    nl80211::{Attributes, Error, uapi as u},
};
use core::num::NonZeroU32;

/// Actual available antenna masks, not a count of streams.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AntennaMasks {
    /// Available transmit chains.
    pub tx: u32,
    /// Available receive chains.
    pub rx: u32,
}

/// Optional values from the original physical radio owner.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RadioDetails {
    /// Qualified antenna bitmask.
    pub antenna_mask: Option<NonZeroU32>,
    /// Current qualified RTS threshold (including disabled `u32::MAX`).
    pub rts_threshold: Option<NonZeroU32>,
}

fn combination(
    attrs: &mut Attributes<'_>,
    kind: u16,
    c: &Combination,
    large: bool,
    nested: u16,
) -> Result<(), Error> {
    attrs.nest(kind | nested, |a| {
        a.nest(u::NL80211_IFACE_COMB_LIMITS | nested, |limits| {
            for (i, l) in c.limits.as_slice().iter().enumerate() {
                limits.nest(
                    u16::try_from(i + 1).map_err(|_| Error::AttributeLength)?,
                    |entry| {
                        entry.u32(u::NL80211_IFACE_LIMIT_MAX, u32::from(l.max))?;
                        roles(entry, u::NL80211_IFACE_LIMIT_TYPES, l.roles)
                    },
                )?;
            }
            Ok(())
        })?;
        if c.beacon_infra_match {
            a.flag(u::NL80211_IFACE_COMB_STA_AP_BI_MATCH)?;
        }
        a.u32(u::NL80211_IFACE_COMB_NUM_CHANNELS, c.max_channels)?;
        a.u32(u::NL80211_IFACE_COMB_MAXNUM, u32::from(c.max_interfaces))?;
        if large {
            a.u32(
                u::NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS,
                u32::from(c.radar_widths),
            )?;
            a.u32(
                u::NL80211_IFACE_COMB_RADAR_DETECT_REGIONS,
                u32::from(c.radar_regions),
            )?;
        }
        if c.beacon_min_gcd != 0 {
            a.u32(u::NL80211_IFACE_COMB_BI_MIN_GCD, c.beacon_min_gcd)?;
        }
        Ok(())
    })
}

pub(super) fn combinations(
    attrs: &mut Attributes<'_>,
    kind: u16,
    list: &[Combination],
    large: bool,
    nested: u16,
) -> Result<(), Error> {
    attrs.nest(kind | nested, |all| {
        for (i, c) in list.iter().enumerate() {
            combination(
                all,
                u16::try_from(i + 1).map_err(|_| Error::AttributeLength)?,
                c,
                large,
                nested,
            )?;
        }
        Ok(())
    })
}

/// Append the split multi-radio record from the exact published profile.
///
/// Frequency ranges are physical capabilities in kHz, not regulatory grants.
/// Order is the inventory's stable radio-mask order, not a firmware-local ID.
/// Repeated range/combination attributes match the original Linux ABI.
/// Empty profiles emit nothing; failures leave the original cursor unchanged.
///
/// # Errors
/// Unrepresentable radio count or insufficient output.
pub fn append_radio_topology(
    attrs: &mut Attributes<'_>,
    profile: &impl ProfileSource,
    mut details: impl FnMut(Physical) -> RadioDetails,
) -> Result<(), Error> {
    let count = profile.radios().count();
    if count == 0 {
        return Ok(());
    }
    if count > u32::BITS as usize {
        return Err(Error::AttributeLength);
    }
    attrs.transaction(|attrs| {
        attrs.nest(u::NL80211_ATTR_WIPHY_RADIOS | NEST, |all| {
            for (index, radio) in profile.radios().enumerate() {
                let info = details(radio.id);
                all.nest(
                    u16::try_from(index).map_err(|_| Error::AttributeLength)? | NEST,
                    |a| {
                        a.u32(
                            u::NL80211_WIPHY_RADIO_ATTR_INDEX,
                            u32::try_from(index).map_err(|_| Error::AttributeLength)?,
                        )?;
                        if let Some(rts) = info.rts_threshold {
                            a.u32(u::NL80211_WIPHY_RADIO_ATTR_RTS_THRESHOLD, rts.get())?;
                        }
                        if let Some(mask) = info.antenna_mask {
                            a.u32(u::NL80211_WIPHY_RADIO_ATTR_ANTENNA_MASK, mask.get())?;
                        }
                        for range in radio.frequencies {
                            a.nest(u::NL80211_WIPHY_RADIO_ATTR_FREQ_RANGE | NEST, |f| {
                                f.u32(u::NL80211_WIPHY_RADIO_FREQ_ATTR_START, range.low)?;
                                f.u32(u::NL80211_WIPHY_RADIO_FREQ_ATTR_END, range.high)
                            })?;
                        }
                        for c in radio.combinations {
                            combination(
                                a,
                                u::NL80211_WIPHY_RADIO_ATTR_INTERFACE_COMBINATION,
                                c,
                                true,
                                NEST,
                            )?;
                        }
                        Ok(())
                    },
                )?;
            }
            Ok(())
        })?;
        combinations(
            attrs,
            u::NL80211_ATTR_WIPHY_INTERFACE_COMBINATIONS,
            profile.combinations(),
            true,
            NEST,
        )
    })
}
