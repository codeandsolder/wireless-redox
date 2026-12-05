// SPDX-License-Identifier: GPL-2.0-only
//! Handler-level scalar, nested and secret-bearing borrowed attributes.
use core::{fmt, num::NonZeroU32};

use crate::{
    inventory::{LINK_COUNT, Selector},
    nl80211::{
        decoder::{Attribute, Request},
        uapi as u,
    },
    regulatory::{ChannelDef, Width},
};
use wireless_ieee80211::channel::{Band, Channel};

use super::{Error, Result};

/// Borrowed key or authentication material. Debug deliberately never prints bytes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Secret<'a>(&'a [u8]);

impl<'a> Secret<'a> {
    /// Borrow the original secret; the transport erases its message owner.
    #[must_use = "transfer the exact material to the secret owner"]
    pub const fn bytes(self) -> &'a [u8] {
        self.0
    }
}

impl fmt::Debug for Secret<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

pub(super) trait Get<'a> {
    fn attr(&self, kind: u16) -> Option<Attribute<'a>>;

    fn flag(&self, kind: u16) -> bool {
        self.attr(kind).is_some()
    }
    fn bytes(&self, kind: u16) -> Option<&'a [u8]> {
        self.attr(kind).map(Attribute::bytes)
    }
    fn secret(&self, kind: u16) -> Option<Secret<'a>> {
        self.bytes(kind).map(Secret)
    }
    fn u8(&self, kind: u16) -> Result<Option<u8>> {
        self.attr(kind)
            .map(|a| a.u8().ok_or_else(|| Error::bad(a)))
            .transpose()
    }
    fn u16(&self, kind: u16) -> Result<Option<u16>> {
        self.attr(kind)
            .map(|a| a.u16().ok_or_else(|| Error::bad(a)))
            .transpose()
    }
    fn u32(&self, kind: u16) -> Result<Option<u32>> {
        self.attr(kind)
            .map(|a| a.u32().ok_or_else(|| Error::bad(a)))
            .transpose()
    }
    fn u64(&self, kind: u16) -> Result<Option<u64>> {
        self.attr(kind)
            .map(|a| a.u64().ok_or_else(|| Error::bad(a)))
            .transpose()
    }
    fn mac(&self, kind: u16) -> Result<Option<[u8; 6]>> {
        self.attr(kind)
            .map(|a| {
                a.bytes()
                    .first_chunk::<6>()
                    .copied()
                    .ok_or_else(|| Error::bad(a))
            })
            .transpose()
    }
    fn string(&self, kind: u16) -> Result<Option<&'a [u8]>> {
        self.attr(kind)
            .map(|a| a.nul_string().ok_or_else(|| Error::bad(a)))
            .transpose()
    }
}

impl<'a> Get<'a> for Request<'a, '_> {
    fn attr(&self, kind: u16) -> Option<Attribute<'a>> {
        self.get(kind)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Nested<'a>(pub Attribute<'a>);

impl<'a> Get<'a> for Nested<'a> {
    fn attr(&self, kind: u16) -> Option<Attribute<'a>> {
        self.0.children().filter(|a| a.kind() == kind).last()
    }
}

pub(super) fn required<T>(value: Option<T>) -> Result<T> {
    value.ok_or(Error::INVALID)
}

pub(super) fn selector<'a>(attrs: &impl Get<'a>) -> Result<Selector> {
    Ok(Selector {
        wiphy: attrs.u32(u::NL80211_ATTR_WIPHY)?,
        wdev: attrs.u64(u::NL80211_ATTR_WDEV)?,
        ifindex: attrs
            .u32(u::NL80211_ATTR_IFINDEX)?
            .map(|v| NonZeroU32::new(v).ok_or(Error::NO_DEVICE))
            .transpose()?,
    })
}

pub(super) fn link_number<'a>(attrs: &impl Get<'a>) -> Result<Option<u8>> {
    let id = attrs.u8(u::NL80211_ATTR_MLO_LINK_ID)?;
    if id.is_some_and(|id| id >= LINK_COUNT) {
        return Err(Error::INVALID);
    }
    Ok(id)
}

pub(super) fn unicast(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

pub(super) fn mhz(value: u32) -> Result<u32> {
    value.checked_mul(1000).ok_or(Error::INVALID)
}

pub(super) fn frequency<'a>(attrs: &impl Get<'a>, main: u16, offset: u16) -> Result<Option<u32>> {
    let value = attrs.u32(main)?;
    let delta = attrs.u32(offset)?.unwrap_or(0);
    match value {
        Some(value) => Ok(Some(mhz(value)?.checked_add(delta).ok_or(Error::INVALID)?)),
        None if delta != 0 => Err(Error::INVALID),
        None => Ok(None),
    }
}

pub(super) fn primary(frequency: u32) -> Result<Channel> {
    let band = match frequency {
        2_400_000..=2_500_000 => Band::Ghz2,
        4_900_000..=5_895_000 => Band::Ghz5,
        5_925_000..=7_125_000 => Band::Ghz6,
        _ => return Err(Error::UNSUPPORTED),
    };
    Channel::from_frequency_khz(band, frequency).ok_or(Error::INVALID)
}

/// Parse the original channel geometry without independently granting RF use.
pub(super) fn chandef<'a>(attrs: &impl Get<'a>) -> Result<ChannelDef> {
    let freq = required(frequency(
        attrs,
        u::NL80211_ATTR_WIPHY_FREQ,
        u::NL80211_ATTR_WIPHY_FREQ_OFFSET,
    )?)?;
    let channel = primary(freq)?;
    let first = frequency(
        attrs,
        u::NL80211_ATTR_CENTER_FREQ1,
        u::NL80211_ATTR_CENTER_FREQ1_OFFSET,
    )?;
    let second = attrs
        .u32(u::NL80211_ATTR_CENTER_FREQ2)?
        .map(mhz)
        .transpose()?;
    let legacy = attrs.u32(u::NL80211_ATTR_WIPHY_CHANNEL_TYPE)?;
    let (width, center) = if let Some(legacy) = legacy {
        match legacy {
            0 => (Width::Legacy20, freq),
            1 => (Width::Mhz20, freq),
            2 => (
                Width::Mhz40,
                freq.checked_sub(10_000).ok_or(Error::INVALID)?,
            ),
            3 => (
                Width::Mhz40,
                freq.checked_add(10_000).ok_or(Error::INVALID)?,
            ),
            _ => return Err(Error::INVALID),
        }
    } else {
        let width = match attrs.u32(u::NL80211_ATTR_CHANNEL_WIDTH)?.unwrap_or(0) {
            0 => Width::Legacy20,
            1 => Width::Mhz20,
            2 => Width::Mhz40,
            3 => Width::Mhz80,
            4 => Width::Mhz80P80,
            5 => Width::Mhz160,
            13 => Width::Mhz320,
            _ => return Err(Error::UNSUPPORTED),
        };
        (width, first.unwrap_or(freq))
    };
    if legacy.is_some() && first.is_some_and(|value| value != center) {
        return Err(Error::INVALID);
    }
    let punctured = u16::try_from(attrs.u32(u::NL80211_ATTR_PUNCT_BITMAP)?.unwrap_or(0))
        .map_err(|_| Error::INVALID)?;
    ChannelDef::new(
        channel,
        width,
        center,
        second.filter(|&value| value != 0),
        punctured,
    )
    .map_err(|_| Error::INVALID)
}
