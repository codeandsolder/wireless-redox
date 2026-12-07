// SPDX-License-Identifier: GPL-2.0-only
//! Checked scan request lists and handoff to the existing scan owner.

use super::{
    Error, Limits, Policy, Result, ScanChannel, Target,
    attributes::{Get, mhz},
};
use crate::inventory::capability::Role;
use crate::nl80211::{
    decoder::{Attribute, Request},
    uapi as u,
};

/// Explicit channel list or all qualified channels.
#[derive(Clone, Copy, Debug)]
pub enum Channels<'a> {
    /// Enumerate the wiphy's qualified channel inventory.
    All,
    /// Original nested u32 frequency list.
    Explicit {
        /// Checked nested list.
        list: Attribute<'a>,
        /// Frequencies are already in kHz.
        khz: bool,
    },
}

/// Borrowed scan parameters. The owner copies them into its actual work buffer.
#[derive(Clone, Copy, Debug)]
pub struct Scan<'a> {
    /// Exact running interface incarnation.
    pub target: Target,
    /// Requested frequencies.
    pub channels: Channels<'a>,
    /// Optional list of SSID elements; absent or empty means passive.
    pub ssids: Option<Attribute<'a>>,
    /// Additional probe request information elements.
    pub ies: &'a [u8],
    /// Checked scan flags.
    pub flags: u32,
    /// Directed probe target, broadcast by default.
    pub bssid: [u8; 6],
    /// Random address and mask when requested.
    pub random: Option<([u8; 6], [u8; 6])>,
    /// Optional per-channel dwell request.
    pub duration_tu: Option<u16>,
    /// Require the dwell duration rather than treating it as a hint.
    pub mandatory_duration: bool,
    /// Optional supported rate masks, indexed by band.
    pub rates: Option<Attribute<'a>>,
    /// Suppress CCK probe transmissions.
    pub no_cck: bool,
    /// Requested TSF reporting link.
    pub tsf_link: Option<u8>,
}

impl<'a> Scan<'a> {
    /// Iterate exact SSID octets including the wildcard empty entry.
    pub fn ssids(self) -> impl Iterator<Item = &'a [u8]> {
        self.ssids
            .into_iter()
            .flat_map(Attribute::children)
            .map(Attribute::bytes)
    }

    /// Whether no active probe SSIDs were supplied.
    #[must_use = "do not send probes for passive requests"]
    pub fn passive(self) -> bool {
        self.ssids().next().is_none()
    }

    /// Enumerate currently eligible frequencies; admission was checked at
    /// preparation. Recheck regulatory ownership when reserving actual work.
    pub fn frequencies<'p>(self, policy: &'p impl Policy) -> impl Iterator<Item = u32> + 'p
    where
        'a: 'p,
    {
        let all = matches!(self.channels, Channels::All);
        let explicit = match self.channels {
            Channels::All => None,
            Channels::Explicit { list, khz } => Some((list, khz)),
        };
        policy
            .scan_frequencies(self.target.id().wiphy())
            .filter(move |_| all)
            .chain(explicit.into_iter().flat_map(|(list, khz)| {
                list.children().filter_map(move |a| {
                    a.u32()
                        .and_then(|v| if khz { Some(v) } else { v.checked_mul(1000) })
                })
            }))
            .filter(move |f| policy.scan_channel(self.target.id(), *f) == ScanChannel::Available)
    }
}

pub(super) fn parse<'a>(
    attrs: &Request<'a, '_>,
    target: Target,
    limits: Limits<'_>,
    policy: &impl Policy,
) -> Result<Scan<'a>> {
    if matches!(target.interface.spec.role, Role::Nan | Role::Pd) {
        return Err(Error::UNSUPPORTED);
    }
    if policy.scan_busy(target.id().wiphy()) {
        return Err(Error::BUSY);
    }
    let flags = attrs.u32(u::NL80211_ATTR_SCAN_FLAGS)?.unwrap_or(0);
    if flags & !limits.scan_flags != 0
        || (flags & (1 << 3) != 0 && policy.interface_state(target.id()).connected)
    {
        return Err(Error::UNSUPPORTED);
    }
    let ssids = attrs.attr(u::NL80211_ATTR_SCAN_SSIDS);
    if let Some(list) = ssids
        && (list.children().count() > usize::from(limits.scan_ssids)
            || list.children().any(|a| a.bytes().len() > 32))
    {
        return Err(Error::INVALID);
    }
    let ies = attrs.bytes(u::NL80211_ATTR_IE).unwrap_or_default();
    if ies.len() > usize::from(limits.scan_ie_bytes) {
        return Err(Error::INVALID);
    }
    let channels = channels(attrs);
    if matches!(channels, Channels::Explicit { khz: true, .. })
        && limits.scan_flags & (1 << 13) == 0
    {
        return Err(Error::UNSUPPORTED);
    }
    let mut count = 0usize;
    let mut busy = false;
    let mut check = |frequency| -> Result<()> {
        match policy.scan_channel(target.id(), frequency) {
            ScanChannel::Unknown => Err(Error::INVALID),
            ScanChannel::Disabled => Ok(()),
            ScanChannel::OffchannelBusy => {
                busy = true;
                count += 1;
                Ok(())
            }
            ScanChannel::Available => {
                count += 1;
                Ok(())
            }
        }
    };
    match channels {
        Channels::All => {
            for frequency in policy.scan_frequencies(target.id().wiphy()) {
                check(frequency)?;
            }
        }
        Channels::Explicit { list, khz } => {
            // nl80211 validate_scan_freqs rejects duplicate frequencies and
            // requires an exact u32 payload, including disabled channels.
            // Check each known channel before extending the duplicate search,
            // so unknown input cannot create an unbounded quadratic scan.
            for (i, attr) in list.children().enumerate() {
                if attr.bytes().len() != 4 {
                    return Err(Error::INVALID);
                }
                let value = attr.u32().ok_or_else(|| Error::bad(attr))?;
                check(if khz { value } else { mhz(value)? })?;
                if list
                    .children()
                    .take(i)
                    .any(|prior| prior.u32() == Some(value))
                {
                    return Err(Error::INVALID);
                }
            }
        }
    }
    if count == 0 {
        return Err(Error::INVALID);
    }
    if busy {
        return Err(Error::BUSY);
    }
    fields(attrs, target, channels)
}

/// Reconstruct the accepted immutable scan description without repeating
/// dynamic admission. Only a previously accepted request may use this.
pub(crate) fn view<'a>(attrs: &Request<'a, '_>, target: Target) -> Result<Scan<'a>> {
    fields(attrs, target, channels(attrs))
}

fn channels<'a>(attrs: &Request<'a, '_>) -> Channels<'a> {
    attrs.attr(u::NL80211_ATTR_SCAN_FREQ_KHZ).map_or_else(
        || {
            attrs
                .attr(u::NL80211_ATTR_SCAN_FREQUENCIES)
                .map_or(Channels::All, |list| Channels::Explicit {
                    list,
                    khz: false,
                })
        },
        |list| Channels::Explicit { list, khz: true },
    )
}

fn fields<'a>(attrs: &Request<'a, '_>, target: Target, channels: Channels<'a>) -> Result<Scan<'a>> {
    let flags = attrs.u32(u::NL80211_ATTR_SCAN_FLAGS)?.unwrap_or(0);
    let ssids = attrs.attr(u::NL80211_ATTR_SCAN_SSIDS);
    let ies = attrs.bytes(u::NL80211_ATTR_IE).unwrap_or_default();
    let mac = attrs.mac(u::NL80211_ATTR_MAC)?;
    let mask = attrs.mac(u::NL80211_ATTR_MAC_MASK)?;
    let random = if flags & (1 << 3) != 0 {
        let mac = mac.unwrap_or([2, 0, 0, 0, 0, 0]);
        let mask = mask.unwrap_or([3, 0, 0, 0, 0, 0]);
        if mask[0] & 1 == 0 || mac[0] & 1 != 0 {
            return Err(Error::INVALID);
        }
        Some((core::array::from_fn(|i| mac[i] & mask[i]), mask))
    } else {
        None
    };
    let bssid = attrs
        .mac(u::NL80211_ATTR_BSSID)?
        .or_else(|| if random.is_none() { mac } else { None })
        .unwrap_or([255; 6]);
    let duration_tu = attrs.u16(u::NL80211_ATTR_MEASUREMENT_DURATION)?;
    let mandatory_duration =
        duration_tu.is_some() && attrs.flag(u::NL80211_ATTR_MEASUREMENT_DURATION_MANDATORY);
    Ok(Scan {
        target,
        channels,
        ssids,
        ies,
        flags,
        bssid,
        random,
        duration_tu,
        mandatory_duration,
        rates: attrs.attr(u::NL80211_ATTR_SCAN_SUPP_RATES),
        no_cck: attrs.flag(u::NL80211_ATTR_TX_NO_CCK_RATE),
        tsf_link: super::attributes::link_number(attrs)?,
    })
}
