// SPDX-License-Identifier: GPL-2.0-only
//! AP request geometry and beacon templates.
use super::{
    ApState, Error, Limits, LinkTarget, Policy, Result, Target,
    attributes::{Get, Nested, chandef, required},
    station::{self, Crypto},
};
use crate::{
    inventory::capability::Role,
    nl80211::{
        decoder::{Attribute, Request},
        uapi as u,
    },
    regulatory::ChannelDef,
    spatial_reuse::ControlConfig,
};
use wireless_mac80211::ap::BeaconTemplate;

/// Beacon update; missing fields preserve the owner's existing template.
#[derive(Clone, Copy, Debug)]
pub struct Beacon<'a> {
    /// Beacon head.
    pub head: Option<&'a [u8]>,
    /// Beacon tail.
    pub tail: Option<&'a [u8]>,
    /// Extra beacon IEs.
    pub ies: Option<&'a [u8]>,
    /// Probe-response IEs.
    pub probe_ies: Option<&'a [u8]>,
    /// Association-response IEs.
    pub assoc_ies: Option<&'a [u8]>,
    /// Complete probe response.
    pub probe_response: Option<&'a [u8]>,
}

impl<'a> Beacon<'a> {
    /// Validate the resulting frame template against the shared AP layer.
    /// # Errors
    /// Missing head or invalid beacon geometry.
    pub fn template(self, previous: Option<BeaconTemplate<'a>>) -> Result<BeaconTemplate<'a>> {
        BeaconTemplate::new(
            self.head
                .or_else(|| previous.map(BeaconTemplate::head))
                .ok_or(Error::INVALID)?,
            self.tail
                .or_else(|| previous.map(BeaconTemplate::tail))
                .unwrap_or_default(),
        )
        .map_err(|_| Error::INVALID)
    }
}
fn beacon<'a>(attrs: &impl Get<'a>) -> Beacon<'a> {
    Beacon {
        head: attrs.bytes(u::NL80211_ATTR_BEACON_HEAD),
        tail: attrs.bytes(u::NL80211_ATTR_BEACON_TAIL),
        ies: attrs.bytes(u::NL80211_ATTR_IE),
        probe_ies: attrs.bytes(u::NL80211_ATTR_IE_PROBE_RESP),
        assoc_ies: attrs.bytes(u::NL80211_ATTR_IE_ASSOC_RESP),
        probe_response: attrs.bytes(u::NL80211_ATTR_PROBE_RESP),
    }
}

/// Start AP parameters.
#[derive(Clone, Copy, Debug)]
pub struct Start<'a> {
    /// Target interface.
    pub target: Target,
    /// Exact link selection.
    pub link: LinkTarget,
    /// Requested channel, or retain an existing qualified channel.
    pub channel: Option<ChannelDef>,
    /// Beacon interval in TU.
    pub interval: u16,
    /// Nonzero DTIM period.
    pub dtim: u8,
    /// Original SSID.
    pub ssid: Option<&'a [u8]>,
    /// Hidden SSID encoding mode.
    pub hidden: u32,
    /// Initial template.
    pub beacon: Beacon<'a>,
    /// Requested security policy.
    pub crypto: Crypto<'a>,
    /// Authentication algorithm, or automatic.
    pub auth: Option<u32>,
    /// Original typed spatial reuse control request; hardware application is separately qualified.
    pub spatial_reuse: Option<ControlConfig>,
}

/// Channel switch request and original countdown offsets.
#[derive(Clone, Copy, Debug)]
pub struct Switch<'a> {
    /// Target interface.
    pub target: Target,
    /// Selected link.
    pub link: LinkTarget,
    /// Destination geometry; not a regulatory grant.
    pub channel: ChannelDef,
    /// CSA countdown.
    pub count: u8,
    /// Block transmission until the switch.
    pub block_tx: bool,
    /// Template during switch.
    pub during: Beacon<'a>,
    /// Template after switch.
    pub after: Beacon<'a>,
    /// Native-endian u16 countdown offsets into beacon tail.
    pub offsets: &'a [u8],
    /// Native-endian u16 countdown offsets into probe response.
    pub probe_offsets: &'a [u8],
}

pub(super) const fn check_role(target: Target) -> Result<()> {
    if matches!(target.interface.spec.role, Role::Ap | Role::P2pGo) {
        Ok(())
    } else {
        Err(Error::UNSUPPORTED)
    }
}

pub(super) fn start<'a>(
    attrs: &Request<'a, '_>,
    target: Target,
    link: LinkTarget,
    limits: Limits<'_>,
    policy: &impl Policy,
) -> Result<Start<'a>> {
    check_role(target)?;
    match policy.ap_state(target, link) {
        ApState::Busy => return Err(Error::BUSY),
        ApState::Running => return Err(Error::ALREADY),
        ApState::Idle => (),
    }
    start_fields(attrs, target, link, limits)
}

/// Decode the immutable fields of an already accepted original start.
/// Only the owner can revalidate the current activation and phase.
pub(crate) fn start_fields<'a>(
    attrs: &Request<'a, '_>,
    target: Target,
    link: LinkTarget,
    limits: Limits<'_>,
) -> Result<Start<'a>> {
    if attrs.flag(u::NL80211_ATTR_TX_RATES) {
        return Err(Error::UNSUPPORTED);
    }
    let interval = u16::try_from(required(attrs.u32(u::NL80211_ATTR_BEACON_INTERVAL)?)?)
        .map_err(|_| Error::INVALID)?;
    let dtim = u8::try_from(required(attrs.u32(u::NL80211_ATTR_DTIM_PERIOD)?)?)
        .map_err(|_| Error::INVALID)?;
    if !(10..=10000).contains(&interval) || dtim == 0 {
        return Err(Error::INVALID);
    }
    let ssid = attrs.bytes(u::NL80211_ATTR_SSID);
    if ssid.is_some_and(|s| s.is_empty() || s.len() > 32)
        || (link.number().is_some() && ssid.is_none())
    {
        return Err(Error::INVALID);
    }
    let hidden = attrs.u32(u::NL80211_ATTR_HIDDEN_SSID)?.unwrap_or(0);
    if hidden > 2 {
        return Err(Error::INVALID);
    }
    let auth = attrs.u32(u::NL80211_ATTR_AUTH_TYPE)?;
    if auth.is_some_and(|a| a >= 10 || limits.ap_auth_mask & (1 << a) == 0) {
        return Err(Error::INVALID);
    }
    let beacon = beacon(attrs);
    beacon.template(None)?;
    Ok(Start {
        target,
        link,
        channel: attrs
            .flag(u::NL80211_ATTR_WIPHY_FREQ)
            .then(|| chandef(attrs))
            .transpose()?,
        interval,
        dtim,
        ssid,
        hidden,
        beacon,
        crypto: station::crypto(attrs, limits)?,
        auth,
        spatial_reuse: ControlConfig::from_request(attrs).map_err(|_| Error::INVALID)?,
    })
}

pub(crate) fn update_fields<'a>(attrs: &Request<'a, '_>) -> Result<Beacon<'a>> {
    if attrs.flag(u::NL80211_ATTR_TX_RATES) {
        return Err(Error::UNSUPPORTED);
    }
    Ok(beacon(attrs))
}

pub(super) fn update<'a>(
    attrs: &Request<'a, '_>,
    target: Target,
    link: LinkTarget,
    policy: &impl Policy,
) -> Result<Beacon<'a>> {
    check_role(target)?;
    if policy.ap_state(target, link) != ApState::Running {
        return Err(Error::INVALID);
    }
    update_fields(attrs)
}
fn offsets<'a>(attr: Option<Attribute<'a>>, region: Option<&[u8]>, count: u8) -> Result<&'a [u8]> {
    let bytes = attr.map_or(&[][..], Attribute::bytes);
    if bytes.len() % 2 != 0 {
        return Err(Error::INVALID);
    }
    for offset in bytes.as_chunks::<2>().0 {
        let offset = usize::from(u16::from_ne_bytes([offset[0], offset[1]]));
        if region.and_then(|r| r.get(offset)).copied() != Some(count) {
            return Err(Error::INVALID);
        }
    }
    Ok(bytes)
}
pub(super) fn switch<'a>(
    attrs: &Request<'a, '_>,
    target: Target,
    link: LinkTarget,
    policy: &impl Policy,
) -> Result<Switch<'a>> {
    check_role(target)?;
    if policy.ap_state(target, link) != ApState::Running {
        return Err(Error::INVALID);
    }
    let count = u8::try_from(required(attrs.u32(u::NL80211_ATTR_CH_SWITCH_COUNT)?)?)
        .map_err(|_| Error::INVALID)?;
    let nested = Nested(required(attrs.attr(u::NL80211_ATTR_CSA_IES))?);
    let during = beacon(&nested);
    let after = beacon(attrs);
    during.template(None)?;
    after.template(None)?;
    let offsets = offsets(
        nested.attr(u::NL80211_ATTR_CNTDWN_OFFS_BEACON),
        during.tail,
        count,
    )?;
    if offsets.is_empty() {
        return Err(Error::INVALID);
    }
    let probe_offsets = self::offsets(
        nested.attr(u::NL80211_ATTR_CNTDWN_OFFS_PRESP),
        during.probe_response,
        count,
    )?;
    Ok(Switch {
        target,
        link,
        channel: chandef(attrs)?,
        count,
        block_tx: attrs.flag(u::NL80211_ATTR_CH_SWITCH_BLOCK_TX),
        during,
        after,
        offsets,
        probe_offsets,
    })
}
/// Partial BSS parameter update. Absent fields leave the active value alone.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BssParameters<'a> {
    /// Require support for every requested field.
    pub strict: bool,
    /// CTS protection for the BSS.
    pub cts_protection: Option<bool>,
    /// Short preamble for 2.4 GHz legacy rates.
    pub short_preamble: Option<bool>,
    /// Short slot time.
    pub short_slot_time: Option<bool>,
    /// Basic rates in the original 500 kbit/s octet encoding.
    pub basic_rates: Option<&'a [u8]>,
    /// Bridge isolation between associated stations.
    pub isolate: Option<bool>,
    /// BSS HT operating mode bits.
    pub ht_operation: Option<u16>,
    /// P2P GO `CTWindow` in time units.
    pub p2p_ctwindow: Option<u8>,
    /// P2P GO opportunistic power save.
    pub p2p_oppps: Option<bool>,
}

impl<'a> BssParameters<'a> {
    pub(super) fn parse(attrs: &Request<'a, '_>, target: Target) -> Result<Self> {
        check_role(target)?;
        let p2p_ctwindow = attrs.u8(u::NL80211_ATTR_P2P_CTWINDOW)?;
        let p2p_oppps = attrs.u8(u::NL80211_ATTR_P2P_OPPPS)?.map(|value| value != 0);
        if target.interface.spec.role != Role::P2pGo
            && (p2p_ctwindow.is_some() || p2p_oppps.is_some())
        {
            return Err(Error::INVALID);
        }
        let basic_rates = attrs.bytes(u::NL80211_ATTR_BSS_BASIC_RATES);
        if basic_rates.is_some_and(|rates| rates.iter().any(|rate| matches!(rate, 0 | 0x80))) {
            return Err(Error::INVALID);
        }
        let boolean = |kind| attrs.u8(kind).map(|value| value.map(|value| value != 0));
        Ok(Self {
            strict: attrs.flag(u::NL80211_ATTR_BSS_PARAM),
            cts_protection: boolean(u::NL80211_ATTR_BSS_CTS_PROT)?,
            short_preamble: boolean(u::NL80211_ATTR_BSS_SHORT_PREAMBLE)?,
            short_slot_time: boolean(u::NL80211_ATTR_BSS_SHORT_SLOT_TIME)?,
            basic_rates,
            isolate: boolean(u::NL80211_ATTR_AP_ISOLATE)?,
            ht_operation: attrs.u16(u::NL80211_ATTR_BSS_HT_OPMODE)?,
            p2p_ctwindow,
            p2p_oppps,
        })
    }
}
