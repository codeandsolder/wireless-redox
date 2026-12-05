// SPDX-License-Identifier: GPL-2.0-only
//! Station requests and connection-owner checks at the UAPI boundary.
use super::{
    Context, Error, InterfaceState, Limits, Result, Secret, Target,
    attributes::{Get, Nested, frequency, link_number, mhz, required, unicast},
};
use crate::{
    inventory::capability::Role,
    nl80211::{
        decoder::{Attribute, Request},
        uapi as u,
    },
};

/// Exact advertised cipher/AKM list, encoded in native-endian UAPI order.
#[derive(Clone, Copy, Debug, Default)]
pub struct Suites<'a>(&'a [u8]);

impl<'a> Suites<'a> {
    /// Iterate negotiated selector values without allocation.
    pub fn iter(self) -> impl Iterator<Item = u32> + 'a {
        self.0
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_ne_bytes)
    }
}

/// Requested cryptographic policy; no key bytes enter debug output.
#[derive(Clone, Copy, Debug)]
pub struct Crypto<'a> {
    /// Privacy requested.
    pub privacy: bool,
    /// WPA version mask.
    pub wpa_versions: u32,
    /// Allowed pairwise suites.
    pub pairwise: Suites<'a>,
    /// Group suite, if selected.
    pub group: Option<u32>,
    /// AKM suites.
    pub akms: Suites<'a>,
    /// Management protection policy: no, required, optional.
    pub mfp: u32,
    /// Negotiated control-port transport and admission policy.
    pub port: ControlPort,
    /// Request for qualified 802.1X four-way handshake offload.
    pub handshake_1x: bool,
    /// Optional PMK for qualified offload.
    pub pmk: Option<Secret<'a>>,
}

impl Crypto<'_> {
    /// Whether this request requires protected ordinary data.
    #[must_use = "do not admit clear data for a protected connection"]
    pub fn requires_protection(self) -> bool {
        self.privacy
            || self.wpa_versions != 0
            || self.group.is_some()
            || self.pairwise.iter().next().is_some()
            || self.akms.iter().next().is_some()
    }

    /// Whether association must wait for actual controlled-port authorization.
    #[must_use = "derive MLME admission from the same requested security"]
    pub fn requires_authorization(self) -> bool {
        self.port.controlled || self.handshake_1x || self.requires_protection()
    }
}

fn suites<'a>(attrs: &Request<'a, '_>, id: u16, supported: &[u32]) -> Result<Suites<'a>> {
    let bytes = attrs.bytes(id).unwrap_or_default();
    if bytes.len() % 4 != 0 {
        return Err(Error::INVALID);
    }
    let result = Suites(bytes);
    if result.iter().any(|s| !supported.contains(&s)) {
        return Err(Error::INVALID);
    }
    Ok(result)
}

pub(super) fn crypto<'a>(attrs: &Request<'a, '_>, limits: Limits<'_>) -> Result<Crypto<'a>> {
    let group = attrs.u32(u::NL80211_ATTR_CIPHER_SUITE_GROUP)?;
    if group.is_some_and(|s| !limits.ciphers.contains(&s)) {
        return Err(Error::INVALID);
    }
    let mfp = attrs.u32(u::NL80211_ATTR_USE_MFP)?.unwrap_or(0);
    if mfp > 2 || (mfp == 2 && !limits.features.contains(super::Qualified::OPTIONAL_MFP)) {
        return Err(Error::INVALID);
    }
    let protocol = attrs
        .u16(u::NL80211_ATTR_CONTROL_PORT_ETHERTYPE)?
        .unwrap_or(0x888e);
    if protocol < 1536
        || (protocol != 0x888e
            && !limits
                .features
                .contains(super::Qualified::CONTROL_PORT_PROTOCOL))
    {
        return Err(Error::INVALID);
    }
    let over_nl80211 = attrs.flag(u::NL80211_ATTR_CONTROL_PORT_OVER_NL80211);
    if over_nl80211 {
        if !attrs.flag(u::NL80211_ATTR_SOCKET_OWNER) {
            return Err(Error::INVALID);
        }
        if !limits.features.contains(super::Qualified::CONTROL_PORT_NL) {
            return Err(Error::UNSUPPORTED);
        }
    }
    if attrs.flag(u::NL80211_ATTR_WANT_1X_4WAY_HS)
        && !limits.features.contains(super::Qualified::HANDSHAKE_1X)
    {
        return Err(Error::INVALID);
    }
    let wpa_versions = attrs.u32(u::NL80211_ATTR_WPA_VERSIONS)?.unwrap_or(0);
    if wpa_versions & !7 != 0 {
        return Err(Error::INVALID);
    }
    Ok(Crypto {
        privacy: attrs.flag(u::NL80211_ATTR_PRIVACY),
        wpa_versions,
        pairwise: suites(
            attrs,
            u::NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
            limits.ciphers,
        )?,
        group,
        akms: suites(attrs, u::NL80211_ATTR_AKM_SUITES, limits.akms)?,
        mfp,
        port: ControlPort {
            controlled: attrs.flag(u::NL80211_ATTR_CONTROL_PORT),
            ethertype: protocol,
            transport: if over_nl80211 {
                PortTransport::Netlink {
                    no_preauth: attrs.flag(u::NL80211_ATTR_CONTROL_PORT_NO_PREAUTH),
                }
            } else {
                PortTransport::Ethernet
            },
            no_encrypt: attrs.attr(u::NL80211_ATTR_CONTROL_PORT_ETHERTYPE).is_some()
                && attrs.flag(u::NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT),
        },
        handshake_1x: attrs.flag(u::NL80211_ATTR_WANT_1X_4WAY_HS),
        pmk: attrs.secret(u::NL80211_ATTR_PMK),
    })
}

/// A requested peer and optional operating frequency.
#[derive(Clone, Copy, Debug)]
pub struct BssSelection<'a> {
    /// SSID octets, not necessarily UTF-8.
    pub ssid: &'a [u8],
    /// Required BSSID if specified.
    pub bssid: Option<[u8; 6]>,
    /// Preferred BSSID when no exact peer is requested.
    pub bssid_hint: Option<[u8; 6]>,
    /// Required frequency in kHz.
    pub frequency_khz: Option<u32>,
    /// Preferred frequency in kHz.
    pub frequency_hint_khz: Option<u32>,
    /// AP MLD address.
    pub mld: Option<[u8; 6]>,
    /// Selected association link ID.
    pub link: Option<u8>,
    /// Additional per-link association parameters.
    pub links: Option<Attribute<'a>>,
}

/// Exact original station UAPI operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Split authentication, including continuations.
    Authenticate,
    /// Split association after authentication.
    Associate,
    /// Combined connection.
    Connect,
}

/// Checked station connection operation.
#[derive(Clone, Copy, Debug)]
pub struct Connect<'a> {
    /// Original userspace operation.
    pub mode: Mode,
    /// Interface incarnation.
    pub target: Target,
    /// BSS selection.
    pub bss: BssSelection<'a>,
    /// Original authentication algorithm (None means automatic).
    pub auth: Option<u32>,
    /// Original request IE bytes.
    pub ies: &'a [u8],
    /// Authentication data for SAE/FILS/other external auth.
    pub auth_data: Option<Secret<'a>>,
    /// Previous AP for reassociation.
    pub previous_bssid: Option<[u8; 6]>,
    /// Connection-owned security policy.
    pub crypto: Crypto<'a>,
    /// Ownership of this connection by the exact submitting socket.
    pub socket_owner: bool,
    /// Userspace external authentication support.
    pub external_auth: bool,
    /// HT capability and mask.
    pub ht: Option<(&'a [u8], &'a [u8])>,
    /// VHT capability and mask.
    pub vht: Option<(&'a [u8], &'a [u8])>,
    /// Disable HT, VHT, HE, EHT, UHR in bit order.
    pub disabled_generations: u8,
    /// Local-only auth state change.
    pub local_state_change: bool,
}

/// Translate an accepted nl80211 authentication selector to the IEEE wire algorithm.
///
/// # Errors
/// Invalid or unsupported numeric selector.
pub(crate) const fn algorithm_from_uapi(
    value: u32,
) -> Result<wireless_mac80211::mlme::policy::Algorithm> {
    use wireless_mac80211::mlme::policy::Algorithm;
    Ok(match value {
        0 => Algorithm::OPEN,
        1 => Algorithm::SHARED,
        2 => Algorithm::FT,
        3 => Algorithm::from_wire(128),
        4 => Algorithm::SAE,
        5 => Algorithm::from_wire(4),
        6 => Algorithm::from_wire(5),
        7 => Algorithm::from_wire(6),
        8 => Algorithm::EPPKE,
        9 => Algorithm::IEEE8021X,
        _ => return Err(Error::INVALID),
    })
}

impl<'a> Connect<'a> {
    /// Translate the original `AUTHENTICATE` UAPI algorithm and `AUTH_DATA`
    /// into wire fields. Separate request IEs stay borrowed and are appended
    /// by the frame owner after the original algorithm-specific payload.
    /// # Errors
    /// Unsupported algorithm, inconsistent or truncated authentication data.
    pub fn authentication(&self) -> Result<wireless_mac80211::mlme::wire::Auth<'a>> {
        use wireless_mac80211::mlme::{policy, wire::Auth};
        if self.mode != Mode::Authenticate {
            return Err(Error::INVALID);
        }
        let algorithm = algorithm_from_uapi(self.auth.ok_or(Error::INVALID)?)?;
        let needs_data = matches!(algorithm.wire(), 3..=6 | 8 | 9);
        let (transaction, status, data) = match self.auth_data {
            Some(data) if needs_data => {
                let (prefix, payload) = data
                    .bytes()
                    .split_first_chunk::<4>()
                    .ok_or(Error::INVALID)?;
                (
                    u16::from_le_bytes([prefix[0], prefix[1]]),
                    u16::from_le_bytes([prefix[2], prefix[3]]),
                    payload,
                )
            }
            None if !needs_data => (0, 0, &[][..]),
            _ => return Err(Error::INVALID),
        };
        let fields = policy::authentication_fields(algorithm, transaction, status);
        let auth = Auth {
            algorithm,
            transaction: fields.transaction,
            status: fields.status,
            data,
        };
        auth.encapsulated().map_err(|_| Error::INVALID)?;
        Ok(auth)
    }
}

/// Station disconnect/deauthentication/disassociation operation.
#[derive(Clone, Copy, Debug)]
pub struct Disconnect<'a> {
    /// Exact interface.
    pub target: Target,
    /// Requested peer (required for split MLME operations).
    pub peer: Option<[u8; 6]>,
    /// Nonzero IEEE reason.
    pub reason: u16,
    /// Suppress over-the-air transmission.
    pub local_state_change: bool,
    /// Optional original disconnect IEs.
    pub ies: &'a [u8],
}

/// External authentication result delivered by the exact socket.
#[derive(Clone, Copy, Debug)]
pub struct ExternalAuth<'a> {
    /// Original target.
    pub target: Target,
    /// Peer.
    pub bssid: [u8; 6],
    /// SSID where supplied.
    pub ssid: Option<&'a [u8]>,
    /// IEEE status code.
    pub status: u16,
    /// Optional PMK identifier.
    pub pmkid: Option<&'a [u8]>,
}

pub(super) fn owner(context: Context, state: InterfaceState) -> Result<()> {
    if state
        .connection_owner
        .is_some_and(|owner| owner != context.socket)
    {
        Err(Error::PERMISSION)
    } else {
        Ok(())
    }
}

fn caps<'a>(attrs: &Request<'a, '_>, cap: u16, mask: u16) -> Result<Option<(&'a [u8], &'a [u8])>> {
    attrs
        .bytes(cap)
        .map(|c| {
            let m = required(attrs.bytes(mask))?;
            if c.len() != m.len() {
                return Err(Error::INVALID);
            }
            Ok((c, m))
        })
        .transpose()
}

fn check_links(list: Attribute<'_>, primary: Option<u8>) -> Result<()> {
    let mut seen = 0u16;
    for attr in list.children() {
        let nested = Nested(attr);
        let id = required(link_number(&nested)?)?;
        let bit = 1u16 << id;
        if seen & bit != 0
            || !required(nested.mac(u::NL80211_ATTR_MAC)?)?
                .iter()
                .any(|b| *b != 0)
            || frequency(
                &nested,
                u::NL80211_ATTR_WIPHY_FREQ,
                u::NL80211_ATTR_WIPHY_FREQ_OFFSET,
            )?
            .is_none()
            || (primary == Some(id) && nested.flag(u::NL80211_ATTR_IE))
        {
            return Err(Error::INVALID);
        }
        seen |= bit;
    }
    if seen == 0 || primary.is_some_and(|p| seen & (1 << p) == 0) {
        return Err(Error::INVALID);
    }
    Ok(())
}

fn selection<'a>(attrs: &Request<'a, '_>, mlo: bool) -> Result<BssSelection<'a>> {
    let command = attrs.header().command();
    let bssid = attrs.mac(u::NL80211_ATTR_MAC)?;
    let frequency_khz = frequency(
        attrs,
        u::NL80211_ATTR_WIPHY_FREQ,
        u::NL80211_ATTR_WIPHY_FREQ_OFFSET,
    )?;
    let ssid = required(attrs.bytes(u::NL80211_ATTR_SSID))?;
    if ssid.len() > 32 || (command == u::NL80211_CMD_CONNECT && ssid.is_empty()) {
        return Err(Error::INVALID);
    }
    let mld = attrs.mac(u::NL80211_ATTR_MLD_ADDR)?;
    let link = link_number(attrs)?;
    let links = attrs.attr(u::NL80211_ATTR_MLO_LINKS);
    if (mld.is_some() || link.is_some() || links.is_some()) && !mlo {
        return Err(Error::INVALID);
    }
    if mld.is_some_and(|m| !unicast(m))
        || (link.is_some() && mld.is_none() && command == u::NL80211_CMD_AUTHENTICATE)
    {
        return Err(Error::INVALID);
    }
    if let Some(list) = links {
        check_links(list, link)?;
    }
    Ok(BssSelection {
        ssid,
        bssid,
        frequency_khz,
        mld,
        link,
        links,
        bssid_hint: attrs.mac(u::NL80211_ATTR_MAC_HINT)?,
        frequency_hint_khz: attrs
            .u32(u::NL80211_ATTR_WIPHY_FREQ_HINT)?
            .map(mhz)
            .transpose()?,
    })
}

pub(crate) fn connect<'a>(
    attrs: &Request<'a, '_>,
    target: Target,
    limits: Limits<'_>,
    mlo: bool,
) -> Result<Connect<'a>> {
    if !matches!(target.interface.spec.role, Role::Station | Role::P2pClient) {
        return Err(Error::UNSUPPORTED);
    }
    let command = attrs.header().command();
    let auth = attrs.u32(u::NL80211_ATTR_AUTH_TYPE)?;
    let auth_data = attrs.secret(u::NL80211_ATTR_AUTH_DATA);
    let bss = selection(attrs, mlo)?;
    if command == u::NL80211_CMD_AUTHENTICATE {
        let auth = required(auth)?;
        if bss.bssid.is_none()
            || bss.frequency_khz.is_none()
            || auth >= 10
            || limits.auth_mask & (1 << auth) == 0
            || matches!(auth, 4..=9) != auth_data.is_some()
        {
            return Err(Error::INVALID);
        }
    } else if command == u::NL80211_CMD_CONNECT
        && auth.is_some_and(|a| a >= 10 || limits.connect_auth_mask & (1 << a) == 0)
    {
        return Err(Error::INVALID);
    }
    let socket_owner = attrs.flag(u::NL80211_ATTR_SOCKET_OWNER);
    let external_auth = attrs.flag(u::NL80211_ATTR_EXTERNAL_AUTH_SUPPORT);
    if external_auth && !socket_owner {
        return Err(Error::INVALID);
    }
    let crypto = crypto(attrs, limits)?;
    if command == u::NL80211_CMD_ASSOCIATE && crypto.mfp > 1 {
        return Err(Error::INVALID);
    }
    let ies = attrs.bytes(u::NL80211_ATTR_IE).unwrap_or_default();
    if command == u::NL80211_CMD_ASSOCIATE {
        use wireless_ieee80211::element::{ElementId, Elements};
        for element in Elements::new(ies) {
            if element.map_err(|_| Error::INVALID)?.id == ElementId::Extension(56) {
                return Err(Error::INVALID);
            }
        }
        if bss.links.is_none() && (bss.bssid.is_none() || bss.frequency_khz.is_none()) {
            return Err(Error::INVALID);
        }
    }
    let request = Connect {
        mode: match command {
            u::NL80211_CMD_AUTHENTICATE => Mode::Authenticate,
            u::NL80211_CMD_ASSOCIATE => Mode::Associate,
            u::NL80211_CMD_CONNECT => Mode::Connect,
            _ => return Err(Error::INVALID),
        },
        target,
        bss,
        auth,
        auth_data,
        ies,
        previous_bssid: attrs.mac(u::NL80211_ATTR_PREV_BSSID)?,
        crypto,
        socket_owner,
        external_auth,
        ht: caps(
            attrs,
            u::NL80211_ATTR_HT_CAPABILITY,
            u::NL80211_ATTR_HT_CAPABILITY_MASK,
        )?,
        vht: caps(
            attrs,
            u::NL80211_ATTR_VHT_CAPABILITY,
            u::NL80211_ATTR_VHT_CAPABILITY_MASK,
        )?,
        disabled_generations: [
            u::NL80211_ATTR_DISABLE_HT,
            u::NL80211_ATTR_DISABLE_VHT,
            u::NL80211_ATTR_DISABLE_HE,
            u::NL80211_ATTR_DISABLE_EHT,
            u::NL80211_ATTR_DISABLE_UHR,
        ]
        .into_iter()
        .enumerate()
        .fold(0, |mask, (i, a)| mask | (u8::from(attrs.flag(a)) << i)),
        local_state_change: attrs.flag(u::NL80211_ATTR_LOCAL_STATE_CHANGE),
    };
    if command == u::NL80211_CMD_AUTHENTICATE && !request.local_state_change {
        request.authentication()?;
    }
    Ok(request)
}

pub(super) fn disconnect<'a>(attrs: &Request<'a, '_>, target: Target) -> Result<Disconnect<'a>> {
    if !matches!(target.interface.spec.role, Role::Station | Role::P2pClient) {
        return Err(Error::UNSUPPORTED);
    }
    let combined = attrs.header().command() == u::NL80211_CMD_DISCONNECT;
    let peer = attrs.mac(u::NL80211_ATTR_MAC)?;
    let reason = attrs.u16(u::NL80211_ATTR_REASON_CODE)?;
    if !combined && (peer.is_none() || reason.is_none()) {
        return Err(Error::INVALID);
    }
    let reason = reason.unwrap_or(3);
    if reason == 0 {
        return Err(Error::INVALID);
    }
    Ok(Disconnect {
        target,
        peer,
        reason,
        local_state_change: attrs.flag(u::NL80211_ATTR_LOCAL_STATE_CHANGE),
        ies: attrs.bytes(u::NL80211_ATTR_IE).unwrap_or_default(),
    })
}

pub(super) fn external_auth<'a>(
    attrs: &Request<'a, '_>,
    target: Target,
) -> Result<ExternalAuth<'a>> {
    let ssid = attrs.bytes(u::NL80211_ATTR_SSID);
    if !matches!(target.interface.spec.role, Role::Ap | Role::P2pGo)
        && ssid.is_none_or(|s| s.is_empty() || s.len() > 32)
    {
        return Err(Error::INVALID);
    }
    Ok(ExternalAuth {
        target,
        bssid: required(attrs.mac(u::NL80211_ATTR_BSSID)?)?,
        ssid,
        status: required(attrs.u16(u::NL80211_ATTR_STATUS_CODE)?)?,
        pmkid: attrs.bytes(u::NL80211_ATTR_PMKID),
    })
}

/// Control-port transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortTransport {
    /// Original Ethernet netdev.
    Ethernet,
    /// Original socket-owned netlink transport.
    Netlink {
        /// Keep pre-authentication traffic on the Ethernet transport.
        no_preauth: bool,
    },
}

/// Negotiated controlled-port behavior.
#[derive(Clone, Copy, Debug)]
pub struct ControlPort {
    /// Initially closed data port.
    pub controlled: bool,
    /// Negotiated control-port `EtherType`.
    pub ethertype: u16,
    /// Selected delivery path.
    pub transport: PortTransport,
    /// Do not encrypt control-port frames.
    pub no_encrypt: bool,
}
