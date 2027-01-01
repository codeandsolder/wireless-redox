// SPDX-License-Identifier: GPL-2.0-only
//! Typed nl80211 request routing. No transport-owned data is retained.
pub mod ap_station;
use super::{
    Context, DiscoveryNetdev, Error, Limits, LinkTarget, Policy, Result, Target, ap,
    attributes::{Get, Nested, chandef, frequency, link_number, required, selector, unicast},
    common, dfs, existing_link, keys, management, scan, station, support, target, wiphy,
};
use crate::{
    inventory::{
        ProfileSource, Registry, WiphyId,
        capability::{Common, Role},
    },
    nl80211::{
        decoder::{Attribute, Diagnostic, Request},
        uapi as u,
    },
    regulatory::ChannelDef,
};

/// Request with its trusted transport identity and original decoder warning.
#[derive(Debug)]
pub struct Command<'a> {
    /// Original submitting socket and credentials.
    pub context: Context,
    /// Resolved operation and validated parameters.
    pub operation: Operation<'a>,
    /// Nonfatal legacy decoder diagnostic.
    pub warning: Option<Diagnostic>,
}

/// Original netlink control-port transmit request.
#[derive(Clone, Copy, Debug)]
pub struct ControlFrame<'a> {
    /// Original destination Ethernet address.
    pub destination: [u8; 6],
    /// Requested `EtherType`.
    pub protocol: u16,
    /// Original Ethernet payload (without the Ethernet header).
    pub payload: &'a [u8],
    /// Request unencrypted transmission for this packet.
    pub no_encrypt: bool,
    /// Explicit MLD link, otherwise driver/native link selection.
    pub link: Option<u8>,
    /// Request a terminal TX status cookie. Suppression is not a no-ACK
    /// on-air transmission instruction.
    pub status: bool,
}

/// Interface creation/change parameters.
#[derive(Clone, Copy, Debug)]
pub struct InterfaceConfig<'a> {
    /// Requested name, excluding terminating NUL.
    pub name: Option<&'a [u8]>,
    /// Requested role.
    pub role: Role,
    /// Requested hardware address, otherwise platform-assigned.
    pub address: Option<[u8; 6]>,
    /// Four-address mode, absent means unchanged on update.
    pub four_addr: Option<bool>,
    /// Bind lifetime to original socket.
    pub socket_owner: bool,
    /// Requested radio mask.
    pub radio_mask: Option<u32>,
    /// Monitor flags, including nested active-monitor request.
    pub monitor_flags: Option<Attribute<'a>>,
    /// Mesh ID for a qualified mesh owner.
    pub mesh_id: Option<&'a [u8]>,
}

impl InterfaceConfig<'_> {
    /// Whether this update only confirms the interface's current role.
    #[must_use = "only a role-only update may be acknowledged without reconfiguration"]
    pub fn role_only(self, role: Role) -> bool {
        self.name.is_none()
            && self.role == role
            && self.address.is_none()
            && self.four_addr.is_none()
            && !self.socket_owner
            && self.radio_mask.is_none()
            && self.monitor_flags.is_none()
            && self.mesh_id.is_none()
    }
}

fn interface<'a>(
    attrs: &Request<'a, '_>,
    caps: Common,
    limits: Limits<'_>,
    old: Option<Role>,
) -> Result<InterfaceConfig<'a>> {
    let name = attrs.string(u::NL80211_ATTR_IFNAME)?;
    if name.is_some_and(|s| s.is_empty() || s.len() > 15 || s.contains(&b'/') || s.contains(&b' '))
        || (old.is_none() && name.is_none())
    {
        return Err(Error::INVALID);
    }
    let role = attrs
        .u32(u::NL80211_ATTR_IFTYPE)?
        .map(|r| Role::from_uapi(r).ok_or(Error::UNSUPPORTED))
        .transpose()?
        .or(old)
        .ok_or(Error::INVALID)?;
    if caps.roles & role.bit() == 0 {
        return Err(Error::UNSUPPORTED);
    }
    let address = attrs.mac(u::NL80211_ATTR_MAC)?;
    if address.is_some_and(|a| !unicast(a)) {
        return Err(Error::ADDRESS);
    }
    let four_addr = attrs.u8(u::NL80211_ATTR_4ADDR)?.map(|v| v != 0);
    if four_addr == Some(true)
        && !match role {
            Role::Station | Role::P2pClient => {
                limits.features.contains(super::Qualified::STATION_4ADDR)
            }
            Role::Ap | Role::ApVlan | Role::P2pGo => {
                limits.features.contains(super::Qualified::AP_4ADDR)
            }
            _ => false,
        }
    {
        return Err(Error::UNSUPPORTED);
    }
    let monitor_flags = attrs.attr(u::NL80211_ATTR_MNTR_FLAGS);
    let mesh_id = attrs.bytes(u::NL80211_ATTR_MESH_ID);
    if monitor_flags.is_some() && role != Role::Monitor || mesh_id.is_some() && role != Role::Mesh {
        return Err(Error::INVALID);
    }
    Ok(InterfaceConfig {
        name,
        role,
        address,
        four_addr,
        socket_owner: attrs.flag(u::NL80211_ATTR_SOCKET_OWNER),
        radio_mask: attrs.u32(u::NL80211_ATTR_VIF_RADIO_MASK)?,
        monitor_flags,
        mesh_id,
    })
}

/// Original station WMM power-save configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StationWme {
    /// U-APSD delivery ACs in WMM order.
    pub delivery: wireless_mac80211::ap::AccessCategories,
    /// Negotiated maximum service period.
    pub max_service: wireless_mac80211::ap::power_save::MaxService,
}

/// Station mutation arguments.
#[derive(Clone, Copy, Debug, Default)]
pub struct Peer<'a> {
    /// Peer MAC; absent on delete means all peers.
    pub address: Option<[u8; 6]>,
    /// MLD address, distinct from the original link address.
    pub mld_address: Option<[u8; 6]>,
    /// Optional MLO link.
    pub link: Option<u8>,
    /// Association ID.
    pub aid: Option<u16>,
    /// Listen interval.
    pub listen_interval: Option<u16>,
    /// Flag update mask and value.
    pub flags: Option<(u32, u32)>,
    /// Supported legacy rates.
    pub rates: Option<&'a [u8]>,
    /// Capability information.
    pub capability: Option<u16>,
    /// Extended capability bytes.
    pub extended: Option<&'a [u8]>,
    /// HT capability.
    pub ht: Option<&'a [u8]>,
    /// VHT capability.
    pub vht: Option<&'a [u8]>,
    /// HE capability.
    pub he: Option<&'a [u8]>,
    /// EHT capability.
    pub eht: Option<&'a [u8]>,
    /// HE 6 GHz band capability, in host byte order.
    pub he_6ghz: Option<u16>,
    /// Operating mode notification.
    pub operating_mode: Option<u8>,
    /// Optional complete U-APSD policy update.
    pub wme: Option<StationWme>,
    /// VLAN netdev index.
    pub vlan: Option<u32>,
    /// Disconnect reason.
    pub reason: Option<u16>,
}

impl Peer<'_> {
    /// Resolve a `SET_STATION` binding for an AP with no separate VLAN ports.
    /// Hostapd names the BSS interface even for an untagged station. Consume
    /// only that confirmation, leaving every other station change to its owner.
    ///
    /// # Errors
    /// A different or inactive interface cannot confirm the current binding.
    pub fn confirm_ap_binding(&mut self, target: &Target) -> Result<()> {
        let Some(index) = self.vlan else {
            return Ok(());
        };
        let spec = &target.interface.spec;
        if spec.role != Role::Ap
            || target.activation.is_none()
            || spec.ifindex.is_none_or(|live| live.get() != index)
        {
            return Err(Error::UNSUPPORTED);
        }
        self.vlan = None;
        Ok(())
    }

    /// Extract a connection-wide controlled-port change, without silently
    /// accepting any unrelated station mutation.
    ///
    /// # Errors
    /// Reject absent or unsupported flag updates and link-local mutations.
    pub fn authorization(self) -> Result<([u8; 6], bool)> {
        const AUTHORIZED: u32 = 1 << u::NL80211_STA_FLAG_AUTHORIZED;
        let (mask, set) = self.flags.ok_or(Error::INVALID)?;
        if mask != AUTHORIZED
            || self.mld_address.is_some()
            || self.link.is_some()
            || self.aid.is_some()
            || self.listen_interval.is_some()
            || self.rates.is_some()
            || self.capability.is_some()
            || self.extended.is_some()
            || self.ht.is_some()
            || self.vht.is_some()
            || self.he.is_some()
            || self.eht.is_some()
            || self.he_6ghz.is_some()
            || self.operating_mode.is_some()
            || self.wme.is_some()
            || self.vlan.is_some()
            || self.reason.is_some()
        {
            return Err(Error::UNSUPPORTED);
        }
        Ok((self.address.ok_or(Error::INVALID)?, set & AUTHORIZED != 0))
    }

    /// Return only explicitly updated station flag values.
    #[must_use = "distinguish absent and explicitly changed station flags"]
    pub const fn flag(self, flag: u16) -> Option<bool> {
        let Some(bit) = 1u32.checked_shl(flag as u32) else {
            return None;
        };
        match self.flags {
            Some((mask, value)) if mask & bit != 0 => Some(value & bit != 0),
            _ => None,
        }
    }
}

fn station_wme<'a>(attrs: &impl Get<'a>) -> Result<Option<StationWme>> {
    use wireless_mac80211::ap::{AccessCategories, power_save::MaxService};
    let Some(wme) = attrs.attr(u::NL80211_ATTR_STA_WME).map(Nested) else {
        return Ok(None);
    };
    let delivery = AccessCategories::new(wme.u8(u::NL80211_STA_WME_UAPSD_QUEUES)?.unwrap_or(0))
        .map_err(|_| Error::INVALID)?;
    let max_service = match wme.u8(u::NL80211_STA_WME_MAX_SP)?.unwrap_or(0) {
        0 => MaxService::Unlimited,
        1 => MaxService::Two,
        2 => MaxService::Four,
        3 => MaxService::Six,
        _ => return Err(Error::INVALID),
    };
    Ok(Some(StationWme {
        delivery,
        max_service,
    }))
}

fn station_vlan<'a>(attrs: &impl Get<'a>, command: u8) -> Result<Option<u32>> {
    // No station owner implements VLAN ID offload. A netdev binding
    // confirmation must never silently discard a simultaneous VID change.
    if matches!(
        command,
        u::NL80211_CMD_NEW_STATION | u::NL80211_CMD_SET_STATION
    ) && attrs.attr(u::NL80211_ATTR_VLAN_ID).is_some()
    {
        return Err(Error::UNSUPPORTED);
    }
    attrs.u32(u::NL80211_ATTR_STA_VLAN)
}

fn peer<'a>(attrs: &Request<'a, '_>, command: u8, role: Role) -> Result<Peer<'a>> {
    let address = attrs.mac(u::NL80211_ATTR_MAC)?;
    if address.is_none() && command != u::NL80211_CMD_DEL_STATION
        || address.is_some_and(|a| !unicast(a))
    {
        return Err(Error::INVALID);
    }
    let mut flags = attrs
        .bytes(u::NL80211_ATTR_STA_FLAGS2)
        .map(|s| {
            let v = s.first_chunk::<8>().ok_or(Error::INVALID)?;
            let mask = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
            let set = u32::from_ne_bytes([v[4], v[5], v[6], v[7]]);
            if mask & 1 != 0 {
                return Err(Error::INVALID);
            }
            Ok::<_, Error>((mask, set & mask))
        })
        .transpose()?;
    if flags.is_none()
        && let Some(legacy) = attrs.attr(u::NL80211_ATTR_STA_FLAGS)
    {
        let mask = match role {
            Role::Ap | Role::ApVlan | Role::P2pGo => 0x1e,
            Role::Station | Role::P2pClient => 0x42,
            Role::Mesh => 0x32,
            _ => return Err(Error::INVALID),
        };
        let mut set = 0u32;
        for flag in legacy.children() {
            if flag.kind() > u::NL80211_STA_FLAG_TDLS_PEER {
                return Err(Error::INVALID);
            }
            if flag.kind() != 0 {
                set |= 1 << flag.kind();
            }
        }
        flags = Some((mask, set & mask));
    }
    let mut aid = attrs.u16(u::NL80211_ATTR_STA_AID)?;
    let listen_interval = attrs.u16(u::NL80211_ATTR_STA_LISTEN_INTERVAL)?;
    let rates = attrs.bytes(u::NL80211_ATTR_STA_SUPPORTED_RATES);
    let mld_address = attrs.mac(u::NL80211_ATTR_MLD_ADDR)?;
    if mld_address.is_some_and(|mac| !unicast(mac)) {
        return Err(Error::INVALID);
    }
    if command == u::NL80211_CMD_NEW_STATION {
        if let Some(peer_aid) = attrs.u16(u::NL80211_ATTR_PEER_AID)? {
            if matches!(role, Role::Ap | Role::ApVlan | Role::P2pGo | Role::Mesh) {
                return Err(Error::INVALID);
            }
            aid = Some(peer_aid);
        }
        if aid.is_none() || listen_interval.is_none() || rates.is_none() {
            return Err(Error::INVALID);
        }
        if matches!(role, Role::Ap | Role::ApVlan | Role::P2pGo) {
            let (mut mask, mut set) = flags.unwrap_or_default();
            let auth_assoc =
                (1 << u::NL80211_STA_FLAG_AUTHENTICATED) | (1 << u::NL80211_STA_FLAG_ASSOCIATED);
            if mask & auth_assoc == 0 {
                mask |= auth_assoc;
                set |= auth_assoc;
            }
            flags = Some((mask, set));
        }
    }
    Ok(Peer {
        address,
        mld_address,
        link: link_number(attrs)?,
        aid,
        listen_interval,
        flags,
        rates,
        capability: attrs.u16(u::NL80211_ATTR_STA_CAPABILITY)?,
        extended: attrs.bytes(u::NL80211_ATTR_STA_EXT_CAPABILITY),
        ht: attrs.bytes(u::NL80211_ATTR_HT_CAPABILITY),
        vht: attrs.bytes(u::NL80211_ATTR_VHT_CAPABILITY),
        he: attrs.bytes(u::NL80211_ATTR_HE_CAPABILITY),
        eht: attrs.bytes(u::NL80211_ATTR_EHT_CAPABILITY),
        he_6ghz: attrs
            .bytes(u::NL80211_ATTR_HE_6GHZ_CAPABILITY)
            .map(|bytes| {
                bytes
                    .try_into()
                    .map(u16::from_le_bytes)
                    .map_err(|_| Error::INVALID)
            })
            .transpose()?,
        operating_mode: attrs.u8(u::NL80211_ATTR_OPMODE_NOTIF)?,
        wme: station_wme(attrs)?,
        vlan: station_vlan(attrs, command)?,
        reason: attrs.u16(u::NL80211_ATTR_REASON_CODE)?,
    })
}

/// Transmit power control, units mBm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Power {
    /// Automatic.
    Automatic,
    /// Upper bound.
    Limited(i32),
    /// Fixed output.
    Fixed(i32),
}

/// Wiphy update. The regulatory owner must authorize the actual channel.
#[derive(Clone, Copy, Debug)]
pub struct WiphyConfig<'a> {
    /// Optional new name.
    pub name: Option<&'a [u8]>,
    /// Additional kernel parameter operations not implemented by this stack.
    pub unsupported_parameters: bool,
    /// Channel request.
    pub channel: Option<ChannelDef>,
    /// TX power setting.
    pub power: Option<Power>,
    /// Optional antenna selection.
    pub antennas: Option<(u32, u32)>,
    /// Short retry limit.
    pub short_retry: Option<u8>,
    /// Long retry limit.
    pub long_retry: Option<u8>,
    /// Fragmentation threshold.
    pub fragmentation: Option<u32>,
    /// RTS threshold.
    pub rts: Option<u32>,
}
impl WiphyConfig<'_> {
    /// True for a standalone request to let firmware select transmit power.
    #[must_use = "do not discard other radio parameters"]
    pub const fn automatic_power_only(mut self) -> bool {
        if self.name.is_some() || !matches!(self.power, Some(Power::Automatic)) {
            return false;
        }
        self.power = None;
        !self.has_parameters()
    }

    pub(crate) const fn has_parameters(self) -> bool {
        self.unsupported_parameters
            || self.channel.is_some()
            || self.power.is_some()
            || self.antennas.is_some()
            || self.short_retry.is_some()
            || self.long_retry.is_some()
            || self.fragmentation.is_some()
            || self.rts.is_some()
    }
}

fn wiphy_config<'a>(attrs: &Request<'a, '_>) -> Result<WiphyConfig<'a>> {
    let power = match attrs.u32(u::NL80211_ATTR_WIPHY_TX_POWER_SETTING)? {
        None => None,
        Some(0) => Some(Power::Automatic),
        Some(mode @ (1 | 2)) => {
            let level = required(attrs.u32(u::NL80211_ATTR_WIPHY_TX_POWER_LEVEL)?)?;
            let level = i32::from_ne_bytes(level.to_ne_bytes());
            Some(if mode == 1 {
                Power::Limited(level)
            } else {
                Power::Fixed(level)
            })
        }
        _ => return Err(Error::INVALID),
    };
    let antennas = match (
        attrs.u32(u::NL80211_ATTR_WIPHY_ANTENNA_TX)?,
        attrs.u32(u::NL80211_ATTR_WIPHY_ANTENNA_RX)?,
    ) {
        (None, None) => None,
        (Some(tx), Some(rx)) => Some((tx, rx)),
        _ => return Err(Error::INVALID),
    };
    Ok(WiphyConfig {
        name: attrs.string(u::NL80211_ATTR_WIPHY_NAME)?,
        unsupported_parameters: [
            u::NL80211_ATTR_WIPHY_RADIO_INDEX,
            u::NL80211_ATTR_WIPHY_TXQ_PARAMS,
            u::NL80211_ATTR_WIPHY_COVERAGE_CLASS,
            u::NL80211_ATTR_WIPHY_DYN_ACK,
            u::NL80211_ATTR_TXQ_LIMIT,
            u::NL80211_ATTR_TXQ_MEMORY_LIMIT,
            u::NL80211_ATTR_TXQ_QUANTUM,
        ]
        .into_iter()
        .any(|kind| attrs.flag(kind)),
        channel: attrs
            .flag(u::NL80211_ATTR_WIPHY_FREQ)
            .then(|| chandef(attrs))
            .transpose()?,
        power,
        antennas,
        short_retry: attrs.u8(u::NL80211_ATTR_WIPHY_RETRY_SHORT)?,
        long_retry: attrs.u8(u::NL80211_ATTR_WIPHY_RETRY_LONG)?,
        fragmentation: attrs.u32(u::NL80211_ATTR_WIPHY_FRAG_THRESHOLD)?,
        rts: attrs.u32(u::NL80211_ATTR_WIPHY_RTS_THRESHOLD)?,
    })
}

/// Namespace destination handle; the platform resolves it and checks target credentials.
#[derive(Clone, Copy, Debug)]
pub enum NamespaceHandle {
    /// Target process ID.
    Pid(u32),
    /// Namespace file descriptor in the requesting process.
    Fd(u32),
}

/// Original user regulatory hint. A country selection and an indoor
/// environment assertion are distinct operations; neither authorizes RF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegulatoryHint {
    /// Explicit country selection, including the world domain.
    Country {
        /// Requested ISO alpha2 (or 00).
        alpha2: [u8; 2],
        /// Hint originates from a cellular base station, not the user.
        cell_base: bool,
    },
    /// Original indoor-state assertion. Socket-owned assertions are
    /// revoked when that exact socket incarnation closes.
    Indoor {
        /// True for indoor operation; false withdraws indoor evidence.
        indoor: bool,
        /// Whether the original request socket owns the assertion.
        socket_owner: bool,
    },
}

fn alpha2(attrs: &Request<'_, '_>) -> Result<[u8; 2]> {
    let code = required(attrs.bytes(u::NL80211_ATTR_REG_ALPHA2))?;
    let code = *code.first_chunk::<2>().ok_or(Error::INVALID)?;
    if code != *b"00" && !code.iter().all(u8::is_ascii_uppercase) {
        return Err(Error::INVALID);
    }
    Ok(code)
}

fn regulatory_hint(attrs: &Request<'_, '_>) -> Result<RegulatoryHint> {
    match attrs.u32(u::NL80211_ATTR_USER_REG_HINT_TYPE)?.unwrap_or(0) {
        kind @ (0 | 1) => Ok(RegulatoryHint::Country {
            alpha2: alpha2(attrs)?,
            cell_base: kind == 1,
        }),
        2 => {
            let socket_owner = attrs.flag(u::NL80211_ATTR_SOCKET_OWNER);
            Ok(RegulatoryHint::Indoor {
                indoor: !socket_owner || attrs.flag(u::NL80211_ATTR_REG_INDOOR),
                socket_owner,
            })
        }
        _ => Err(Error::INVALID),
    }
}

/// Original legacy CRDA rule-set installation request.
#[derive(Clone, Copy, Debug)]
pub struct Regulatory<'a> {
    /// Country alpha2.
    pub alpha2: [u8; 2],
    /// DFS region.
    pub dfs_region: Option<u8>,
    /// Optional original regulatory rule list.
    pub rules: Option<Attribute<'a>>,
}
fn regulatory<'a>(attrs: &Request<'a, '_>) -> Result<Regulatory<'a>> {
    Ok(Regulatory {
        alpha2: alpha2(attrs)?,
        dfs_region: attrs.u8(u::NL80211_ATTR_DFS_REGION)?,
        rules: attrs.attr(u::NL80211_ATTR_REG_RULES),
    })
}

/// Management TX parameters.
#[derive(Clone, Copy, Debug)]
pub struct FrameTx<'a> {
    /// Original frame bytes.
    pub frame: &'a [u8],
    /// Optional target frequency.
    pub frequency_khz: Option<u32>,
    /// Off-channel operation permitted by userspace.
    pub offchannel: bool,
    /// Optional dwell duration.
    pub duration_ms: Option<u32>,
    /// Do not wait for acknowledgement.
    pub no_ack: bool,
    /// Explicit MLO link, if supplied.
    pub link: Option<u8>,
}

/// Discovery dump filter, independent of the currently registered PHYs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DumpFilter {
    /// Enumerate all visible PHYs.
    All,
    /// Match this raw Linux index, including an unknown or retired index.
    ExactIndex(u32),
}

impl DumpFilter {
    /// Apply only after restricting the inventory to the original namespace.
    #[must_use = "filter the namespace-visible dump records"]
    pub const fn matches(self, index: u32) -> bool {
        match self {
            Self::All => true,
            Self::ExactIndex(wiphy) => wiphy == index,
        }
    }
}

/// Typed request operations, resolved against the namespace-visible inventory.
#[derive(Debug)]
pub enum Operation<'a> {
    /// `GET_WIPHY` single reply.
    GetWiphy(WiphyId),
    /// `GET_WIPHY` multipart dump, optionally restricted to one wiphy.
    DumpWiphy {
        /// Original namespace-local discovery filter.
        filter: DumpFilter,
        /// Userspace supports split wiphy records.
        split: bool,
    },
    /// `GET_INTERFACE`.
    GetInterface(Target),
    /// `GET_INTERFACE` multipart dump.
    DumpInterfaces(DumpFilter),
    /// Create an interface under this wiphy.
    NewInterface(WiphyId, InterfaceConfig<'a>),
    /// Update existing interface.
    SetInterface(Target, InterfaceConfig<'a>),
    /// Delete existing interface.
    DeleteInterface(Target),
    /// Set wiphy parameters.
    SetWiphy(WiphyId, Option<Target>, WiphyConfig<'a>),
    /// Move entire wiphy.
    MoveWiphy(WiphyId, NamespaceHandle),
    /// Trigger scan.
    TriggerScan(scan::Scan<'a>),
    /// Abort the original scan owner.
    AbortScan(Target),
    /// Dump observed BSS records.
    GetScan(Target),
    /// Split authentication.
    Authenticate(station::Connect<'a>),
    /// Reference local-state-only authentication is a synchronous no-op.
    AuthenticateLocal(Target),
    /// Split association.
    Associate(station::Connect<'a>),
    /// Combined connection.
    Connect(station::Connect<'a>),
    /// Combined disconnect.
    Disconnect(station::Disconnect<'a>),
    /// Explicit deauthentication.
    Deauthenticate(station::Disconnect<'a>),
    /// Explicit disassociation.
    Disassociate(station::Disconnect<'a>),
    /// External authentication response.
    ExternalAuth(station::ExternalAuth<'a>),
    /// Key operation.
    Key(keys::Key<'a>),
    /// Start AP.
    StartAp(ap::Start<'a>),
    /// Replace beacon parameters.
    SetBeacon(Target, LinkTarget, ap::Beacon<'a>),
    /// Stop AP.
    StopAp(Target, LinkTarget),
    /// Change parameters of the current BSS.
    SetBss(Target, LinkTarget, ap::BssParameters<'a>),
    /// AP channel switch.
    ChannelSwitch(ap::Switch<'a>),
    /// Set channel.
    SetChannel(Target, LinkTarget, ChannelDef),
    /// Start actual DFS observation (not a transmit authorization).
    RadarDetect(dfs::Start),
    /// Privileged external radar indication; cannot establish RF authority.
    NotifyRadar(dfs::Report),
    /// Get station information.
    GetStation(Target, [u8; 6]),
    /// Enumerate actual stations or query exactly one original peer.
    DumpStations {
        /// Namespace-qualified interface.
        target: Target,
        /// Optional exact unicast MAC filter (`OpenWrt` patched dump ABI).
        peer: Option<[u8; 6]>,
        /// Request separate records for qualified MLD link statistics.
        link_stats: bool,
    },
    /// Create peer.
    NewStation(Target, Peer<'a>),
    /// Update peer, including controlled-port flags.
    SetStation(Target, Peer<'a>),
    /// Delete peer(s).
    DeleteStation(Target, Peer<'a>),
    /// Read regulatory domain.
    GetReg(Option<WiphyId>),
    /// Global and private regulatory domains (request attributes ignored).
    DumpReg,
    /// Submit country hint.
    RequestReg(RegulatoryHint),
    /// Install regulatory rule set.
    SetReg(Regulatory<'a>),
    /// Register management frame receiver.
    RegisterFrame(Target, management::Registration<&'a [u8]>),
    /// Subscribe the original socket to received overlapping-BSS beacons.
    RegisterBeacons(WiphyId),
    /// Subscribe the original socket to unexpected frames on this netdev.
    RegisterUnexpectedFrame(Target),
    /// Transmit original management frame.
    Frame(Target, FrameTx<'a>),
    /// Cancel TX wait using the original cookie.
    CancelFrame(Target, u64),
    /// Transmit control-port payload.
    ControlPort(Target, ControlFrame<'a>),
    /// Read power save.
    GetPowerSave(Target),
    /// Set power save.
    SetPowerSave(Target, bool),
    /// Protocol features.
    ProtocolFeatures,
}

// Legacy dump handlers intentionally differ from strict single-object
// resolution: WDEV supplies only its upper 32 bits and IFINDEX overrides
// either earlier selector only for a wireless device.
fn discovery_filter(
    context: Context,
    policy: &impl Policy,
    attrs: &Request<'_, '_>,
) -> Result<DumpFilter> {
    let namespace = context.socket.namespace;
    let mut index = attrs
        .u64(u::NL80211_ATTR_WDEV)?
        .map(|wdev| (wdev >> 32) as u32)
        .or(attrs.u32(u::NL80211_ATTR_WIPHY)?);
    if let Some(raw) = attrs.u32(u::NL80211_ATTR_IFINDEX)? {
        let ifindex = core::num::NonZeroU32::new(raw).ok_or(Error::NO_DEVICE)?;
        if raw > i32::MAX as u32 {
            return Err(Error::NO_DEVICE);
        }
        match policy.discovery_netdev(namespace, ifindex) {
            DiscoveryNetdev::Missing => return Err(Error::NO_DEVICE),
            DiscoveryNetdev::Other => (),
            DiscoveryNetdev::Wireless(wiphy) => index = Some(wiphy),
        }
    }
    // nl80211_dump_interface narrows the signed 64-bit filter to int.
    // Negative results are unrestricted. GET_WIPHY retains all u32 values.
    if attrs.header().command() == u::NL80211_CMD_GET_INTERFACE {
        index = index.filter(|&value| i32::try_from(value).is_ok());
    }
    Ok(index.map_or(DumpFilter::All, DumpFilter::ExactIndex))
}

#[inline(never)]
fn phy_operation<'a, P: ProfileSource>(
    context: Context,
    registry: &Registry<'_, P>,
    policy: &impl Policy,
    attrs: &Request<'a, '_>,
) -> Result<Operation<'a>> {
    let cmd = attrs.header().command();
    let dump = attrs.header().is_dump();
    let operation = match cmd {
        u::NL80211_CMD_GET_WIPHY if dump => Operation::DumpWiphy {
            filter: discovery_filter(context, policy, attrs)?,
            split: attrs.flag(u::NL80211_ATTR_SPLIT_WIPHY_DUMP),
        },
        u::NL80211_CMD_GET_INTERFACE if dump => {
            Operation::DumpInterfaces(discovery_filter(context, policy, attrs)?)
        }
        u::NL80211_CMD_GET_WIPHY
        | u::NL80211_CMD_NEW_INTERFACE
        | u::NL80211_CMD_SET_WIPHY
        | u::NL80211_CMD_REGISTER_BEACONS
        | u::NL80211_CMD_SET_WIPHY_NETNS => {
            let id = wiphy(registry, context, attrs)?;
            support(policy, Some(id), cmd)?;
            match cmd {
                u::NL80211_CMD_GET_WIPHY => Operation::GetWiphy(id),
                u::NL80211_CMD_REGISTER_BEACONS => Operation::RegisterBeacons(id),
                u::NL80211_CMD_NEW_INTERFACE => Operation::NewInterface(
                    id,
                    interface(
                        attrs,
                        common(registry, context, id)?,
                        policy.limits(id),
                        None,
                    )?,
                ),
                u::NL80211_CMD_SET_WIPHY => {
                    let iface = selector(attrs)?;
                    let t = if iface.wdev.is_some() || iface.ifindex.is_some() {
                        Some(target(registry, context, attrs, false, false)?)
                    } else {
                        None
                    };
                    Operation::SetWiphy(id, t, wiphy_config(attrs)?)
                }
                _ => {
                    if !common(registry, context, id)?.netns {
                        return Err(Error::UNSUPPORTED);
                    }
                    let handle = match (
                        attrs.u32(u::NL80211_ATTR_PID)?,
                        attrs.u32(u::NL80211_ATTR_NETNS_FD)?,
                    ) {
                        (Some(pid), None) => NamespaceHandle::Pid(pid),
                        (None, Some(fd)) => NamespaceHandle::Fd(fd),
                        _ => return Err(Error::INVALID),
                    };
                    Operation::MoveWiphy(id, handle)
                }
            }
        }
        u::NL80211_CMD_GET_REG if dump => Operation::DumpReg,
        u::NL80211_CMD_GET_REG => {
            Operation::GetReg(if attrs.u32(u::NL80211_ATTR_WIPHY)?.is_some() {
                Some(wiphy(registry, context, attrs)?)
            } else {
                None
            })
        }
        u::NL80211_CMD_REQ_SET_REG => {
            support(policy, None, cmd)?;
            Operation::RequestReg(regulatory_hint(attrs)?)
        }
        u::NL80211_CMD_SET_REG => {
            support(policy, None, cmd)?;
            Operation::SetReg(regulatory(attrs)?)
        }
        u::NL80211_CMD_GET_PROTOCOL_FEATURES => Operation::ProtocolFeatures,
        _ => return Err(Error::UNSUPPORTED),
    };
    Ok(operation)
}

// Classify once before constructing a potentially large typed operation.
// In particular, do not materialize an Option<Operation> for each unrelated
// command family on the kernel stack.
#[derive(Clone, Copy)]
enum Family {
    Phy,
    Interface,
    Mlme,
    Ap,
}

#[derive(Clone, Copy)]
struct Route {
    family: Family,
    netdev: bool,
    up: bool,
}

impl Route {
    const fn new(family: Family, netdev: bool, up: bool) -> Self {
        Self { family, netdev, up }
    }
}

const fn route(cmd: u8, dump: bool) -> Result<Route> {
    use Family::{Ap, Interface, Mlme, Phy};
    Ok(match cmd {
        u::NL80211_CMD_GET_INTERFACE if dump => Route::new(Phy, false, false),
        u::NL80211_CMD_GET_WIPHY
        | u::NL80211_CMD_NEW_INTERFACE
        | u::NL80211_CMD_SET_WIPHY
        | u::NL80211_CMD_SET_WIPHY_NETNS
        | u::NL80211_CMD_REGISTER_BEACONS
        | u::NL80211_CMD_GET_REG
        | u::NL80211_CMD_REQ_SET_REG
        | u::NL80211_CMD_SET_REG
        | u::NL80211_CMD_GET_PROTOCOL_FEATURES => Route::new(Phy, false, false),
        u::NL80211_CMD_GET_INTERFACE
        | u::NL80211_CMD_DEL_INTERFACE
        | u::NL80211_CMD_GET_SCAN
        | u::NL80211_CMD_REGISTER_FRAME => Route::new(Interface, false, false),
        u::NL80211_CMD_GET_STATION
        | u::NL80211_CMD_UNEXPECTED_FRAME
        | u::NL80211_CMD_SET_INTERFACE
        | u::NL80211_CMD_GET_POWER_SAVE
        | u::NL80211_CMD_SET_POWER_SAVE => Route::new(Interface, true, false),
        u::NL80211_CMD_SET_CHANNEL => Route::new(Ap, true, false),
        u::NL80211_CMD_GET_KEY
        | u::NL80211_CMD_NEW_KEY
        | u::NL80211_CMD_DEL_KEY
        | u::NL80211_CMD_SET_KEY => Route::new(Mlme, false, true),
        u::NL80211_CMD_TRIGGER_SCAN
        | u::NL80211_CMD_ABORT_SCAN
        | u::NL80211_CMD_NEW_STATION
        | u::NL80211_CMD_SET_STATION
        | u::NL80211_CMD_DEL_STATION
        | u::NL80211_CMD_FRAME
        | u::NL80211_CMD_FRAME_WAIT_CANCEL => Route::new(Interface, false, true),
        u::NL80211_CMD_AUTHENTICATE
        | u::NL80211_CMD_ASSOCIATE
        | u::NL80211_CMD_CONNECT
        | u::NL80211_CMD_DISCONNECT
        | u::NL80211_CMD_DEAUTHENTICATE
        | u::NL80211_CMD_DISASSOCIATE
        | u::NL80211_CMD_EXTERNAL_AUTH => Route::new(Mlme, true, true),
        u::NL80211_CMD_START_AP
        | u::NL80211_CMD_SET_BEACON
        | u::NL80211_CMD_SET_BSS
        | u::NL80211_CMD_STOP_AP
        | u::NL80211_CMD_CHANNEL_SWITCH
        | u::NL80211_CMD_RADAR_DETECT
        | u::NL80211_CMD_NOTIFY_RADAR => Route::new(Ap, true, true),
        u::NL80211_CMD_CONTROL_PORT_FRAME => Route::new(Interface, true, true),
        _ => return Err(Error::UNSUPPORTED),
    })
}

pub(super) fn prepare<'a, P: ProfileSource>(
    context: Context,
    registry: &Registry<'_, P>,
    policy: &impl Policy,
    attrs: &Request<'a, '_>,
) -> Result<Operation<'a>> {
    let header = attrs.header();
    let cmd = header.command();
    let route = route(cmd, header.is_dump())?;
    if matches!(route.family, Family::Phy) {
        return phy_operation(context, registry, policy, attrs);
    }
    let t = if cmd == u::NL80211_CMD_GET_STATION && header.is_dump() {
        let interface = registry
            .legacy_station_view(
                context.socket.namespace,
                attrs.u32(u::NL80211_ATTR_IFINDEX)?,
                attrs.u64(u::NL80211_ATTR_WDEV)?,
            )
            .map_err(|error| {
                if error == crate::inventory::Error::Invalid {
                    Error::INVALID
                } else {
                    Error::NO_DEVICE
                }
            })?;
        if interface.spec.ifindex.is_none() && interface.spec.role != Role::Nan {
            return Err(Error::INVALID);
        }
        Target {
            interface,
            activation: registry.running(interface.id).ok(),
        }
    } else {
        target(registry, context, attrs, route.netdev, route.up)?
    };
    let id = t.id().wiphy();
    support(policy, Some(id), cmd)?;
    let limits = policy.limits(id);
    match route.family {
        Family::Mlme => mlme_operation(
            context,
            registry,
            attrs,
            t,
            limits,
            policy.interface_state(t.id()),
        ),
        Family::Ap => ap_operation(registry, policy, attrs, t, limits),
        Family::Interface => interface_operation(context, registry, policy, attrs, t, limits),
        Family::Phy => Err(Error::UNSUPPORTED),
    }
}

#[inline(never)]
fn interface_operation<'a, P: ProfileSource>(
    context: Context,
    registry: &Registry<'_, P>,
    policy: &impl Policy,
    attrs: &Request<'a, '_>,
    t: Target,
    limits: Limits<'_>,
) -> Result<Operation<'a>> {
    let cmd = attrs.header().command();
    let id = t.id().wiphy();
    Ok(match cmd {
        u::NL80211_CMD_GET_INTERFACE => Operation::GetInterface(t),
        u::NL80211_CMD_DEL_INTERFACE => Operation::DeleteInterface(t),
        u::NL80211_CMD_SET_INTERFACE => Operation::SetInterface(
            t,
            interface(
                attrs,
                common(registry, context, id)?,
                limits,
                Some(t.interface.spec.role),
            )?,
        ),
        u::NL80211_CMD_TRIGGER_SCAN => {
            Operation::TriggerScan(scan::parse(attrs, t, limits, policy)?)
        }
        u::NL80211_CMD_ABORT_SCAN => Operation::AbortScan(t),
        u::NL80211_CMD_GET_SCAN => Operation::GetScan(t),
        u::NL80211_CMD_GET_STATION if attrs.header().is_dump() => {
            let peer = attrs.mac(u::NL80211_ATTR_MAC)?;
            if peer.is_some_and(|mac| !unicast(mac)) {
                return Err(Error::INVALID);
            }
            Operation::DumpStations {
                target: t,
                peer,
                link_stats: attrs.flag(u::NL80211_ATTR_STA_DUMP_LINK_STATS),
            }
        }
        u::NL80211_CMD_GET_STATION => {
            let peer = required(attrs.mac(u::NL80211_ATTR_MAC)?)?;
            if !unicast(peer) {
                return Err(Error::INVALID);
            }
            Operation::GetStation(t, peer)
        }
        u::NL80211_CMD_NEW_STATION => {
            Operation::NewStation(t, peer(attrs, cmd, t.interface.spec.role)?)
        }
        u::NL80211_CMD_SET_STATION => {
            Operation::SetStation(t, peer(attrs, cmd, t.interface.spec.role)?)
        }
        u::NL80211_CMD_DEL_STATION => {
            Operation::DeleteStation(t, peer(attrs, cmd, t.interface.spec.role)?)
        }
        u::NL80211_CMD_REGISTER_FRAME => {
            if !policy.supports(Some(id), u::NL80211_CMD_FRAME) {
                return Err(Error::UNSUPPORTED);
            }
            let role = t.interface.spec.role;
            let types = policy
                .management_types(id, role)
                .ok_or(Error::UNSUPPORTED)?;
            Operation::RegisterFrame(t, management::Registration::parse(attrs, role, types)?)
        }
        u::NL80211_CMD_UNEXPECTED_FRAME => {
            management::check_unexpected(t)?;
            Operation::RegisterUnexpectedFrame(t)
        }
        u::NL80211_CMD_FRAME => Operation::Frame(
            t,
            FrameTx {
                frame: required(attrs.bytes(u::NL80211_ATTR_FRAME))?,
                frequency_khz: frequency(
                    attrs,
                    u::NL80211_ATTR_WIPHY_FREQ,
                    u::NL80211_ATTR_WIPHY_FREQ_OFFSET,
                )?,
                offchannel: attrs.flag(u::NL80211_ATTR_OFFCHANNEL_TX_OK),
                duration_ms: attrs.u32(u::NL80211_ATTR_DURATION)?,
                no_ack: attrs.flag(u::NL80211_ATTR_DONT_WAIT_FOR_ACK),
                link: link_number(attrs)?,
            },
        ),
        u::NL80211_CMD_FRAME_WAIT_CANCEL => {
            Operation::CancelFrame(t, required(attrs.u64(u::NL80211_ATTR_COOKIE)?)?)
        }
        u::NL80211_CMD_CONTROL_PORT_FRAME => {
            return control_port_operation(attrs, t, limits, policy);
        }
        u::NL80211_CMD_GET_POWER_SAVE => Operation::GetPowerSave(t),
        u::NL80211_CMD_SET_POWER_SAVE => Operation::SetPowerSave(
            t,
            match required(attrs.u32(u::NL80211_ATTR_PS_STATE)?)? {
                0 => false,
                1 => true,
                _ => return Err(Error::INVALID),
            },
        ),
        _ => return Err(Error::UNSUPPORTED),
    })
}

fn control_port_operation<'a>(
    attrs: &Request<'a, '_>,
    t: Target,
    limits: Limits<'_>,
    policy: &impl Policy,
) -> Result<Operation<'a>> {
    if !limits.features.contains(super::Qualified::CONTROL_PORT_NL) {
        return Err(Error::UNSUPPORTED);
    }
    let frame = ControlFrame {
        destination: required(attrs.mac(u::NL80211_ATTR_MAC)?)?,
        protocol: required(attrs.u16(u::NL80211_ATTR_CONTROL_PORT_ETHERTYPE)?)?,
        payload: required(attrs.bytes(u::NL80211_ATTR_FRAME))?,
        no_encrypt: attrs.flag(u::NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT),
        link: link_number(attrs)?,
        status: !attrs.flag(u::NL80211_ATTR_DONT_WAIT_FOR_ACK),
    };
    let state = policy.interface_state(t.id());
    match t.interface.spec.role {
        Role::Ap | Role::P2pGo | Role::Mesh => (),
        Role::Adhoc if state.ibss_joined => (),
        Role::Station | Role::P2pClient if state.connected => (),
        Role::Station | Role::P2pClient | Role::Adhoc => return Err(Error::NOT_CONNECTED),
        _ => return Err(Error::UNSUPPORTED),
    }
    Ok(Operation::ControlPort(t, frame))
}

#[inline(never)]
fn mlme_operation<'a, P: ProfileSource>(
    context: Context,
    registry: &Registry<'_, P>,
    attrs: &Request<'a, '_>,
    t: Target,
    limits: Limits<'_>,
    state: super::InterfaceState,
) -> Result<Operation<'a>> {
    let id = t.id().wiphy();
    let cmd = attrs.header().command();
    Ok(match cmd {
        u::NL80211_CMD_AUTHENTICATE | u::NL80211_CMD_ASSOCIATE | u::NL80211_CMD_CONNECT => {
            if cmd != u::NL80211_CMD_AUTHENTICATE || !attrs.flag(u::NL80211_ATTR_LOCAL_STATE_CHANGE)
            {
                station::owner(context, state)?;
            }
            let mlo = common(registry, context, id)?.mlo_roles & t.interface.spec.role.bit() != 0;
            let p = station::connect(attrs, t, limits, mlo)?;
            if cmd == u::NL80211_CMD_AUTHENTICATE && p.local_state_change {
                return Ok(Operation::AuthenticateLocal(t));
            }
            match cmd {
                u::NL80211_CMD_AUTHENTICATE => Operation::Authenticate(p),
                u::NL80211_CMD_ASSOCIATE => Operation::Associate(p),
                _ => Operation::Connect(p),
            }
        }
        u::NL80211_CMD_DISCONNECT | u::NL80211_CMD_DEAUTHENTICATE | u::NL80211_CMD_DISASSOCIATE => {
            station::owner(context, state)?;
            let p = station::disconnect(attrs, t)?;
            match cmd {
                u::NL80211_CMD_DISCONNECT => Operation::Disconnect(p),
                u::NL80211_CMD_DEAUTHENTICATE => Operation::Deauthenticate(p),
                _ => Operation::Disassociate(p),
            }
        }
        u::NL80211_CMD_EXTERNAL_AUTH => {
            station::owner(context, state)?;
            Operation::ExternalAuth(station::external_auth(attrs, t)?)
        }
        u::NL80211_CMD_GET_KEY
        | u::NL80211_CMD_NEW_KEY
        | u::NL80211_CMD_DEL_KEY
        | u::NL80211_CMD_SET_KEY => Operation::Key(keys::parse(registry, attrs, t, limits, state)?),
        _ => return Err(Error::UNSUPPORTED),
    })
}

#[inline(never)]
fn ap_operation<'a, P: ProfileSource>(
    registry: &Registry<'_, P>,
    policy: &impl Policy,
    attrs: &Request<'a, '_>,
    t: Target,
    limits: Limits<'_>,
) -> Result<Operation<'a>> {
    Ok(match attrs.header().command() {
        u::NL80211_CMD_START_AP => Operation::StartAp(ap::start(
            attrs,
            t,
            existing_link(registry, t, attrs)?,
            limits,
            policy,
        )?),
        u::NL80211_CMD_SET_BEACON => {
            let l = existing_link(registry, t, attrs)?;
            Operation::SetBeacon(t, l, ap::update(attrs, t, l, policy)?)
        }
        u::NL80211_CMD_SET_BSS => Operation::SetBss(
            t,
            existing_link(registry, t, attrs)?,
            ap::BssParameters::parse(attrs, t)?,
        ),
        u::NL80211_CMD_STOP_AP => {
            ap::check_role(t)?;
            let l = existing_link(registry, t, attrs)?;
            if policy.ap_state(t, l) != super::ApState::Running {
                return Err(Error::NO_ENTRY);
            }
            Operation::StopAp(t, l)
        }
        u::NL80211_CMD_CHANNEL_SWITCH => Operation::ChannelSwitch(ap::switch(
            attrs,
            t,
            existing_link(registry, t, attrs)?,
            policy,
        )?),
        u::NL80211_CMD_RADAR_DETECT => Operation::RadarDetect(dfs::start(
            attrs,
            t,
            existing_link(registry, t, attrs)?,
            policy,
        )?),
        u::NL80211_CMD_NOTIFY_RADAR => Operation::NotifyRadar(dfs::report(attrs, t)?),
        u::NL80211_CMD_SET_CHANNEL => {
            Operation::SetChannel(t, existing_link(registry, t, attrs)?, chandef(attrs)?)
        }
        _ => return Err(Error::UNSUPPORTED),
    })
}

/// Whether the native typed command boundary recognizes this command.
/// A driver must additionally qualify its own implementation.
#[must_use = "advertise only operations with an implemented native handler"]
pub const fn implemented(cmd: u8) -> bool {
    route(cmd, false).is_ok()
}
