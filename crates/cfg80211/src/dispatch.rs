// SPDX-License-Identifier: GPL-2.0-only
//! Native nl80211 handler boundary.
//!
//! The original decoded attributes are
//! borrowed only while dispatching. Reserve with the existing owners under
//! their locks; no external callback may execute while those locks are held.
//! Handler semantics follow backports 7.2 net/wireless/nl80211.c.

pub mod ap;
mod attributes;
pub mod bss;
pub mod dfs;
pub mod keys;
pub mod management;
pub mod operations;
pub mod owners;
pub mod replies;
pub mod scan;
pub mod station;

use crate::{
    inventory::{
        self, Activation, InterfaceId, InterfaceView, LinkId, LinkNumber, Namespace, ProfileSource,
        Registry, WiphyId, capability::Common,
    },
    nl80211::{
        decoder::{
            Attribute, DecodeError, Diagnostic, Features, INDEX_LEN, Permission, PolicyRef,
            Request, RequestHeader,
        },
        uapi as u,
    },
};
pub use attributes::Secret;
use attributes::{link_number, selector};
use core::num::{NonZeroU32, NonZeroU64};
pub use operations::{Command, DumpFilter, Operation};

/// Linux error and optional extack diagnostics (negative errno).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    errno: i32,
    /// Original parser diagnostic, when present.
    pub diagnostic: Option<Diagnostic>,
    /// Original outer-netlink-relative offending attribute offset.
    pub offset: Option<usize>,
    /// Original parser policy descriptor, absent for typed handler errors.
    pub policy: Option<PolicyRef>,
}

/// Result of a checked dispatch operation.
pub type Result<T> = core::result::Result<T, Error>;

impl Error {
    const fn new(errno: i32) -> Self {
        Self {
            errno,
            diagnostic: None,
            offset: None,
            policy: None,
        }
    }
    /// Invalid request or handler attribute combination.
    pub const INVALID: Self = Self::new(-22);
    /// Operation unsupported by the qualified frontend.
    pub const UNSUPPORTED: Self = Self::new(-95);
    /// No matching visible wireless device.
    pub const NO_DEVICE: Self = Self::new(-19);
    /// Interface is not operational.
    pub const DOWN: Self = Self::new(-100);
    /// Requested object does not exist.
    pub const NO_ENTRY: Self = Self::new(-2);
    /// Live private operation must be freshly prepared.
    pub const AGAIN: Self = Self::new(-11);
    /// Resource/operation busy.
    pub const BUSY: Self = Self::new(-16);
    /// Operation already completed or running.
    pub const ALREADY: Self = Self::new(-114);
    /// No associated link.
    pub const NO_LINK: Self = Self::new(-67);
    /// Insufficient privileges or foreign socket owner.
    pub const PERMISSION: Self = Self::new(-1);
    /// Input out of range.
    pub const RANGE: Self = Self::new(-34);
    /// Insufficient storage.
    pub const NO_SPACE: Self = Self::new(-28);
    /// Output message too large for the supplied transport buffer.
    pub const MESSAGE_SIZE: Self = Self::new(-90);
    /// Allocation failed.
    pub const NO_MEMORY: Self = Self::new(-12);
    /// Foreign or retired asynchronous identity.
    pub const STALE: Self = Self::new(-116);
    /// Invalid/unavailable hardware address.
    pub const ADDRESS: Self = Self::new(-99);
    /// Not connected.
    pub const NOT_CONNECTED: Self = Self::new(-107);
    /// Protocol failure.
    pub const PROTOCOL: Self = Self::new(-71);

    /// Preserve a negative Linux platform errno returned by an adapter.
    #[must_use = "propagate the exact negative Linux error"]
    pub const fn platform(errno: i32) -> Self {
        if errno < 0 && errno >= -4095 {
            Self::new(errno)
        } else {
            Self::PROTOCOL
        }
    }

    /// Exact negative Linux ABI errno.
    #[must_use = "return the error in the original netlink ABI"]
    pub const fn linux(self) -> i32 {
        self.errno
    }

    pub(super) const fn bad(attr: Attribute<'_>) -> Self {
        Self {
            errno: -22,
            diagnostic: Some(Diagnostic::Policy),
            offset: Some(attr.offset()),
            policy: None,
        }
    }
}

impl From<DecodeError> for Error {
    fn from(error: DecodeError) -> Self {
        Self {
            errno: error.errno.linux(),
            diagnostic: error.diagnostic,
            offset: error.offset,
            policy: error.policy,
        }
    }
}

impl From<inventory::Error> for Error {
    fn from(error: inventory::Error) -> Self {
        match error {
            inventory::Error::Storage => Self::NO_MEMORY,
            inventory::Error::Exhausted => Self::NO_SPACE,
            inventory::Error::Stale => Self::STALE,
            inventory::Error::Invalid => Self::INVALID,
            inventory::Error::NotFound => Self::NO_DEVICE,
            inventory::Error::Unsupported => Self::UNSUPPORTED,
            inventory::Error::Busy | inventory::Error::State => Self::BUSY,
        }
    }
}

/// Non-reusable userspace socket identity, not merely a recyclable port ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Socket {
    /// Owning network namespace.
    pub namespace: Namespace,
    /// Lifetime allocated by the transport's socket owner.
    pub incarnation: NonZeroU64,
    /// Netlink port ID for delivery to the original live socket only.
    pub port: NonZeroU32,
}

/// Trusted transport credentials, evaluated against the source namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// Sender identity.
    pub socket: Socket,
    /// `CAP_NET_ADMIN` in the namespace's user namespace.
    pub namespace_admin: bool,
    /// `CAP_NET_ADMIN` in the initial user namespace.
    pub global_admin: bool,
}

impl Context {
    const fn authorize(self, permission: Permission) -> Result<()> {
        let allowed = match permission {
            Permission::None => true,
            Permission::NamespaceAdmin => self.namespace_admin || self.global_admin,
            Permission::GlobalAdmin => self.global_admin,
        };
        if allowed {
            Ok(())
        } else {
            Err(Error::PERMISSION)
        }
    }
}

/// Resolved registration and (where required) exact live activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    /// Namespace-qualified inventory view.
    pub interface: InterfaceView,
    /// Exact running activation; absent for a down registration.
    pub activation: Option<Activation>,
}

impl Target {
    /// The original registered interface incarnation.
    #[must_use = "route operations to the resolved original interface"]
    pub const fn id(self) -> InterfaceId {
        self.interface.id
    }
}

/// Link selection for control operations. Legacy link zero is not explicit MLO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkTarget {
    /// Legacy implicit link; its resource may be created by this operation.
    Legacy,
    /// Exact already published MLD link incarnation.
    Mld(LinkId),
}

impl LinkTarget {
    /// Optional explicit on-wire link ID.
    #[must_use = "encode only explicit MLD link identifiers"]
    pub const fn number(self) -> Option<u8> {
        match self {
            Self::Legacy => None,
            Self::Mld(id) => match id.number() {
                LinkNumber::Mld(n) => Some(n),
                LinkNumber::Legacy => None,
            },
        }
    }
}

/// Scan-channel result from the actual regulatory/radio authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanChannel {
    /// The radio does not contain this frequency.
    Unknown,
    /// Known but disabled or not allowed for this interface.
    Disabled,
    /// Valid and can be scanned (active/passive restrictions remain in the grant).
    Available,
    /// Valid but not reachable with current off-channel ownership.
    OffchannelBusy,
}

/// Read-only snapshot of AP lifecycle and connection state, obtained from
/// the actual MLME/AP owners while holding their serialization lock.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InterfaceState {
    /// Station has an installed association (not merely authentication).
    pub connected: bool,
    /// Original socket owner, when the connection requested ownership.
    pub connection_owner: Option<Socket>,
    /// IBSS has joined its network.
    pub ibss_joined: bool,
}

/// Live AP-link phase relevant to the UAPI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApState {
    /// No active AP.
    Idle,
    /// CAC or a lifecycle transition still owns the channel.
    Busy,
    /// Beaconing is installed.
    Running,
}

/// Driver/frontend-qualified non-inventory capabilities. Empty arrays
/// advertise no support; values are obtained from the same profile sent in
/// `GET_WIPHY`, not guessed independently by the decoder.
#[derive(Clone, Copy, Debug, Default)]
pub struct Limits<'a> {
    /// Maximum number of scan SSID entries.
    pub scan_ssids: u16,
    /// Maximum extra scan IE bytes.
    pub scan_ie_bytes: u16,
    /// Exact supported cipher suite selectors.
    pub ciphers: &'a [u32],
    /// Exact supported AKM selectors.
    pub akms: &'a [u32],
    /// Scan flags qualified by hardware, regulatory and frontend owners.
    pub scan_flags: u32,
    /// Independent frontend capability bits.
    pub features: Qualified,
    /// Qualified authentication mask for split AUTHENTICATE.
    pub auth_mask: u16,
    /// Qualified authentication mask for combined CONNECT.
    pub connect_auth_mask: u16,
    /// Qualified authentication mask for `START_AP`.
    pub ap_auth_mask: u16,
}

/// Physical netdev lookup result for a legacy discovery dump.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryNetdev {
    /// No netdev with this index in the original namespace.
    Missing,
    /// Existing non-wireless netdev; retain the preceding filter.
    Other,
    /// Existing wireless netdev with its original raw PHY index.
    ///
    /// The physical registration can still exist while its wireless inventory
    /// record is closing. Resolve the actual netdev association, not merely
    /// a numeric index in the currently visible inventory.
    Wireless(u32),
}

/// Read access to the actual registered frontend and resource owners.
/// The dispatcher is not another scan, association, key, AP or regulatory owner.
pub trait Policy {
    /// Look up the actual namespace-local physical netdev and its native
    /// wireless registration under frontend serialization. A closing or
    /// non-visible wireless registration still supplies its original index.
    fn discovery_netdev(&self, namespace: Namespace, ifindex: NonZeroU32) -> DiscoveryNetdev;
    /// Whether this operation is implemented by this qualified frontend.
    fn supports(&self, wiphy: Option<WiphyId>, command: u8) -> bool;
    /// Limits obtained from the exact published profile.
    fn limits(&self, wiphy: WiphyId) -> Limits<'_>;
    /// Whether this wiphy owns its regulatory domain, even before a domain
    /// is available for a scoped `GET_REG`.
    fn self_managed_regulatory(&self, _: WiphyId) -> bool {
        false
    }
    /// Optional actual available TX/RX antenna masks. Unknown hardware
    /// capability is not advertised as a fabricated mask.
    fn antenna_masks(&self, _: WiphyId) -> Option<replies::AntennaMasks> {
        None
    }
    /// Management frame types implemented for this interface role.
    fn management_types(
        &self,
        _: WiphyId,
        _: inventory::capability::Role,
    ) -> Option<management::Types> {
        None
    }
    /// Actual qualified metadata for the exact physical member.
    fn radio_details(&self, _: WiphyId, _: inventory::Physical) -> replies::RadioDetails {
        replies::RadioDetails::default()
    }
    /// Connection facts derived from the existing station owner.
    fn interface_state(&self, interface: InterfaceId) -> InterfaceState;
    /// AP phase derived from its existing lifecycle owner.
    fn ap_state(&self, target: Target, link: LinkTarget) -> ApState;
    /// Whether a scan or its terminal notification still owns the wiphy.
    fn scan_busy(&self, wiphy: WiphyId) -> bool;
    /// Scan admission from the existing regulatory/radio owner.
    fn scan_channel(&self, interface: InterfaceId, frequency_khz: u32) -> ScanChannel;
    /// Frequencies in the actual qualified hardware profile, in stable order.
    fn scan_frequencies(&self, wiphy: WiphyId) -> impl Iterator<Item = u32> + '_;
}

fn target<P: ProfileSource>(
    registry: &Registry<'_, P>,
    context: Context,
    attrs: &Request<'_, '_>,
    netdev: bool,
    up: bool,
) -> Result<Target> {
    let interface = registry
        .resolve(context.socket.namespace, selector(attrs)?)
        .map_err(|error| {
            if error == inventory::Error::Invalid {
                Error::INVALID
            } else {
                Error::NO_DEVICE
            }
        })?;
    if netdev && interface.spec.ifindex.is_none() {
        return Err(Error::INVALID);
    }
    let activation = registry.running(interface.id).ok();
    if up && activation.is_none() {
        return Err(Error::DOWN);
    }
    Ok(Target {
        interface,
        activation,
    })
}

fn wiphy<P: ProfileSource>(
    registry: &Registry<'_, P>,
    context: Context,
    attrs: &Request<'_, '_>,
) -> Result<WiphyId> {
    let select = selector(attrs)?;
    if select.wdev.is_some() || select.ifindex.is_some() {
        return Ok(target(registry, context, attrs, false, false)?.id().wiphy());
    }
    registry
        .resolve_wiphy(
            context.socket.namespace,
            select.wiphy.ok_or(Error::INVALID)?,
        )
        .map_err(|_| Error::NO_DEVICE)
}

fn common<P: ProfileSource>(
    registry: &Registry<'_, P>,
    context: Context,
    wiphy: WiphyId,
) -> Result<Common> {
    registry
        .profile(context.socket.namespace, wiphy)
        .map_err(|_| Error::NO_DEVICE)?
        .common()
        .ok_or(Error::NO_DEVICE)
}

fn existing_link<P: ProfileSource>(
    registry: &Registry<'_, P>,
    target: Target,
    attrs: &Request<'_, '_>,
) -> Result<LinkTarget> {
    let number = link_number(attrs)?;
    match (target.interface.valid_links, number) {
        (0, None) => Ok(LinkTarget::Legacy),
        (mask, Some(n)) if mask & (1 << n) != 0 => registry
            .resolve_link(target.id(), LinkNumber::Mld(n))
            .map(LinkTarget::Mld)
            .map_err(|_| Error::INVALID),
        _ => Err(Error::INVALID),
    }
}

fn support(policy: &impl Policy, wiphy: Option<WiphyId>, command: u8) -> Result<()> {
    if policy.supports(wiphy, command) {
        Ok(())
    } else {
        Err(Error::UNSUPPORTED)
    }
}

/// Decode and resolve a request against the live inventory.
///
/// Credentials are
/// enforced before structural policy, just like generic netlink. On success
/// the caller must reserve the real operation under the same lock before
/// releasing it. The borrowed request must not be stored in an async owner.
/// # Errors
/// Linux structural, privilege, selector, capability or command-specific
/// handler errors. No owner is mutated by a rejected request.
pub fn prepare<'a, P: ProfileSource>(
    context: Context,
    features: Features,
    payload: &'a [u8],
    flags: u16,
    index: &mut [u32; INDEX_LEN],
    registry: &Registry<'_, P>,
    policy: &impl Policy,
) -> Result<Command<'a>> {
    let header = RequestHeader::parse(payload, flags, features)?;
    context.authorize(header.permission())?;
    // The historical wiphy and interface dump handlers ignore liberal
    // parse failures; all other operations preserve the parser error.
    let attrs = if header.unchecked_dump() && header.command() != u::NL80211_CMD_GET_REG {
        match header.validate_legacy_dump(index) {
            Ok(attrs) => attrs,
            Err(_)
                if matches!(
                    header.command(),
                    u::NL80211_CMD_GET_WIPHY | u::NL80211_CMD_GET_INTERFACE
                ) =>
            {
                header.validate(index)?
            }
            Err(error) => return Err(error.into()),
        }
    } else {
        header.validate(index)?
    };
    let warning = if header.unchecked_dump() {
        None
    } else {
        attrs.warning()
    };
    match operations::prepare(context, registry, policy, &attrs) {
        Ok(operation) => Ok(Command {
            context,
            operation,
            warning,
        }),
        Err(mut error) => {
            if error.diagnostic.is_none() {
                error.diagnostic = warning;
            }
            Err(error)
        }
    }
}

/// A typed command consumer under the real owner lock. It must reserve the
/// actual owner and return work to execute outside the lock; no synthetic
/// success or duplicate ownership state is permitted.
pub trait Consumer<P: ProfileSource>: Policy {
    /// Accepted synchronous result or owned asynchronous work.
    type Accepted;
    /// Apply a checked command while the inventory is still serialized.
    /// # Errors
    /// Actual native owner or adapter rejection.
    fn accept(
        &mut self,
        registry: &mut Registry<'_, P>,
        command: Command<'_>,
    ) -> Result<Self::Accepted>;
}

/// Decode and immediately hand off to the real native owners under one
/// serialization boundary.
/// # Errors
/// Decoder, privilege, handler or owner errors.
pub fn dispatch<P: ProfileSource, C: Consumer<P>>(
    context: Context,
    features: Features,
    payload: &[u8],
    flags: u16,
    index: &mut [u32; INDEX_LEN],
    registry: &mut Registry<'_, P>,
    consumer: &mut C,
) -> Result<C::Accepted> {
    let command = prepare(context, features, payload, flags, index, registry, consumer)?;
    consumer.accept(registry, command)
}

/// Independently qualified frontend feature mask.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Qualified(u16);
impl Qualified {
    /// Four-address station mode.
    pub const STATION_4ADDR: Self = Self(1);
    /// Four-address AP/VLAN mode.
    pub const AP_4ADDR: Self = Self(2);
    /// Extended key ID.
    pub const EXTENDED_KEY_ID: Self = Self(4);
    /// Beacon protection.
    pub const BEACON_PROTECTION: Self = Self(8);
    /// Optional MFP.
    pub const OPTIONAL_MFP: Self = Self(16);
    /// Association-frame encryption.
    pub const ASSOC_FRAME_ENCRYPTION: Self = Self(32);
    /// Control-port netlink transport.
    pub const CONTROL_PORT_NL: Self = Self(64);
    /// 802.1X handshake offload.
    pub const HANDSHAKE_1X: Self = Self(128);
    /// Per-peer IBSS group key support.
    pub const IBSS_RSN: Self = Self(256);
    /// Arbitrary negotiated control-port `EtherType`.
    pub const CONTROL_PORT_PROTOCOL: Self = Self(512);

    /// Combine independently qualified features.
    #[must_use = "retain only explicitly qualified features"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether a capability is qualified.
    #[must_use = "enforce the qualified feature mask"]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}
