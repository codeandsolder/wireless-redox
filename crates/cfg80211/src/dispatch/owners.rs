// SPDX-License-Identifier: GPL-2.0-only
//! Reservations against the existing native owners.
//!
//! The platform supplies
//! actual allocated resources and executes returned work after unlocking.
//! No handler may report success based solely on a decoded request.

use super::{
    Error, LinkTarget, Result, Socket, Target, ap, bss, operations::InterfaceConfig, station,
};
use crate::{
    inventory::{
        Activation, InterfaceChangeTicket, InterfaceId, InterfaceRegistration, InterfaceSpec,
        ProfileSource, Registry, Selector, WiphyId,
    },
    regulatory, scan,
};
use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::{ap as mac_ap, mlme};

pub(crate) fn live<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    target: Target,
) -> Result<Activation> {
    let view = registry.resolve(
        socket.namespace,
        Selector {
            wiphy: Some(target.id().wiphy().index()),
            wdev: Some(target.id().wire().get()),
            ifindex: target.interface.spec.ifindex,
        },
    )?;
    if view != target.interface {
        return Err(Error::STALE);
    }
    let active = registry.running(target.id()).map_err(|_| Error::DOWN)?;
    if Some(active) != target.activation {
        return Err(Error::STALE);
    }
    Ok(active)
}

/// Reserve registration before external interface creation.
/// # Errors
/// Invalid resource assignment or inventory conflict.
pub fn reserve_interface<P: ProfileSource>(
    registry: &mut Registry<'_, P>,
    socket: Socket,
    wiphy: WiphyId,
    config: InterfaceConfig<'_>,
    radio: NonZeroU64,
    address: [u8; 6],
) -> Result<InterfaceId> {
    registry.profile(socket.namespace, wiphy)?;
    if config.address.is_some_and(|a| a != address) {
        return Err(Error::INVALID);
    }
    registry
        .reserve_interface(
            wiphy,
            InterfaceRegistration {
                role: config.role,
                address,
                radio,
            },
        )
        .map_err(Into::into)
}

/// Reserve a replacement after the original activation has actually drained.
/// # Errors
/// Foreign registration, inconsistent request, busy or unsupported change.
pub fn change_interface<P: ProfileSource>(
    registry: &mut Registry<'_, P>,
    socket: Socket,
    target: Target,
    config: InterfaceConfig<'_>,
    radio: NonZeroU64,
) -> Result<InterfaceChangeTicket> {
    let view = registry.resolve(
        socket.namespace,
        Selector {
            wiphy: Some(target.id().wiphy().index()),
            wdev: Some(target.id().wire().get()),
            ifindex: target.interface.spec.ifindex,
        },
    )?;
    if view.spec != target.interface.spec {
        return Err(Error::STALE);
    }
    registry
        .begin_interface_change(
            view.id,
            InterfaceSpec {
                role: config.role,
                radio,
                address: config.address.unwrap_or(view.spec.address),
                ifindex: view.spec.ifindex,
            },
        )
        .map_err(Into::into)
}

/// Close interface admission before external owner cancellation and drainage.
/// # Errors
/// Foreign or stale registration.
pub fn close_interface<P: ProfileSource>(
    registry: &mut Registry<'_, P>,
    socket: Socket,
    target: Target,
) -> Result<()> {
    let view = registry.resolve(
        socket.namespace,
        Selector {
            wiphy: Some(target.id().wiphy().index()),
            wdev: Some(target.id().wire().get()),
            ifindex: target.interface.spec.ifindex,
        },
    )?;
    if view != target.interface {
        return Err(Error::STALE);
    }
    registry.close_interface(view.id).map_err(Into::into)
}

const fn scan_error(error: scan::Error) -> Error {
    match error {
        scan::Error::Busy => Error::BUSY,
        scan::Error::Closed => Error::NO_DEVICE,
        scan::Error::Exhausted => Error::NO_SPACE,
        scan::Error::Stale => Error::STALE,
    }
}

/// A terminal notification retains the original request until delivery
/// succeeds or the original transport destination is definitively gone.
#[derive(Debug)]
pub struct ScanCompletion<T> {
    /// Original ticket, independent of any reusable device pointer.
    pub ticket: scan::Ticket,
    /// Original activation and request owner.
    pub completion: scan::Completion<T>,
}

/// Compose the native scan owner with Linux's pending terminal message lane.
#[derive(Debug)]
pub struct ScanLane<T> {
    owner: scan::Owner<Activation, T>,
    interface: Option<Activation>,
    pending: Option<ScanCompletion<T>>,
    wiphy: WiphyId,
}

impl<T> ScanLane<T> {
    /// One lane per non-reusable wiphy registration.
    #[must_use = "retain this scan lane until its producer and message drain"]
    pub const fn new(wiphy: WiphyId) -> Self {
        Self {
            owner: scan::Owner::new(wiphy.incarnation()),
            interface: None,
            pending: None,
            wiphy,
        }
    }

    /// The original scan or terminal message still owns the wiphy.
    #[must_use = "reject a new trigger while a terminal notification is pending"]
    pub fn busy(&self) -> bool {
        self.owner.active().is_some() || self.pending.is_some()
    }

    /// Reserve the original allocated request under serialization.
    /// # Errors
    /// Stale activation, foreign wiphy or busy lane; returns request intact.
    pub fn begin<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        socket: Socket,
        target: Target,
        owner: T,
    ) -> core::result::Result<scan::Ticket, (Error, T)> {
        if target.id().wiphy() != self.wiphy {
            return Err((Error::STALE, owner));
        }
        let active = match live(registry, socket, target) {
            Ok(a) => a,
            Err(e) => return Err((e, owner)),
        };
        if self.pending.is_some() {
            return Err((Error::BUSY, owner));
        }
        let ticket = self
            .owner
            .begin(active, owner)
            .map_err(|(e, o)| (scan_error(e), o))?;
        self.interface = Some(active);
        Ok(ticket)
    }

    /// Roll back an actual synchronous submission rejection.
    /// # Errors
    /// Stale ticket.
    pub fn reject(&mut self, ticket: scan::Ticket) -> Result<T> {
        let request = self.owner.reject(ticket).map_err(scan_error)?;
        self.interface = None;
        Ok(request)
    }

    /// Request abort of the original activation. Duplicate aborts are
    /// idempotent while its request/message remains owned.
    /// # Errors
    /// No matching request.
    pub fn abort(&mut self, target: Target) -> Result<Option<scan::Ticket>> {
        let activation = target.activation.ok_or(Error::DOWN)?;
        if self.interface != Some(activation) {
            return Err(Error::NO_ENTRY);
        }
        Ok(self.owner.abort(activation))
    }

    /// Revoke the original scan on interface-down, even after its
    /// operational activation has stopped being externally resolvable.
    #[must_use = "wake the original producer to drain"]
    pub fn abort_interface(&mut self, interface: InterfaceId) -> Option<scan::Ticket> {
        let activation = self
            .interface
            .filter(|active| active.interface() == interface)?;
        self.owner.abort(activation)
    }

    /// The original activation remains owned through the terminal message.
    #[must_use = "do not retire an interface while its scan is retained"]
    pub fn references(&self, interface: InterfaceId) -> bool {
        self.interface
            .is_some_and(|active| active.interface() == interface)
    }

    /// Original retained request, including during cancellation.
    #[must_use = "qualify the exact retained scan work"]
    pub fn request(&self, ticket: scan::Ticket) -> Option<&T> {
        self.owner.request(ticket)
    }

    /// Producer cancellation state, checked before each subsequent RF batch.
    #[must_use = "do not start RF work for a retired or canceled scan"]
    pub fn running(&self, ticket: scan::Ticket) -> bool {
        self.owner.running(ticket)
    }

    /// Record actual producer retirement. Publication remains pending.
    /// # Errors
    /// Stale or foreign completion.
    pub fn complete(&mut self, ticket: scan::Ticket, aborted: bool) -> Result<()> {
        if self.pending.is_some() {
            return Err(Error::STALE);
        }
        let completion = self.owner.complete(ticket, aborted).map_err(scan_error)?;
        self.pending = Some(ScanCompletion { ticket, completion });
        Ok(())
    }

    /// Exact pending result; borrow until notification has been encoded.
    #[must_use = "deliver the original terminal notification"]
    pub const fn pending(&self) -> Option<&ScanCompletion<T>> {
        self.pending.as_ref()
    }

    /// Release only the exact terminal notification after publication.
    /// # Errors
    /// Stale or foreign completion.
    pub fn notified(&mut self, ticket: scan::Ticket) -> Result<scan::Completion<T>> {
        if self.pending.as_ref().is_none_or(|p| p.ticket != ticket) {
            return Err(Error::STALE);
        }
        let completion = self.pending.take().ok_or(Error::STALE)?.completion;
        self.interface = None;
        Ok(completion)
    }

    /// Permanently close before joining the real producer.
    #[must_use = "cancel and drain the original scan before wiphy retirement"]
    pub fn close(&mut self) -> Option<scan::Ticket> {
        self.owner.close()
    }
}

/// Map the original native station lifecycle rejection to its nl80211 errno.
#[must_use = "preserve the actual native rejection"]
pub const fn mlme_error(error: mlme::Error) -> Error {
    match error {
        mlme::Error::Down => Error::DOWN,
        mlme::Error::Busy => Error::BUSY,
        mlme::Error::Request | mlme::Error::Wire(_) => Error::INVALID,
        mlme::Error::Phase => Error::NOT_CONNECTED,
        mlme::Error::Stale => Error::STALE,
        mlme::Error::Exhausted => Error::NO_SPACE,
    }
}

fn selected(request: &station::Connect<'_>, topology: &mlme::topology::Target) -> Result<()> {
    let primary = topology.link(topology.primary()).ok_or(Error::INVALID)?;
    if topology.local().bytes() != request.target.interface.spec.address
        || request
            .bss
            .mld
            .is_some_and(|a| a != topology.peer().bytes())
        || request.bss.bssid.is_some_and(|a| a != primary.peer.bytes())
        || request.bss.link.is_some_and(|id| id != topology.primary())
        || request
            .bss
            .frequency_khz
            .is_some_and(|f| Some(f) != primary.channel.frequency_khz())
    {
        return Err(Error::INVALID);
    }
    Ok(())
}

fn security(request: &station::Connect<'_>) -> mlme::Security {
    if request.crypto.requires_authorization() {
        mlme::Security::Controlled
    } else {
        mlme::Security::Open
    }
}

/// Exact request owner metadata. The platform retains all original BSS
/// holds, IEs and security resources in the same record as this binding.
#[derive(Debug, Eq, PartialEq)]
pub struct ConnectionBinding {
    /// Original activation; never reused after down/up.
    activation: Activation,
    /// Exact native connection.
    id: mlme::ConnectionId,
    /// Socket owning the connection, if requested.
    socket: Option<Socket>,
    // Split authentication always has an exact socket, even without
    // a request for durable connection ownership.
    exchange_owner: Option<Socket>,
    bss: bss::Id,
}

impl ConnectionBinding {
    /// Original interface activation.
    #[must_use = "qualify events by the original activation"]
    pub const fn activation(&self) -> Activation {
        self.activation
    }

    /// Exact native connection identity.
    #[must_use = "route operations to the original connection"]
    pub const fn id(&self) -> mlme::ConnectionId {
        self.id
    }

    /// Optional durable connection socket owner.
    #[must_use = "route events to the original owning socket"]
    pub const fn socket_owner(&self) -> Option<Socket> {
        self.socket
    }

    /// Exact socket owning a split authentication before association.
    #[must_use = "route authentication frames to the original socket"]
    pub const fn exchange_owner(&self) -> Option<Socket> {
        self.exchange_owner
    }

    /// Original retained primary BSS cache identity.
    #[must_use = "retain the original BSS hold through retirement"]
    pub const fn bss(&self) -> bss::Id {
        self.bss
    }
}

/// A selected topology, with already allocated peer and link lifetimes.
#[derive(Clone, Copy, Debug)]
pub struct Selected<'a> {
    /// Original held primary BSS from the qualified cache selection.
    pub bss: &'a bss::Hold,
    /// Qualified selected BSS/MLD.
    pub topology: mlme::topology::Target,
    /// Actual allocated peer identity.
    pub peer: NonZeroU64,
    /// Authentication owner selected by frontend capability negotiation.
    pub authentication: mlme::AuthOwner,
}

/// Reserve a station attempt in the existing MLME state machine.
/// # Errors
/// Foreign activation, wrong BSS selection or native MLME rejection.
#[inline(never)]
pub fn connect<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    station: &mut mlme::Station,
    request: &station::Connect<'_>,
    selection: &Selected<'_>,
    now: u64,
) -> Result<(ConnectionBinding, mlme::Effect)> {
    let activation = live(registry, socket, request.target)?;
    if station.interface() != request.target.id().wire() {
        return Err(Error::STALE);
    }
    selected(request, &selection.topology)?;
    if selection.bss.id().wiphy() != request.target.id().wiphy() || request.local_state_change {
        return Err(Error::INVALID);
    }
    let kind = match request.mode {
        station::Mode::Authenticate => mlme::RequestKind::Authenticate,
        station::Mode::Connect => mlme::RequestKind::Connect,
        station::Mode::Associate => return Err(Error::INVALID),
    };
    if kind == mlme::RequestKind::Authenticate {
        let auth = request.authentication()?;
        let owner = if auth.algorithm.native_open() {
            mlme::AuthOwner::Open
        } else if auth.algorithm.split_supported() {
            mlme::AuthOwner::External(auth.algorithm)
        } else {
            return Err(Error::UNSUPPORTED);
        };
        if owner != selection.authentication
            || auth.transaction != 1
            || (auth.status != 0
                && !(auth.algorithm == mlme::policy::Algorithm::SAE
                    && matches!(auth.status, 126 | 127)))
        {
            return Err(Error::INVALID);
        }
        if auth.algorithm == mlme::policy::Algorithm::EPPKE
            && selection.topology.mld()
            && !auth.has_multi_link()
            && !mlme::wire::has_multi_link(request.ies)
        {
            return Err(Error::INVALID);
        }
    } else {
        if let Some(auth) = request.auth {
            let algorithm = station::algorithm_from_uapi(auth)?;
            match selection.authentication {
                mlme::AuthOwner::Open if !algorithm.native_open() => return Err(Error::INVALID),
                mlme::AuthOwner::External(actual) if actual != algorithm => {
                    return Err(Error::INVALID);
                }
                _ => (),
            }
        }
        if matches!(selection.authentication, mlme::AuthOwner::External(_))
            && !(request.socket_owner && request.external_auth)
        {
            return Err(Error::INVALID);
        }
    }
    let ssid = mlme::Ssid::new(request.bss.ssid).ok_or(Error::INVALID)?;
    let native = mlme::Request {
        target: selection.topology,
        peer_lifetime: selection.peer,
        ssid,
        authentication: selection.authentication,
        kind,
        security: security(request),
    };
    let (id, effect) = station.start(native, now).map_err(mlme_error)?;
    Ok((
        ConnectionBinding {
            activation,
            id,
            socket: (kind == mlme::RequestKind::Connect && request.socket_owner).then_some(socket),
            exchange_owner: (kind == mlme::RequestKind::Authenticate).then_some(socket),
            bss: selection.bss.id(),
        },
        effect,
    ))
}

fn connection_binding<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    target: Target,
    connection: &ConnectionBinding,
) -> Result<()> {
    if live(registry, socket, target)? != connection.activation
        || connection.id.interface() != target.id().wire()
    {
        return Err(Error::STALE);
    }
    if connection.socket.is_some_and(|s| s != socket) {
        return Err(Error::PERMISSION);
    }
    Ok(())
}

fn binding<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    target: Target,
    connection: &ConnectionBinding,
) -> Result<()> {
    connection_binding(registry, socket, target, connection)?;
    if connection.exchange_owner.is_some_and(|s| s != socket) {
        return Err(Error::PERMISSION);
    }
    Ok(())
}

/// Continue the exact retained split authentication exchange.
///
/// The caller uses the same primary BSS hold and peer/link allocation
/// as the initial request. It retains the original `AUTH_DATA` and IEs
/// until the returned transmission and any retries have retired.
/// # Errors
/// Stale activation, foreign socket, wrong held BSS/target/algorithm or phase.
#[inline(never)]
pub fn continue_authentication<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    station: &mut mlme::Station,
    connection: &ConnectionBinding,
    request: &station::Connect<'_>,
    selection: &Selected<'_>,
    now: u64,
) -> Result<mlme::Effect> {
    binding(registry, socket, request.target, connection)?;
    if connection.exchange_owner != Some(socket) || request.local_state_change {
        return Err(Error::PERMISSION);
    }
    let original = station.request(connection.id).ok_or(Error::STALE)?;
    selected(request, &selection.topology)?;
    if selection.bss.id() != connection.bss
        || original.kind != mlme::RequestKind::Authenticate
        || request.mode != station::Mode::Authenticate
        || original.target != selection.topology
        || original.peer_lifetime != selection.peer
        || original.authentication != selection.authentication
        || original.ssid.bytes() != request.bss.ssid
    {
        return Err(Error::INVALID);
    }
    let auth = request.authentication()?;
    if original.authentication == mlme::AuthOwner::Open {
        if !auth.algorithm.native_open() {
            return Err(Error::INVALID);
        }
        return station
            .repeat_open_authentication(connection.id, now)
            .map_err(mlme_error);
    }
    let exchange = station.split_exchange(connection.id).ok_or(Error::BUSY)?;
    station
        .split_transmit(exchange, auth, request.ies, now)
        .map_err(mlme_error)
}

/// Exact selected primary and optional extension to partner links.
#[derive(Clone, Copy, Debug)]
pub struct AssociationTarget<'a> {
    /// Original primary BSS hold, retained through association and drain.
    pub bss: &'a bss::Hold,
    /// Qualified primary and partner link allocations.
    pub topology: &'a mlme::topology::Target,
}

/// Continue the original split authentication with a qualified association.
///
/// A split SME can authenticate on its command socket and request durable
/// ownership on a dedicated association socket. Only the successful
/// association transfers ownership. Authentication retries remain bound
/// to the original socket until then.
/// # Errors
/// Stale owner, foreign socket, wrong topology or native phase.
pub fn associate<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    station: &mut mlme::Station,
    connection: &mut ConnectionBinding,
    request: &station::Connect<'_>,
    selection: AssociationTarget<'_>,
    now: u64,
) -> Result<mlme::Effect> {
    connection_binding(registry, socket, request.target, connection)?;
    let exchange = connection.exchange_owner.ok_or(Error::PERMISSION)?;
    // Both commands require namespace administration. A different live
    // port must explicitly take ownership, and a recycled authentication
    // port must never stand in for its previous incarnation.
    if exchange != socket
        && (!request.socket_owner
            || exchange.namespace != socket.namespace
            || exchange.port == socket.port)
    {
        return Err(Error::PERMISSION);
    }
    selected(request, selection.topology)?;
    let original = station.request(connection.id).ok_or(Error::STALE)?;
    if request.mode != station::Mode::Associate
        || original.kind != mlme::RequestKind::Authenticate
        || original.ssid.bytes() != request.bss.ssid
        || selection.bss.id() != connection.bss
        || !original.target.same_primary(selection.topology)
    {
        return Err(Error::INVALID);
    }
    let previous = request
        .previous_bssid
        .map(|a| mlme::topology::Address::new(a).ok_or(Error::INVALID))
        .transpose()?;
    let effect = if let Some(exchange) = station.split_exchange(connection.id) {
        station.associate_verified(
            exchange,
            selection.topology,
            security(request),
            previous,
            now,
        )
    } else {
        station.associate(
            connection.id,
            selection.topology,
            security(request),
            previous,
            now,
        )
    }
    .map_err(mlme_error)?;
    connection.exchange_owner = None;
    connection.socket = request.socket_owner.then_some(socket);
    Ok(effect)
}

/// Handle closure of an exact original socket, never a recycled port ID.
///
/// An unowned completed association is not disconnected when its former
/// authentication socket closes. The caller retains the BSS/request owner
/// through the returned exact drain effect.
/// # Errors
/// Stale connection or native teardown failure.
pub fn socket_closed(
    station: &mut mlme::Station,
    connection: &mut ConnectionBinding,
    socket: Socket,
    now: u64,
) -> Result<mlme::Effect> {
    if connection.exchange_owner != Some(socket) && connection.socket != Some(socket) {
        return Ok(mlme::Effect::NONE);
    }
    let effect = station
        .disconnect(
            connection.id,
            mlme::wire::DisconnectKind::Deauthentication,
            3,
            connection.exchange_owner.is_none(),
            now,
        )
        .map_err(mlme_error)?;
    connection.exchange_owner = None;
    connection.socket = None;
    Ok(effect)
}

/// Disconnect the exact connection without deriving identity from a MAC.
/// # Errors
/// Foreign socket, peer or activation, or native MLME rejection.
pub fn disconnect<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    station: &mut mlme::Station,
    connection: &ConnectionBinding,
    request: station::Disconnect<'_>,
    kind: mlme::wire::DisconnectKind,
    now: u64,
) -> Result<mlme::Effect> {
    binding(registry, socket, request.target, connection)?;
    let original = station.request(connection.id).ok_or(Error::NOT_CONNECTED)?;
    if request
        .peer
        .is_some_and(|a| a != original.target.peer().bytes())
    {
        return Err(Error::NO_LINK);
    }
    station
        .disconnect(
            connection.id,
            kind,
            request.reason,
            !request.local_state_change,
            now,
        )
        .map_err(mlme_error)
}

/// Accept a socket's external authentication response only for its original
/// pending MLME ticket and selected BSS.
/// # Errors
/// Stale ticket, wrong peer, foreign owner or native phase.
pub fn external_auth<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    station: &mut mlme::Station,
    connection: &ConnectionBinding,
    request: station::ExternalAuth<'_>,
    ticket: mlme::Ticket,
    now: u64,
) -> Result<mlme::Effect> {
    binding(registry, socket, request.target, connection)?;
    if connection.exchange_owner.is_some()
        || connection.socket != Some(socket)
        || ticket.connection() != connection.id
    {
        return Err(Error::PERMISSION);
    }
    let original = station.request(connection.id).ok_or(Error::STALE)?;
    if request.bssid != original.target.peer().bytes()
        || request.ssid.is_some_and(|s| s != original.ssid.bytes())
    {
        return Err(Error::INVALID);
    }
    station
        .external_result(
            ticket,
            if request.status == 0 {
                Ok(())
            } else {
                Err(request.status)
            },
            now,
        )
        .map_err(mlme_error)
}

pub(crate) const fn ap_error(error: mac_ap::Error) -> Error {
    match error {
        mac_ap::Error::State | mac_ap::Error::Busy => Error::BUSY,
        mac_ap::Error::Stale => Error::STALE,
        mac_ap::Error::Exhausted => Error::NO_SPACE,
        mac_ap::Error::Offload => Error::UNSUPPORTED,
        mac_ap::Error::Buffer => Error::MESSAGE_SIZE,
        _ => Error::INVALID,
    }
}

/// Reserve AP start in its actual link owner with a checked RF grant.
/// The platform retains the grant through teardown and performs the
/// hardware operation before publishing the ticket.
/// # Errors
/// Wrong regulatory context/DTIM or native AP rejection; returns config.
pub fn start_ap<C: core::borrow::Borrow<regulatory::Grant>, T>(
    link: &mut mac_ap::lifecycle::ApLink<C, T>,
    request: &ap::Start<'_>,
    config: mac_ap::lifecycle::Configuration<C, T>,
) -> core::result::Result<mac_ap::lifecycle::Ticket, (Error, mac_ap::lifecycle::Configuration<C, T>)>
{
    // This generic AP owner does not yet have a hardware-qualified paired
    // threshold/power programming receipt. Do not silently drop the UAPI
    // request or advertise an applied setting. The actual driver adapter
    // must supply the qualified transaction when that feature is enabled.
    if request.spatial_reuse.is_some() {
        return Err((Error::UNSUPPORTED, config));
    }
    if request
        .channel
        .is_some_and(|c| c != config.channel.borrow().request.channel)
        || NonZeroU8::new(request.dtim) != Some(config.dtim_period)
        || !matches!(
            config.channel.borrow().request.operation,
            regulatory::Operation::Initiate(_)
        )
    {
        return Err((Error::INVALID, config));
    }
    link.start(config).map_err(|(e, c)| (ap_error(e), c))
}

/// Reserve beacon replacement with the real AP link owner.
/// # Errors
/// Native phase or identity rejection; returns the template.
pub fn update_ap<C, T>(
    link: &mut mac_ap::lifecycle::ApLink<C, T>,
    template: T,
) -> core::result::Result<mac_ap::lifecycle::Ticket, (Error, T)> {
    link.update(template).map_err(|(e, t)| (ap_error(e), t))
}

/// Reserve CSA with the real AP link owner after regulatory admission.
/// # Errors
/// Mismatched requested channel/count or native rejection; returns owners.
pub fn switch_ap<C: core::borrow::Borrow<regulatory::Grant>, T>(
    link: &mut mac_ap::lifecycle::ApLink<C, T>,
    request: &ap::Switch<'_>,
    config: mac_ap::lifecycle::Switch<C, T>,
) -> core::result::Result<mac_ap::lifecycle::AnnouncementId, (Error, mac_ap::lifecycle::Switch<C, T>)>
{
    if request.channel != config.target.channel.borrow().request.channel
        || request.count != config.count
        || request.block_tx != config.block_tx
        || !matches!(
            config.target.channel.borrow().request.operation,
            regulatory::Operation::Initiate(_)
        )
    {
        return Err((Error::INVALID, config));
    }
    link.announce(config).map_err(|(e, c)| (ap_error(e), c))
}

/// Reserve AP stop, retaining the original resources until real completion.
/// # Errors
/// Native AP rejection.
pub fn stop_ap<C, T>(
    link: &mut mac_ap::lifecycle::ApLink<C, T>,
) -> Result<mac_ap::lifecycle::Ticket> {
    link.stop().map_err(ap_error)
}

/// Validate that a retained MLD link is still the exact inventory incarnation.
/// # Errors
/// Stale link or activation.
pub fn link<P: ProfileSource>(
    registry: &Registry<'_, P>,
    socket: Socket,
    target: Target,
    link: LinkTarget,
) -> Result<Activation> {
    let activation = live(registry, socket, target)?;
    if let LinkTarget::Mld(id) = link {
        if id.interface() != target.id() {
            return Err(Error::STALE);
        }
        registry.live_link(id)?;
    }
    Ok(activation)
}

pub(crate) const fn regulatory_error(error: regulatory::Error) -> Error {
    match error {
        regulatory::Error::Geometry | regulatory::Error::Policy => Error::INVALID,
        regulatory::Error::Prohibited | regulatory::Error::Evidence => Error::PERMISSION,
        regulatory::Error::Dfs | regulatory::Error::Busy => Error::BUSY,
        regulatory::Error::Capacity => Error::NO_SPACE,
        regulatory::Error::Stale => Error::STALE,
        regulatory::Error::Time => Error::RANGE,
    }
}

/// Reserve the original regulatory operation, with actual environmental,
/// waveform, expiry and role evidence supplied by its platform owner.
/// # Errors
/// Inconsistent requested geometry or regulatory admission failure.
pub fn reserve_channel<P: regulatory::PolicyProvider>(
    owner: &mut regulatory::Owner<'_, P>,
    requested: regulatory::ChannelDef,
    request: regulatory::Request,
    now: u64,
) -> Result<regulatory::Grant> {
    if requested != request.channel {
        return Err(Error::INVALID);
    }
    owner.request(request, now).map_err(regulatory_error)
}

/// Revalidate the retained grant before hardware publication, including
/// the actual owner's expiry and DFS monitoring evidence.
/// # Errors
/// Foreign, stale, revoked or receive-only grant.
pub fn validate_channel<P: regulatory::PolicyProvider>(
    owner: &mut regulatory::Owner<'_, P>,
    grant: &regulatory::Grant,
    transmit: bool,
    now: u64,
) -> Result<()> {
    let live = owner
        .validate(grant.ticket, transmit, now)
        .map_err(regulatory_error)?;
    if live.context != grant.context
        || live.request != grant.request
        || live.admission != grant.admission
    {
        return Err(Error::STALE);
    }
    Ok(())
}

const fn key_error(error: wireless_mac80211::rx_security::Error) -> Error {
    use wireless_mac80211::rx_security::Error as KeyError;
    match error {
        KeyError::Busy
        | KeyError::RetireRequired
        | KeyError::OccupiedOutput
        | KeyError::WrongPhase => Error::BUSY,
        KeyError::WrongIdentity => Error::STALE,
        KeyError::GenerationExhausted => Error::NO_SPACE,
        _ => Error::INVALID,
    }
}

/// Reserve a key installation using the exact native scope and securely
/// allocated material owner. The supplied scope is resolved by the original
/// peer/link owner, not synthesized from the userspace key index.
///
/// RX-only extended-key mode is carried in the original programming request;
/// it is not the same as the whole key table's receive-only group scope.
/// # Errors
/// Wrong scope, material, suite or native key lifecycle rejection.
fn stage_key<K: AsRef<[u8]>, A: wireless_mac80211::rx_security::Suite, const D: usize>(
    table: &mut wireless_mac80211::rx_security::KeyTable<K, A, D>,
    scope: wireless_mac80211::rx_security::Scope,
    index: u8,
    suite: A,
    request: super::keys::Install<'_>,
    proposed: &mut Option<K>,
    retired: &mut Option<K>,
) -> Result<wireless_mac80211::rx_security::Install> {
    if table.scope() != scope
        || !proposed
            .as_ref()
            .is_some_and(|p| wireless_mac80211::crypto::equal(p.as_ref(), request.material.bytes()))
    {
        return Err(Error::INVALID);
    }
    let initial = super::keys::initial_sequence(request.sequence)?;
    table
        .stage(index, suite, initial, proposed, retired)
        .map_err(key_error)
}

/// Reserve removal by the exact key incarnation retained by the peer owner.
/// # Errors
/// Foreign scope, stale identity or native key lifecycle rejection.
pub fn remove_key<K, A: wireless_mac80211::rx_security::Suite, const D: usize>(
    table: &mut wireless_mac80211::rx_security::KeyTable<K, A, D>,
    identity: wireless_mac80211::rx_security::Identity,
) -> Result<wireless_mac80211::rx_security::Operation> {
    table.begin_remove(identity).map_err(key_error)
}

/// Stage a temporal data key using the exact suite from the checked request.
/// # Errors
/// Invalid cipher or native key lifecycle rejection.
pub fn stage_data_key<K: AsRef<[u8]>>(
    table: &mut wireless_mac80211::rx_security::Keys<K>,
    scope: wireless_mac80211::rx_security::Scope,
    index: u8,
    request: super::keys::Install<'_>,
    proposed: &mut Option<K>,
    retired: &mut Option<K>,
) -> Result<wireless_mac80211::rx_security::Install> {
    let Some(super::keys::Cipher::Data(suite)) = super::keys::Cipher::from_uapi(request.cipher)
    else {
        return Err(Error::UNSUPPORTED);
    };
    stage_key(table, scope, index, suite, request, proposed, retired)
}

/// Stage a broadcast management integrity key in the actual BIP owner.
/// # Errors
/// Invalid management suite or native key lifecycle rejection.
pub fn stage_bip_key<K: AsRef<[u8]>>(
    table: &mut wireless_mac80211::rx_security::BipKeys<K>,
    scope: wireless_mac80211::rx_security::Scope,
    index: u8,
    request: super::keys::Install<'_>,
    proposed: &mut Option<K>,
    retired: &mut Option<K>,
) -> Result<wireless_mac80211::rx_security::Install> {
    let Some(super::keys::Cipher::Management(suite)) =
        super::keys::Cipher::from_uapi(request.cipher)
    else {
        return Err(Error::UNSUPPORTED);
    };
    stage_key(table, scope, index, suite, request, proposed, retired)
}

/// Qualify the current connection and endpoint activation before transferring
/// an already constructed packet to its native queue. The original owner is
/// returned on rejection, including a full queue.
/// # Errors
/// A stale connection/endpoint, closed admission or exhausted queue capacity.
pub fn enqueue_station<P: ProfileSource, T, S>(
    registry: &Registry<'_, P>,
    socket: Socket,
    target: Target,
    connection: &ConnectionBinding,
    queue: &mut crate::endpoint::Queue<mlme::ConnectionId, T, S>,
    packet: T,
) -> core::result::Result<(), (Error, T)>
where
    S: AsMut<[Option<crate::endpoint::Packet<mlme::ConnectionId, T>>]>
        + AsRef<[Option<crate::endpoint::Packet<mlme::ConnectionId, T>>]>,
{
    if let Err(error) = binding(registry, socket, target, connection) {
        return Err((error, packet));
    }
    if queue.endpoint() != target.id().wire()
        || queue
            .active()
            .is_none_or(|active| active.route() != connection.id)
    {
        return Err((Error::STALE, packet));
    }
    queue.push(packet).map_err(|error| match error {
        crate::endpoint::Rejected::Closed(owner) => (Error::DOWN, owner),
        crate::endpoint::Rejected::Full(owner) | crate::endpoint::Rejected::Paused(owner) => {
            (Error::BUSY, owner)
        }
    })
}
