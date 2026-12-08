// SPDX-License-Identifier: GPL-2.0-only
//! AP control-port binding to the original accepted BSS and association.
//! The scheduler and its status credits are shared with station mode.

use super::{
    ControlFrame, ControlPort, EthernetHeader, InterfaceView, Namespace, PREAUTH, PortPolicy,
    PortTransport, Receive, ReceiveIdentity, ReceiveRole, Socket, StatusSource, StatusTarget,
    Transmit,
};
use crate::{
    dispatch::{Error, Result, Target, ap::Start},
    inventory::{ProfileSource, Registry, Selector, capability::Role},
    runtime::{ap, station::mac_error},
};
use core::num::NonZeroU64;
use wireless_mac80211::{
    ap::{buffer::Storage, lifecycle::ApLink},
    runtime::tx::{ApSource, Route, ap::Link, key::KeyAuthority},
};

/// Original AP control transport from the accepted start request.
/// No independent authorization or key state is retained here.
#[derive(Clone, Copy, Debug)]
pub struct Binding {
    link: ap::Binding,
    namespace: Namespace,
    socket: Option<Socket>,
    port: ControlPort,
    security: PortPolicy,
}

impl From<Binding> for StatusTarget {
    fn from(binding: Binding) -> Self {
        Self {
            activation: binding.link.activation(),
            namespace: binding.namespace,
            source: StatusSource::Ap(binding.link.native()),
        }
    }
}

impl Binding {
    /// Capture the exact checked AP start request and its original socket.
    /// The caller retains this binding with the accepted native BSS owner.
    ///
    /// # Errors
    /// Foreign interface/link or inconsistent negotiated policy.
    pub fn new<P: ProfileSource>(
        registry: &Registry<'_, P>,
        link: ap::Binding,
        socket: Socket,
        request: &Start<'_>,
        security: PortPolicy,
    ) -> Result<Self> {
        let target = request.target;
        let port = request.crypto.port;
        let interface = registry.resolve(
            socket.namespace,
            Selector {
                wdev: Some(target.id().wire().get()),
                ..Selector::default()
            },
        )?;
        if interface != target.interface
            || !matches!(interface.spec.role, Role::Ap | Role::P2pGo)
            || target.activation != Some(link.activation())
            || registry.running(target.id())? != link.activation()
            || request.link.number() != link.native().link().get()
            || matches!(request.link, crate::dispatch::LinkTarget::Mld(id) if id != link.inventory())
            || link.inventory().interface() != target.id()
            || security.ethertype != port.ethertype
            || security.clear_control != port.no_encrypt
            || request.crypto.requires_protection() && !security.protected_data
        {
            return Err(Error::STALE);
        }
        Ok(Self {
            link,
            namespace: socket.namespace,
            socket: matches!(port.transport, PortTransport::Netlink { .. }).then_some(socket),
            port,
            security,
        })
    }

    /// The original shared AP/RF binding, not a copied grant.
    #[must_use = "revalidate the actual AP link"]
    pub const fn link(self) -> ap::Binding {
        self.link
    }

    fn interface<P: ProfileSource>(&self, registry: &Registry<'_, P>) -> Result<InterfaceView> {
        let id = self.link.activation().interface();
        if registry.running(id)? != self.link.activation() {
            return Err(Error::STALE);
        }
        let interface = registry.resolve(
            self.namespace,
            Selector {
                wdev: Some(id.wire().get()),
                ..Selector::default()
            },
        )?;
        if !matches!(interface.spec.role, Role::Ap | Role::P2pGo) {
            return Err(Error::STALE);
        }
        Ok(interface)
    }

    /// Borrow the live AP receive scope for the exact associated peer.
    /// The original RX engine must still authenticate and check replay.
    ///
    /// # Errors
    /// Stale association/link/interface or changed control policy.
    pub fn receive<'a, P: ProfileSource, K: KeyAuthority, C, T>(
        &'a self,
        registry: &Registry<'_, P>,
        link: &Link<
            'a,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
    ) -> Result<Receive<'a>> {
        let interface = self.interface(registry)?;
        if link.identity != self.link.native()
            || link.peer.association().interface() != interface.id.wire()
            || link.peer.policy() != self.security
        {
            return Err(Error::STALE);
        }
        let (port, cleartext) = link.receive_policy().map_err(mac_error)?;
        let spec = registry.live_link(self.link.inventory())?;
        Ok(Receive {
            interface,
            role: ReceiveRole::Ap,
            transport: self.port.transport,
            socket: self.socket,
            link: link.identity.link().get(),
            identity: ReceiveIdentity {
                link: self.link.inventory(),
                peer_lifetime: link.peer.lifetime(),
                local: spec.address,
                remote: link.peer.address(),
                source: ApSource {
                    association: link.peer.association(),
                    link: link.identity,
                }
                .into(),
                namespace: self.namespace,
                transport: self.port.transport,
                socket: self.socket,
            },
            port,
            cleartext,
        })
    }

    /// Qualify a unicast control-port request against the live AP peer,
    /// not a station MLME or an arbitrary interface-wide destination.
    ///
    /// # Errors
    /// Foreign peer, closed controlled port, wrong link or protocol.
    pub fn transmit<'a, P: ProfileSource, K: KeyAuthority, C, T>(
        &self,
        registry: &Registry<'_, P>,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        route: Route<ApSource>,
        target: Target,
        request: ControlFrame<'a>,
    ) -> Result<Transmit<'a, ApSource>> {
        let scope = self.receive(registry, link)?;
        let source = route.source();
        if target.interface != scope.interface
            || target.activation != Some(self.link.activation())
            || route.owner() != link.peer.owner()
            || source.association != link.peer.association()
            || source.link != link.identity
            || request.destination != scope.identity.remote
        {
            return Err(Error::STALE);
        }
        if request.link.is_some() && request.link != route.link() {
            return Err(Error::NO_LINK);
        }
        if (request.protocol != self.port.ethertype && request.protocol != PREAUTH)
            || route.control() != (request.protocol == self.port.ethertype)
        {
            return Err(Error::PROTOCOL);
        }
        scope
            .port
            .check(request.protocol)
            .map_err(|_| Error::PERMISSION)?;
        Ok(Transmit {
            header: EthernetHeader {
                destination: request.destination,
                source: scope.identity.local,
                protocol: request.protocol,
            },
            payload: request.payload,
            no_encrypt: request.no_encrypt,
            status: request.status,
            route,
            destination: (*self).into(),
        })
    }
}
