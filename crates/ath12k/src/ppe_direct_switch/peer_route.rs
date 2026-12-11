// SPDX-License-Identifier: GPL-2.0-only
//! Original port/peer ownership for the stock PPE route WMI command.
//!
//! Publication is not applied firmware state or a fabric fence. Linux
//! bridge, key, RF and both ingress owners must separately serialize
//! admission and closure through the command's actual CE submission.

use super::{
    AstPeer, AstSelection, Error, PEER_ROUTE_BYTES, Port, PortPhase, PortSlot, PortState,
    RouteMode, RouteRequest,
};
use crate::{
    peer::{LinkId, Registry, Resolved},
    vdev::TxConfig,
    wmi_peer::Target,
};
use core::num::NonZeroU64;

/// Qualified caller policy fields, independent of the original peer
/// identity. The wire address and VDEV are derived from the registry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteParameters {
    /// Ordinary path or qualified direct-switch variant.
    pub mode: RouteMode,
    /// Original PPE service code.
    pub service_code: u16,
    /// Original priority selector.
    pub priority_valid: bool,
    /// Original source information.
    pub source_info: u16,
}

/// Borrowed original port state, excluding slot reuse and AST changes.
///
/// Closing permits admit only the ordinary-path command. Neither kind
/// substitutes for the upper Linux routing or physical fence authority.
#[derive(Clone, Copy, Debug)]
pub struct RoutePort<'a> {
    state: &'a PortState,
    allow_enable: bool,
}

impl<'a> RoutePort<'a> {
    pub(super) const fn new(state: &'a PortState, allow_enable: bool) -> Self {
        Self {
            state,
            allow_enable,
        }
    }

    /// Exact local/external virtual-port incarnation.
    #[must_use = "retain the exact local and external port incarnation"]
    pub const fn port(self) -> Port {
        self.state.port
    }

    fn ast(self, mode: RouteMode) -> Result<Option<AstPeer>, Error> {
        if mode == RouteMode::Ordinary {
            return Ok(None);
        }
        match self.state.phase {
            PortPhase::Installed(selection) if self.allow_enable => Ok(match selection {
                AstSelection::Clear => None,
                AstSelection::Peer(peer) => Some(peer),
            }),
            _ => Err(Error::Phase),
        }
    }

    // Build the retained peer/AST projection independently of the HTC
    // reservation and encoded frame, so neither owns both stack temporaries.
    #[inline(never)]
    pub(crate) fn project(
        self,
        peers: &Registry<'_>,
        config: TxConfig,
        link: LinkId,
        parameters: RouteParameters,
    ) -> Result<Projection, Error> {
        let projection = Projection {
            port: self.port(),
            revision: self.state.route_revision,
            peer: peers.live_link(link).map_err(|_| Error::Identity)?,
            peer_revision: peers.tx_revision(link).map_err(|_| Error::Identity)?,
            config,
            parameters,
            ast: self.ast(parameters.mode)?,
        };
        projection.validate_live(peers, config)?;
        Ok(projection)
    }

    pub(crate) fn matches(self, projection: &Projection) -> Result<(), Error> {
        if self.port() != projection.port
            || self.state.route_revision != projection.revision
            || self.ast(projection.parameters.mode)? != projection.ast
        {
            return Err(Error::Identity);
        }
        Ok(())
    }
}

/// Exact retained set of local ports during global closure. No entry
/// can authorize enabling a route, regardless of its prior phase.
#[derive(Clone, Copy, Debug)]
pub struct ClosingPorts<'a>(&'a [PortSlot]);

impl<'a> ClosingPorts<'a> {
    pub(super) const fn new(slots: &'a [PortSlot]) -> Self {
        Self(slots)
    }

    /// Borrow each still-owned port for ordinary-path publication.
    pub fn iter(self) -> impl Iterator<Item = RoutePort<'a>> {
        self.0
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .map(|state| RoutePort::new(state, false))
    }
}

/// Original retained firmware identity and live owner revision. Encoded
/// bytes are not retained here: the mapped HTC packet owns the encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Projection {
    port: Port,
    revision: NonZeroU64,
    peer: Resolved,
    peer_revision: u64,
    config: TxConfig,
    parameters: RouteParameters,
    ast: Option<AstPeer>,
}

impl Projection {
    pub(crate) const fn target(&self) -> crate::transport::VifTarget {
        self.port.vif()
    }

    pub(crate) const fn enabling(&self) -> bool {
        !matches!(self.parameters.mode, RouteMode::Ordinary)
    }

    pub(crate) fn validate_live(
        &self,
        peers: &Registry<'_>,
        config: TxConfig,
    ) -> Result<(), Error> {
        // A station search slot redirects every frame through its
        // installed BSS AST. Neither a cleared slot nor another peer
        // on the same VDEV authorizes this route.
        if self.enabling()
            && config.kind() == crate::wmi_vdev::Kind::Station
            && self.port.search().is_some()
            && self.ast.is_none()
        {
            return Err(Error::Phase);
        }
        if config != self.config
            || config.target() != self.port.vif()
            || self.peer.spec.vif != config.target()
            || self.peer.boot != self.port.vif().radio.boot
            || self.peer.spec.address == config.address()
            || peers
                .live_link(self.peer.link)
                .map_err(|_| Error::Identity)?
                != self.peer
            || peers
                .tx_revision(self.peer.link)
                .map_err(|_| Error::Identity)?
                != self.peer_revision
            || !peers
                .associated(self.peer.link)
                .map_err(|_| Error::Identity)?
            || self.ast.is_some_and(|ast| {
                ast.link() != self.peer.link || !ast.matches(peers, self.port, config)
            })
        {
            return Err(Error::Identity);
        }
        Ok(())
    }

    pub(crate) fn encode(&self) -> Result<[u8; PEER_ROUTE_BYTES], Error> {
        RouteRequest {
            target: Target {
                vif: self.peer.spec.vif,
                address: self.peer.spec.address,
            },
            mode: self.parameters.mode,
            service_code: self.parameters.service_code,
            priority_valid: self.parameters.priority_valid,
            source_info: self.parameters.source_info,
        }
        .encode()
    }
}
