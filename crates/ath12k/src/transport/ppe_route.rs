// SPDX-License-Identifier: GPL-2.0-only
//! Exact scoped peer-route WMI reservation on the original boot transport.

use super::{CommandFrame, ControlTicket, Error, Purpose, Transport};
use crate::{
    dp_lmac::MonitorMode,
    htc::Endpoint,
    peer::{LinkId, Registry},
    ppe_direct_switch::{
        self, PEER_ROUTE_BYTES,
        peer_route::{Projection, RouteParameters, RoutePort},
    },
    vdev::TxConfig,
};

/// Exact reserved route, retained independently of its mapped bytes.
#[derive(Debug)]
pub(super) struct Prepared {
    pub(super) ticket: ControlTicket,
    projection: Projection,
}

impl Transport {
    #[inline(never)]
    fn ppe_route_config(
        &self,
        target: super::VifTarget,
        enabling: bool,
    ) -> Result<(Endpoint, TxConfig), Error> {
        let ready = self.runtime_radio_ref()?;
        if ready.radio() != target.radio {
            return Err(Error::WrongRadioPlan);
        }
        // Revoked RF/monitor admission prohibits enabling, not the
        // original ordinary-path shutdown command. Still require the
        // exact committed original VDEV in either direction.
        if enabling
            && (!self.regulatory_programmed()
                || self.monitor_pending.is_some()
                || matches!(self.monitor_mode(), Some(MonitorMode::Capture(_))))
        {
            return Err(Error::PpeRoute(ppe_direct_switch::Error::Phase));
        }
        Ok((ready.plan().endpoint(), self.vdevs.tx_config(target)?))
    }

    /// Reserve the original live peer/VDEV/port route command. The upper
    /// route authority must also qualify the physical node and bridge,
    /// controlled-port, keys, VLAN and both producer owners. A borrowed
    /// closing port permits only ordinary-path publication.
    ///
    /// # Errors
    /// Stale port/peer/VDEV, unavailable original runtime, revoked
    /// enabling admission, occupied command lane or insufficient credits.
    pub fn prepare_ppe_route(
        &mut self,
        port: RoutePort<'_>,
        peers: &Registry<'_>,
        link: LinkId,
        parameters: RouteParameters,
    ) -> Result<super::PpeRouteFrame, Error> {
        if self.ppe_route_prepared.is_some() || self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        let (endpoint, config) = self.ppe_route_config(
            port.port().vif(),
            parameters.mode != ppe_direct_switch::RouteMode::Ordinary,
        )?;
        let projection = port
            .project(peers, config, link, parameters)
            .map_err(Error::PpeRoute)?;
        let payload = projection.encode().map_err(Error::PpeRoute)?;
        let ticket = self.next_ticket()?;
        let mut reservation = self.reserve(endpoint, PEER_ROUTE_BYTES)?;
        reservation.purpose = Purpose::PpeRoute(ticket);
        let mut frame = [0; PEER_ROUTE_BYTES + 8];
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        frame[8..].copy_from_slice(&payload);
        self.ppe_route_prepared = Some(Prepared { ticket, projection });
        Ok(CommandFrame {
            frame,
            reservation,
            ticket,
        })
    }

    fn check_ppe_route(&self, prepared: &Prepared, peers: &Registry<'_>) -> Result<(), Error> {
        let projection = &prepared.projection;
        let (_, config) = self.ppe_route_config(projection.target(), projection.enabling())?;
        projection
            .validate_live(peers, config)
            .map_err(Error::PpeRoute)
    }

    pub(super) fn validate_ppe_route(
        &self,
        ticket: ControlTicket,
        peers: Option<&Registry<'_>>,
        publish: bool,
    ) -> Result<(), Error> {
        let prepared = self
            .ppe_route_prepared
            .as_ref()
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::InvalidReservation)?;
        if publish {
            if self.scope
                != Some(super::ScopedPublication::Armed(super::Scope::PpeRoute(
                    ticket,
                )))
            {
                return Err(Error::InvalidReservation);
            }
            self.check_ppe_route(prepared, peers.ok_or(Error::PeerRegistryRequired)?)?;
        } else if self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        Ok(())
    }

    /// Hold the fresh original port and peer authority through exactly
    /// one CE submission. The original upper route exclusion must remain
    /// held through this call. No firmware ACK or physical fence is
    /// inferred from its return; failed staging retains the reservation.
    ///
    /// # Errors
    /// Stale or foreign port/peer/VDEV, unqualified enabling, wrong
    /// reservation or an already active publication scope.
    pub fn publish_ppe_route<R>(
        &mut self,
        port: RoutePort<'_>,
        peers: &mut Registry<'_>,
        ticket: ControlTicket,
        submit: impl FnOnce(&mut Self, &mut Registry<'_>) -> R,
    ) -> Result<R, Error> {
        if self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        let prepared = self
            .ppe_route_prepared
            .as_ref()
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::InvalidReservation)?;
        port.matches(&prepared.projection)
            .map_err(Error::PpeRoute)?;
        self.check_ppe_route(prepared, peers)?;
        self.scope = Some(super::ScopedPublication::Armed(super::Scope::PpeRoute(
            ticket,
        )));
        let result = submit(self, peers);
        self.scope = None;
        Ok(result)
    }
}
