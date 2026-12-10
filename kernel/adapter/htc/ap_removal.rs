// SPDX-License-Identifier: GPL-2.0-only
//! AP-wide dynamic removal publication on the original HTC/CE controller.

use super::{Controller, Hif, Pending, PrepareError, Protocol, PublishError, Ticket};
use wireless_ath12k::{
    dynamic_link::{
        Countdown, MAX_REMOVAL_BYTES,
        ap_removal::{ApRemovalRoute, ApRemovalStamp, ApRemovalTicket},
    },
    htc_ingress, transport,
};

use wireless_mac80211::{link_reconfiguration::wire::probe::Timers, mlme::topology::Address};

/// Original target controller and AP route for an advertised removal.
pub(crate) struct ProbeRoute<'a, P: Protocol> {
    pub(crate) controller: &'a Controller<P>,
    pub(crate) ticket: ApRemovalTicket,
    pub(crate) route: ApRemovalRoute<'a>,
}

impl<P: Protocol> Controller<P> {
    /// Reserve against the original local AP owner and map outside the IRQ
    /// locks. The frontend retains its qualified feature and initiating RF
    /// grant and serializes the original AP inventory.
    pub(crate) fn prepare_ap_removal(
        &self,
        route: ApRemovalRoute<'_>,
        ie: &[u8],
    ) -> core::result::Result<Pending, PrepareError> {
        let mut scratch = [0; MAX_REMOVAL_BYTES];
        let (pipe, frame) = self.shared.peers.with_peers(|_| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let frame = transport.prepare_ap_removal(route, ie, &mut scratch)?;
            Ok::<_, PrepareError>((pipe, frame))
        })?;
        let ticket = frame.ticket();
        let bytes = frame.bytes();
        let reservation = frame.into_reservation();
        let mapped = self.map_parts(&reservation.header().to_wire(), &scratch[..bytes]);
        self.finish_mapping(pipe, Some(Ticket::ApRemoval(ticket)), reservation, mapped)
    }

    /// Collect every advertised removal's original count under a single
    /// group lock. No two device locks are nested; no mutable frame is
    /// exposed while the original observations are collected.
    ///
    /// The caller serializes the original AP inventory and beacon owners.
    /// Missing metadata means the response must be rebuilt or omitted;
    /// never substitute an initial countdown for an absent observation.
    pub(crate) fn collect_ap_probe_timers(
        &self,
        delivery: &htc_ingress::Delivery<super::CpuPacket>,
        mld: Address,
        routes: &[ProbeRoute<'_, P>],
    ) -> core::result::Result<Option<Timers>, htc_ingress::Error> {
        let htc_ingress::Event::ManagementRx { radio, frame, .. } = delivery.event() else {
            return Err(htc_ingress::Error::Transport(
                transport::Error::DynamicLink(wireless_ath12k::dynamic_link::Error::Identity),
            ));
        };
        if radio.boot != self.shared.boot {
            return Err(htc_ingress::Error::WrongBoot);
        }
        let mut timers = Timers::new(mld);
        let captured = delivery
            .probe_removals()
            .map_err(|error| htc_ingress::Error::Transport(transport::Error::DynamicLink(error)))?;
        let identity_error = || {
            htc_ingress::Error::Transport(transport::Error::DynamicLink(
                wireless_ath12k::dynamic_link::Error::Identity,
            ))
        };
        if !frame
            .bytes(delivery.owner().as_ref())
            .and_then(|bytes| bytes.first())
            .is_some_and(|control| control & 0xfc == 0x40)
        {
            return Err(identity_error());
        }
        self.shared.peers.with_probe(|_, group| {
            self.admission()?;
            if routes.is_empty() {
                return Ok(Some(timers));
            }
            let Some(captured) = captured else {
                return Ok(None);
            };
            for candidate in routes {
                let owner = candidate.controller;
                if !self.shared.peers.same_group(&owner.shared.peers)
                    || owner.shared.boot != candidate.route.target().radio.boot
                {
                    return Err(identity_error());
                }
                let mut ingress = owner.shared.ingress.lock();
                owner.admission()?;
                let Some(timer) = ingress
                    .transport_mut()?
                    .ap_probe_removal_timer(group, captured, candidate.ticket, candidate.route)
                    .map_err(htc_ingress::Error::Transport)?
                else {
                    return Ok(None);
                };
                timers.insert(timer).map_err(|_| identity_error())?;
            }
            Ok(Some(timers))
        })
    }

    /// Consume an original countdown under the same AP and transport
    /// serialization used for publication. The caller retains the original
    /// frontend owner and separately qualifies clock and retirement policy.
    pub(crate) fn consume_ap_removal_countdown(
        &self,
        stamp: ApRemovalStamp,
        route: ApRemovalRoute<'_>,
    ) -> core::result::Result<Countdown, htc_ingress::Error> {
        self.shared.peers.with_peers(|_| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress
                .transport_mut()?
                .consume_ap_removal_countdown(stamp, route)
                .map_err(htc_ingress::Error::Transport)
        })
    }

    /// Acknowledge actual firmware countdown producer quiescence.
    ///
    /// # Safety
    /// The original producer has been physically fenced and all original
    /// WMI events and deferred readers have drained on every group radio.
    /// A terminal deletion
    /// response or a zero countdown alone is insufficient.
    pub(crate) unsafe fn ap_removal_ingress_fenced(
        &self,
        ticket: ApRemovalTicket,
    ) -> core::result::Result<(), htc_ingress::Error> {
        self.shared.peers.with_probe(|_, _| {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress
                .transport_mut()?
                .ap_removal_ingress_fenced(ticket)
                .map_err(htc_ingress::Error::Transport)
        })
    }

    /// The original shared AP/RF authority remains serialized while the
    /// existing group, ingress and CE locks publish the exact command.
    pub(crate) fn publish_ap_removal(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        route: ApRemovalRoute<'_>,
    ) -> core::result::Result<bool, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::ApRemoval(ticket)) = pending.ticket else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        self.shared.peers.with_probe(|_, group| {
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_ap_removal(ticket, route, group, |transport| {
                    hif.submit(
                        pending.identity,
                        transport,
                        core::slice::from_mut(&mut pending.send),
                        None,
                    )
                    .map(|count| count != 0)
                    .map_err(PublishError::Ring)
                })
                .map_err(|error| PublishError::Ingress(htc_ingress::Error::Transport(error)))?
        })
    }
}
