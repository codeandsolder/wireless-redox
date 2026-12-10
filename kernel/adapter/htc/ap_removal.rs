// SPDX-License-Identifier: GPL-2.0-only
//! AP-wide dynamic removal publication on the original HTC/CE controller.

use super::{Controller, Hif, Pending, PrepareError, Protocol, PublishError, Ticket};
use wireless_ath12k::{
    dynamic_link::{
        MAX_REMOVAL_BYTES,
        ap_removal::{ApProbeCountdowns, ApRemovalRoute, ApRemovalTicket},
    },
    htc_ingress, transport,
};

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

    /// Resolve a probe-response count using the still-retained AP removal
    /// command on its original transport, never a new VDEV lookup.
    pub(crate) fn ap_probe_removal_count(
        &self,
        captured: &ApProbeCountdowns,
        ticket: ApRemovalTicket,
    ) -> core::result::Result<Option<u16>, htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress
            .transport_mut()?
            .ap_probe_removal_count(captured, ticket))
    }

    /// Acknowledge actual firmware countdown producer quiescence.
    ///
    /// # Safety
    /// The original producer has been physically fenced and all original
    /// WMI events and deferred readers have drained. A terminal deletion
    /// response or a zero countdown alone is insufficient.
    pub(crate) unsafe fn ap_removal_ingress_fenced(
        &self,
        ticket: ApRemovalTicket,
    ) -> core::result::Result<(), htc_ingress::Error> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        ingress
            .transport_mut()?
            .ap_removal_ingress_fenced(ticket)
            .map_err(htc_ingress::Error::Transport)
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
        self.shared.peers.with_peers(|_| {
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_ap_removal(ticket, route, |transport| {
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
