// SPDX-License-Identifier: GPL-2.0-only
//! AP-wide dynamic removal in the original HTC/CE publication owner.

use super::{Binding, Error, Inbound, LinkCommand, Purpose, ScratchFrame, Transport};
use crate::{
    dynamic_link::{ApRemovalRoute, ApRemovalTicket, Countdown},
    htc::{self, Endpoint},
    wmi,
};

impl Transport {
    fn check_ap_removal_route(&self, route: ApRemovalRoute<'_>) -> Result<(), Error> {
        self.check_management_vif(route.target())?;
        if self.vdev_snapshot(route.target())? != *route.snapshot() {
            return Err(Error::DynamicLink(crate::dynamic_link::Error::Identity));
        }
        Ok(())
    }

    /// Reserve one local AP-wide removal command and its HTC credits.
    /// The caller retains the original qualified feature, inventory,
    /// active AP and RF grant under the existing frontend serialization.
    ///
    /// # Errors
    /// Closed or stale local AP, invalid IE, existing removal operation,
    /// or insufficient negotiated message/credit capacity.
    pub fn prepare_ap_removal(
        &mut self,
        route: ApRemovalRoute<'_>,
        ie: &[u8],
        scratch: &mut [u8],
    ) -> Result<ScratchFrame<ApRemovalTicket>, Error> {
        self.check_ap_removal_route(route)?;
        let endpoint = self.runtime_radio()?.plan().endpoint();
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        let pipe = crate::ce_profile::HOST
            .get(usize::from(binding.tx_pipe))
            .ok_or(Error::WrongPipe)?;
        let limit = scratch.len().min(usize::from(binding.max_message)).min(
            usize::try_from(pipe.max_bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(8),
        );
        let bytes = route
            .encode(ie, &mut scratch[..limit])
            .map_err(Error::DynamicLink)?;
        let ticket = self
            .ap_removals
            .reserve(route)
            .map_err(Error::DynamicLink)?;
        let mut reservation = match self.reserve(endpoint, bytes) {
            Ok(reservation) => reservation,
            Err(error) => {
                self.ap_removals.cancel_prevalidated(ticket);
                return Err(error);
            }
        };
        reservation.purpose = Purpose::Link(LinkCommand::Removal(ticket));
        Ok(ScratchFrame {
            reservation,
            ticket,
            bytes,
        })
    }

    /// Revalidate the exact live AP producer and publish through its CE
    /// transaction. The caller retains RF and frontend serialization.
    ///
    /// # Errors
    /// Closed, replaced or unpublished owner, or nested publication.
    pub fn publish_ap_removal<R>(
        &mut self,
        ticket: ApRemovalTicket,
        route: ApRemovalRoute<'_>,
        submit: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, Error> {
        self.check_ap_removal_route(route)?;
        self.ap_removals
            .check_publication(ticket, route)
            .map_err(Error::DynamicLink)?;
        self.with_link_publication(LinkCommand::Removal(ticket), submit)
    }

    pub(super) fn with_link_publication<R>(
        &mut self,
        command: LinkCommand,
        submit: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, Error> {
        if self.link_armed.is_some() {
            return Err(Error::InvalidReservation);
        }
        self.link_armed = Some((command, self.vdev_revision));
        let result = submit(self);
        self.link_armed = None;
        Ok(result)
    }

    pub(super) fn validate_link_command(
        &self,
        command: LinkCommand,
        publish: bool,
    ) -> Result<(), Error> {
        if publish && self.link_armed != Some((command, self.vdev_revision)) {
            return Err(Error::InvalidReservation);
        }
        match command {
            LinkCommand::Query(serial) => {
                let ticket = self
                    .link_query
                    .reserved(serial)
                    .map_err(Error::DynamicLink)?;
                if publish {
                    self.check_peer_vif(ticket.query().binding.vif)?;
                }
            }
            LinkCommand::Removal(ticket) => {
                self.ap_removals
                    .reserved(ticket)
                    .map_err(Error::DynamicLink)?;
                if publish {
                    self.check_management_vif(ticket.target())?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn cancel_link_prevalidated(&mut self, command: LinkCommand) {
        match command {
            LinkCommand::Query(_) => self.link_query.cancel_prevalidated(),
            LinkCommand::Removal(ticket) => self.ap_removals.cancel_prevalidated(ticket),
        }
    }

    pub(super) const fn commit_link_prevalidated(&mut self, command: LinkCommand) {
        match command {
            LinkCommand::Query(_) => self.link_query.commit_prevalidated(),
            LinkCommand::Removal(ticket) => self.ap_removals.commit_prevalidated(ticket),
        }
    }

    pub(super) fn accept_ap_removal_countdown<'a>(
        &mut self,
        endpoint: Endpoint,
        binding: Binding,
        frame: htc::Frame<'a>,
    ) -> Result<Inbound<'a>, Error> {
        self.apply_credits(frame.trailer)?;
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let count = wmi::Message::parse(frame.payload)
            .map_err(|_| Error::DynamicLink(crate::dynamic_link::Error::Wire))
            .and_then(|message| Countdown::parse(message).map_err(Error::DynamicLink))?;
        let stamp = self
            .ap_removals
            .observe(ready.radio(), count)
            .map_err(Error::DynamicLink)?;
        Ok(Inbound::ApRemovalCountdown {
            stamp,
            poll_tx_pipe: binding.tx_pipe,
        })
    }
}
