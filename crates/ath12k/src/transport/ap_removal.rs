// SPDX-License-Identifier: GPL-2.0-only
//! AP-wide dynamic removal in the original HTC/CE publication owner.

use super::{
    Binding, Error, Inbound, LinkCommand, Purpose, Scope, ScopedPublication, ScratchFrame,
    Transport,
};
use crate::{
    dynamic_link::group_probe::{GroupProbe, ProbeObservation},
    dynamic_link::{
        self, Countdown,
        ap_removal::{ApRemovalRoute, ApRemovalStamp, ApRemovalTicket},
    },
    htc::{self, Endpoint},
    wmi,
};
use core::num::NonZeroU64;

impl Transport {
    /// Consume the original group-stamped probe metadata on the actual
    /// target transport, checking its retained publication epoch. The
    /// observation borrows the exact original validated delivery.
    ///
    /// # Errors
    /// Foreign group, origin, or invalid original WMI payload.
    pub fn ap_probe_removal_timer(
        &self,
        group: &GroupProbe,
        captured: ProbeObservation<'_>,
        ticket: ApRemovalTicket,
        route: ApRemovalRoute<'_>,
    ) -> Result<Option<wireless_mac80211::link_reconfiguration::wire::probe::Timer>, Error> {
        if ticket.target() != route.target() {
            return Err(Error::DynamicLink(dynamic_link::Error::Identity));
        }
        let Some(epoch) = self.ap_removals.publication_epoch(ticket) else {
            return Ok(None);
        };
        self.check_ap_removal_route(route)?;
        self.ap_removals
            .check_consumer(ticket, route)
            .map_err(Error::DynamicLink)?;
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        group
            .count(captured, &ready, ticket, epoch)
            .map(|count| count.map(|count| route.probe_timer(count)))
            .map_err(Error::DynamicLink)
    }

    /// Consume the newest unconsumed raw countdown for the exact still
    /// active AP and beacon incarnation. A delayed or repeated callback
    /// cannot revive an earlier count or a replaced owner.
    ///
    /// The observation is not a calibrated deadline or physical fence.
    ///
    /// # Errors
    /// Stale, consumed or superseded observation, or changed AP/VDEV.
    pub fn consume_ap_removal_countdown(
        &mut self,
        stamp: ApRemovalStamp,
        route: ApRemovalRoute<'_>,
    ) -> Result<Countdown, Error> {
        self.check_ap_removal_route(route)?;
        self.ap_removals
            .consume(stamp, route)
            .map_err(Error::DynamicLink)
    }

    /// Record the independently established physical countdown-producer
    /// fence for a terminally deleted VDEV. Neither deletion ACK nor a
    /// zero TBTT count by itself establishes this fence.
    ///
    /// # Errors
    /// Stale ticket, nonterminal VDEV or unpublished removal.
    pub fn ap_removal_ingress_fenced(&mut self, ticket: ApRemovalTicket) -> Result<(), Error> {
        if self.vdev_snapshot(ticket.target())?.state.phase != crate::vdev::Phase::Deleted {
            return Err(Error::DynamicLink(dynamic_link::Error::State));
        }
        self.ap_removals
            .ingress_fenced(ticket)
            .map_err(Error::DynamicLink)
    }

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
        group: &mut GroupProbe,
        submit: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, Error> {
        self.check_ap_removal_route(route)?;
        self.ap_removals
            .check_publication(ticket, route)
            .map_err(Error::DynamicLink)?;
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        let epoch = group.publication(&ready).map_err(Error::DynamicLink)?;
        let result =
            self.with_link_publication(LinkCommand::Removal(ticket), Some(epoch), submit)?;
        // Actual CE commitment, not the callback's return value, advances
        // the group epoch. The group borrow and IRQ lock are still held.
        if self.ap_removals.publication_epoch(ticket) == Some(epoch) {
            group.commit(epoch);
        }
        Ok(result)
    }

    pub(super) fn with_link_publication<R>(
        &mut self,
        command: LinkCommand,
        epoch: Option<NonZeroU64>,
        submit: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, Error> {
        self.with_publication_scope(
            Scope::Link {
                command,
                revision: self.vdev_revision,
                epoch,
            },
            submit,
        )
    }

    pub(super) fn validate_link_command(
        &self,
        command: LinkCommand,
        publish: bool,
    ) -> Result<(), Error> {
        let epoch = if publish {
            let Some(ScopedPublication::Armed(Scope::Link {
                command: armed,
                revision,
                epoch,
            })) = self.scope
            else {
                return Err(Error::InvalidReservation);
            };
            if armed != command || revision != self.vdev_revision {
                return Err(Error::InvalidReservation);
            }
            epoch
        } else {
            None
        };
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
                    if epoch.is_none() {
                        return Err(Error::InvalidReservation);
                    }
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

    pub(super) const fn commit_link_prevalidated(
        &mut self,
        command: LinkCommand,
        epoch: Option<NonZeroU64>,
    ) {
        match command {
            LinkCommand::Query(_) => self.link_query.commit_prevalidated(),
            LinkCommand::Removal(ticket) => {
                if let Some(epoch) = epoch {
                    self.ap_removals.commit_prevalidated(ticket, epoch);
                }
            }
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
