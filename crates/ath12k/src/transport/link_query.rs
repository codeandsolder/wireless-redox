// SPDX-License-Identifier: GPL-2.0-only
//! Dynamic link query reservations and reports in the original HTC owner.

use super::{Binding, Error, Inbound, Lane, LinkCommand, Purpose, ScratchFrame, Transport};
use crate::{
    dynamic_link::{Query, Report, ReportStamp, RouteCohort, Ticket, VerifiedReport},
    htc::{self, Endpoint},
    peer, wmi,
};
use wireless_mac80211::link_reconfiguration::Authority;

impl Transport {
    /// Reserve a link-info command and its HTC credits in the one original
    /// transport slot. The group serializes the live association and peer
    /// inventory, and each original VDEV transport, across these checks.
    ///
    /// # Errors
    /// Foreign or closed VDEV, stale route inventory, busy query, output
    /// capacity or unavailable credits.
    pub fn prepare_link_query(
        &mut self,
        query: Query,
        cohort: &RouteCohort<'_>,
        peers: &peer::Registry<'_>,
        authority: &Authority,
        scratch: &mut [u8],
    ) -> Result<ScratchFrame<Ticket>, Error> {
        let endpoint = self.runtime_radio()?.plan().endpoint();
        self.check_peer_vif(query.binding.vif)?;
        self.check_link_query_cohort(query, cohort)?;
        if self.lane != Lane::Running {
            return Err(Error::ControlState);
        }
        let prepared = self
            .link_query
            .begin(
                query,
                cohort
                    .routes()
                    .iter()
                    .map(|route| route.resolve(authority, peers)),
                authority,
                scratch,
            )
            .map_err(Error::DynamicLink)?;
        let mut reservation = match self.reserve(endpoint, prepared.bytes) {
            Ok(reservation) => reservation,
            Err(error) => {
                self.link_query.cancel_prevalidated();
                return Err(error);
            }
        };
        reservation.purpose = Purpose::Link(LinkCommand::Query(prepared.ticket.serial()));
        Ok(ScratchFrame {
            reservation,
            ticket: prepared.ticket,
            bytes: prepared.bytes,
        })
    }

    fn check_link_query_cohort(&self, query: Query, cohort: &RouteCohort<'_>) -> Result<(), Error> {
        if query.binding.vif.radio != cohort.radio() || cohort.radio().boot != self.boot {
            return Err(Error::DynamicLink(crate::dynamic_link::Error::Identity));
        }
        for route in cohort.routes() {
            let vif = route.vif.target;
            if vif.radio.boot == self.boot && self.vdev_snapshot(vif)? != *route.vif {
                return Err(Error::DynamicLink(crate::dynamic_link::Error::Identity));
            }
        }
        Ok(())
    }

    /// Revalidate the original association and VDEV cohort while serializing
    /// the actual CE submission. Only the CE owner commits the query before
    /// the descriptor doorbell; generic publication and a full ring cannot
    /// consume the prepared reservation. Keep all route owners serialized
    /// throughout the call.
    ///
    /// # Errors
    /// Stale ticket, replaced route, closed owner or nested publication.
    pub fn publish_link_query<R>(
        &mut self,
        ticket: Ticket,
        cohort: &RouteCohort<'_>,
        peers: &peer::Registry<'_>,
        authority: &Authority,
        submit: impl FnOnce(&mut Self) -> R,
    ) -> Result<R, Error> {
        self.check_peer_vif(ticket.query().binding.vif)?;
        self.check_link_query_cohort(ticket.query(), cohort)?;
        self.link_query
            .check_publication(
                ticket,
                cohort
                    .routes()
                    .iter()
                    .map(|route| route.resolve(authority, peers)),
                authority,
            )
            .map_err(Error::DynamicLink)?;
        self.with_link_publication(LinkCommand::Query(ticket.serial()), None, submit)
    }

    pub(super) fn accept_link_query_report<'a>(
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
        let report = wmi::Message::parse(frame.payload)
            .map_err(|_| Error::DynamicLink(crate::dynamic_link::Error::Wire))
            .and_then(|message| Report::parse(message).map_err(Error::DynamicLink))?;
        let stamp = self
            .link_query
            .receive_report(ready.radio(), report)
            .map_err(Error::DynamicLink)?;
        Ok(Inbound::LinkQueryReport {
            stamp,
            poll_tx_pipe: binding.tx_pipe,
        })
    }

    /// Consume the exact stamped result using the retained original
    /// association owner. No report supplied by deferred dispatch can
    /// replace the one retained under the transport lock.
    ///
    /// # Errors
    /// Stale receipt or replaced original association, peer or VDEV.
    pub fn complete_link_query<'t, 'a, 'p>(
        &'t mut self,
        stamp: ReportStamp,
        cohort: RouteCohort<'a>,
        peers: &'a peer::Registry<'p>,
        authority: &'a Authority,
    ) -> Result<VerifiedReport<'t, 'a, 'p>, Error> {
        let query = stamp.ticket().query();
        self.check_link_query_cohort(query, &cohort)?;
        let route = cohort
            .routes()
            .iter()
            .find(|route| route.link == query.binding.link && route.vif.target == query.binding.vif)
            .ok_or(Error::DynamicLink(crate::dynamic_link::Error::Identity))?;
        let completed = self
            .link_query
            .complete(
                stamp,
                route
                    .resolve(authority, peers)
                    .map_err(Error::DynamicLink)?,
                authority,
            )
            .map_err(Error::DynamicLink)?;
        Ok(VerifiedReport::new(completed, cohort, peers, authority))
    }

    /// Check whether this exact published query still awaits its WMI
    /// response. A stamped report wins against a later firmware timer.
    #[must_use = "avoid timing out a response already stamped at ingress"]
    pub fn link_query_awaiting(&self, ticket: Ticket) -> bool {
        self.link_query.awaiting(ticket)
    }

    /// Abandon an unresolved published query and close the original boot.
    /// No timeout or abandoned report establishes a physical ingress fence.
    ///
    /// # Errors
    /// Wrong or already retired ticket, or closed transport.
    pub fn abandon_link_query(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.lane == Lane::Faulted || !self.link_query.unresolved(ticket) {
            return Err(Error::DynamicLink(crate::dynamic_link::Error::State));
        }
        self.link_query
            .abandon(ticket)
            .map_err(Error::DynamicLink)?;
        self.lane = Lane::Faulted;
        Ok(())
    }

    /// Release a completed query after independent physical response-route
    /// quiescence. This does not perform that fence.
    ///
    /// # Errors
    /// Wrong ticket or query not draining.
    pub fn link_query_ingress_fenced(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.link_query
            .ingress_fenced(ticket)
            .map_err(Error::DynamicLink)
    }
}
