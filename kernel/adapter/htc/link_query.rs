// SPDX-License-Identifier: GPL-2.0-only
//! Original dynamic link query ownership at the HTC/CE boundary.

use super::{Controller, Fault, Hif, Pending, PrepareError, Protocol, PublishError, Ticket};
use wireless_ath12k::{
    dynamic_link::{self, Completed, Query, ReportStamp, RouteCohort, RouteInput},
    htc_ingress,
    peer::Registry,
    transport::{self, Radio, VifTarget},
};
use wireless_mac80211::link_reconfiguration::Authority;

type Prepared = core::result::Result<Pending, PrepareError>;

impl<P: Protocol> Controller<P> {
    // The existing group lock is held, but no device ingress lock is held
    // yet. Check each original partner independently without lock nesting.
    fn query_cohort<'a>(
        &self,
        radio: Radio,
        routes: &'a [RouteInput<'a>],
        controllers: &[&Self],
    ) -> core::result::Result<RouteCohort<'a>, transport::Error> {
        RouteCohort::verify(radio, routes, |target: VifTarget| {
            let mut matching = controllers.iter().copied().filter(|owner| {
                owner.boot() == target.radio.boot
                    && self.shared.peers.same_group(&owner.shared.peers)
            });
            let owner = matching.next().ok_or(dynamic_link::Error::Identity)?;
            if matching.next().is_some() {
                return Err(dynamic_link::Error::Identity);
            }
            owner
                .vdev_snapshot(target)
                .map_err(|_| dynamic_link::Error::Identity)
        })
        .map_err(transport::Error::DynamicLink)
    }

    /// The caller retains the original shared association. We revalidate
    /// every partner VDEV against the original controller and acquire HTC
    /// in their established order and map outside the IRQ-save locks.
    pub(crate) fn prepare_link_query(
        &self,
        query: Query,
        routes: &[RouteInput<'_>],
        controllers: &[&Self],
        authority: &Authority,
    ) -> Prepared {
        let mut scratch = [0; 20];
        let (pipe, frame) = self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let cohort = self.query_cohort(query.binding.vif.radio, routes, controllers)?;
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
            let frame =
                transport.prepare_link_query(query, cohort, peers, authority, &mut scratch)?;
            Ok::<_, PrepareError>((pipe, frame))
        })?;
        let ticket = frame.ticket();
        let bytes = frame.bytes();
        let reservation = frame.into_reservation();
        let mapped = self.map_parts(&reservation.header().to_wire(), &scratch[..bytes]);
        self.finish_mapping(pipe, Some(Ticket::LinkQuery(ticket)), reservation, mapped)
    }

    /// The same group and ingress locks protect route revalidation and the
    /// actual CE doorbell. The query needs no mutable peer operation.
    pub(crate) fn publish_link_query(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        routes: &[RouteInput<'_>],
        controllers: &[&Self],
        authority: &Authority,
    ) -> core::result::Result<bool, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::LinkQuery(ticket)) = pending.ticket else {
            return Err(PublishError::Ingress(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            )));
        };
        let ingress_error = |error| PublishError::Ingress(htc_ingress::Error::Transport(error));
        self.shared.peers.with_peers(|peers| {
            let peers =
                peers.ok_or_else(|| ingress_error(transport::Error::PeerRegistryRequired))?;
            let cohort = self
                .query_cohort(ticket.query().binding.vif.radio, routes, controllers)
                .map_err(ingress_error)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_link_query(ticket, cohort, peers, authority, |transport| {
                    hif.submit(
                        pending.identity,
                        transport,
                        core::slice::from_mut(&mut pending.send),
                        None,
                    )
                    .map(|count| count != 0)
                    .map_err(PublishError::Ring)
                })
                .map_err(ingress_error)?
        })
    }

    /// Interpret the exact retained stamped report while original peer
    /// and HTC owners are locked. The consumer must not allocate, sleep,
    /// reenter either owner, or return a borrow of the report.
    pub(crate) fn complete_link_query<R>(
        &self,
        stamp: ReportStamp,
        routes: &[RouteInput<'_>],
        controllers: &[&Self],
        authority: &Authority,
        consume: impl FnOnce(&Completed<'_>, &Registry<'_>, &[RouteInput<'_>]) -> R,
    ) -> core::result::Result<R, PrepareError> {
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let cohort = self.query_cohort(
                stamp.ticket().query().binding.vif.radio,
                routes,
                controllers,
            )?;
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let completed = ingress
                .transport_mut()?
                .complete_link_query(stamp, cohort, peers, authority)?;
            Ok(consume(&completed, peers, routes))
        })
    }

    /// A response stamped under ingress serialization wins against the
    /// firmware timer, even if its process callback has not run yet.
    pub(crate) fn link_query_timeout_if_pending(
        &self,
        ticket: dynamic_link::Ticket,
    ) -> core::result::Result<bool, htc_ingress::Error> {
        {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            if !transport.link_query_awaiting(ticket) {
                return Ok(false);
            }
            transport
                .abandon_link_query(ticket)
                .map_err(htc_ingress::Error::Transport)?;
        }
        self.report_fault(Fault::LinkQueryAbandoned(ticket));
        Ok(true)
    }

    /// An observed report whose original association can no longer be
    /// interpreted may be abandoned, retaining the original boot until
    /// normal platform retirement establishes physical quiescence.
    pub(crate) fn abandon_link_query(
        &self,
        ticket: dynamic_link::Ticket,
    ) -> core::result::Result<(), htc_ingress::Error> {
        {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            ingress
                .transport_mut()?
                .abandon_link_query(ticket)
                .map_err(htc_ingress::Error::Transport)?;
        }
        self.report_fault(Fault::LinkQueryAbandoned(ticket));
        Ok(())
    }
}
