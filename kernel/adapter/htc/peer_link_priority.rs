// SPDX-License-Identifier: GPL-2.0-only
//! Original group/ingress/CE serialization for static peer mapping.

use super::{Controller, Hif, Pending, PrepareError, Protocol, PublishError, Ticket};
use wireless_ath12k::{
    htc_ingress,
    peer::{self, LinkId},
    peer_link_priority::{MAX_LINKS, Projection, VifEvidence},
    transport,
};
use wireless_mac80211::{link_reconfiguration, runtime::tx::DrainedPeer, tid_link};

/// Original shared owners borrowed through physical publication.
pub(crate) struct Publication<'a> {
    pub(crate) association: &'a link_reconfiguration::Authority,
    pub(crate) mapping: &'a tid_link::Authority,
    pub(crate) drained: &'a DrainedPeer<'a>,
}

impl<P: Protocol> Controller<P> {
    fn priority_error(error: transport::Error) -> PublishError {
        PublishError::Ingress(htc_ingress::Error::Transport(error))
    }

    /// The caller holds the shared MAC association and TX/BA/key producer
    /// gates. Capture all committed VDEVs under the existing group peer lock,
    /// taking only one device ingress lock at a time.
    // Keep per-device ingress inspection separate from the CE and DMA frames.
    #[inline(never)]
    fn priority_cohort(
        &self,
        peers: &peer::Registry<'_>,
        partners: &[&Self],
        links: impl Iterator<Item = LinkId>,
        vifs: &mut [Option<VifEvidence>; MAX_LINKS],
    ) -> core::result::Result<(), htc_ingress::Error> {
        for (index, link) in links.enumerate() {
            let slot = vifs.get_mut(index).ok_or(htc_ingress::Error::Transport(
                transport::Error::InvalidReservation,
            ))?;
            let route = peers
                .live_link(link)
                .map_err(|error| htc_ingress::Error::Transport(transport::Error::Peer(error)))?;
            let controller = if route.boot == self.shared.boot {
                self
            } else {
                let mut candidates = partners.iter().copied().filter(|controller| {
                    controller.shared.boot == route.boot
                        && controller.uses_peers(&self.shared.peers)
                });
                let controller = candidates
                    .next()
                    .ok_or(htc_ingress::Error::Transport(transport::Error::WrongBoot))?;
                if candidates.next().is_some() {
                    return Err(htc_ingress::Error::Transport(transport::Error::WrongBoot));
                }
                controller
            };
            let mut ingress = controller.shared.ingress.lock();
            controller.admission()?;
            *slot = Some(
                ingress
                    .transport_mut()?
                    .peer_priority_vif(peers, link)
                    .map_err(htc_ingress::Error::Transport)?,
            );
        }
        Ok(())
    }

    /// Reserve an original per-peer map and map its exact bytes after
    /// releasing the IRQ-save group/ingress locks.
    pub(crate) fn prepare_peer_link_priority(
        &self,
        partners: &[&Self],
        projection: Projection<'_>,
        scratch: &mut [u8],
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, frame) = self.reserve_peer_link_priority(partners, projection, scratch)?;
        let ticket = frame.ticket();
        let bytes = frame.bytes();
        let reservation = frame.into_reservation();
        let mapped = self.map_parts(&reservation.header().to_wire(), &scratch[..bytes]);
        self.finish_mapping(
            pipe,
            Some(Ticket::PeerLinkPriority(ticket)),
            reservation,
            mapped,
        )
    }

    // Reservation owns the group and ingress locks, not the DMA mapping.
    // Isolate those temporaries from the kernel's mapped packet frame.
    #[inline(never)]
    fn reserve_peer_link_priority(
        &self,
        partners: &[&Self],
        projection: Projection<'_>,
        scratch: &mut [u8],
    ) -> core::result::Result<(u8, transport::ScratchFrame<transport::ControlTicket>), PrepareError>
    {
        self.shared.peers.with_peers(|peers| {
            let peers = peers.ok_or(transport::Error::PeerRegistryRequired)?;
            let mut vifs = [None; MAX_LINKS];
            self.priority_cohort(
                peers,
                partners,
                projection
                    .request
                    .order
                    .iter()
                    .map(|binding| binding.route.link),
                &mut vifs,
            )?;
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
            let frame = transport.prepare_peer_link_priority(peers, projection, &vifs, scratch)?;
            Ok::<_, PrepareError>((pipe, frame))
        })
    }

    /// Re-observe the complete original group cohort, then retain group
    /// peer and target ingress serialization through CE descriptor commit.
    /// The shared scheduler certifies actual TX/BA drain and stable key
    /// availability through publication. The upper caller also holds the
    /// hardware crypto/PN and RX producer gates.
    pub(crate) fn publish_peer_link_priority(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        partners: &[&Self],
        links: &[LinkId],
        publication: Publication<'_>,
    ) -> core::result::Result<bool, PublishError> {
        let Publication {
            association,
            mapping: authority,
            drained,
        } = publication;
        if drained.lifetime() != association.mld().peer {
            return Err(Self::priority_error(transport::Error::PeerLinkPriority(
                wireless_ath12k::peer_link_priority::Error::Identity,
            )));
        }
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let Some(Ticket::PeerLinkPriority(ticket)) = pending.ticket else {
            return Err(Self::priority_error(transport::Error::InvalidReservation));
        };
        self.shared.peers.with_peers(|peers| {
            let peers = peers
                .ok_or_else(|| Self::priority_error(transport::Error::PeerRegistryRequired))?;
            let mut vifs = [None; MAX_LINKS];
            self.priority_cohort(peers, partners, links.iter().copied(), &mut vifs)
                .map_err(PublishError::Ingress)?;
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            transport
                .publish_peer_link_priority(
                    peers,
                    association,
                    authority,
                    &vifs,
                    ticket,
                    |transport, peers| {
                        hif.submit(
                            pending.identity,
                            transport,
                            core::slice::from_mut(&mut pending.send),
                            Some(peers),
                        )
                        .map(|count| count != 0)
                        .map_err(PublishError::Ring)
                    },
                )
                .map_err(Self::priority_error)?
        })
    }
}
