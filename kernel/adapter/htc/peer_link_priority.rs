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

// A physical boot owns one radio on Wave 7. A duplicate boot would
// otherwise recursively acquire the same non-reentrant ingress lock.
type Member<'a, P> = (&'a Controller<P>, LinkId);

struct Cohort<'a, P: Protocol> {
    target: LinkId,
    partners: [Option<Member<'a, P>>; MAX_LINKS - 1],
    vifs: [Option<VifEvidence>; MAX_LINKS],
}

impl<P: Protocol> Controller<P> {
    fn priority_error(error: transport::Error) -> PublishError {
        PublishError::Ingress(htc_ingress::Error::Transport(error))
    }

    fn priority_cohort<'a>(
        &self,
        peers: &peer::Registry<'_>,
        partners: &[&'a Self],
        links: impl Iterator<Item = LinkId>,
    ) -> core::result::Result<Cohort<'a, P>, htc_ingress::Error> {
        let mut target = None;
        let mut members: [Option<Member<'a, P>>; MAX_LINKS - 1] = [None; MAX_LINKS - 1];
        let invalid = htc_ingress::Error::Transport(transport::Error::InvalidReservation);
        let wrong_boot = htc_ingress::Error::Transport(transport::Error::WrongBoot);
        let mut count = 0;
        for link in links {
            let route = peers
                .live_link(link)
                .map_err(|error| htc_ingress::Error::Transport(transport::Error::Peer(error)))?;
            if route.boot == self.shared.boot {
                if target.replace(link).is_some() {
                    return Err(invalid);
                }
                continue;
            }
            if members
                .iter()
                .flatten()
                .any(|(controller, _)| controller.shared.boot == route.boot)
            {
                return Err(invalid);
            }
            let mut candidates = partners.iter().copied().filter(|controller| {
                controller.shared.boot == route.boot && controller.uses_peers(&self.shared.peers)
            });
            let controller = candidates.next().ok_or(wrong_boot)?;
            if candidates.next().is_some() {
                return Err(wrong_boot);
            }
            *members.get_mut(count).ok_or(invalid)? = Some((controller, link));
            count += 1;
        }
        Ok(Cohort {
            target: target.ok_or(invalid)?,
            partners: members,
            vifs: [None; MAX_LINKS],
        })
    }

    // Only the original group peer lock admits multi-ingress operations.
    // Standalone ingress updates never reenter that group. Retain every
    // participating ingress lock through the destination action, releasing
    // in reverse order. Thus monitor preparation, regulatory changes and
    // timeouts on partners cannot invalidate a previously captured VDEV.
    // All ingress acquisitions are nonblocking: same-class locks need no
    // artificial lockdep nesting, and contention leaves the reservation intact.
    // Recursion is bounded by the qualified physical cohort, not input size.
    #[inline(never)]
    fn priority_locked<R>(
        &self,
        peers: &mut peer::Registry<'_>,
        cohort: &mut Cohort<'_, P>,
        index: usize,
        action: impl FnOnce(
            &mut transport::Transport,
            &mut peer::Registry<'_>,
            &[Option<VifEvidence>; MAX_LINKS],
        ) -> R,
    ) -> core::result::Result<R, htc_ingress::Error> {
        let contended = htc_ingress::Error::Transport(transport::Error::PeerLinkPriority(
            wireless_ath12k::peer_link_priority::Error::Contended,
        ));
        if let Some((controller, link)) = cohort.partners.get(index).copied().flatten() {
            let mut ingress = controller.shared.ingress.try_lock().ok_or(contended)?;
            controller.admission()?;
            cohort.vifs[index + 1] = Some(
                ingress
                    .transport_mut()?
                    .peer_priority_vif(peers, link)
                    .map_err(htc_ingress::Error::Transport)?,
            );
            let result = self.priority_locked(peers, cohort, index + 1, action);
            drop(ingress);
            return result;
        }
        let mut ingress = self.shared.ingress.try_lock().ok_or(contended)?;
        self.admission()?;
        let transport = ingress.transport_mut()?;
        cohort.vifs[0] = Some(
            transport
                .peer_priority_vif(peers, cohort.target)
                .map_err(htc_ingress::Error::Transport)?,
        );
        Ok(action(transport, peers, &cohort.vifs))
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
            let mut cohort = self.priority_cohort(
                peers,
                partners,
                projection
                    .request
                    .order
                    .iter()
                    .map(|binding| binding.route.link),
            )?;
            self.priority_locked(peers, &mut cohort, 0, |transport, peers, vifs| {
                let ready = transport
                    .radio_ready()
                    .ok_or(transport::Error::RadioNotReady)?;
                let pipe = transport
                    .binding(ready.plan().endpoint())
                    .ok_or(transport::Error::UnboundEndpoint)?
                    .tx_pipe;
                let frame =
                    transport.prepare_peer_link_priority(peers, projection, vifs, scratch)?;
                Ok::<_, PrepareError>((pipe, frame))
            })
            .map_err(PrepareError::Ingress)?
        })
    }

    /// Re-observe the complete original group cohort, then retain group
    /// peer and all member ingress serialization through CE descriptor commit.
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
            let mut cohort = self
                .priority_cohort(peers, partners, links.iter().copied())
                .map_err(PublishError::Ingress)?;
            self.priority_locked(peers, &mut cohort, 0, |transport, peers, vifs| {
                transport
                    .publish_peer_link_priority(
                        peers,
                        association,
                        authority,
                        vifs,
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
            .map_err(PublishError::Ingress)?
        })
    }
}
