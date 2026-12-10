// SPDX-License-Identifier: GPL-2.0-only
//! Native streaming DMA/CE publication of the original AP broadcast map.
//! The caller holds its AP serialization before acquiring the transport and
//! pipe locks; the synchronous original protocol ingress may acquire the AP
//! owner only after the transport lock has been released.

use kernel::prelude::*;
use wireless_ath12k::{
    broadcast_ttlm::{self, MAX_LINKS, PublicationEvidence, QualifiedBeacons, RouteFloor, Slot, Ticket},
    ce_owner::{self, BroadcastMapError, BroadcastSend, Identity},
};
use wireless_mac80211::tid_link::Authority;

use super::{
    Controller, Fault, Hif, PrepareError, Protocol, PublishError, Reservation, RetirementError,
    htc_ingress, service, streaming, transport,
};

/// Exact mapped but not yet doorbelled HTC packet for the original AP slot.
#[must_use = "publish or cancel the original AP mapping before retirement"]
pub(crate) struct Pending {
    identity: Identity,
    send: Option<BroadcastSend<streaming::Tx>>,
}

impl Pending {
    pub(crate) const fn pending(&self) -> bool {
        self.send.is_some()
    }
}

/// Each partner is the original live controller and exact AP VIF.
pub(crate) struct Partner<'a, P: Protocol> {
    pub(crate) controller: &'a Controller<P>,
    pub(crate) target: transport::VifTarget,
}

/// Immutable AP cohort and original partner controllers supplied under AP
/// serialization. The existing peer-group lock serializes ingress floors.
pub(crate) struct Cohort<'a, 'b, P: Protocol> {
    pub(crate) beacons: &'a QualifiedBeacons<'b>,
    pub(crate) partners: &'a [Partner<'a, P>],
}

fn cohort_error() -> PublishError {
    PublishError::Ingress(htc_ingress::Error::Transport(
        transport::Error::BroadcastTtlm(broadcast_ttlm::Error::Identity),
    ))
}

impl<P: Protocol> Controller<P> {
    /// Capture the original ingress floor and acknowledged VDEV revision
    /// for this one member of the AP MLD before any send is reserved.
    pub(crate) fn arm_broadcast_ttlm(
        &self,
        slot: &mut Slot,
        ticket: Ticket,
        target: transport::VifTarget,
    ) -> core::result::Result<(), PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        ingress
            .transport_mut()?
            .arm_broadcast_ttlm(slot, ticket, target)?;
        Ok(())
    }

    /// Reserve exact live WMI credits and map the original immutable frame.
    /// The caller retains the original slot, and mapping occurs outside the
    /// transport IRQ-save lock. A failed map returns/cancels its exact token.
    pub(crate) fn prepare_broadcast_ttlm(
        &self,
        slot: &mut Slot,
        ticket: Ticket,
        payload: &[u8],
        proof: &QualifiedBeacons<'_>,
    ) -> core::result::Result<Pending, PrepareError> {
        let (pipe, reservation) = {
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
            (
                pipe,
                transport.prepare_broadcast_ttlm(slot, ticket, payload, proof)?,
            )
        };
        let mut reservation = Some(reservation);
        match BroadcastSend::map(slot, &mut reservation, |header, bytes| {
            self.map_parts(header, bytes)
        }) {
            Ok(send) => Ok(Pending {
                identity: Identity {
                    boot: self.shared.boot,
                    pipe,
                },
                send: Some(send),
            }),
            Err(failure) => {
                let reason = match failure {
                    BroadcastMapError::State(_) => EINVAL,
                    BroadcastMapError::Mapping(reason) => reason,
                };
                let retirement = reservation
                    .take()
                    .and_then(|token| self.cancel_unmapped_broadcast_ttlm(slot, token).err());
                Err(PrepareError::Mapping {
                    reason,
                    retirement,
                    cancelled_key: None,
                })
            }
        }
    }

    /// The original typed CE send and shared AP intent commit under the same
    /// AP/transport serialization. The caller must retain its AP data gates
    /// and exact topology through this call and subsequent qualification.
    pub(crate) fn publish_broadcast_ttlm(
        &self,
        hif: &Hif<Self>,
        pending: &mut Pending,
        slot: &mut Slot,
        authority: &mut Authority,
        cohort: Cohort<'_, '_, P>,
    ) -> core::result::Result<bool, PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        let result = self.shared.peers.with_peers(|peers| {
            if peers.is_none() {
                return Err(cohort_error());
            }
            let mut floors: [Option<RouteFloor>; MAX_LINKS - 1] = [None; MAX_LINKS - 1];
            let partners = floors.get_mut(..cohort.partners.len()).ok_or_else(cohort_error)?;
            for (floor, member) in partners.iter_mut().zip(cohort.partners) {
                if !member.controller.uses_peers(self.peers()) {
                    return Err(cohort_error());
                }
                // No nested radio locks. Original HTC receive uses this
                // same outer group lock, so none can stamp a new event
                // between these snapshots and the actual source doorbell.
                let mut ingress = member.controller.shared.ingress.lock();
                member.controller.admission().map_err(PublishError::Ingress)?;
                let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
                *floor = Some(transport.broadcast_ttlm_floor(member.target)
                    .map_err(|reason| PublishError::Ingress(htc_ingress::Error::Transport(reason)))?);
            }
            let mut ingress = self.shared.ingress.lock();
            self.admission().map_err(PublishError::Ingress)?;
            let transport = ingress.transport_mut().map_err(PublishError::Ingress)?;
            hif.submit_broadcast_ttlm(
                pending.identity,
                transport,
                &mut pending.send,
                slot,
                authority,
                PublicationEvidence { beacons: cohort.beacons, partners },
            )
            .map(|count| count != 0)
            .map_err(PublishError::Ring)
        });
        if result.is_err() && pending.send.is_none() {
            // An error after a real doorbell is never retryable. Close the
            // original group before the upper recovery reconciles intent.
            self.report_fault(Fault::Hif {
                pipe: Some(pending.identity),
                reason: service::Fault::Owner(ce_owner::Error::BroadcastTtlm(
                    wireless_ath12k::broadcast_ttlm::Error::State,
                )),
            });
        }
        result
    }

    /// Restore the exact unpublished credit token and drop the original
    /// DMA mapping after unlocking. A failed cancellation retains both.
    pub(crate) fn cancel_broadcast_ttlm(
        &self,
        pending: &mut Pending,
        slot: &mut Slot,
    ) -> core::result::Result<(), PublishError> {
        if pending.identity.boot != self.shared.boot {
            return Err(PublishError::WrongBoot);
        }
        if pending.send.is_none() {
            return Err(PublishError::AlreadyPublished);
        }
        match BroadcastSend::cancel(&mut pending.send, |reservation| {
            self.cancel_unmapped_broadcast_ttlm(slot, reservation)
        }) {
            Ok(buffer) => {
                drop(buffer);
                Ok(())
            }
            Err(reason) => Err(PublishError::Ingress(htc_ingress::Error::Transport(reason))),
        }
    }

    /// Retry retirement of an unmapped reservation even after admission closed.
    pub(crate) fn cancel_unmapped_broadcast_ttlm(
        &self,
        slot: &mut Slot,
        reservation: Reservation,
    ) -> core::result::Result<(), RetirementError> {
        self.shared
            .ingress
            .lock()
            .cancel_broadcast_ttlm(slot, reservation)
    }
}
