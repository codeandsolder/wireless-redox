// SPDX-License-Identifier: GPL-2.0-only
//! Scoped publication of peer link policy through the original HTC/CE owner.

use super::{ControlTicket, Error, Purpose, Scope, ScopedPublication, ScratchFrame, Transport};
use crate::{
    dp_lmac, peer,
    peer_link_priority::{self as priority, Control, Encoded, MAX_LINKS, Projection, VifEvidence},
};

#[derive(Debug)]
pub(super) struct Pending {
    ticket: ControlTicket,
    encoded: Encoded,
    revisions: [Option<u64>; MAX_LINKS],
}

impl Transport {
    /// Capture one committed VDEV from its actual device transport.
    ///
    /// The group peer lock must cover the entire cross-device snapshot.
    /// This evidence is not a packet-drain or firmware completion receipt.
    /// # Errors
    /// Unsupported firmware, stale association, unprogrammed RF policy,
    /// active monitor, pending key operation or uncommitted data VDEV.
    pub fn peer_priority_vif(
        &self,
        peers: &peer::Registry<'_>,
        link: peer::LinkId,
    ) -> Result<VifEvidence, Error> {
        let route = peers.live_link(link)?;
        self.check_management_vif(route.spec.vif)?;
        if route.mld.is_none() || !peers.associated(link)? {
            return Err(Error::PeerLinkPriority(priority::Error::Identity));
        }
        let caps = self.phy_capabilities().ok_or(Error::RadioNotReady)?;
        if caps.radio.hw_link() != u16::from(route.spec.hardware_link) {
            return Err(Error::PeerLinkPriority(priority::Error::Identity));
        }
        if !caps.services.contains(priority::MAPPING_SERVICE)
            || self.monitor_pending.is_some()
            || matches!(self.monitor_mode(), Some(dp_lmac::MonitorMode::Capture(_)))
        {
            return Err(Error::PeerLinkPriority(priority::Error::Unsupported));
        }
        if self
            .key_peer
            .is_some_and(|key| key.station == route.station || key.spec.vif == route.spec.vif)
        {
            return Err(crate::wmi_key::Error::Busy.into());
        }
        let primary_mhz = self
            .vdev_started(route.spec.vif)?
            .ok_or(Error::PeerLinkPriority(priority::Error::Identity))?
            .channel
            .primary_mhz;
        Ok(VifEvidence::new(
            link,
            self.tx_config(route.spec.vif)?,
            primary_mhz,
        ))
    }

    fn check_priority_local(
        &self,
        peers: &peer::Registry<'_>,
        pending: &Pending,
    ) -> Result<(), Error> {
        pending
            .encoded
            .revalidate_peers(peers)
            .map_err(Error::PeerLinkPriority)?;
        let current = self.peer_priority_vif(peers, pending.encoded.target().link)?;
        if pending.encoded.target_revision(&pending.revisions) != Some(current.revision()) {
            return Err(Error::PeerLinkPriority(priority::Error::Identity));
        }
        Ok(())
    }

    /// Prepare a command using the acknowledged WMI service and complete
    /// committed association cohort. The caller retains the actual data
    /// producer gates and serializes the original topology/TTLM owners.
    ///
    /// Only mapping-only commands are currently qualified by service 379.
    /// Optional tuple/preference control needs independent ABI qualification.
    /// # Errors
    /// Unqualified capability, stale association/cohort, pending negotiation,
    /// unavailable runtime, conflicting preparation or insufficient credits.
    pub fn prepare_peer_link_priority(
        &mut self,
        peers: &peer::Registry<'_>,
        projection: Projection<'_>,
        vifs: &[Option<VifEvidence>],
        scratch: &mut [u8],
    ) -> Result<ScratchFrame<ControlTicket>, Error> {
        let Projection {
            association,
            mapping: authority,
            request,
            times,
        } = projection;
        if self.peer_priority.is_some() {
            return Err(Error::InvalidReservation);
        }
        if request.control != Control::Keep {
            return Err(Error::PeerLinkPriority(priority::Error::Unsupported));
        }
        let ready = self.runtime_radio()?;
        let endpoint = ready.plan().endpoint();
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        let pipe = crate::ce_profile::HOST
            .get(usize::from(binding.tx_pipe))
            .ok_or(Error::WrongPipe)?;
        let limit = usize::from(binding.max_message).min(
            usize::try_from(pipe.max_bytes)
                .unwrap_or(usize::MAX)
                .saturating_sub(8),
        );
        let encoded = priority::encode(request, peers, authority, times, limit, scratch)
            .map_err(Error::PeerLinkPriority)?;
        let revisions = encoded
            .vif_revisions(association, peers, vifs)
            .map_err(Error::PeerLinkPriority)?;
        let ticket = self.next_ticket()?;
        let pending = Pending {
            ticket,
            encoded,
            revisions,
        };
        self.check_priority_local(peers, &pending)?;
        let bytes = pending.encoded.bytes();
        let mut reservation = self.reserve(endpoint, bytes)?;
        reservation.purpose = Purpose::PeerLinkPriority(ticket);
        self.peer_priority = Some(pending);
        Ok(ScratchFrame {
            reservation,
            ticket,
            bytes,
        })
    }

    /// Hold both original shared owners and the group peer/transport
    /// serialization through the actual CE submission. A rejected or
    /// ring-full submission retains the original packet and reservation.
    ///
    /// The original shared TX and BA drain and key view remain borrowed.
    /// The caller additionally holds the hardware key/PN and RX producer
    /// gates. No completion or actual multicast route is inferred.
    /// # Errors
    /// Stale authority, cohort, VDEV, ticket or unavailable runtime.
    pub fn publish_peer_link_priority<R>(
        &mut self,
        peers: &mut peer::Registry<'_>,
        publication: priority::Publication<'_>,
        vifs: &[Option<VifEvidence>],
        ticket: ControlTicket,
        submit: impl FnOnce(&mut Self, &mut peer::Registry<'_>) -> R,
    ) -> Result<R, Error> {
        if self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        let priority::Publication {
            association,
            mapping: authority,
            drained,
        } = publication;
        if !drained.matches_mld(association.mld()) {
            return Err(Error::PeerLinkPriority(priority::Error::Identity));
        }
        let pending = self
            .peer_priority
            .as_ref()
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::InvalidReservation)?;
        pending
            .encoded
            .revalidate(peers, authority)
            .map_err(Error::PeerLinkPriority)?;
        let revisions = pending
            .encoded
            .vif_revisions(association, peers, vifs)
            .map_err(Error::PeerLinkPriority)?;
        if revisions != pending.revisions {
            return Err(Error::PeerLinkPriority(priority::Error::Identity));
        }
        self.check_priority_local(peers, pending)?;
        self.scope = Some(ScopedPublication::Armed(Scope::PeerPriority(ticket)));
        let result = submit(self, peers);
        self.scope = None;
        Ok(result)
    }

    pub(super) fn validate_peer_priority(
        &self,
        ticket: ControlTicket,
        peers: Option<&peer::Registry<'_>>,
        publish: bool,
    ) -> Result<(), Error> {
        let pending = self
            .peer_priority
            .as_ref()
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::InvalidReservation)?;
        if publish {
            if self.scope != Some(ScopedPublication::Armed(Scope::PeerPriority(ticket))) {
                return Err(Error::InvalidReservation);
            }
            self.check_priority_local(peers.ok_or(Error::PeerRegistryRequired)?, pending)?;
        } else if self.scope.is_some() {
            return Err(Error::InvalidReservation);
        }
        Ok(())
    }
}
