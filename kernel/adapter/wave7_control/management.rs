// SPDX-License-Identifier: GPL-2.0-only
//! AP management packet ownership from nl80211 plaintext to terminal WMI.
//! The existing controller owns the independent MPDU and command mappings.
//! This process-context owner retains only route/key evidence and receipts.

use core::num::{NonZeroU16, NonZeroU64};
use kernel::prelude::*;
use wireless_ath12k::{
    mgmt_tx::{
        Identity, Intent, Status,
        ap::{self, Plan, Receiver},
    },
    peer::{Phase, Single},
    transport::Radio,
    wmi_assoc::Flags,
    wmi_mgmt::{self, ApRoute, AssociatedAdmission, Metadata},
};
use wireless_cfg80211::{
    dispatch::operations::FrameTx, inventory::ProfileSource, regulatory::PolicyProvider,
};
use wireless_ieee80211::{frame::Frame, management::Header, security::rsn::ManagementProtection};
use wireless_mac80211::{
    bip::Crypto,
    crypto::Engine,
    pmf,
    rx_security::{BipAlgorithm, KeyEpoch, Keys, Scope},
};

use super::super::{
    crypto::{Key, Workspace},
    streaming::CpuPacket,
};
use super::{Ap, ApPeer, Authority, Failure, Runtime, htc, now_ms};
use htc::management::{ErrorKind, Packet, Pending, Retired};

const RESPONSE_MS: u64 = 5_000;

#[derive(Debug)]
pub(crate) enum Error {
    Kernel(kernel::error::Error),
    Route(Failure),
    Policy(ap::Error),
    Transport(ErrorKind),
}

type Outcome<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Witness {
    route: ApRoute,
    receiver: Receiver,
    address: [u8; 6],
    peer: Option<Single>,
    association: Option<wireless_mac80211::ap::lifecycle::Association>,
    policy: ManagementProtection,
}

impl Ap {
    fn tx_witness<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        address: [u8; 6],
        peer: Option<&ApPeer>,
    ) -> Outcome<Witness> {
        let route = self
            .receive_route(runtime, authority)
            .map_err(Error::Route)?;
        let policy = self
            .intent
            .ok_or(Error::Kernel(EBUSY))?
            .start
            .management_protection();
        if let Some(peer) = peer {
            peer.check(self).map_err(Error::Route)?;
            if peer.closing
                || peer.station_blocked()
                || peer.key_request.is_some()
                || peer.address != address
            {
                return Err(Error::Kernel(EBUSY));
            }
        }
        let receiver = runtime
            .controller
            .peers()
            .with_peers(|peers| {
                let peers = peers.ok_or(ENODEV)?;
                if address[0] & 1 != 0 {
                    if peer.is_some() {
                        return Err(EINVAL);
                    }
                    let link = peers
                        .link_for_address(route.target, route.bssid)
                        .map_err(|_| EIO)?
                        .ok_or(ENODEV)?;
                    let mapped = peers.mapped_link(link).map_err(|_| EBUSY)?;
                    return Ok(Receiver::Group(Scope::Group {
                        peer: mapped.station.generation(),
                        link: mapped.link.generation(),
                    }));
                }
                let found = peers
                    .link_for_address(route.target, address)
                    .map_err(|_| EIO)?;
                let Some(peer) = peer else {
                    return if found.is_none() {
                        Ok(Receiver::Unassociated)
                    } else {
                        Err(EBUSY)
                    };
                };
                let identity = peer.identity();
                if found != Some(identity.link()) {
                    return Err(EINVAL);
                }
                let state = peers.snapshot(identity.link()).map_err(|_| EIO)?;
                if let Some(association) = &peer.association {
                    if state.busy
                        || !state.associated
                        || !matches!(state.phase, Phase::Mapped | Phase::Live)
                    {
                        return Err(EBUSY);
                    }
                    let mapped = peers.mapped_link(identity.link()).map_err(|_| EBUSY)?;
                    if mapped.station != identity.station() {
                        return Err(EINVAL);
                    }
                    return Ok(Receiver::Associated {
                        address,
                        scope: Scope::Pairwise {
                            peer: identity.station().generation(),
                        },
                        pmf: association.parameters.parameters().flags.basic & Flags::PMF != 0,
                    });
                }
                if state.associated
                    || !matches!(
                        state.phase,
                        Phase::Reserved | Phase::Creating | Phase::Mapped
                    )
                {
                    return Err(EBUSY);
                }
                Ok(Receiver::Unassociated)
            })
            .map_err(Error::Kernel)?;
        Ok(Witness {
            route,
            receiver,
            address,
            peer: peer.map(ApPeer::identity),
            association: peer.and_then(|peer| {
                peer.association
                    .as_ref()
                    .map(|association| association.station.association())
            }),
            policy,
        })
    }

    /// Qualify the exact AP and peer before allocating a packet or consuming
    /// a nonce. The original upper owner supplies its nl80211 cookie.
    #[inline(never)]
    pub(crate) fn management_tx<'a, P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        request: FrameTx<'a>,
        peer: Option<&ApPeer>,
        cookie: Option<NonZeroU64>,
        sequence: wireless_ieee80211::sequence::Sequence,
    ) -> Outcome<Qualified<'a>> {
        if request.no_ack && cookie.is_some() {
            return Err(Error::Kernel(EINVAL));
        }
        let frame = Frame::parse(request.frame).map_err(|_| Error::Policy(ap::Error::Frame))?;
        let header = Header::parse(frame).map_err(|_| Error::Policy(ap::Error::Frame))?;
        let witness = self.tx_witness(runtime, authority, header.addresses.receiver, peer)?;
        let plan = Plan::new(
            witness.route,
            request,
            witness.receiver,
            witness.policy,
            sequence,
        )
        .map_err(Error::Policy)?;
        Ok(Qualified {
            witness,
            plan,
            cookie,
        })
    }
}

/// Preserve native protection failures separately from routing/ownership
/// failures so the upper MLME can report the actual unprotected indication.
#[derive(Debug)]
pub(crate) enum ReceiveError {
    Route(Failure),
    Admission(wmi_mgmt::Error),
}

impl ApPeer {
    /// Authenticate associated management using the original negotiated PMF
    /// flag and live pairwise table. No caller-supplied policy may downgrade
    /// the actual association. The AP's local IGTK is a transmit authority,
    /// not an inbound integrity key for remote infrastructure stations.
    #[inline(never)]
    pub(crate) fn admit_management<'a, P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        source: Radio,
        metadata: Metadata,
        frame: &'a [u8],
        keys: &mut Keys<Key>,
        crypto: &mut Engine<Workspace>,
        scratch: &'a mut [u8],
    ) -> core::result::Result<AssociatedAdmission<'a>, ReceiveError> {
        let routed = self
            .associated_receive(ap, runtime, authority, source, metadata, frame)
            .map_err(ReceiveError::Route)?;
        if keys.scope()
            != (Scope::Pairwise {
                peer: self.identity().station().generation(),
            })
            || keys.receive_only()
            || keys.software_tx()
            || !keys.stable()
        {
            return Err(ReceiveError::Route(Failure::Kernel(EACCES)));
        }
        let association = self
            .association
            .as_ref()
            .ok_or(ReceiveError::Route(Failure::Kernel(ENODEV)))?;
        let policy = pmf::Peer::Known {
            associated: true,
            pmf: association.parameters.pmf(),
            pairwise_required: (0..4).any(|index| keys.epoch(index).is_some()),
            beacon_required: false,
            encrypted_association: false,
        };
        if routed.protected() {
            let ready = runtime
                .controller
                .radio_ready()
                .map_err(|_| ReceiveError::Route(Failure::Kernel(EIO)))?
                .ok_or(ReceiveError::Route(Failure::Kernel(ENODEV)))?;
            routed.admit_native_ap_wmi(&ready, policy, keys, crypto, scratch)
        } else {
            routed.admit_clear(policy, None, crypto)
        }
        .map_err(ReceiveError::Admission)
    }
}

/// Borrowed validated userspace request. No nonce or firmware slot is
/// reserved until it is converted to the original CPU packet owner.
pub(crate) struct Qualified<'a> {
    witness: Witness,
    plan: Plan<'a>,
    cookie: Option<NonZeroU64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyProof {
    Clear,
    Firmware(KeyEpoch),
    Integrity(KeyEpoch<BipAlgorithm>),
}

/// Reborrow the same key table at each prepare/publication boundary.
pub(crate) enum KeyCheck<'a> {
    Clear,
    Firmware(&'a Keys<Key>),
    Integrity,
}

impl KeyProof {
    fn validate(self, ap: &Ap, keys: KeyCheck<'_>) -> Outcome<()> {
        let valid = match (self, keys) {
            (Self::Clear, KeyCheck::Clear) => true,
            (Self::Firmware(epoch), KeyCheck::Firmware(keys)) => {
                keys.stable()
                    && !keys.software_tx()
                    && !keys.receive_only()
                    && keys.check_epoch(epoch).is_ok()
            }
            (Self::Integrity(epoch), KeyCheck::Integrity) => {
                ap.group_integrity_epoch() == Some(epoch)
            }
            _ => false,
        };
        if !valid {
            return Err(Error::Policy(ap::Error::Protection));
        }
        Ok(())
    }
}

impl Qualified<'_> {
    pub(crate) const fn protection(&self) -> ap::Protection {
        self.plan.protection()
    }

    fn packet(
        self,
        size: usize,
        key: KeyProof,
        encode: impl FnOnce(&Plan<'_>, &mut [u8]) -> Outcome<()>,
    ) -> Outcome<Tx> {
        let bytes = NonZeroU16::new(u16::try_from(size).map_err(|_| Error::Kernel(EOVERFLOW))?)
            .ok_or(Error::Kernel(EINVAL))?;
        let mut failure = None;
        let packet = CpuPacket::prepare(bytes, |output| match encode(&self.plan, output) {
            Ok(()) => Ok(()),
            Err(error) => {
                failure = Some(error);
                Err(EINVAL)
            }
        })
        .map_err(|error| failure.unwrap_or(Error::Kernel(error)))?;
        let packet =
            Packet::new(packet, self.cookie, self.plan.original()).map_err(Error::Kernel)?;
        Ok(Tx {
            witness: self.witness,
            key,
            block_ack: None,
            intent: self.plan.intent(),
            state: State::Before {
                packet: Some(packet),
                pending: None,
                ready: false,
            },
        })
    }

    #[inline(never)]
    pub(crate) fn clear(self) -> Outcome<Tx> {
        let length = self.plan.clear().map_err(Error::Policy)?.len();
        self.packet(length, KeyProof::Clear, |plan, output| {
            let written = plan.write_clear(output).map_err(Error::Policy)?;
            if written != output.len() {
                return Err(Error::Kernel(EINVAL));
            }
            Ok(())
        })
    }

    #[inline(never)]
    pub(crate) fn firmware(self, keys: &mut Keys<Key>, epoch: KeyEpoch) -> Outcome<Tx> {
        let length = self.plan.firmware_len(epoch).map_err(Error::Policy)?;
        self.packet(length, KeyProof::Firmware(epoch), |plan, output| {
            plan.write_firmware(keys, epoch, output)
                .map_err(Error::Policy)?;
            Ok(())
        })
    }

    /// The original IGTK is host-owned; never install a second firmware
    /// IPN generator for this key.
    pub(crate) fn integrity(self, ap: &mut Ap, crypto: &mut impl Crypto<Key>) -> Outcome<Tx> {
        let (keys, epoch) = ap
            .group_integrity()
            .ok_or(Error::Policy(ap::Error::Protection))?;
        let length = self.plan.integrity_len(epoch).map_err(Error::Policy)?;
        self.packet(length, KeyProof::Integrity(epoch), |plan, output| {
            plan.write_integrity(keys, epoch, crypto, output)
                .map_err(Error::Policy)?;
            Ok(())
        })
    }

    /// Prepare process-local crypto scratch from the actual selected IGTK.
    pub(crate) fn integrity_packet(self, ap: &mut Ap) -> Outcome<Tx> {
        let (keys, epoch) = ap
            .group_integrity()
            .ok_or(Error::Policy(ap::Error::Protection))?;
        let material = keys
            .material(epoch.identity())
            .map_err(|error| Error::Policy(ap::Error::Key(error)))?;
        let workspace =
            crate::crypto::Workspace::new(material.request_size(), 8).map_err(Error::Kernel)?;
        self.integrity(ap, &mut wireless_mac80211::crypto::Engine::new(workspace))
    }
}

enum State {
    Before {
        packet: Option<Packet>,
        pending: Option<Pending>,
        ready: bool,
    },
    Published {
        identity: Identity,
        deadline_ms: u64,
        timed_out: bool,
    },
    Retired,
}

/// Original upper management transaction, retained through cancellation,
/// terminal firmware completion or fenced recovery.
#[must_use = "retain through the original terminal packet receipt"]
pub(crate) struct Tx {
    witness: Witness,
    key: KeyProof,
    block_ack: Option<super::ba::ReplyGuard>,
    intent: Intent,
    state: State,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Again,
    Wait,
    Response {
        identity: Identity,
        deadline_ms: u64,
    },
    Retired,
}

/// A cancelled original packet before physical publication.
pub(crate) struct Cancelled {
    pub identity: Option<Identity>,
    pub packet: Packet,
}

impl Tx {
    pub(super) fn require_block_ack(&mut self, guard: super::ba::ReplyGuard) {
        self.block_ack = Some(guard);
    }

    /// Original peer reservation, for frontend teardown and key fences.
    pub(crate) const fn peer(&self) -> Option<Single> {
        self.witness.peer
    }

    pub(crate) const fn target(&self) -> wireless_ath12k::transport::VifTarget {
        self.intent.target
    }

    /// Drive the existing mapping/publication owner. Revalidate RF, peer,
    /// and selected key before each attempted physical publication.
    /// Partial preparation errors retain the owner for explicit cancellation.
    pub(crate) fn advance<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        peer: Option<&ApPeer>,
        keys: KeyCheck<'_>,
    ) -> Outcome<Progress> {
        if runtime.controller.boot() != self.target().radio.boot {
            return Err(Error::Kernel(EINVAL));
        }
        match &mut self.state {
            State::Retired => return Ok(Progress::Retired),
            State::Published {
                identity,
                deadline_ms,
                timed_out,
            } => {
                if !*timed_out && now_ms() >= *deadline_ms {
                    runtime
                        .controller
                        .management_timeout(*identity)
                        .map_err(Error::Transport)?;
                    *timed_out = true;
                }
                return Ok(Progress::Response {
                    identity: *identity,
                    deadline_ms: *deadline_ms,
                });
            }
            State::Before { .. } => (),
        }
        self.recheck(ap, runtime, authority, peer, keys)?;
        if self.prepared_identity().is_some() {
            self.publish_prepared(runtime)
        } else {
            self.prepare_packet(runtime)
        }
    }

    /// Revalidate the original binding and key while Core owns them.
    pub(crate) fn recheck<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        peer: Option<&ApPeer>,
        keys: KeyCheck<'_>,
    ) -> Outcome<()> {
        if ap.tx_witness(runtime, authority, self.witness.address, peer)? != self.witness {
            return Err(Error::Kernel(EINVAL));
        }
        self.key.validate(ap, keys)?;
        if let Some(guard) = self.block_ack {
            guard.check(peer.ok_or(Error::Kernel(EINVAL))?, ap, runtime, authority)?;
        }
        Ok(())
    }

    /// The bounded DMA preparation does not need the shared Core lock.
    pub(crate) fn prepare_packet<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Outcome<Progress> {
        if runtime.controller.boot() != self.target().radio.boot {
            return Err(Error::Kernel(EINVAL));
        }
        let State::Before {
            packet,
            pending,
            ready,
        } = &mut self.state
        else {
            return Err(Error::Kernel(EINVAL));
        };
        if !*ready {
            if pending.is_some() {
                return Err(Error::Kernel(EBUSY));
            }
            match runtime
                .controller
                .prepare_management(self.intent, packet, pending)
            {
                Ok(()) => (),
                Err(
                    ErrorKind::Ingress(wireless_ath12k::htc_ingress::Error::Transport(
                        wireless_ath12k::transport::Error::NoCredits { .. },
                    ))
                    | ErrorKind::State(wireless_ath12k::mgmt_tx::Error::Exhausted),
                ) => {
                    if pending.is_some() {
                        let retired = runtime
                            .controller
                            .cancel_management(pending)
                            .map_err(Error::Transport)?;
                        *packet = Some(retired.original);
                    }
                    return Ok(Progress::Wait);
                }
                Err(error) => return Err(Error::Transport(error)),
            }
            *ready = true;
        }
        Ok(Progress::Again)
    }

    /// Original lower reservation, including one partially mapped on error.
    pub(crate) fn pending_identity(&self) -> Option<Identity> {
        match &self.state {
            State::Before { pending, .. } => pending.as_ref().and_then(Pending::identity),
            _ => None,
        }
    }

    fn prepared_identity(&self) -> Option<Identity> {
        match &self.state {
            State::Before {
                pending,
                ready: true,
                ..
            } => pending.as_ref().and_then(Pending::identity),
            _ => None,
        }
    }

    pub(crate) const fn needs_firmware_key(&self) -> bool {
        matches!(self.key, KeyProof::Firmware(_))
    }

    pub(crate) const fn needs_integrity_key(&self) -> bool {
        matches!(self.key, KeyProof::Integrity(_))
    }

    /// Publish only after the caller joins the original identity to the
    /// frontend flight and rechecks its binding under Core and group admission.
    pub(crate) fn publish_prepared<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Outcome<Progress> {
        if runtime.controller.boot() != self.target().radio.boot {
            return Err(Error::Kernel(EINVAL));
        }
        let State::Before {
            pending,
            ready: true,
            ..
        } = &mut self.state
        else {
            return Err(Error::Kernel(EINVAL));
        };
        let Some(identity) = runtime
            .controller
            .publish_management(runtime.hif, pending)
            .map_err(Error::Transport)?
        else {
            return Ok(Progress::Wait);
        };
        let deadline_ms = now_ms().saturating_add(RESPONSE_MS);
        self.state = State::Published {
            identity,
            deadline_ms,
            timed_out: false,
        };
        Ok(Progress::Response {
            identity,
            deadline_ms,
        })
    }

    /// Return the exact original CPU packet on a definitely unpublished
    /// cancellation. Published mappings may retire only via completion.
    pub(crate) fn cancel<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Outcome<Cancelled> {
        if runtime.controller.boot() != self.target().radio.boot {
            return Err(Error::Kernel(EINVAL));
        }
        let State::Before {
            packet, pending, ..
        } = &mut self.state
        else {
            return Err(Error::Kernel(EBUSY));
        };
        let retired = if pending.is_some() {
            let retired = runtime
                .controller
                .cancel_management(pending)
                .map_err(Error::Transport)?;
            Cancelled {
                identity: Some(retired.identity),
                packet: retired.original,
            }
        } else {
            Cancelled {
                identity: None,
                packet: packet.take().ok_or(Error::Kernel(EINVAL))?,
            }
        };
        self.state = State::Retired;
        Ok(retired)
    }

    /// Join the original terminal callback after the controller unmaps the
    /// packet. A reset receipt also retires a partially prepared owner.
    /// Never treat CE command completion as management completion.
    pub(crate) fn complete(&mut self, receipt: &Retired) -> bool {
        let expected = match &self.state {
            State::Published { identity, .. } => Some(*identity),
            State::Before { pending, .. } if receipt.status == Status::Reset => {
                pending.as_ref().and_then(Pending::identity)
            }
            _ => None,
        };
        if expected != Some(receipt.identity) {
            return false;
        }
        self.state = State::Retired;
        true
    }

    /// The original device has fenced and delivered every mapped packet
    /// retirement. An unsubmitted CPU packet may still require upper status.
    pub(crate) fn retire_fenced<P: htc::Protocol>(
        &mut self,
        proof: &super::super::hif_start::Drained<'_, P>,
    ) -> Outcome<Option<Packet>> {
        if proof.boot() != self.target().radio.boot {
            return Err(Error::Kernel(EINVAL));
        }
        match &mut self.state {
            State::Retired => Ok(None),
            State::Before {
                packet, pending, ..
            } if pending.is_none() => {
                let packet = packet.take();
                self.state = State::Retired;
                Ok(packet)
            }
            _ => Err(Error::Kernel(EBUSY)),
        }
    }
}
