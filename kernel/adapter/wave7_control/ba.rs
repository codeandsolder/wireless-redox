// SPDX-License-Identifier: GPL-2.0-only
//! AP-owned hardware RX aggregation. TX aggregation stays with firmware.

use super::super::crypto::Key;
use super::super::data_peer::ba::{Failure as PhysicalFailure, Progress as PhysicalProgress};
use super::*;
use wireless_ath12k::{
    mgmt_tx::ap::{BlockAckReply, Protection},
    peer::Single,
    reo,
    wmi_assoc::Flags,
};
use wireless_cfg80211::dispatch::operations::FrameTx;
use wireless_ieee80211::block_ack::{
    Action, AddRequest, Delete, Encoding, Extension, Parameters,
};
use wireless_ieee80211::sequence::SequenceControl;
use wireless_mac80211::{
    ap::lifecycle::Association,
    rx_ba::{AggregationMode, Capabilities, Reject},
    rx_security::{Keys, Scope},
};

#[derive(Debug)]
enum Error {
    Control(Failure),
    Rejected(Reject),
}

impl From<Failure> for Error {
    fn from(error: Failure) -> Self {
        Self::Control(error)
    }
}

/// Original station incarnation and acknowledgement revision, retained
/// across the physical update and the resulting management publication.
#[derive(Clone, Copy)]
struct Witness {
    peer: Single,
    association: Association,
    revision: u64,
}

pub(crate) struct Pending {
    ticket: reo::Ticket,
    witness: Witness,
    add: bool,
}

/// Authenticated and association-bound BA action copied out of the WMI
/// packet before a radio pause or asynchronous REO operation.
#[derive(Clone, Copy)]
pub(crate) struct QualifiedAction {
    witness: Witness,
    action: ActionOwned,
}

#[derive(Clone, Copy)]
enum ActionOwned {
    Add {
        encoding: Encoding,
        dialog_token: u8,
        parameters: Parameters,
        timeout_tu: u16,
        start: SequenceControl,
        extension: Option<Extension>,
    },
    Delete {
        encoding: Encoding,
        parameters: wireless_ieee80211::block_ack::DeleteParameters,
    },
    Ignored,
}

impl QualifiedAction {
    pub(crate) const fn peer(self) -> Single {
        self.witness.peer
    }
}

impl Pending {
    pub(crate) const fn ticket(&self) -> reo::Ticket {
        self.ticket
    }
}

/// An actual acknowledged ADDBA or a definite negotiation decline.
#[must_use = "send via the original management owner or retire on teardown"]
#[derive(Clone, Copy)]
pub(crate) struct Reply {
    guard: ReplyGuard,
    payload: BlockAckReply,
}

pub(crate) enum Received {
    Ignored,
    Complete,
    Reply(Reply),
    Pending(Pending),
    Retry,
}

pub(crate) enum Completion {
    Wait,
    Complete,
    Reply(Reply),
    Retry,
}

#[derive(Clone, Copy)]
pub(super) struct ReplyGuard {
    witness: Witness,
    agreement: Option<(reo::Tid, reo::AgreementEpoch)>,
}

impl ReplyGuard {
    /// Recheck the acknowledged BA agreement before any actual WMI doorbell.
    /// A later DELBA, replacement or reassociation invalidates this reply.
    pub(super) fn check<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        self,
        peer: &ApPeer,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
    ) -> core::result::Result<(), super::management::Error> {
        use super::management::Error as TxError;
        peer.check_live_port(ap, runtime, authority)
            .map_err(TxError::Route)?;
        if peer.identity() != self.witness.peer
            || peer.association.as_ref().map(|a| a.station.association())
                != Some(self.witness.association)
        {
            return Err(TxError::Kernel(EINVAL));
        }
        runtime
            .controller
            .peers()
            .with_peers(|peers| {
                let peers = peers.ok_or(ENODEV)?;
                if peers.tx_revision(peer.identity().link()).map_err(|_| EIO)?
                    != self.witness.revision
                {
                    return Err(EINVAL);
                }
                Ok(())
            })
            .map_err(TxError::Kernel)?;
        if let Some((tid, epoch)) = self.agreement {
            if peer
                .physical
                .queue(tid)
                .and_then(|queue| queue.acknowledged_agreement())
                .map(|(_, current)| current)
                != Some(epoch)
            {
                return Err(TxError::Kernel(EINVAL));
            }
        }
        Ok(())
    }
}

impl Reply {
    /// Prepare the response through the actual management path, using the
    /// current pairwise key and original interface sequence assignment.
    /// The same route and epoch are rechecked again at DMA publication.
    pub(crate) fn prepare<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        self,
        peer: &ApPeer,
        ap: &mut Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        keys: &mut Keys<Key>,
    ) -> core::result::Result<super::management::Tx, super::management::Error> {
        use super::management::Error as TxError;
        let guard = self.guard;
        guard.check(peer, ap, runtime, authority)?;
        if keys.scope()
            != (Scope::Pairwise {
                peer: peer.identity().station().generation(),
            })
            || !keys.stable()
            || keys.receive_only()
            || keys.software_tx()
        {
            return Err(TxError::Kernel(EINVAL));
        }
        let sequence = ap.reserve_management_sequence();
        let route = ap
            .receive_route(runtime, authority)
            .map_err(TxError::Route)?;
        let mut frame = [0; 36];
        let frame = self
            .payload
            .write_frame(route.bssid, peer.address, sequence, &mut frame)
            .map_err(TxError::Policy)?;
        let mut tx = Self::prepare_unicast(peer, ap, runtime, authority, keys, frame, sequence)?;
        tx.require_block_ack(guard);
        Ok(tx)
    }

    // Separate the bounded reply encoding and route checks from the
    // potentially larger allocation and protection preparation frame.
    #[inline(never)]
    fn prepare_unicast<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        peer: &ApPeer,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        keys: &mut Keys<Key>,
        frame: &[u8],
        sequence: wireless_ieee80211::sequence::Sequence,
    ) -> core::result::Result<super::management::Tx, super::management::Error> {
        use super::management::Error as TxError;
        let request = FrameTx {
            frame,
            frequency_khz: None,
            offchannel: false,
            duration_ms: None,
            no_ack: false,
            link: None,
        };
        let qualified = ap.management_tx(runtime, authority, request, Some(peer), None, sequence)?;
        match qualified.protection() {
            Protection::Clear => qualified.clear(),
            Protection::Firmware(_) => {
                let key = keys.epoch(0).ok_or(TxError::Kernel(EACCES))?;
                qualified.firmware(keys, key)
            }
            Protection::Integrity(_) => Err(TxError::Kernel(EINVAL)),
        }
    }
}

impl ApPeer {
    fn ba_reply(&self, witness: Witness, payload: BlockAckReply) -> Outcome<Reply> {
        let agreement = if let Some(expected) = payload.agreement() {
            let tid = reo::Tid::new(expected.tid().get()).ok_or(Failure::Kernel(EINVAL))?;
            let (current, epoch) = self
                .physical
                .queue(tid)
                .and_then(|queue| queue.acknowledged_agreement())
                .ok_or(Failure::State(ApError::Stale))?;
            if current != expected {
                return Err(Failure::State(ApError::Stale));
            }
            Some((tid, epoch))
        } else {
            None
        };
        Ok(Reply {
            guard: ReplyGuard { witness, agreement },
            payload,
        })
    }

    /// Dispatch an authenticated management action on the original peer.
    /// No BA mutation accepts an arbitrary caller-supplied action body.
    /// A DELBA directed at firmware-owned TX or ADDBA response is not a
    /// host RX operation.
    ///
    /// # Safety
    /// The caller holds the affected TID's original RX producer fence.
    pub(crate) fn qualify_block_ack<
        P: htc::Protocol,
        I: ProfileSource,
        R: PolicyProvider,
    >(
        &mut self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        admitted: wireless_ath12k::wmi_mgmt::BlockAck<'_>,
        keys: &wireless_mac80211::rx_security::Keys<super::super::crypto::Key>,
    ) -> Outcome<QualifiedAction> {
        self.check_live_port(ap, runtime, authority)?;
        let (action, revision) = runtime
            .controller
            .peers()
            .with_peers(|peers| {
                let peers = peers.ok_or(ENODEV)?;
                let link = self.identity().link();
                let revision = peers.tx_revision(link).map_err(|_| EINVAL)?;
                let action = admitted.resolve(peers, link, keys).map_err(|_| EINVAL)?;
                Ok((action, revision))
            })
            .map_err(Failure::Kernel)?;
        let witness = Witness {
            peer: self.identity(),
            association: self
                .association
                .as_ref()
                .ok_or(Failure::State(ApError::Stale))?
                .station
                .association(),
            revision,
        };
        let action = match action {
            Action::AddRequest(request) => ActionOwned::Add {
                encoding: request.encoding,
                dialog_token: request.dialog_token,
                parameters: request.parameters,
                timeout_tu: request.timeout_tu,
                start: request.start,
                extension: Extension::parse(request.elements).map_err(|_| Failure::Kernel(EINVAL))?,
            },
            Action::Delete(request) if request.parameters.initiator() => ActionOwned::Delete {
                encoding: request.encoding,
                parameters: request.parameters,
            },
            Action::AddResponse(_) | Action::Delete(_) => ActionOwned::Ignored,
        };
        Ok(QualifiedAction { witness, action })
    }

    /// Apply a previously authenticated action after the caller has paused
    /// and drained the original RX path.
    ///
    /// # Safety
    /// The caller holds the affected TID's original RX producer fence.
    pub(crate) unsafe fn receive_block_ack<
        P: htc::Protocol,
        I: ProfileSource,
        R: PolicyProvider,
    >(
        &mut self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        qualified: QualifiedAction,
    ) -> Outcome<Received> {
        self.check_live_port(ap, runtime, authority)?;
        if self.identity() != qualified.witness.peer
            || self.association.as_ref().map(|a| a.station.association())
                != Some(qualified.witness.association)
        {
            return Err(Failure::State(ApError::Stale));
        }
        let revision = runtime
            .controller
            .peers()
            .with_peers(|peers| {
                peers
                    .ok_or(ENODEV)?
                    .tx_revision(self.identity().link())
                    .map_err(|_| EIO)
            })
            .map_err(Failure::Kernel)?;
        if revision != qualified.witness.revision {
            return Err(Failure::State(ApError::Stale));
        }
        match qualified.action {
            ActionOwned::Add {
                encoding,
                dialog_token,
                parameters,
                timeout_tu,
                start,
                extension,
            } => {
                let receive_amsdu = self.receive_amsdu(ap, runtime);
                let extension = extension.map(Extension::to_element);
                let elements = extension.as_ref().map_or(&[][..], |bytes| &bytes[..]);
                let request = AddRequest {
                    encoding,
                    dialog_token,
                    parameters,
                    timeout_tu,
                    start,
                    elements,
                };
                // SAFETY: the frontend retains the original RX fence.
                match unsafe { self.start_rx_ba(ap, runtime, authority, request, receive_amsdu) } {
                    Ok(PhysicalProgress::Complete(Some(agreement))) => self
                        .ba_reply(qualified.witness, BlockAckReply::Accepted(agreement))
                        .map(Received::Reply),
                    Ok(PhysicalProgress::Pending(ticket)) => Ok(Received::Pending(Pending {
                        ticket,
                        witness: qualified.witness,
                        add: true,
                    })),
                    Ok(PhysicalProgress::Retry) => Ok(Received::Retry),
                    Err(Error::Rejected(reason)) => self
                        .ba_reply(
                            qualified.witness,
                            BlockAckReply::declined(request, reason, receive_amsdu),
                        )
                        .map(Received::Reply),
                    Err(Error::Control(error)) => Err(error),
                    Ok(PhysicalProgress::Complete(None)) => Err(Failure::State(ApError::Stale)),
                }
            }
            ActionOwned::Delete { encoding, parameters } => {
                let request = Delete {
                    encoding,
                    parameters,
                    reason: 0,
                    remainder: &[],
                };
                // SAFETY: the frontend retains the original RX fence.
                match unsafe { self.stop_rx_ba(ap, runtime, authority, request) }? {
                    PhysicalProgress::Complete(None) => Ok(Received::Complete),
                    PhysicalProgress::Pending(ticket) => Ok(Received::Pending(Pending {
                        ticket,
                        witness: qualified.witness,
                        add: false,
                    })),
                    PhysicalProgress::Retry => Ok(Received::Retry),
                    PhysicalProgress::Complete(Some(_)) => Err(Failure::State(ApError::Stale)),
                }
            }
            ActionOwned::Ignored => Ok(Received::Ignored),
        }
    }

    fn receive_amsdu<P: htc::Protocol>(&self, ap: &Ap, runtime: &Runtime<'_, P>) -> bool {
        let he = self
            .association
            .as_ref()
            .is_some_and(|association| {
                association
                    .parameters
                    .parameters()
                    .flags
                    .receive_native_amsdu()
            });
        he && ap.tuning.as_ref().is_some_and(|tuning| {
            // check_live_port has already joined the actual VDEV start
            // profile to this AP's still-current bound RF grant.
            runtime.controller.radio_ready().is_ok_and(|ready| {
                ready.is_some_and(|ready| ready.native_ap_amsdu(&tuning.profile))
            })
        })
    }

    /// Start RX BA only for the original live associated station.
    /// Capability mode derives from the acknowledged association, and the
    /// physical queue bounds the actual initialized descriptor geometry.
    ///
    /// # Safety
    /// The upper RX owner has drained the affected TID and gates it until
    /// the exact terminal hardware status has been processed.
    unsafe fn start_rx_ba<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        request: AddRequest<'_>,
        receive_amsdu: bool,
    ) -> core::result::Result<PhysicalProgress, Error> {
        self.check_live_port(ap, runtime, authority)?;
        let flags = self
            .association
            .as_ref()
            .ok_or(Failure::State(ApError::Stale))?
            .parameters
            .parameters()
            .flags;
        let mode = if flags.extended & Flags::EHT != 0 {
            Some(AggregationMode::Eht)
        } else if flags.basic & Flags::HE != 0 {
            Some(AggregationMode::He)
        } else if flags.basic & (Flags::HT | Flags::VHT) != 0 {
            Some(AggregationMode::HtOrS1g)
        } else {
            None
        };
        let caps = Capabilities {
            mode,
            max_window: core::num::NonZeroU16::MAX,
            admit: flags.wme,
            delayed_policy: false,
            encoding: Encoding::Normal,
            receive_amsdu,
        };
        // SAFETY: the frontend supplies and retains the original RX fence.
        unsafe { self.physical.start_ba(runtime, request, caps) }.map_err(|error| match error {
            PhysicalFailure::Rejected(reason) => Error::Rejected(reason),
            PhysicalFailure::Kernel(error) => Error::Control(Failure::Kernel(error)),
        })
    }

    /// Peer-originated DELBA terminates RX, not firmware-owned TX BA.
    ///
    /// # Safety
    /// The affected RX TID is drained and remains gated until completion.
    unsafe fn stop_rx_ba<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        request: Delete<'_>,
    ) -> Outcome<PhysicalProgress> {
        self.check_live_port(ap, runtime, authority)?;
        if request.encoding != Encoding::Normal || !request.parameters.initiator() {
            return Err(Failure::Kernel(EINVAL));
        }
        let tid = reo::Tid::new(request.parameters.tid().get()).ok_or(Failure::Kernel(EINVAL))?;
        // SAFETY: the caller holds the original receive fence.
        unsafe { self.physical.stop_ba(runtime, tid) }.map_err(Failure::Kernel)
    }

    /// Sample the original receive agreement without interrupting traffic.
    /// The returned ticket is joined by the normal REO completion dispatch.
    pub(crate) fn sample_rx_ba<P: htc::Protocol, I: ProfileSource, R: PolicyProvider>(
        &mut self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        tid: reo::Tid,
    ) -> Outcome<reo::Ticket> {
        self.check_live_port(ap, runtime, authority)?;
        self.physical
            .sample_ba(runtime, tid)
            .map_err(Failure::Kernel)
    }

    /// Join the read-only sample while retaining the original peer even
    /// during teardown. No absent/failed statistic is treated as idleness.
    pub(crate) fn finish_rx_ba_sample<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        ticket: reo::Ticket,
    ) -> Outcome<super::super::data_peer::ba::Sample> {
        self.physical
            .finish_ba_sample(runtime, ticket)
            .map_err(Failure::Kernel)
    }

    /// Finish an exact pending RX BA request after real REO status. Keep
    /// failures closed at the upper peer until the frontend retires it.
    pub(crate) fn finish_rx_ba<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        pending: &mut Option<Pending>,
    ) -> Outcome<Completion> {
        let request = pending.as_ref().ok_or(Failure::State(ApError::Stale))?;
        if self.identity() != request.witness.peer
            || self.association.as_ref().map(|a| a.station.association())
                != Some(request.witness.association)
        {
            return Err(Failure::State(ApError::Stale));
        }
        match self.physical.finish_ba(runtime, request.ticket) {
            Ok(PhysicalProgress::Retry) => Ok(Completion::Retry),
            Ok(PhysicalProgress::Pending(_)) => Ok(Completion::Wait),
            Ok(PhysicalProgress::Complete(agreement)) => {
                let request = pending.take().ok_or(Failure::State(ApError::Stale))?;
                match (request.add, agreement) {
                    (true, Some(agreement)) => self
                        .ba_reply(request.witness, BlockAckReply::Accepted(agreement))
                        .map(Completion::Reply),
                    (false, None) => Ok(Completion::Complete),
                    _ => Err(Failure::State(ApError::Stale)),
                }
            }
            Err(error) => {
                if error == EIO || error == ETIMEDOUT {
                    self.closing = true;
                    if let Some(association) = &mut self.association {
                        association.port.close();
                    }
                }
                Err(Failure::Kernel(error))
            }
        }
    }
}
