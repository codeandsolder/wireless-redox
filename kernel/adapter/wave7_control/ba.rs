// SPDX-License-Identifier: GPL-2.0-only
//! AP-owned hardware RX aggregation. TX aggregation stays with firmware.

use super::super::data_peer::ba::{Failure as PhysicalFailure, Progress};
use super::*;
use wireless_ath12k::{reo, wmi_assoc::Flags};
use wireless_ieee80211::block_ack::{Action, AddRequest, Delete, Encoding};
use wireless_mac80211::rx_ba::{AggregationMode, Capabilities, Reject};

#[derive(Debug)]
pub(crate) enum Error {
    Control(Failure),
    Rejected(Reject),
}

impl From<Failure> for Error {
    fn from(error: Failure) -> Self {
        Self::Control(error)
    }
}

impl ApPeer {
    /// Dispatch an authenticated management action on the original peer.
    /// No BA mutation accepts an arbitrary caller-supplied action body.
    /// A DELBA directed at firmware-owned TX or ADDBA response is not a
    /// host RX operation.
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
        admitted: wireless_ath12k::wmi_mgmt::BlockAck<'_>,
        keys: &wireless_mac80211::rx_security::Keys<super::super::crypto::Key>,
        receive_amsdu: bool,
    ) -> core::result::Result<Option<Progress>, Error> {
        self.check_live_port(ap, runtime, authority)?;
        let action = runtime
            .controller
            .peers()
            .with_peers(|peers| {
                admitted
                    .resolve(peers.ok_or(ENODEV)?, self.identity().link(), keys)
                    .map_err(|_| EINVAL)
            })
            .map_err(Failure::Kernel)?;
        match action {
            Action::AddRequest(request) => {
                // SAFETY: the frontend retains the original RX fence.
                unsafe { self.start_rx_ba(ap, runtime, authority, request, receive_amsdu) }
                    .map(Some)
            }
            Action::Delete(request) if request.parameters.initiator() => {
                // SAFETY: the frontend retains the original RX fence.
                unsafe { self.stop_rx_ba(ap, runtime, authority, request) }
                    .map(Some)
                    .map_err(Error::Control)
            }
            Action::AddResponse(_) | Action::Delete(_) => Ok(None),
        }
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
    ) -> core::result::Result<Progress, Error> {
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
    ) -> Outcome<Progress> {
        self.check_live_port(ap, runtime, authority)?;
        if request.encoding != Encoding::Normal || !request.parameters.initiator() {
            return Err(Failure::Kernel(EINVAL));
        }
        let tid = reo::Tid::new(request.parameters.tid().get()).ok_or(Failure::Kernel(EINVAL))?;
        // SAFETY: the caller holds the original receive fence.
        unsafe { self.physical.stop_ba(runtime, tid) }.map_err(Failure::Kernel)
    }

    /// Finish an exact pending RX BA request after real REO status. Keep
    /// failures closed at the upper peer until the frontend retires it.
    pub(crate) fn finish_rx_ba<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        ticket: reo::Ticket,
    ) -> Outcome<Progress> {
        match self.physical.finish_ba(runtime, ticket) {
            Ok(progress) => Ok(progress),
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
