// SPDX-License-Identifier: GPL-2.0-only
//! Single device-epoch HTC startup and receive admission.
//!
//! The platform serializes this owner with control publication and the
//! firmware boot controller. Receive returns owned routing metadata, never
//! calls protocol handlers under that serialization, and retains early
//! Ready independently of the completed DMA packet.

use crate::{
    ce_owner::{self, CpuReceived, Dispatch, Identity},
    ce_profile,
    clock_telemetry::{self, ReceivedOffset, ReceivedSnapshot},
    firmware_boot::{self, Boot},
    htc::{self, Endpoint, Service},
    mgmt_tx, peer, qmi_session,
    qmi_wlan::Route,
    scan,
    transport::{
        self, BootIdentity, ControlFrame, ControlPhase, ControlTicket, Inbound, ReadyEvent,
        Reservation, RetirementError, Transport, TransportSlot,
    },
    vdev, wmi_dfs, wmi_key, wmi_mgmt, wmi_regulatory,
};

/// Rejection of a receive packet or boot transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The ingress owner is permanently closed.
    Closed,
    /// Packet or session belongs to another physical boot.
    WrongBoot,
    /// Packet arrived on a pipe not valid for its startup phase.
    WrongPipe,
    /// More than one ready event was observed for the boot.
    DuplicateReady,
    /// No active HTC transport has been established.
    NotStarted,
    /// Firmware boot controller rejected activation.
    Boot(firmware_boot::Error),
    /// Native HTC transport rejected the operation.
    Transport(transport::Error),
    /// Copy-engine packet validation or dispatch failed.
    Completion(ce_owner::Error),
}

/// Validated extent inside the returned CPU owner. This is intentionally
/// not a slice borrowed from the transport lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extent {
    start: usize,
    len: usize,
}

impl Extent {
    const fn from_payload(start: usize, payload: &[u8]) -> Self {
        Self {
            start,
            len: payload.len(),
        }
    }

    /// Borrow this validated extent from the exact returned packet.
    #[must_use = "bound the protocol payload to the validated CE completion"]
    pub fn bytes(self, packet: &[u8]) -> Option<&[u8]> {
        packet.get(self.start..self.start.checked_add(self.len)?)
    }
}

/// Owned metadata for a non-service HTC control event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Firmware acknowledged suspension.
    SuspendAck,
    /// Firmware declined suspension.
    SuspendNack,
    /// Firmware reported wakeup.
    Wakeup,
    /// Unrecognized control message with a validated payload extent.
    Unknown {
        /// Firmware control message identifier.
        id: u16,
        /// Body extent excluding the control message header.
        body: Extent,
    },
}

/// Owned receive disposition, safe to dispatch after releasing the ingress lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Early ready event retained pending firmware controller activation.
    ReadyRetained,
    /// Credit report consumed without a service payload.
    Credits,
    /// Firmware connected a requested service.
    Connected {
        /// Assigned endpoint for the service.
        endpoint: Endpoint,
        /// Newly connected service.
        service: Service,
    },
    /// Non-service HTC control notification.
    Control(Control),
    /// Validated service payload.
    Service {
        /// Endpoint carrying the payload.
        endpoint: Endpoint,
        /// Negotiated service associated with the endpoint.
        service: Service,
        /// Payload extent within the returned packet owner.
        payload: Extent,
        /// Transmit pipe to poll for completion progress.
        poll_tx_pipe: u8,
    },
    /// Validated regulatory notification from the original primary WMI CE.
    Regulatory {
        /// Value-only original firmware identity and status.
        notice: wmi_regulatory::Notice,
        /// Validated original event, retained with its packet owner.
        payload: Extent,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Read-only echo event consumed by the original transport.
    Echo {
        /// Matching published receipt, absent for stale/unmatched replies.
        receipt: Option<crate::wmi_echo::Receipt>,
        /// Transmit pipe to poll after consumption.
        poll_tx_pipe: u8,
    },
    /// Calibration-version response consumed by the original transport.
    CalibrationVersion {
        /// Transmit pipe to poll after consumption.
        poll_tx_pipe: u8,
    },
    /// Radar observed by the original firmware physical radio.
    Radar {
        /// Original boot/PDEV observation, retained without a packet borrow.
        observation: wmi_dfs::Observation,
        /// Exact host delivery receipt retained through RF revocation.
        receipt: wmi_dfs::Receipt,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Exact hardware scan notification.
    Scan {
        /// Original scan identity and state update.
        receipt: scan::Receipt,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// AP-wide removal observation stamped at original WMI ingress.
    ApRemovalCountdown {
        /// Original AP removal command and raw countdown.
        stamp: crate::dynamic_link::ap_removal::ApRemovalStamp,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Exact query report stamped at original WMI ingress.
    LinkQueryReport {
        /// Original result retained by the transport.
        stamp: crate::dynamic_link::ReportStamp,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Exact key programming completion.
    Key {
        /// Original key operation and terminal firmware status.
        receipt: wmi_key::Receipt,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Original validated management MPDU, not yet admitted by the MAC.
    ManagementRx {
        /// Original radio identity.
        radio: transport::Radio,
        /// Firmware PHY and security status metadata.
        metadata: wmi_mgmt::Metadata,
        /// AP-local countdowns stamped at probe-request ingress, separate
        /// from MPDU validity and native MAC admission.
        removals: Result<
            Option<crate::dynamic_link::group_probe::ProbeStamp>,
            crate::dynamic_link::Error,
        >,
        /// Entire validated WMI event, including ancillary metadata.
        payload: Extent,
        /// Exact MPDU inside the returned CPU owner.
        frame: Extent,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Management transmission completion on the exact boot.
    ManagementTx {
        /// Firmware descriptor and terminal status.
        completion: mgmt_tx::Completion,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Original AP broadcast mapping timer observation.
    BroadcastTtlm {
        /// Exact original AP incarnation and decoded report.
        report: crate::broadcast_ttlm::RoutedReport,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Original TWT event on the acknowledged physical radio.
    Twt {
        /// Boot/PDEV identity from the negotiated WMI route.
        radio: transport::Radio,
        /// Validated complete WMI record within the original CPU packet.
        payload: Extent,
        /// Original result/ACK observation stamped at ingress, not dispatch.
        observation: Option<crate::twt_dialog::owner::Observation>,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Unsequenced peer mapping observation on the original boot.
    PeerLinkObservation {
        /// Physical radio owning the WMI receive stream.
        radio: transport::Radio,
        /// Decoded raw observation, not a command receipt.
        record: crate::peer_link_priority::observation::Record,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Unsequenced AP beacon transmission observation.
    BeaconStatus {
        /// Original AP incarnation and raw status.
        observation: crate::wmi_beacon::Observation,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Virtual device lifecycle notification.
    Vdev {
        /// Exact virtual device operation receipt.
        receipt: vdev::Receipt,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Manual trigger telemetry correlated under the original ingress lock.
    UlOfdma {
        /// Exact original AP incarnation.
        vif: transport::VifTarget,
        /// Original nonreused command generation.
        generation: core::num::NonZeroU64,
        /// Original publication-to-ingress latency, not air timing.
        latency_ns: u64,
        /// Exact validated feedback or RX payload retained in the packet.
        payload: Extent,
        /// Transmit pipe to poll after dispatch.
        poll_tx_pipe: u8,
    },
    /// Optional manual trigger event rejected after valid HTC receive.
    /// The original credit trailers still count and the CE TX pipe must
    /// be serviced. No stale or uncorrelated telemetry reaches consumers.
    UlOfdmaRejected {
        /// Original protocol/admission rejection.
        reason: transport::Error,
        /// Transmit pipe with possibly newly returned credits.
        poll_tx_pipe: u8,
    },
    /// Peer lifecycle notification.
    Peer {
        /// Validated peer operation receipt.
        receipt: peer::Receipt,
        /// Transmit pipe to poll when the notification used HTC.
        poll_tx_pipe: Option<u8>,
    },
    /// Original stamped SAWF report, not a guessed shared policy receipt.
    SawfQueue {
        /// Exact original report and ingress boundary.
        observation: crate::sawf::queue_owner::Observation,
        /// Transmit pipe to poll for HTC delivery.
        poll_tx_pipe: Option<u8>,
    },
    /// Dynamic queue geometry recorded under the original peer lock.
    SawfDynamic {
        /// Original mapped peer incarnation.
        link: crate::peer::LinkId,
        /// Original physical queue geometry, not a class assignment.
        mapping: crate::sawf::DynamicMap,
        /// Transmit pipe to poll for HTC delivery.
        poll_tx_pipe: Option<u8>,
    },
    /// Original HTT MLO timing report, decoded after transport admission.
    /// A malformed report is local to telemetry; HTC credits are already applied.
    MloOffset {
        /// Exact raw report and original independently established origin.
        report: Result<ReceivedOffset, clock_telemetry::Error>,
        /// Transmit pipe to poll when the notification used HTC.
        poll_tx_pipe: Option<u8>,
    },
    /// Original WMI snapshot, not a lifecycle receipt or qualified sample.
    ClockSnapshot {
        /// Original raw snapshot and transport ingress, or local decoding error.
        report: Result<ReceivedSnapshot, clock_telemetry::Error>,
        /// Transmit pipe to poll after delivery.
        poll_tx_pipe: u8,
    },
    /// Original optional PPDU telemetry; the profile and peer occurrence
    /// must still be resolved by the original protocol owner.
    Ppdu {
        /// Exact original message extent within the returned packet.
        payload: Extent,
        /// Checked report header or diagnostic framing failure.
        header: Result<crate::ppdu_telemetry::Header, crate::ppdu_telemetry::Error>,
        /// Transmit pipe to poll when delivered through HTC.
        poll_tx_pipe: Option<u8>,
    },
    /// Raw HTT payload extent within the returned packet.
    RawHtt(Extent),
    /// Frame consumed without further protocol dispatch.
    Discard,
}

impl Event {
    #[expect(
        clippy::too_many_lines,
        reason = "one exhaustive typed ingress conversion; a fallback or second dispatch would weaken event ownership coverage"
    )]
    fn from_inbound(
        event: Inbound<'_>,
        group: &mut crate::dynamic_link::group_probe::GroupProbe,
    ) -> Self {
        match event {
            Inbound::Credits => Self::Credits,
            Inbound::Connected { endpoint, service } => Self::Connected { endpoint, service },
            Inbound::Service {
                endpoint,
                service,
                payload,
                poll_tx_pipe,
            } => Self::from_service(endpoint, service, payload, poll_tx_pipe),
            Inbound::Regulatory {
                notice,
                payload,
                poll_tx_pipe,
            } => Self::from_regulatory(notice, payload, poll_tx_pipe),
            Inbound::Echo {
                receipt,
                poll_tx_pipe,
            } => Self::echo_event(receipt, poll_tx_pipe),
            Inbound::CalibrationVersion { poll_tx_pipe } => {
                Self::CalibrationVersion { poll_tx_pipe }
            }
            Inbound::Radar {
                observation,
                receipt,
                poll_tx_pipe,
            } => Self::radar_event(observation, receipt, poll_tx_pipe),
            Inbound::Scan {
                receipt,
                poll_tx_pipe,
            } => Self::from_scan(receipt, poll_tx_pipe),
            Inbound::ApRemovalCountdown {
                stamp,
                poll_tx_pipe,
            } => Self::ap_removal_event(stamp, poll_tx_pipe),
            Inbound::LinkQueryReport {
                stamp,
                poll_tx_pipe,
            } => Self::link_report_event(stamp, poll_tx_pipe),
            Inbound::Key {
                receipt,
                poll_tx_pipe,
            } => Self::from_key(receipt, poll_tx_pipe),
            Inbound::ManagementRx(event) => Self::from_management_rx(event, group),
            Inbound::ManagementTx {
                completion,
                poll_tx_pipe,
            } => Self::from_management_tx(completion, poll_tx_pipe),
            Inbound::BroadcastTtlm {
                report,
                poll_tx_pipe,
            } => Self::broadcast_ttlm_event(report, poll_tx_pipe),
            Inbound::Twt {
                radio,
                payload,
                observation,
                poll_tx_pipe,
            } => Self::from_twt(radio, payload, observation, poll_tx_pipe),
            Inbound::PeerLinkObservation {
                radio,
                record,
                poll_tx_pipe,
            } => Self::peer_link_event(radio, record, poll_tx_pipe),
            Inbound::BeaconStatus {
                observation,
                poll_tx_pipe,
            } => Self::BeaconStatus {
                observation,
                poll_tx_pipe,
            },
            Inbound::Vdev {
                receipt,
                poll_tx_pipe,
            } => Self::from_vdev(receipt, poll_tx_pipe),
            Inbound::Peer {
                receipt,
                poll_tx_pipe,
            } => Self::from_peer(receipt, poll_tx_pipe),
            Inbound::SawfQueue {
                observation,
                poll_tx_pipe,
            } => Self::sawf_queue_event(observation, poll_tx_pipe),
            Inbound::SawfDynamic {
                link,
                mapping,
                poll_tx_pipe,
            } => Self::sawf_dynamic_event(link, mapping, poll_tx_pipe),
            Inbound::MloOffset {
                report,
                poll_tx_pipe,
            } => Self::from_offset(report, poll_tx_pipe),
            Inbound::ClockSnapshot {
                report,
                poll_tx_pipe,
            } => Self::from_snapshot(report, poll_tx_pipe),
            Inbound::Ppdu {
                bytes,
                header,
                poll_tx_pipe,
            } => Self::from_ppdu(bytes, header, poll_tx_pipe),
            Inbound::RawHtt(payload) => Self::RawHtt(Extent::from_payload(0, payload)),
            Inbound::Control(control) => Self::from_control(control),
            Inbound::Discard => Self::Discard,
        }
    }

    const fn broadcast_ttlm_event(
        report: crate::broadcast_ttlm::RoutedReport,
        poll_tx_pipe: u8,
    ) -> Self {
        Self::BroadcastTtlm {
            report,
            poll_tx_pipe,
        }
    }

    const fn from_scan(receipt: scan::Receipt, poll_tx_pipe: u8) -> Self {
        Self::Scan {
            receipt,
            poll_tx_pipe,
        }
    }

    const fn from_key(receipt: wmi_key::Receipt, poll_tx_pipe: u8) -> Self {
        Self::Key {
            receipt,
            poll_tx_pipe,
        }
    }

    const fn from_service(
        endpoint: Endpoint,
        service: Service,
        payload: &[u8],
        poll_tx_pipe: u8,
    ) -> Self {
        Self::Service {
            endpoint,
            service,
            payload: Extent::from_payload(8, payload),
            poll_tx_pipe,
        }
    }

    const fn from_regulatory(
        notice: wmi_regulatory::Notice,
        payload: &[u8],
        poll_tx_pipe: u8,
    ) -> Self {
        Self::Regulatory {
            notice,
            payload: Extent::from_payload(8, payload),
            poll_tx_pipe,
        }
    }

    const fn sawf_queue_event(
        observation: crate::sawf::queue_owner::Observation,
        poll_tx_pipe: Option<u8>,
    ) -> Self {
        Self::SawfQueue {
            observation,
            poll_tx_pipe,
        }
    }

    const fn sawf_dynamic_event(
        link: crate::peer::LinkId,
        mapping: crate::sawf::DynamicMap,
        poll_tx_pipe: Option<u8>,
    ) -> Self {
        Self::SawfDynamic {
            link,
            mapping,
            poll_tx_pipe,
        }
    }

    const fn from_twt(
        radio: transport::Radio,
        payload: &[u8],
        observation: Option<crate::twt_dialog::owner::Observation>,
        poll_tx_pipe: u8,
    ) -> Self {
        Self::Twt {
            radio,
            payload: Extent::from_payload(8, payload),
            observation,
            poll_tx_pipe,
        }
    }

    const fn peer_link_event(
        radio: transport::Radio,
        record: crate::peer_link_priority::observation::Record,
        poll_tx_pipe: u8,
    ) -> Self {
        Self::PeerLinkObservation {
            radio,
            record,
            poll_tx_pipe,
        }
    }

    const fn from_offset(
        report: Result<ReceivedOffset, clock_telemetry::Error>,
        poll_tx_pipe: Option<u8>,
    ) -> Self {
        Self::MloOffset {
            report,
            poll_tx_pipe,
        }
    }

    const fn from_snapshot(
        report: Result<ReceivedSnapshot, clock_telemetry::Error>,
        poll_tx_pipe: u8,
    ) -> Self {
        Self::ClockSnapshot {
            report,
            poll_tx_pipe,
        }
    }

    const fn ap_removal_event(
        stamp: crate::dynamic_link::ap_removal::ApRemovalStamp,
        poll_tx_pipe: u8,
    ) -> Self {
        Self::ApRemovalCountdown {
            stamp,
            poll_tx_pipe,
        }
    }

    const fn link_report_event(stamp: crate::dynamic_link::ReportStamp, poll_tx_pipe: u8) -> Self {
        Self::LinkQueryReport {
            stamp,
            poll_tx_pipe,
        }
    }

    fn from_management_rx(
        event: transport::ManagementRx<'_>,
        group: &mut crate::dynamic_link::group_probe::GroupProbe,
    ) -> Self {
        let transport::ManagementRx {
            radio,
            received,
            removals,
            poll_tx_pipe,
        } = event;
        let removals =
            removals.and_then(|records| records.map_or(Ok(None), |records| group.capture(records)));
        Self::ManagementRx {
            radio,
            metadata: received.metadata(),
            removals,
            payload: Extent {
                start: 8,
                len: received.payload_len(),
            },
            frame: Extent::from_payload(8 + received.offset(), received.bytes()),
            poll_tx_pipe,
        }
    }

    const fn from_management_tx(completion: mgmt_tx::Completion, poll_tx_pipe: u8) -> Self {
        Self::ManagementTx {
            completion,
            poll_tx_pipe,
        }
    }

    const fn from_peer(receipt: peer::Receipt, poll_tx_pipe: Option<u8>) -> Self {
        Self::Peer {
            receipt,
            poll_tx_pipe,
        }
    }

    const fn from_vdev(receipt: vdev::Receipt, poll_tx_pipe: u8) -> Self {
        Self::Vdev {
            receipt,
            poll_tx_pipe,
        }
    }

    const fn radar_event(
        observation: wmi_dfs::Observation,
        receipt: wmi_dfs::Receipt,
        poll_tx_pipe: u8,
    ) -> Self {
        Self::Radar {
            observation,
            receipt,
            poll_tx_pipe,
        }
    }

    const fn echo_event(receipt: Option<crate::wmi_echo::Receipt>, poll_tx_pipe: u8) -> Self {
        Self::Echo {
            receipt,
            poll_tx_pipe,
        }
    }

    // Native CE5 carries the HTT payload directly; the negotiated HTC
    // service carries the same report behind its original 8-byte header.
    const fn from_ppdu(
        bytes: &[u8],
        header: Result<crate::ppdu_telemetry::Header, crate::ppdu_telemetry::Error>,
        poll_tx_pipe: Option<u8>,
    ) -> Self {
        Self::Ppdu {
            payload: Extent::from_payload(if poll_tx_pipe.is_some() { 8 } else { 0 }, bytes),
            header,
            poll_tx_pipe,
        }
    }

    const fn from_control(control: htc::Control<'_>) -> Self {
        match control {
            htc::Control::SuspendAck => Self::Control(Control::SuspendAck),
            htc::Control::SuspendNack => Self::Control(Control::SuspendNack),
            htc::Control::Wakeup => Self::Control(Control::Wakeup),
            htc::Control::Unknown { id, body } => Self::Control(Control::Unknown {
                id,
                body: Extent::from_payload(12, body),
            }),
            // Ready and Connect are handled by the transport itself.
            htc::Control::Ready(_) | htc::Control::Connect(_) => Self::Discard,
        }
    }
}

/// Receive outcome retaining ownership of the completed packet.
#[derive(Debug)]
pub struct Received<T> {
    owner: T,
    result: Result<Event, Error>,
}

impl<T> Received<T> {
    /// Validated disposition or rejection of this exact packet.
    ///
    /// # Errors
    /// Returns the original ingress validation error if rejected.
    pub const fn result(&self) -> Result<Event, Error> {
        self.result
    }

    /// Borrow the original CPU packet, even on a validation failure.
    #[must_use = "retain the original packet even when ingress rejects it"]
    pub const fn owner(&self) -> &T {
        &self.owner
    }

    /// Transfer the exact admitted packet and event as a single owner.
    ///
    /// # Errors
    /// Returns the original packet with its validation failure.
    pub fn into_delivery(self) -> Result<Delivery<T>, Rejected<T>> {
        match self.result {
            Ok(event) => Ok(Delivery {
                owner: self.owner,
                event,
            }),
            Err(reason) => Err(Rejected {
                owner: self.owner,
                reason,
            }),
        }
    }
}

/// A rejected packet remains CPU-owned for disposal or recycling.
#[derive(Debug)]
pub struct Rejected<T> {
    /// Original completed packet.
    pub owner: T,
    /// Why the packet was rejected.
    pub reason: Error,
}

/// Original validated ingress event and its immutable CPU packet.
///
/// The fields are private: an event copied from an earlier delivery cannot
/// be attached to a different packet. Only validated ingress creates this
/// owner. Consuming it to recover the packet also discards its event.
#[derive(Debug, Eq, PartialEq)]
pub struct Delivery<T> {
    owner: T,
    event: Event,
}

impl<T> Delivery<T> {
    /// Disposition validated for this exact completed packet.
    #[must_use = "use the disposition validated against the original packet"]
    pub const fn event(&self) -> Event {
        self.event
    }

    /// Original CPU owner; do not mutate through shared references.
    #[must_use = "borrow the same packet used to validate the disposition"]
    pub const fn owner(&self) -> &T {
        &self.owner
    }

    /// Recover the packet and discard its associated event.
    pub fn into_owner(self) -> T {
        self.owner
    }
}

impl<T: AsRef<[u8]>> Delivery<T> {
    /// Borrow original group-stamped AP probe metadata from this delivery.
    ///
    /// # Errors
    /// Malformed ancillary records, or invalid validated payload extent.
    pub fn probe_removals(
        &self,
    ) -> Result<
        Option<crate::dynamic_link::group_probe::ProbeObservation<'_>>,
        crate::dynamic_link::Error,
    > {
        let Event::ManagementRx {
            removals, payload, ..
        } = self.event
        else {
            return Ok(None);
        };
        let Some(stamp) = removals? else {
            return Ok(None);
        };
        let bytes = payload
            .bytes(self.owner.as_ref())
            .ok_or(crate::dynamic_link::Error::Wire)?;
        Ok(Some(
            crate::dynamic_link::group_probe::ProbeObservation::new(stamp, bytes),
        ))
    }
}

/// Dispatch a synchronized CE packet through its existing runtime owner.
///
/// The caller serializes the physical group, peer and transport owners.
/// Credits and manual-trigger correlation are applied once before delivering
/// the original CPU packet and its validated event.
#[must_use = "dispose of or deliver the original synchronized packet"]
pub fn receive_runtime<T: AsRef<[u8]>>(
    transport: &mut Transport,
    packet: CpuReceived<T>,
    mut peers: Option<&mut peer::Registry<'_>>,
    group: &mut crate::dynamic_link::group_probe::GroupProbe,
    clock: impl FnOnce() -> wireless_mac80211::telemetry::Stamp,
) -> Received<T> {
    let Dispatch { owner, result } = packet.dispatch(
        transport,
        T::as_ref,
        |event| Event::from_inbound(event, group),
        peers.as_deref_mut(),
    );
    let result = result.map_err(Error::Completion).and_then(|event| {
        correlate_ul_ofdma(transport, event, owner.as_ref(), peers.as_deref(), clock)
    });
    Received { owner, result }
}

// Consume the manual trigger event exactly once under the original
// serialized transport/peer owner. Only a small routing notice and
// the validated original packet escape the lock, not a second large
// decoded telemetry array or a later current-generation lookup.
#[inline(never)]
fn correlate_ul_ofdma(
    transport: &mut Transport,
    event: Event,
    packet: &[u8],
    peers: Option<&peer::Registry<'_>>,
    clock: impl FnOnce() -> wireless_mac80211::telemetry::Stamp,
) -> Result<Event, Error> {
    use crate::{ul_ofdma, wmi};
    let Event::Service {
        endpoint,
        service,
        payload,
        poll_tx_pipe,
    } = event
    else {
        return Ok(event);
    };
    if !matches!(
        service,
        Service::WMI | Service::WMI_MAC1 | Service::WMI_MAC2
    ) {
        return Ok(event);
    }
    let bytes = payload
        .bytes(packet)
        .ok_or(Error::Completion(ce_owner::Error::Length))?;
    let Some(header) = bytes.first_chunk::<4>() else {
        return Ok(event);
    };
    if !ul_ofdma::is_command(wmi::Header::from_wire(*header).id) {
        return Ok(event);
    }
    let Some(ticket) = transport.ul_ofdma_ticket() else {
        return Ok(Event::UlOfdmaRejected {
            reason: transport::Error::UlOfdma(ul_ofdma::Error::Identity),
            poll_tx_pipe,
        });
    };
    let Some(peers) = peers else {
        return Ok(Event::UlOfdmaRejected {
            reason: transport::Error::PeerRegistryRequired,
            poll_tx_pipe,
        });
    };
    let original = match transport.observe_ul_ofdma(
        ticket,
        clock(),
        Inbound::Service {
            endpoint,
            service,
            payload: bytes,
            poll_tx_pipe,
        },
        peers,
    ) {
        Ok(original) => original,
        Err(reason) => {
            return Ok(Event::UlOfdmaRejected {
                reason,
                poll_tx_pipe,
            });
        }
    };
    let latency_ns = match original {
        ul_ofdma::Event::Feedback(observation) => observation.latency_ns,
        ul_ofdma::Event::Rx(observation) => observation.latency_ns,
    };
    Ok(Event::UlOfdma {
        vif: ticket.vif(),
        generation: ticket.generation(),
        latency_ns,
        payload,
        poll_tx_pipe,
    })
}

/// Single-device ingress authority from early ready through runtime closure.
#[derive(Debug)]
pub struct Ingress<S> {
    boot: BootIdentity,
    ready: Option<ReadyEvent>,
    transport: S,
    closed: bool,
}

impl<S: core::ops::DerefMut<Target = TransportSlot>> Ingress<S> {
    /// Bind an empty ingress owner to a physical device boot.
    #[must_use = "retain one ingress owner for the entire boot"]
    /// # Errors
    /// Rejects storage that has already been activated.
    pub fn new(boot: BootIdentity, transport: S) -> Result<Self, Error> {
        if transport.get().is_some() {
            return Err(Error::DuplicateReady);
        }
        Ok(Self {
            boot,
            ready: None,
            transport,
            closed: false,
        })
    }

    /// Retain the synchronized Ready if HIF startup has not yet been
    /// confirmed. Subsequent protocol delivery uses the exact same owner.
    #[must_use = "return the completed packet and dispatch its validated event outside the lock"]
    pub fn receive<T: AsRef<[u8]>>(
        &mut self,
        packet: CpuReceived<T>,
        peers: Option<&mut peer::Registry<'_>>,
        group: &mut crate::dynamic_link::group_probe::GroupProbe,
        clock: impl FnOnce() -> wireless_mac80211::telemetry::Stamp,
    ) -> Received<T> {
        let identity = packet.identity();
        if self.closed || identity.boot != self.boot {
            return Received {
                owner: packet.into_owner(),
                result: Err(if self.closed {
                    Error::Closed
                } else {
                    Error::WrongBoot
                }),
            };
        }
        if let Some(transport) = self.transport.get_mut() {
            let received = receive_runtime(transport, packet, peers, group, clock);
            if transport.control_phase() == ControlPhase::Faulted {
                self.closed = true;
            }
            return received;
        }
        self.early(identity, packet, T::as_ref)
    }

    fn early<T>(
        &mut self,
        identity: Identity,
        packet: CpuReceived<T>,
        bytes: impl FnOnce(&T) -> &[u8],
    ) -> Received<T> {
        if !control_pipe(identity.pipe) {
            return Received {
                owner: packet.into_owner(),
                result: Err(Error::WrongPipe),
            };
        }
        let Dispatch { owner, result } = packet.startup(bytes);
        let result = result.map_err(Error::Completion).and_then(|ready| {
            self.retain_ready(ready)?;
            Ok(Event::ReadyRetained)
        });
        Received { owner, result }
    }

    /// Retain a Ready already decoded from a synchronized completion.
    /// This also permits decoding outside the platform's ingress lock.
    ///
    /// # Errors
    /// Rejects closed epochs, stale origins and incorrect control pipes.
    /// A duplicate Ready permanently faults admission for this epoch.
    pub fn retain_ready(&mut self, ready: ReadyEvent) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let identity = ready.origin();
        if identity.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if !control_pipe(identity.pipe) {
            return Err(Error::WrongPipe);
        }
        if self.ready.is_some() || self.transport.get().is_some() {
            self.closed = true;
            return Err(Error::DuplicateReady);
        }
        self.ready = Some(ready);
        Ok(())
    }

    /// Consume the retained Ready only when the actual firmware controller
    /// confirms the HIF startup. Calling before Ready is harmless.
    ///
    /// # Errors
    /// Requires the same device epoch and acknowledged firmware session.
    pub fn activate(
        &mut self,
        boot: &mut Boot<impl AsRef<[u8]>>,
        origin: qmi_session::Identity,
    ) -> Result<bool, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if origin.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if self.transport.get().is_some() || self.ready.is_none() {
            return Ok(false);
        }
        boot.start_transport(origin, &mut self.ready, &mut self.transport)
            .map_err(Error::Boot)?;
        Ok(true)
    }

    /// Prepare exactly the next mandatory connection or setup-complete.
    /// No new frame is emitted while another command is prepared/awaited.
    ///
    /// # Errors
    /// Requires an active transport and valid control command state.
    pub fn next_control(&mut self) -> Result<Option<ControlFrame>, Error> {
        let transport = self.transport_mut()?;
        match transport.control_phase() {
            ControlPhase::Connecting => {
                let frame = match transport.next_required_service() {
                    Some(service) => transport.prepare_connect(service),
                    None => transport.prepare_setup(),
                };
                frame.map(Some).map_err(Error::Transport)
            }
            ControlPhase::Prepared
            | ControlPhase::Awaiting
            | ControlPhase::Running
            | ControlPhase::MloTornDown
            | ControlPhase::Suspended => Ok(None),
            ControlPhase::Faulted => Err(Error::Closed),
        }
    }

    /// Serialized access for CE publication. No protocol callbacks while
    /// this borrow is live; retain any pending mappings until cancellation
    /// or group quiescence.
    ///
    /// # Errors
    /// Requires a live boot and consumed Ready event.
    pub fn transport_mut(&mut self) -> Result<&mut Transport, Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        self.transport.get_mut().ok_or(Error::NotStarted)
    }

    /// Whether this ingress or its transport has permanently faulted.
    #[must_use = "do not admit protocol work after an epoch fault"]
    pub fn is_closed(&self) -> bool {
        self.closed
            || self
                .transport
                .get()
                .is_some_and(|transport| transport.control_phase() == ControlPhase::Faulted)
    }

    /// Fault only the published command with this exact ticket.
    ///
    /// # Errors
    /// Requires an active transport and matching outstanding command.
    pub fn timeout(&mut self, ticket: ControlTicket) -> Result<(), Error> {
        self.transport_mut()?
            .timeout(ticket)
            .map_err(Error::Transport)?;
        self.closed = true;
        Ok(())
    }

    /// Close the epoch only for an exact published VDEV response timeout.
    /// # Errors
    /// Requires an active transport and matching outstanding VDEV operation.
    pub fn vdev_timeout(&mut self, ticket: vdev::Ticket) -> Result<(), Error> {
        self.transport_mut()?
            .vdev_timeout(ticket)
            .map_err(Error::Transport)?;
        self.closed = true;
        Ok(())
    }

    /// Fault only the original published key operation and retain its receipt.
    /// # Errors
    /// Stale operation, wrong boot or closed transport.
    pub fn key_timeout(&mut self, ticket: wmi_key::Ticket) -> Result<wmi_key::Receipt, Error> {
        let receipt = self
            .transport_mut()?
            .key_timeout(ticket)
            .map_err(Error::Transport)?;
        self.closed = true;
        Ok(receipt)
    }

    /// Close this boot only for an exact unresolved published scan.
    /// # Errors
    /// Stale or unpublished scan, or closed transport.
    pub fn scan_timeout(&mut self, identity: scan::Identity) -> Result<(), Error> {
        self.transport_mut()?
            .scan_timeout(identity)
            .map_err(Error::Transport)?;
        self.closed = true;
        Ok(())
    }

    /// Close this boot only for the exact published peer response timeout.
    /// # Errors
    /// Stale operation, wrong producer or closed transport.
    pub fn peer_timeout(
        &mut self,
        peers: &mut peer::Registry<'_>,
        ticket: peer::Ticket,
    ) -> Result<(), Error> {
        self.transport_mut()?
            .peer_timeout(peers, ticket)
            .map_err(Error::Transport)?;
        self.closed = true;
        Ok(())
    }

    /// Cancel an unpublished reservation, including after admission closed.
    /// No new credits can be used to publish while the epoch is closed.
    ///
    /// # Errors
    /// Returns the original reservation for missing or mismatched transport.
    pub fn cancel(
        &mut self,
        reservation: Reservation,
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<Option<wmi_key::Receipt>, RetirementError> {
        match self.transport.get_mut() {
            Some(transport) => transport.cancel(reservation, peers),
            None => Err(RetirementError {
                reason: transport::Error::ControlState,
                reservation,
            }),
        }
    }

    /// Retire both original class and HTC reservations after mapping failure
    /// or closure, without reopening admission.
    ///
    /// # Errors
    /// Returns the original reservation when either owner rejects retirement.
    pub fn cancel_sawf_class<K, C>(
        &mut self,
        owner: &mut crate::sawf::class_owner::Table<K, C>,
        reservation: Reservation,
    ) -> Result<(), RetirementError>
    where
        K: core::ops::DerefMut<Target = [crate::sawf::class_owner::ClassSlot]>,
        C: core::ops::DerefMut<Target = [crate::sawf::class_owner::ConsumerSlot]>,
    {
        match self.transport.get_mut() {
            Some(transport) => transport.cancel_sawf_class(owner, reservation),
            None => Err(RetirementError {
                reason: transport::Error::ControlState,
                reservation,
            }),
        }
    }

    /// Retire the exact relative command and its registry dependency and
    /// credit reservation, including after closure.
    ///
    /// # Errors
    /// Returns the original reservation when an owner rejects retirement.
    pub fn cancel_sawf_latency<K>(
        &mut self,
        owner: &mut crate::sawf::peer_owner::Table<K>,
        reservation: Reservation,
        peers: &mut peer::Registry<'_>,
    ) -> Result<(), RetirementError>
    where
        K: core::ops::DerefMut<Target = [crate::sawf::peer_owner::LatencySlot]>,
    {
        match self.transport.get_mut() {
            Some(transport) => transport.cancel_sawf_latency(owner, reservation, peers),
            None => Err(RetirementError {
                reason: transport::Error::ControlState,
                reservation,
            }),
        }
    }

    /// Retire the original peer-wide queue and HTC reservations after
    /// mapping failure or closure.
    ///
    /// # Errors
    /// Returns the original reservation when either owner rejects retirement.
    pub fn cancel_sawf_queue<K>(
        &mut self,
        owner: &mut crate::sawf::queue_owner::Table<K>,
        reservation: Reservation,
    ) -> Result<(), RetirementError>
    where
        K: core::ops::DerefMut<Target = [crate::sawf::queue_owner::PeerSlot]>,
    {
        match self.transport.get_mut() {
            Some(transport) => transport.cancel_sawf_queue(owner, reservation),
            None => Err(RetirementError {
                reason: transport::Error::ControlState,
                reservation,
            }),
        }
    }

    /// Cancel both original unpublished WSI reservations, even after closure.
    ///
    /// # Errors
    /// Returns the original reservation if either owner cannot retire it.
    pub fn cancel_wsi_load(
        &mut self,
        owner: &mut crate::wsi_load::Owner,
        reservation: Reservation,
    ) -> Result<(), RetirementError> {
        match self.transport.get_mut() {
            Some(transport) => transport.cancel_wsi_load(owner, reservation),
            None => Err(RetirementError {
                reason: transport::Error::ControlState,
                reservation,
            }),
        }
    }

    /// Cancel an unpublished broadcast TTLM credit token, including after
    /// admission closure, while retaining the original AP transaction owner.
    ///
    /// # Errors
    /// Returns the original reservation for missing or mismatched transport.
    pub fn cancel_broadcast_ttlm(
        &mut self,
        slot: &mut crate::broadcast_ttlm::Slot,
        reservation: Reservation,
    ) -> Result<(), RetirementError> {
        match self.transport.get_mut() {
            Some(transport) => transport.cancel_broadcast_ttlm(slot, reservation),
            None => Err(RetirementError {
                reason: transport::Error::ControlState,
                reservation,
            }),
        }
    }

    /// Permanently close the epoch. Retain the existing transport state
    /// until the platform has joined all users and fenced DMA.
    pub const fn close(&mut self) {
        self.closed = true;
    }
}

fn control_pipe(pipe: u8) -> bool {
    ce_profile::configuration(crate::ce_hw::Chip::Ipq5332)
        .route(Service::CONTROL)
        .and_then(Route::paired)
        .is_ok_and(|(_, rx)| rx == pipe)
}
