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
    clock_telemetry::{self, MloOffset, Origin, ReceivedOffset},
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
    /// Radar observed by the original firmware physical radio.
    Radar {
        /// Original boot/PDEV observation, retained without a packet borrow.
        observation: wmi_dfs::Observation,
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
    /// Peer lifecycle notification.
    Peer {
        /// Validated peer operation receipt.
        receipt: peer::Receipt,
        /// Transmit pipe to poll when the notification used HTC.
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
    /// Raw HTT payload extent within the returned packet.
    RawHtt(Extent),
    /// Frame consumed without further protocol dispatch.
    Discard,
}

impl Event {
    fn from_inbound(event: Inbound<'_>, origin: Origin) -> Self {
        match event {
            Inbound::Credits => Self::Credits,
            Inbound::Connected { endpoint, service } => Self::Connected { endpoint, service },
            Inbound::Service {
                endpoint,
                service,
                payload,
                poll_tx_pipe,
            } => Self::from_service(endpoint, service, payload, poll_tx_pipe, origin),
            Inbound::Regulatory {
                notice,
                payload,
                poll_tx_pipe,
            } => Self::Regulatory {
                notice,
                payload: Extent {
                    start: 8,
                    len: payload.len(),
                },
                poll_tx_pipe,
            },
            Inbound::Radar {
                observation,
                poll_tx_pipe,
            } => Self::Radar {
                observation,
                poll_tx_pipe,
            },
            Inbound::Scan {
                receipt,
                poll_tx_pipe,
            } => Self::Scan {
                receipt,
                poll_tx_pipe,
            },
            Inbound::Key {
                receipt,
                poll_tx_pipe,
            } => Self::Key {
                receipt,
                poll_tx_pipe,
            },
            Inbound::ManagementRx {
                radio,
                received,
                poll_tx_pipe,
            } => Self::ManagementRx {
                radio,
                metadata: received.metadata(),
                frame: Extent {
                    start: 8 + received.offset(),
                    len: received.bytes().len(),
                },
                poll_tx_pipe,
            },
            Inbound::ManagementTx {
                completion,
                poll_tx_pipe,
            } => Self::ManagementTx {
                completion,
                poll_tx_pipe,
            },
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
            } => Self::Vdev {
                receipt,
                poll_tx_pipe,
            },
            Inbound::Peer {
                receipt,
                poll_tx_pipe,
            } => Self::Peer {
                receipt,
                poll_tx_pipe,
            },
            Inbound::RawHtt(payload) => {
                Self::timing(payload, origin, None).unwrap_or(Self::RawHtt(Extent {
                    start: 0,
                    len: payload.len(),
                }))
            }
            Inbound::Control(control) => Self::from_control(control),
            Inbound::Discard => Self::Discard,
        }
    }

    fn from_service(
        endpoint: Endpoint,
        service: Service,
        payload: &[u8],
        poll_tx_pipe: u8,
        origin: Origin,
    ) -> Self {
        if service == Service::HTT
            && let Some(event) = Self::timing(payload, origin, Some(poll_tx_pipe))
        {
            return event;
        }
        Self::Service {
            endpoint,
            service,
            payload: Extent {
                start: 8,
                len: payload.len(),
            },
            poll_tx_pipe,
        }
    }

    fn timing(payload: &[u8], origin: Origin, poll_tx_pipe: Option<u8>) -> Option<Self> {
        if payload.first() != Some(&clock_telemetry::MLO_OFFSET_ID) {
            return None;
        }
        Some(Self::MloOffset {
            report: MloOffset::parse(payload).map(|report| ReceivedOffset::new(origin, report)),
            poll_tx_pipe,
        })
    }

    const fn from_control(control: htc::Control<'_>) -> Self {
        match control {
            htc::Control::SuspendAck => Self::Control(Control::SuspendAck),
            htc::Control::SuspendNack => Self::Control(Control::SuspendNack),
            htc::Control::Wakeup => Self::Control(Control::Wakeup),
            htc::Control::Unknown { id, body } => Self::Control(Control::Unknown {
                id,
                body: Extent {
                    start: 12,
                    len: body.len(),
                },
            }),
            // Ready and Connect are handled by the transport itself.
            htc::Control::Ready(_) | htc::Control::Connect(_) => Self::Discard,
        }
    }
}

/// Receive outcome retaining ownership of the completed packet.
#[derive(Debug)]
pub struct Received<T> {
    /// Original packet owner, returned even when validation fails.
    pub owner: T,
    /// Owned receive disposition or rejection reason.
    pub result: Result<Event, Error>,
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
    pub fn receive<T>(
        &mut self,
        packet: CpuReceived<T>,
        bytes: impl FnOnce(&T) -> &[u8],
        peers: Option<&mut peer::Registry<'_>>,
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
            let origin = transport
                .observation_radio()
                .map_or(Origin::Boot(self.boot), Origin::Radio);
            let Dispatch { owner, result } = packet.dispatch(
                transport,
                bytes,
                |event| Event::from_inbound(event, origin),
                peers,
            );
            if transport.control_phase() == ControlPhase::Faulted {
                self.closed = true;
            }
            return Received {
                owner,
                result: result.map_err(Error::Completion),
            };
        }
        self.early(identity, packet, bytes)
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
            ControlPhase::Prepared | ControlPhase::Awaiting | ControlPhase::Running => Ok(None),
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

#[cfg(test)]
mod clock_tests {
    use super::*;
    use core::num::NonZeroU64;

    #[test]
    fn original_htt_paths_retain_clock_reports_and_ignore_other_services()
    -> Result<(), clock_telemetry::Error> {
        let boot = BootIdentity {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        };
        let ingress = transport::Radio {
            boot,
            firmware_pdev: 2,
        };
        let origin = Origin::Radio(ingress);
        // Deliberately different wire selector: never infer a radio from it.
        let mut bytes = [0; 32];
        bytes[0] = 0x28;
        bytes[1] = 1;
        let endpoint = Endpoint::new(1).ok_or(clock_telemetry::Error::Identity)?;
        let service = |service, payload, origin| {
            Event::from_inbound(
                Inbound::Service {
                    endpoint,
                    service,
                    payload,
                    poll_tx_pipe: 4,
                },
                origin,
            )
        };
        let expected = ReceivedOffset::new(origin, MloOffset::parse(&bytes)?);
        assert_eq!(
            service(Service::HTT, &bytes, origin),
            Event::MloOffset {
                report: Ok(expected),
                poll_tx_pipe: Some(4)
            }
        );
        assert_eq!(expected.report().selector().pdev, 1);
        assert!(matches!(
            service(Service::WMI, &bytes, origin),
            Event::Service { .. }
        ));
        assert_eq!(
            Event::from_inbound(Inbound::RawHtt(&bytes), origin),
            Event::MloOffset {
                report: Ok(expected),
                poll_tx_pipe: None
            }
        );
        assert_eq!(
            service(Service::HTT, &bytes[..31], origin),
            Event::MloOffset {
                report: Err(clock_telemetry::Error::Length),
                poll_tx_pipe: Some(4)
            }
        );
        assert_eq!(
            Event::from_inbound(Inbound::RawHtt(&bytes[..31]), origin),
            Event::MloOffset {
                report: Err(clock_telemetry::Error::Length),
                poll_tx_pipe: None
            }
        );
        let early = Origin::Boot(boot);
        assert_eq!(
            Event::from_inbound(Inbound::RawHtt(&bytes), early),
            Event::MloOffset {
                report: Ok(ReceivedOffset::new(early, expected.report())),
                poll_tx_pipe: None,
            }
        );
        bytes[0] = 0xff;
        assert!(matches!(
            Event::from_inbound(Inbound::RawHtt(&bytes), origin),
            Event::RawHtt(_)
        ));
        Ok(())
    }
}
