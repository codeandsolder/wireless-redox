// SPDX-License-Identifier: GPL-2.0-only
//! Native HTC endpoint admission and TX credit ownership.
//!
//! The transport state is owned by one device boot epoch and serialized by
//! its caller. No lock is held by a prepared send token: the caller can map
//! DMA and publish a CE descriptor outside the transport lock. Publish
//! consumes credits, cancellation returns them. DMA completion alone never
//! returns HTC credits. A new boot identity requires actual device quiescence.

use crate::htc::{
    self, ConnectRequest, ConnectResponse, Endpoint, Header, Ready, Service, Trailer,
};
use core::num::{NonZeroU16, NonZeroU64};

/// Identity supplied by the owning device lifecycle. Each device identifier
/// must be unique among live devices; generations must never be reused
/// while tokens from an older generation still exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct BootIdentity {
    pub device: NonZeroU64,
    pub generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Radio {
    pub boot: BootIdentity,
    pub firmware_pdev: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VifTarget {
    pub radio: Radio,
    pub vdev: u32,
    /// Host VIF incarnation, even when the firmware vdev number is reused.
    pub incarnation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidReady,
    InvalidWmiCount,
    CreditAllocationOverflow,
    InvalidService,
    ServiceAlreadyBound,
    EndpointAlreadyBound,
    UnboundEndpoint,
    MessageTooLong,
    NoCredits { required: u32, available: u32 },
    CreditOverflow,
    WrongBoot,
    InvalidReservation,
    WrongPipe,
    FrameLength,
    Wire(htc::Error),
}

impl From<htc::Error> for Error {
    fn from(error: htc::Error) -> Self {
        Self::Wire(error)
    }
}

/// The negotiated service and physical copy-engine pipe mapping. Mapping
/// must have succeeded before this connection is installed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub service: Service,
    pub max_message: u16,
    pub tx_pipe: u8,
    pub rx_pipe: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct State {
    binding: Option<Binding>,
    available: u32,
    reserved: u32,
    sequence: u8,
}

/// A unique prepublication reservation, independent of packet/DMA ownership.
///
/// The caller keeps this token with the pending packet and must publish or
/// cancel exactly once. Discarding it is valid only after the entire boot
/// epoch has been quiesced and abandoned.
#[derive(Debug)]
#[must_use = "publish or cancel the prepared transmission"]
pub struct Reservation {
    boot: BootIdentity,
    header: Header,
    credits: u32,
}

impl Reservation {
    #[must_use = "encode this header in the DMA-owned packet before publication"]
    pub const fn header(&self) -> Header {
        self.header
    }

    #[must_use = "the credit count describes the pending firmware resource use"]
    pub const fn credits(&self) -> u32 {
        self.credits
    }
}

/// Return the token to its caller when the retirement was rejected, so a
/// wrong device/epoch cannot destroy another device's reservation.
#[derive(Debug)]
pub struct RetirementError {
    pub reason: Error,
    pub reservation: Reservation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Retirement {
    Published,
    Cancelled,
}

/// A validated receive event borrowed from the synchronized CE buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Inbound<'a> {
    Credits,
    Control(htc::Control<'a>),
    Service {
        endpoint: Endpoint,
        service: Service,
        payload: &'a [u8],
        poll_tx_pipe: u8,
    },
    RawHtt(&'a [u8]),
    Discard,
}

/// A validated, not-yet-consumed firmware Ready event from the control CE.
///
/// Owns its decoded credit reports so the receive skb can be retired
/// before the boot controller completes the HIF startup handshake.
#[derive(Debug)]
pub struct ReadyEvent {
    boot: BootIdentity,
    pipe: u8,
    ready: Ready,
    credits: [u32; htc::ENDPOINT_COUNT as usize],
}

impl ReadyEvent {
    /// Decode the complete synchronized HTC control frame.
    ///
    /// # Errors
    /// Rejects malformed headers/trailers, noncontrol endpoints and
    /// control messages other than Ready.
    pub fn parse(boot: BootIdentity, pipe: u8, bytes: &[u8]) -> Result<Self, Error> {
        let frame = htc::Frame::parse(bytes)?;
        if frame.header.endpoint != Endpoint::CONTROL {
            return Err(Error::InvalidReady);
        }
        let htc::Control::Ready(ready) = htc::Control::parse(frame.payload)? else {
            return Err(Error::InvalidReady);
        };
        let mut credits = [0u32; htc::ENDPOINT_COUNT as usize];
        for report in frame.trailer.credits() {
            let count = &mut credits[usize::from(report.endpoint.get())];
            *count = count
                .checked_add(u32::from(report.count))
                .ok_or(Error::CreditOverflow)?;
        }
        Ok(Self {
            boot,
            pipe,
            ready,
            credits,
        })
    }

    /// Check the acknowledged boot and actual CE route before creating
    /// the transport, applying the Ready frame's credit trailer once.
    ///
    /// # Errors
    /// Rejects stale generations, wrong pipes and invalid credit geometry.
    pub(crate) fn transport(
        &self,
        boot: BootIdentity,
        wmi_count: u8,
        control_pipes: (u8, u8),
    ) -> Result<Transport, Error> {
        if self.boot != boot {
            return Err(Error::WrongBoot);
        }
        if self.pipe != control_pipes.1 {
            return Err(Error::WrongPipe);
        }
        let mut transport = Transport::new(boot, self.ready, wmi_count, control_pipes)?;
        for (state, credits) in transport.endpoints.iter_mut().zip(self.credits) {
            state.available = state
                .available
                .checked_add(credits)
                .ok_or(Error::CreditOverflow)?;
        }
        Ok(transport)
    }
}

/// Fixed-size endpoint state, initialized from the HTC ready event.
#[derive(Debug)]
pub struct Transport {
    boot: BootIdentity,
    credit_size: NonZeroU16,
    wmi_count: u8,
    wmi_allocation: u8,
    endpoints: [State; htc::ENDPOINT_COUNT as usize],
}

impl Transport {
    /// Initialize a fresh boot's transport. The pseudo control service is
    /// available immediately, after the caller has mapped its CE pipes.
    ///
    /// # Errors
    /// Rejects invalid credit geometry, invalid WMI endpoint count and a
    /// credit share that cannot fit the eight-bit connect-service field.
    pub fn new(
        boot: BootIdentity,
        ready: Ready,
        wmi_count: u8,
        control_pipes: (u8, u8),
    ) -> Result<Self, Error> {
        let credit_size = NonZeroU16::new(ready.credit_size).ok_or(Error::InvalidReady)?;
        if ready.credits == 0 {
            return Err(Error::InvalidReady);
        }
        if !(1..=3).contains(&wmi_count) {
            return Err(Error::InvalidWmiCount);
        }
        // Exact ath12k policy: equal shares, remainder unassigned. Never
        // narrow a firmware credit count by truncating the on-wire field.
        let wmi_allocation = u8::try_from(ready.credits / u16::from(wmi_count))
            .map_err(|_| Error::CreditAllocationOverflow)?;
        let mut endpoints = [State::default(); htc::ENDPOINT_COUNT as usize];
        endpoints[0].binding = Some(Binding {
            service: Service::CONTROL,
            max_message: 256,
            tx_pipe: control_pipes.0,
            rx_pipe: control_pipes.1,
        });
        Ok(Self {
            boot,
            credit_size,
            wmi_count,
            wmi_allocation,
            endpoints,
        })
    }

    fn state(&self, endpoint: Endpoint) -> &State {
        &self.endpoints[usize::from(endpoint.get())]
    }

    fn state_mut(&mut self, endpoint: Endpoint) -> &mut State {
        &mut self.endpoints[usize::from(endpoint.get())]
    }

    const fn allocation(&self, service: Service) -> Result<u8, Error> {
        match service {
            Service::WMI => Ok(self.wmi_allocation),
            Service::WMI_MAC1 if self.wmi_count >= 2 => Ok(self.wmi_allocation),
            Service::WMI_MAC2 if self.wmi_count >= 3 => Ok(self.wmi_allocation),
            Service(0) | Service::CONTROL | Service::WMI_MAC1 | Service::WMI_MAC2 => {
                Err(Error::InvalidService)
            }
            _ => Ok(0),
        }
    }

    fn check_unbound_service(&self, service: Service) -> Result<u8, Error> {
        let allocation = self.allocation(service)?;
        if self.endpoints.iter().any(|state| {
            state
                .binding
                .is_some_and(|binding| binding.service == service)
        }) {
            return Err(Error::ServiceAlreadyBound);
        }
        Ok(allocation)
    }

    /// Construct a service connection request for this boot's credit policy.
    /// The caller serializes control transactions, including timeout handling:
    /// HTC has no request cookie for matching a late identical response.
    ///
    /// # Errors
    /// Rejects reserved or already-bound services, and disabled WMI radios.
    pub fn connect_request(&self, service: Service) -> Result<ConnectRequest<'static>, Error> {
        let allocation = self.check_unbound_service(service)?;
        Ok(ConnectRequest::for_service(service, allocation))
    }

    /// Check the response against the expected service before mapping pipes.
    ///
    /// # Errors
    /// Rejects incorrect service, failure status, invalid endpoint geometry
    /// and duplicate service/endpoint assignments.
    pub fn check_response(
        &self,
        expected: Service,
        response: ConnectResponse<'_>,
    ) -> Result<Endpoint, Error> {
        self.check_unbound_service(expected)?;
        let endpoint = response.accepted(expected)?;
        if self.state(endpoint).binding.is_some() {
            return Err(Error::EndpointAlreadyBound);
        }
        Ok(endpoint)
    }

    /// Install a successful response after the owning bus maps its pipes.
    ///
    /// # Errors
    /// Same checks as response validation; no mutation on error.
    pub fn bind(
        &mut self,
        expected: Service,
        response: ConnectResponse<'_>,
        pipes: (u8, u8),
    ) -> Result<Endpoint, Error> {
        let endpoint = self.check_response(expected, response)?;
        let allocation = self.allocation(expected)?;
        *self.state_mut(endpoint) = State {
            binding: Some(Binding {
                service: expected,
                max_message: response.max_message,
                tx_pipe: pipes.0,
                rx_pipe: pipes.1,
            }),
            available: u32::from(allocation),
            reserved: 0,
            sequence: 0,
        };
        Ok(endpoint)
    }

    #[must_use = "only a bound endpoint can transmit"]
    pub fn binding(&self, endpoint: Endpoint) -> Option<Binding> {
        self.state(endpoint).binding
    }

    #[must_use = "the available count controls whether another frame can be prepared"]
    pub fn available(&self, endpoint: Endpoint) -> u32 {
        self.state(endpoint).available
    }

    #[must_use = "prepublication credits are still cancelable"]
    pub fn reserved(&self, endpoint: Endpoint) -> u32 {
        self.state(endpoint).reserved
    }

    /// Debit credits before preparing a descriptor. Credit cost includes
    /// the eight-byte HTC header. Sequence numbers advance even if the
    /// subsequently prepared frame must be cancelled, as in ath12k.
    ///
    /// # Errors
    /// Rejects unbound endpoints, oversized messages and insufficient credits.
    pub fn prepare(
        &mut self,
        endpoint: Endpoint,
        payload_len: usize,
    ) -> Result<Reservation, Error> {
        let boot = self.boot;
        let size = u32::from(self.credit_size.get());
        let state = self.state_mut(endpoint);
        let binding = state.binding.ok_or(Error::UnboundEndpoint)?;
        if payload_len > usize::from(binding.max_message) {
            return Err(Error::MessageTooLong);
        }
        let flow = binding.service.credit_flow();
        let header = Header::tx(endpoint, payload_len, state.sequence, flow)?;
        let credits = if flow {
            (u32::from(header.payload_len) + 8).div_ceil(size)
        } else {
            0
        };
        if credits > state.available {
            return Err(Error::NoCredits {
                required: credits,
                available: state.available,
            });
        }
        state.available -= credits;
        // available + reserved stays constant on preparation/cancellation.
        state.reserved += credits;
        state.sequence = state.sequence.wrapping_add(1);
        Ok(Reservation {
            boot,
            header,
            credits,
        })
    }

    fn retire(
        &mut self,
        reservation: Reservation,
        retirement: Retirement,
    ) -> Result<(), RetirementError> {
        if reservation.boot != self.boot {
            return Err(RetirementError {
                reason: Error::WrongBoot,
                reservation,
            });
        }
        let state = self.state_mut(reservation.header.endpoint);
        if state.binding.is_none() || reservation.credits > state.reserved {
            return Err(RetirementError {
                reason: Error::InvalidReservation,
                reservation,
            });
        }
        state.reserved -= reservation.credits;
        if retirement == Retirement::Cancelled {
            state.available += reservation.credits;
        }
        Ok(())
    }

    pub(crate) fn validate_ce_publication(
        &self,
        boot: BootIdentity,
        pipe: u8,
        reservation: &Reservation,
        frame_bytes: u16,
        totals: &mut [u32; htc::ENDPOINT_COUNT as usize],
    ) -> Result<(), Error> {
        if self.boot != boot || reservation.boot != boot {
            return Err(Error::WrongBoot);
        }
        let endpoint = reservation.header.endpoint;
        let state = self.state(endpoint);
        let binding = state.binding.ok_or(Error::InvalidReservation)?;
        if binding.tx_pipe != pipe {
            return Err(Error::WrongPipe);
        }
        if u32::from(frame_bytes) != u32::from(reservation.header.payload_len) + 8 {
            return Err(Error::FrameLength);
        }
        let total = &mut totals[usize::from(endpoint.get())];
        let next = total
            .checked_add(reservation.credits)
            .ok_or(Error::InvalidReservation)?;
        if next > state.reserved {
            return Err(Error::InvalidReservation);
        }
        *total = next;
        Ok(())
    }

    // Only the CE owner calls this after validating the entire batch with
    // exclusive access to this transport and successfully staging every
    // descriptor. No fallible operation remains before the doorbell.
    pub(crate) fn commit_ce_publications(&mut self, totals: [u32; htc::ENDPOINT_COUNT as usize]) {
        for (state, credits) in self.endpoints.iter_mut().zip(totals) {
            state.reserved -= credits;
        }
    }

    /// Consume the reservation after successful CE publication. Do not
    /// return credits on DMA completion, because firmware owns them now.
    ///
    /// # Errors
    /// Returns the original token if its boot identity is wrong.
    pub fn published(&mut self, reservation: Reservation) -> Result<(), RetirementError> {
        self.retire(reservation, Retirement::Published)
    }

    /// Roll back an unpublished frame after DMA mapping or CE setup failure.
    ///
    /// # Errors
    /// Returns the original token if its boot identity is wrong.
    pub fn cancel(&mut self, reservation: Reservation) -> Result<(), RetirementError> {
        self.retire(reservation, Retirement::Cancelled)
    }

    pub(crate) fn receive<'a>(
        &mut self,
        boot: BootIdentity,
        pipe: u8,
        bytes: &'a [u8],
    ) -> Result<Inbound<'a>, Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let profile = crate::ce_profile::HOST
            .get(usize::from(pipe))
            .ok_or(Error::WrongPipe)?;
        match profile.receive {
            crate::ce_profile::Receive::Htc => self.receive_htc(pipe, bytes),
            crate::ce_profile::Receive::Htt => Ok(Inbound::RawHtt(bytes)),
            crate::ce_profile::Receive::None => Ok(Inbound::Discard),
        }
    }

    fn receive_htc<'a>(&mut self, pipe: u8, bytes: &'a [u8]) -> Result<Inbound<'a>, Error> {
        let frame = htc::Frame::parse(bytes)?;
        let endpoint = frame.header.endpoint;
        let binding = self.binding(endpoint).ok_or(Error::UnboundEndpoint)?;
        if binding.rx_pipe != pipe {
            return Err(Error::WrongPipe);
        }
        let message = if frame.payload.is_empty() {
            Inbound::Credits
        } else if endpoint == Endpoint::CONTROL {
            let control = htc::Control::parse(frame.payload)?;
            if matches!(control, htc::Control::Ready(_)) {
                return Err(Error::InvalidReady);
            }
            Inbound::Control(control)
        } else {
            Inbound::Service {
                endpoint,
                service: binding.service,
                payload: frame.payload,
                poll_tx_pipe: binding.tx_pipe,
            }
        };
        self.apply_credits(frame.trailer)?;
        Ok(message)
    }

    /// Apply a fully validated firmware trailer transactionally. Reports
    /// can address any HTC endpoint, as in the original implementation.
    /// Only bound credit-controlled services consume credits. Binding a new
    /// endpoint installs its negotiated starting allocation.
    ///
    /// # Errors
    /// Rejects arithmetic overflow without mutating any endpoint. Reserve
    /// enough numeric headroom that later prepublication cancellation cannot
    /// overflow even if reports arrive while a frame is being prepared.
    pub fn apply_credits(&mut self, trailer: Trailer<'_>) -> Result<(), Error> {
        let mut available = self.endpoints.map(|state| state.available);
        for report in trailer.credits() {
            let index = usize::from(report.endpoint.get());
            let next = available[index]
                .checked_add(u32::from(report.count))
                .ok_or(Error::CreditOverflow)?;
            if next.checked_add(self.endpoints[index].reserved).is_none() {
                return Err(Error::CreditOverflow);
            }
            available[index] = next;
        }
        for (state, count) in self.endpoints.iter_mut().zip(available) {
            state.available = count;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_overflow_is_transactional() -> Result<(), Error> {
        let id = NonZeroU64::new(1).ok_or(Error::InvalidReady)?;
        let mut transport = Transport::new(
            BootIdentity {
                device: id,
                generation: id,
            },
            Ready {
                credits: 128,
                credit_size: 512,
                max_endpoints: 9,
                extended: None,
            },
            1,
            (0, 1),
        )?;
        let endpoint = transport.bind(
            Service::WMI,
            ConnectResponse {
                service: Service::WMI,
                status: 0,
                endpoint: 1,
                max_message: 4096,
                metadata: &[],
            },
            (2, 3),
        )?;
        transport.state_mut(endpoint).available = u32::MAX;
        let token = transport.prepare(endpoint, 504)?;
        let report = [1, 8, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0];
        assert_eq!(
            transport.apply_credits(Trailer::parse(&report)?),
            Err(Error::CreditOverflow)
        );
        assert_eq!(transport.available(Endpoint::CONTROL), 0);
        assert_eq!(transport.available(endpoint), u32::MAX - 1);
        assert_eq!(transport.reserved(endpoint), 1);
        transport.cancel(token).map_err(|error| error.reason)?;
        assert_eq!(transport.available(endpoint), u32::MAX);
        Ok(())
    }
}
