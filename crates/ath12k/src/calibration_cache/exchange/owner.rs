// SPDX-License-Identifier: GPL-2.0-only
//! Serialized boot-local calibration request ownership.
//!
//! The actual HTC/CE publication owner performs the send, reports its
//! definitive outcome, and independently accounts for transport resources.
//! Receive may race the publication receipt; matching bytes are retained
//! but cannot become a report until that receipt is delivered.

use core::num::NonZeroU64;

use super::{Collector, Error as ExchangeError, Progress, REQUEST_BYTES, Request, State};
use crate::{
    calibration_cache::{Context, latency},
    ce_owner::Identity,
    diagnostic_catalog::Profile,
    htc::Service,
    htc_ingress::Event,
    transport::{self, BootIdentity, Radio, Reservation, Transport},
};

/// Lifecycle failure, distinct from a firmware statistics response failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// This physical boot does not own the original request.
    WrongBoot,
    /// Another request still owns the original response storage.
    Busy,
    /// No more unique cookies can be generated during this boot.
    Exhausted,
    /// Ticket does not identify the active request.
    WrongTicket,
    /// Publication has not been acknowledged by the original owner.
    Unpublished,
    /// The original publication was already acknowledged.
    Published,
    /// A purported unpublished cancellation conflicts with observed ingress.
    PublicationConflict,
    /// A published exchange is still awaiting its terminal response.
    Pending,
    /// The request or response protocol rejected an operation.
    Exchange(ExchangeError),
    /// The original negotiated HTC owner rejected preparation.
    Transport(transport::Error),
    /// The original HTT event no longer has its validated packet extent.
    InvalidExtent,
}

impl From<ExchangeError> for Error {
    fn from(error: ExchangeError) -> Self {
        Self::Exchange(error)
    }
}

impl From<transport::Error> for Error {
    fn from(error: transport::Error) -> Self {
        Self::Transport(error)
    }
}

/// Boot-qualified operation identity. Never reused within this owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    radio: Radio,
    cookie: NonZeroU64,
}

impl Ticket {
    /// Original physical radio of this request.
    #[must_use = "route through the original physical radio"]
    pub const fn radio(self) -> Radio {
        self.radio
    }

    /// Original HTT cookie.
    #[must_use = "correlate only the original request"]
    pub const fn cookie(self) -> NonZeroU64 {
        self.cookie
    }
}

/// Original command bytes and the identity of their sole publication.
#[derive(Debug)]
pub struct Prepared {
    /// Request whose original send/cancellation outcome must be reported.
    pub ticket: Ticket,
    /// Encode within the existing HTC service/CE owner, not a second path.
    pub bytes: [u8; REQUEST_BYTES],
}

/// Original service reservation and the one request encoded for it.
/// Map the complete bytes into the existing CE packet; retain the
/// reservation through definitive publication or cancellation.
#[derive(Debug)]
#[must_use = "publish or cancel the original transport reservation"]
pub struct Reserved {
    identity: Identity,
    request: Prepared,
    reservation: Reservation,
}

impl Reserved {
    /// Original physical boot and negotiated transmit pipe.
    #[must_use = "publish through this original CE owner"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Exchange identity to receive the definitive publication outcome.
    #[must_use = "retain the original calibration exchange identity"]
    pub const fn ticket(&self) -> Ticket {
        self.request.ticket
    }

    /// Complete encoded HTC frame, including the reserved sequence/header.
    #[must_use = "map the original frame without substituting a header"]
    pub fn bytes(&self) -> [u8; 8 + REQUEST_BYTES] {
        let mut bytes = [0; 8 + REQUEST_BYTES];
        bytes[..8].copy_from_slice(&self.reservation.header().to_wire());
        bytes[8..].copy_from_slice(&self.request.bytes);
        bytes
    }

    /// Transfer the unique reservation to the original mapped packet,
    /// or cancel it through the transport if mapping fails.
    #[must_use = "retain the reservation until the original CE outcome"]
    pub const fn into_reservation(self) -> Reservation {
        self.reservation
    }
}

#[derive(Debug)]
struct Active<S> {
    ticket: Ticket,
    collector: Collector<S>,
    published: bool,
    observed: bool,
}

/// Own one reusable bounded storage allocation for all calibration-statistics
/// requests in one physical firmware boot.
///
/// The original owner must create exactly one instance per boot and retain
/// it until that boot is retired.
/// One outstanding request at a time avoids ambiguous ownership of an opaque
/// cookie across the boot's physical radios.
///
/// Storage may be a borrowed slice or an owned allocation; there are no
/// self-referential borrows, allocation, or kernel-stack-sized temporaries.
#[derive(Debug)]
pub struct Owner<S> {
    boot: BootIdentity,
    profile: Profile,
    last_cookie: u64,
    idle: Option<S>,
    active: Option<Active<S>>,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Owner<S> {
    /// Construct the unique original boot-local owner with the exact
    /// independently identified firmware image, immutable for this boot.
    pub const fn new(boot: BootIdentity, profile: Profile, storage: S) -> Self {
        Self {
            boot,
            profile,
            last_cookie: 0,
            idle: Some(storage),
            active: None,
        }
    }

    /// Prepare one request, before mapping or making the CE descriptor visible.
    /// A cancelled request's cookie is never reused.
    ///
    /// # Errors
    /// Rejects wrong boot, busy owner, cookie exhaustion or invalid request.
    pub fn prepare(&mut self, context: Context) -> Result<Prepared, Error> {
        if context.radio.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        let cookie = self
            .last_cookie
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let request = Request::new(self.profile, context, cookie)?;
        let bytes = request.encode();
        let storage = self.idle.take().ok_or(Error::Busy)?;
        let ticket = Ticket {
            radio: context.radio,
            cookie,
        };
        self.last_cookie = cookie.get();
        self.active = Some(Active {
            ticket,
            collector: request.collect(storage),
            published: false,
            observed: false,
        });
        Ok(Prepared { ticket, bytes })
    }

    /// Prepare a read-only request on the original boot's negotiated HTT
    /// endpoint, after its WMI/HTT/LMAC startup. The supplied context must
    /// describe the acknowledged physical radio, including its selected
    /// firmware pdev; no MAC index or guessed endpoint is accepted.
    ///
    /// The caller serializes the original HTC state and this boot-local
    /// owner during reservation. Mapping and CE publication happen
    /// afterwards, through the normal transport resource owner. A failed
    /// reservation cannot leave an active calibration exchange.
    ///
    /// # Errors
    /// Rejects unacknowledged or different radio/boot/chip, incomplete
    /// startup, or unavailable transport/exchange ownership.
    pub fn prepare_transport(
        &mut self,
        transport: &mut Transport,
        context: Context,
    ) -> Result<Reserved, Error> {
        if context.radio.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let ready = transport
            .radio_ready()
            .ok_or(transport::Error::RadioNotReady)?;
        if ready.radio().boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if ready.radio() != context.radio || ready.plan().chip() != context.chip {
            return Err(transport::Error::WrongRadioPlan.into());
        }
        transport
            .htt_version()
            .ok_or(transport::Error::HttNotReady)?;
        if !transport.lmac_published() {
            return Err(transport::Error::LmacNotReady.into());
        }
        let endpoint = transport
            .service_endpoint(Service::HTT)
            .ok_or(transport::Error::MissingService)?;
        let pipe = transport
            .binding(endpoint)
            .ok_or(transport::Error::UnboundEndpoint)?
            .tx_pipe;
        let request = self.prepare(context)?;
        let reservation = match transport.prepare(endpoint, &request.bytes) {
            Ok(reservation) => reservation,
            Err(error) => {
                // Both owners are exclusively borrowed; no mapped packet
                // or concurrent ingress can exist for the failed reserve.
                self.cancel_unpublished(request.ticket)?;
                return Err(error.into());
            }
        };
        Ok(Reserved {
            identity: Identity {
                boot: self.boot,
                pipe,
            },
            request,
            reservation,
        })
    }

    fn active(&self, ticket: Ticket) -> Result<&Active<S>, Error> {
        self.active
            .as_ref()
            .filter(|active| active.ticket == ticket)
            .ok_or(Error::WrongTicket)
    }

    fn active_mut(&mut self, ticket: Ticket) -> Result<&mut Active<S>, Error> {
        self.active
            .as_mut()
            .filter(|active| active.ticket == ticket)
            .ok_or(Error::WrongTicket)
    }

    /// Current original radio, resolved from the request owner, not the
    /// response's untrusted opaque cookie or header reserved bits.
    #[must_use = "use the acknowledged radio to sample current context"]
    pub fn pending_radio(&self) -> Option<Radio> {
        self.active.as_ref().map(|active| active.ticket.radio)
    }

    /// Validate the still-mapped request immediately before its original
    /// CE publication. The caller must serialize this check and the
    /// doorbell with ordered response delivery. A correlated response
    /// observed while the mapping is still unpublished is contradictory,
    /// unlike a response racing an already successful publication receipt.
    ///
    /// # Errors
    /// Rejects stale tickets, duplicate publication or evidence of ingress
    /// before the original descriptor was actually published.
    pub fn validate_publication(&self, ticket: Ticket) -> Result<(), Error> {
        let active = self.active(ticket)?;
        if active.published {
            return Err(Error::Published);
        }
        if active.observed {
            return Err(Error::PublicationConflict);
        }
        Ok(())
    }

    /// Confirm publication after the real CE doorbell consumed the original
    /// transport reservation. Does not itself publish or return any credit.
    ///
    /// # Errors
    /// Rejects stale tickets and duplicate publication receipts.
    pub fn published(&mut self, ticket: Ticket) -> Result<(), Error> {
        let active = self.active_mut(ticket)?;
        if active.published {
            return Err(Error::Published);
        }
        active.published = true;
        Ok(())
    }

    /// Observe an original, validated HTT extent. The context must come
    /// from the acknowledged radio's actual current state and ingress boot.
    /// A response may precede the host's publication receipt.
    ///
    /// # Errors
    /// Propagates correlated protocol errors, including unclassifiable
    /// malformed responses from the original radio.
    pub fn observe(&mut self, context: Context, bytes: &[u8]) -> Result<Progress, Error> {
        let Some(active) = self.active.as_mut() else {
            return Ok(Progress::Unrelated);
        };
        let progress = active.collector.accept(context, bytes);
        if progress != Ok(Progress::Unrelated) {
            active.observed = true;
        }
        Ok(progress?)
    }

    /// Route an original ordered ingress event using the exact packet owner
    /// returned by HTC. Raw CE HTT and negotiated HTT Service extents use
    /// the same exchange; other services are unrelated even if their bytes
    /// resemble a calibration reply. The capture context must be sampled
    /// from the acknowledged radio, not inferred from the response cookie.
    ///
    /// # Errors
    /// Rejects loss of the validated extent for the active physical radio
    /// and propagates correlated protocol failures.
    pub fn observe_event(
        &mut self,
        origin: BootIdentity,
        context: Context,
        event: Event,
        packet: &[u8],
    ) -> Result<Progress, Error> {
        if origin != self.boot
            || context.radio.boot != origin
            || self.pending_radio() != Some(context.radio)
        {
            return Ok(Progress::Unrelated);
        }
        let extent = match event {
            Event::RawHtt(extent) => extent,
            Event::Service {
                service: Service::HTT,
                payload,
                ..
            } => payload,
            _ => return Ok(Progress::Unrelated),
        };
        let Some(bytes) = extent.bytes(packet) else {
            // The original extent was lost, not a received empty frame.
            if let Some(active) = self.active.as_mut() {
                if active.collector.state != State::Pending {
                    return Err(ExchangeError::Terminal.into());
                }
                active.observed = true;
                active.collector.invalidate();
            }
            return Err(Error::InvalidExtent);
        };
        self.observe(context, bytes)
    }

    /// Return the original report only after definitive publication and
    /// complete, valid response assembly.
    ///
    /// # Errors
    /// Rejects stale tickets, unpublished requests and invalid reports.
    pub fn report(&self, ticket: Ticket) -> Result<latency::Report<'_>, Error> {
        let active = self.active(ticket)?;
        if !active.published {
            return Err(Error::Unpublished);
        }
        Ok(active.collector.report()?)
    }

    fn reclaim(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.active(ticket)?;
        let active = self.active.take().ok_or(Error::WrongTicket)?;
        self.idle = Some(active.collector.into_storage());
        Ok(())
    }

    /// Release a definitively unpublished request after the actual transport
    /// owner cancelled its original reservation. Any correlated response
    /// contradicts that receipt; retain the active identity and invalidate
    /// its report until the caller explicitly resolves the fault.
    ///
    /// # Errors
    /// Rejects stale tickets, publication or contradictory receive evidence.
    pub fn cancel_unpublished(&mut self, ticket: Ticket) -> Result<(), Error> {
        let active = self.active_mut(ticket)?;
        if active.published {
            return Err(Error::Published);
        }
        if active.observed {
            active.collector.invalidate();
            return Err(Error::PublicationConflict);
        }
        self.reclaim(ticket)
    }

    /// Release a terminal published exchange, retaining the original
    /// allocation and never reusing its cookie.
    ///
    /// # Errors
    /// Rejects stale, unpublished or still-pending operations.
    pub fn retire(&mut self, ticket: Ticket) -> Result<(), Error> {
        let active = self.active(ticket)?;
        if !active.published {
            return Err(Error::Unpublished);
        }
        if active.collector.state == State::Pending {
            return Err(Error::Pending);
        }
        self.reclaim(ticket)
    }

    /// Explicitly end an exchange after timeout, ingress loss or reset.
    /// No subsequent response with this cookie can complete another request.
    /// This is not a transport cancellation or proof of physical quiescence.
    ///
    /// # Errors
    /// Rejects stale tickets.
    pub fn abandon(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.active_mut(ticket)?.collector.invalidate();
        self.reclaim(ticket)
    }
}
