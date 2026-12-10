// SPDX-License-Identifier: GPL-2.0-only
//! Read-only calibration statistics on the original HTC/CE controller.
//!
//! The physical boot owns one exchange. Its process-context request and
//! ordered receive paths serialize access to that exchange; publication
//! never joins receive work. No allocation occurs in the receive path.
//! Neither a statistics result nor cancellation changes RF admission.

use kernel::prelude::*;
use wireless_ath12k::{
    calibration_cache::{
        Context,
        exchange::{
            Progress,
            owner::{self, Ticket},
        },
    },
    diagnostic_catalog::Profile,
    htc_ingress::{self, Event},
    transport::{BootIdentity, RetirementError},
};

use super::{Controller, CpuPacket, Hif, Pending, PrepareError, Protocol, PublishError};

const RESPONSE_CAPACITY: usize = 2048;

pub(crate) struct Storage(KVVec<u8>);

impl AsRef<[u8]> for Storage {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl AsMut<[u8]> for Storage {
    fn as_mut(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }
}

pub(crate) type Exchange = owner::Owner<Storage>;

/// Allocate outside the ingress and CE locks, once per physical boot.
pub(crate) fn allocate(boot: BootIdentity, profile: Profile) -> Result<Exchange> {
    let mut bytes = KVVec::with_capacity(RESPONSE_CAPACITY, GFP_KERNEL)?;
    bytes.resize(RESPONSE_CAPACITY, 0, GFP_KERNEL)?;
    Ok(owner::Owner::new(boot, profile, Storage(bytes)))
}

/// Original mapped send and its calibration identity.
#[must_use = "publish or cancel the original mapping"]
pub(crate) struct Mapped {
    inner: Pending,
    ticket: Ticket,
}

impl Mapped {
    pub(crate) const fn ticket(&self) -> Ticket {
        self.ticket
    }

    pub(crate) const fn pending(&self) -> bool {
        self.inner.pending()
    }
}

/// A failed mapping whose original transport reservation is still owned.
#[derive(Debug)]
#[must_use = "retire the original reservation before abandoning the exchange"]
pub(crate) struct Unmapped {
    ticket: Ticket,
    retirement: RetirementError,
}

#[derive(Debug)]
pub(crate) enum PrepareFailure {
    Ingress(htc_ingress::Error),
    Exchange(owner::Error),
    Mapping {
        ticket: Ticket,
        reason: Error,
        retained: Option<Unmapped>,
        exchange: Option<owner::Error>,
    },
}

#[derive(Debug)]
pub(crate) enum OperationFailure {
    Exchange(owner::Error),
    Transport(PublishError),
}

#[derive(Debug)]
pub(crate) enum UnmappedFailure {
    Retained(Unmapped),
    Exchange {
        ticket: Ticket,
        reason: owner::Error,
    },
}

/// Reserve under the existing ingress lock and map outside that lock.
/// The caller exclusively owns the exchange until this function returns.
pub(crate) fn prepare<P: Protocol>(
    controller: &Controller<P>,
    exchange: &mut Exchange,
    context: Context,
) -> core::result::Result<Mapped, PrepareFailure> {
    let reserved = {
        let mut ingress = controller.shared.ingress.lock();
        controller.admission().map_err(PrepareFailure::Ingress)?;
        let transport = ingress.transport_mut().map_err(PrepareFailure::Ingress)?;
        exchange
            .prepare_transport(transport, context)
            .map_err(PrepareFailure::Exchange)?
    };
    let ticket = reserved.ticket();
    let pipe = reserved.identity().pipe;
    let mapped = controller.map(&reserved.bytes());
    match controller.finish_mapping(pipe, None, reserved.into_reservation(), mapped) {
        Ok(inner) => Ok(Mapped { inner, ticket }),
        Err(PrepareError::Mapping {
            reason, retirement, ..
        }) => {
            let (retained, exchange) = match retirement {
                Some(retirement) => (Some(Unmapped { ticket, retirement }), None),
                None => (None, exchange.cancel_unpublished(ticket).err()),
            };
            Err(PrepareFailure::Mapping {
                ticket,
                reason,
                retained,
                exchange,
            })
        }
        Err(PrepareError::Ingress(error)) => Err(PrepareFailure::Ingress(error)),
    }
}

/// Submit through the existing CE owner. A full ring or descriptor error
/// leaves the mapped packet intact. Serialize with ordered receive; the
/// calibration receipt follows the real CE doorbell.
pub(crate) fn publish<P: Protocol>(
    controller: &Controller<P>,
    hif: &Hif<Controller<P>>,
    exchange: &mut Exchange,
    mapped: &mut Mapped,
) -> core::result::Result<bool, OperationFailure> {
    exchange
        .validate_publication(mapped.ticket)
        .map_err(OperationFailure::Exchange)?;
    let sent = controller
        .publish(hif, &mut mapped.inner)
        .map_err(OperationFailure::Transport)?;
    if sent {
        exchange
            .published(mapped.ticket)
            .map_err(OperationFailure::Exchange)?;
    }
    Ok(sent)
}

/// Cancel through the original transport; even a contradictory receive
/// observation cannot cause us to leak the still-unpublished reservation.
pub(crate) fn cancel<P: Protocol>(
    controller: &Controller<P>,
    exchange: &mut Exchange,
    mapped: &mut Mapped,
) -> core::result::Result<(), OperationFailure> {
    controller
        .cancel(&mut mapped.inner)
        .map_err(OperationFailure::Transport)?;
    exchange
        .cancel_unpublished(mapped.ticket)
        .map_err(OperationFailure::Exchange)
}

/// Retry cancellation after mapping failed. Failure returns the original
/// reservation, including after admission has closed.
pub(crate) fn cancel_unmapped<P: Protocol>(
    controller: &Controller<P>,
    exchange: &mut Exchange,
    unmapped: Unmapped,
) -> core::result::Result<(), UnmappedFailure> {
    let Unmapped { ticket, retirement } = unmapped;
    controller
        .cancel_unmapped(retirement.reservation)
        .map_err(|retirement| UnmappedFailure::Retained(Unmapped { ticket, retirement }))?;
    exchange
        .cancel_unpublished(ticket)
        .map_err(|reason| UnmappedFailure::Exchange { ticket, reason })
}

/// Observe only an original ordered ingress event and its CPU-owned packet.
/// The caller supplies context from the acknowledged radio, never a guess
/// derived from the opaque response cookie.
pub(crate) fn observe(
    exchange: &mut Exchange,
    boot: BootIdentity,
    context: Context,
    event: Event,
    packet: &CpuPacket,
) -> core::result::Result<Progress, owner::Error> {
    exchange.observe_event(boot, context, event, packet.bytes())
}
