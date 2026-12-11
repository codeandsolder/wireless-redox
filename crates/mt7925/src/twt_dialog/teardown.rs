// SPDX-License-Identifier: GPL-2.0-only
//! Individual peer-originated teardown through original associated ingress.
//!
//! The action identifies a wire flow, not a local firmware slot. Closing
//! stops service but cannot free the original table/packet/command owners.

use core::num::NonZeroU64;
use wireless_mac80211::{
    pmf,
    telemetry::Stamp,
    twt::{self, Action, Authority, Completion, Key, PacketEvent, PacketStage, Slot, wire},
};

use crate::station::Registry;

use super::{Associated, Binding, Error};

/// Exact admitted peer teardown and newly closed local owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observed {
    /// Flow and original association incarnations.
    pub key: Key,
    /// Number of retained owners newly closed by this observation.
    pub closed: usize,
}

/// Consume a peer's original admitted individual teardown.
///
/// The caller constructs the association from the actual ingress route and current
/// station/producer, and serializes flow reuse with that ingress. A wire
/// flow carries no local generation; queued frames from a retired
/// incarnation must be joined before reusing its identifier.
///
/// No MCU record is issued here. An active/paused agreement can proceed
/// through its existing termination action; an unresolved action must
/// retain ownership until its actual completion or qualified fence.
/// Multiple local owners of a conflicting observed flow all close.
/// # Errors
/// Stale association or malformed/unsupported/foreign action.
pub fn receive<S: AsRef<[Slot]> + AsMut<[Slot]>>(
    associated: &Associated,
    authority: &mut Authority<S>,
    registry: &Registry,
    frame: &pmf::Admitted<'_>,
) -> Result<Observed, Error> {
    associated.validate(registry)?;
    associated.check_action_rx(frame)?;
    let flow = wire::parse_teardown(frame.body).map_err(Error::Negotiation)?;
    let key = twt::Key::new(associated.scope(), flow).map_err(Error::Negotiation)?;
    let closed = authority.close_flow(key);
    Ok(Observed { key, closed })
}

/// Original local individual teardown.
///
/// It shares the pending agreement ticket with later firmware cleanup;
/// its packet stage lives only in the shared authority. No second
/// management TX slot is allocated here.
#[derive(Debug)]
pub struct Local {
    associated: Associated,
    binding: Binding,
    ticket: twt::Ticket,
    key: Key,
    body: [u8; 3],
}

impl Local {
    /// Reserve the original shared termination's one host packet.
    /// # Errors
    /// Wrong association, stale/uncertain action or duplicate reservation.
    pub fn new<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        associated: &Associated,
        binding: Binding,
        authority: &mut Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
    ) -> Result<Self, Error> {
        associated.validate(registry)?;
        let view = binding.current(authority, registry, ticket, true)?;
        if view.key.scope() != associated.scope()
            || binding.peer != associated.route().source().link().station
            || binding.interface != associated.route().source().interface()
            || !view
                .pending
                .is_some_and(|pending| pending.action == Action::Terminate)
        {
            return Err(Error::Stale);
        }
        let body = wire::teardown(view.key.flow()).map_err(Error::Negotiation)?;
        authority
            .management_packet(ticket, PacketEvent::Reserve)
            .map_err(Error::Negotiation)?;
        Ok(Self {
            associated: *associated,
            binding,
            ticket,
            key: view.key,
            body,
        })
    }

    /// The original shared termination receipt.
    #[must_use = "retain the original termination identity"]
    pub const fn ticket(&self) -> twt::Ticket {
        self.ticket
    }

    /// Original native action route.
    #[must_use = "publish only through the original station owner"]
    pub const fn route(&self) -> crate::management_rx::Binding {
        self.associated.route()
    }

    /// Exact individual teardown body.
    #[must_use = "retain the original on-air flow"]
    pub const fn body(&self) -> [u8; 3] {
        self.body
    }

    /// Encode the actual link-local action, not a peer-wide teardown.
    /// # Errors
    /// Wrong frame storage extent.
    pub fn write_frame(&self, output: &mut [u8]) -> Result<(), Error> {
        self.associated.write_action(&self.body, output)
    }

    /// Join the native management slot's original reservation. The actual
    /// slot supplies the serial after validating the exact action and route.
    /// # Errors
    /// Stale, uncertain, or already bound action.
    pub fn bind_packet<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<S>,
        serial: NonZeroU64,
    ) -> Result<(), Error> {
        authority
            .management_packet(self.ticket, PacketEvent::Bind(serial))
            .map_err(Error::Negotiation)
    }

    /// Join terminal return of the original definitively private native
    /// slot. This does not cancel the original logical action; the caller
    /// may retry with a new slot or explicitly cancel.
    /// # Errors
    /// Foreign or possibly visible native slot.
    pub fn discard_packet<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<S>,
        serial: NonZeroU64,
    ) -> Result<(), Error> {
        authority
            .management_packet(self.ticket, PacketEvent::Discard(serial))
            .map_err(Error::Negotiation)
    }

    /// Arm under the original management physical publication gate.
    /// Revalidate the exact shared termination and current native link.
    /// # Errors
    /// Foreign frame, replaced association or stale/expired action.
    pub fn arm<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        current: &Associated,
        authority: &mut Authority<S>,
        registry: &Registry,
        now: Stamp,
        serial: NonZeroU64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if current != &self.associated {
            return Err(Error::Stale);
        }
        current.validate(registry)?;
        current.check_action_tx(bytes, &self.body)?;
        authority.expire(now).map_err(Error::Negotiation)?;
        let view = self
            .binding
            .current(authority, registry, self.ticket, true)?;
        if view.key != self.key {
            return Err(Error::Stale);
        }
        authority
            .management_packet(self.ticket, PacketEvent::Arm(serial))
            .map_err(Error::Negotiation)
    }

    /// Undo only a definitively never-visible original physical arm.
    /// # Errors
    /// Wrong or superseded original packet.
    pub fn rollback<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<S>,
        serial: NonZeroU64,
    ) -> Result<(), Error> {
        authority
            .management_packet(self.ticket, PacketEvent::Rollback(serial))
            .map_err(Error::Negotiation)
    }

    /// Cancel only the original definitely private packet after joining its
    /// native slot. A visible or retired action cannot restore service.
    /// # Errors
    /// Wrong or possibly visible original packet.
    pub fn cancel<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<S>,
    ) -> Result<(), Error> {
        if !authority
            .view(self.ticket.id())
            .and_then(|view| view.pending)
            .is_some_and(|pending| {
                pending.ticket == self.ticket && pending.packet == Some(PacketStage::Reserved)
            })
        {
            return Err(Error::Action);
        }
        authority
            .complete(self.ticket, Completion::NoEffect)
            .map_err(Error::Negotiation)
    }

    /// Join the original possibly visible packet after terminal physical
    /// retirement, irrespective of ACK success. The caller retains actual
    /// delivery evidence separately. This does not claim peer acceptance
    /// or firmware cleanup. It permits the subsequent table delete for
    /// the original active agreement; a confirmed paused agreement need
    /// not delete a second table entry.
    /// # Errors
    /// Foreign/duplicate retirement or unarmed original packet.
    pub fn retired<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<S>,
        serial: NonZeroU64,
    ) -> Result<(), Error> {
        authority
            .management_packet(self.ticket, PacketEvent::Retired(serial))
            .map_err(Error::Negotiation)
    }
}
