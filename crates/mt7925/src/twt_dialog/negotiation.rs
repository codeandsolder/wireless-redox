// SPDX-License-Identifier: GPL-2.0-only
//! Original pending TWT setup and its on-air dialogue.
//!
//! The agreement authority is still the only agreement/table owner. The
//! native associated management slot owns actual TX, PID and DMA retirement.
//! This receipt only joins the request body and admitted response to the
//! original pending agreement. It cannot authorize RF or complete firmware
//! installation.

use wireless_ieee80211::{
    element::{ElementId, Elements},
    frame::Frame,
    management::Header,
};
use wireless_mac80211::{
    mlme, pmf,
    telemetry::Stamp,
    twt::{
        self, Action, Agreement, Announcement, Authority, Completion, Flow, Owner, Recurrence,
        Slot, wire,
    },
};

use crate::{management_rx, station::Registry};

use super::{Associated, Binding, Error, Prepared};

/// Requester setup command, independent of the shared proposed schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Ask for an agreement.
    Request,
    /// Suggest the proposed parameters.
    Suggest,
    /// Demand the proposed schedule and service parameters.
    Demand,
}

impl Mode {
    const fn bits(self) -> u16 {
        match self {
            Self::Request => 0,
            Self::Suggest => 1,
            Self::Demand => 2,
        }
    }
}

fn request(proposal: Agreement, flow: Flow, mode: Mode) -> Result<wire::Individual, Error> {
    let Flow::Individual(flow) = flow else {
        return Err(Error::Unsupported);
    };
    if proposal.owner != Owner::Firmware || proposal.schedule.recurrence() != Recurrence::Implicit {
        return Err(Error::Unsupported);
    }
    let duration = proposal.schedule.duration_us().get();
    // The firmware's installation record has one byte in units of 256 us.
    // Do not propose a geometry that the same device cannot install.
    let count = u8::try_from(duration / 256).map_err(|_| Error::Unsupported)?;
    if count == 0 || !duration.is_multiple_of(256) {
        return Err(Error::Unsupported);
    }
    let interval = proposal.schedule.interval_us().get();
    let (mantissa, exponent) = (0_u8..=31)
        .find_map(|exponent| {
            let unit = 1_u64 << exponent;
            if !interval.is_multiple_of(unit) {
                return None;
            }
            u16::try_from(interval / unit)
                .ok()
                .filter(|value| *value != 0)
                .map(|value| (value, exponent))
        })
        .ok_or(Error::Unsupported)?;
    let bits = 1
        | (mode.bits() << 1)
        | (u16::from(proposal.triggered) << 4)
        | (1 << 5)
        | (u16::from(proposal.announcement == Announcement::Unannounced) << 6)
        | (u16::from(flow) << 7)
        | (u16::from(exponent) << 10)
        | (u16::from(proposal.protected) << 15);
    wire::Individual::new(
        0x10, // TWT Information actions are not currently qualified.
        wire::RequestType::from_raw(bits),
        proposal.schedule.start().ticks,
        count,
        mantissa,
        0,
    )
    .map_err(Error::Negotiation)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Private,
    Visible,
    Answered(wire::Setup),
}

/// Result of the actual admitted peer response. Neither an accepted response
/// nor a successful MCU submission proves firmware installation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    /// Original candidate bound to the exact agreement/firmware slot.
    Install(Prepared),
    /// The peer declined this proposal. Its nonacceptance parameters are
    /// retained for policy to choose a new proposal, if appropriate.
    Declined(wire::Setup),
}

/// One original pending setup dialog, not a second agreement owner.
///
/// Keep exactly one receipt per pending authority ticket in the existing
/// station control owner; the shared authority allocates the token and
/// prevents duplicate receipts and concurrent token reuse. A wire token
/// wraps and is not a host lifetime identifier. Deferred ingress must first rejoin the original
/// producer, live link and shared station (and the original PMF gate).
/// No management TX or replay ownership is created here.
#[derive(Debug)]
pub struct Dialog {
    associated: Associated,
    binding: Binding,
    ticket: twt::Ticket,
    request: wire::Setup,
    mode: Mode,
    phase: Phase,
}

impl Dialog {
    /// Prepare a request from the original pending shared proposal.
    /// Reserve the original pending dialogue token; no physical publication
    /// or installed agreement state transition occurs.
    /// # Errors
    /// Stale or incompatible agreement/source or inexact wire geometry.
    pub fn new<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        associated: &Associated,
        binding: Binding,
        authority: &mut Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
        mode: Mode,
    ) -> Result<Self, Error> {
        associated.bss().validate(registry)?;
        let view = binding.current(authority, registry, ticket, false)?;
        if binding.scope != associated.scope()
            || binding.peer != associated.route().source().link().station
            || binding.interface != associated.route().source().interface()
            || view.state != twt::State::Negotiating
            || !view.pending.is_some_and(|pending| {
                pending.peer_flow.is_none() && matches!(pending.action, Action::Setup(_))
            })
        {
            return Err(Error::Stale);
        }
        let individual = request(view.agreement, view.key.flow(), mode)?;
        let token = authority.setup_dialog(ticket).map_err(Error::Negotiation)?;
        let request = wire::Setup {
            token: token.get(),
            individual,
        };
        Ok(Self {
            associated: *associated,
            binding,
            ticket,
            request,
            mode,
            phase: Phase::Private,
        })
    }

    /// The exact original agreement action (not the recyclable wire token).
    #[must_use = "retain the original pending operation"]
    pub const fn ticket(&self) -> twt::Ticket {
        self.ticket
    }

    /// Actual original management route for the native physical slot.
    #[must_use = "route egress through the original station owner"]
    pub const fn route(&self) -> management_rx::Binding {
        self.associated.route()
    }

    /// Exact clear S1G request body, independent of frame allocation.
    #[must_use = "publish only the original admitted request"]
    pub fn body(&self) -> [u8; wire::SETUP_LEN] {
        self.request.encode()
    }

    /// Token chosen by the original station dialog owner.
    #[must_use = "match the peer response to the original request"]
    pub const fn token(&self) -> u8 {
        self.request.token
    }

    /// Last admitted exact response, including unsupported acceptances
    /// which may require peer/firmware reconciliation.
    #[must_use = "retain actual accepted flow for recovery"]
    pub const fn answer(&self) -> Option<wire::Setup> {
        match self.phase {
            Phase::Answered(answer) => Some(answer),
            _ => None,
        }
    }

    /// Encode a clear S1G action on the original link addresses. Service
    /// period protection is a TWT request bit, not an encrypted action.
    /// Sequence/physical packet ownership remains with the native TX path.
    /// # Errors
    /// Wrong storage extent.
    pub fn write_frame(&self, output: &mut [u8]) -> Result<(), Error> {
        if output.len() != 24 + wire::SETUP_LEN {
            return Err(Error::Wire);
        }
        let link = self.route().source().link();
        mlme::wire::write_header(output, 13, link.addresses.local, link.addresses.peer)
            .map_err(|_| Error::Wire)?;
        output[24..].copy_from_slice(&self.body());
        Ok(())
    }

    /// Revalidate the original route, action and exact staged frame under
    /// the native management publication gate, before the hardware doorbell.
    /// This is not TX status or peer acceptance. On a definite private
    /// rollback the same original gate must invoke rollback; a possibly
    /// published packet stays visible even when the ACK is lost.
    /// # Errors
    /// Foreign frame, replaced association, stale/expired action or duplicate arm.
    pub fn arm<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        current: &Associated,
        authority: &mut Authority<S>,
        registry: &Registry,
        now: Stamp,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if self.phase != Phase::Private || current != &self.associated {
            return Err(Error::Stale);
        }
        let frame = Frame::parse(bytes).map_err(|_| Error::Wire)?;
        let header = Header::parse(frame).map_err(|_| Error::Wire)?;
        let link = self.route().source().link();
        if header.control.subtype() != 13
            || header.control.protected()
            || header.control.order()
            || header.addresses.receiver != link.addresses.peer
            || header.addresses.transmitter != link.addresses.local
            || header.addresses.bssid != Some(link.addresses.bssid)
            || frame.body() != self.body()
        {
            return Err(Error::Wire);
        }
        authority.expire(now).map_err(Error::Negotiation)?;
        let view = self
            .binding
            .current(authority, registry, self.ticket, false)?;
        if !view
            .pending
            .is_some_and(|pending| self.matches_dialog(pending))
        {
            return Err(Error::Stale);
        }
        self.phase = Phase::Visible;
        Ok(())
    }

    /// Roll back only a definitively never-visible original physical arm.
    /// # Errors
    /// No armed request or a response has already joined it.
    pub fn rollback(&mut self) -> Result<(), Error> {
        if self.phase != Phase::Visible {
            return Err(Error::Action);
        }
        self.phase = Phase::Private;
        Ok(())
    }

    /// Complete a definitely private, retired request without peer effect.
    /// The caller has joined the original physical slot before canceling.
    /// # Errors
    /// A possibly published request or foreign authority ticket.
    pub fn cancel<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<S>,
    ) -> Result<(), Error> {
        if self.phase != Phase::Private {
            return Err(Error::Action);
        }
        if !authority
            .view(self.ticket.id())
            .and_then(|view| view.pending)
            .is_some_and(|pending| self.matches_dialog(pending))
        {
            return Err(Error::Stale);
        }
        authority
            .complete(self.ticket, Completion::NoEffect)
            .map_err(Error::Negotiation)
    }

    fn matches_dialog(&self, pending: twt::Pending) -> bool {
        pending.ticket == self.ticket
            && pending.peer_flow.is_none()
            && matches!(pending.action, Action::Setup(_))
            && pending
                .dialog_token
                .is_some_and(|token| token.get() == self.token())
    }

    fn parse_reply(&self, frame: &pmf::Admitted<'_>) -> Result<wire::Setup, Error> {
        let header = Header::parse(Frame::parse(frame.wire_header).map_err(|_| Error::Wire)?)
            .map_err(|_| Error::Wire)?;
        let link = self.route().source().link();
        // S1G is a non-robust action category in the original shared PMF
        // policy. The original ingress must not reinterpret a protected
        // bit as proof or accept a foreign unicast source.
        if header != frame.header
            || header.control.subtype() != 13
            || header.control.protected()
            || frame.proof.is_some()
            || header.addresses.receiver != link.addresses.local
            || header.addresses.transmitter != link.addresses.peer
            || header.addresses.bssid != Some(link.addresses.bssid)
        {
            return Err(Error::Wire);
        }
        let (reply, rest) = wire::Setup::parse(frame.body).map_err(Error::Negotiation)?;
        for element in Elements::new(rest) {
            if element.map_err(|_| Error::Wire)?.id == ElementId::Standard(wire::ELEMENT) {
                return Err(Error::Unsupported);
            }
        }
        if reply.token != self.token()
            || reply.individual.request.request()
            || matches!(
                reply.individual.request.command(),
                wire::Command::Request | wire::Command::Suggest | wire::Command::Demand
            )
        {
            return Err(Error::Action);
        }
        Ok(reply)
    }

    /// Join one actually admitted peer response to the original visible
    /// request. The caller uses the existing ingress/producer gates and
    /// serializes this receipt with the exact shared agreement authority.
    /// Foreign, malformed or duplicate traffic does not change the dialogue.
    /// An actual acceptance that cannot be installed retains unknown
    /// ownership and its raw response for recovery; no synthetic rejection.
    /// # Errors
    /// Replaced source, bad dialogue/frame, expired or unrepresentable
    /// acceptance, or conflicting shared agreement.
    pub fn receive<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        current: &Associated,
        authority: &mut Authority<S>,
        registry: &Registry,
        now: Stamp,
        frame: &pmf::Admitted<'_>,
    ) -> Result<Reply, Error> {
        if self.phase != Phase::Visible || current != &self.associated {
            return Err(Error::Stale);
        }
        current.bss().validate(registry)?;
        current
            .route()
            .source()
            .check(registry, current.route().source().link())
            .map_err(|_| Error::Stale)?;
        let response = self.parse_reply(frame)?;
        let view = authority.view(self.ticket.id()).ok_or(Error::Stale)?;
        if view.key.scope() != self.associated.scope()
            || view.state != twt::State::Negotiating
            || !view
                .pending
                .is_some_and(|pending| self.matches_dialog(pending))
        {
            return Err(Error::Stale);
        }
        authority.expire(now).map_err(Error::Negotiation)?;
        // Nonacceptance has no local firmware effect: no install has been
        // prepared or submitted by this dialogue. A new counterproposal
        // is a new pending action, not an implicit accepted schedule.
        self.phase = Phase::Answered(response);
        if response.individual.request.command() != wire::Command::Accept {
            authority
                .complete(self.ticket, Completion::NoEffect)
                .map_err(Error::Negotiation)?;
            return Ok(Reply::Declined(response));
        }
        let prepared = authority
            .observe_setup_flow(self.ticket, response.individual.request.flow())
            .map_err(Error::Negotiation)
            .and_then(|()| {
                self.binding
                    .prepare_setup(authority, registry, self.ticket, response)
            })
            .and_then(|prepared| {
                if self.mode == Mode::Demand
                    && !matches!(
                        prepared.candidate(),
                        Some(twt::Applied::Setup { agreement, .. }) if agreement == view.agreement
                    )
                {
                    return Err(Error::Action);
                }
                Ok(prepared)
            });
        match prepared {
            Ok(prepared) => Ok(Reply::Install(prepared)),
            Err(error) => {
                authority
                    .complete(self.ticket, Completion::Unknown)
                    .map_err(Error::Negotiation)?;
                Err(error)
            }
        }
    }
}
