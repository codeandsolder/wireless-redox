// SPDX-License-Identifier: GPL-2.0-only
//! MT7925 individual TWT agreement update (unified command 0x14).
//!
//! Wire layout recovered from the actual MT7925 Windows driver. The existing
//! shared TWT authority owns negotiation and completion; a prepared command
//! does not establish an installed agreement.

mod association;
pub mod clock;
pub mod diagnostic;
pub mod management;
pub mod negotiation;
pub mod owner;
pub mod teardown;

pub use association::Associated;

use core::num::NonZeroU64;
use wireless_mac80211::{
    clock_correlation::{self, Class, Domain},
    telemetry::{Clock, Scope, Stamp},
    twt::{
        self, Action, Agreement, Announcement, Applied, Authority, Completion, Flow, Owner,
        Recurrence, Slot, wire,
    },
};

use crate::{
    control::{BssState, Connection},
    mcu::{Command, Operation, Response},
    session::Reply,
    station::{self, Kind, Phase, Registry},
    status::Station,
    transport::{self, Doorbell, GuardedLink, Publication, SessionTransport},
};

/// Unified command carrying the agreement update TLV.
pub const COMMAND: Command = Command::Unified {
    id: 0x14,
    operation: Operation::Set,
};
/// MAC-info query recovered from the actual Windows TWT planner.
pub const TSF_COMMAND: Command = Command::Unified {
    id: 0x1a,
    operation: Operation::Query,
};
/// MAC-info event identifier from the corroborating unified protocol schema.
/// The target firmware's actual reply routing still requires qualification.
pub const TSF_EVENT: u8 = 0x1a;

/// Four-byte BSS prefix plus the 32-byte agreement TLV.
pub const BYTES: usize = 36;
/// Eight scheduler rows in the qualified August Wyse firmware.
/// The Windows planner allocates sixteen host slots; the firmware ingress
/// and add/delete handlers reject table indices above seven.
pub const TABLE_COUNT: u8 = 8;

/// Invalid wire structure, stale identity or unsupported negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wrong command length, TLV or inconsistent BSS prefix.
    Wire,
    /// Invalid physical selector.
    Target,
    /// Unknown or unrepresentable firmware operation or schedule.
    Unsupported,
    /// The original shared authority rejected the negotiation.
    Negotiation(twt::Error),
    /// Lost peer, association, configuration or agreement incarnation.
    Stale,
    /// Wrong or unresolved shared action or dialog.
    Action,
    /// A different retained agreement already owns the accepted flow.
    Conflict,
}

/// Recovered agreement control codes. Other raw values are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Install or reinstall a table entry.
    Add,
    /// Delete one table entry.
    Delete,
    /// Separate peer teardown, with device-wide power-state side effects.
    PeerTeardown,
    /// Global firmware scheduler reset, not a per-peer operation.
    GlobalReset,
    /// Suspend handler that can drain the entire selected radio timer heap.
    RadioSuspend,
    /// Resume handler that can drain the entire selected radio timer heap.
    RadioResume,
    /// Not independently qualified on this target.
    Other(u8),
}

/// Original complete payload, including unknown and reserved bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record([u8; BYTES]);

impl Record {
    /// Decode the exact original fixed command record without interpreting
    /// unknown control codes or reserved fields as supported operations.
    /// # Errors
    /// Incorrect length, tag, TLV length or duplicated BSS selector.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; BYTES] = bytes.try_into().map_err(|_| Error::Wire)?;
        if bytes[4..8] != [0, 0, 32, 0] || bytes[0] != bytes[15] {
            return Err(Error::Wire);
        }
        Ok(Self(bytes))
    }

    /// Original bytes, suitable for diagnostics or the existing MCU transport.
    #[must_use = "preserve the actual firmware wire record"]
    pub const fn bytes(&self) -> &[u8; BYTES] {
        &self.0
    }

    /// Original control code, without inferring support from the encoding.
    #[must_use = "interpret only qualified control operations"]
    pub const fn control(self) -> Control {
        match self.0[9] {
            0 => Control::Add,
            2 => Control::Delete,
            3 => Control::PeerTeardown,
            4 => Control::GlobalReset,
            5 => Control::RadioSuspend,
            6 => Control::RadioResume,
            other => Control::Other(other),
        }
    }

    /// Original 64-bit target TSF.
    #[must_use = "retain both halves of the firmware TSF"]
    pub const fn target_tsf(self) -> u64 {
        let b = self.0;
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]])
    }

    /// Original peer/group selector; its interpretation depends on the operation.
    #[must_use = "do not infer a live station from a recycled wire index"]
    pub const fn peer_selector(self) -> u16 {
        u16::from_le_bytes([self.0[12], self.0[13]])
    }

    fn base(target: Target, control: u8) -> Self {
        let mut bytes = [0; BYTES];
        bytes[0] = target.bss;
        bytes[6] = 32;
        bytes[8..12].copy_from_slice(&[target.table, control, target.own_mac, target.flow]);
        bytes[12..14].copy_from_slice(&target.wcid.to_le_bytes());
        bytes[15] = target.bss;
        Self(bytes)
    }

    fn add(target: Target, accepted: Accepted) -> Self {
        let mut record = Self::base(target, 0);
        record.0[14] = accepted.duration;
        record.0[16..24].copy_from_slice(&accepted.agreement.schedule.start().ticks.to_le_bytes());
        record.0[24..26].copy_from_slice(&accepted.mantissa.to_le_bytes());
        record.0[26] = accepted.exponent;
        record.0[28] = accepted.bitmap;
        record
    }

    fn delete(target: Target) -> Self {
        Self::base(target, 2)
    }

    fn retime(mut self, start: Stamp) -> Self {
        self.0[16..24].copy_from_slice(&start.ticks.to_le_bytes());
        self
    }
}

/// Exact firmware selectors of an individual table entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    table: u8,
    bss: u8,
    own_mac: u8,
    flow: u8,
    wcid: u16,
}

impl Target {
    /// Check the recovered firmware table geometry and native station selector bounds.
    /// # Errors
    /// Out-of-range table, BSS, own-MAC, flow or peer selector.
    pub const fn new(table: u8, bss: u8, own_mac: u8, flow: u8, wcid: u16) -> Result<Self, Error> {
        if table >= TABLE_COUNT
            || bss >= station::BSS_COUNT
            || own_mac >= 32
            || flow >= 8
            || wcid == station::GLOBAL
            || wcid >= station::PEER_END
        {
            return Err(Error::Target);
        }
        Ok(Self {
            table,
            bss,
            own_mac,
            flow,
            wcid,
        })
    }

    /// Encode a checked individual implicit acceptance into the recovered add layout.
    /// This is a codec, not permission to publish a command.
    /// # Errors
    /// Nonacceptance, foreign flow, or unrepresentable duration or schedule.
    pub fn encode_add(self, individual: wire::Individual, clock: Clock) -> Result<Record, Error> {
        let accepted = Accepted::new(individual, clock)?;
        if individual.request.flow() != Flow::Individual(self.flow) {
            return Err(Error::Target);
        }
        Ok(Record::add(self, accepted))
    }

    /// Encode one table-entry deletion, not a complete peer teardown receipt.
    #[must_use = "deletion is only one part of the actual lifecycle"]
    pub fn encode_delete(self) -> Record {
        Record::delete(self)
    }
}

/// Original BSS and individual peer selectors for a peer-control record.
///
/// This command does not identify a flow/table entry. It can change
/// device-wide power-state flags and is a codec only; the device owner
/// must qualify the affected agreement set and recovery semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerTarget {
    bss: u8,
    wcid: u16,
}

impl PeerTarget {
    /// Check individual BSS and peer selectors.
    /// # Errors
    /// Invalid BSS or individual peer selector.
    pub const fn new(bss: u8, wcid: u16) -> Result<Self, Error> {
        if bss >= station::BSS_COUNT || wcid == station::GLOBAL || wcid >= station::PEER_END {
            return Err(Error::Target);
        }
        Ok(Self { bss, wcid })
    }

    /// Encode the separate observed peer teardown record (control 3).
    #[must_use = "qualify the affected agreement scope before publication"]
    pub fn encode_teardown(self) -> Record {
        Record::base(
            Target {
                table: 0,
                bss: self.bss,
                own_mac: 0,
                flow: 0,
                wcid: self.wcid,
            },
            3,
        )
    }
}

#[derive(Clone, Copy)]
struct Accepted {
    agreement: Agreement,
    duration: u8,
    mantissa: u16,
    exponent: u8,
    bitmap: u8,
}

impl Accepted {
    fn new(individual: wire::Individual, clock: Clock) -> Result<Self, Error> {
        let agreement = individual
            .accepted(clock, Owner::Firmware)
            .map_err(Error::Negotiation)?;
        if agreement.schedule.recurrence() != Recurrence::Implicit {
            return Err(Error::Unsupported);
        }
        // The observed firmware add payload has no duration-unit field.
        // Convert exactly to its 256-us unit, never truncate or saturate.
        let duration = u8::try_from(agreement.schedule.duration_us().get() / 256)
            .map_err(|_| Error::Unsupported)?;
        let bitmap = u8::from(agreement.triggered)
            | (u8::from(agreement.announcement == Announcement::Announced) << 1)
            | (u8::from(agreement.protected) << 2);
        Ok(Self {
            agreement,
            duration,
            mantissa: individual.mantissa,
            exponent: individual.request.exponent(),
            bitmap,
        })
    }
}

/// Original ownership binding, not a second agreement or table allocator.
///
/// One authority owns the device's firmware table; its retained storage
/// index is the table entry. The integration owner supplies the exact scope
/// mapping and qualifies deletion/recovery before releasing the slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    id: twt::Id,
    scope: Scope,
    peer: Station,
    interface: Station,
    peer_activation: NonZeroU64,
    interface_activation: NonZeroU64,
    bss_revision: station::Ticket,
    target: Target,
}

impl Binding {
    /// Bind an original shared agreement to an existing station and its
    /// acknowledged connected infrastructure-client BSS. The caller uses one
    /// authority for the device table (at most `TABLE_COUNT` entries) and owns
    /// the exact device/radio/link mapping.
    /// # Errors
    /// Missing, stale, unsupported or mismatched ownership/configuration.
    pub fn new<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        authority: &Authority<S>,
        id: twt::Id,
        registry: &Registry,
        peer: Station,
        scope: Scope,
    ) -> Result<Self, Error> {
        let table = u8::try_from(id.storage_index()).map_err(|_| Error::Target)?;
        let view = authority.view(id).ok_or(Error::Stale)?;
        if view.key.scope() != scope
            || scope.interface.is_none()
            || scope.link.is_none()
            || view.agreement.owner != Owner::Firmware
            || view.closing
            || view.clock_lost
        {
            return Err(Error::Stale);
        }
        let Flow::Individual(flow) = view.key.flow() else {
            return Err(Error::Unsupported);
        };
        let peer_record = registry.record(peer).map_err(|_| Error::Stale)?;
        let Kind::Peer {
            interface,
            peer: peer_id,
            lifetime,
            ..
        } = peer_record.kind
        else {
            return Err(Error::Target);
        };
        if scope.peer != Some(peer_id)
            || scope.link != Some(lifetime)
            || peer_record.phase != Phase::Active
        {
            return Err(Error::Stale);
        }
        let (parent, bss) = registry.interface(peer).map_err(|_| Error::Stale)?;
        let parent_record = registry.record(parent).map_err(|_| Error::Stale)?;
        let profile = parent_record.bss_profile().ok_or(Error::Stale)?;
        let tx = registry
            .tx_bss(parent)
            .map_err(|_| Error::Stale)?
            .ok_or(Error::Stale)?;
        if parent != interface
            || parent_record.phase != Phase::Active
            || profile.connection != Connection::InfrastructureStation
            || profile.state != BssState::Connected
        {
            return Err(Error::Stale);
        }
        Ok(Self {
            id,
            scope,
            peer,
            interface,
            peer_activation: peer_record.activation().ok_or(Error::Stale)?,
            interface_activation: parent_record.activation().ok_or(Error::Stale)?,
            bss_revision: tx.revision(),
            target: Target::new(table, bss, tx.selectors.own_mac, flow, peer.wlan)?,
        })
    }

    fn current<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
        allow_closing: bool,
    ) -> Result<twt::View, Error> {
        let view = self.matching(authority, registry, ticket, allow_closing)?;
        if view
            .pending
            .is_some_and(|pending| pending.uncertain || pending.command.is_some())
        {
            return Err(Error::Action);
        }
        Ok(view)
    }

    fn matching<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
        allow_closing: bool,
    ) -> Result<twt::View, Error> {
        let view = authority.view(self.id).ok_or(Error::Stale)?;
        let pending = view.pending.ok_or(Error::Action)?;
        if view.key.scope() != self.scope
            || pending.ticket != ticket
            || (!allow_closing && (view.closing || view.clock_lost))
        {
            return Err(Error::Action);
        }
        let peer = registry.record(self.peer).map_err(|_| Error::Stale)?;
        let parent = registry.record(self.interface).map_err(|_| Error::Stale)?;
        let allowed = |phase| phase == Phase::Active || (allow_closing && phase == Phase::Closing);
        let tx = registry
            .tx_bss(self.interface)
            .map_err(|_| Error::Stale)?
            .ok_or(Error::Stale)?;
        if !allowed(peer.phase)
            || !allowed(parent.phase)
            || peer.activation() != Some(self.peer_activation)
            || parent.activation() != Some(self.interface_activation)
            || tx.revision() != self.bss_revision
        {
            return Err(Error::Stale);
        }
        Ok(view)
    }

    /// Prepare an add from an actual peer acceptance matched to the outstanding
    /// setup dialog. Only the original negotiation receipt may call this.
    /// The accepted flow is reserved atomically; it remains Negotiating until
    /// independently qualified installation.
    /// # Errors
    /// Stale ownership, wrong pending ticket, unsupported negotiation,
    /// or a conflicting accepted flow.
    fn prepare_setup<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &mut Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
        response: wire::Setup,
    ) -> Result<Prepared, Error> {
        let view = self.matching(authority, registry, ticket, false)?;
        if view.state != twt::State::Negotiating
            || !matches!(view.pending.map(|p| p.action), Some(Action::Setup(_)))
        {
            return Err(Error::Action);
        }
        let accepted = Accepted::new(response.individual, view.agreement.schedule.start().clock)?;
        let flow = response.individual.request.flow();
        let Flow::Individual(number) = flow else {
            return Err(Error::Unsupported);
        };
        let candidate = Applied::Setup {
            flow,
            agreement: accepted.agreement,
        };
        authority
            .accept_setup(ticket, flow, accepted.agreement)
            .map_err(|error| {
                if error == twt::Error::Busy {
                    Error::Conflict
                } else {
                    Error::Negotiation(error)
                }
            })?;
        // A valid but late peer acceptance still owns its assigned flow.
        // Do not publish an expired/uncertain installation.
        if view.pending.is_some_and(|pending| pending.uncertain) {
            return Err(Error::Action);
        }
        let target = Target {
            flow: number,
            ..self.target
        };
        Ok(Prepared {
            binding: self,
            ticket,
            record: Record::add(target, accepted),
            candidate: Some(candidate),
        })
    }

    /// Reinstall a paused agreement at the independently confirmed target
    /// of its resume dialog, retaining the original accepted wire encoding.
    ///
    /// The original setup preparation is not evidence that setup happened.
    /// Its parameters must match the confirmed shared agreement, which
    /// supplies the authoritative state and current TSF epoch. The actual
    /// resume result remains pending until installation is confirmed.
    /// # Errors
    /// Wrong original agreement, stale ownership, mismatched schedule or
    /// action, or a foreign target clock.
    pub fn prepare_resume<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
        original_setup: &Prepared,
        confirmed_target: Stamp,
    ) -> Result<Prepared, Error> {
        let view = self.current(authority, registry, ticket, false)?;
        if view.state != twt::State::Paused
            || !matches!(view.pending.map(|p| p.action), Some(Action::Resume(_)))
        {
            return Err(Error::Action);
        }
        let Some(Applied::Setup { flow, agreement }) = original_setup.candidate else {
            return Err(Error::Action);
        };
        if original_setup.binding != self || flow != view.key.flow() {
            return Err(Error::Stale);
        }
        let normalized = Agreement {
            schedule: agreement
                .schedule
                .retime(view.agreement.schedule.start())
                .map_err(Error::Negotiation)?,
            ..agreement
        };
        if normalized != view.agreement {
            return Err(Error::Stale);
        }
        let candidate = Applied::Resumed(confirmed_target);
        authority
            .validate_application(ticket, candidate)
            .map_err(Error::Negotiation)?;
        Ok(Prepared {
            binding: self,
            ticket,
            record: original_setup.record.retime(confirmed_target),
            candidate: Some(candidate),
        })
    }

    /// Prepare the observed delete-table portion of a suspend or teardown.
    /// Peer teardown is a separate command; its scope and sibling agreement
    /// interactions must be qualified before definitive completion.
    /// # Errors
    /// Wrong or uncertain action or stale ownership.
    pub fn prepare_delete<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
    ) -> Result<Prepared, Error> {
        let view = self.current(authority, registry, ticket, true)?;
        if !delete_ready(&view) {
            return Err(Error::Action);
        }
        let Flow::Individual(flow) = view.key.flow() else {
            return Err(Error::Unsupported);
        };
        Ok(Prepared {
            binding: self,
            ticket,
            record: Record::delete(Target {
                flow,
                ..self.target
            }),
            candidate: None,
        })
    }
}

// A host-originated teardown must join the original management packet
// before deleting its firmware table. Peer-originated termination and
// firmware-only cleanup need no host packet reservation.
fn delete_ready(view: &twt::View) -> bool {
    view.state == twt::State::Active
        && view.pending.is_some_and(|pending| {
            matches!(pending.action, Action::Pause | Action::Terminate)
                && pending
                    .packet
                    .is_none_or(|stage| matches!(stage, twt::PacketStage::Retired(_)))
        })
}

/// Failure of the original serialized firmware transaction. A command
/// result status is not a TWT negotiation or service-window receipt.
#[derive(Debug, Eq, PartialEq)]
pub enum ExchangeFailure<E> {
    /// Foreign or unavailable device command session; nothing submitted.
    Admission,
    /// Original DMA/MCU exchange failed.
    Transport(transport::Error<E>),
    /// Firmware returned a nonzero command result.
    Status(u32),
    /// Unexpected response dialect.
    Response,
    /// TSF report did not match the requested wire identity.
    Report(Error),
    /// Original agreement owner could not retain the outcome.
    Authority(twt::Error),
    /// Host sampling clock is invalid. No clock sample was qualified.
    Clock(clock_correlation::Error),
}

impl<E> ExchangeFailure<E> {
    /// Only a proven prepublication failure permits retrying a prepared
    /// command without first resolving the original firmware operation.
    #[must_use = "retain potentially published agreement ownership"]
    pub const fn definitely_unpublished(&self) -> bool {
        matches!(
            self,
            Self::Admission
                | Self::Transport(
                    transport::Error::Publication(Publication::Unpublished(_))
                        | transport::Error::ClockOverflow
                )
        )
    }
}

/// A matching unified result acknowledged a particular prepared command.
///
/// This is deliberately not an Applied value: the firmware table, peer
/// negotiation and exact cleanup scope still require independent evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Acknowledged(Prepared);

impl Acknowledged {
    /// Original request and shared ticket, retained for independent proof.
    #[must_use = "join actual installation or cleanup to this action"]
    pub const fn prepared(self) -> Prepared {
        self.0
    }
}

/// A command bound to the exact original shared action. The transport must
/// serialize publication with its existing owners and recheck the binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    binding: Binding,
    ticket: twt::Ticket,
    record: Record,
    candidate: Option<Applied>,
}

impl Prepared {
    /// Recheck the exact outstanding action and original station/configuration
    /// before publication, including counteroffer admissibility. The caller
    /// holds the existing serialization across this check and submission.
    /// # Errors
    /// Stale or uncertain action, invalidated target or changed flow ownership.
    pub fn validate<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
    ) -> Result<(), Error> {
        let view =
            self.binding
                .current(authority, registry, self.ticket, self.candidate.is_none())?;
        if self.candidate.is_none() && !delete_ready(&view) {
            return Err(Error::Action);
        }
        if let Some(candidate) = self.candidate {
            if matches!(candidate, Applied::Setup { .. })
                && view.pending.is_some_and(|pending| {
                    pending.dialog_token.is_some()
                        && !matches!(pending.packet, Some(twt::PacketStage::Retired(_)))
                })
            {
                return Err(Error::Action);
            }
            authority
                .validate_application(self.ticket, candidate)
                .map_err(Error::Negotiation)?;
        }
        Ok(())
    }

    /// Submit the original record through the existing guarded MCU session.
    ///
    /// The gate only commits under the original authority and native
    /// registry; the join reenters the same owner after the exchange.
    /// Neither callback retains an authority borrow during mapping,
    /// ring-space waits, or unsolicited RX/response dispatch.
    ///
    /// # Errors
    /// Foreign/nonidle session, guarded publication, result or ownership error.
    pub fn exchange<L: GuardedLink>(
        self,
        transport: &mut SessionTransport<'_, L>,
        publish: impl FnOnce(&mut CommandGate<'_, '_>) -> Result<(), L::Error>,
        join: impl FnOnce(CommandJoin) -> Result<(), twt::Error>,
    ) -> Result<Acknowledged, ExchangeFailure<L::Error>> {
        if transport.epoch() != self.binding.peer.epoch || !transport.is_idle() {
            return Err(ExchangeFailure::Admission);
        }
        let mut armed = false;
        let result = match transport.transact_guarded(
            COMMAND,
            Reply::UnifiedResult,
            self.record.bytes(),
            |doorbell| {
                publish(&mut CommandGate {
                    prepared: self,
                    doorbell,
                    armed: &mut armed,
                })
            },
        ) {
            Ok(Response::Status(0)) if armed => Ok(Acknowledged(self)),
            Ok(Response::Status(status)) if status != 0 => Err(ExchangeFailure::Status(status)),
            Ok(_) => Err(ExchangeFailure::Response),
            Err(error) => Err(ExchangeFailure::Transport(error)),
        };
        let unpublished = result
            .as_ref()
            .err()
            .is_some_and(ExchangeFailure::definitely_unpublished);
        if armed || !unpublished {
            join(CommandJoin {
                ticket: self.ticket,
                armed,
                outcome: if unpublished {
                    twt::CommandOutcome::Unpublished
                } else {
                    twt::CommandOutcome::PossiblyVisible
                },
            })
            .map_err(ExchangeFailure::Authority)?;
        }
        result
    }

    /// Original shared action receipt, not a recyclable MCU sequence.
    #[must_use = "correlate actual completion to the original action"]
    pub const fn ticket(self) -> twt::Ticket {
        self.ticket
    }

    /// Prepared command record.
    #[must_use = "send only under the original ownership reservation"]
    pub const fn record(self) -> Record {
        self.record
    }

    /// Parameters expected if installation is independently confirmed.
    /// A successful command enqueue or generic MCU ACK alone is not that evidence.
    #[must_use = "do not treat a candidate as actual completion"]
    pub const fn candidate(self) -> Option<Applied> {
        self.candidate
    }
}

/// One actual staged MCU producer gate, bound to the exact original action.
///
/// The caller joins the existing authority and native registry under their
/// original serialization. Only this gate can expose the descriptor.
#[derive(Debug)]
pub struct CommandGate<'a, 'b> {
    prepared: Prepared,
    doorbell: &'a mut Doorbell<'b>,
    armed: &'a mut bool,
}

impl CommandGate<'_, '_> {
    /// Original action identity for routing the final association gate.
    #[must_use = "route publication through the original association action"]
    pub const fn ticket(&self) -> twt::Ticket {
        self.prepared.ticket
    }

    /// Revalidate the exact action and arm it at the hardware doorbell.
    /// # Errors
    /// Stale, expired, changed, or already armed action.
    pub fn commit<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &mut Authority<S>,
        registry: &Registry,
        now: Stamp,
    ) -> Result<(), Error> {
        if *self.armed {
            return Err(Error::Action);
        }
        self.prepared.validate(authority, registry)?;
        authority
            .arm_command(self.prepared.ticket, now)
            .map_err(Error::Negotiation)?;
        *self.armed = true;
        self.doorbell.commit();
        Ok(())
    }
}

/// Original guarded exchange disposition, returned to the same authority.
///
/// Consume only after the actual command waiter returns. It cannot
/// establish actual firmware installation, deletion or peer acceptance.
#[derive(Debug)]
#[must_use = "join the original command disposition to its authority"]
pub struct CommandJoin {
    ticket: twt::Ticket,
    armed: bool,
    outcome: twt::CommandOutcome,
}

impl CommandJoin {
    /// Exact original action; useful for routing to the original owner.
    #[must_use = "join the original MCU result to its retained action"]
    pub const fn ticket(&self) -> twt::Ticket {
        self.ticket
    }

    /// Apply the original guarded disposition under the shared authority.
    /// # Errors
    /// Foreign ticket or missing original command ownership.
    pub fn apply<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &mut Authority<S>,
    ) -> Result<(), twt::Error> {
        if self.armed {
            authority.join_command(self.ticket, self.outcome)
        } else {
            // The transport can fail ambiguously before invoking the gate
            // (e.g. a previous ring ownership fault). Retain uncertainty;
            // this is not proof that this descriptor was actually exposed.
            authority.complete(self.ticket, Completion::Unknown)
        }
    }
}

/// MAC-info TSF query with the observed automatic band selector.
///
/// The caller owns the exact BSS/hardware-BSSID mapping and MCU transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TsfQuery {
    bss: u8,
    hardware_bssid: u8,
}

impl TsfQuery {
    /// Build a query for the caller's original BSS/hardware-BSSID mapping.
    /// # Errors
    /// Invalid native BSS index.
    pub const fn new(bss: u8, hardware_bssid: u8) -> Result<Self, Error> {
        if bss >= station::BSS_COUNT {
            return Err(Error::Target);
        }
        Ok(Self {
            bss,
            hardware_bssid,
        })
    }

    /// Encode the 12-byte query recovered from the target Windows binary.
    #[must_use = "retain both original BSS selectors"]
    pub const fn bytes(self) -> [u8; 12] {
        [
            0,
            0,
            0,
            0,
            0,
            0,
            8,
            0,
            0xff,
            self.hardware_bssid,
            self.bss,
            0,
        ]
    }

    /// Decode the corroborating MAC-info TSF response layout. The caller
    /// first matches the original MCU transaction and firmware event identity.
    ///
    /// The related unified event schema agrees with the target Windows
    /// planner's two-word TSF consumption. Actual native firmware event
    /// routing and local clock/association correlation remain to be qualified.
    /// No clock incarnation or valid schedule observation is synthesized.
    /// # Errors
    /// Malformed TLV stream, missing/duplicate TSF record or foreign selector.
    pub fn decode_report(self, payload: &[u8]) -> Result<TsfReport, Error> {
        let (_, mut remaining) = payload.split_first_chunk::<4>().ok_or(Error::Wire)?;
        let mut report = None;
        while !remaining.is_empty() {
            let (record, rest) = crate::tlv::split(remaining).map_err(|_| Error::Wire)?;
            remaining = rest;
            if record.tag != 0 {
                continue;
            }
            let bytes: &[u8; 12] = record.body.try_into().map_err(|_| Error::Wire)?;
            if report.is_some() {
                return Err(Error::Wire);
            }
            if bytes[1] != self.hardware_bssid {
                return Err(Error::Target);
            }
            let ticks = u64::from_le_bytes([
                bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
            ]);
            report = Some(TsfReport {
                radio_selector: bytes[0],
                hardware_bssid: bytes[1],
                reserved: [bytes[2], bytes[3]],
                ticks,
            });
        }
        report.ok_or(Error::Wire)
    }
}

/// Original acknowledged station BSS and its hardware-BSSID selector.
///
/// Reading a raw TSF does not establish a shared clock epoch or prove association, wakefulness or a service window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TsfBinding {
    interface: Station,
    activation: NonZeroU64,
    revision: station::Ticket,
    query: TsfQuery,
    radio: Option<u8>,
}

impl TsfBinding {
    /// Bind a read-only query to an active infrastructure station interface.
    /// Reuse the hardware-BSSID selector of the acknowledged BASIC command,
    /// not an independent caller-supplied selector or a recycled WLAN index.
    /// # Errors
    /// Stale interface, missing acknowledged BSS or unsupported role.
    pub fn new(registry: &Registry, interface: Station) -> Result<Self, Error> {
        Self::resolve(registry, interface, false)
    }

    fn resolve(
        registry: &Registry,
        interface: Station,
        allow_closing: bool,
    ) -> Result<Self, Error> {
        let record = registry.record(interface).map_err(|_| Error::Stale)?;
        let Kind::Interface { bss } = record.kind else {
            return Err(Error::Target);
        };
        let profile = record.bss_profile().ok_or(Error::Stale)?;
        let tx = registry
            .tx_bss(interface)
            .map_err(|_| Error::Stale)?
            .ok_or(Error::Stale)?;
        let phase_allowed =
            record.phase == Phase::Active || (allow_closing && record.phase == Phase::Closing);
        if !phase_allowed || profile.connection != Connection::InfrastructureStation {
            return Err(Error::Stale);
        }
        Ok(Self {
            interface,
            activation: record.activation().ok_or(Error::Stale)?,
            revision: tx.revision(),
            query: TsfQuery::new(bss, tx.selectors.hardware_bss())?,
            radio: tx.selectors.radio,
        })
    }

    /// Recheck the exact interface incarnation, acknowledged configuration
    /// and resolved selectors before submission and after the response.
    /// # Errors
    /// Closed, replaced or reconfigured interface.
    pub fn validate(self, registry: &Registry) -> Result<(), Error> {
        self.validate_phase(registry, false)
    }

    fn validate_phase(self, registry: &Registry, allow_closing: bool) -> Result<(), Error> {
        if Self::resolve(registry, self.interface, allow_closing)? != self {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Execute a read-only TSF query through the same guarded command
    /// session. The caller validates the original binding at the actual
    /// doorbell and again after the wait, under the original station owner.
    /// No host clock correlation is invented.
    /// # Errors
    /// Foreign/nonidle session, publication, response or selector failure.
    pub fn exchange<L: GuardedLink>(
        self,
        transport: &mut SessionTransport<'_, L>,
        publish: impl FnOnce(&mut Doorbell<'_>) -> Result<(), L::Error>,
    ) -> Result<TsfReport, ExchangeFailure<L::Error>> {
        if transport.epoch() != self.interface.epoch || !transport.is_idle() {
            return Err(ExchangeFailure::Admission);
        }
        let Response::Data(payload) = transport
            .transact_guarded(
                TSF_COMMAND,
                Reply::Event(TSF_EVENT),
                &self.query.bytes(),
                publish,
            )
            .map_err(ExchangeFailure::Transport)?
        else {
            return Err(ExchangeFailure::Response);
        };
        let report = self
            .query
            .decode_report(payload)
            .map_err(ExchangeFailure::Report)?;
        if self
            .radio
            .is_some_and(|radio| radio != report.radio_selector)
        {
            return Err(ExchangeFailure::Report(Error::Target));
        }
        Ok(report)
    }

    /// Capture the actual command bracket using the original host monotonic
    /// clock. Sample immediately before the staged publication gate and
    /// after the matched response. This retains raw evidence, not proof
    /// of the firmware sampling instant or of an associated TSF epoch.
    /// # Errors
    /// Invalid host clock/bracket or any original command failure.
    pub fn observe<L: GuardedLink>(
        self,
        transport: &mut SessionTransport<'_, L>,
        host: Domain,
        mut now: impl FnMut() -> u64,
        publish: impl FnOnce(&mut Doorbell<'_>) -> Result<(), L::Error>,
    ) -> Result<clock::Observation, ExchangeFailure<L::Error>> {
        if !matches!(host.class, Class::HostMonotonic(_)) {
            return Err(ExchangeFailure::Clock(clock_correlation::Error::Clock));
        }
        let mut before = None;
        let report = self.exchange(transport, |doorbell| {
            before = Some(Stamp {
                clock: host.clock,
                ticks: now(),
            });
            publish(doorbell)
        })?;
        let after = Stamp {
            clock: host.clock,
            ticks: now(),
        };
        let before = before.ok_or(ExchangeFailure::Response)?;
        if after.elapsed_ns(before).is_none() {
            return Err(ExchangeFailure::Clock(clock_correlation::Error::Ambiguous));
        }
        Ok(clock::Observation {
            binding: self,
            report,
            host,
            before,
            after,
        })
    }
}

/// Raw MAC-info TSF report, without host clock/incarnation qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TsfReport {
    /// Original firmware radio selector.
    pub radio_selector: u8,
    /// Original hardware-BSSID selector.
    pub hardware_bssid: u8,
    /// Original uninterpreted reserved bytes.
    pub reserved: [u8; 2],
    /// Full reported TSF counter, in microseconds.
    pub ticks: u64,
}

/// One original 40-byte firmware BSS diagnostic entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Diagnostic([u8; 40]);

impl Diagnostic {
    /// Decode one entry from the recovered four-entry table.
    /// # Errors
    /// Incorrect table geometry or BSS index.
    pub fn decode(table: &[u8], bss: u8) -> Result<Self, Error> {
        if table.len() != 160 || bss >= station::BSS_COUNT {
            return Err(Error::Wire);
        }
        let start = usize::from(bss) * 40;
        Ok(Self(
            table[start..start + 40]
                .try_into()
                .map_err(|_| Error::Wire)?,
        ))
    }

    /// Original diagnostic state, including opaque fields.
    #[must_use = "retain original state rather than synthesizing an agreement"]
    pub const fn bytes(&self) -> &[u8; 40] {
        &self.0
    }

    /// Raw agreement flag used by the examined firmware diagnostic.
    #[must_use = "a diagnostic flag is not an installation receipt"]
    pub const fn agreement_flag(self) -> u8 {
        self.0[1]
    }

    /// Original two flow identifier fields (0xff is the observed idle sentinel).
    #[must_use = "do not infer agreement ownership from raw selectors"]
    pub const fn flow_ids(self) -> [u8; 2] {
        [self.0[36], self.0[37]]
    }

    /// Original flow counter.
    #[must_use = "retain the original diagnostic counter"]
    pub const fn flow_count(self) -> u8 {
        self.0[38]
    }
}
