// SPDX-License-Identifier: GPL-2.0-only
//! Device-wide TWT protocol receipt routing on the original agreement slots.

use core::num::NonZeroU64;
use wireless_mac80211::{
    pmf,
    telemetry::{Clock, Stamp},
    twt::{
        self, Action, Agreement, Applied, Authority, CommandStage, Completion, Features, Flow, Id,
        Key, PacketStage, Slot, Ticket, wire,
    },
};

use crate::{
    management_rx,
    management_tx::{ActionClass, Purpose, Receipt},
    session::Epoch,
    station::Registry,
};

use super::{
    Associated, Binding, CommandGate, CommandJoin, Error, Prepared, TABLE_COUNT,
    management::HostPacket,
    negotiation::{Dialog, Mode},
    teardown::{self, Local},
};

/// Qualified original requester proposal and its monotonic deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetupRequest {
    /// Proposed individual flow; the peer may assign a different one.
    pub flow: Flow,
    /// Proposed firmware-owned service geometry.
    pub agreement: Agreement,
    /// Locally and remotely qualified TWT features.
    pub support: Features,
    /// Exact requester setup command.
    pub mode: Mode,
    /// Original command-clock timestamp.
    pub now: Stamp,
    /// Maximum command-clock duration for the original action.
    pub timeout: NonZeroU64,
}

#[derive(Debug)]
enum HostAction {
    Setup(Dialog),
    Teardown(Local),
}

impl HostAction {
    const fn ticket(&self) -> Ticket {
        match self {
            Self::Setup(dialog) => dialog.ticket(),
            Self::Teardown(local) => local.ticket(),
        }
    }

    const fn route(&self) -> management_rx::Binding {
        match self {
            Self::Setup(dialog) => dialog.route(),
            Self::Teardown(local) => local.route(),
        }
    }

    const fn class(&self) -> ActionClass {
        match self {
            Self::Setup(_) => ActionClass::TwtSetup,
            Self::Teardown(_) => ActionClass::TwtTeardown,
        }
    }

    const fn frame_len(&self) -> usize {
        24 + match self {
            Self::Setup(_) => wire::SETUP_LEN,
            Self::Teardown(local) => local.body().len(),
        }
    }

    fn write_frame(&self, frame: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::Setup(dialog) => dialog.write_frame(frame),
            Self::Teardown(local) => local.write_frame(frame),
        }
    }

    const fn packet(&mut self) -> HostPacket<'_> {
        match self {
            Self::Setup(dialog) => HostPacket::Setup(dialog),
            Self::Teardown(local) => HostPacket::Teardown(local),
        }
    }
}

#[derive(Debug)]
struct Context {
    id: Id,
    binding: Binding,
    associated: Associated,
    host: Option<HostAction>,
    // Exact accepted wire record, also needed for a later confirmed resume.
    setup: Option<Prepared>,
    // Expected application of the one exact MCU publication. The shared
    // authority still owns its Armed/AwaitingProof lifecycle.
    published: Option<(Applied, super::Record)>,
}

/// Caller-owned auxiliary storage, indexed only by the original authority ID.
///
/// No table index, wire token, packet serial or agreement is allocated here.
#[derive(Debug)]
pub struct ReceiptSlot(Option<Context>);

impl ReceiptSlot {
    /// Empty original protocol receipt slot.
    pub const EMPTY: Self = Self(None);
}

/// An admitted S1G action routed to its original owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ingress {
    /// Setup response; a candidate, if any, remains with the original slot.
    Setup {
        /// Original agreement/action identity, even after rejection.
        ticket: Ticket,
        /// Whether the original peer acceptance was representable.
        accepted: bool,
    },
    /// Peer teardown closes every retained owner of that exact flow.
    Teardown(teardown::Observed),
}

/// Native association proof needed at the actual firmware producer gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandAdmission<'a> {
    /// Rejoin this original association to current native and shared owners.
    Live(&'a Associated),
    /// Closed-flow termination may use its retained native station mapping.
    /// No new ordinary association admission is required for cleanup.
    Cleanup,
}

/// Single device-wide agreement authority and its original protocol receipts.
///
/// The caller uses the existing device/connection serialization. The
/// receipt slots use the exact same indices as the agreement slots; they
/// never own physical management packets, DMA, MCU commands or RF policy.
#[derive(Debug)]
pub struct Owner<A, R> {
    boot: Epoch,
    authority: Authority<A>,
    receipts: R,
}

impl<A: AsRef<[Slot]> + AsMut<[Slot]>, R: AsRef<[ReceiptSlot]> + AsMut<[ReceiptSlot]>> Owner<A, R> {
    /// Allocate the one original firmware table authority from empty storage.
    /// The caller supplies the original native boot, qualified capacity
    /// and unique shared authority incarnation.
    /// # Errors
    /// Invalid capacity, mismatched storage extents or occupied storage.
    pub fn new(
        boot: Epoch,
        epoch: NonZeroU64,
        command_clock: Clock,
        agreements: A,
        receipts: R,
    ) -> Result<Self, Error> {
        let count = agreements.as_ref().len();
        if count == 0
            || count > usize::from(TABLE_COUNT)
            || receipts.as_ref().len() != count
            || receipts.as_ref().iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Target);
        }
        let authority = Authority::new(epoch, command_clock, agreements)
            .map_err(|(error, _)| Error::Negotiation(error))?;
        Ok(Self {
            boot,
            authority,
            receipts,
        })
    }

    /// Exact native physical device and boot incarnation.
    #[must_use = "bind retirement and all operations to the original device boot"]
    pub const fn boot(&self) -> Epoch {
        self.boot
    }

    fn check_boot(
        &self,
        registry: &Registry,
        associated: Option<&Associated>,
    ) -> Result<(), Error> {
        if registry.epoch() != self.boot
            || associated.is_some_and(|associated| {
                associated.route().source().interface().epoch != self.boot
            })
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// The original shared authority for observation and service prediction.
    #[must_use = "consult the original agreement authority for service-window prediction"]
    pub const fn authority(&self) -> &Authority<A> {
        &self.authority
    }

    fn context(&self, id: Id) -> Result<&Context, Error> {
        self.receipts
            .as_ref()
            .get(id.storage_index())
            .and_then(|slot| slot.0.as_ref())
            .filter(|context| context.id == id)
            .ok_or(Error::Stale)
    }

    fn context_mut(receipts: &mut R, id: Id) -> Result<&mut Context, Error> {
        receipts
            .as_mut()
            .get_mut(id.storage_index())
            .and_then(|slot| slot.0.as_mut())
            .filter(|context| context.id == id)
            .ok_or(Error::Stale)
    }

    fn host(context: &mut Context, ticket: Ticket) -> Result<&mut HostAction, Error> {
        context
            .host
            .as_mut()
            .filter(|host| host.ticket() == ticket)
            .ok_or(Error::Stale)
    }

    // Only the original authority's definitive retirement returns an index.
    fn reap(&mut self, id: Id) {
        let Some(slot) = self.receipts.as_mut().get_mut(id.storage_index()) else {
            return;
        };
        let Some(context) = slot.0.as_mut().filter(|context| context.id == id) else {
            return;
        };
        match self.authority.view(id) {
            None => slot.0 = None,
            Some(view) if view.pending.is_none() => {
                context.host = None;
                context.published = None;
            }
            Some(_) => {}
        }
    }

    /// Reserve one original setup and construct its exact wire dialogue.
    /// An invalid proposal never leaves behind a private table reservation.
    /// # Errors
    /// Stale association, duplicate flow, invalid or unsupported proposal.
    pub fn start(
        &mut self,
        associated: &Associated,
        registry: &Registry,
        request: SetupRequest,
    ) -> Result<Ticket, Error> {
        self.check_boot(registry, Some(associated))?;
        associated.validate(registry)?;
        let key = Key::new(associated.scope(), request.flow).map_err(Error::Negotiation)?;
        let pending = self
            .authority
            .setup(
                key,
                request.agreement,
                request.support,
                request.now,
                request.timeout,
            )
            .map_err(Error::Negotiation)?;
        let ticket = pending.ticket;
        let id = ticket.id();
        let mut create = || -> Result<Context, Error> {
            if self.receipts.as_ref()[id.storage_index()].0.is_some() {
                return Err(Error::Conflict);
            }
            let binding = Binding::new(
                &self.authority,
                id,
                registry,
                associated.route().source().link().station,
                associated.scope(),
            )?;
            let dialog = Dialog::new(
                associated,
                binding,
                &mut self.authority,
                registry,
                ticket,
                request.mode,
            )?;
            Ok(Context {
                id,
                binding,
                associated: *associated,
                host: Some(HostAction::Setup(dialog)),
                setup: None,
                published: None,
            })
        };
        match create() {
            Ok(context) => self.receipts.as_mut()[id.storage_index()].0 = Some(context),
            Err(error) => {
                self.authority
                    .complete(ticket, Completion::NoEffect)
                    .map_err(Error::Negotiation)?;
                return Err(error);
            }
        }
        Ok(ticket)
    }

    /// Original native action route and exact frame extent, before allocation.
    /// # Errors
    /// Foreign or retired host action.
    pub fn frame(&self, ticket: Ticket) -> Result<(management_rx::Binding, usize), Error> {
        let host = self
            .context(ticket.id())?
            .host
            .as_ref()
            .filter(|host| host.ticket() == ticket)
            .ok_or(Error::Stale)?;
        Ok((host.route(), host.frame_len()))
    }

    /// Encode the exact original native management packet.
    /// # Errors
    /// Foreign action or incorrect extent.
    pub fn write_frame(&self, ticket: Ticket, frame: &mut [u8]) -> Result<(), Error> {
        self.context(ticket.id())?
            .host
            .as_ref()
            .filter(|host| host.ticket() == ticket)
            .ok_or(Error::Stale)?
            .write_frame(frame)
    }

    /// Bind the native slot's actual private receipt to the original action.
    /// # Errors
    /// Foreign action, receipt or frame, or unavailable original ownership.
    pub fn bind_management(
        &mut self,
        ticket: Ticket,
        receipt: &Receipt,
        frame: &[u8],
    ) -> Result<(), Error> {
        let context = Self::context_mut(&mut self.receipts, ticket.id())?;
        Self::host(context, ticket)?
            .packet()
            .bind(&mut self.authority, receipt, frame)
    }

    // Resolve terminal routing using the retained original association and
    // serial, not today's link, WCID, token or caller-selected agreement.
    fn management_ticket(&self, receipt: &Receipt) -> Result<Ticket, Error> {
        let Purpose::Action {
            serial,
            class,
            key: None,
        } = receipt.purpose()
        else {
            return Err(Error::Stale);
        };
        let mut tickets = self.receipts.as_ref().iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter_map(|context| {
                let host = context.host.as_ref()?;
                if host.route() != receipt.binding() || host.class() != class {
                    return None;
                }
                let pending = self.authority.view(context.id)?.pending?;
                if pending.ticket != host.ticket()
                    || !matches!(pending.packet, Some(PacketStage::Private(original) | PacketStage::Visible(original)) if original == serial)
                {
                    return None;
                }
                Some(pending.ticket)
            });
        let ticket = tickets.next().ok_or(Error::Stale)?;
        if tickets.next().is_some() {
            return Err(Error::Conflict);
        }
        Ok(ticket)
    }

    /// Rejoin current association and original native receipt at publication.
    /// # Errors
    /// Foreign, replaced or expired action or malformed staged frame.
    pub fn arm_management(
        &mut self,
        receipt: &Receipt,
        current: &Associated,
        registry: &Registry,
        now: Stamp,
        frame: &[u8],
    ) -> Result<(), Error> {
        self.check_boot(registry, Some(current))?;
        let ticket = self.management_ticket(receipt)?;
        let context = Self::context_mut(&mut self.receipts, ticket.id())?;
        Self::host(context, ticket)?.packet().arm(
            &mut self.authority,
            receipt,
            current,
            registry,
            now,
            frame,
        )
    }

    /// Roll back only the original definitely never-visible native packet.
    /// # Errors
    /// Foreign, already joined or possibly accepted action.
    pub fn rollback_management(&mut self, receipt: &Receipt) -> Result<(), Error> {
        let ticket = self.management_ticket(receipt)?;
        let context = Self::context_mut(&mut self.receipts, ticket.id())?;
        Self::host(context, ticket)?
            .packet()
            .rollback(&mut self.authority, receipt)
    }

    /// Join the original native packet after terminal DMA/PID retirement.
    /// The original route remains valid for retirement after association close.
    /// # Errors
    /// Foreign or already joined physical packet.
    pub fn finish_management(&mut self, receipt: &Receipt) -> Result<Ticket, Error> {
        let ticket = self.management_ticket(receipt)?;
        let context = Self::context_mut(&mut self.receipts, ticket.id())?;
        Self::host(context, ticket)?
            .packet()
            .finish(&mut self.authority, receipt)?;
        self.reap(ticket.id());
        Ok(ticket)
    }

    /// Cancel an original host action that never became device-visible.
    /// # Errors
    /// Stale or still physically owned action.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        let context = Self::context_mut(&mut self.receipts, ticket.id())?;
        match Self::host(context, ticket)? {
            HostAction::Setup(dialog) => dialog.cancel(&mut self.authority)?,
            HostAction::Teardown(local) => local.cancel(&mut self.authority)?,
        }
        self.reap(ticket.id());
        Ok(())
    }

    fn setup_ticket(&self, route: management_rx::Binding, token: u8) -> Result<Ticket, Error> {
        let mut tickets = self
            .receipts
            .as_ref()
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter_map(|context| {
                let HostAction::Setup(dialog) = context.host.as_ref()? else {
                    return None;
                };
                (dialog.route() == route && dialog.token() == token).then_some(dialog.ticket())
            });
        let ticket = tickets.next().ok_or(Error::Stale)?;
        if tickets.next().is_some() {
            return Err(Error::Conflict);
        }
        Ok(ticket)
    }

    /// Route an originally admitted S1G action under the existing RX owner.
    /// Setup responses can precede physical TX retirement; the exact candidate
    /// remains in the original slot until both sides of that join are ready.
    /// # Errors
    /// Foreign, malformed or unsupported action or unrepresentable acceptance.
    pub fn receive(
        &mut self,
        current: &Associated,
        registry: &Registry,
        now: Stamp,
        frame: &pmf::Admitted<'_>,
    ) -> Result<Ingress, Error> {
        self.check_boot(registry, Some(current))?;
        match frame.body.get(..2) {
            Some([wire::CATEGORY, wire::TEARDOWN_ACTION]) => {
                teardown::receive(current, &mut self.authority, registry, frame)
                    .map(Ingress::Teardown)
            }
            Some([wire::CATEGORY, wire::SETUP_ACTION]) => {
                let (response, _) = wire::Setup::parse(frame.body).map_err(Error::Negotiation)?;
                let ticket = self.setup_ticket(current.route(), response.token)?;
                let context = Self::context_mut(&mut self.receipts, ticket.id())?;
                let HostAction::Setup(dialog) = Self::host(context, ticket)? else {
                    return Err(Error::Stale);
                };
                let prepared =
                    dialog.receive(current, &mut self.authority, registry, now, frame)?;
                let accepted = prepared.is_some();
                context.setup = prepared;
                self.reap(ticket.id());
                Ok(Ingress::Setup { ticket, accepted })
            }
            _ => Err(Error::Unsupported),
        }
    }

    /// An accepted setup is ready only after the actual native packet joins.
    /// # Errors
    /// Foreign agreement or stale native binding.
    pub fn setup_command(&self, id: Id, registry: &Registry) -> Result<Option<Prepared>, Error> {
        self.check_boot(registry, None)?;
        let context = self.context(id)?;
        let Some(prepared) = context.setup else {
            return Ok(None);
        };
        let view = self.authority.view(id).ok_or(Error::Stale)?;
        if view.closing
            || view.clock_lost
            || !view.pending.is_some_and(|pending| {
                pending.ticket == prepared.ticket()
                    && pending.setup_accepted
                    && !pending.uncertain
                    && pending.command.is_none()
                    && matches!(pending.packet, Some(PacketStage::Retired(_)))
            })
        {
            return Ok(None);
        }
        prepared.validate(&self.authority, registry)?;
        Ok(Some(prepared))
    }

    /// Reserve a local termination's one original host management packet.
    /// # Errors
    /// Foreign agreement, stale association or unavailable action.
    pub fn begin_local_teardown(
        &mut self,
        id: Id,
        current: &Associated,
        registry: &Registry,
        now: Stamp,
        timeout: NonZeroU64,
    ) -> Result<Ticket, Error> {
        self.check_boot(registry, Some(current))?;
        let binding = self.context(id)?.binding;
        let ticket = self
            .authority
            .begin(id, Action::Terminate, now, timeout)
            .map_err(Error::Negotiation)?
            .ticket;
        match Local::new(current, binding, &mut self.authority, registry, ticket) {
            Ok(local) => {
                Self::context_mut(&mut self.receipts, id)?.host = Some(HostAction::Teardown(local));
                Ok(ticket)
            }
            Err(error) => {
                self.authority
                    .complete(ticket, Completion::NoEffect)
                    .map_err(Error::Negotiation)?;
                Err(error)
            }
        }
    }

    /// Reserve a qualified pause/resume or cleanup of an already closed flow.
    /// Local termination must instead reserve its original host packet.
    /// # Errors
    /// Foreign, unsupported or unavailable operation.
    pub fn begin_firmware_action(
        &mut self,
        id: Id,
        action: Action,
        now: Stamp,
        timeout: NonZeroU64,
    ) -> Result<Ticket, Error> {
        self.context(id)?;
        let view = self.authority.view(id).ok_or(Error::Stale)?;
        match action {
            Action::Pause | Action::Resume(_) => {}
            Action::Terminate if view.closing => {}
            _ => return Err(Error::Unsupported),
        }
        self.authority
            .begin(id, action, now, timeout)
            .map(|pending| pending.ticket)
            .map_err(Error::Negotiation)
    }

    /// Exact table delete for the original confirmed active agreement.
    /// # Errors
    /// Foreign or unready action, or stale native mapping.
    pub fn prepare_delete(&self, ticket: Ticket, registry: &Registry) -> Result<Prepared, Error> {
        self.check_boot(registry, None)?;
        self.context(ticket.id())?
            .binding
            .prepare_delete(&self.authority, registry, ticket)
    }

    /// Restore the original accepted wire encoding at an independently confirmed target.
    /// # Errors
    /// Foreign or unready action, wrong target or missing original setup.
    pub fn prepare_resume(
        &self,
        ticket: Ticket,
        registry: &Registry,
        confirmed: Stamp,
    ) -> Result<Prepared, Error> {
        self.check_boot(registry, None)?;
        let context = self.context(ticket.id())?;
        context.binding.prepare_resume(
            &self.authority,
            registry,
            ticket,
            context.setup.as_ref().ok_or(Error::Stale)?,
            confirmed,
        )
    }

    /// Resolve the original association or closed-flow cleanup at publication.
    /// # Errors
    /// Foreign or already retired action.
    pub fn command_admission(&self, ticket: Ticket) -> Result<CommandAdmission<'_>, Error> {
        let context = self.context(ticket.id())?;
        let view = self.authority.view(ticket.id()).ok_or(Error::Stale)?;
        let pending = view
            .pending
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::Stale)?;
        if pending.action == Action::Terminate && view.closing {
            Ok(CommandAdmission::Cleanup)
        } else {
            Ok(CommandAdmission::Live(&context.associated))
        }
    }

    /// Join the original MCU command at the actual producer gate.
    ///
    /// The caller obtains current association evidence under the native
    /// association producer and shared Core. Closed-flow cleanup still
    /// revalidates the original retained station/BSS binding.
    /// # Errors
    /// Foreign, replaced, expired, changed or already armed command.
    pub fn publish_command(
        &mut self,
        gate: &mut CommandGate<'_, '_>,
        current: Option<&Associated>,
        registry: &Registry,
        now: Stamp,
    ) -> Result<(), Error> {
        self.check_boot(registry, current)?;
        match self.command_admission(gate.ticket())? {
            CommandAdmission::Live(original) if current != Some(original) => {
                return Err(Error::Stale);
            }
            CommandAdmission::Cleanup if current.is_some() => return Err(Error::Stale),
            CommandAdmission::Live(_) | CommandAdmission::Cleanup => {}
        }
        if let Some(current) = current {
            current.validate(registry)?;
        }
        let ticket = gate.ticket();
        let context = Self::context_mut(&mut self.receipts, ticket.id())?;
        let view = self.authority.view(ticket.id()).ok_or(Error::Stale)?;
        let pending = view
            .pending
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::Stale)?;
        if context.published.is_some() {
            return Err(Error::Action);
        }
        // The exact expected result is retained at the physical producer,
        // never merely when preparing a candidate. Resume must use the
        // original accepted setup encoding, not an independently built row.
        let expected = match (pending.action, gate.prepared.candidate()) {
            (Action::Setup(_), Some(result @ Applied::Setup { .. }))
                if context.setup.as_ref() == Some(&gate.prepared) =>
            {
                result
            }
            (Action::Resume(_), Some(result @ Applied::Resumed(target)))
                if context.setup.is_some_and(|setup| {
                    gate.prepared.record() == setup.record().retime(target)
                }) =>
            {
                result
            }
            (Action::Pause, None) => Applied::Paused,
            (Action::Terminate, None) => Applied::Terminated,
            _ => return Err(Error::Action),
        };
        gate.commit(&mut self.authority, registry, now)?;
        // The existing exclusive owner borrow spans the producer gate.
        // This context cannot disappear during the actual doorbell.
        context.published = Some((expected, gate.prepared.record()));
        Ok(())
    }

    /// Join the original MCU waiter without interpreting its ACK as installation.
    /// # Errors
    /// Foreign or missing original command ownership.
    pub fn join_command(&mut self, join: CommandJoin) -> Result<(), twt::Error> {
        let ticket = join.ticket();
        let context =
            Self::context_mut(&mut self.receipts, ticket.id()).map_err(|_| twt::Error::Stale)?;
        join.apply(&mut self.authority)?;
        if self
            .authority
            .view(ticket.id())
            .and_then(|view| view.pending)
            .is_some_and(|pending| pending.ticket == ticket && pending.command.is_none())
        {
            // Actual unpublished rollback only. Independent uncertainty
            // (including expiration or peer close) stays in the authority.
            context.published = None;
        }
        Ok(())
    }

    /// Issue the exact joined firmware publication and original BSS binding
    /// for a fresh guarded read. The result must rejoin this action after
    /// the sleepable device read, not only its table index or wire selectors.
    /// # Errors
    /// Foreign or not-yet-joined publication.
    pub fn published_table(&self, ticket: Ticket) -> Result<super::diagnostic::Publication, Error> {
        let context = self.context(ticket.id())?;
        let view = self.authority.view(ticket.id()).ok_or(Error::Stale)?;
        if !view.pending.is_some_and(|pending| {
            pending.ticket == ticket && pending.command == Some(CommandStage::AwaitingProof)
        }) {
            return Err(Error::Action);
        }
        let (_, record) = context.published.ok_or(Error::Action)?;
        Ok(super::diagnostic::Publication {
            ticket,
            binding: context.associated.bss(),
            record,
        })
    }

    /// Compare a fresh physical observation against its exact still-retained
    /// MCU publication. A sample from another operation, even an identical
    /// wire record and BSS, cannot be replayed as evidence for this ticket.
    /// Does not resolve the shared operation or its producer/RF/peer fence.
    /// # Errors
    /// Foreign publication or missing original command ownership.
    pub fn compare_table(
        &self,
        ticket: Ticket,
        sample: &super::diagnostic::PublishedSample,
    ) -> Result<super::diagnostic::TableComparison, Error> {
        if self.published_table(ticket)? != *sample.publication() {
            return Err(Error::Stale);
        }
        Ok(sample.sample().compare(sample.publication().record()))
    }

    /// Rejoin scheduler observations to the exact original publication.
    /// No context or timer state alone completes or fences the operation.
    /// # Errors
    /// Foreign or retired publication.
    pub fn compare_scheduler(
        &self,
        ticket: Ticket,
        sample: &super::diagnostic::scheduler::PublishedSample<'_>,
    ) -> Result<super::diagnostic::TableComparison, Error> {
        if self.published_table(ticket)? != *sample.publication() {
            return Err(Error::Stale);
        }
        Ok(sample.compare_table())
    }

    /// Consume independently established original operation evidence.
    ///
    /// Applied evidence must match the exact joined, possibly visible MCU
    /// command. The only command-free termination is an already paused
    /// agreement whose table was independently confirmed absent by pause.
    /// In either case the caller still supplies actual peer/table evidence,
    /// never a generic firmware result ACK.
    /// # Errors
    /// Foreign receipt, unresolved transport or mismatched actual result.
    pub fn complete(&mut self, ticket: Ticket, outcome: Completion) -> Result<(), Error> {
        let context = self.context(ticket.id())?;
        let view = self.authority.view(ticket.id()).ok_or(Error::Stale)?;
        let pending = view
            .pending
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::Stale)?;
        if let Completion::Applied(result) = outcome {
            let published = pending.command == Some(CommandStage::AwaitingProof)
                && context
                    .published
                    .is_some_and(|(expected, _)| expected == result);
            let paused_termination = result == Applied::Terminated
                && pending.action == Action::Terminate
                && view.state == twt::State::Paused
                && view.closing
                && pending.command.is_none()
                && context.published.is_none();
            if !published && !paused_termination {
                return Err(Error::Action);
            }
        }
        self.authority
            .complete(ticket, outcome)
            .map_err(Error::Negotiation)?;
        self.reap(ticket.id());
        Ok(())
    }

    /// Process actual host-clock deadlines without releasing uncertain owners.
    /// # Errors
    /// Wrong or nonmonotonic command clock.
    pub fn expire(&mut self, now: Stamp) -> Result<usize, Error> {
        self.authority.expire(now).map_err(Error::Negotiation)
    }

    /// Close original peer admission while retaining actual transport receipts.
    pub fn close_peer(&mut self, device: NonZeroU64, peer: NonZeroU64) {
        self.authority.close_peer(device, peer);
    }

    /// Close original interface admission while retaining actual transport receipts.
    pub fn close_interface(&mut self, device: NonZeroU64, interface: NonZeroU64) {
        self.authority.close_interface(device, interface);
    }

    /// Invalidate schedules in a lost TSF incarnation.
    pub fn lose_clock(&mut self, clock: Clock) {
        self.authority.lose_clock(clock);
    }

    /// Close every original agreement before device retirement.
    pub fn close(&mut self) {
        self.authority.close();
    }

    /// Return the original slot only after actual peer/firmware and producer fencing.
    /// # Errors
    /// Foreign, open or physically retained owner.
    pub fn fenced(&mut self, id: Id) -> Result<(), Error> {
        self.context(id)?;
        self.authority.fenced(id).map_err(Error::Negotiation)?;
        self.reap(id);
        Ok(())
    }

    /// Reconcile all retained agreements after the original physical boot
    /// and its associated peer/management producers have retired.
    ///
    /// The kernel caller must hold the original `DeviceRetirement` receipt
    /// and have joined the original association owners. A numerical epoch,
    /// firmware reset ACK, empty scheduler row or empty heap is not proof.
    /// This closes admission, then retires only original transport-joined
    /// slots; a still-owned physical packet or waiter remains retained.
    /// # Errors
    /// Foreign boot or an original physical/firmware receipt still owned.
    pub fn retire_boot(&mut self, boot: Epoch) -> Result<(), Error> {
        if boot != self.boot {
            return Err(Error::Stale);
        }
        self.close();
        // One still-owned native packet or MCU waiter must not prevent
        // independent, physically retired slots from joining the boot.
        let mut failure = None;
        for index in 0..self.receipts.as_ref().len() {
            if let Some(id) = self.receipts.as_ref()[index]
                .0
                .as_ref()
                .map(|context| context.id)
                && let Err(error) = self.fenced(id)
            {
                failure.get_or_insert(error);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        if !self.drained() {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// All original agreements and their protocol receipts have joined.
    #[must_use = "check that all original protocol receipts have joined before release"]
    pub fn drained(&self) -> bool {
        self.authority.drained() && self.receipts.as_ref().iter().all(|slot| slot.0.is_none())
    }
}
