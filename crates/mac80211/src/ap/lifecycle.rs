// SPDX-License-Identifier: GPL-2.0-only
//! AP link lifecycle and CSA transactions.
//!
//! The channel authority supplies already-admitted channel-context owners.
//! Firmware adapters own submission and completion, not the policy. Template
//! owners are retained until their matching hardware consumers are fenced.

use core::{
    marker::PhantomData,
    num::{NonZeroU8, NonZeroU64},
};

use super::{Aid, BeaconClock, BeaconIdentity, BeaconOwner, BeaconTicket, Error, GroupOwner, Tim};

/// Implicit legacy link or explicit IEEE MLD link (0 through 14).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkId(Option<u8>);

impl LinkId {
    /// Implicit non-MLO link; distinct from explicit MLD link zero.
    pub const LEGACY: Self = Self(None);

    /// Check the link identity.
    ///
    /// # Errors
    /// Returns an error for reserved link IDs.
    pub const fn new(id: u8) -> Result<Self, Error> {
        if id < 15 {
            Ok(Self(Some(id)))
        } else {
            Err(Error::Link)
        }
    }

    /// Explicit MLD link ID, or None for the legacy link.
    #[must_use = "the returned identifier is not otherwise used"]
    pub const fn get(self) -> Option<u8> {
        self.0
    }
}

/// Identity of one AP link, scoped to a non-reused control-plane interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkIdentity {
    interface: NonZeroU64,
    link: LinkId,
    generation: u64,
}

impl LinkIdentity {
    /// Owning interface identity.
    #[must_use = "the returned identity is not otherwise used"]
    pub const fn interface(self) -> NonZeroU64 {
        self.interface
    }

    /// Numeric IEEE link identifier.
    #[must_use = "the returned identifier is not otherwise used"]
    pub const fn link(self) -> LinkId {
        self.link
    }
}

/// Configured AP or P2P GO role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Infrastructure AP.
    Ap,
    /// P2P group owner.
    GroupOwner,
}

/// Ownership of a link's complete active configuration.
#[derive(Debug)]
pub struct Configuration<C, T> {
    /// Regulatory-authorized channel context.
    pub channel: C,
    /// Immutable beacon/probe template owner.
    pub template: T,
    /// DTIM period.
    pub dtim_period: NonZeroU8,
    /// Beacon generation contract.
    pub beacon_owner: BeaconOwner,
    /// Group-addressed buffering responsibility.
    pub group_owner: GroupOwner,
}

/// Lifecycle phases visible to control dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// No active configuration.
    Stopped,
    /// Starting, not yet admitted for data.
    Starting,
    /// Beaconing and admitting traffic.
    Running,
    /// Replacing the beacon/probe template.
    Updating,
    /// CSA announcement is in progress.
    Announcing,
    /// Channel switch is ready to submit.
    SwitchReady,
    /// Switch submitted, waiting for channel-context confirmation.
    Switching,
    /// Stop submitted or reserved; admission is closed.
    Stopping,
    /// Device outcome uncertain; configuration retained for recovery.
    Faulted,
}

/// Lifecycle operation discriminator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Start AP.
    Start,
    /// Update the beacon/probe template without replacing the channel owner.
    Update,
    /// Switch channel and install post-CSA configuration.
    Switch,
    /// Stop and drain AP.
    Stop,
}

/// Receipt for a single operation in a link incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    link: LinkIdentity,
    serial: u64,
    operation: Operation,
}

impl Ticket {
    /// Link incarnation the operation belongs to.
    #[must_use = "the returned identity is not otherwise used"]
    pub const fn link(self) -> LinkIdentity {
        self.link
    }

    /// Operation kind.
    #[must_use = "the returned operation is not otherwise used"]
    pub const fn operation(self) -> Operation {
        self.operation
    }
}

/// Completion evidence. A failed operation may have changed hardware state,
/// therefore uncertainty is never treated as a successful rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Successful operation, including all required channel/template fences.
    Applied,
    /// Confirmed failure with no hardware effect.
    Rejected,
    /// Unknown effect: recover and drain before releasing any owners.
    Uncertain,
}

/// CSA request retains the target channel, announcement and after-switch
/// template until the appropriate producer has been fenced.
#[derive(Debug)]
pub struct Switch<C, T> {
    /// Target configuration after the switch.
    pub target: Configuration<C, T>,
    /// Temporary announcement template, required for counts greater than one.
    pub announcement: Option<T>,
    /// Userspace CSA countdown. Zero and one switch without a beacon change.
    pub count: u8,
    /// Block ordinary data while announcing/switching.
    pub block_tx: bool,
}

/// Identity of one CSA announcement transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnnouncementId {
    link: LinkIdentity,
    serial: u64,
}

#[derive(Debug)]
struct Countdown<C, T> {
    request: Switch<C, T>,
    identity: AnnouncementId,
    remaining: u8,
    last_beacon: u64,
}

/// Owners returned by a cancellation, completion or quiesced recovery.
#[derive(Debug)]
pub struct Retained<C, T> {
    /// Retired active or starting configuration.
    pub active: Option<Configuration<C, T>>,
    /// Abandoned CSA target and announcement.
    pub target: Option<Switch<C, T>>,
    /// Retired replacement or announcement template.
    pub template: Option<T>,
}

impl<C, T> Retained<C, T> {
    const fn empty() -> Self {
        Self {
            active: None,
            target: None,
            template: None,
        }
    }
}

/// AP lifecycle owner for one MLD link. Caller supplies serialization and
/// ensures exact correlation of firmware completion to published tickets.
#[derive(Debug)]
pub struct ApLink<C, T> {
    identity: LinkIdentity,
    role: Role,
    serial: u64,
    phase: Phase,
    active: Option<Configuration<C, T>>,
    clock: Option<BeaconClock>,
    replacement: Option<T>,
    next: Option<Countdown<C, T>>,
    pending: Option<Ticket>,
    published: bool,
}

impl<C, T> ApLink<C, T> {
    const fn new(identity: LinkIdentity, role: Role) -> Self {
        Self {
            identity,
            role,
            serial: 0,
            phase: Phase::Stopped,
            active: None,
            clock: None,
            replacement: None,
            next: None,
            pending: None,
            published: false,
        }
    }

    /// Exact AP link incarnation; independent of numeric link ID reuse.
    #[must_use = "bind the original AP link to the inventory owner"]
    pub const fn identity(&self) -> LinkIdentity {
        self.identity
    }

    /// Current link phase.
    #[must_use = "the returned phase is not otherwise used"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Exact pending operation and whether its transport has accepted it.
    /// Drivers use this to validate a mapped command before publishing it.
    #[must_use = "correlate hardware publication with the original operation"]
    pub fn pending_operation(&self) -> Option<(Ticket, bool)> {
        self.pending.map(|ticket| (ticket, self.published))
    }

    /// Configured role.
    #[must_use = "the returned role is not otherwise used"]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Whether ordinary data admission is currently permitted by AP policy.
    #[must_use = "the returned admission decision is not otherwise used"]
    pub fn data_allowed(&self) -> bool {
        match self.phase {
            Phase::Running | Phase::Updating => true,
            Phase::Announcing | Phase::SwitchReady => {
                self.next.as_ref().is_some_and(|csa| !csa.request.block_tx)
            }
            _ => false,
        }
    }

    /// Borrow the active configuration; this is not data-admission evidence.
    #[must_use = "the returned configuration is not otherwise used"]
    pub const fn active(&self) -> Option<&Configuration<C, T>> {
        self.active.as_ref()
    }

    /// Identity of the original active beacon producer, distinct from a
    /// subsequent start of the same registered link.
    #[must_use = "bind countdowns to the exact active beacon incarnation"]
    pub const fn beacon_identity(&self) -> Option<BeaconIdentity> {
        match &self.clock {
            Some(clock) => Some(clock.identity()),
            None => None,
        }
    }

    /// Borrow the outstanding beacon update.
    #[must_use = "the returned template is not otherwise used"]
    pub const fn replacement(&self) -> Option<&T> {
        self.replacement.as_ref()
    }

    /// Borrow the outstanding CSA request and retained template owners.
    #[must_use = "the returned request is not otherwise used"]
    pub fn csa(&self) -> Option<&Switch<C, T>> {
        self.next.as_ref().map(|csa| &csa.request)
    }

    /// Identity of the retained CSA, including during switching and recovery.
    #[must_use = "correlate CSA callbacks to the original announcement"]
    pub fn announcement(&self) -> Option<AnnouncementId> {
        self.next.as_ref().map(|csa| csa.identity)
    }

    /// Close admission after an irreversible channel-transition failure.
    ///
    /// Retain both configurations and any pending hardware-owned beacon.
    /// Only actual producer fencing permits reclaiming the link.
    ///
    /// # Errors
    /// The announcement is stale or no channel transition is active.
    pub fn fault_announcement(&mut self, identity: AnnouncementId) -> Result<(), Error> {
        if self.announcement() != Some(identity)
            || !matches!(
                self.phase,
                Phase::Announcing | Phase::SwitchReady | Phase::Switching
            )
        {
            return Err(Error::Stale);
        }
        self.pending = None;
        self.published = false;
        self.phase = Phase::Faulted;
        self.pause_clock();
        Ok(())
    }

    /// Identity of the acknowledged AP start, unchanged by beacon updates.
    #[must_use = "qualify the original running AP incarnation"]
    pub fn beacon_identity(&self) -> Option<BeaconIdentity> {
        self.clock.as_ref().map(BeaconClock::identity)
    }

    /// Borrow the beacon clock to reserve, publish or retire actual beacons.
    /// The lifecycle closes admission during switch, stop and recovery;
    /// already-published receipts may still retire while admission is closed.
    pub const fn clock_mut(&mut self) -> Option<&mut BeaconClock> {
        self.clock.as_mut()
    }

    const fn pause_clock(&mut self) {
        if let Some(clock) = self.clock.as_mut() {
            clock.pause();
        }
    }

    const fn resume_clock(&mut self) {
        if let Some(clock) = self.clock.as_mut() {
            clock.resume();
        }
    }

    fn reserve(&mut self, operation: Operation) -> Result<Ticket, Error> {
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let ticket = Ticket {
            link: self.identity,
            serial: self.serial,
            operation,
        };
        self.pending = Some(ticket);
        Ok(ticket)
    }

    /// Reserve start; preserve the configuration on rejected admission.
    ///
    /// # Errors
    /// Returns the unchanged owner on an invalid phase or identity exhaustion.
    pub fn start(
        &mut self,
        config: Configuration<C, T>,
    ) -> Result<Ticket, (Error, Configuration<C, T>)> {
        if self.phase != Phase::Stopped {
            return Err((Error::State, config));
        }
        let ticket = match self.reserve(Operation::Start) {
            Ok(ticket) => ticket,
            Err(error) => return Err((error, config)),
        };
        self.active = Some(config);
        self.phase = Phase::Starting;
        Ok(ticket)
    }

    /// Reserve a beacon/probe template replacement while running.
    ///
    /// # Errors
    /// Returns the unchanged template on an invalid phase or exhaustion.
    pub fn update(&mut self, template: T) -> Result<Ticket, (Error, T)> {
        if self.phase != Phase::Running {
            return Err((Error::State, template));
        }
        let ticket = match self.reserve(Operation::Update) {
            Ok(ticket) => ticket,
            Err(error) => return Err((error, template)),
        };
        self.replacement = Some(template);
        self.phase = Phase::Updating;
        self.pause_clock();
        Ok(ticket)
    }

    /// Begin CSA after channel-context reservation and announcement-template
    /// preparation succeeded. Counts zero/one do not need a CSA beacon.
    ///
    /// # Errors
    /// Returns the target owner if another transition is active, the
    /// announcement template is missing, or buffering contracts would change.
    pub fn announce(
        &mut self,
        request: Switch<C, T>,
    ) -> Result<AnnouncementId, (Error, Switch<C, T>)> {
        if self.phase != Phase::Running {
            return Err((Error::State, request));
        }
        let Some(active) = self.active.as_ref() else {
            return Err((Error::State, request));
        };
        let Some(clock) = self.clock.as_ref() else {
            return Err((Error::State, request));
        };
        if (request.count > 1 && request.announcement.is_none())
            || active.dtim_period != request.target.dtim_period
            || active.beacon_owner != request.target.beacon_owner
            || active.group_owner != request.target.group_owner
        {
            return Err((Error::Template, request));
        }
        let Some(serial) = self.serial.checked_add(1) else {
            return Err((Error::Exhausted, request));
        };
        let last_beacon = clock.serial;
        self.serial = serial;
        let identity = AnnouncementId {
            link: self.identity,
            serial,
        };
        let remaining = request.count;
        self.phase = if remaining > 1 {
            Phase::Announcing
        } else {
            Phase::SwitchReady
        };
        self.next = Some(Countdown {
            request,
            identity,
            remaining,
            last_beacon,
        });
        if self.phase == Phase::SwitchReady {
            self.pause_clock();
        }
        Ok(identity)
    }

    /// Countdown to put into the next host-transmitted announcement.
    /// Like the reference non-template path, decrement before transmission.
    #[must_use = "the returned count is not otherwise used"]
    pub fn announcement_count(&self) -> Option<u8> {
        if self.phase != Phase::Announcing {
            return None;
        }
        self.next
            .as_ref()
            .map(|csa| csa.remaining.saturating_sub(1))
    }

    /// Retire an actual transmitted CSA announcement, correlated both to
    /// the temporary template and to an exact transmitted beacon receipt.
    ///
    /// Firmware-owned countdown may report the initial template count or
    /// skip intermediate notifications, but never increase the count.
    ///
    /// # Errors
    /// Returns an error for repeated, out-of-order or inconsistent evidence.
    pub fn announcement_transmitted(
        &mut self,
        identity: AnnouncementId,
        beacon: BeaconTicket,
        count: u8,
    ) -> Result<(), Error> {
        let expected = self.announcement_count().ok_or(Error::State)?;
        let clock = self.clock.as_ref().ok_or(Error::State)?;
        let csa = self.next.as_mut().ok_or(Error::State)?;
        if clock.last_transmitted != Some(beacon)
            || identity != csa.identity
            || beacon.serial <= csa.last_beacon
        {
            return Err(Error::Stale);
        }
        if count == 0
            || match clock.owner {
                BeaconOwner::Host => count != expected,
                BeaconOwner::Firmware => count > csa.remaining,
            }
        {
            return Err(Error::State);
        }
        csa.last_beacon = beacon.serial;
        csa.remaining = count;
        if count == 1 {
            self.phase = Phase::SwitchReady;
            self.pause_clock();
        }
        Ok(())
    }

    /// Cancel CSA before the channel-switch command is reserved. The caller
    /// must first retire the announcement template and its producer.
    ///
    /// # Errors
    /// Returns an error if no cancellable CSA exists.
    pub fn cancel_announcement(&mut self) -> Result<Switch<C, T>, Error> {
        if !matches!(self.phase, Phase::Announcing | Phase::SwitchReady) {
            return Err(Error::State);
        }
        if self.clock.as_ref().is_some_and(|clock| clock.published) {
            return Err(Error::Busy);
        }
        self.pause_clock();
        let csa = self.next.take().ok_or(Error::State)?;
        self.phase = Phase::Running;
        self.resume_clock();
        Ok(csa.request)
    }

    /// Reserve the switch after the countdown is complete.
    ///
    /// # Errors
    /// Returns an error unless the switch is ready.
    pub fn switch(&mut self) -> Result<Ticket, Error> {
        if self.phase != Phase::SwitchReady {
            return Err(Error::State);
        }
        let ticket = self.reserve(Operation::Switch)?;
        self.phase = Phase::Switching;
        self.pause_clock();
        Ok(ticket)
    }

    /// Reserve stop, closing admission before submission. An ongoing CSA
    /// is retained until stop confirms that its producers have drained.
    ///
    /// # Errors
    /// Returns an error if another hardware operation is active.
    pub fn stop(&mut self) -> Result<Ticket, Error> {
        if !matches!(
            self.phase,
            Phase::Running | Phase::Announcing | Phase::SwitchReady
        ) {
            return Err(Error::State);
        }
        let ticket = self.reserve(Operation::Stop)?;
        self.phase = Phase::Stopping;
        self.pause_clock();
        Ok(ticket)
    }

    /// Mark transport acceptance of a reserved operation.
    ///
    /// # Errors
    /// Returns an error for a stale or already published ticket.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.pending != Some(ticket) || self.published {
            return Err(Error::Stale);
        }
        self.published = true;
        Ok(())
    }

    fn restore_stop(&mut self) {
        self.phase = self.next.as_ref().map_or(Phase::Running, |csa| {
            if csa.remaining > 1 {
                Phase::Announcing
            } else {
                Phase::SwitchReady
            }
        });
        if self.phase != Phase::SwitchReady {
            self.resume_clock();
        }
    }

    /// Cancel an operation before publication. Returns abandoned owners;
    /// a cancelled switch is still ready to retry.
    ///
    /// # Errors
    /// Returns an error for a stale or published ticket.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<Retained<C, T>, Error> {
        if self.pending != Some(ticket) || self.published {
            return Err(Error::Stale);
        }
        self.pending = None;
        let mut retired = Retained::empty();
        match ticket.operation {
            Operation::Start => {
                self.phase = Phase::Stopped;
                retired.active = self.active.take();
            }
            Operation::Update => {
                self.phase = Phase::Running;
                retired.template = self.replacement.take();
                self.resume_clock();
            }
            Operation::Switch => self.phase = Phase::SwitchReady,
            Operation::Stop => self.restore_stop(),
        }
        Ok(retired)
    }

    /// Close an operation with uncertain external state, retaining every
    /// active resource. Upper-layer teardown may have side effects even
    /// before the first hardware command is published.
    ///
    /// # Errors
    /// The ticket does not own the current operation.
    pub fn fault(&mut self, ticket: Ticket) -> Result<Retained<C, T>, Error> {
        if self.pending != Some(ticket) {
            return Err(Error::Stale);
        }
        self.pending = None;
        self.published = false;
        self.phase = Phase::Faulted;
        self.pause_clock();
        Ok(Retained::empty())
    }

    /// Retire the exact published lifecycle operation. On successful switch,
    /// the adapter must have confirmed the actual target channel context and
    /// retired the old template. On stop it must have drained all producers.
    /// Returns only owners now safe for the caller to reclaim.
    ///
    /// # Errors
    /// Returns an error for stale or unpublished evidence.
    pub fn complete(&mut self, ticket: Ticket, outcome: Outcome) -> Result<Retained<C, T>, Error> {
        if self.pending != Some(ticket) || !self.published {
            return Err(Error::Stale);
        }
        if outcome == Outcome::Applied && self.clock.as_ref().is_some_and(|clock| clock.published) {
            return Err(Error::Busy);
        }
        self.pending = None;
        self.published = false;
        let mut retired = Retained::empty();
        match (ticket.operation, outcome) {
            (_, Outcome::Uncertain) => {
                self.phase = Phase::Faulted;
                self.pause_clock();
            }
            (Operation::Start, Outcome::Applied) => {
                let active = self.active.as_ref().ok_or(Error::State)?;
                self.clock = Some(BeaconClock::new(
                    BeaconIdentity {
                        link: self.identity,
                        start_serial: ticket.serial,
                    },
                    active.dtim_period,
                    active.beacon_owner,
                    active.group_owner,
                ));
                self.phase = Phase::Running;
            }
            (Operation::Start, Outcome::Rejected) => {
                self.phase = Phase::Stopped;
                retired.active = self.active.take();
            }
            (Operation::Update, Outcome::Applied) => {
                let template = self.replacement.take().ok_or(Error::State)?;
                let active = self.active.as_mut().ok_or(Error::State)?;
                retired.template = Some(core::mem::replace(&mut active.template, template));
                self.phase = Phase::Running;
                self.resume_clock();
            }
            (Operation::Update, Outcome::Rejected) => {
                retired.template = self.replacement.take();
                self.phase = Phase::Running;
                self.resume_clock();
            }
            (Operation::Stop, Outcome::Rejected) => self.restore_stop(),
            (Operation::Stop, Outcome::Applied) => {
                self.phase = Phase::Stopped;
                self.clock = None;
                retired.active = self.active.take();
                retired.target = self.next.take().map(|csa| csa.request);
            }
            (Operation::Switch, Outcome::Applied) => {
                let csa = self.next.take().ok_or(Error::State)?;
                self.phase = Phase::Running;
                retired.active = self.active.replace(csa.request.target);
                retired.template = csa.request.announcement;
                self.resume_clock();
            }
            (Operation::Switch, Outcome::Rejected) => self.phase = Phase::SwitchReady,
        }
        Ok(retired)
    }

    /// Consume this incarnation after external proof that all hardware and
    /// asynchronous producers are quiescent, returning retained resources.
    ///
    /// The caller must not invoke this merely because a timeout elapsed.
    #[must_use = "the returned owners require retirement"]
    pub fn reclaim_quiesced(self) -> Retained<C, T> {
        Retained {
            active: self.active,
            target: self.next.map(|csa| csa.request),
            template: self.replacement,
        }
    }
}

/// Association incarnation for shared TIM ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Association {
    interface: NonZeroU64,
    aid: Aid,
    generation: NonZeroU64,
}

impl Association {
    /// Original interface incarnation sharing this association's TIM.
    #[must_use = "route the association to its original AP owner"]
    pub const fn interface(self) -> NonZeroU64 {
        self.interface
    }

    /// AID advertised in this AP's shared TIM.
    #[must_use = "the returned identifier is not otherwise used"]
    pub const fn aid(self) -> Aid {
        self.aid
    }
}

/// AP/GO multi-link owner.
///
/// Each link has independent beacon/CSA progress,
/// with a shared association/TIM authority. Group queues are bound to
/// individual beacon identities rather than duplicated across links.
#[derive(Debug)]
pub struct AccessPoint<C, T, A, L> {
    interface: NonZeroU64,
    role: Role,
    serial: u64,
    links: L,
    associations: A,
    tim: Tim,
    types: PhantomData<(C, T)>,
}

/// Rejected construction preserves all supplied backing owners.
#[derive(Debug)]
pub struct InvalidStorage<A, L> {
    /// Invalid association or link storage.
    pub reason: Error,
    /// Original association storage.
    pub associations: A,
    /// Original link storage.
    pub links: L,
}

impl<C, T, A, L> AccessPoint<C, T, A, L>
where
    A: AsRef<[Option<NonZeroU64>]> + AsMut<[Option<NonZeroU64>]>,
    L: AsRef<[Option<ApLink<C, T>>]> + AsMut<[Option<ApLink<C, T>>]>,
{
    /// Take ownership of empty association and sparse link storage.
    /// Association slots are indexed by AID minus one; link capacity is
    /// chosen by the qualified runtime and independent of numeric MLD IDs.
    ///
    /// # Errors
    /// Invalid association or link storage returns both original containers.
    pub fn new(
        interface: NonZeroU64,
        role: Role,
        associations: A,
        links: L,
    ) -> Result<Self, InvalidStorage<A, L>> {
        let reason = if associations.as_ref().len() > usize::from(super::MAX_AID)
            || associations.as_ref().iter().any(Option::is_some)
        {
            Some(Error::Aid)
        } else if links.as_ref().len() > 15 || links.as_ref().iter().any(Option::is_some) {
            Some(Error::Link)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(InvalidStorage {
                reason,
                associations,
                links,
            });
        }
        Ok(Self {
            interface,
            role,
            serial: 0,
            links,
            associations,
            tim: Tim::new(),
            types: PhantomData,
        })
    }

    fn next_serial(&mut self) -> Result<NonZeroU64, Error> {
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        Ok(serial)
    }

    /// Original interface incarnation.
    #[must_use = "route TIM changes to this exact interface"]
    pub const fn interface(&self) -> NonZeroU64 {
        self.interface
    }

    /// Whether any original shared association still owns an AID.
    #[must_use = "retain the AP until all associations retire"]
    pub fn has_associations(&self) -> bool {
        self.associations.as_ref().iter().any(Option::is_some)
    }

    /// Check that the supplied association still belongs to this AP.
    /// # Errors
    /// Foreign or retired association.
    pub fn validate_association(&self, association: Association) -> Result<(), Error> {
        self.check_association(association).map(|_| ())
    }

    /// Borrow an exact registered link without exposing mutable lifecycle state.
    /// # Errors
    /// Foreign or retired link.
    pub fn link(&self, identity: LinkIdentity) -> Result<&ApLink<C, T>, Error> {
        self.lookup(identity)
    }

    /// Register a fresh link; a reused number gets a new identity.
    /// Legacy and explicit MLD links cannot coexist on one interface.
    ///
    /// # Errors
    /// Busy for duplicate or incompatible mode, Buffer for exhausted
    /// caller capacity, or Exhausted for identity exhaustion.
    pub fn add_link(&mut self, link: LinkId) -> Result<LinkIdentity, Error> {
        if self.links.as_ref().iter().flatten().any(|entry| {
            let other = entry.identity.link;
            other == link || other.get().is_none() || link.get().is_none()
        }) {
            return Err(Error::Busy);
        }
        let index = self
            .links
            .as_ref()
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Buffer)?;
        let identity = LinkIdentity {
            interface: self.interface,
            link,
            generation: self.next_serial()?.get(),
        };
        self.links.as_mut()[index] = Some(ApLink::new(identity, self.role));
        Ok(identity)
    }

    fn link_index(&self, identity: LinkIdentity) -> Result<usize, Error> {
        self.links
            .as_ref()
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|link| link.identity == identity))
            .ok_or(Error::Stale)
    }

    fn lookup(&self, identity: LinkIdentity) -> Result<&ApLink<C, T>, Error> {
        self.links.as_ref()[self.link_index(identity)?]
            .as_ref()
            .ok_or(Error::Stale)
    }

    /// Access the exact registered link; never route by numeric ID alone.
    ///
    /// # Errors
    /// Returns an error for a stale or absent incarnation.
    pub fn link_mut(&mut self, identity: LinkIdentity) -> Result<&mut ApLink<C, T>, Error> {
        let index = self.link_index(identity)?;
        self.links.as_mut()[index].as_mut().ok_or(Error::Stale)
    }

    /// Remove a fully stopped link.
    ///
    /// # Errors
    /// Returns an error for a stale or non-stopped link.
    pub fn remove_link(&mut self, identity: LinkIdentity) -> Result<(), Error> {
        let index = self.link_index(identity)?;
        if self.lookup(identity)?.phase != Phase::Stopped {
            return Err(Error::State);
        }
        self.links.as_mut()[index] = None;
        Ok(())
    }

    /// Remove a link after external proof that all its producers are drained.
    ///
    /// # Errors
    /// Returns an error for a stale or absent link.
    pub fn reclaim_link_quiesced(
        &mut self,
        identity: LinkIdentity,
    ) -> Result<Retained<C, T>, Error> {
        let index = self.link_index(identity)?;
        self.links.as_mut()[index]
            .take()
            .map(ApLink::reclaim_quiesced)
            .ok_or(Error::State)
    }

    /// Register a new AID incarnation. The station registry retains the
    /// returned identity for all later pending-data indications.
    ///
    /// # Errors
    /// Returns an error for an occupied or unsupported AID or exhaustion.
    pub fn associate(&mut self, aid: Aid) -> Result<Association, Error> {
        let index = usize::from(aid.get() - 1);
        if self
            .associations
            .as_ref()
            .get(index)
            .ok_or(Error::Aid)?
            .is_some()
        {
            return Err(Error::Busy);
        }
        let generation = self.next_serial()?;
        self.associations.as_mut()[index] = Some(generation);
        Ok(Association {
            interface: self.interface,
            aid,
            generation,
        })
    }

    fn check_association(&self, association: Association) -> Result<usize, Error> {
        let index = usize::from(association.aid.get() - 1);
        if association.interface != self.interface
            || self.associations.as_ref().get(index) != Some(&Some(association.generation))
        {
            return Err(Error::Stale);
        }
        Ok(index)
    }

    /// Update the shared TIM only for the exact association incarnation.
    ///
    /// # Errors
    /// Returns an error for an absent or stale association.
    pub fn indicate(&mut self, association: Association, pending: bool) -> Result<bool, Error> {
        self.check_association(association)?;
        Ok(self.tim.set(association.aid, pending))
    }

    /// Retire an association after packet/service producers are fenced.
    ///
    /// # Errors
    /// Returns an error for a stale association.
    pub fn disassociate(&mut self, association: Association) -> Result<(), Error> {
        let index = self.check_association(association)?;
        self.tim.set(association.aid, false);
        self.associations.as_mut()[index] = None;
        Ok(())
    }

    /// Encode the TIM for one reserved link beacon from the shared bitmap.
    ///
    /// # Errors
    /// Returns an error for an invalid link/receipt or short destination.
    pub fn write_tim<'b>(
        &self,
        identity: LinkIdentity,
        ticket: BeaconTicket,
        output: &'b mut [u8],
    ) -> Result<&'b mut [u8], Error> {
        let clock = self.lookup(identity)?.clock.as_ref().ok_or(Error::State)?;
        clock.write_tim(ticket, &self.tim, output)
    }

    /// Generate a non-consuming TIM snapshot for firmware template setup.
    ///
    /// # Errors
    /// Returns an error for an invalid link or short destination.
    pub fn preview_tim<'b>(
        &self,
        identity: LinkIdentity,
        pending_group: bool,
        output: &'b mut [u8],
    ) -> Result<&'b mut [u8], Error> {
        let clock = self.lookup(identity)?.clock.as_ref().ok_or(Error::State)?;
        clock.preview_tim(&self.tim, pending_group, output)
    }
}
