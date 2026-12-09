// SPDX-License-Identifier: GPL-2.0-only
//! Module-wide regulatory request ownership, independent of physical grants.
//!
//! Country materialization runs outside Core; the actual current frontend
//! set is invalidated before a new global snapshot becomes visible.

use crate::{
    dispatch::{
        Error, Operation, Result, Socket,
        operations::RegulatoryHint,
        replies::{self, RegChange, RegChangeCommand, RegDomain, RegInitiator, RegScope},
    },
    inventory::{ProfileSource, Registry, WiphyId},
    nl80211::uapi as u,
    regulatory::Environment,
    runtime::production::{
        Accepted, Frontend, GlobalControl, GlobalDevices, GlobalPolicy, Phase, Reservation,
        Response,
    },
};
use core::num::NonZeroU64;

/// Original country materialized by the platform's authenticated database.
/// This identity check does not itself authenticate a domain.
pub trait CountryDomain {
    /// Country associated with these exact ordered rules.
    fn alpha2(&self) -> [u8; 2];
    /// Discovery projection of these same original rules.
    fn report(&self, scope: RegScope) -> RegDomain<'_>;
}

/// Exact pending country request. The family incarnation is never reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CountryTicket {
    family: NonZeroU64,
    serial: NonZeroU64,
    alpha2: [u8; 2],
    cell_base: bool,
}

impl CountryTicket {
    /// Country to resolve in the original verified database.
    #[must_use = "materialize the original requested country"]
    const fn alpha2(self) -> [u8; 2] {
        self.alpha2
    }
}

/// Current or proposed module-wide regulatory policy.
/// A self-managed radio treats this country as a hint, not its own domain.
#[derive(Debug)]
pub struct Snapshot<'a, D> {
    /// Exact country collection.
    pub domain: &'a D,
    /// Full non-reused discovery revision; MAX permanently interrupts dumps.
    pub revision: u64,
    /// Whether the original country request was a cellular hint.
    pub cell_hint: bool,
    /// Indoor evidence, never inferred outdoor evidence.
    pub environment: Environment,
}

/// Why the original frontend must replace its admission policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cause {
    /// An actual user or cellular country transaction completed.
    Country,
    /// The original indoor assertion changed or its owner closed.
    Environment,
}

/// Original global policy transition. All participating frontend owners
/// must invalidate obsolete software admission before this callback
/// returns, and queue any physical work on their own joined queues.
#[derive(Debug)]
pub struct Change<'a, D> {
    /// New policy snapshot.
    pub next: Snapshot<'a, D>,
    /// Separate country and environment changes.
    pub cause: Cause,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Indoor {
    asserted: bool,
    owner: Option<Socket>,
}

impl Indoor {
    const fn environment(self) -> Environment {
        if self.asserted {
            Environment::Indoor
        } else {
            Environment::Unknown
        }
    }

    const fn set(&mut self, asserted: bool, owner: Option<Socket>) {
        self.asserted = asserted;
        if !asserted {
            self.owner = None;
        } else if self.owner.is_none() {
            // Keep the first socket that owns this assertion until it
            // closes or an explicit withdrawal clears the assertion.
            self.owner = owner;
        }
    }
}

/// Original global control owner. No radio list, physical permission or
/// independently mutable discovery cache is kept here.
#[derive(Debug)]
struct Owner<D> {
    family: NonZeroU64,
    serial: u64,
    revision: u64,
    domain: D,
    cell_hint: bool,
    indoor: Indoor,
    committed: u64,
}

impl<D: CountryDomain> Owner<D> {
    /// Establish the authenticated world snapshot before family publication.
    /// # Errors
    /// The supplied domain is not the world domain.
    fn new(family: NonZeroU64, world: D) -> Result<Self> {
        if world.alpha2() != *b"00" {
            return Err(Error::INVALID);
        }
        Ok(Self {
            family,
            serial: 0,
            revision: 1,
            domain: world,
            cell_hint: false,
            indoor: Indoor::default(),
            committed: 0,
        })
    }

    /// Borrow the exact current snapshot.
    const fn snapshot(&self) -> Snapshot<'_, D> {
        Snapshot {
            domain: &self.domain,
            revision: self.revision,
            cell_hint: self.cell_hint,
            environment: self.indoor.environment(),
        }
    }

    /// Reserve a new country request. A newer successfully materialized
    /// country supersedes older results. A failed lookup never invalidates
    /// an earlier valid request. The radio capability gate separately
    /// qualifies cell hints. The router owns the exact linear work receipt.
    /// # Errors
    /// Invalid alpha2 or exhausted non-reused request identity.
    fn begin_country(&mut self, alpha2: [u8; 2], cell_base: bool) -> Result<CountryTicket> {
        if alpha2 != *b"00" && !alpha2.iter().all(u8::is_ascii_uppercase) {
            return Err(Error::INVALID);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::NO_SPACE)?;
        self.serial = serial.get();
        let ticket = CountryTicket {
            family: self.family,
            serial,
            alpha2,
            cell_base,
        };
        Ok(ticket)
    }

    /// Commit only the exact current authenticated candidate. Invalidation
    /// is synchronous and infallible: a frontend that cannot queue its
    /// physical reconfiguration must close its RF admission and fault.
    /// The candidate is never itself a radio grant.
    /// # Errors
    /// Superseded/foreign result, failed materialization, or wrong country.
    fn complete_country(
        &mut self,
        ticket: CountryTicket,
        candidate: Result<D>,
        invalidate: impl FnOnce(Change<'_, D>),
    ) -> Result<bool> {
        if ticket.family != self.family
            || ticket.serial.get() <= self.committed
            || ticket.serial.get() > self.serial
        {
            return Err(Error::STALE);
        }
        let domain = candidate?;
        if domain.alpha2() != ticket.alpha2 {
            return Err(Error::STALE);
        }
        // The loader retains an immutable authenticated database. Repeated
        // selection of the same domain and provenance changes no policy,
        // but still supersedes older pending requests.
        if self.domain.alpha2() == ticket.alpha2 && self.cell_hint == ticket.cell_base {
            self.committed = ticket.serial.get();
            return Ok(false);
        }
        let revision = self.revision.saturating_add(1);
        invalidate(Change {
            next: Snapshot {
                domain: &domain,
                revision,
                cell_hint: ticket.cell_base,
                environment: self.indoor.environment(),
            },
            cause: Cause::Country,
        });
        self.domain = domain;
        self.cell_hint = ticket.cell_base;
        self.revision = revision;
        self.committed = ticket.serial.get();
        Ok(true)
    }

    /// Apply original indoor evidence. Withdrawing indoor evidence does
    /// not establish outdoor operation. An assertion that changes only
    /// ownership needs no RF reconfiguration.
    fn indoor(
        &mut self,
        asserted: bool,
        owner: Option<Socket>,
        invalidate: impl FnOnce(Change<'_, D>),
    ) {
        let old = self.indoor.environment();
        self.indoor.set(asserted, owner);
        if old != self.indoor.environment() {
            self.environment_changed(invalidate);
        }
    }

    /// Release only the exact owning socket incarnation (not a reused
    /// port ID or a socket in another namespace).
    fn socket_closed(&mut self, socket: Socket, invalidate: impl FnOnce(Change<'_, D>)) {
        if self.indoor.owner == Some(socket) {
            self.indoor(false, None, invalidate);
        }
    }

    fn environment_changed(&mut self, invalidate: impl FnOnce(Change<'_, D>)) {
        // Saturation is the existing permanent dump interruption sentinel.
        // Never fail to revoke an environment assertion on socket release.
        self.revision = self.revision.saturating_add(1);
        invalidate(Change {
            next: self.snapshot(),
            cause: Cause::Environment,
        });
    }
}

/// Retain the platform's immutable, authenticated database across the
/// original out-of-lock country lookup. Cloning retains that exact
/// database, not an independently selected authority.
pub trait Loader: Clone {
    /// Owned authenticated country collection.
    type Domain: CountryDomain;

    /// Materialize one country from the original authenticated database.
    /// # Errors
    /// Country missing, malformed or allocation failure.
    fn country(&self, alpha2: [u8; 2]) -> Result<Self::Domain>;
}

/// Exact global request work. It owns no hardware/device lifetime.
#[derive(Debug)]
#[must_use = "execute and complete the original global country request"]
pub struct CountryWork<L> {
    loader: L,
    ticket: CountryTicket,
}

/// Exact original materialization result, not a radio firmware ACK.
#[derive(Debug)]
pub struct CountryCompletion<D> {
    ticket: CountryTicket,
    candidate: Result<D>,
}

impl<L: Loader> CountryWork<L> {
    /// Resolve authenticated country rules outside the common Core lock.
    #[must_use = "complete the original request under Core"]
    pub fn run(self) -> CountryCompletion<L::Domain> {
        CountryCompletion {
            ticket: self.ticket,
            candidate: self.loader.country(self.ticket.alpha2()),
        }
    }
}

/// Actual original radio's regulatory admission owner.
///
/// For self-managed radios a country is a firmware hint; for kernel-managed radios the
/// authenticated domain is an independent ceiling. Neither is permission.
pub trait RadioPolicy<P: ProfileSource, D: CountryDomain> {
    /// This live radio actually advertises cellular hint support.
    fn cellular_hints(&self) -> bool;

    /// Replace the radio's original policy. Invalidate obsolete software
    /// grants synchronously under Core, before returning. Queue physical
    /// reconfiguration on the device's own joined worker; if that cannot
    /// be queued, close admission and fault the original device. Reserved
    /// devices must use the new policy before publishing; closing ones
    /// cannot reopen admission. Do not retain borrowed Core state.
    fn regulatory_changed(
        &mut self,
        registry: &mut Registry<'_, P>,
        wiphy: WiphyId,
        phase: Phase,
        change: &Change<'_, D>,
    );
}

/// Module-wide verified regulatory control, shared by driver families.
/// The router supplies the actual retained frontend set on every change.
pub struct Controller<L: Loader> {
    loader: L,
    owner: Owner<L::Domain>,
}

impl<L: Loader> core::fmt::Debug for Controller<L>
where
    L::Domain: core::fmt::Debug,
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Controller")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl<L: Loader> Controller<L> {
    /// Resolve authenticated world policy before family registration.
    /// # Errors
    /// Original database world domain missing or invalid.
    pub fn new(family: NonZeroU64, loader: L) -> Result<Self> {
        let world = loader.country(*b"00")?;
        Ok(Self {
            loader,
            owner: Owner::new(family, world)?,
        })
    }

    /// Borrow the current original policy while preparing a frontend.
    pub const fn snapshot(&self) -> Snapshot<'_, L::Domain> {
        self.owner.snapshot()
    }
}

fn invalidate<P: ProfileSource, D: CountryDomain, F: RadioPolicy<P, D>>(
    registry: &mut Registry<'_, P>,
    devices: &mut GlobalDevices<'_, F>,
    change: &Change<'_, D>,
) {
    for (id, phase, device) in devices.iter_mut() {
        device.regulatory_changed(registry, id, phase, change);
    }
    registry.discovery_changed();
}

impl<L: Loader> GlobalPolicy for Controller<L> {
    fn supports_global(&self, command: u8) -> bool {
        matches!(command, u::NL80211_CMD_REQ_SET_REG | u::NL80211_CMD_GET_REG)
    }
}

impl<P, B, F, L> GlobalControl<P, B, F> for Controller<L>
where
    P: ProfileSource,
    L: Loader,
    F: Frontend<P, B> + RadioPolicy<P, L::Domain>,
    F::Work: From<CountryWork<L>>,
    F::Completion: TryInto<CountryCompletion<L::Domain>>,
{
    fn reserve(
        &mut self,
        registry: &mut Registry<'_, P>,
        mut devices: GlobalDevices<'_, F>,
        request: Reservation<'_, '_, B>,
    ) -> Result<Accepted<F::Work>> {
        match request.command().operation {
            Operation::RequestReg(RegulatoryHint::Country { alpha2, cell_base }) => {
                if cell_base
                    && !devices
                        .iter()
                        .any(|(_, phase, radio)| phase == Phase::Live && radio.cellular_hints())
                {
                    return Err(Error::UNSUPPORTED);
                }
                let ticket = self.owner.begin_country(alpha2, cell_base)?;
                Ok(Accepted::Execute(
                    CountryWork {
                        loader: self.loader.clone(),
                        ticket,
                    }
                    .into(),
                ))
            }
            Operation::RequestReg(RegulatoryHint::Indoor {
                indoor,
                socket_owner,
            }) => {
                let owner = socket_owner.then_some(request.transport().context.socket);
                self.owner.indoor(indoor, owner, |change| {
                    invalidate(registry, &mut devices, &change);
                });
                Ok(Accepted::Respond(Response::Ack))
            }
            _ => Err(Error::UNSUPPORTED),
        }
    }

    fn complete(
        &mut self,
        registry: &mut Registry<'_, P>,
        mut devices: GlobalDevices<'_, F>,
        completion: F::Completion,
        output: replies::Encoding<'_>,
    ) -> Result<Response> {
        let CountryCompletion { ticket, candidate } =
            completion.try_into().map_err(|_| Error::STALE)?;
        // Cellular support must still come from a live original radio.
        let candidate = if ticket.cell_base
            && !devices
                .iter()
                .any(|(_, phase, radio)| phase == Phase::Live && radio.cellular_hints())
        {
            Err(Error::UNSUPPORTED)
        } else {
            candidate
        };
        if !self.owner.complete_country(ticket, candidate, |change| {
            invalidate(registry, &mut devices, &change);
        })? {
            return Ok(Response::Ack);
        }
        // Encoding/transport is best effort after committing actual policy.
        let event = RegChange {
            command: RegChangeCommand::Global,
            initiator: RegInitiator::User,
            alpha2: ticket.alpha2,
            intersect: false,
            device: None,
        }
        .event(output)
        .ok();
        Ok(event.map_or(Response::Ack, Response::Notify))
    }

    fn regulatory_revision(&self) -> Option<u64> {
        Some(self.snapshot().revision)
    }

    fn regulatory_domain(&self) -> Result<Option<RegDomain<'_>>> {
        let snapshot = self.snapshot();
        Ok(Some(snapshot.domain.report(RegScope::Global {
            cell_hint: snapshot.cell_hint,
        })))
    }

    fn socket_closed(
        &mut self,
        registry: &mut Registry<'_, P>,
        mut devices: GlobalDevices<'_, F>,
        socket: Socket,
    ) {
        self.owner.socket_closed(socket, |change| {
            invalidate(registry, &mut devices, &change);
        });
    }
}
