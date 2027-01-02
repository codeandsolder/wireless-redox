// SPDX-License-Identifier: GPL-2.0-only
//! Retained platform interface ownership across unlocked create/retire work.
//!
//! The inventory owns identities, visibility and operational activation.
//! This table only owns the actual platform resources and fences their
//! transfer. Metadata stays reachable by terminal callbacks while the
//! original registration is temporarily in external work.

use crate::{
    dispatch::{Error, Result, Socket},
    inventory::{
        Activation, InterfaceId, LinkId, LinkNumber, LinkSpec, Namespace, ProfileSource, Registry,
    },
};

#[derive(Clone, Copy, Debug)]
enum LegacyLink {
    Absent,
    Live(LinkId),
    Closing(LinkId),
}

/// Original administrative activation retained independently of Linux host
/// registration and role-specific firmware resources.
///
/// The registry owns visibility and radio capacity; host join and physical
/// drain are distinct.
#[derive(Debug)]
pub struct Admin {
    id: InterfaceId,
    activation: Option<Activation>,
    legacy: LegacyLink,
    stopping: bool,
    host_joined: bool,
    closed: bool,
}

impl Admin {
    /// Start with the actual registered interface down.
    #[must_use = "retain the original administrative activation owner"]
    pub const fn new(id: InterfaceId) -> Self {
        Self {
            id,
            activation: None,
            legacy: LegacyLink::Absent,
            stopping: false,
            host_joined: true,
            closed: false,
        }
    }

    /// The original activation, including while its producers drain.
    #[must_use = "retain the exact activation until physical retirement"]
    pub const fn activation(&self) -> Option<Activation> {
        self.activation
    }

    /// Whether the original host FIFO and callbacks joined.
    #[must_use = "do not treat host drainage as physical retirement"]
    pub const fn host_joined(&self) -> bool {
        self.host_joined
    }

    /// Whether original inventory visibility has been closed.
    #[must_use = "retain the original interface after closure"]
    pub const fn closed(&self) -> bool {
        self.closed
    }

    /// Validate the actual original administrative owner before any
    /// role-specific preparation.
    ///
    /// # Errors
    /// Closed or still owns the previous activation/host join.
    pub const fn check_start(&self) -> Result<()> {
        if self.closed {
            return Err(Error::NO_DEVICE);
        }
        if self.activation.is_some() || !self.host_joined || self.stopping {
            return Err(Error::BUSY);
        }
        Ok(())
    }

    /// Reserve the original administrative activation before role setup.
    ///
    /// # Errors
    /// Closed, still active or a registry capacity/identity failure.
    pub fn start<P: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, P>,
    ) -> Result<Activation> {
        self.check_start()?;
        let active = registry.start(self.id)?;
        self.activation = Some(active);
        Ok(active)
    }

    /// Start a single-link interface with its registered radio and address.
    /// The logical link has no channel or beacon interval until role setup.
    /// Publish the activation separately after native admission succeeds.
    ///
    /// # Errors
    /// Closed, already active, or no capacity for the activation or link.
    pub fn start_legacy<P: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, P>,
        namespace: Namespace,
    ) -> Result<()> {
        self.check_start()?;
        let view = registry.terminal_interface(namespace, self.id)?;
        let active = self.start(registry)?;
        let spec = LinkSpec {
            number: LinkNumber::Legacy,
            radio: view.spec.radio,
            address: view.spec.address,
            channel: None,
            beacon_interval: None,
        };
        let link = match registry.reserve_link(active, spec) {
            Ok(link) => link,
            Err(error) => {
                self.rollback_start(registry)?;
                return Err(error.into());
            }
        };
        if let Err(error) = registry.publish_link(link) {
            registry.cancel_link(link)?;
            self.rollback_start(registry)?;
            return Err(error.into());
        }
        self.legacy = LegacyLink::Live(link);
        Ok(())
    }

    fn rollback_start<P: ProfileSource>(&mut self, registry: &mut Registry<'_, P>) -> Result<()> {
        self.stop(registry)?;
        if !self.finish(registry, true)? {
            return Err(Error::BUSY);
        }
        Ok(())
    }

    /// The link is hidden from new operations but retained for draining.
    #[must_use = "drain the role-specific resources before retiring a closed link"]
    pub const fn legacy_closing(&self) -> bool {
        matches!(self.legacy, LegacyLink::Closing(_))
    }

    fn close_legacy<P: ProfileSource>(&mut self, registry: &mut Registry<'_, P>) -> Result<()> {
        if let LegacyLink::Live(link) = self.legacy {
            registry.close_link(link)?;
            self.legacy = LegacyLink::Closing(link);
        }
        Ok(())
    }

    /// Commit only after the actual administrative role setup, not an
    /// association or RF grant. The caller opens the host endpoint next.
    ///
    /// # Errors
    /// No original reservation, closed or stale activation.
    pub fn publish<P: ProfileSource>(&mut self, registry: &mut Registry<'_, P>) -> Result<()> {
        if self.closed || self.stopping {
            return Err(Error::BUSY);
        }
        registry.publish_start(self.activation.ok_or(Error::STALE)?)?;
        self.host_joined = false;
        Ok(())
    }

    /// Close ordinary activation admission before joining any producer.
    /// Repeated host down callbacks retain the same original token.
    ///
    /// # Errors
    /// Stale or inconsistent original inventory state.
    pub fn stop<P: ProfileSource>(&mut self, registry: &mut Registry<'_, P>) -> Result<()> {
        if let Some(active) = self.activation
            && !self.stopping
        {
            registry.stop(active)?;
            self.stopping = true;
        }
        self.close_legacy(registry)
    }

    /// Permanently hide this original interface; the host and physical
    /// registrations remain owned until each independent join completes.
    ///
    /// # Errors
    /// Stale or inconsistent original inventory state.
    pub fn close<P: ProfileSource>(&mut self, registry: &mut Registry<'_, P>) -> Result<()> {
        if !self.closed {
            registry.close_interface(self.id)?;
            self.closed = true;
            self.stopping = self.activation.is_some();
        }
        self.close_legacy(registry)
    }

    /// Actual host FIFO/worker join, including an unpublished rollback.
    pub const fn joined(&mut self) {
        self.host_joined = true;
    }

    /// A role-specific owner may retire its dependent links only after
    /// the original activation has closed and its host producers joined.
    #[must_use = "do not retire dependencies of a live or unjoined activation"]
    pub const fn can_finish(&self) -> bool {
        self.activation.is_none() || (self.stopping && self.host_joined)
    }

    /// Release the original operational capacity only after the real
    /// host join and all dependent role/physical owners have drained.
    /// A still-retained link or incomplete join is pending, not success.
    ///
    /// # Errors
    /// Stale or inconsistent original inventory state.
    pub fn finish<P: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, P>,
        physical_drained: bool,
    ) -> Result<bool> {
        let Some(active) = self.activation else {
            return Ok(true);
        };
        if !self.can_finish() || !physical_drained {
            return Ok(false);
        }
        match self.legacy {
            LegacyLink::Live(_) => return Ok(false),
            LegacyLink::Closing(link) => {
                registry.retire_link_drained(link)?;
                self.legacy = LegacyLink::Absent;
            }
            LegacyLink::Absent => (),
        }
        match registry.stopped_drained(active) {
            Ok(()) => (),
            Err(crate::inventory::Error::Busy) => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        self.activation = None;
        self.stopping = false;
        Ok(true)
    }
}

#[derive(Debug)]
enum State<C, L> {
    Creating,
    Private(C),
    Live(L),
    Cleaning(Kind),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Private,
    Live,
}

/// Original resources being retired, not a second interface inventory.
#[derive(Debug)]
pub enum Resource<C, L> {
    /// An unpublished creation (including a partially installed device).
    Private(C),
    /// A published original registration.
    Live(L),
}

impl<C, L> Resource<C, L> {
    const fn kind(&self) -> Kind {
        match self {
            Self::Private(_) => Kind::Private,
            Self::Live(_) => Kind::Live,
        }
    }
}

/// A non-cloneable receipt for the original creation.
#[derive(Debug)]
#[must_use = "join this original interface creation with its retained record"]
pub struct Create<C> {
    id: InterfaceId,
    owner: C,
}

impl<C> Create<C> {
    /// Original inventory identity.
    #[must_use = "route work to the original interface"]
    pub const fn id(&self) -> InterfaceId {
        self.id
    }

    /// The actual platform owner, for execution outside serialization.
    pub const fn owner_mut(&mut self) -> &mut C {
        &mut self.owner
    }
}

/// Non-cloneable exact original cleanup receipt.
#[derive(Debug)]
#[must_use = "join or return the original cleanup owner"]
pub struct Cleanup<C, L> {
    id: InterfaceId,
    resource: Resource<C, L>,
}

impl<C, L> Cleanup<C, L> {
    /// Original inventory identity.
    #[must_use = "retire the original interface"]
    pub const fn id(&self) -> InterfaceId {
        self.id
    }

    /// Actual original resources for unlocked execution.
    pub const fn resource_mut(&mut self) -> &mut Resource<C, L> {
        &mut self.resource
    }

    /// Actual original resources for terminal validation.
    pub const fn resource(&self) -> &Resource<C, L> {
        &self.resource
    }
}

/// Persistent platform metadata and the resource transfer state for one
/// original interface. Metadata is not a second operational state machine.
#[derive(Debug)]
pub struct Record<M, C, L> {
    id: InterfaceId,
    socket: Option<Socket>,
    closing: bool,
    state: State<C, L>,
    /// Platform-owned data required even when external work owns the child.
    pub metadata: M,
}

impl<M, C, L> Record<M, C, L> {
    /// Original inventory identity.
    #[must_use = "route to the exact interface"]
    pub const fn id(&self) -> InterfaceId {
        self.id
    }

    /// Exact socket lifetime if the interface is socket-owned.
    #[must_use = "compare complete socket incarnation"]
    pub const fn socket(&self) -> Option<Socket> {
        self.socket
    }

    /// Whether new work is barred.
    #[must_use = "do not admit work after closure"]
    pub const fn closing(&self) -> bool {
        self.closing
    }

    /// Original registered platform owner, only for live admission.
    pub const fn live(&self) -> Option<&L> {
        if self.closing {
            return None;
        }
        match &self.state {
            State::Live(owner) => Some(owner),
            _ => None,
        }
    }

    /// Retained live registration, even after closure, when not in work.
    pub const fn retained_live(&self) -> Option<&L> {
        match &self.state {
            State::Live(owner) => Some(owner),
            _ => None,
        }
    }

    /// Does this record own a published interface? True also during
    /// external removal, when the platform callbacks still need metadata.
    #[must_use = "retain terminal routing through external work"]
    pub const fn published(&self) -> bool {
        matches!(self.state, State::Live(_) | State::Cleaning(Kind::Live))
    }

    /// An external worker currently owns the original resource.
    #[must_use = "do not retire before original work rejoins"]
    pub const fn in_flight(&self) -> bool {
        matches!(self.state, State::Creating | State::Cleaning(_))
    }
}

/// Fixed caller-owned interface slots. No allocation during command
/// reservation, publication, close or terminal joins.
#[derive(Debug)]
pub struct Owners<M, C, L, S> {
    slots: S,
    closed: bool,
    marker: core::marker::PhantomData<(M, C, L)>,
}

impl<M, C, L, S: AsRef<[Option<Record<M, C, L>>]> + AsMut<[Option<Record<M, C, L>>]>>
    Owners<M, C, L, S>
{
    /// Initialize private, empty storage.
    ///
    /// # Errors
    /// Storage must be empty.
    pub fn new(slots: S) -> Result<Self> {
        if slots.as_ref().iter().any(Option::is_some) {
            return Err(Error::INVALID);
        }
        Ok(Self {
            slots,
            closed: false,
            marker: core::marker::PhantomData,
        })
    }

    /// Check capacity before reserving an external inventory identity.
    ///
    /// # Errors
    /// Device closed or all original records retained.
    pub fn check_capacity(&self) -> Result<()> {
        if self.closed {
            return Err(Error::NO_DEVICE);
        }
        if self.slots.as_ref().iter().all(Option::is_some) {
            return Err(Error::NO_SPACE);
        }
        Ok(())
    }

    /// Retain the original metadata and issue the single creation receipt.
    ///
    /// # Errors
    /// Closed, duplicate or full; return both incoming owners unchanged.
    pub fn reserve(
        &mut self,
        id: InterfaceId,
        socket: Option<Socket>,
        metadata: M,
        owner: C,
    ) -> core::result::Result<Create<C>, (Error, M, C)> {
        if let Err(error) = self.check_capacity() {
            return Err((error, metadata, owner));
        }
        if self.get(id).is_ok() {
            return Err((Error::BUSY, metadata, owner));
        }
        let Some(slot) = self.slots.as_mut().iter_mut().find(|slot| slot.is_none()) else {
            return Err((Error::NO_SPACE, metadata, owner));
        };
        *slot = Some(Record {
            id,
            socket,
            closing: false,
            state: State::Creating,
            metadata,
        });
        Ok(Create { id, owner })
    }

    fn index(&self, id: InterfaceId) -> Result<usize> {
        self.slots
            .as_ref()
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|record| record.id == id))
            .ok_or(Error::STALE)
    }

    /// Exact retained record, including while its original work is away.
    ///
    /// # Errors
    /// Unknown or stale identity.
    pub fn get(&self, id: InterfaceId) -> Result<&Record<M, C, L>> {
        self.slots.as_ref()[self.index(id)?]
            .as_ref()
            .ok_or(Error::STALE)
    }

    /// Exact retained record for terminal metadata updates.
    ///
    /// # Errors
    /// Unknown or stale identity.
    pub fn get_mut(&mut self, id: InterfaceId) -> Result<&mut Record<M, C, L>> {
        let index = self.index(id)?;
        self.slots.as_mut()[index].as_mut().ok_or(Error::STALE)
    }

    /// All original records, including non-visible and in-flight work.
    pub fn iter(&self) -> impl Iterator<Item = &Record<M, C, L>> {
        self.slots.as_ref().iter().flatten()
    }

    /// All original records for serialized terminal metadata updates.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Record<M, C, L>> {
        self.slots.as_mut().iter_mut().flatten()
    }

    /// Empty only after every original receipt and record retired.
    #[must_use = "join all original work before device retirement"]
    pub fn drained(&self) -> bool {
        self.iter().next().is_none()
    }

    /// Request closure of the exact original interface. The caller closes
    /// the inventory and dependent producers before retiring published work.
    ///
    /// # Errors
    /// Unknown or stale identity.
    pub fn close(&mut self, id: InterfaceId) -> Result<()> {
        self.get_mut(id)?.closing = true;
        Ok(())
    }

    /// Close all interface records belonging to exactly this socket lifetime.
    /// No notification or physical operation executes under serialization.
    pub fn close_socket(&mut self, socket: Socket) {
        for record in self.slots.as_mut().iter_mut().flatten() {
            if record.socket == Some(socket) {
                record.closing = true;
            }
        }
    }

    /// Close the device permanently and mark all original children.
    pub fn close_all(&mut self) {
        self.closed = true;
        for record in self.slots.as_mut().iter_mut().flatten() {
            record.closing = true;
        }
    }

    /// Join the original creation result. No publication after closure.
    /// On successful publication leave the now-empty creation receipt in
    /// the caller's slot for destruction outside the shared lock. Failure
    /// retains the original resource in this table for explicit cleanup;
    /// a stale receipt stays in the caller's slot unchanged.
    ///
    /// # Errors
    /// Stale receipt, device/socket closed, execution or publication failure.
    pub fn join_create(
        &mut self,
        receipt: &mut Option<Create<C>>,
        executed: Result<()>,
        publish: impl FnOnce(&mut M, &mut C) -> Result<L>,
    ) -> Result<()> {
        let create = receipt.as_mut().ok_or(Error::INVALID)?;
        let record = self.get_mut(create.id)?;
        if !matches!(record.state, State::Creating) {
            return Err(Error::STALE);
        }
        let result = if record.closing {
            Err(Error::NO_DEVICE)
        } else {
            executed.and_then(|()| publish(&mut record.metadata, &mut create.owner))
        };
        match result {
            Ok(owner) => {
                record.state = State::Live(owner);
                Ok(())
            }
            Err(error) => {
                let create = receipt.take().ok_or(Error::INVALID)?;
                record.closing = true;
                record.state = State::Private(create.owner);
                Err(error)
            }
        }
    }

    /// Select a closed original owner ready for external cleanup. An
    /// in-flight create/cleanup is not a second work item.
    pub fn next_cleanup(&self) -> Option<InterfaceId> {
        self.iter()
            .find(|record| {
                record.closing && matches!(record.state, State::Private(_) | State::Live(_))
            })
            .map(Record::id)
    }

    /// Transfer the exact original resource to one cleanup worker. The
    /// record and metadata remain for terminal callbacks.
    ///
    /// # Errors
    /// Stale, still live, or original work already in flight.
    pub fn take_cleanup(&mut self, id: InterfaceId) -> Result<Cleanup<C, L>> {
        let record = self.get_mut(id)?;
        if !record.closing {
            return Err(Error::BUSY);
        }
        let kind = match record.state {
            State::Private(_) => Kind::Private,
            State::Live(_) => Kind::Live,
            _ => return Err(Error::BUSY),
        };
        let resource = match core::mem::replace(&mut record.state, State::Cleaning(kind)) {
            State::Private(owner) => Resource::Private(owner),
            State::Live(owner) => Resource::Live(owner),
            _ => return Err(Error::STALE),
        };
        Ok(Cleanup { id, resource })
    }

    /// Return the original resource after partial/failed cleanup. A stale
    /// receipt stays with its caller; no owner is dropped under the lock.
    ///
    /// # Errors
    /// Missing or mismatched cleanup receipt.
    pub fn return_cleanup(&mut self, receipt: &mut Option<Cleanup<C, L>>) -> Result<()> {
        let cleanup = receipt.as_ref().ok_or(Error::INVALID)?;
        let record = self.get_mut(cleanup.id)?;
        if !matches!(record.state, State::Cleaning(kind) if kind == cleanup.resource.kind()) {
            return Err(Error::STALE);
        }
        let cleanup = receipt.take().ok_or(Error::INVALID)?;
        record.state = match cleanup.resource {
            Resource::Private(owner) => State::Private(owner),
            Resource::Live(owner) => State::Live(owner),
        };
        Ok(())
    }

    /// Retire the record only after the actual external resource and
    /// inventory have joined. The caller validates/commits that boundary
    /// with the provided closure. On failure restore the original resource
    /// for retry. On success both metadata and now-retired cleanup receipt
    /// are returned to the caller for destruction outside serialization.
    ///
    /// # Errors
    /// Missing/foreign work or original retirement not complete.
    pub fn finish_cleanup(
        &mut self,
        receipt: &mut Option<Cleanup<C, L>>,
        finish: impl FnOnce(&mut M, &mut Resource<C, L>) -> Result<()>,
    ) -> Result<M> {
        let cleanup = receipt.as_mut().ok_or(Error::INVALID)?;
        let index = self.index(cleanup.id)?;
        let record = self.slots.as_mut()[index].as_mut().ok_or(Error::STALE)?;
        if !matches!(record.state, State::Cleaning(kind) if kind == cleanup.resource.kind()) {
            return Err(Error::STALE);
        }
        if let Err(error) = finish(&mut record.metadata, &mut cleanup.resource) {
            self.return_cleanup(receipt)?;
            return Err(error);
        }
        let record = self.slots.as_mut()[index].take().ok_or(Error::STALE)?;
        Ok(record.metadata)
    }
}
