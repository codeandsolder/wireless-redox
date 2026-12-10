// SPDX-License-Identifier: GPL-2.0-only
//! Boot-scoped ownership of the SoC-global SAWF class table.
//!
//! The shared service-policy authority remains the contract owner. This
//! owner only retains the firmware class configuration and the exact
//! consumers until their original queue and latency obligations retire.

use core::{num::NonZeroU64, ops::DerefMut};
use wireless_mac80211::service_policy::{EntryView, Flow, Ticket as PolicyTicket};

use super::{Binding, Class, ClassId, Extras, Qualification, disable};
use crate::{
    peer::Registry,
    platform_lifecycle::{DevicesDrained, Inventory},
    transport::BootIdentity,
};

/// All class indices in the recovered stock ABI.
pub const CLASS_COUNT: usize = 128;

/// Rejected class ownership operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The original class projection could not be made.
    Projection(super::Error),
    /// Foreign or stale incarnation.
    Identity,
    /// Class is in use with an incompatible wire configuration.
    Conflict,
    /// Publication or retirement is still outstanding.
    Busy,
    /// Class authority is closed pending an original producer fence.
    Closed,
    /// Invalid or exhausted caller storage.
    Storage,
    /// Non-repeating operation identifier exhausted.
    Exhausted,
}

impl From<super::Error> for Error {
    fn from(error: super::Error) -> Self {
        Self::Projection(error)
    }
}

/// Exact consumer of one class on its original `SoC`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Consumer {
    owner: NonZeroU64,
    boot: BootIdentity,
    serial: NonZeroU64,
    class: ClassId,
    policy: PolicyTicket,
}

impl Consumer {
    /// Original shared service contract, not firmware class acceptance.
    #[must_use = "retain the original contract throughout removal"]
    pub const fn policy(self) -> PolicyTicket {
        self.policy
    }

    /// SoC-wide class referenced by this consumer.
    #[must_use = "join the original class owner"]
    pub const fn class(self) -> ClassId {
        self.class
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Retained {
    consumer: Consumer,
    flow: Flow,
    binding: Binding,
    queue_held: bool,
}

// A prevalidated change to the original class consumer's queue dependency.
pub(crate) struct QueueHold<'a> {
    retained: &'a mut Retained,
    held: bool,
}

impl QueueHold<'_> {
    pub(crate) const fn commit(self) {
        self.retained.queue_held = self.held;
    }
}

/// Caller-allocated consumer storage, with no second peer registry.
#[derive(Debug, Default)]
pub struct ConsumerSlot(Option<Retained>);

/// The command which can actually change this firmware class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Install the retained class configuration.
    Create,
    /// Disable after the last original consumer retired.
    Disable,
}

/// One original class publication, retained across transport backpressure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    owner: NonZeroU64,
    boot: BootIdentity,
    serial: NonZeroU64,
    class: ClassId,
    action: Action,
}

impl Ticket {
    /// Original firmware boot.
    #[must_use = "publish only on the original boot transport"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Exact class identity of the command.
    #[must_use = "preserve the original global class identity"]
    pub const fn class(self) -> ClassId {
        self.class
    }

    /// Distinguish class creation from retirement.
    #[must_use = "bind the original command to the transport reservation"]
    pub const fn action(self) -> Action {
        self.action
    }
}

/// Actual transport outcome, never firmware contract acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Definitely reached the original ordered transport doorbell.
    Submitted,
    /// Definitely unpublished, so the exact operation can be retired.
    NotSubmitted,
    /// Uncertain publication, requiring the original boot to be fenced.
    Unknown,
}

/// One caller-allocated slot per wire class index.
#[derive(Debug, Default)]
pub struct ClassSlot {
    config: Option<Class>,
    submitted: bool,
    pending: Option<Ticket>,
}

// The exact table slot stays exclusively borrowed across the CE commit.
// No fallible owner transition remains after the doorbell.
pub(crate) struct Publication<'a> {
    slot: &'a mut ClassSlot,
    ticket: Ticket,
    users: bool,
    closed: bool,
}

impl Publication<'_> {
    pub(crate) const fn commit(self) {
        self.slot.submitted = matches!(self.ticket.action, Action::Create);
        self.slot.pending = None;
        if !self.slot.submitted && !self.users {
            self.slot.config = None;
        }
    }

    pub(crate) const fn cancel(self) {
        self.slot.pending = None;
        if !self.closed && !self.users && !self.slot.submitted {
            self.slot.config = None;
        }
    }
}

/// Retain global class ownership for the exact qualified firmware boot.
///
/// Serialize this owner with the original service-policy, association,
/// queue and transport owners. Storage is provided by the caller so the
/// full class table is never placed on the kernel stack.
#[derive(Debug)]
pub struct Table<S, C> {
    identity: NonZeroU64,
    qualification: Qualification,
    inventory: Inventory,
    classes: S,
    consumers: C,
    serial: u64,
    closed: bool,
}

impl<S: DerefMut<Target = [ClassSlot]>, C: DerefMut<Target = [ConsumerSlot]>> Table<S, C> {
    /// Initialize a fresh original `SoC` class table with empty storage.
    ///
    /// # Errors
    /// Unqualified boot, invalid inventory or nonempty/wrong-sized storage.
    pub fn new(
        identity: NonZeroU64,
        qualification: Qualification,
        inventory: Inventory,
        classes: S,
        consumers: C,
    ) -> Result<Self, Error> {
        if !qualification.classes || !inventory.contains(qualification.boot) {
            return Err(Error::Identity);
        }
        if classes.len() != CLASS_COUNT
            || classes
                .iter()
                .any(|slot| slot.config.is_some() || slot.submitted || slot.pending.is_some())
            || consumers.iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Storage);
        }
        Ok(Self {
            identity,
            qualification,
            inventory,
            classes,
            consumers,
            serial: 0,
            closed: false,
        })
    }

    /// Original firmware boot owning the SoC-wide class namespace.
    #[must_use = "use only the original firmware transport"]
    pub const fn boot(&self) -> BootIdentity {
        self.qualification.boot
    }

    fn next_serial(&self) -> Result<NonZeroU64, Error> {
        self.serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)
    }

    fn index(class: ClassId) -> Result<usize, Error> {
        usize::try_from(class.wire()).map_err(|_| Error::Identity)
    }

    fn users(&self, class: ClassId) -> bool {
        self.consumers
            .iter()
            .any(|slot| slot.0.is_some_and(|entry| entry.consumer.class == class))
    }

    fn consumer_index(&self, consumer: Consumer) -> Result<usize, Error> {
        self.consumers
            .iter()
            .position(|slot| slot.0.is_some_and(|entry| entry.consumer == consumer))
            .ok_or(Error::Identity)
    }

    const fn active(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    /// Join a real installing shared contract to its `SoC` class. Equal wire
    /// configurations may share; different offered-load estimates alone do
    /// not require distinct firmware classes. Incompatible wire settings
    /// cannot overwrite another live consumer's global class.
    ///
    /// # Errors
    /// Invalid projection, duplicate consumer, incompatible class,
    /// pending disable, exhausted storage or closed authority.
    pub fn attach(
        &mut self,
        registry: &Registry<'_>,
        binding: Binding,
        entry: EntryView,
        extras: Extras,
    ) -> Result<Consumer, Error> {
        self.active()?;
        let config = Class::project(self.qualification, registry, binding, entry, extras)?;
        registry
            .tx_revision(binding.route.link)
            .map_err(super::Error::from)?;
        if self.consumers.iter().any(|slot| {
            slot.0.is_some_and(|retained| {
                retained.consumer.policy == entry.ticket || retained.flow == entry.flow
            })
        }) {
            return Err(Error::Busy);
        }
        let index = Self::index(config.id())?;
        let slot = &self.classes[index];
        if slot
            .pending
            .is_some_and(|ticket| ticket.action == Action::Disable)
        {
            return Err(Error::Busy);
        }
        if slot.config.is_some_and(|old| old.words != config.words) {
            return Err(Error::Conflict);
        }
        let free = self
            .consumers
            .iter()
            .position(|slot| slot.0.is_none())
            .ok_or(Error::Storage)?;
        let serial = self.next_serial()?;
        let consumer = Consumer {
            owner: self.identity,
            boot: self.qualification.boot,
            serial,
            class: config.id(),
            policy: entry.ticket,
        };
        self.classes[index].config = Some(config);
        self.consumers[free].0 = Some(Retained {
            consumer,
            flow: entry.flow,
            binding,
            queue_held: false,
        });
        self.serial = serial.get();
        Ok(consumer)
    }

    /// Check that the exact consumer still owns a definitely submitted
    /// class configuration. This is not a class/contract acceptance receipt.
    ///
    /// # Errors
    /// Closed authority or retired/foreign consumer.
    pub fn submitted(&self, consumer: Consumer) -> Result<bool, Error> {
        self.active()?;
        self.consumer_index(consumer)?;
        Ok(self.classes[Self::index(consumer.class)?].submitted)
    }

    pub(crate) fn retain_queue(
        &mut self,
        consumer: Consumer,
        binding: Binding,
    ) -> Result<QueueHold<'_>, Error> {
        if !self.submitted(consumer)? {
            return Err(Error::Busy);
        }
        let index = self.consumer_index(consumer)?;
        let retained = self.consumers[index].0.as_mut().ok_or(Error::Identity)?;
        if retained.binding != binding || retained.queue_held {
            return Err(Error::Busy);
        }
        Ok(QueueHold {
            retained,
            held: true,
        })
    }

    pub(crate) fn release_queue(&mut self, consumer: Consumer) -> Result<QueueHold<'_>, Error> {
        let index = self.consumer_index(consumer)?;
        let retained = self.consumers[index].0.as_mut().ok_or(Error::Identity)?;
        if !retained.queue_held {
            return Err(Error::Identity);
        }
        Ok(QueueHold {
            retained,
            held: false,
        })
    }

    /// Retire the exact original consumer after the actual queue-map and
    /// peer-latency obligations are definitively removed or fenced by their
    /// owners. A desired-only removal request is not sufficient.
    ///
    /// # Errors
    /// Foreign/retired consumer or closed authority requiring a group fence.
    pub fn retire_consumer(&mut self, consumer: Consumer) -> Result<(), Error> {
        self.active()?;
        let index = self.consumer_index(consumer)?;
        if self.consumers[index]
            .0
            .as_ref()
            .is_some_and(|r| r.queue_held)
        {
            return Err(Error::Busy);
        }
        self.consumers[index].0 = None;
        self.clear_unused(consumer.class)
    }

    fn clear_unused(&mut self, class: ClassId) -> Result<(), Error> {
        let users = self.users(class);
        let slot = &mut self.classes[Self::index(class)?];
        if !users && !slot.submitted && slot.pending.is_none() {
            slot.config = None;
        }
        Ok(())
    }

    /// Next dirty class in wire-index order. This is a work selection,
    /// not a polling policy; the upper owner drives it on actual events.
    ///
    /// # Errors
    /// The original class authority is closed.
    pub fn next_dirty(&self) -> Result<Option<ClassId>, Error> {
        self.active()?;
        let users = self
            .consumers
            .iter()
            .filter_map(|slot| slot.0)
            .fold(0u128, |mask, retained| {
                mask | (1u128 << retained.consumer.class.wire())
            });
        Ok(self.classes.iter().find_map(|slot| {
            let config = slot.config?;
            let active = users & (1u128 << config.id().wire()) != 0;
            (slot.pending.is_none() && slot.submitted != active).then_some(config.id())
        }))
    }

    /// Prepare one original absolute class command, if dirty. An empty
    /// class without an installed configuration is a no-op, not a disable.
    /// No state or output is modified on encoding failure.
    ///
    /// # Errors
    /// Closed authority, outstanding ticket, serial exhaustion or short output.
    pub fn prepare(
        &mut self,
        class: ClassId,
        limit: usize,
        out: &mut [u8],
    ) -> Result<Option<Ticket>, Error> {
        self.active()?;
        let index = Self::index(class)?;
        let slot = &self.classes[index];
        if slot.pending.is_some() {
            return Err(Error::Busy);
        }
        let users = self.users(class);
        let action = match (users, slot.submitted) {
            (true, false) => Action::Create,
            (false, true) => Action::Disable,
            _ => return Ok(None),
        };
        let serial = self.next_serial()?;
        match action {
            Action::Create => slot.config.ok_or(Error::Identity)?.encode(limit, out)?,
            Action::Disable => disable(self.qualification, class, limit, out)?,
        };
        let ticket = Ticket {
            owner: self.identity,
            boot: self.qualification.boot,
            serial,
            class,
            action,
        };
        self.classes[index].pending = Some(ticket);
        self.serial = serial.get();
        Ok(Some(ticket))
    }

    /// Check the exact original class transaction at the CE publication
    /// boundary. A last-consumer retirement invalidates a pending create,
    /// but the original unpublished reservation can still be cancelled.
    ///
    /// # Errors
    /// Closed, foreign, stale or superseded publication.
    pub fn validate(&self, ticket: Ticket) -> Result<(), Error> {
        self.active()?;
        let slot = &self.classes[Self::index(ticket.class)?];
        if slot.pending != Some(ticket) {
            return Err(Error::Identity);
        }
        if self.users(ticket.class) != (ticket.action == Action::Create) {
            return Err(Error::Busy);
        }
        Ok(())
    }

    pub(crate) fn authorize(&mut self, ticket: Ticket) -> Result<Publication<'_>, Error> {
        self.validate(ticket)?;
        self.cancellation(ticket)
    }

    pub(crate) fn cancellation(&mut self, ticket: Ticket) -> Result<Publication<'_>, Error> {
        let users = self.users(ticket.class);
        let slot = &mut self.classes[Self::index(ticket.class)?];
        if slot.pending != Some(ticket) {
            return Err(Error::Identity);
        }
        Ok(Publication {
            slot,
            ticket,
            users,
            closed: self.closed,
        })
    }

    /// Retire a definitely completed transport transaction. Only the CE
    /// commit path may report Submitted. Unknown publication closes the
    /// whole original table; no retry or class-ID reuse is permitted.
    ///
    /// # Errors
    /// Foreign or already retired ticket, stale publication or closed authority.
    pub fn finish(&mut self, ticket: Ticket, outcome: Outcome) -> Result<(), Error> {
        match outcome {
            Outcome::Submitted => self.authorize(ticket)?.commit(),
            Outcome::NotSubmitted => self.cancellation(ticket)?.cancel(),
            Outcome::Unknown => {
                let index = Self::index(ticket.class)?;
                if self.classes[index].pending != Some(ticket) {
                    return Err(Error::Identity);
                }
                self.closed = true;
                self.classes[index].pending = None;
            }
        }
        Ok(())
    }

    /// Close admission before the original group stops its producers.
    pub const fn close(&mut self) {
        self.closed = true;
    }

    /// Retire all class and consumer state only after the actual original
    /// physical group's producers and per-device command owners drain.
    ///
    /// # Errors
    /// Fence belongs to a different physical group or epoch.
    pub fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Error> {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(Error::Identity);
        }
        self.closed = true;
        for slot in self.classes.iter_mut() {
            *slot = ClassSlot::default();
        }
        for slot in self.consumers.iter_mut() {
            *slot = ConsumerSlot::default();
        }
        Ok(())
    }
}
