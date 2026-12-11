// SPDX-License-Identifier: GPL-2.0-only
//! Host-owned SAWF dynamic MSDUQ assignments.
//!
//! Firmware reports geometry, not the class or original policy. Keep the
//! independent class association and packet obligations in a bounded table;
//! the existing peer registry owns the geometry and association lifetime.

use core::{num::NonZeroU64, ops::DerefMut};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::service_policy::{
    Authority, Operation, OperationKind, Phase, Slot, Ticket as PolicyTicket,
};

use super::{
    Binding, ClassId, DynamicGeometry, Qualification, QueueKind, QueueLayout, class_owner,
    queue_owner::{Error, PacketPublication, PacketReceipt, PacketRetirementError},
};
use crate::{
    peer::{LinkId, Registry},
    platform_lifecycle::{DevicesDrained, Inventory},
    transport::BootIdentity,
};

/// Independently qualified source of the actual traffic identifier.
/// The TCL host selector is not necessarily the on-air QoS TID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TidRouting {
    /// Host selector determines the actual QoS TID.
    Host,
    /// Firmware queue mapping determines the actual QoS TID.
    Mapped,
    /// Class configuration determines the actual QoS TID independently
    /// of the selected host/firmware queue.
    Class,
}

/// Qualified dynamic queue ABI and physical lifetime for one image/boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    /// Original independent class/queue qualification and units.
    pub qualification: Qualification,
    /// Actual negotiated firmware queue geometry.
    pub layout: QueueLayout,
    /// Original mapping notifications are ordered with the peer lifecycle
    /// and describe stable geometry of that mapped peer incarnation.
    pub ordered_geometry: bool,
    /// Terminal packet retirement drains the original dynamic slot's
    /// class effects; no other firmware assignment remains on reuse.
    pub terminal_reuse: bool,
    /// Actual qualified on-air TID semantics.
    pub tid_routing: TidRouting,
}

impl Profile {
    pub(crate) const fn supported(self) -> bool {
        self.qualification.classes
            && self.qualification.queues
            && self.ordered_geometry
            && self.terminal_reuse
    }

    fn eligible(self, tid: Tid, queue: u8, geometry: DynamicGeometry) -> bool {
        match self.tid_routing {
            TidRouting::Host => queue % 8 == tid.get(),
            TidRouting::Mapped => geometry.mapped_tid == tid,
            TidRouting::Class => true,
        }
    }
}

/// Non-repeating host allocation tied to the original class consumer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Assignment {
    owner: NonZeroU64,
    boot: BootIdentity,
    slot: usize,
    serial: NonZeroU64,
    consumer: class_owner::Consumer,
}

impl Assignment {
    /// Exact original shared policy ticket.
    #[must_use = "retain through the original queue retirement"]
    pub const fn policy(self) -> PolicyTicket {
        self.consumer.policy()
    }
}

/// Exact dynamic TX selection, not a generic caller-controlled metadata
/// override. Revalidate it at the actual TCL doorbell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    assignment: Assignment,
    link: LinkId,
    revision: u64,
    tid: Tid,
    host_queue: u8,
    geometry: DynamicGeometry,
}

impl Selection {
    /// Exact original boot, link incarnation and association revision.
    #[must_use = "compare with the original captured TX route"]
    pub const fn route(self) -> (BootIdentity, LinkId, u64) {
        (self.assignment.boot, self.link, self.revision)
    }

    /// The original shared classified TID.
    #[must_use = "compare with the original packet classification"]
    pub const fn tid(self) -> Tid {
        self.tid
    }

    /// Actual host queue selector in the stock 16..31 range.
    #[must_use = "encode only this original allocation"]
    pub const fn host_queue(self) -> u8 {
        self.host_queue
    }

    /// Actual firmware class associated by the original host allocation.
    #[must_use = "encode the original class, not the queue type"]
    pub const fn class(self) -> ClassId {
        self.assignment.consumer.class()
    }

    /// Actual firmware geometry, independent of host class ownership.
    #[must_use = "retain exact original firmware queue geometry"]
    pub const fn geometry(self) -> DynamicGeometry {
        self.geometry
    }
}

/// One original dynamic-queue packet or TSO aggregate receipt.
pub type TxReceipt = PacketReceipt<Selection>;
/// Exclusive dynamic-queue publication guard.
pub type TxPublication<'a> = PacketPublication<'a, Selection>;
/// Failed retirement retains the unique receipt.
pub type TxRetirementError = PacketRetirementError<Selection>;

#[derive(Debug)]
struct Retained {
    binding: Binding,
    selection: Selection,
    inflight: u32,
}

/// Bounded caller-allocated slot. No separate firmware peer namespace.
#[derive(Debug, Default)]
pub struct AssignmentSlot(Option<Retained>);

/// One host allocation table per qualified physical boot.
#[derive(Debug)]
pub struct Table<S> {
    identity: NonZeroU64,
    profile: Profile,
    inventory: Inventory,
    slots: S,
    serial: u64,
    closed: bool,
}

impl<S: DerefMut<Target = [AssignmentSlot]>> Table<S> {
    /// Create an empty, qualified boot-owned assignment table.
    ///
    /// # Errors
    /// Unsupported lifetime or invalid inventory/storage.
    pub fn new(
        identity: NonZeroU64,
        profile: Profile,
        inventory: Inventory,
        slots: S,
    ) -> Result<Self, Error> {
        if !profile.supported() {
            return Err(Error::Unsupported);
        }
        if !inventory.contains(profile.qualification.boot)
            || slots.iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Identity);
        }
        Ok(Self {
            identity,
            profile,
            inventory,
            slots,
            serial: 0,
            closed: false,
        })
    }

    /// Original qualified profile.
    #[must_use = "compare with the original transport profile"]
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Original physical producer.
    #[must_use = "compare against original transport and class table"]
    pub const fn boot(&self) -> BootIdentity {
        self.profile.qualification.boot
    }

    const fn active(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    fn retained(&self, assignment: Assignment) -> Result<&Retained, Error> {
        if assignment.owner != self.identity || assignment.boot != self.boot() {
            return Err(Error::Identity);
        }
        self.slots
            .get(assignment.slot)
            .and_then(|slot| slot.0.as_ref())
            .filter(|retained| retained.selection.assignment == assignment)
            .ok_or(Error::Identity)
    }

    fn choose(
        &self,
        registry: &Registry<'_>,
        binding: Binding,
        tid: Tid,
    ) -> Result<(u8, DynamicGeometry), Error> {
        let mut occupied = 0u16;
        for retained in self.slots.iter().filter_map(|slot| slot.0.as_ref()) {
            if retained.binding.route.link == binding.route.link {
                occupied |= 1 << (retained.selection.host_queue - 16);
            }
        }
        // Prefer original host TID, then original mapped TID, then any
        // slot permitted by the image's qualified on-air TID semantics.
        (16..32u8)
            .filter_map(|queue| {
                if occupied & (1 << (queue - 16)) != 0 {
                    return None;
                }
                let geometry =
                    registry.sawf_dynamic_geometry(binding.route.link, self.profile, queue)?;
                self.profile
                    .eligible(tid, queue, geometry)
                    .then_some((queue, geometry))
            })
            .min_by_key(|(queue, geometry)| {
                (queue % 8 != tid.get(), geometry.mapped_tid != tid, *queue)
            })
            .ok_or(Error::Full)
    }

    /// Associate a free observed physical slot with the original submitted
    /// class and installing shared operation. No firmware class is inferred
    /// from geometry and this does not accept the shared contract.
    ///
    /// # Errors
    /// Foreign or stale class/policy/peer, unqualified geometry or exhausted slots.
    pub fn assign<A, C, U>(
        &mut self,
        authority: &Authority<A>,
        classes: &mut class_owner::Table<C, U>,
        registry: &mut Registry<'_>,
        binding: Binding,
        operation: Operation,
        consumer: class_owner::Consumer,
    ) -> Result<Assignment, Error>
    where
        A: DerefMut<Target = [Slot]>,
        C: DerefMut<Target = [class_owner::ClassSlot]>,
        U: DerefMut<Target = [class_owner::ConsumerSlot]>,
    {
        self.active()?;
        let entry = authority.operation_view(operation).map_err(Error::Policy)?;
        let class = binding.check(self.profile.qualification, registry, entry)?;
        if operation.kind() != OperationKind::Install
            || classes.boot() != self.boot()
            || consumer.policy() != entry.ticket
            || consumer.class() != class
            || binding.route.mld.is_some()
        {
            return Err(Error::Identity);
        }
        let first = !self
            .slots
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|retained| retained.binding.route.link == binding.route.link);
        let slot = self
            .slots
            .iter()
            .position(|slot| slot.0.is_none())
            .ok_or(Error::Full)?;
        let (host_queue, geometry) = self.choose(registry, binding, entry.flow.tid)?;
        let revision = registry
            .tx_revision(binding.route.link)
            .map_err(super::Error::from)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Full)?;
        let hold = classes
            .retain_queue(consumer, binding)
            .map_err(Error::Class)?;
        if first {
            registry
                .retain_sawf_queues(binding.route, revision, QueueKind::Dynamic)
                .map_err(super::Error::from)?;
        }
        let assignment = Assignment {
            owner: self.identity,
            boot: self.boot(),
            slot,
            serial,
            consumer,
        };
        self.slots[slot].0 = Some(Retained {
            binding,
            selection: Selection {
                assignment,
                link: binding.route.link,
                revision,
                tid: entry.flow.tid,
                host_queue,
                geometry,
            },
            inflight: 0,
        });
        self.serial = serial.get();
        hold.commit();
        Ok(assignment)
    }

    /// Return original assignment only when its shared contract is active,
    /// the actual association is unchanged, and the physical slot still has
    /// the exact observed geometry.
    ///
    /// # Errors
    /// Stale assignment, absent or uncertain geometry or inactive policy.
    pub fn select<A: DerefMut<Target = [Slot]>>(
        &self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        assignment: Assignment,
    ) -> Result<Selection, Error> {
        self.active()?;
        let retained = self.retained(assignment)?;
        let selection = retained.selection;
        let entry = authority.view(assignment.policy()).map_err(Error::Policy)?;
        let class = retained
            .binding
            .check(self.profile.qualification, registry, entry)?;
        if class != selection.class()
            || entry.flow.tid != selection.tid
            || registry
                .tx_revision(selection.link)
                .map_err(super::Error::from)?
                != selection.revision
            || registry.sawf_dynamic_geometry(selection.link, self.profile, selection.host_queue)
                != Some(selection.geometry)
        {
            return Err(Error::Identity);
        }
        if entry.phase != Phase::Active || entry.accepted.is_none() {
            return Err(Error::Busy);
        }
        Ok(selection)
    }

    /// Revalidate the actual active selection under the same peer and upper
    /// policy lock held through TCL publication. Failed writes do not charge.
    ///
    /// # Errors
    /// Stale selection or exhausted accounting counter.
    pub fn authorize_tx<A: DerefMut<Target = [Slot]>>(
        &mut self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        selection: Selection,
    ) -> Result<TxPublication<'_>, Error> {
        if self.select(authority, registry, selection.assignment)? != selection {
            return Err(Error::Identity);
        }
        let retained = self.slots[selection.assignment.slot]
            .0
            .as_mut()
            .ok_or(Error::Identity)?;
        PacketPublication::reserve(&mut retained.inflight, selection)
    }

    /// Terminal packet ownership retirement, including fenced abort.
    ///
    /// # Errors
    /// Foreign or already retired assignment/counter.
    pub fn retire_tx(&mut self, receipt: TxReceipt) -> Result<(), TxRetirementError> {
        let selection = receipt.selection;
        let result = self
            .retained(selection.assignment)
            .map(|_| ())
            .and_then(|()| {
                let retained = self.slots[selection.assignment.slot]
                    .0
                    .as_mut()
                    .ok_or(Error::Identity)?;
                retained.inflight = retained.inflight.checked_sub(1).ok_or(Error::Identity)?;
                Ok(())
            });
        result.map_err(|reason| PacketRetirementError { reason, receipt })
    }

    /// Release a definitely unsubmitted install or a removing contract
    /// after every original packet retired. Geometry belongs to the peer,
    /// so the qualified slot is available for a new non-repeating allocation.
    ///
    /// # Errors
    /// Foreign operation/class, outstanding packet or stale association.
    pub fn release<A, C, U>(
        &mut self,
        authority: &Authority<A>,
        classes: &mut class_owner::Table<C, U>,
        registry: &mut Registry<'_>,
        operation: Operation,
        assignment: Assignment,
    ) -> Result<(), Error>
    where
        A: DerefMut<Target = [Slot]>,
        C: DerefMut<Target = [class_owner::ClassSlot]>,
        U: DerefMut<Target = [class_owner::ConsumerSlot]>,
    {
        let retained = self.retained(assignment)?;
        let entry = authority.operation_view(operation).map_err(Error::Policy)?;
        let class = retained
            .binding
            .check(self.profile.qualification, registry, entry)?;
        if entry.ticket != assignment.policy()
            || class != assignment.consumer.class()
            || classes.boot() != self.boot()
            || registry
                .tx_revision(retained.selection.link)
                .map_err(super::Error::from)?
                != retained.selection.revision
        {
            return Err(Error::Identity);
        }
        if registry.sawf_dynamic_geometry(
            retained.selection.link,
            self.profile,
            retained.selection.host_queue,
        ) != Some(retained.selection.geometry)
        {
            return Err(Error::Uncertain);
        }
        if retained.inflight != 0 {
            return Err(Error::Busy);
        }
        let last = !self
            .slots
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|other| {
                other.selection.assignment != assignment
                    && other.selection.link == retained.selection.link
            });
        let release = classes
            .release_queue(assignment.consumer)
            .map_err(Error::Class)?;
        if last {
            registry
                .release_sawf_queues(
                    retained.binding.route,
                    retained.selection.revision,
                    QueueKind::Dynamic,
                )
                .map_err(super::Error::from)?;
        }
        self.slots[assignment.slot].0 = None;
        release.commit();
        Ok(())
    }

    /// Close packet and assignment admission before retiring the producer.
    pub const fn close(&mut self) {
        self.closed = true;
    }

    /// Retire the table only after the actual group and device fence.
    ///
    /// # Errors
    /// Foreign physical inventory.
    pub fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Error> {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(Error::Identity);
        }
        self.closed = true;
        for slot in self.slots.iter_mut() {
            slot.0 = None;
        }
        Ok(())
    }
}
