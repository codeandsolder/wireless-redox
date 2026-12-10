// SPDX-License-Identifier: GPL-2.0-only
//! Retained relative uplink latency operations.
//!
//! The shared policy authority
//! owns admission and the full contract; this table owns only the qualified
//! firmware contribution, not queue mapping or measured performance.

use core::{num::NonZeroU64, ops::DerefMut};
use wireless_mac80211::service_policy::{
    self, Authority, Contract, Flow, Operation, OperationKind, Slot, Ticket as PolicyTicket,
};

use super::{Binding, Delta, PeerLatency, Qualification};
use crate::{
    peer::{LatencyRelease, LinkId, Registry},
    platform_lifecycle::{DevicesDrained, Inventory},
    transport::{BootIdentity, VifTarget},
};

/// Failure of the original latency operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wire or route projection failed.
    Projection(super::Error),
    /// The original shared operation is no longer pending.
    Policy(service_policy::Error),
    /// Wrong or replaced association, boot or operation.
    Identity,
    /// Another relative change on the peer has not resolved.
    Busy,
    /// Actual relative effect is not established.
    Uncertain,
    /// Storage or original operation serial exhausted.
    Full,
    /// Authority closed for retirement.
    Closed,
}

impl From<super::Error> for Error {
    fn from(error: super::Error) -> Self {
        Self::Projection(error)
    }
}

/// Exact operation qualified by owner and boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    owner: NonZeroU64,
    boot: BootIdentity,
    serial: NonZeroU64,
    slot: usize,
}

impl Ticket {
    /// Original physical transport.
    #[must_use = "preserve the original producer"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }
}

/// Actual qualified result of a published relative change. A doorbell,
/// generic credit return or TX DMA completion is not this evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    /// Exact add contribution observed in firmware.
    Added(Contract),
    /// Exact retained contribution removed.
    Removed,
    /// Independently established no effect.
    Unchanged,
    /// Unknown physical effect; cannot safely retry.
    Unknown,
}

/// Original firmware contribution state, independent of policy acceptance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No outstanding firmware contribution.
    Absent,
    /// Command prepared but not submitted.
    Prepared,
    /// Command submitted, awaiting real effect evidence.
    Awaiting,
    /// Exact previously installed contribution.
    Installed(Contract),
    /// Ambiguous relative update. Only a proven producer fence can retire it.
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Idle,
    Prepared(Ticket, Operation, PeerLatency),
    Awaiting(Ticket, Operation),
    Uncertain,
}

#[derive(Debug)]
struct Retained {
    binding: Binding,
    revision: u64,
    policy: PolicyTicket,
    flow: Flow,
    installed: Option<Contract>,
    stage: Stage,
}

impl Retained {
    fn same_peer(&self, binding: Binding) -> bool {
        let a = self.binding.route;
        let b = binding.route;
        a.boot == b.boot
            && (a.link == b.link
                || a.peer.peer == b.peer.peer
                || (a.spec.vif.radio == b.spec.vif.radio && a.spec.address == b.spec.address))
    }

    fn project(
        &self,
        qualification: Qualification,
        registry: &Registry<'_>,
        mut entry: service_policy::EntryView,
        delta: Delta,
    ) -> Result<PeerLatency, Error> {
        if self.flow != entry.flow {
            return Err(Error::Identity);
        }
        if delta == Delta::Subtract {
            // The aggregate policy may be accepted differently or uncertain
            // because of the other programming owners. Subtract the actual
            // independently established latency contribution instead.
            entry.accepted = Some(self.installed.ok_or(Error::Uncertain)?);
        }
        Ok(PeerLatency::project(
            qualification,
            registry,
            self.binding,
            entry,
            delta,
        )?)
    }
}

/// Caller allocated contribution storage, separate from packet ownership.
#[derive(Debug, Default)]
pub struct LatencySlot(Option<Retained>);

pub(crate) struct Publication<'a> {
    retained: &'a mut Retained,
    ticket: Ticket,
    operation: Operation,
}

impl Publication<'_> {
    pub(crate) const fn commit(self) {
        self.retained.stage = Stage::Awaiting(self.ticket, self.operation);
    }
}

pub(crate) struct Cancellation<'a> {
    slot: &'a mut LatencySlot,
    release: Option<LatencyRelease<'a>>,
}

impl Cancellation<'_> {
    pub(crate) const fn cancel(self) {
        if let Some(release) = self.release {
            release.commit();
            self.slot.0 = None;
        } else if let Some(retained) = self.slot.0.as_mut() {
            retained.stage = Stage::Idle;
        }
    }
}

/// One boot-scoped owner for all relative peer/TID latency contributions.
/// Serialize with the original shared policy and peer registry.
#[derive(Debug)]
pub struct Table<S> {
    identity: NonZeroU64,
    qualification: Qualification,
    inventory: Inventory,
    slots: S,
    serial: u64,
    closed: bool,
}

impl<S: DerefMut<Target = [LatencySlot]>> Table<S> {
    /// Create a new table only for a positively qualified firmware boot.
    ///
    /// # Errors
    /// Unsupported profile, foreign boot or nonempty storage.
    pub fn new(
        identity: NonZeroU64,
        qualification: Qualification,
        inventory: Inventory,
        slots: S,
    ) -> Result<Self, Error> {
        if !qualification.peer_latency
            || !inventory.contains(qualification.boot)
            || slots.iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Identity);
        }
        Ok(Self {
            identity,
            qualification,
            inventory,
            slots,
            serial: 0,
            closed: false,
        })
    }

    /// Original boot owning the relative update namespace.
    #[must_use = "retain the original transport"]
    pub const fn boot(&self) -> BootIdentity {
        self.qualification.boot
    }

    fn exact(&self, ticket: Ticket) -> Result<&Retained, Error> {
        if ticket.owner != self.identity || ticket.boot != self.qualification.boot {
            return Err(Error::Identity);
        }
        self.slots
            .get(ticket.slot)
            .and_then(|slot| slot.0.as_ref())
            .filter(|retained| match retained.stage {
                Stage::Prepared(current, ..) | Stage::Awaiting(current, _) => current == ticket,
                Stage::Idle | Stage::Uncertain => false,
            })
            .ok_or(Error::Identity)
    }

    const fn active(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }

    fn current(registry: &Registry<'_>, retained: &Retained) -> Result<(), Error> {
        if registry
            .live_link(retained.binding.route.link)
            .map_err(super::Error::from)?
            != retained.binding.route
            || registry
                .tx_revision(retained.binding.route.link)
                .map_err(super::Error::from)?
                != retained.revision
            || !registry
                .associated(retained.binding.route.link)
                .map_err(super::Error::from)?
        {
            return Err(Error::Identity);
        }
        Ok(())
    }

    /// Inspect the exact contribution rather than inferring it from a
    /// requested or globally accepted service contract.
    #[must_use = "keep firmware effect distinct from policy acceptance"]
    pub fn state(&self, policy: PolicyTicket) -> State {
        self.slots
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .find(|r| r.policy == policy)
            .map_or(State::Absent, |r| match r.stage {
                Stage::Idle => r.installed.map_or(State::Absent, State::Installed),
                Stage::Prepared(..) => State::Prepared,
                Stage::Awaiting(..) => State::Awaiting,
                Stage::Uncertain => State::Uncertain,
            })
    }

    /// Reserve a single exact relative command. All unresolved contributions
    /// on the same physical peer serialize, including across TIDs. Removal
    /// must subtract the actual retained contribution, never an inferred
    /// amount or a newer shared contract with different targets.
    ///
    /// # Errors
    /// Stale authority/association, conflicting flow, unresolved effect,
    /// invalid fields or exhausted storage.
    pub fn prepare<A: DerefMut<Target = [Slot]>>(
        &mut self,
        authority: &Authority<A>,
        registry: &mut Registry<'_>,
        binding: Binding,
        operation: Operation,
        limit: usize,
        out: &mut [u8],
    ) -> Result<Ticket, Error> {
        self.active()?;
        let entry = authority.operation_view(operation).map_err(Error::Policy)?;
        let revision = registry
            .tx_revision(binding.route.link)
            .map_err(super::Error::from)?;
        let existing = self.slots.iter().position(|slot| {
            slot.0
                .as_ref()
                .is_some_and(|r| r.policy == operation.ticket())
        });
        if self
            .slots
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|r| {
                (r.same_peer(binding) || r.flow == entry.flow)
                    && (r.stage != Stage::Idle || r.binding != binding || r.revision != revision)
            })
        {
            return Err(Error::Busy);
        }
        let (index, projected, delta) = match operation.kind() {
            OperationKind::Install => {
                if existing.is_some()
                    || self
                        .slots
                        .iter()
                        .filter_map(|slot| slot.0.as_ref())
                        .any(|r| {
                            r.flow == entry.flow
                                || (r.same_peer(binding) && r.flow.tid == entry.flow.tid)
                        })
                {
                    return Err(Error::Busy);
                }
                let index = self
                    .slots
                    .iter()
                    .position(|slot| slot.0.is_none())
                    .ok_or(Error::Full)?;
                (
                    index,
                    PeerLatency::project(self.qualification, registry, binding, entry, Delta::Add)?,
                    Delta::Add,
                )
            }
            OperationKind::Remove => {
                let index = existing.ok_or(Error::Identity)?;
                let retained = self.slots[index].0.as_ref().ok_or(Error::Identity)?;
                Self::current(registry, retained)?;
                if retained.binding != binding
                    || retained.flow != entry.flow
                    || retained.installed.is_none()
                {
                    return Err(Error::Uncertain);
                }
                (
                    index,
                    retained.project(self.qualification, registry, entry, Delta::Subtract)?,
                    Delta::Subtract,
                )
            }
        };
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Full)?;
        let mut bytes = [0; super::LATENCY_BYTES];
        projected.encode(limit.min(out.len()), &mut bytes)?;
        if delta == Delta::Add {
            registry
                .retain_sawf_latency(binding.route, entry.flow.tid, revision)
                .map_err(super::Error::from)?;
        }
        out[..bytes.len()].copy_from_slice(&bytes);
        let ticket = Ticket {
            owner: self.identity,
            boot: self.qualification.boot,
            serial,
            slot: index,
        };
        let stage = Stage::Prepared(ticket, operation, projected);
        if delta == Delta::Add {
            self.slots[index].0 = Some(Retained {
                binding,
                revision,
                policy: operation.ticket(),
                flow: entry.flow,
                installed: None,
                stage,
            });
        } else if let Some(retained) = self.slots[index].0.as_mut() {
            retained.stage = stage;
        }
        self.serial = serial.get();
        Ok(ticket)
    }

    /// Revalidate the exact shared attempt and peer revision immediately
    /// before the original ordered transport publishes the relative change.
    ///
    /// # Errors
    /// Stale or already submitted ticket, replaced route or policy attempt.
    pub fn validate<A: DerefMut<Target = [Slot]>>(
        &self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        ticket: Ticket,
    ) -> Result<(), Error> {
        self.active()?;
        let retained = self.exact(ticket)?;
        let Stage::Prepared(_, operation, expected) = retained.stage else {
            return Err(Error::Busy);
        };
        Self::current(registry, retained)?;
        let entry = authority.operation_view(operation).map_err(Error::Policy)?;
        let delta = match operation.kind() {
            OperationKind::Install => Delta::Add,
            OperationKind::Remove => Delta::Subtract,
        };
        if retained.project(self.qualification, registry, entry, delta)? != expected {
            return Err(Error::Identity);
        }
        Ok(())
    }

    pub(crate) fn target(&self, ticket: Ticket) -> Result<(VifTarget, Operation), Error> {
        let retained = self.exact(ticket)?;
        let Stage::Prepared(_, operation, _) = retained.stage else {
            return Err(Error::Busy);
        };
        Ok((retained.binding.route.spec.vif, operation))
    }

    pub(crate) fn authorize<A: DerefMut<Target = [Slot]>>(
        &mut self,
        authority: &Authority<A>,
        registry: &Registry<'_>,
        ticket: Ticket,
    ) -> Result<Publication<'_>, Error> {
        self.validate(authority, registry, ticket)?;
        let (_, operation) = self.target(ticket)?;
        let retained = self.slots[ticket.slot].0.as_mut().ok_or(Error::Identity)?;
        Ok(Publication {
            retained,
            ticket,
            operation,
        })
    }

    pub(crate) fn cancellation<'a>(
        &'a mut self,
        registry: &'a mut Registry<'_>,
        ticket: Ticket,
    ) -> Result<Cancellation<'a>, Error> {
        let retained = self.exact(ticket)?;
        if !matches!(retained.stage, Stage::Prepared(..)) {
            return Err(Error::Busy);
        }
        let release = if retained.installed.is_none() {
            Some(
                registry
                    .release_sawf_latency(
                        retained.binding.route.link,
                        retained.flow.tid,
                        retained.revision,
                    )
                    .map_err(super::Error::from)?,
            )
        } else {
            None
        };
        Ok(Cancellation {
            slot: &mut self.slots[ticket.slot],
            release,
        })
    }

    /// Cancel only a command proven never published. The previously
    /// installed contribution, if any, remains owned.
    ///
    /// # Errors
    /// Foreign or already published operation.
    pub fn cancel(&mut self, registry: &mut Registry<'_>, ticket: Ticket) -> Result<(), Error> {
        self.cancellation(registry, ticket)?.cancel();
        Ok(())
    }

    /// An actual peer owner must drain all retained contributions before
    /// reassociation, deletion or a migration which replaces its route.
    #[must_use = "preserve relative firmware accounting until retirement"]
    pub fn blocks_peer(&self, link: LinkId) -> bool {
        self.slots
            .iter()
            .filter_map(|s| s.0.as_ref())
            .any(|r| r.binding.route.link == link)
    }

    /// A VIF may not retire while a retained latency contribution exists.
    #[must_use = "join every retained original association before VIF retirement"]
    pub fn blocks_vif(&self, vif: VifTarget) -> bool {
        self.slots
            .iter()
            .filter_map(|s| s.0.as_ref())
            .any(|r| r.binding.route.spec.vif == vif)
    }

    /// Resolve only independently qualified evidence of the original
    /// published change. Do not complete shared admission here: queue
    /// mapping and class effects have their own owners.
    ///
    /// # Errors
    /// Prepublication, stale association/attempt, or contradictory effect.
    pub fn complete<A: DerefMut<Target = [Slot]>>(
        &mut self,
        authority: &Authority<A>,
        registry: &mut Registry<'_>,
        ticket: Ticket,
        effect: Effect,
    ) -> Result<(), Error> {
        self.active()?;
        let retained = self.exact(ticket)?;
        let Stage::Awaiting(_, operation) = retained.stage else {
            return Err(Error::Busy);
        };
        Self::current(registry, retained)?;
        let entry = authority.operation_view(operation).map_err(Error::Policy)?;
        let installed = match (operation.kind(), effect) {
            (OperationKind::Install, Effect::Added(actual)) => {
                let actual_entry = service_policy::EntryView {
                    desired: actual,
                    ..entry
                };
                PeerLatency::project(
                    self.qualification,
                    registry,
                    retained.binding,
                    actual_entry,
                    Delta::Add,
                )?;
                Some(actual)
            }
            (OperationKind::Remove, Effect::Removed) => None,
            (_, Effect::Unchanged) => retained.installed,
            (_, Effect::Unknown) => {
                self.slots[ticket.slot]
                    .0
                    .as_mut()
                    .ok_or(Error::Identity)?
                    .stage = Stage::Uncertain;
                return Ok(());
            }
            _ => return Err(Error::Identity),
        };
        if let Some(installed) = installed {
            let retained = self.slots[ticket.slot].0.as_mut().ok_or(Error::Identity)?;
            retained.installed = Some(installed);
            retained.stage = Stage::Idle;
        } else {
            registry
                .release_sawf_latency(
                    retained.binding.route.link,
                    retained.flow.tid,
                    retained.revision,
                )
                .map_err(super::Error::from)?
                .commit();
            self.slots[ticket.slot].0 = None;
        }
        Ok(())
    }

    /// Preserve an ambiguous publication even when shared authority or
    /// peer state has already changed. No relative replay is permitted.
    ///
    /// # Errors
    /// Foreign or already retired operation.
    pub fn uncertain(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.exact(ticket)?;
        self.slots[ticket.slot]
            .0
            .as_mut()
            .ok_or(Error::Identity)?
            .stage = Stage::Uncertain;
        Ok(())
    }

    /// Close admission before the producer fence.
    pub const fn close(&mut self) {
        self.closed = true;
    }

    /// Retire the original firmware contributions after the full original
    /// group and its command owners drain.
    ///
    /// # Errors
    /// Foreign fence or group epoch.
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
