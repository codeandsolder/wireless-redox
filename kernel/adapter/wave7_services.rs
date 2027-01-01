// SPDX-License-Identifier: GPL-2.0-only
//! Factory-qualified Wave7 journal services and physical incarnation allocation.

use super::{
    dfs_store::{DeferredJournal, Journal, Preboot, Recovery, UnqualifiedJournal, monotonic_ms},
    wireless_core::{Arena, Rf, RfResources},
};
use core::{
    mem::MaybeUninit,
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    platform_group::Binding,
    platform_lifecycle::{Admission, Inventory, MAX_DEVICES},
    transport::BootIdentity,
};
use wireless_cfg80211::regulatory::{self as rf, DfsSlot, PolicyProvider, dfs_io::RadioKey};
use wireless_ieee80211::channel::Channel;

/// The actual module-lifetime DFS services, not a radio policy owner.
/// Each physical group borrows the same broker, immutable factory record
/// and never-reused runtime radio identity allocator.
pub(crate) struct Services {
    broker: Arc<super::dfs_store::Broker>,
    factory: super::wave7_dfs_identity::FactoryIdentity,
    serial: AtomicU64,
}

pub(crate) type DfsHistory = wireless_cfg80211::regulatory::History<
    super::wireless_core::Arena<wireless_cfg80211::regulatory::DfsSlot>,
>;
pub(crate) type DfsRecovery =
    super::dfs_store::Recovery<super::wireless_core::Arena<wireless_cfg80211::regulatory::DfsSlot>>;

pub(crate) type PrebootHistory = Preboot<super::wireless_core::Arena<DfsSlot>>;

fn physical(binding: Binding) -> Result<KVVec<Channel>> {
    let mut channels = KVVec::new();
    for channel in binding.rf.physical_channels() {
        channels.push(channel, GFP_KERNEL)?;
    }
    // Factory key is assigned by Services; keep the channel allocation
    // separate from the current selected-band projection.
    Ok(channels)
}

enum Store {
    Ready(Journal),
    Deferred(DeferredJournal),
}

enum Stored {
    Unqualified(UnqualifiedJournal),
    Qualified(Store, DfsHistory),
}

impl Stored {
    fn from_preboot(preboot: PrebootHistory) -> Self {
        match preboot {
            Preboot::Recovered(journal, history) => Self::Qualified(Store::Ready(journal), history),
            Preboot::Unqualified(pending) => Self::Unqualified(pending),
        }
    }

    fn from_recovery(recovery: DfsRecovery) -> (Store, DfsHistory) {
        match recovery {
            Recovery::Ready(journal, history) => (Store::Ready(journal), history),
            Recovery::Deferred(token, history) => (Store::Deferred(token), history),
        }
    }

    fn qualify(
        self,
        possible_dfs: &[Channel],
        nop_ms: u64,
    ) -> core::result::Result<(Store, DfsHistory), (Error, Self)> {
        match self {
            Self::Qualified(store, history) => Ok((store, history)),
            Self::Unqualified(pending) => pending
                .qualify(possible_dfs, nop_ms, |n| Arena::allocate(n, DfsSlot::empty))
                .map(Self::from_recovery)
                .map_err(|(error, pending)| (error, Self::Unqualified(pending))),
        }
    }
}

struct PhysicalRadio {
    binding: Binding,
    radio: NonZeroU64,
    // None only while the exact boot-local ActiveRf owns it.
    history: Option<Stored>,
}

struct GroupState {
    inventory: Inventory,
    admission: Option<Arc<Admission>>,
    slots: [Option<PhysicalRadio>; MAX_DEVICES],
}

#[pin_data]
struct PhysicalGroup {
    services: Arc<Services>,
    #[pin]
    state: Mutex<GroupState>,
}

/// One persistent owner of all original physical journal reservations.
/// Boot-local handles may borrow it, but never retain DMA or callbacks here.
pub(crate) struct PhysicalRadios(Arc<PhysicalGroup>);

/// A handle to exactly one physical radio in the currently admitted boot.
/// A successor invalidates every earlier handle before refreshing history.
#[derive(Clone)]
pub(crate) struct BootRadio {
    group: Arc<PhysicalGroup>,
    boot: BootIdentity,
    radio: NonZeroU64,
    slot: usize,
    admission: Arc<Admission>,
}

impl PhysicalRadios {
    /// Acquire all original keys and retained histories before firmware
    /// starts, outside the HIF, WLFW and shared Core locks.
    #[inline(never)]
    pub(crate) fn new(
        services: &Arc<Services>,
        inventory: &Inventory,
        bindings: impl Iterator<Item = Binding>,
    ) -> Result<Self> {
        let mut slots = core::array::from_fn(|_| None);
        for binding in bindings {
            let slot = usize::from(inventory.device_index(binding.boot).ok_or(EINVAL)?);
            if slots[slot].is_some() {
                return Err(EINVAL);
            }
            let preboot = services.preboot(binding)?;
            slots[slot] = Some(PhysicalRadio {
                binding,
                radio: preboot.radio(),
                history: Some(Stored::from_preboot(preboot)),
            });
        }
        if slots
            .iter()
            .zip(inventory.boots())
            .any(|(slot, boot)| slot.is_some() != boot.is_some())
        {
            return Err(EINVAL);
        }
        Ok(Self(Arc::pin_init(
            pin_init!(PhysicalGroup {
                services: services.clone(),
                state <- kernel::new_mutex!(GroupState {
                    inventory: *inventory,
                    admission: None,
                    slots,
                }, "wave7-physical-radios"),
            }),
            GFP_KERNEL,
        )?))
    }

    /// The caller has either never exposed the group or has completed
    /// exact physical retirement. Require all original histories to have
    /// returned, and the complete original Linux binding inventory.
    /// No later epoch is admitted while a previous RF authority exists.
    /// Deferred storage is refreshed before new wiphy identity allocation.
    #[inline(never)]
    pub(crate) fn bind(
        &self,
        inventory: &Inventory,
        bindings: impl Iterator<Item = Binding>,
        admission: Arc<Admission>,
    ) -> Result<[Option<BootRadio>; MAX_DEVICES]> {
        let mut state = self.0.state.lock();
        let same = *inventory == state.inventory;
        if !admission.is_open()
            || state.admission.as_ref().is_some_and(|previous| {
                same || !previous.drained() || Arc::ptr_eq(previous, &admission)
            })
        {
            return Err(EBUSY);
        }
        for (old, next) in state.inventory.boots().iter().zip(inventory.boots()) {
            let valid = match (old, next) {
                (Some(old), Some(next)) => {
                    old.device == next.device
                        && (same || old.generation.checked_add(1) == Some(next.generation))
                }
                (None, None) => true,
                _ => false,
            };
            if !valid {
                return Err(EINVAL);
            }
        }
        let mut seen = [false; MAX_DEVICES];
        for binding in bindings {
            let slot = usize::from(inventory.device_index(binding.boot).ok_or(EINVAL)?);
            let original = state.slots[slot].as_ref().ok_or(EINVAL)?;
            if seen[slot]
                || original.binding.node != binding.node
                || original.binding.rf != binding.rf
                || original.binding.boot.device != binding.boot.device
            {
                return Err(EINVAL);
            }
            seen[slot] = true;
        }
        if state
            .slots
            .iter()
            .zip(seen)
            .any(|(slot, present)| slot.is_some() != present)
        {
            return Err(EINVAL);
        }
        if state
            .slots
            .iter()
            .flatten()
            .any(|slot| slot.history.is_none())
        {
            return Err(EBUSY);
        }
        // Invalidate all old handles before refreshing any physical key.
        state.inventory = *inventory;
        state.admission = None;
        for slot in state.slots.iter_mut().flatten() {
            slot.refresh(&self.0.services)?;
        }
        let _commit = admission.enter().map_err(|_| ENODEV)?;
        let mut handles = core::array::from_fn(|_| None);
        for (index, ((output, slot), boot)) in handles
            .iter_mut()
            .zip(&state.slots)
            .zip(inventory.boots())
            .enumerate()
        {
            if let (Some(slot), Some(boot)) = (slot, boot) {
                *output = Some(BootRadio {
                    group: self.0.clone(),
                    boot: *boot,
                    radio: slot.radio,
                    slot: index,
                    admission: admission.clone(),
                });
            }
        }
        state.admission = Some(admission.clone());
        Ok(handles)
    }
}

impl PhysicalRadio {
    /// No RF authority or old callback is active during this transaction.
    /// A valid retained journal replaces deferred history with a fresh
    /// radio ID; confirmed absence preserves the original ticket domain.
    fn refresh(&mut self, services: &Services) -> Result {
        let stored = self.history.take().ok_or(EBUSY)?;
        let Stored::Qualified(Store::Deferred(token), history) = stored else {
            self.history = Some(stored);
            return Ok(());
        };
        match services.retry(token, history) {
            Ok((journal, history)) => {
                self.radio = history.radio();
                self.history = Some(Stored::Qualified(Store::Ready(journal), history));
                Ok(())
            }
            Err((error, token, history)) => {
                self.history = Some(Stored::Qualified(Store::Deferred(token), history));
                // Actual storage unavailability permits the same
                // deferred non-DFS authority. Other failures propagate.
                if matches!(error, ENODEV | ETIMEDOUT | EIO) {
                    Ok(())
                } else {
                    Err(error)
                }
            }
        }
    }
}

// Current qualified detector rows must be covered by the complete
// physical exposure set. Consider every overlapping DFS source rule:
// a wider context or class may select a rule not selected by a 20 MHz
// discovery row. This is a minimum cross-check, not a reconstruction of
// the disconnected band's historical exposure.
fn current_detector_candidates(policy: rf::Policy<'_>, possible: &[Channel]) -> bool {
    policy.channels.iter().all(|row| {
        if !row.features.contains(rf::RadioFeatures::RADAR)
            || !row.radar_regions.contains(policy.dfs_region)
            || possible.contains(&row.channel)
        {
            return true;
        }
        let Some(center) = row.channel.frequency_khz() else {
            return false;
        };
        let rules = Iterator::chain(
            policy.kernel.source().into_iter(),
            [policy.firmware, policy.board],
        )
        .flat_map(|source| source.rules);
        let dfs = row.restrictions.intersects(rf::Restrictions::DFS)
            || Iterator::chain(rules, policy.afc.into_iter().flat_map(|afc| afc.rules)).any(
                |rule| {
                    rule.restrictions.intersects(rf::Restrictions::DFS)
                        && rule.start_khz < center.saturating_add(10_000)
                        && rule.end_khz > center.saturating_sub(10_000)
                },
            );
        !dfs
    })
}

impl BootRadio {
    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) const fn radio(&self) -> NonZeroU64 {
        self.radio
    }

    pub(crate) fn admission(&self) -> &Arc<Admission> {
        &self.admission
    }

    fn current<'a>(&self, state: &'a mut GroupState) -> Result<&'a mut PhysicalRadio> {
        if state
            .admission
            .as_ref()
            .is_none_or(|admission| !Arc::ptr_eq(admission, &self.admission))
            || state.inventory.boots()[self.slot] != Some(self.boot)
        {
            return Err(ENODEV);
        }
        let slot = state.slots[self.slot].as_mut().ok_or(EINVAL)?;
        if slot.radio != self.radio {
            return Err(ENODEV);
        }
        Ok(slot)
    }

    /// Physical retirement cannot advance while an original RF owner is
    /// checked out. This also rejects a foreign/stale boot handle.
    pub(crate) fn returned(&self) -> Result {
        let mut state = self.group.state.lock();
        if self.current(&mut state)?.history.is_some() {
            Ok(())
        } else {
            Err(EBUSY)
        }
    }

    /// Transfer the exact stored history into the real shared RF owner.
    /// The caller supplies complete qualified physical detector candidates
    /// (including disconnected bands), and the actual installed policy of
    /// this selected RF path. Run in process context outside RF/HIF/WLFW
    /// locks. All failures preserve the stored original journal/history
    /// and return the input policy; no independent RF owner is allocated.
    #[inline(never)]
    pub(crate) fn activate<P: PolicyProvider>(
        &self,
        policy: P,
        possible_dfs: &[Channel],
        nop_ms: u64,
        capacity: (usize, usize),
    ) -> core::result::Result<KBox<ActiveRf<P>>, (Error, P)> {
        let Ok(_activity) = self.admission.enter() else {
            return Err((ENODEV, policy));
        };
        let mut state = self.group.state.lock();
        let slot = match self.current(&mut state) {
            Ok(slot) => slot,
            Err(error) => return Err((error, policy)),
        };
        let rf_path = slot.binding.rf;
        let view = policy.policy();
        if nop_ms < 1_800_000
            || nop_ms < view.nop_ms
            || possible_dfs.iter().enumerate().any(|(i, channel)| {
                !rf_path
                    .physical_channels()
                    .any(|physical| physical == *channel)
                    || possible_dfs[..i].contains(channel)
            })
            || !current_detector_candidates(view, possible_dfs)
            || view.channels.iter().any(|row| {
                row.channel.band != rf_path.band()
                    || !rf_path
                        .physical_channels()
                        .any(|physical| physical == row.channel)
            })
        {
            return Err((EINVAL, policy));
        }
        if slot.history.is_none() {
            return Err((EBUSY, policy));
        }
        let grants = match Arena::allocate(capacity.0, rf::GrantSlot::empty) {
            Ok(grants) => grants,
            Err(error) => return Err((error, policy)),
        };
        let networks = match Arena::allocate(capacity.1, rf::NetworkSlot::empty) {
            Ok(networks) => networks,
            Err(error) => return Err((error, policy)),
        };
        // Allocate the final boot-local owner before extracting history.
        // Allocation failure cannot lose the checked-out physical slot.
        let storage = match KBox::new_uninit(GFP_KERNEL) {
            Ok(storage) => storage,
            Err(error) => return Err((error.into(), policy)),
        };
        let Some(stored) = slot.history.take() else {
            return Err((EBUSY, policy));
        };
        let (store, history) = match stored.qualify(possible_dfs, nop_ms) {
            Ok(value) => value,
            Err((error, stored)) => {
                slot.history = Some(stored);
                return Err((error, policy));
            }
        };
        // Storage and allocation can sleep while the IRQ fault closes
        // admission. Refuse a newly invalidated boot before committing RF.
        let Ok(_commit) = self.admission.enter() else {
            slot.history = Some(Stored::Qualified(store, history));
            return Err((ENODEV, policy));
        };
        self.start_rf(
            slot,
            storage,
            store,
            RfResources {
                history,
                policy,
                grants,
                networks,
            },
        )
    }

    /// Keep authority construction on its own kernel stack frame rather
    /// than overlapping its returned owner with journal qualification.
    #[inline(never)]
    fn start_rf<P: PolicyProvider>(
        &self,
        slot: &mut PhysicalRadio,
        storage: KBox<MaybeUninit<ActiveRf<P>>>,
        store: Store,
        resources: RfResources<P>,
    ) -> core::result::Result<KBox<ActiveRf<P>>, (Error, P)> {
        let authority = match Rf::start(resources, monotonic_ms()) {
            Ok(authority) => authority,
            Err((_, resources)) => {
                slot.history = Some(Stored::Qualified(store, resources.history));
                return Err((EINVAL, resources.policy));
            }
        };
        Ok(storage.write(ActiveRf {
            radio: self.clone(),
            active: Some((store, authority)),
        }))
    }
}

/// One boot-local RF owner and its original installation-bound journal.
/// The only extraction is an explicit close-and-drain return to the
/// original persistent slot. A deferred store permits non-DFS operation,
/// but cannot acknowledge a durable detector exposure.
#[must_use = "close and drain the original RF authority, then return it to its physical slot"]
pub(crate) struct ActiveRf<P: PolicyProvider> {
    radio: BootRadio,
    active: Option<(Store, Rf<P>)>,
}

impl<P: PolicyProvider> ActiveRf<P> {
    pub(crate) fn authority(&self) -> Result<&Rf<P>> {
        self.active.as_ref().map(|(_, rf)| rf).ok_or(EINVAL)
    }

    /// The exact installation's journal and serialized owner. Journal
    /// writes are performed outside this borrow and the caller's RF lock.
    pub(crate) fn owner(&mut self) -> Result<(Option<&Journal>, rf::Owner<'_, P>)> {
        let (store, authority) = self.active.as_mut().ok_or(EINVAL)?;
        let journal = match store {
            Store::Ready(journal) => Some(&*journal),
            Store::Deferred(_) => None,
        };
        Ok((journal, authority.owner()))
    }

    /// Return the original non-copy history and journal to this exact slot
    /// only after every producer, network and checkpoint has drained.
    /// A failed return preserves the entire live owner, without reopening.
    #[inline(never)]
    pub(crate) fn finish(&mut self) -> Result<P> {
        let group = self.radio.group.clone();
        let mut state = group.state.lock();
        let slot = match self.radio.current(&mut state) {
            Ok(slot) if slot.history.is_none() => slot,
            Ok(_) => return Err(EBUSY),
            Err(error) => return Err(error),
        };
        let Some((store, authority)) = self.active.take() else {
            return Err(EINVAL);
        };
        let resources = match authority.into_resources() {
            Ok(resources) => resources,
            Err(authority) => {
                self.active = Some((store, authority));
                return Err(EBUSY);
            }
        };
        slot.history = Some(Stored::Qualified(store, resources.history));
        Ok(resources.policy)
    }
}

impl<P: PolicyProvider> Drop for ActiveRf<P> {
    fn drop(&mut self) {
        if let Some(active) = self.active.take() {
            // An unreturned live authority must never silently release its
            // physical key or permit a replacement. Match the retention
            // rule of the physical DMA recovery owner on invariant loss.
            pr_err!(
                "Wave7 RF history abandoned without drain: {:?}\n",
                self.radio.boot
            );
            core::mem::forget(active);
            core::mem::forget(self.radio.group.clone());
        }
    }
}

impl Services {
    pub(crate) fn new(
        broker: Arc<super::dfs_store::Broker>,
        factory: super::wave7_dfs_identity::FactoryIdentity,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(
            Self {
                broker,
                factory,
                serial: AtomicU64::new(0),
            },
            GFP_KERNEL,
        )?)
    }

    /// Issue identities for initial physical recovery and later deferred
    /// journal retries from the same nonwrapping module-wide domain.
    pub(crate) fn next_radio(&self) -> Result<NonZeroU64> {
        let previous = self
            .serial
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| EOVERFLOW)?;
        NonZeroU64::new(previous + 1).ok_or(EOVERFLOW)
    }

    pub(crate) fn integrated_key(&self) -> [u8; 16] {
        self.factory.ipq5332_key()
    }

    pub(crate) fn companion_key(&self) -> [u8; 16] {
        self.factory.qcn6432_key()
    }

    fn key(&self, binding: Binding) -> RadioKey {
        use wireless_ath12k::ce_hw::Chip;
        RadioKey(match binding.rf.chip() {
            Chip::Ipq5332 => self.factory.ipq5332_key(),
            Chip::Qcn6432 => self.factory.qcn6432_key(),
        })
    }

    /// Reserve the original factory radio and restore any known history.
    /// Discovery has no qualified detector candidates yet: an unknown
    /// journal remains a non-copy unresolved owner, not empty history.
    #[inline(never)]
    pub(crate) fn preboot(&self, binding: Binding) -> Result<PrebootHistory> {
        Journal::preboot(
            self.broker.clone(),
            self.key(binding),
            self.next_radio()?,
            &physical(binding)?,
            |count| super::wireless_core::Arena::allocate(count, DfsSlot::empty),
        )
    }

    /// Recover the original factory radio with qualified possible
    /// detector exposure, including both external RF switch positions.
    #[inline(never)]
    pub(crate) fn recover(
        &self,
        binding: Binding,
        possible_dfs: &[Channel],
        nop_ms: u64,
    ) -> Result<DfsRecovery> {
        Journal::prepare(
            self.broker.clone(),
            self.key(binding),
            self.next_radio()?,
            &physical(binding)?,
            possible_dfs,
            nop_ms,
            |count| super::wireless_core::Arena::allocate(count, DfsSlot::empty),
        )
    }

    /// The original deferred token and drained history remain owned by
    /// the caller on any failure, including serial exhaustion.
    pub(crate) fn retry(
        &self,
        token: super::dfs_store::DeferredJournal,
        history: DfsHistory,
    ) -> core::result::Result<
        (super::dfs_store::Journal, DfsHistory),
        (Error, super::dfs_store::DeferredJournal, DfsHistory),
    > {
        let radio = match self.next_radio() {
            Ok(radio) => radio,
            Err(error) => return Err((error, token, history)),
        };
        token.retry(history, radio, |count| {
            super::wireless_core::Arena::allocate(
                count,
                wireless_cfg80211::regulatory::DfsSlot::empty,
            )
        })
    }
}
