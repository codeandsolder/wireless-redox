// SPDX-License-Identifier: GPL-2.0-only
//! Shared Linux storage and IRQ-safe serialization for one physical MLO group.
//!
//! Allocate only in process context. Every radio controller receives a clone
//! of the same handle. Keep the handle across firmware recovery; dropping and
//! recreating it would reset station and link incarnation numbering.

use super::irq::IrqSave;
use core::num::NonZeroU16;
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::{
    dynamic_link::group_probe::GroupProbe,
    peer::{self, Capacity, LinkSlot, Member, Registry, StationSlot},
    platform_lifecycle::{DevicesDrained, Inventory, MAX_DEVICES, Restart},
};

struct Slots<T>(KVVec<T>);

impl<T: Default> Slots<T> {
    fn new(count: usize) -> Result<Self> {
        let mut slots = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(T::default(), GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}
impl<T> AsRef<[T]> for Slots<T> {
    fn as_ref(&self) -> &[T] {
        &self.0
    }
}
impl<T> AsMut<[T]> for Slots<T> {
    fn as_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

type Storage = peer::Storage<Slots<StationSlot>, Slots<LinkSlot>, Slots<Option<NonZeroU16>>>;
type Authority = peer::Group<Slots<StationSlot>, Slots<LinkSlot>, Slots<Option<NonZeroU16>>>;

fn allocate(capacity: Capacity) -> Result<Storage> {
    Ok(Storage::new(
        Slots::new(capacity.peers)?,
        Slots::new(capacity.peers)?,
        Slots::new(capacity.lookup_entries())?,
    ))
}

struct State {
    peers: Authority,
    probe: GroupProbe,
}

#[pin_data]
struct Shared {
    #[pin]
    storage: Lock<State, IrqSave>,
}

/// The sole group registry authority. Clones share both storage and lock.
#[derive(Clone)]
pub(crate) struct Group {
    shared: Arc<Shared>,
}

impl Group {
    /// Bind the physical inventory before creating the radio controllers.
    pub(crate) fn new(inventory: &Inventory) -> Result<Self> {
        let shared = Arc::pin_init(
            pin_init!(Shared {
                storage <- Lock::new(State { peers: Authority::new(inventory), probe: GroupProbe::new(inventory) }, kernel::c_str!("wireless-redox-group-peers"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )?;
        Ok(Self { shared })
    }

    pub(super) fn same_group(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }

    pub(super) fn inventory(&self) -> Inventory {
        *self.shared.storage.lock().peers.inventory()
    }

    /// Reject a controller that does not belong to the current group epoch.
    pub(crate) fn contains(&self, boot: wireless_ath12k::transport::BootIdentity) -> bool {
        self.shared.storage.lock().peers.contains(boot)
    }

    /// Install peer storage after every radio acknowledges WMI INIT. Allocate
    /// before locking and drop any replaced empty storage after unlocking.
    pub(crate) fn install(&self, members: &[Option<Member>; MAX_DEVICES]) -> Result {
        let capacity = self
            .shared
            .storage
            .lock()
            .peers
            .allocation_required(members)
            .map_err(|_| EINVAL)?;
        let mut replacement = capacity.map(allocate).transpose()?;
        let result = self
            .shared
            .storage
            .lock()
            .peers
            .install(members, &mut replacement)
            .map_err(|_| EINVAL);
        drop(replacement);
        result
    }

    /// Borrow the active registry under the group IRQ-save lock. No sleep,
    /// allocation, protocol callback or nested group acquisition is allowed.
    /// This is the outermost lock before HTC ingress and CE publication.
    pub(crate) fn with_peers<R>(&self, f: impl FnOnce(Option<&mut Registry<'_>>) -> R) -> R {
        self.with_probe(|peers, _| f(peers))
    }

    /// The original group lock also serializes AP publication and probe
    /// ingress across every radio. Never acquire a second radio's lock.
    pub(super) fn with_probe<R>(
        &self,
        f: impl FnOnce(Option<&mut Registry<'_>>, &mut GroupProbe) -> R,
    ) -> R {
        let mut storage = self.shared.storage.lock();
        let State { peers, probe } = &mut *storage;
        let mut view = peers.registry();
        f(view.as_mut(), probe)
    }

    /// After closing admission, joining callbacks and draining station/key
    /// owners, retire the exact group epoch without discarding generations.
    pub(crate) fn retire(
        &self,
        proof: &DevicesDrained<'_>,
    ) -> core::result::Result<(), peer::Error> {
        self.shared.storage.lock().peers.retire(proof)
    }

    /// Begin the new boot before creating replacement controllers.
    pub(crate) fn begin_restart(&self, restart: &Restart) -> core::result::Result<(), peer::Error> {
        let mut state = self.shared.storage.lock();
        state.peers.begin_restart(restart)?;
        state.probe = GroupProbe::new(restart.next());
        Ok(())
    }
}
