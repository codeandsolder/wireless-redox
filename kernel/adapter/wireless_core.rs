// SPDX-License-Identifier: GPL-2.0-only
//! Kernel allocation ownership for the shared native wireless runtime.
//!
//! Allocate in process context before publication. Hot-path native MAC, RF,
//! scan and inventory operations borrow these original arenas under the
//! platform's owner lock; they neither allocate nor copy packet payloads.

use core::{
    num::NonZeroU64,
    ops::{Deref, DerefMut},
};
use kernel::{
    alloc::{KVVec, flags::GFP_KERNEL},
    prelude::*,
};
use wireless_cfg80211::{
    inventory::{self as inv, ProfileSource, WiphyId},
    regulatory as rf,
    runtime::scan,
};
use wireless_mac80211::{
    ap::{buffer, lifecycle},
    runtime::tx,
    tx_scheduler::{OwnerSlot, PacketSlot, Policy, QueueSlot},
};

/// A relocatable, fallibly allocated kernel slice. Both native storage
/// contracts borrow the same fixed allocation, without adapter copies.
pub(crate) struct Arena<T>(KVVec<T>);

impl<T> Arena<T> {
    pub(crate) fn allocate(count: usize, mut init: impl FnMut() -> T) -> Result<Self> {
        let mut values = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            values.push_within_capacity(init()).map_err(|_| ENOMEM)?;
        }
        Ok(Self(values))
    }
}

impl<T: Copy> Arena<T> {
    pub(crate) fn copy_from(values: &[T]) -> Result<Self> {
        let mut storage = KVVec::with_capacity(values.len(), GFP_KERNEL)?;
        storage.extend_from_slice(values, GFP_KERNEL)?;
        Ok(Self(storage))
    }
}

impl<T> Deref for Arena<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        self.0.as_slice()
    }
}

impl<T> DerefMut for Arena<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.0.as_mut_slice()
    }
}

impl<T> AsRef<[T]> for Arena<T> {
    fn as_ref(&self) -> &[T] {
        self
    }
}

impl<T> AsMut<[T]> for Arena<T> {
    fn as_mut(&mut self) -> &mut [T] {
        self
    }
}

pub(crate) type Inventory<P> = inv::Authority<
    P,
    Arena<Option<inv::Wiphy<P>>>,
    Arena<Option<inv::Interface>>,
    Arena<Option<inv::Link>>,
>;

pub(crate) fn inventory<P: ProfileSource>(
    generations: inv::Generations,
    capacity: (usize, usize, usize),
) -> Result<Inventory<P>> {
    inv::Authority::new(
        generations,
        Arena::allocate(capacity.0, || None)?,
        Arena::allocate(capacity.1, || None)?,
        Arena::allocate(capacity.2, || None)?,
    )
    .map_err(|_| EINVAL)
}

/// Immutable allocation-backed RF policy for both physical frontends.
pub(crate) type RfPolicy = rf::OwnedPolicy<Arena<rf::RadioChannel>, Arena<rf::Rule>>;

pub(crate) fn capture_rf(policy: rf::Policy<'_>) -> Result<RfPolicy> {
    RfPolicy::try_copy(policy, Arena::copy_from, Arena::copy_from)
}

pub(crate) type Rf<P> =
    rf::Authority<P, Arena<rf::DfsSlot>, Arena<rf::GrantSlot>, Arena<rf::NetworkSlot>>;
pub(crate) type RfResources<P> =
    rf::Resources<P, Arena<rf::DfsSlot>, Arena<rf::GrantSlot>, Arena<rf::NetworkSlot>>;

/// Allocate a *new* physical radio; recovery takes the original retained
/// History rather than calling this function again for the same identity.
pub(crate) fn fresh_rf<P: rf::PolicyProvider>(
    radio: NonZeroU64,
    now: u64,
    policy: P,
    capacity: (usize, usize, usize),
) -> Result<RfResources<P>> {
    let history = rf::History::fresh(radio, now, Arena::allocate(capacity.0, rf::DfsSlot::empty)?)
        .map_err(|_| EINVAL)?;
    Ok(rf::Resources {
        history,
        policy,
        grants: Arena::allocate(capacity.1, rf::GrantSlot::empty)?,
        networks: Arena::allocate(capacity.2, rf::NetworkSlot::empty)?,
    })
}

pub(crate) type Radio<P> =
    tx::Radio<P, Arena<OwnerSlot>, Arena<QueueSlot>, Arena<PacketSlot<tx::Packet<P>>>>;

/// The caller chooses its actual original packet owner (e.g. HostSkb).
/// Neither driver needs a second payload or queue allocation on submission.
pub(crate) fn radio<P>(
    epoch: NonZeroU64,
    policy: Policy,
    capacity: (usize, usize, usize),
) -> Result<Radio<P>> {
    tx::Radio::new(
        epoch,
        policy,
        Arena::allocate(capacity.0, OwnerSlot::default)?,
        Arena::allocate(capacity.1, QueueSlot::default)?,
        Arena::allocate(capacity.2, PacketSlot::default)?,
    )
    .map_err(|_| EINVAL)
}

pub(crate) type Scan<B> = scan::Runtime<B, Arena<u32>, Arena<scan::Slot>>;

pub(crate) fn scan<B: AsRef<[u8]>>(wiphy: WiphyId, permits: usize) -> Result<Scan<B>> {
    scan::Runtime::new(wiphy, Arena::allocate(permits, scan::Slot::default)?).map_err(|_| EINVAL)
}

pub(crate) type Ap<C, T> =
    lifecycle::AccessPoint<C, T, Arena<Option<NonZeroU64>>, Arena<Option<lifecycle::ApLink<C, T>>>>;

pub(crate) fn ap<C, T>(
    interface: NonZeroU64,
    role: lifecycle::Role,
    associations: usize,
    links: usize,
) -> Result<Ap<C, T>> {
    lifecycle::AccessPoint::new(
        interface,
        role,
        Arena::allocate(associations, || None)?,
        Arena::allocate(links, || None)?,
    )
    .map_err(|_| EINVAL)
}

pub(crate) type ApPackets<P> =
    buffer::Pool<P, Arena<buffer::OwnerSlot>, Arena<buffer::PacketSlot<P>>>;

pub(crate) fn ap_packets<P>(
    radio: NonZeroU64,
    limits: buffer::Limits,
    owners: usize,
    packets: usize,
) -> Result<ApPackets<P>> {
    buffer::Pool::new(
        radio,
        limits,
        Arena::allocate(owners, buffer::OwnerSlot::default)?,
        Arena::allocate(packets, buffer::PacketSlot::default)?,
    )
    .map_err(|_| EINVAL)
}
