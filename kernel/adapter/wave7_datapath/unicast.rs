// SPDX-License-Identifier: GPL-2.0-only
//! Common retained unicast association storage for both physical roles.

use super::{
    super::{netdev::TxStats, wireless_core},
    mac,
};
use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::dispatch::{self, Result as DResult};
use wireless_mac80211::{
    runtime::tx::{
        key::KeyStorage,
        queues::{LINK_QUEUES, LinkQueues},
    },
    rx_security::{Keys, Scope},
    tx_scheduler::OwnerId,
};

pub(crate) type Pairwise<M> = KeyStorage<KBox<Keys<M>>>;
pub(crate) type Routes<L> = wireless_core::Arena<Option<mac::Route<L>>>;
pub(crate) type Queues<L> = LinkQueues<Routes<L>, L>;

/// Allocate the original table directly in its final storage. No replay or
/// key material is moved through the constrained kernel stack.
#[inline(never)]
pub(super) fn allocate_keys<M>(scope: Scope, receive_only: bool) -> DResult<KBox<Keys<M>>> {
    let slot = KBox::new_uninit(GFP_KERNEL)
        .map_err(|error| dispatch::Error::platform(Error::from(error).to_errno()))?;
    Ok(slot.write(Keys::new(scope, receive_only)))
}

pub(super) fn pairwise<M>(lifetime: NonZeroU64) -> DResult<Pairwise<M>> {
    Ok(KeyStorage::new(allocate_keys(
        Scope::Pairwise { peer: lifetime },
        false,
    )?))
}

/// Shared original association and queue storage; the role-specific
/// frontend supplies the actual MLME or AP lifecycle.
pub(super) struct Owners<P, L> {
    pub(super) peer: Option<P>,
    pub(super) queues: Option<Queues<L>>,
    stats: Arc<TxStats>,
}

impl<P, L: Copy + Eq> Owners<P, L> {
    pub(super) fn new(peer: P, stats: Arc<TxStats>) -> Self {
        Self {
            peer: Some(peer),
            queues: None,
            stats,
        }
    }

    pub(super) fn peer(&self) -> DResult<&P> {
        self.peer.as_ref().ok_or(dispatch::Error::STALE)
    }

    pub(super) fn queues(&self) -> DResult<&Queues<L>> {
        self.queues
            .as_ref()
            .filter(|queues| queues.ready())
            .ok_or(dispatch::Error::BUSY)
    }

    pub(super) fn contains(&self, route: mac::Route<L>) -> bool {
        self.queues().is_ok_and(|queues| queues.contains(route))
    }

    pub(super) fn retains(&self, route: mac::Route<L>) -> bool {
        self.queues
            .as_ref()
            .is_some_and(|queues| queues.retains(route))
    }

    /// The noncopyable terminal already proves the exact queue receipt.
    /// Keep the original statistics owner even after queue admission closes.
    pub(super) fn stats(&self, owner: OwnerId, route: mac::Route<L>) -> Option<&TxStats> {
        let queues = self.queues.as_ref()?;
        (route.owner() == owner && route.source() == queues.source()).then_some(&*self.stats)
    }
}

/// Allocate the exact common queue geometry before populating it. Both
/// roles retain any successfully allocated receipts on capacity failure.
pub(super) fn queues<L: Copy + Eq>(
    slot: &mut Option<Queues<L>>,
    qos: bool,
    new: impl FnOnce(Routes<L>) -> core::result::Result<Queues<L>, mac::Error>,
) -> DResult<&mut Queues<L>> {
    if slot.is_none() {
        let storage = wireless_core::Arena::allocate(if qos { LINK_QUEUES } else { 2 }, || None)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        *slot = Some(new(storage).map_err(wireless_cfg80211::runtime::station::mac_error)?);
    }
    let queues = slot.as_mut().ok_or(dispatch::Error::STALE)?;
    if queues.qos() != qos {
        return Err(dispatch::Error::STALE);
    }
    Ok(queues)
}
