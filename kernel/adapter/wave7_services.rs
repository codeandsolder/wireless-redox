// SPDX-License-Identifier: GPL-2.0-only
//! Factory-qualified Wave7 journal services and physical incarnation allocation.

use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::platform_group::Binding;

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

    /// Recover the original factory radio, including both external RF
    /// switch positions in its physical history. The caller supplies
    /// qualified possible detector exposure and NOP, not the current
    /// regulatory channel list. Never call this again for a live or
    /// firmware-restarting physical authority: retain its typed result.
    #[inline(never)]
    pub(crate) fn recover(
        &self,
        binding: Binding,
        possible_dfs: &[wireless_ieee80211::channel::Channel],
        nop_ms: u64,
    ) -> Result<DfsRecovery> {
        use wireless_ath12k::ce_hw::Chip;
        use wireless_cfg80211::regulatory::{DfsSlot, dfs_io::RadioKey};
        let key = RadioKey(match binding.rf.chip() {
            Chip::Ipq5332 => self.factory.ipq5332_key(),
            Chip::Qcn6432 => self.factory.qcn6432_key(),
        });
        let mut physical = KVVec::new();
        for channel in binding.rf.physical_channels() {
            physical.push(channel, GFP_KERNEL)?;
        }
        super::dfs_store::Journal::prepare(
            self.broker.clone(),
            key,
            self.next_radio()?,
            &physical,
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
