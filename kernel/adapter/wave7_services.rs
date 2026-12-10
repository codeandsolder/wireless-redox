// SPDX-License-Identifier: GPL-2.0-only
//! Factory-qualified Wave7 journal services and physical incarnation allocation.

use super::dfs_store::{Journal, Preboot};
use core::{
    num::NonZeroU64,
    sync::atomic::{AtomicU64, Ordering},
};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_group::Binding,
    platform_lifecycle::{Inventory, MAX_DEVICES},
};
use wireless_cfg80211::regulatory::{DfsSlot, dfs_io::RadioKey};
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

struct PhysicalRadio {
    binding: Binding,
    recovery: PrebootHistory,
}

/// Non-copy per-group persistent history. The exact original journal
/// reservation survives firmware boot changes; no boot-local callbacks
/// or DMA resources are retained here.
pub(crate) struct PhysicalRadios {
    slots: [Option<PhysicalRadio>; MAX_DEVICES],
}

impl PhysicalRadios {
    /// Acquire all original keys and retained histories before firmware
    /// starts, outside the HIF, WLFW and shared Core locks.
    #[inline(never)]
    pub(crate) fn new(
        services: &Services,
        inventory: &Inventory,
        bindings: impl Iterator<Item = Binding>,
    ) -> Result<Self> {
        let mut slots = core::array::from_fn(|_| None);
        for binding in bindings {
            let slot = usize::from(inventory.device_index(binding.boot).ok_or(EINVAL)?);
            if slots[slot].is_some() {
                return Err(EINVAL);
            }
            slots[slot] = Some(PhysicalRadio {
                binding,
                recovery: services.preboot(binding)?,
            });
        }
        if slots
            .iter()
            .zip(inventory.boots())
            .any(|(slot, boot)| slot.is_some() != boot.is_some())
        {
            return Err(EINVAL);
        }
        Ok(Self { slots })
    }

    /// The original Linux node, device and RF path must match at the
    /// same physical slot. Only firmware generation may advance.
    pub(crate) fn radio(&self, inventory: &Inventory, binding: Binding) -> Result<NonZeroU64> {
        // A successor must retain the complete original physical group,
        // not merely match the one member being queried.
        if self
            .slots
            .iter()
            .zip(inventory.boots())
            .any(|(original, boot)| match (original, boot) {
                (Some(original), Some(boot)) => {
                    original.binding.boot.device != boot.device
                        || original.binding.boot.generation > boot.generation
                }
                (None, None) => false,
                _ => true,
            })
        {
            return Err(EINVAL);
        }
        let slot = usize::from(inventory.device_index(binding.boot).ok_or(EINVAL)?);
        let original = self.slots[slot].as_ref().ok_or(EINVAL)?;
        if original.binding.node != binding.node
            || original.binding.boot.device != binding.boot.device
            || original.binding.rf != binding.rf
        {
            return Err(EINVAL);
        }
        Ok(original.recovery.radio())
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
