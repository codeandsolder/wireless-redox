// SPDX-License-Identifier: GPL-2.0-only
//! Concrete independent coherent TX-monitor allocation and pointer binding.
//!
//! Allocate and initialize before exposing any DMA address. The same
//! firmware-managed pointer implementation serves split LMAC tables and
//! this independently allocated four-word table. The original owner is
//! retained through the physical device group fence.

use super::{
    Armed, DescriptorWords, LmacPointer, Prepared, SharedPointerStorage, release_slots,
    wireless_redox_dma_wmb,
};
use core::sync::atomic::Ordering;
use kernel::{
    device::{Bound, Device},
    prelude::*,
    sync::{Arc, UniqueArc},
};
use wireless_ath12k::{
    dp_hw, dp_lmac,
    platform_lifecycle::GroupDrained,
    srng_hw::{self, DmaRegion, Register},
    transport::BootIdentity,
    tx_monitor_rings::{self, Kind, Memory, Notification, Plan, Ready, Workers},
};

#[path = "tx_monitor/owner.rs"]
pub(crate) mod owner;

pub(crate) type Source = tx_monitor_rings::SourceCursor<DescriptorWords, LmacPointer<false>>;
pub(crate) type Destination =
    tx_monitor_rings::DestinationCursor<DescriptorWords, LmacPointer<true>>;

/// No MMIO or previously published coherent allocations are accessible
/// during this initialization. Every address comes from the prepared set.
struct Initialize<'a>(&'a [Prepared; 3]);

impl srng_hw::Io for Initialize<'_> {
    type Error = Error;

    fn write32(&mut self, _: Register, _: u32) -> Result {
        Err(EINVAL)
    }

    fn read32(&mut self, _: Register) -> Result<u32> {
        Err(EINVAL)
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result {
        let (allocation, words) = self
            .0
            .iter()
            .find_map(|allocation| {
                allocation
                    .region
                    .word_range(region)
                    .ok()
                    .map(|words| (allocation, words))
            })
            .ok_or(EINVAL)?;
        let allocation = &allocation.allocation;
        for word in words {
            kernel::dma_write!(allocation, word, = 0u32)?;
        }
        Ok(())
    }

    fn publish_dma(&mut self) -> Result {
        // SAFETY: architecture DMA write barrier; no pointer arguments.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }
}

/// Original coherent allocation pair and shared pointer storage. A failed
/// second worker claim leaves the successful prefix in its original owner;
/// release only unbound allocations here after all workers are drained.
pub(crate) struct Bindings {
    boot: BootIdentity,
    workers: Workers,
    pointers: Arc<SharedPointerStorage>,
    rings: [Option<Armed>; 2],
}

impl Bindings {
    /// Allocate the complete original inventory and initialize it before
    /// any firmware publication. No arm occurs before every fallible
    /// allocation and initialization has succeeded.
    #[inline(never)]
    pub(crate) fn allocate(
        device: &Device<Bound>,
        hardware: &dp_hw::Initialized,
        lmac: &dp_lmac::Initialized,
        entries: [u32; 2],
        notification: Notification,
        additional_live: &[DmaRegion],
    ) -> Result<KBox<Self>> {
        let boot = hardware.init().boot();
        let geometry = [
            tx_monitor_rings::geometry(entries[0]).map_err(|_| EINVAL)?,
            tx_monitor_rings::geometry(entries[1]).map_err(|_| EINVAL)?,
        ];
        let storage = [
            Prepared::allocate(device, boot, geometry[0].words() * 4)?,
            Prepared::allocate(device, boot, geometry[1].words() * 4)?,
            Prepared::allocate(device, boot, tx_monitor_rings::POINTER_BYTES)?,
        ];
        let memory = Memory {
            source: storage[0].region(),
            destination: storage[1].region(),
            pointers: storage[2].region(),
        };
        let plan =
            Plan::new(hardware, lmac, memory, notification, additional_live).map_err(|_| EINVAL)?;
        let workers = plan.initialize(&mut Initialize(&storage))?;
        let output = KBox::new_uninit(GFP_KERNEL)?;
        let shared = UniqueArc::new_uninit(GFP_KERNEL)?;
        let [source, destination, pointers] = storage;
        let pointers = shared
            .write(SharedPointerStorage::new(pointers.arm()))
            .into();
        Ok(output.write(Self {
            boot,
            workers,
            pointers,
            rings: [Some(source.arm()), Some(destination.arm())],
        }))
    }

    /// The original startup plan remains associated with both workers.
    pub(crate) fn ready(&self) -> Option<Ready<'_>> {
        if self.pointers.retired.load(Ordering::Acquire) {
            None
        } else {
            self.workers.ready()
        }
    }

    /// Exact boot whose physical group fence authorizes release.
    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    fn parts<const DESTINATION: bool>(
        &mut self,
        kind: Kind,
        index: usize,
    ) -> Result<(DescriptorWords, LmacPointer<DESTINATION>)> {
        let ring = self.workers.ring(kind);
        let allocation = ring.allocation();
        let pointer = LmacPointer {
            remote: self.pointers.word(self.boot, allocation.remote)?,
            host: self.pointers.word(self.boot, allocation.host)?,
            _read: None,
            _write: self.pointers.clone(),
            refill_recovery: None,
        };
        let storage = self.rings.get_mut(index).ok_or(EINVAL)?;
        let words = DescriptorWords::new_region(
            storage,
            self.boot,
            allocation.descriptors,
            ring.geometry().words(),
        )?;
        Ok((words, pointer))
    }

    /// Transfer the exact original coherent source into the shared cursor.
    pub(crate) fn source(&mut self) -> Result<Source> {
        let allocation = self.workers.ring(Kind::Source).allocation();
        let mut input = Some(self.parts::<false>(Kind::Source, 0)?);
        match self.workers.bind_source(self.boot, allocation, &mut input) {
            Ok(source) => Ok(source),
            Err(_) => {
                self.rings[0] = input.take().map(|(words, _)| words.into_storage());
                Err(EINVAL)
            }
        }
    }

    /// Transfer the original destination cursor, without reinitializing
    /// a source or taking its descriptor allocation.
    pub(crate) fn destination(&mut self) -> Result<Destination> {
        let allocation = self.workers.ring(Kind::Destination).allocation();
        let mut input = Some(self.parts::<true>(Kind::Destination, 1)?);
        match self
            .workers
            .bind_destination(self.boot, allocation, &mut input)
        {
            Ok(destination) => Ok(destination),
            Err(_) => {
                self.rings[1] = input.take().map(|(words, _)| words.into_storage());
                Err(EINVAL)
            }
        }
    }

    /// Authorize deferred pointer release and free only unbound backing.
    /// Bound cursor descriptor owners are retired separately by their
    /// original worker in the same resource-release phase.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        release_slots(&mut self.rings, proof)?;
        self.pointers.retire(proof)
    }
}
