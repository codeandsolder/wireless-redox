// SPDX-License-Identifier: GPL-2.0-only
//! Linux DMA, BAR, streaming buffer and timing adapter for native MT7925.
//!
//! The eventual PCI owner establishes the DMA mask before any allocation,
//! keeps the exclusive BAR and bound device alive, and serializes reset,
//! remap and ring ownership. No hardware is touched by the Kbuild probe.

use core::{mem::ManuallyDrop, num::NonZeroU16};
use kernel::{
    device::{Bound, Device},
    dma::CoherentAllocation,
    prelude::*,
    sync::Arc,
    time::{ClockSource, Delta, Monotonic, delay::fsleep},
};
use wireless_mt7925::{
    boot,
    descriptor::{DMA_DONE, RawDescriptor},
    dma_link::{self, Owners},
    mmio,
    pci::{RingKind, RingMemory},
    ring,
    session::{Epoch, Event},
    transport::Received,
};

use super::{
    mmio_region::MmioRegion,
    streaming::{self, DeviceRef},
};

unsafe extern "C" {
    fn wireless_redox_dma_wmb();
    fn wireless_redox_dma_rmb();
    fn wireless_redox_dma_mask_32(device: *mut c_void) -> c_int;
}

/// # Safety
/// Caller owns the bound PCI device and has made no DMA allocations or
/// streaming mappings. No other driver may use or change its DMA mask.
pub(crate) unsafe fn configure_dma_mask(device: &DeviceRef) -> Result {
    // SAFETY: the retained device is live, exclusive and has no active mappings.
    kernel::error::to_result(unsafe { wireless_redox_dma_mask_32(device.raw().cast()) })
}

/// The single remap-capable BAR owner. WFDMA backends receive references
/// to the fixed ring offsets only, never unrestricted remap access.
pub(crate) struct Bar {
    epoch: Epoch,
    region: Arc<MmioRegion>,
}

impl Bar {
    /// # Safety
    /// This is the exclusive MT7925 BAR for the given device epoch; no other
    /// owner may modify the remap selectors or access their aperture.
    pub(crate) unsafe fn new(epoch: Epoch, region: Arc<MmioRegion>) -> Self {
        Self { epoch, region }
    }

    pub(crate) fn into_registers(self) -> mmio::Registers<Self> {
        let bytes = self.region.io().maxsize() as u64;
        mmio::Registers::new(self, bytes)
    }
}

impl mmio::Io for Bar {
    type Error = Error;

    fn read32(&mut self, offset: u32) -> Result<u32> {
        self.region
            .io()
            .try_read32(usize::try_from(offset).map_err(|_| EOVERFLOW)?)
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result {
        self.region
            .io()
            .try_write32(value, usize::try_from(offset).map_err(|_| EOVERFLOW)?)
    }
}

/// A real external fence, not merely a cleared WFDMA busy bit.
pub(crate) struct Fence {
    epoch: Epoch,
}

impl Fence {
    /// # Safety
    /// The PCI owner has stopped submissions, synchronized IRQ and NAPI,
    /// stopped/reset all device DMA and firmware access to this epoch's
    /// mappings, and fenced old queued receive events.
    pub(crate) unsafe fn after_platform_fence(epoch: Epoch) -> Self {
        Self { epoch }
    }
}

/// Coherent storage not yet exposed to hardware. Failure here frees it.
pub(crate) struct Prepared {
    epoch: Epoch,
    memory: RingMemory,
    allocation: CoherentAllocation<u32>,
}

impl Prepared {
    pub(crate) fn allocate(device: &Device<Bound>, epoch: Epoch, kind: RingKind) -> Result<Self> {
        let words = kind.spec().count * 4;
        let allocation = CoherentAllocation::<u32>::alloc_coherent(device, words, GFP_KERNEL)?;
        let memory = RingMemory::new(kind, allocation.dma_handle() as u64, allocation.size())
            .map_err(|_| EOVERFLOW)?;
        for index in 0..kind.spec().count {
            for (word, value) in RawDescriptor::FREE.0.into_iter().enumerate() {
                kernel::dma_write!(allocation, index * 4 + word, = value.to_le())?;
            }
        }
        Ok(Self {
            epoch,
            memory,
            allocation,
        })
    }

    pub(crate) const fn memory(&self) -> RingMemory {
        self.memory
    }

    /// Once armed, the storage will not be freed implicitly even if register
    /// setup fails. Arm before programming the coherent ring address.
    pub(crate) fn arm(self, bar: &Bar) -> core::result::Result<HardwareRing, Self> {
        let last = self.memory.kind().spec().registers.dma_index as usize;
        if bar.epoch != self.epoch || last + 4 > bar.region.io().maxsize() {
            return Err(self);
        }
        // SAFETY: the initialized coherent descriptor words must precede
        // any MMIO register programming that makes them device-visible.
        unsafe { wireless_redox_dma_wmb() };
        Ok(HardwareRing {
            epoch: self.epoch,
            memory: self.memory,
            allocation: ManuallyDrop::new(self.allocation),
            bar: bar.region.clone(),
        })
    }
}

/// Owns the coherent allocation plus a fixed, checked register block.
pub(crate) struct HardwareRing {
    epoch: Epoch,
    memory: RingMemory,
    allocation: ManuallyDrop<CoherentAllocation<u32>>,
    bar: Arc<MmioRegion>,
}

impl HardwareRing {
    pub(crate) const fn memory(&self) -> RingMemory {
        self.memory
    }

    /// Consume only after Ring::into_parts_after_drain and a matching
    /// external device fence. A mismatched proof retains the allocation.
    pub(crate) fn release(self, fence: &Fence) -> core::result::Result<(), Self> {
        if fence.epoch != self.epoch {
            return Err(self);
        }
        drop(ManuallyDrop::into_inner(self.allocation));
        Ok(())
    }

    fn index(&self, index: usize) -> Result<usize> {
        if index >= self.memory.kind().spec().count {
            return Err(EINVAL);
        }
        Ok(index * 4)
    }

    fn read_word(&self, word: usize) -> Result<u32> {
        let allocation = &*self.allocation;
        kernel::dma_read!(allocation, word,).map(u32::from_le)
    }
}

impl ring::Io for HardwareRing {
    type Error = Error;

    fn write_descriptor(&mut self, index: usize, desc: RawDescriptor) -> Result {
        let base = self.index(index)?;
        let allocation = &*self.allocation;
        for (word, value) in desc.0.into_iter().enumerate() {
            kernel::dma_write!(allocation, base + word, = value.to_le())?;
        }
        Ok(())
    }

    fn publish_barrier(&mut self) -> Result {
        // SAFETY: order coherent descriptor writes before the doorbell.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }

    fn write_producer(&mut self, index: usize) -> Result {
        self.index(index)?;
        let offset = self.memory.kind().spec().registers.cpu_index as usize;
        self.bar
            .io()
            .try_write32(u32::try_from(index).map_err(|_| EOVERFLOW)?, offset)
    }

    fn read_consumer(&mut self) -> Result<u32> {
        let offset = self.memory.kind().spec().registers.dma_index as usize;
        self.bar.io().try_read32(offset)
    }

    fn consume_barrier(&mut self) -> Result {
        // SAFETY: the validated consumer observation precedes mapping release.
        unsafe { wireless_redox_dma_rmb() };
        Ok(())
    }

    fn read_rx_descriptor(&mut self, index: usize) -> Result<RawDescriptor> {
        let base = self.index(index)?;
        // Read done exactly once. Other writeback words are not observed
        // until the device has transferred ownership and the DMA acquire
        // barrier has completed.
        let ctrl = self.read_word(base + 1)?;
        if ctrl & DMA_DONE == 0 {
            return Ok(RawDescriptor([0, ctrl, 0, 0]));
        }
        // SAFETY: the hardware done bit was observed in the coherent ring.
        unsafe { wireless_redox_dma_rmb() };
        Ok(RawDescriptor([
            self.read_word(base)?,
            ctrl,
            self.read_word(base + 2)?,
            self.read_word(base + 3)?,
        ]))
    }
}

/// Own the CPU-only metadata allocation independently of coherent DMA.
/// No self-referential kernel object or raw slot slice is required.
pub(crate) struct Slots<T>(KVVec<ring::Slot<T>>);

impl<T> Slots<T> {
    pub(crate) fn allocate(kind: RingKind) -> Result<Self> {
        let count = kind.spec().count;
        let mut slots = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(ring::Slot::empty(), GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}

impl<T> ring::Storage for Slots<T> {
    type Owner = T;

    fn slots(&self) -> &[ring::Slot<T>] {
        self.0.as_slice()
    }

    fn slots_mut(&mut self) -> &mut [ring::Slot<T>] {
        self.0.as_mut_slice()
    }
}

pub(crate) type CommandRing = ring::Ring<HardwareRing, Slots<Owners<streaming::Tx>>>;
pub(crate) type ReceiveRing = ring::Ring<HardwareRing, Slots<streaming::Rx>>;

/// The PCI owner supplies the sleepable TX/RX wait queues and dispatches
/// unsolicited events. It must not hold an IRQ spinlock over these waits.
pub(crate) trait Queues {
    fn wait_tx(&mut self, ring: RingKind, deadline_ms: u64) -> Result;
    fn receive(&mut self, scratch: &mut [u8], deadline_ms: u64) -> Result<Option<Received>>;
    fn event(&mut self, event: Event<'_>) -> Result;
}

/// The concrete streaming-map implementation used by the native DmaLink.
pub(crate) struct Platform<'a, Q> {
    device: DeviceRef,
    queues: &'a mut Q,
}

impl<'a, Q> Platform<'a, Q> {
    pub(crate) fn new(device: DeviceRef, queues: &'a mut Q) -> Self {
        Self { device, queues }
    }
}

impl<Q: Queues> dma_link::Platform for Platform<'_, Q> {
    type Error = Error;
    type Mapping = streaming::Tx;

    fn map(&mut self, first: &[u8], second: &[u8]) -> Result<dma_link::Mapping<Self::Mapping>> {
        streaming::Tx::prepare_mt7925(self.device.clone(), first, second)
    }

    fn reclaim(&mut self, owner: Self::Mapping) {
        drop(owner);
    }

    fn now_ms(&self) -> u64 {
        monotonic_ms()
    }

    fn wait_tx(&mut self, ring: RingKind, deadline_ms: u64) -> Result {
        self.queues.wait_tx(ring, deadline_ms)
    }

    fn receive(&mut self, scratch: &mut [u8], deadline_ms: u64) -> Result<Option<Received>> {
        self.queues.receive(scratch, deadline_ms)
    }

    fn event(&mut self, event: Event<'_>) -> Result {
        self.queues.event(event)
    }
}

/// WFDMA-specific streaming geometry; the allocation and exact mapping
/// guard are shared with CE, but no CE protocol dependency is needed.
impl streaming::Tx {
    pub(crate) fn prepare_mt7925(
        device: DeviceRef,
        first: &[u8],
        second: &[u8],
    ) -> Result<dma_link::Mapping<Self>> {
        let length = first.len().checked_add(second.len()).ok_or(EOVERFLOW)?;
        let bytes = u16::try_from(length)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(EINVAL)?;
        if bytes.get() > wireless_mt7925::descriptor::DMA_LEN_MAX {
            return Err(EINVAL);
        }
        let owner = Self::prepare_raw(device, bytes, |target| {
            let (a, b) = target.split_at_mut(first.len());
            a.copy_from_slice(first);
            b.copy_from_slice(second);
            Ok(())
        })?;
        let (address, _) = owner.extent();
        let buffer =
            wireless_mt7925::descriptor::Buffer::new(address, length).map_err(|_| EOVERFLOW)?;
        Ok(dma_link::Mapping { buffer, owner })
    }
}

impl streaming::Rx {
    /// Map exactly the advertised RX extent rather than allocator padding.
    pub(crate) fn prepare_mt7925(
        device: DeviceRef,
        bytes: NonZeroU16,
    ) -> Result<dma_link::Mapping<Self>> {
        if bytes.get() > wireless_mt7925::descriptor::DMA_LEN_MAX {
            return Err(EINVAL);
        }
        let owner = Self::prepare_raw(device, bytes, streaming::RxExtent::Requested)?;
        let (address, _) = owner.extent();
        let buffer = wireless_mt7925::descriptor::Buffer::new(address, usize::from(bytes.get()))
            .map_err(|_| EOVERFLOW)?;
        Ok(dma_link::Mapping { buffer, owner })
    }

    /// Complete the exact original mapping before exposing RX bytes.
    pub(crate) fn complete_mt7925(
        self,
        buffer: wireless_mt7925::descriptor::Buffer,
        completion: wireless_mt7925::descriptor::RxCompletion,
    ) -> core::result::Result<Option<streaming::CpuPacket>, streaming::SyncFailure<Self>> {
        let packet =
            self.complete_raw(u64::from(buffer.address()), buffer.length(), completion.len)?;
        Ok(if completion.drop { None } else { Some(packet) })
    }
}

/// Prepare an exact WFDMA receive mapping before staging it in the ring.
pub(crate) fn rx_buffer(
    device: DeviceRef,
    bytes: NonZeroU16,
) -> Result<dma_link::Mapping<streaming::Rx>> {
    streaming::Rx::prepare_mt7925(device, bytes)
}

fn monotonic_ms() -> u64 {
    // ClockSource promises a value from zero to KTIME_MAX.
    (Monotonic::ktime_get() / kernel::time::NSEC_PER_MSEC) as u64
}

pub(crate) struct LinuxTime;

impl boot::Time for LinuxTime {
    fn now_ms(&self) -> u64 {
        monotonic_ms()
    }

    fn sleep_ms(&mut self, mut milliseconds: u64) {
        // fsleep accepts at most i32::MAX microseconds. The boot protocol
        // uses only 1, 2 and 50 ms; retain correct semantics for any caller.
        while milliseconds != 0 {
            let chunk = milliseconds.min(2_000_000);
            fsleep(Delta::from_millis(chunk as i64));
            milliseconds -= chunk;
        }
    }
}
