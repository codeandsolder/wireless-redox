// SPDX-License-Identifier: GPL-2.0-only
//! Shared streaming packet mappings using the target kernel's skb and DMA APIs.
//!
//! The platform keeps the original bound device alive for the lifetime of
//! every mapping. Ring owners hold mapped packets until terminal completion
//! or fenced retirement; ordinary destruction before publication unmaps them.
//! RX returns a different CPU-only type after unmapping the original extent.

use core::{num::NonZeroU16, ptr::NonNull};
use kernel::{
    bindings::{device, net_device, sk_buff},
    device::{Bound, Device},
    dma::DataDirection,
    prelude::*,
    sync::aref::ARef,
};

use wireless_mac80211::tx_scheduler::PriorityInput;

unsafe extern "C" {
    fn wireless_redox_memzero(data: *mut u8, bytes: usize);
    fn wireless_redox_skb_alloc(bytes: u32) -> *mut sk_buff;
    fn wireless_redox_skb_free(packet: *mut sk_buff);
    fn wireless_redox_skb_length(packet: *const sk_buff) -> u32;
    fn wireless_redox_skb_data(packet: *mut sk_buff) -> *mut u8;
    fn wireless_redox_skb_tailroom(packet: *const sk_buff) -> u32;
    fn wireless_redox_skb_put(packet: *mut sk_buff, bytes: u32);
    fn wireless_redox_skb_expose(packet: *mut sk_buff, offset: u32, bytes: u32) -> c_int;
    fn wireless_redox_rx_skb_alloc(bytes: u32) -> *mut sk_buff;
    fn wireless_redox_rx_skb_append(skb: *mut sk_buff, data: *const u8, bytes: u32) -> c_int;
    fn wireless_redox_rx_skb_clone_range(
        skb: *mut sk_buff,
        offset: u32,
        bytes: u32,
    ) -> *mut sk_buff;
    fn wireless_redox_rx_skb_chain(head: *mut sk_buff, part: *mut sk_buff) -> c_int;
    fn wireless_redox_rx_skb_rewrite(
        skb: *mut sk_buff,
        offset: u32,
        bytes: u32,
        header: *const u8,
    ) -> c_int;
    fn wireless_redox_rx_skb_destination(skb: *mut sk_buff, destination: *const u8) -> c_int;
    fn wireless_redox_rx_skb_payload(skb: *const sk_buff, output: *mut u8, bytes: u32) -> c_int;
    fn wireless_redox_rx_skb_enqueue(
        skb: *mut sk_buff,
        dev: *mut net_device,
        checksum_verified: bool,
    ) -> c_int;

    fn wireless_redox_dma_map_single(
        device: *mut c_void,
        data: *mut u8,
        bytes: u32,
        direction: u32,
        address: *mut u64,
    ) -> c_int;
    fn wireless_redox_dma_unmap_single(
        device: *mut c_void,
        address: u64,
        bytes: u32,
        direction: u32,
    );
}

/// Erase an initialized, exclusively borrowed byte range.
pub(super) fn erase(bytes: &mut [u8]) {
    // SAFETY: the slice owns a writable initialized extent for this call.
    unsafe { wireless_redox_memzero(bytes.as_mut_ptr(), bytes.len()) };
}

/// Retain the original Linux device for every streaming DMA mapping.
/// The platform must keep its DMA configuration and binding intact until
/// the group has drained all mappings.
#[derive(Clone)]
pub(crate) struct DeviceRef(ARef<Device>);

impl DeviceRef {
    /// # Safety
    /// The caller must guarantee that the bound device's DMA configuration
    /// remains valid through all mappings created from this handle,
    /// including during unbind and recovery.
    pub(crate) unsafe fn from_bound(bound: &Device<Bound>) -> Self {
        // Device<Ctx> is repr(transparent) over the underlying struct device.
        let raw = core::ptr::from_ref(bound).cast::<device>().cast_mut();
        // SAFETY: bound proves the pointer is live; get_device retains it.
        Self(unsafe { Device::get_device(raw) })
    }

    pub(super) fn device(&self) -> &Device {
        &self.0
    }

    pub(super) fn raw(&self) -> *mut device {
        core::ptr::from_ref(&*self.0).cast::<device>().cast_mut()
    }
}

/// A fresh, uniquely owned linear skb. Never expose a mutable slice while
/// a streaming DMA mapping exists.
struct Packet {
    raw: NonNull<sk_buff>,
    data: NonNull<u8>,
    capacity: u32,
    sensitive: u16,
    priority: PriorityInput,
}

// SAFETY: Packet exclusively owns a newly allocated linear skb. No CPU
// slice escapes an operation and the kernel permits skb destruction on
// another CPU. Moving the owner does not move its packet storage.
unsafe impl Send for Packet {}

impl Packet {
    fn allocate(bytes: NonZeroU16) -> Result<Self> {
        // SAFETY: dev_alloc_skb returns a new linear, unshared skb, or null.
        let raw = NonNull::new(unsafe { wireless_redox_skb_alloc(u32::from(bytes.get())) })
            .ok_or(ENOMEM)?;
        // SAFETY: raw is the uniquely owned fresh skb, with zero data length.
        let data = NonNull::new(unsafe { wireless_redox_skb_data(raw.as_ptr()) });
        // SAFETY: the skb is still live and no other owner can change it.
        let capacity = unsafe { wireless_redox_skb_tailroom(raw.as_ptr()) };
        let Some(data) = data.filter(|data| data.as_ptr().addr().is_multiple_of(4)) else {
            // SAFETY: this is the only owner of the never-mapped skb.
            unsafe { wireless_redox_skb_free(raw.as_ptr()) };
            return Err(EINVAL);
        };
        let packet = Self {
            raw,
            data,
            capacity,
            sensitive: 0,
            priority: PriorityInput::Default,
        };
        if capacity < u32::from(bytes.get()) {
            return Err(EINVAL);
        }
        Ok(packet)
    }

    /// Initialize only the extent that will be mapped. RX uses the original
    /// tailroom, including allocator padding: a malformed completion must
    /// never make Rust read uninitialized bytes.
    fn initialize(&mut self, bytes: NonZeroU16) -> Result<&mut [u8]> {
        if u32::from(bytes.get()) > self.capacity {
            return Err(EINVAL);
        }
        let count = usize::from(bytes.get());
        // SAFETY: unique unmapped allocation, checked linear extent, u8
        // alignment. Initialize every byte before forming a Rust slice.
        unsafe {
            self.data.as_ptr().write_bytes(0, count);
            Ok(core::slice::from_raw_parts_mut(self.data.as_ptr(), count))
        }
    }

    fn set_length(&mut self, bytes: u16) {
        // SAFETY: all callers have bounded length by the original tailroom,
        // this skb is uniquely owned, linear and unmapped with zero length.
        unsafe { wireless_redox_skb_put(self.raw.as_ptr(), u32::from(bytes)) };
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        if self.sensitive != 0 {
            // SAFETY: this is the original uniquely owned linear extent,
            // bounded by capacity and no longer mapped to the device.
            unsafe { wireless_redox_memzero(self.data.as_ptr(), usize::from(self.sensitive)) };
        }
        // SAFETY: sole skb owner, and its streaming mapping (if any) is
        // retired before Packet destruction.
        unsafe { wireless_redox_skb_free(self.raw.as_ptr()) };
    }
}

/// The exact streaming mapping. Its destructor always uses the same device,
/// address, size and direction as the successful map.
struct Mapping {
    device: DeviceRef,
    address: u64,
    bytes: NonZeroU16,
    direction: DataDirection,
}

impl Mapping {
    fn new(
        device: DeviceRef,
        packet: &mut Packet,
        bytes: NonZeroU16,
        direction: DataDirection,
    ) -> Result<Self> {
        if u32::from(bytes.get()) > packet.capacity {
            return Err(EINVAL);
        }
        let mut address = 0;
        // SAFETY: packet is uniquely owned and contains a checked initialized
        // linear extent. DeviceRef retains the exact DMA-capable device.
        // The helper reports mapping_error before returning success.
        kernel::error::to_result(unsafe {
            wireless_redox_dma_map_single(
                device.raw().cast(),
                packet.data.as_ptr(),
                u32::from(bytes.get()),
                direction as u32,
                &mut address,
            )
        })?;
        Ok(Self {
            device,
            address,
            bytes,
            direction,
        })
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the guard owns precisely one successful map; the caller
        // retains it while the device can access it. All arguments match map.
        unsafe {
            wireless_redox_dma_unmap_single(
                self.device.raw().cast(),
                self.address,
                u32::from(self.bytes.get()),
                self.direction as u32,
            )
        };
    }
}

/// Device-owned TX bytes. The field order retires the DMA map before the skb.
pub(crate) struct Tx {
    _mapping: Mapping,
    _packet: Packet,
}

impl Tx {
    /// Encode straight into initialized skb storage, then map only the
    /// transmitted bytes. Failure drops any never-published resources.
    pub(super) fn prepare_raw(
        device: DeviceRef,
        bytes: NonZeroU16,
        encode: impl FnOnce(&mut [u8]) -> Result,
    ) -> Result<Self> {
        Self::prepare_mapped(device, bytes, false, encode)
    }

    /// Command DMA copies can contain keys. Clear the complete initialized
    /// extent on rollback, terminal completion or fenced retirement.
    pub(super) fn prepare_sensitive(
        device: DeviceRef,
        bytes: NonZeroU16,
        encode: impl FnOnce(&mut [u8]) -> Result,
    ) -> Result<Self> {
        Self::prepare_mapped(device, bytes, true, encode)
    }

    fn prepare_mapped(
        device: DeviceRef,
        bytes: NonZeroU16,
        sensitive: bool,
        encode: impl FnOnce(&mut [u8]) -> Result,
    ) -> Result<Self> {
        let mut packet = Packet::allocate(bytes)?;
        if sensitive {
            packet.sensitive = bytes.get();
        }
        encode(packet.initialize(bytes)?)?;
        packet.set_length(bytes.get());
        let mapping = Mapping::new(device, &mut packet, bytes, DataDirection::ToDevice)?;
        Ok(Self {
            _mapping: mapping,
            _packet: packet,
        })
    }

    /// Map an existing uniquely owned linear skb without copying payload.
    /// On mapping failure return the original CPU packet intact.
    pub(super) fn from_cpu(
        device: DeviceRef,
        mut packet: CpuPacket,
    ) -> core::result::Result<Self, SyncFailure<CpuPacket>> {
        let Some(bytes) = NonZeroU16::new(packet.bytes) else {
            return Err(SyncFailure {
                reason: EINVAL,
                owner: packet,
            });
        };
        match Mapping::new(device, &mut packet.packet, bytes, DataDirection::ToDevice) {
            Ok(mapping) => Ok(Self {
                _mapping: mapping,
                _packet: packet.packet,
            }),
            Err(reason) => Err(SyncFailure {
                reason,
                owner: packet,
            }),
        }
    }

    /// Retire the exact streaming mapping before exposing its original skb.
    /// The caller must have terminal completion or an actual DMA fence.
    pub(super) fn into_cpu(self) -> CpuPacket {
        let Self {
            _mapping: mapping,
            _packet: packet,
        } = self;
        let bytes = mapping.bytes.get();
        drop(mapping);
        CpuPacket { packet, bytes }
    }

    pub(super) fn extent(&self) -> (u64, NonZeroU16) {
        (self._mapping.address, self._mapping.bytes)
    }
}

/// RX mapping, inaccessible to the CPU until completion and unmap.
pub(crate) struct Rx {
    mapping: Mapping,
    packet: Packet,
}

/// Select the posted extent before the streaming mapping is established.
pub(super) enum RxExtent {
    Requested,
    Tailroom,
}

/// A failed CPU transition preserves the exact original mapping owner.
pub(super) struct SyncFailure<T> {
    pub reason: Error,
    pub owner: T,
}

impl Rx {
    pub(super) fn prepare_raw(
        device: DeviceRef,
        bytes: NonZeroU16,
        extent: RxExtent,
    ) -> Result<Self> {
        let mut packet = Packet::allocate(bytes)?;
        let extent = match extent {
            RxExtent::Requested => bytes,
            RxExtent::Tailroom => u16::try_from(packet.capacity)
                .ok()
                .and_then(NonZeroU16::new)
                .ok_or(EOVERFLOW)?,
        };
        packet.initialize(extent)?;
        let mapping = Mapping::new(device, &mut packet, extent, DataDirection::FromDevice)?;
        Ok(Self { mapping, packet })
    }

    pub(super) fn extent(&self) -> (u64, NonZeroU16) {
        (self.mapping.address, self.mapping.bytes)
    }

    /// The completed descriptor must describe this mapping exactly.
    /// CPU access starts only after unmapping the original extent.
    pub(super) fn complete_raw(
        self,
        address: u64,
        extent: u16,
        length: u16,
    ) -> core::result::Result<CpuPacket, SyncFailure<Self>> {
        if self.mapping.address != address || self.mapping.bytes.get() != extent || length > extent
        {
            return Err(SyncFailure {
                reason: EINVAL,
                owner: self,
            });
        }
        let Self {
            mapping,
            mut packet,
        } = self;
        drop(mapping);
        packet.set_length(length);
        Ok(CpuPacket {
            packet,
            bytes: length,
        })
    }
}

/// Unmapped packet with only the validated completed data visible to Rust.
pub(crate) struct CpuPacket {
    packet: Packet,
    bytes: u16,
}

impl CpuPacket {
    /// Construct a CPU-owned linear skb directly from an encoder. The
    /// same allocation can subsequently be mapped for native transmission.
    pub(crate) fn prepare(
        bytes: NonZeroU16,
        encode: impl FnOnce(&mut [u8]) -> Result,
    ) -> Result<Self> {
        let mut packet = Packet::allocate(bytes)?;
        encode(packet.initialize(bytes)?)?;
        packet.set_length(bytes.get());
        Ok(Self {
            packet,
            bytes: bytes.get(),
        })
    }

    /// Adopt a netdev TX skb in process context, preserving the original
    /// allocation whenever the kernel already supplied unique linear data.
    /// The original skb length is checked before forming any Rust slice.
    pub(crate) fn from_host(packet: super::host_skb::HostSkb) -> Result<Self> {
        let packet = packet.prepare()?;
        let bytes = u16::try_from(packet.len()).map_err(|_| EOVERFLOW)?;
        if bytes == 0 {
            return Err(EINVAL);
        }
        let priority = packet.priority();
        let raw = NonNull::new(packet.into_raw()).ok_or(EIO)?;
        // SAFETY: prepare established a unique linear skb with initialized
        // data of exactly bytes length; no other producer retains it.
        let data = NonNull::new(unsafe { wireless_redox_skb_data(raw.as_ptr()) });
        let Some(data) = data else {
            // SAFETY: this is the unique original reference.
            unsafe { wireless_redox_skb_free(raw.as_ptr()) };
            return Err(EINVAL);
        };
        Ok(Self {
            packet: Packet {
                raw,
                data,
                capacity: u32::from(bytes),
                sensitive: 0,
                priority,
            },
            bytes,
        })
    }

    /// Return the original prepared skb to the host FIFO on definite
    /// shared admission pressure. The endpoint already owns the skb,
    /// so this never returns a modified packet to Linux NETDEV_TX_BUSY.
    pub(crate) fn into_host(self) -> super::host_skb::HostSkb {
        let raw = self.packet.raw;
        let priority = self.packet.priority;
        // CpuPacket is an unmapped, unique initialized skb. Sensitive
        // MCU command buffers use a separate Tx-only construction.
        core::mem::forget(self);
        // SAFETY: the unique unmapped allocation was transferred above.
        unsafe { super::host_skb::HostSkb::from_prepared(raw, priority) }
    }

    /// Original classification facts, independent of skb shape changes.
    pub(crate) fn priority(&self) -> PriorityInput {
        self.packet.priority
    }

    /// Classify the actual prepared Ethernet frame without copying payload.
    /// This also resolves 802.3 LLC/SNAP, consistently with native TX.
    pub(crate) fn ethernet_header(&self) -> Option<wireless_ieee80211::msdu::EthernetHeader> {
        wireless_ieee80211::msdu::Ethernet::from_wire(wireless_ieee80211::scatter::Span::linear(
            self.bytes(),
        ))
        .ok()
        .map(|frame| frame.header)
    }

    /// Reuse an exclusive original skb after all receive borrows end.
    /// The plan was derived from this exact allocation before deferral.
    pub(super) fn into_ethernet(
        self,
        plan: wireless_ieee80211::msdu::LinearEthernet,
    ) -> Result<ReceiveSkb> {
        let range = plan.range();
        let offset = u32::try_from(range.start).map_err(|_| EOVERFLOW)?;
        let bytes = u32::try_from(range.len()).map_err(|_| EOVERFLOW)?;
        let header = plan.header().to_wire();
        // SAFETY: this method consumes the original unmapped owner. The
        // helper checks uniqueness, linearity and the complete extent
        // before any header write, pull or trim.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_skb_rewrite(self.packet.raw.as_ptr(), offset, bytes, header.as_ptr())
        })?;
        let raw = self.packet.raw;
        core::mem::forget(self);
        Ok(ReceiveSkb(raw))
    }

    /// Share a checked range of the original immutable CPU allocation.
    /// The returned owner is opaque, cannot be mapped for DMA, and stays
    /// private until all borrows of the original packet have ended.
    fn share_range(&self, bytes: &[u8]) -> Result<ReceiveSkb> {
        let offset = bytes
            .as_ptr()
            .addr()
            .checked_sub(self.bytes().as_ptr().addr())
            .filter(|offset| {
                !bytes.is_empty()
                    && *offset <= self.bytes().len()
                    && bytes.len() <= self.bytes().len() - *offset
            })
            .ok_or(EINVAL)?;
        let offset = u32::try_from(offset).map_err(|_| EOVERFLOW)?;
        let count = u32::try_from(bytes.len()).map_err(|_| EOVERFLOW)?;
        // SAFETY: the CPU owner holds an unmapped, initialized linear skb.
        // The helper creates separate skb metadata sharing only immutable
        // backing and checks the requested subrange again.
        let raw = NonNull::new(unsafe {
            wireless_redox_rx_skb_clone_range(self.packet.raw.as_ptr(), offset, count)
        })
        .ok_or(ENOMEM)?;
        Ok(ReceiveSkb(raw))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: this distinct owner is created only after unmapping.
        // All bytes in the original extent were initialized before map,
        // and the validated completion length is bounded by that extent.
        unsafe { core::slice::from_raw_parts(self.packet.data.as_ptr(), usize::from(self.bytes)) }
    }
}

impl AsRef<[u8]> for CpuPacket {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}

/// Private skb for final Ethernet delivery; may contain shared linear
/// fragments. Unlike CpuPacket it cannot be mapped back to hardware.
pub(crate) struct ReceiveSkb(NonNull<sk_buff>);

impl ReceiveSkb {
    pub(super) fn len(&self) -> u32 {
        // SAFETY: this private skb reference is live and initialized.
        unsafe { wireless_redox_skb_length(self.0.as_ptr()) }
    }

    pub(super) fn rewrite_destination(&mut self, destination: [u8; 6]) -> Result {
        // SAFETY: private skb metadata; helper makes only the header writable.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_skb_destination(self.0.as_ptr(), destination.as_ptr())
        })
    }

    pub(super) fn copy_payload(&self, output: &mut [u8]) -> Result {
        let count = u32::try_from(output.len()).map_err(|_| EOVERFLOW)?;
        // SAFETY: live private skb, exclusive output for exactly count bytes.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_skb_payload(self.0.as_ptr(), output.as_mut_ptr(), count)
        })
    }

    fn allocate(bytes: usize) -> Result<Self> {
        let bytes = u32::try_from(bytes).map_err(|_| EOVERFLOW)?;
        // SAFETY: helper returns a fresh, aligned skb or NULL.
        NonNull::new(unsafe { wireless_redox_rx_skb_alloc(bytes) })
            .map(Self)
            .ok_or(ENOMEM)
    }

    fn append(&mut self, bytes: &[u8]) -> Result {
        let count = u32::try_from(bytes.len()).map_err(|_| EOVERFLOW)?;
        // SAFETY: unique private head, validated linear extent in C.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_skb_append(self.0.as_ptr(), bytes.as_ptr(), count)
        })
    }

    fn append_fragment(&mut self, part: Self) -> Result {
        // SAFETY: distinct private skb metadata; helper consumes part only
        // on success, and validates all skb geometry before changing head.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_skb_chain(self.0.as_ptr(), part.0.as_ptr())
        })?;
        core::mem::forget(part);
        Ok(())
    }

    /// Build a small aligned Ethernet/protocol head and attach original
    /// linear RX ranges for the rest. The copied prefix also covers the
    /// maximum synthesized MT7925 normalization prefix (50 bytes).
    pub(super) fn ethernet<'a>(
        frame: wireless_ieee80211::msdu::Ethernet<'_>,
        sources: impl Iterator<Item = &'a CpuPacket> + Clone,
    ) -> Result<Self> {
        let linear = frame.payload.len().min(64);
        let mut result = Self::allocate(14 + linear)?;
        result.append(&frame.header.to_wire())?;
        for bytes in frame.payload.range(0, linear).map_err(|_| EINVAL)?.chunks() {
            result.append(bytes)?;
        }
        for bytes in frame.payload.suffix(linear).map_err(|_| EINVAL)?.chunks() {
            let source = sources
                .clone()
                .find(|source| {
                    let backing = source.bytes();
                    bytes
                        .as_ptr()
                        .addr()
                        .checked_sub(backing.as_ptr().addr())
                        .is_some_and(|offset| {
                            offset <= backing.len() && bytes.len() <= backing.len() - offset
                        })
                })
                .ok_or(EINVAL)?;
            result.append_fragment(source.share_range(bytes)?)?;
        }
        Ok(result)
    }

    /// Transfer the private skb to the process-context receive backlog.
    ///
    /// # Safety
    /// The target netdev is registered/live and owns this admitted frame.
    /// All original Rust packet borrows have ended before this handoff.
    pub(crate) unsafe fn enqueue(self, dev: NonNull<net_device>, checksum_verified: bool) -> c_int {
        let raw = self.0.as_ptr();
        core::mem::forget(self);
        // SAFETY: caller provides the live registered device; the complete
        // skb is exclusively transferred to the kernel receive backlog.
        unsafe { wireless_redox_rx_skb_enqueue(raw, dev.as_ptr(), checksum_verified) }
    }
}

impl Drop for ReceiveSkb {
    fn drop(&mut self) {
        // SAFETY: this owner retains unique skb metadata and any shared
        // backing references; kernel destruction releases all children.
        unsafe { wireless_redox_skb_free(self.0.as_ptr()) };
    }
}

/// Rare reassembly path: one independently mapped skb and its replay ticket.
/// Unlike RXDMA pages, the reconstructed frame uses bidirectional DMA.
pub(crate) struct Reassembled<R> {
    mapping: Option<Mapping>,
    packet: Packet,
    extent: NonZeroU16,
    replay: R,
}

impl<R: Default> Reassembled<R> {
    pub(crate) fn new(extent: NonZeroU16) -> Result<Self> {
        let mut packet = Packet::allocate(extent)?;
        packet.initialize(extent)?;
        Ok(Self {
            mapping: None,
            packet,
            extent,
            replay: Default::default(),
        })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        if self.mapping.is_some() {
            return &[];
        }
        // SAFETY: uniquely owned initialized skb extent, not mapped.
        unsafe {
            core::slice::from_raw_parts(self.packet.data.as_ptr(), usize::from(self.extent.get()))
        }
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        if self.mapping.is_some() {
            return &mut [];
        }
        // SAFETY: exclusive access to initialized unmapped skb extent.
        unsafe {
            core::slice::from_raw_parts_mut(
                self.packet.data.as_ptr(),
                usize::from(self.extent.get()),
            )
        }
    }

    /// Map a reconstructed frame, validating the driver-specific DMA
    /// window before retaining the successful mapping.
    pub(super) fn map_raw<W>(
        &mut self,
        device: DeviceRef,
        bytes: NonZeroU16,
        validate: impl FnOnce(u64, u32) -> Result<W>,
    ) -> Result<W> {
        if self.mapping.is_some() {
            return Err(EBUSY);
        }
        if bytes > self.extent {
            return Err(EINVAL);
        }
        let mapping = Mapping::new(
            device,
            &mut self.packet,
            bytes,
            DataDirection::Bidirectional,
        )?;
        let window = validate(mapping.address, u32::from(bytes.get()))?;
        self.extent = bytes;
        self.mapping = Some(mapping);
        Ok(window)
    }

    pub(super) fn sync_raw(&mut self, address: u64, bytes: u32) -> Result {
        let mapping = self.mapping.as_ref().ok_or(EINVAL)?;
        if mapping.address != address || u32::from(mapping.bytes.get()) != bytes {
            return Err(EINVAL);
        }
        // Unmap before any CPU byte access.
        drop(self.mapping.take());
        Ok(())
    }

    /// Expose a subrange of the original initialized linear allocation
    /// after all DMA and CPU borrows have ended. No payload is copied.
    /// The caller must retire any private protocol evidence first.
    pub(crate) fn into_raw(self, range: core::ops::Range<usize>) -> Result<NonNull<sk_buff>> {
        if self.mapping.is_some()
            || range.start >= range.end
            || range.end > usize::from(self.extent.get())
        {
            return Err(EINVAL);
        }
        let offset = u32::try_from(range.start).map_err(|_| EOVERFLOW)?;
        let bytes = u32::try_from(range.len()).map_err(|_| EOVERFLOW)?;
        let Self { packet, .. } = self;
        // SAFETY: the unique packet remains linear and empty until now;
        // the complete exposed extent is initialized and unmapped.
        kernel::error::to_result(unsafe {
            wireless_redox_skb_expose(packet.raw.as_ptr(), offset, bytes)
        })?;
        let raw = packet.raw;
        core::mem::forget(packet);
        Ok(raw)
    }

    pub(crate) fn replay(&mut self) -> &mut R {
        &mut self.replay
    }
}
