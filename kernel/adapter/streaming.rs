// SPDX-License-Identifier: GPL-2.0-only
//! CE streaming packet mappings using the target kernel's skb and DMA APIs.
//!
//! The platform keeps the original bound device alive for the lifetime of
//! every mapping. The CE owner holds mapped packets until terminal completion
//! or fenced retirement; ordinary destruction before publication unmaps them.
//! RX returns a different CPU-only type after unmapping the original extent.

use core::{num::NonZeroU16, ptr::NonNull};
use kernel::{
    bindings::{device, sk_buff},
    device::{Bound, Device},
    dma::DataDirection,
    prelude::*,
    sync::aref::ARef,
};
use wireless_ath12k::{
    ce_owner::{Buffer, SyncFailure},
    ce_wire::Window,
};

unsafe extern "C" {
    fn wireless_redox_skb_alloc(bytes: u32) -> *mut sk_buff;
    fn wireless_redox_skb_free(packet: *mut sk_buff);
    fn wireless_redox_skb_data(packet: *mut sk_buff) -> *mut u8;
    fn wireless_redox_skb_tailroom(packet: *const sk_buff) -> u32;
    fn wireless_redox_skb_put(packet: *mut sk_buff, bytes: u32);
    fn wireless_redox_dma_map_single(
        device: *mut device,
        data: *mut u8,
        bytes: u32,
        direction: u32,
        address: *mut u64,
    ) -> c_int;
    fn wireless_redox_dma_unmap_single(
        device: *mut device,
        address: u64,
        bytes: u32,
        direction: u32,
    );
}

/// Retain the original Linux device for every streaming DMA mapping.
/// The platform must keep its DMA configuration and binding intact until
/// the group has drained all mappings.
#[derive(Clone)]
pub struct DeviceRef(ARef<Device>);

impl DeviceRef {
    /// # Safety
    /// The caller must guarantee that the bound device's DMA configuration
    /// remains valid through all mappings created from this handle,
    /// including during unbind and recovery.
    pub unsafe fn from_bound(bound: &Device<Bound>) -> Self {
        // Device<Ctx> is repr(transparent) over the underlying struct device.
        let raw = core::ptr::from_ref(bound).cast::<device>().cast_mut();
        // SAFETY: bound proves the pointer is live; get_device retains it.
        Self(unsafe { Device::get_device(raw) })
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
                device.raw(),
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

    fn window(&self) -> Result<Window> {
        Window::new(self.address, self.bytes).map_err(|_| EOVERFLOW)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: the guard owns precisely one successful map; the caller
        // retains it while the device can access it. All arguments match map.
        unsafe {
            wireless_redox_dma_unmap_single(
                self.device.raw(),
                self.address,
                u32::from(self.bytes.get()),
                self.direction as u32,
            )
        };
    }
}

/// Device-owned TX bytes. The field order retires the DMA map before the skb.
pub struct Tx {
    _mapping: Mapping,
    _packet: Packet,
}

impl Tx {
    /// Encode straight into initialized skb storage, then map only the
    /// transmitted bytes. Failure drops any never-published resources.
    pub fn prepare(
        device: DeviceRef,
        bytes: NonZeroU16,
        encode: impl FnOnce(&mut [u8]) -> Result,
    ) -> Result<Buffer<Self>> {
        let owner = Self::prepare_raw(device, bytes, encode)?;
        let window = owner._mapping.window()?;
        Ok(Buffer::new(window, owner))
    }

    fn prepare_raw(
        device: DeviceRef,
        bytes: NonZeroU16,
        encode: impl FnOnce(&mut [u8]) -> Result,
    ) -> Result<Self> {
        let mut packet = Packet::allocate(bytes)?;
        encode(packet.initialize(bytes)?)?;
        packet.set_length(bytes.get());
        let mapping = Mapping::new(device, &mut packet, bytes, DataDirection::ToDevice)?;
        Ok(Self {
            _mapping: mapping,
            _packet: packet,
        })
    }

    /// The WFDMA backend shares skb allocation and the exact streaming-map
    /// guard with CE, but validates its own 32-bit/14-bit wire geometry.
    pub fn prepare_mt7925(
        device: DeviceRef,
        first: &[u8],
        second: &[u8],
    ) -> Result<wireless_mt7925::dma_link::Mapping<Self>> {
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
        let buffer = wireless_mt7925::descriptor::Buffer::new(owner._mapping.address, length)
            .map_err(|_| EOVERFLOW)?;
        Ok(wireless_mt7925::dma_link::Mapping { buffer, owner })
    }
}

/// RX mapping, inaccessible to the CPU until completion and unmap.
pub struct Rx {
    mapping: Mapping,
    packet: Packet,
}

impl Rx {
    /// Use the actual linear tailroom returned by the kernel, not just
    /// the requested pipe buffer size, exactly as the reference CE driver.
    pub fn prepare(device: DeviceRef, bytes: NonZeroU16) -> Result<Buffer<Self>> {
        let mut packet = Packet::allocate(bytes)?;
        let extent = u16::try_from(packet.capacity)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(EOVERFLOW)?;
        packet.initialize(extent)?;
        let mapping = Mapping::new(device, &mut packet, extent, DataDirection::FromDevice)?;
        let window = mapping.window()?;
        Ok(Buffer::new(window, Self { mapping, packet }))
    }

    /// Map exactly the advertised WFDMA RX extent, not the allocator padding.
    pub fn prepare_mt7925(
        device: DeviceRef,
        bytes: NonZeroU16,
    ) -> Result<wireless_mt7925::dma_link::Mapping<Self>> {
        if bytes.get() > wireless_mt7925::descriptor::DMA_LEN_MAX {
            return Err(EINVAL);
        }
        let mut packet = Packet::allocate(bytes)?;
        packet.initialize(bytes)?;
        let mapping = Mapping::new(device, &mut packet, bytes, DataDirection::FromDevice)?;
        let buffer =
            wireless_mt7925::descriptor::Buffer::new(mapping.address, usize::from(bytes.get()))
                .map_err(|_| EOVERFLOW)?;
        Ok(wireless_mt7925::dma_link::Mapping {
            buffer,
            owner: Self { mapping, packet },
        })
    }

    /// Consume the exact completed WFDMA mapping; no CPU slice exists before
    /// unmap. A device drop indication returns no packet.
    pub fn complete_mt7925(
        self,
        buffer: wireless_mt7925::descriptor::Buffer,
        completion: wireless_mt7925::descriptor::RxCompletion,
    ) -> core::result::Result<Option<CpuPacket>, SyncFailure<Self, Error>> {
        if self.mapping.address != u64::from(buffer.address())
            || self.mapping.bytes.get() != buffer.length()
            || completion.len > buffer.length()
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
        if completion.drop {
            return Ok(None);
        }
        packet.set_length(completion.len);
        Ok(Some(CpuPacket {
            packet,
            bytes: completion.len,
        }))
    }

    /// Pass directly to Received::sync. Unmap even malformed completions,
    /// but do not expose any data for an invalid reported length.
    pub fn complete(
        self,
        window: Window,
        length: Option<NonZeroU16>,
    ) -> core::result::Result<CpuPacket, SyncFailure<Self, Error>> {
        if self.mapping.window().ok() != Some(window)
            || length.is_some_and(|length| length.get() > window.bytes())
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
        let bytes = length.map_or(0, NonZeroU16::get);
        packet.set_length(bytes);
        Ok(CpuPacket { packet, bytes })
    }
}

/// Unmapped packet with only the validated completed data visible to Rust.
pub struct CpuPacket {
    packet: Packet,
    bytes: u16,
}

impl CpuPacket {
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: this distinct owner is created only after unmapping.
        // All bytes in the original extent were initialized before map,
        // and the validated completion length is bounded by that extent.
        unsafe { core::slice::from_raw_parts(self.packet.data.as_ptr(), usize::from(self.bytes)) }
    }
}

/// Rare reassembly path: one independently mapped skb and its replay ticket.
/// Unlike RXDMA pages, the reconstructed frame uses bidirectional DMA.
pub struct Reassembled {
    mapping: Option<Mapping>,
    packet: Packet,
    extent: NonZeroU16,
    replay: wireless_ath12k::rx_fragment::ReplaySlot,
}

impl Reassembled {
    pub fn new(extent: NonZeroU16) -> Result<Self> {
        let mut packet = Packet::allocate(extent)?;
        packet.initialize(extent)?;
        Ok(Self {
            mapping: None,
            packet,
            extent,
            replay: Default::default(),
        })
    }

    pub fn bytes(&self) -> &[u8] {
        if self.mapping.is_some() {
            return &[];
        }
        // SAFETY: uniquely owned initialized skb extent, not mapped.
        unsafe {
            core::slice::from_raw_parts(self.packet.data.as_ptr(), usize::from(self.extent.get()))
        }
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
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

    pub fn map(
        &mut self,
        device: DeviceRef,
        frame: u16,
    ) -> Result<wireless_ath12k::rx_reinject::Window> {
        use wireless_ath12k::{rx_compact::DESCRIPTOR_BYTES_U16, rx_reinject::Window};
        if self.mapping.is_some() {
            return Err(EBUSY);
        }
        let bytes = DESCRIPTOR_BYTES_U16
            .checked_add(frame)
            .and_then(NonZeroU16::new)
            .ok_or(EOVERFLOW)?;
        if bytes > self.extent {
            return Err(EINVAL);
        }
        let mapping = Mapping::new(
            device,
            &mut self.packet,
            bytes,
            DataDirection::Bidirectional,
        )?;
        let window =
            Window::new(mapping.address, u32::from(bytes.get()), frame).map_err(|_| EINVAL)?;
        self.extent = bytes;
        self.mapping = Some(mapping);
        Ok(window)
    }

    pub(super) fn sync(&mut self, window: wireless_ath12k::rx_reinject::Window) -> Result {
        let mapping = self.mapping.as_ref().ok_or(EINVAL)?;
        if mapping.address != window.address()
            || u32::from(mapping.bytes.get()) != window.mapped_bytes()
        {
            return Err(EINVAL);
        }
        // Unmap before any CPU byte access.
        drop(self.mapping.take());
        Ok(())
    }

    pub fn replay(&mut self) -> &mut wireless_ath12k::rx_fragment::ReplaySlot {
        &mut self.replay
    }
}
