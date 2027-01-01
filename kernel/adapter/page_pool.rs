// SPDX-License-Identifier: GPL-2.0-only
//! A single serialized RXDMA allocator and independently recyclable pages.
//! The pool is explicitly destroyed in process context after group fencing
//! and after every page owner (including completed CPU packets) is gone.

use super::streaming::DeviceRef;
use core::{
    mem::ManuallyDrop,
    num::NonZeroU16,
    ptr::{self, NonNull},
    sync::atomic::{AtomicUsize, Ordering},
};
use kernel::{
    bindings::{page_pool, sk_buff},
    prelude::*,
    sync::Arc,
};
use wireless_ath12k::{
    platform_lifecycle::GroupDrained,
    ppe_direct_switch::TxBuffer,
    rx_wire::{RX_DMA_BYTES, Window},
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

unsafe extern "C" {
    fn wireless_redox_rx_pool_create(
        dev: *mut c_void,
        count: u32,
        shared: bool,
        seeded: bool,
    ) -> *mut page_pool;
    fn wireless_redox_rx_pool_destroy(pool: *mut page_pool);
    fn wireless_redox_rx_page_alloc(
        pool: *mut page_pool,
        out: *mut *mut c_void,
        data: *mut *mut u8,
        address: *mut u64,
        seed: u8,
    ) -> c_int;
    fn wireless_redox_rx_page_sync(pool: *mut page_pool, page: *mut c_void);
    fn wireless_redox_rx_page_put(pool: *mut page_pool, page: *mut c_void);
    fn wireless_redox_rx_page_map_shared(
        wlan: *mut c_void,
        edma: *mut c_void,
        page: *mut c_void,
        address: *mut u64,
    ) -> c_int;
    fn wireless_redox_rx_page_unmap_shared(wlan: *mut c_void, edma: *mut c_void, address: u64);
    fn wireless_redox_rx_skb_fragment(
        skb: *mut sk_buff,
        page: *mut c_void,
        offset: u32,
        bytes: u32,
    ) -> c_int;
}

// The production provider owns the shared DMA-domain identity and the
// original EDMA node lease. Pool recycling only borrows that domain.
#[path = "ath12k_production/ppe_direct_switch.rs"]
pub(super) mod ppe_provider;
pub(super) use ppe_provider::{GroupLease, SharedDomain};

struct Inner {
    pool: NonNull<page_pool>,
    device: DeviceRef,
    shared: Option<SharedDomain>,
    seed: Option<u8>,
    boot: BootIdentity,
    outstanding: AtomicUsize,
}

// SAFETY: allocation is exclusive to the one mutable Pool owner; page
// returns are thread-safe through the kernel recycling ring. Destruction
// requires exclusive Pool access and zero outstanding page owners.
unsafe impl Send for Inner {}
// SAFETY: shared access permits only atomic accounting and returns of
// exclusively owned pages, never allocation or pool destruction.
unsafe impl Sync for Inner {}

/// A prepared pool has not exposed any DMA owner. Destruction may sleep.
pub(crate) struct Prepared {
    inner: Option<Arc<Inner>>,
}

impl Prepared {
    pub(crate) fn new(device: DeviceRef, boot: BootIdentity, count: u32) -> Result<Self> {
        Self::create(device, boot, count, None, None)
    }

    pub(super) fn shared(
        device: DeviceRef,
        boot: BootIdentity,
        count: u32,
        domain: &SharedDomain,
    ) -> Result<Self> {
        Self::create(device, boot, count, Some(domain.clone()), None)
    }

    /// Independent pool whose complete original window is seeded on every
    /// allocation, including recycled pages. CPU writes require a
    /// bidirectional DMA map. Shared EDMA pages cannot use this mode.
    pub(crate) fn seeded(
        device: DeviceRef,
        boot: BootIdentity,
        count: u32,
        seed: u8,
    ) -> Result<Self> {
        Self::create(device, boot, count, None, Some(seed))
    }

    fn create(
        device: DeviceRef,
        boot: BootIdentity,
        count: u32,
        shared: Option<SharedDomain>,
        seed: Option<u8>,
    ) -> Result<Self> {
        if count == 0
            || (shared.is_some() && seed.is_some())
            || shared
                .as_ref()
                .is_some_and(|domain| domain.raw() == device.raw())
        {
            return Err(EINVAL);
        }
        // SAFETY: DeviceRef retains the bound DMA device, and creation runs
        // in process context. The helper returns a pool or ERR_PTR.
        let raw = unsafe {
            wireless_redox_rx_pool_create(
                device.raw().cast(),
                count,
                shared.is_some(),
                seed.is_some(),
            )
        };
        let pool = NonNull::new(kernel::error::from_err_ptr(raw)?).ok_or(ENOMEM)?;
        let inner = match Arc::new(
            Inner {
                pool,
                device,
                shared,
                seed,
                boot,
                outstanding: AtomicUsize::new(0),
            },
            GFP_KERNEL,
        ) {
            Ok(inner) => inner,
            Err(error) => {
                // SAFETY: never exposed or allocated any pages.
                unsafe { wireless_redox_rx_pool_destroy(pool.as_ptr()) };
                return Err(error.into());
            }
        };
        Ok(Self { inner: Some(inner) })
    }

    pub(crate) fn arm(mut self) -> Pool {
        Pool {
            inner: self.inner.take().map(ManuallyDrop::new),
        }
    }
}

impl Drop for Prepared {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            // SAFETY: no allocations exist until arm; process context.
            unsafe { wireless_redox_rx_pool_destroy(inner.pool.as_ptr()) };
        }
    }
}

pub(crate) struct Pool {
    inner: Option<ManuallyDrop<Arc<Inner>>>,
}

impl Pool {
    /// Allocation and refill are serialized by the originating worker.
    pub(crate) fn allocate(&mut self) -> Result<Page> {
        let inner = self.inner.as_ref().ok_or(EINVAL)?;
        let mut raw = ptr::null_mut();
        let mut data = ptr::null_mut();
        let mut address = 0;
        // SAFETY: live pool, unique allocation worker, valid out pointers.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_page_alloc(
                inner.pool.as_ptr(),
                &mut raw,
                &mut data,
                &mut address,
                inner.seed.unwrap_or_default(),
            )
        })?;
        // SAFETY contract of the helper: successful allocation returns
        // a nonnull page and data pointer. Retain the page on invalid DMA.
        let raw = NonNull::new(raw).ok_or(EINVAL)?;
        let Some(data) = NonNull::new(data) else {
            // SAFETY: never published, exactly one owned page.
            unsafe { wireless_redox_rx_page_put(inner.pool.as_ptr(), raw.as_ptr()) };
            return Err(EINVAL);
        };
        if let Some(domain) = &inner.shared {
            // SAFETY: this is an unmapped page from the shared-mode pool,
            // retained by the original owner. Both devices are live. The
            // helper rolls back every successful map on any failure.
            let result = kernel::error::to_result(unsafe {
                wireless_redox_rx_page_map_shared(
                    inner.device.raw().cast(),
                    domain.raw().cast(),
                    raw.as_ptr(),
                    &mut address,
                )
            });
            if let Err(error) = result {
                // SAFETY: helper has already rolled back both DMA maps.
                unsafe { wireless_redox_rx_page_put(inner.pool.as_ptr(), raw.as_ptr()) };
                return Err(error);
            }
        }
        let Ok(window) = Window::new(address) else {
            // SAFETY: a successful shared mapping has two exact views;
            // neither has been published, so both can be retired now.
            if let Some(domain) = &inner.shared {
                unsafe {
                    wireless_redox_rx_page_unmap_shared(
                        inner.device.raw().cast(),
                        domain.raw().cast(),
                        address,
                    )
                };
            }
            // SAFETY: never published, exactly one owned page.
            unsafe { wireless_redox_rx_page_put(inner.pool.as_ptr(), raw.as_ptr()) };
            return Err(EINVAL);
        };
        inner.outstanding.fetch_add(1, Ordering::Relaxed);
        Ok(Page {
            inner: Arc::clone(inner),
            raw,
            data,
            window,
            shared_mapped: inner.shared.is_some(),
            cpu: false,
        })
    }

    /// Allocate a concrete EDMA RXFILL/WLAN TX packet using the original
    /// shared no-bounce page mapper. This is a separate pool from RXDMA;
    /// neither device gets a CPU-accessible descriptor or packet alias.
    /// The caller qualifies the usable headroom and payload extent before
    /// publishing the buffer through the dedicated PPE cookie owner.
    pub(super) fn allocate_ppe_tx(
        &mut self,
        wlan: BootIdentity,
        edma: BootIdentity,
        offset: u16,
        length: NonZeroU16,
    ) -> Result<TxBuffer<Page>> {
        let inner = self.inner.as_ref().ok_or(EINVAL)?;
        if inner.boot != wlan
            || inner
                .shared
                .as_ref()
                .is_none_or(|domain| domain.boot() != edma)
            || offset > RX_DMA_BYTES
            || length.get() > RX_DMA_BYTES - offset
        {
            return Err(EINVAL);
        }
        let page = self.allocate()?;
        let (domain, region) = page.shared_region()?.ok_or(EINVAL)?;
        if domain != edma {
            return Err(EINVAL);
        }
        Ok(TxBuffer {
            region,
            ppe_region: region,
            offset: u32::from(offset),
            length,
            owner: page,
        })
    }

    /// Retire only in process context after a group fence. If completed
    /// Rust-owned pages are still held by upper layers, leave the original pool intact.
    /// With DMA-index tracking enabled, Linux 6.18 page_pool_destroy
    /// unmaps outstanding pages in page_pool_scrub. The kernel retains the
    /// pool until skb-owned references return; our bound-device reference
    /// remains live through the synchronous DMA teardown.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        let Some(inner) = self.inner.as_ref() else {
            return Ok(());
        };
        if !proof.quiesced().contains(inner.boot) {
            return Err(EINVAL);
        }
        if inner.outstanding.load(Ordering::Acquire) != 0 {
            return Err(EBUSY);
        }
        let inner = ManuallyDrop::into_inner(self.inner.take().ok_or(EINVAL)?);
        // SAFETY: all DMA fenced, all page returns finished, exclusive owner,
        // and caller is in process context.
        unsafe { wireless_redox_rx_pool_destroy(inner.pool.as_ptr()) };
        Ok(())
    }
}

pub(crate) struct Page {
    inner: Arc<Inner>,
    raw: NonNull<c_void>,
    data: NonNull<u8>,
    window: Window,
    shared_mapped: bool,
    cpu: bool,
}

// SAFETY: the unique page owner can move between serialized workers.
// CPU access is enabled only after terminal completion and DMA sync.
unsafe impl Send for Page {}

impl Page {
    /// Return the synchronized window only for a pool that cleared it
    /// before the device acquired this exact refill, including on reuse.
    pub(crate) fn zeroed_refill(&self) -> Option<&[u8]> {
        (self.cpu && self.inner.seed == Some(0)).then(|| self.bytes())
    }

    pub(crate) const fn window(&self) -> Window {
        self.window
    }

    pub(super) fn sync(&mut self, window: Window) -> Result {
        if self.window != window || self.cpu {
            return Err(EINVAL);
        }
        if self.inner.shared.is_some() {
            if !self.shared_mapped {
                return Err(EINVAL);
            }
            self.unmap_shared();
        } else {
            // SAFETY: native terminal ownership has returned this exact
            // ordinary page; the helper syncs its original DMA data window.
            unsafe { wireless_redox_rx_page_sync(self.inner.pool.as_ptr(), self.raw.as_ptr()) };
        }
        self.cpu = true;
        Ok(())
    }

    /// Exact additional DMA-domain view held by this unpublished page.
    pub(super) fn shared_region(&self) -> Result<Option<(BootIdentity, DmaRegion)>> {
        if !self.shared_mapped {
            return Ok(None);
        }
        let domain = self.inner.shared.as_ref().ok_or(EINVAL)?;
        let region =
            DmaRegion::new(self.window.address(), u32::from(RX_DMA_BYTES)).map_err(|_| EINVAL)?;
        Ok(Some((domain.boot(), region)))
    }

    fn unmap_shared(&mut self) {
        if let Some(domain) = self.inner.shared.as_ref().filter(|_| self.shared_mapped) {
            // SAFETY: a published owner reaches this path only after the
            // exact terminal completion or complete bilateral group fence.
            // Both successful mappings cover the same original data window.
            unsafe {
                wireless_redox_rx_page_unmap_shared(
                    self.inner.device.raw().cast(),
                    domain.raw().cast(),
                    self.window.address(),
                )
            };
            self.shared_mapped = false;
        }
    }

    /// Add a reference to a private, staged skb. No delivery until all
    /// original Rust packet borrows have ended.
    ///
    /// # Safety
    /// skb must be uniquely owned and unpublished; its contents must not
    /// be accessed mutably while the original CPU packet is borrowed.
    pub(super) unsafe fn attach(&self, skb: NonNull<sk_buff>, offset: u16, length: u16) -> Result {
        if !self.cpu || length == 0 || offset > RX_DMA_BYTES || length > RX_DMA_BYTES - offset {
            return Err(EINVAL);
        }
        // SAFETY: this live CPU-synchronized owner retains the pool page;
        // C validates skb fragment capacity and takes one separate reference.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_skb_fragment(
                skb.as_ptr(),
                self.raw.as_ptr(),
                u32::from(offset),
                u32::from(length),
            )
        })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        if !self.cpu {
            return &[];
        }
        // SAFETY: synchronized exclusively owned page, initialized extent,
        // no access by device until it is recycled and reallocated.
        unsafe { core::slice::from_raw_parts(self.data.as_ptr(), RX_DMA_BYTES as usize) }
    }
}

impl Drop for Page {
    fn drop(&mut self) {
        // Retire both shared mappings before handing the page to the
        // recycler. Ordinary pages retain their original page-pool map.
        self.unmap_shared();
        // SAFETY: only unpublished, completed or fenced owners are dropped.
        // Published cookies retain ownership in ManuallyDrop.
        unsafe { wireless_redox_rx_page_put(self.inner.pool.as_ptr(), self.raw.as_ptr()) };
        self.inner.outstanding.fetch_sub(1, Ordering::Release);
    }
}
