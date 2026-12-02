// SPDX-License-Identifier: GPL-2.0-only
//! A single serialized RXDMA allocator and independently recyclable pages.
//! The pool is explicitly destroyed in process context after group fencing
//! and after every page owner (including completed CPU packets) is gone.

use super::streaming::DeviceRef;
use core::{
    mem::ManuallyDrop,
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
    rx_wire::{RX_DMA_BYTES, Window},
    transport::BootIdentity,
};

unsafe extern "C" {
    fn wireless_redox_rx_pool_create(dev: *mut c_void, count: u32) -> *mut page_pool;
    fn wireless_redox_rx_pool_destroy(pool: *mut page_pool);
    fn wireless_redox_rx_page_alloc(
        pool: *mut page_pool,
        out: *mut *mut c_void,
        data: *mut *mut u8,
        address: *mut u64,
    ) -> c_int;
    fn wireless_redox_rx_page_sync(pool: *mut page_pool, page: *mut c_void);
    fn wireless_redox_rx_page_put(pool: *mut page_pool, page: *mut c_void);
    fn wireless_redox_rx_skb_fragment(
        skb: *mut sk_buff,
        page: *mut c_void,
        offset: u32,
        bytes: u32,
    ) -> c_int;
}

struct Inner {
    pool: NonNull<page_pool>,
    _device: DeviceRef,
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
        if count == 0 {
            return Err(EINVAL);
        }
        // SAFETY: DeviceRef retains the bound DMA device, and creation runs
        // in process context. The helper returns a pool or ERR_PTR.
        let raw = unsafe { wireless_redox_rx_pool_create(device.raw().cast(), count) };
        let pool = NonNull::new(kernel::error::from_err_ptr(raw)?).ok_or(ENOMEM)?;
        let inner = match Arc::new(
            Inner {
                pool,
                _device: device,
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
            wireless_redox_rx_page_alloc(inner.pool.as_ptr(), &mut raw, &mut data, &mut address)
        })?;
        // SAFETY contract of the helper: successful allocation returns
        // a nonnull page and data pointer. Retain the page on invalid DMA.
        let raw = NonNull::new(raw).ok_or(EINVAL)?;
        let validated = NonNull::new(data).zip(Window::new(address).ok());
        let Some((data, window)) = validated else {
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
            cpu: false,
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
    cpu: bool,
}

// SAFETY: the unique page owner can move between serialized workers.
// CPU access is enabled only after terminal completion and DMA sync.
unsafe impl Send for Page {}

impl Page {
    pub(crate) const fn window(&self) -> Window {
        self.window
    }

    pub(super) fn sync(&mut self, window: Window) -> Result {
        if self.window != window || self.cpu {
            return Err(EINVAL);
        }
        // SAFETY: native terminal ownership has returned this exact page;
        // the helper syncs only the original 2048-byte DMA data window.
        unsafe { wireless_redox_rx_page_sync(self.inner.pool.as_ptr(), self.raw.as_ptr()) };
        self.cpu = true;
        Ok(())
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
        // SAFETY: only unpublished, completed or fenced owners are dropped.
        // Published cookies retain ownership in ManuallyDrop.
        unsafe { wireless_redox_rx_page_put(self.inner.pool.as_ptr(), self.raw.as_ptr()) };
        self.inner.outstanding.fetch_sub(1, Ordering::Release);
    }
}
