// SPDX-License-Identifier: GPL-2.0-only
//! Native monitor netdev admission and page-backed skb staging.
//!
//! The binding is to an exact published firmware capture activation, not
//! a reusable interface ID. Admission closes before netdev unregister;
//! independent skb references outlive the original monitor page owners.

use core::{
    num::{NonZeroU64, NonZeroUsize},
    ptr::NonNull,
};
use kernel::{
    bindings::{net_device, sk_buff},
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::{
    monitor_capture::{Piece, Span},
    monitor_mpdu::FrameParts,
    monitor_output::Capture,
    monitor_status::PACKET_OFFSET,
    platform_lifecycle::{Activity, Admission},
    transport::{BootIdentity, CaptureRoute},
};

use super::{irq::IrqSave, page_pool::Page, tx_skb::Skb};

const MAC_LINEAR: usize = 36;

unsafe extern "C" {
    fn wireless_redox_monitor_dev_hold(dev: *mut net_device) -> c_int;
    fn wireless_redox_monitor_dev_put(dev: *mut net_device);
    fn wireless_redox_monitor_frag_limit() -> u32;
    fn wireless_redox_monitor_skb_chain(head: *mut sk_buff, part: *mut sk_buff) -> c_int;
    fn wireless_redox_monitor_skb_deliver(skb: *mut sk_buff, dev: *mut net_device) -> c_int;
    fn wireless_redox_rx_skb_alloc(bytes: u32) -> *mut sk_buff;
    fn wireless_redox_rx_skb_append(skb: *mut sk_buff, data: *const u8, bytes: u32) -> c_int;
}

/// The original HTC controller is the sole source of firmware route truth.
pub(super) trait Authority: Send + Sync + 'static {
    fn route(&self) -> Option<CaptureRoute>;
}

/// Copy-only snapshot; an incomplete PPDU must not pin a netdev after
/// close/unbind. A new binding to the same activation gets a new identity.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Binding {
    route: CaptureRoute,
    serial: NonZeroU64,
}

pub(super) struct Target {
    binding: Binding,
    device: NonNull<net_device>,
    admission: Admission,
}

// SAFETY: this is a retained netdev reference, not mutable device storage.
// The caller closes and drains host admission before unregistering.
unsafe impl Send for Target {}
// SAFETY: shared access is restricted to the synchronized Linux netdev
// receive API and atomic admission; no mutable Rust device reference exists.
unsafe impl Sync for Target {}

pub(super) struct Lease<'a> {
    target: &'a Target,
    _activity: Activity<'a>,
}

impl Target {
    pub(super) fn enter(&self) -> Result<Lease<'_>> {
        Ok(Lease {
            target: self,
            _activity: self.admission.enter().map_err(|_| EBUSY)?,
        })
    }
}

impl Lease<'_> {
    /// All original capture borrows have ended. Linux consumes the skb
    /// on every return. This lease belongs to the exact target.
    pub(super) fn deliver(&self, skb: Skb) -> c_int {
        // SAFETY: the target remains registered during this activity;
        // the staged skb is private, with its own references to all pages.
        unsafe { wireless_redox_monitor_skb_deliver(skb.into_raw(), self.target.device.as_ptr()) }
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        // SAFETY: exactly one reference was acquired at successful binding.
        unsafe { wireless_redox_monitor_dev_put(self.device.as_ptr()) };
    }
}

/// One monitor binding per physical radio. No netdev operation, allocation
/// or transport lookup occurs while the IRQ-safe binding lock is held.
struct Slot {
    serial: u64,
    target: Option<Arc<Target>>,
}

pub(super) struct Router {
    boot: BootIdentity,
    authority: Arc<dyn Authority>,
    slot: Arc<Lock<Slot, IrqSave>>,
}

impl Router {
    pub(super) fn new(boot: BootIdentity, authority: Arc<dyn Authority>) -> Result<Self> {
        Ok(Self {
            boot,
            authority,
            slot: Arc::pin_init(
                Lock::new(
                    Slot {
                        serial: 0,
                        target: None,
                    },
                    kernel::c_str!("wireless-redox-monitor-target"),
                    kernel::static_lock_class!(),
                ),
                GFP_KERNEL,
            )?,
        })
    }

    /// Bind an already registered and running radiotap netdev. This must
    /// be called under RTNL. The platform owns registration and guarantees
    /// that close/unbind completes before device stop/unregister.
    ///
    /// # Safety
    /// The original registered device belongs to the exact supplied
    /// VDEV activation and remains live through reference acquisition.
    pub(super) unsafe fn bind(
        &self,
        route: CaptureRoute,
        device: NonNull<net_device>,
    ) -> Result<Binding> {
        if route.target.radio.boot != self.boot || self.authority.route() != Some(route) {
            return Err(EINVAL);
        }
        let binding = {
            let mut slot = self.slot.lock();
            if slot.target.is_some() {
                return Err(EBUSY);
            }
            let serial = slot
                .serial
                .checked_add(1)
                .and_then(NonZeroU64::new)
                .ok_or(EOVERFLOW)?;
            slot.serial = serial.get();
            Binding { route, serial }
        };
        // SAFETY: the caller holds RTNL and the live original netdev.
        kernel::error::to_result(unsafe { wireless_redox_monitor_dev_hold(device.as_ptr()) })?;
        let target = Arc::new(
            Target {
                binding,
                device,
                admission: Admission::new(),
            },
            GFP_KERNEL,
        )?;
        let mut slot = self.slot.lock();
        if slot.target.is_some() || slot.serial != binding.serial.get() {
            return Err(EBUSY);
        }
        slot.target = Some(target);
        Ok(binding)
    }

    fn current(&self) -> Option<Arc<Target>> {
        let target = self.slot.lock().target.as_ref()?.clone();
        (self.authority.route() == Some(target.binding.route)).then_some(target)
    }

    /// Retain only a copy of the exact binding across DMA fragments.
    pub(super) fn snapshot(&self) -> Option<Binding> {
        self.current().map(|target| target.binding)
    }

    /// Resolve only the same binding and firmware publication.
    pub(super) fn resolve(&self, binding: Binding) -> Option<Arc<Target>> {
        self.current().filter(|target| target.binding == binding)
    }

    pub(super) fn current_is(&self, target: &Arc<Target>) -> bool {
        self.current()
            .is_some_and(|current| Arc::ptr_eq(&current, target))
    }

    /// Stop admitting this exact binding. An existing NAPI lease may finish.
    /// No new incarnation can be installed before the old one drains.
    pub(super) fn close(&self, binding: Binding) -> Result {
        let slot = self.slot.lock();
        let target = slot
            .target
            .as_ref()
            .filter(|target| target.binding == binding)
            .ok_or(EINVAL)?;
        target.admission.close();
        Ok(())
    }

    /// Remove the reference only after all admitted delivery has finished.
    /// A busy result leaves the closed binding intact for retry.
    pub(super) fn unbind(&self, binding: Binding) -> Result {
        let target = {
            let mut slot = self.slot.lock();
            let target = slot
                .target
                .as_ref()
                .filter(|target| target.binding == binding)
                .ok_or(EINVAL)?;
            if !target.admission.drained() {
                return Err(EBUSY);
            }
            slot.target.take()
        };
        drop(target);
        Ok(())
    }

    /// Shutdown has already joined radio admission; close the endpoint
    /// independently of firmware state, which may have faulted.
    pub(super) fn drain(&self) -> Result {
        let target = {
            let mut slot = self.slot.lock();
            if let Some(target) = slot.target.as_ref() {
                target.admission.close();
                if !target.admission.drained() {
                    return Err(EBUSY);
                }
            }
            slot.target.take()
        };
        drop(target);
        Ok(())
    }
}

struct Builder {
    skb: Skb,
    raw: NonNull<sk_buff>,
}

impl Builder {
    fn new(linear: usize) -> Result<Self> {
        let size = u32::try_from(linear).map_err(|_| EOVERFLOW)?;
        // SAFETY: returns a fresh private skb or NULL.
        let raw = NonNull::new(unsafe { wireless_redox_rx_skb_alloc(size) }).ok_or(ENOMEM)?;
        // SAFETY: unique unmapped skb reference.
        let skb = unsafe { Skb::from_raw(raw.as_ptr()) }?;
        Ok(Self { skb, raw })
    }

    fn append(&self, bytes: &[u8]) -> Result {
        let length = u32::try_from(bytes.len()).map_err(|_| EOVERFLOW)?;
        // SAFETY: private linear skb, helper checks tailroom.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_skb_append(self.raw.as_ptr(), bytes.as_ptr(), length)
        })
    }

    fn attach(&self, page: &Page, offset: usize, length: usize) -> Result {
        let offset = u16::try_from(offset).map_err(|_| EOVERFLOW)?;
        let length = u16::try_from(length).map_err(|_| EOVERFLOW)?;
        // SAFETY: the original synchronized owner remains borrowed and
        // the new skb remains private until assembly reset.
        unsafe { page.attach(self.raw, offset, length) }
    }

    fn append_child(&self, part: Self) -> Result {
        // SAFETY: both skbs remain private; C transfers ownership only
        // on success and verifies geometry/accounting first.
        kernel::error::to_result(unsafe {
            wireless_redox_monitor_skb_chain(self.raw.as_ptr(), part.raw.as_ptr())
        })?;
        let _owned_by_head = part.skb.into_raw();
        Ok(())
    }
}

fn original<'a>(parts: &'a FrameParts<'_, Page>, span: Span<'_>) -> Result<&'a Page> {
    let segment = parts.segment(span.index).ok_or(EINVAL)?;
    let original = segment
        .address
        .payload(segment.owner.bytes())
        .ok_or(EINVAL)?;
    let end = span.offset.checked_add(span.bytes.len()).ok_or(EOVERFLOW)?;
    let exact = original.get(span.offset..end).ok_or(EINVAL)?;
    // Provenance is identity, not merely equal contents.
    if !core::ptr::eq(exact, span.bytes) {
        return Err(EINVAL);
    }
    Ok(&segment.owner)
}

/// Stage the complete frame without copying its body. The restored header
/// is copied into linear skb storage; raw captures retain at most 36 MAC
/// bytes in the linear prefix. All remaining spans attach to their exact
/// original segment owner by index and checked offset.
pub(super) fn stage(capture: Capture<'_>, parts: &FrameParts<'_, Page>) -> Result<Skb> {
    // SAFETY: this is a compile-time kernel capacity, no borrowed input.
    let capacity =
        usize::try_from(unsafe { wireless_redox_monitor_frag_limit() }).map_err(|_| EOVERFLOW)?;
    let capacity = NonZeroUsize::new(capacity).ok_or(EINVAL)?;
    let layout = capture.payload.layout(MAC_LINEAR, capacity);
    let prefix = capture
        .radiotap
        .len()
        .checked_add(layout.linear_bytes())
        .ok_or(EOVERFLOW)?;
    let head = Builder::new(prefix)?;
    head.append(capture.radiotap)?;
    let mut group = 0;
    let mut child = None;
    let mut length = 0usize;
    for piece in layout.pieces() {
        let bytes = match piece {
            Piece::Restored(bytes) => {
                head.append(bytes)?;
                bytes
            }
            Piece::Linear(span) => {
                original(parts, span)?;
                head.append(span.bytes)?;
                span.bytes
            }
            Piece::Page { span, group: next } => {
                let page = original(parts, span)?;
                if next != group {
                    if let Some(full) = child.take() {
                        head.append_child(full)?;
                    }
                    child = Some(Builder::new(0)?);
                    group = next;
                }
                let offset = usize::from(PACKET_OFFSET)
                    .checked_add(span.offset)
                    .ok_or(EOVERFLOW)?;
                child
                    .as_ref()
                    .unwrap_or(&head)
                    .attach(page, offset, span.bytes.len())?;
                span.bytes
            }
        };
        length = length.checked_add(bytes.len()).ok_or(EOVERFLOW)?;
    }
    if length != capture.payload.len() {
        return Err(EINVAL);
    }
    if let Some(child) = child {
        head.append_child(child)?;
    }
    Ok(head.skb)
}
