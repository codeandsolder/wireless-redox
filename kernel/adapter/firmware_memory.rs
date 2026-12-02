// SPDX-License-Identifier: GPL-2.0-only
//! Actual fixed WLFW memory mappings and the shared MLO allocation owner.
//! The native plan distinguishes logical grants, physical reservations and
//! CPU-accessible windows. All mappings are retained until fenced release.

use core::{mem::ManuallyDrop, ptr::NonNull};
use kernel::{
    bindings,
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    firmware_memory::{FixedLayout, HostWindows, Placement, SharedEntry, Span},
    platform_lifecycle::{GroupDrained, Inventory},
    qmi::{MAX_MEMORY_SUBREGIONS, MemoryGrant, MemoryType},
    transport::BootIdentity,
};

unsafe extern "C" {
    fn wireless_redox_reserved_zero(address: *mut c_void, bytes: usize);
}

struct Region {
    address: NonNull<c_void>,
    span: Span,
    bytes: usize,
}

// SAFETY: Linux permits transferring the unique ioremap owner between
// process-context users. No pointer or independently usable mapping escapes.
unsafe impl Send for Region {}

impl Region {
    fn map(span: Span) -> Result<Self> {
        let base = span.address.get().try_into().map_err(|_| EOVERFLOW)?;
        let bytes = usize::try_from(span.size.get()).map_err(|_| EOVERFLOW)?;
        // SAFETY: called only for windows validated against the original
        // no-map DT reservation and current firmware request. The group
        // owns those reservations exclusively for this hardware boot.
        let address = NonNull::new(unsafe { bindings::ioremap(base, bytes) }).ok_or(ENOMEM)?;
        Ok(Self {
            address,
            span,
            bytes,
        })
    }

    fn zero(&mut self) {
        // SAFETY: valid, nonsecure MLO window, not yet published by any
        // group member. The helper also orders and reads back the write.
        unsafe { wireless_redox_reserved_zero(self.address.as_ptr(), self.bytes) };
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: unique original mapping, unpublished or group-fenced.
        unsafe { bindings::iounmap(self.address.as_ptr()) };
    }
}

struct Windows([Option<Region>; MAX_MEMORY_SUBREGIONS + 1]);

impl Windows {
    fn map(windows: HostWindows) -> Result<Self> {
        let mut result = Self([const { None }; MAX_MEMORY_SUBREGIONS + 1]);
        for (slot, span) in result.0.iter_mut().zip(windows.spans()) {
            *slot = Some(Region::map(span)?);
        }
        Ok(result)
    }

    fn zero(&mut self) {
        for region in self.0.iter_mut().flatten() {
            region.zero();
        }
    }
}

struct SharedRegion {
    signature: SharedEntry,
    windows: Windows,
}

struct State {
    // Once installed, the first device may have published the MLO grant.
    // Implicit destruction cannot release it even on partial startup.
    regions: Option<ManuallyDrop<KVVec<SharedRegion>>>,
    closed: bool,
}

#[pin_data]
struct Shared {
    inventory: Inventory,
    #[pin]
    state: Mutex<State>,
}

/// One MLO memory owner for the entire physical group. Clones do not
/// create duplicate mappings or clear memory again.
#[derive(Clone)]
pub(crate) struct Group(Arc<Shared>);

impl Group {
    pub(crate) fn new(inventory: &Inventory) -> Result<Self> {
        Ok(Self(Arc::pin_init(
            pin_init!(Shared {
                inventory: *inventory,
                state <- kernel::new_mutex!(State { regions: None, closed: false }, "ath12k-fixed-mlo"),
            }),
            GFP_KERNEL,
        )?))
    }

    pub(super) fn inventory(&self) -> &Inventory {
        &self.0.inventory
    }

    pub(super) fn same_group(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn install(&self, boot: BootIdentity, layout: FixedLayout<'_>) -> Result {
        if !self.inventory().contains(boot) {
            return Err(EINVAL);
        }
        let mut state = self.0.state.lock();
        if state.closed {
            return Err(EBUSY);
        }
        let mut requested = layout.shared().peekable();
        if requested.peek().is_none() {
            // A nonparticipating member does not replace the MLO layout.
            return Ok(());
        }
        if let Some(regions) = &state.regions {
            let mut existing = regions.iter();
            for entry in requested {
                let signature = entry.map_err(|_| EINVAL)?;
                if existing
                    .next()
                    .is_none_or(|region| region.signature != signature)
                {
                    return Err(EINVAL);
                }
            }
            if existing.next().is_some() {
                return Err(EINVAL);
            }
            return Ok(());
        }
        // Allocation and mapping are sleepable; this boot-only mutex
        // serializes the first publication and subsequent layout checks.
        let mut regions = KVVec::with_capacity(usize::from(layout.request().count()), GFP_KERNEL)?;
        for entry in requested {
            let signature = entry.map_err(|_| EINVAL)?;
            let windows = Windows::map(signature.windows)?;
            regions.push(SharedRegion { signature, windows }, GFP_KERNEL)?;
        }
        // Map every window before clearing any. Only the first successful
        // group setup clears MLO memory; partner grants share these owners.
        for region in &mut regions {
            region.windows.zero();
        }
        state.regions = Some(ManuallyDrop::new(regions));
        Ok(())
    }

    pub(super) fn close(&self) {
        self.0.state.lock().closed = true;
    }

    pub(super) fn release(&self, proof: &GroupDrained<'_>) -> Result {
        if proof.quiesced().inventory() != self.inventory() {
            return Err(EINVAL);
        }
        let regions = {
            let mut state = self.0.state.lock();
            if !state.closed {
                return Err(EBUSY);
            }
            state.regions.take()
        };
        drop(regions.map(ManuallyDrop::into_inner));
        Ok(())
    }
}

struct PrivateRegion {
    kind: MemoryType,
    windows: Windows,
}

/// Per-device firmware memory grants and actual private mappings. The
/// platform resource owner retains this object before any QMI publication.
/// Shared MLO mappings are owned by the original Group, not by each radio.
pub(super) struct Owned {
    boot: BootIdentity,
    group: Group,
    grants: KVVec<MemoryGrant>,
    private: KVVec<PrivateRegion>,
}

impl Owned {
    pub(super) fn prepare(
        boot: BootIdentity,
        group: &Group,
        layout: FixedLayout<'_>,
    ) -> Result<Self> {
        if !group.inventory().contains(boot) {
            return Err(EINVAL);
        }
        let capacity = usize::from(layout.request().count());
        let mut grants = KVVec::with_capacity(capacity, GFP_KERNEL)?;
        let mut private = KVVec::with_capacity(capacity, GFP_KERNEL)?;
        for entry in layout.entries() {
            let entry = entry.map_err(|_| EINVAL)?;
            if let Some(grant) = entry.grant() {
                grants.push(grant, GFP_KERNEL)?;
            }
            if matches!(entry.placement, Placement::HostMapped(_)) {
                let windows = Windows::map(entry.host_windows().map_err(|_| EINVAL)?)?;
                private.push(
                    PrivateRegion {
                        kind: entry.request.kind,
                        windows,
                    },
                    GFP_KERNEL,
                )?;
            }
        }
        if grants.is_empty() {
            return Err(EINVAL);
        }
        group.install(boot, layout)?;
        Ok(Self {
            boot,
            group: group.clone(),
            grants,
            private,
        })
    }

    pub(super) fn matches(&self, boot: BootIdentity, group: &Group) -> bool {
        self.boot == boot && self.group.same_group(group)
    }

    pub(super) fn grants(&self) -> &[MemoryGrant] {
        &self.grants
    }
}
