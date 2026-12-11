// SPDX-License-Identifier: GPL-2.0-only
//! Exclusive Wave 7 platform register and clock acquisition.
//! All acquired resources survive partial startup until group retirement.

use core::{mem::ManuallyDrop, num::NonZeroU32, ptr::NonNull};
use kernel::{
    bindings,
    device::{Bound, Device},
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    ce_hw::Chip,
    firmware_boot::{Boot, Grants, MemoryMode, MemoryToken},
    firmware_memory::{FixedLayout, Reservation},
    htt::umac_recovery::{NotificationRoute, PcieClear},
    platform_lifecycle::GroupDrained,
    platform_resources::{self, Direct, Fixed, Memory, RegisterRange},
    qmi_session::Ticket,
    transport::BootIdentity,
};

use super::{
    ce, firmware_memory,
    mmio_region::{MappingOwner, MmioRegion},
    streaming::DeviceRef,
};

/// Module-wide immutable asynchronous startup policy. Reject zero before
/// the group owns any published firmware, ring or callback.
pub(super) fn startup_wait_ms() -> Result<NonZeroU32> {
    // SAFETY: reads the module parameter, immutable after module load.
    NonZeroU32::new(unsafe { wireless_redox_startup_wait_ms() }).ok_or(EINVAL)
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawRange {
    base: u64,
    bytes: u64,
}

impl RawRange {
    fn required(self) -> Result<Reservation> {
        Reservation::new(self.base, self.bytes).map_err(|_| EINVAL)
    }

    fn optional(self) -> Result<Option<Reservation>> {
        if self.base == 0 && self.bytes == 0 {
            Ok(None)
        } else {
            self.required().map(Some)
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct RawInfo {
    registers: RawRange,
    ddr: RawRange,
    m3: RawRange,
    mlo: RawRange,
    chip: u32,
    mode: u32,
    bdf: u32,
    has_bdf: u32,
}

unsafe extern "C" {
    fn wireless_redox_startup_wait_ms() -> u32;
    fn wireless_redox_platform_info(device: *mut c_void, info: *mut RawInfo) -> c_int;
    fn wireless_redox_platform_dma_mask(device: *mut c_void) -> c_int;
    fn wireless_redox_recovery_pcie(device: *mut c_void, address: u64) -> c_int;
    fn wireless_redox_platform_xo_get(device: *mut c_void, handle: *mut *mut c_void) -> c_int;
    fn wireless_redox_platform_xo_put(handle: *mut c_void);
    fn wireless_redox_platform_claim(base: u64, bytes: u64) -> c_int;
    fn wireless_redox_platform_release(base: u64, bytes: u64);
}

struct Clock {
    raw: NonNull<c_void>,
    _device: DeviceRef,
}

// SAFETY: Linux clock references may be moved and shared across threads.
// The owner does not expose mutable clock operations and disables it only
// after every reference has been released in process context.
unsafe impl Send for Clock {}
// SAFETY: the retained clock is immutable except for the final release.
unsafe impl Sync for Clock {}

impl Clock {
    fn acquire(device: &DeviceRef) -> Result<Arc<Self>> {
        let mut raw = core::ptr::null_mut();
        // SAFETY: original exclusively bound IPQ5332 and writable output.
        kernel::error::to_result(unsafe {
            wireless_redox_platform_xo_get(device.raw().cast(), &mut raw)
        })?;
        let clock = Self {
            raw: NonNull::new(raw).ok_or(EIO)?,
            _device: device.clone(),
        };
        Ok(Arc::new(clock, GFP_KERNEL)?)
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        // SAFETY: exactly one enabled clock reference, last owner retired.
        unsafe { wireless_redox_platform_xo_put(self.raw.as_ptr()) };
    }
}

struct Claim {
    range: RegisterRange,
    _device: DeviceRef,
    _clock: Option<Arc<Clock>>,
}

impl Claim {
    fn map(
        device: &DeviceRef,
        range: RegisterRange,
        clock: Option<&Arc<Clock>>,
    ) -> Result<Arc<MmioRegion>> {
        let span = range.span();
        // SAFETY: range geometry validated and the platform exclusively
        // controls the selected register resource; conflict is rejected.
        kernel::error::to_result(unsafe {
            wireless_redox_platform_claim(span.address.get(), u64::from(span.size.get()))
        })?;
        let claim = Self {
            range,
            _device: device.clone(),
            _clock: clock.cloned(),
        };
        let lease: Arc<dyn MappingOwner> = Arc::new(claim, GFP_KERNEL)?;
        let base = span.address.get().try_into().map_err(|_| EOVERFLOW)?;
        let bytes = usize::try_from(span.size.get()).map_err(|_| EOVERFLOW)?;
        // SAFETY: exclusive original physical resource, retained by lease.
        let address = NonNull::new(unsafe { bindings::ioremap(base, bytes) }).ok_or(ENOMEM)?;
        // SAFETY: transfer the unique mapping together with its claim.
        unsafe { MmioRegion::from_mapping(address, bytes, lease) }
    }
}

impl MappingOwner for Claim {
    unsafe fn unmap(&self, address: NonNull<c_void>) {
        // SAFETY: the original mapping is still covered by this claim.
        unsafe { bindings::iounmap(address.as_ptr()) };
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let span = self.range.span();
        // SAFETY: original exclusive resource, no remaining MMIO mappings.
        unsafe { wireless_redox_platform_release(span.address.get(), u64::from(span.size.get())) };
    }
}

/// Exact host-side source of the original dedicated UMAC interrupt.
/// The integrated chip has no host W1C register. The hybrid chip retains
/// a narrow exclusive DBI claim, independent of the radio's BAR.
pub(super) struct RecoverySource(Option<(PcieClear, Arc<MmioRegion>)>);

impl RecoverySource {
    /// Clear only the selected source while the original IRQ is masked.
    /// The caller guarantees that the firmware-owned PCIe root is powered.
    pub(super) unsafe fn clear(&self) -> Result {
        if let Some((clear, mapping)) = &self.0 {
            let io = mapping.io();
            let status = io.try_read32(0)?;
            if status == u32::MAX {
                return Err(EIO);
            }
            if !clear.cleared(status) {
                io.try_write32(clear.mask, 0)?;
                if !clear.cleared(io.try_read32(0)?) {
                    return Err(EIO);
                }
            }
        }
        Ok(())
    }
}

struct Resources {
    boot: BootIdentity,
    device: DeviceRef,
    chip: Chip,
    fixed: Fixed,
    mapping: Option<ce::Mapping>,
    memory: Option<firmware_memory::Owned>,
    hif_claimed: bool,
    // Command-only initialized REO queue, owned by the original physical
    // DMA epoch, not by a temporary powered-stop cursor.
    cache_queue: Option<ce::Armed>,
}

/// Acquired platform resources before firmware startup. Rollback is
/// automatic while no firmware or hardware owner has been published.
pub(crate) struct Prepared(Resources);

impl Prepared {
    /// # Safety
    /// The caller owns exclusive probe/remove and reset serialization for
    /// this bound device. DMA configuration is not yet in use by any owner.
    pub(crate) unsafe fn acquire(bound: &Device<Bound>, boot: BootIdentity) -> Result<Self> {
        // SAFETY: caller holds the binding for the complete resource lifetime.
        let device = unsafe { DeviceRef::from_bound(bound) };
        let mut raw = RawInfo::default();
        // SAFETY: the bound platform device and writable C-layout output are live.
        kernel::error::to_result(unsafe {
            wireless_redox_platform_info(device.raw().cast(), &mut raw)
        })?;
        let chip = match raw.chip {
            0 => Chip::Ipq5332,
            1 => Chip::Qcn6432,
            _ => return Err(ENODEV),
        };
        let bdf = match raw.has_bdf {
            0 => None,
            1 => Some(raw.bdf),
            _ => return Err(EINVAL),
        };
        let fixed = Fixed::new(
            chip,
            raw.mode,
            Memory {
                ddr: raw.ddr.required()?,
                m3: raw.m3.optional()?,
                mlo: raw.mlo.optional()?,
            },
            bdf,
        )
        .map_err(|_| EINVAL)?;
        // SAFETY: no streaming/coherent allocations yet exist for this binding.
        kernel::error::to_result(unsafe { wireless_redox_platform_dma_mask(device.raw().cast()) })?;
        let mapping = if chip == Chip::Ipq5332 {
            let direct =
                Direct::new(chip, raw.registers.base, raw.registers.bytes).map_err(|_| EINVAL)?;
            let clock = Clock::acquire(&device)?;
            let registers = Claim::map(&device, direct.device, Some(&clock))?;
            let ce = Claim::map(&device, direct.ce, Some(&clock))?;
            Some(ce::Mapping::direct(boot, registers, ce)?)
        } else {
            None
        };
        Ok(Self(Resources {
            boot,
            device,
            chip,
            fixed,
            mapping,
            memory: None,
            hif_claimed: false,
            cache_queue: None,
        }))
    }

    pub(super) fn chip(&self) -> Chip {
        self.0.chip
    }

    pub(super) const fn fixed(&self) -> Fixed {
        self.0.fixed
    }

    pub(super) fn device(&self) -> &DeviceRef {
        &self.0.device
    }

    /// Share private resources before any firmware or socket publication.
    /// Last-owner drop still rolls back this unpublished acquisition.
    #[inline(never)]
    pub(crate) fn share_private(self) -> Result<Owner> {
        let shared = Arc::pin_init(
            pin_init!(Shared {
                boot: self.0.boot,
                chip: self.0.chip,
                resources <- kernel::new_mutex!(None, "ath12k-platform-resources"),
            }),
            GFP_KERNEL,
        )?;
        // Allocate the shared owner before transfer, so allocation failure
        // still rolls back this unpublished platform acquisition.
        *shared.resources.lock() = Some(Armed(ManuallyDrop::new(self.0), Retention::Private));
        Ok(Owner(shared))
    }
}

/// Platform ownership retained across hardware publication and group drain.
pub(super) struct Armed(ManuallyDrop<Resources>, Retention);

#[derive(Clone, Copy, Eq, PartialEq)]
enum Retention {
    Private,
    Exposed,
    Released,
}

impl Drop for Armed {
    fn drop(&mut self) {
        if self.1 == Retention::Private {
            // SAFETY: no socket, firmware or HIF publication was admitted.
            self.1 = Retention::Released;
            unsafe { ManuallyDrop::drop(&mut self.0) };
        }
    }
}

impl Armed {
    fn require_exposed(&self) -> Result {
        if self.1 == Retention::Exposed {
            Ok(())
        } else {
            Err(EBUSY)
        }
    }
    pub(crate) fn boot(&self) -> BootIdentity {
        self.0.boot
    }

    pub(crate) fn chip(&self) -> Chip {
        self.0.chip
    }

    pub(crate) fn fixed(&self) -> Fixed {
        self.0.fixed
    }

    pub(super) fn device(&self) -> &DeviceRef {
        &self.0.device
    }

    /// Reborrow the original bound device only under the platform owner
    /// lock. Acquisition requires exclusive binding lifetime through group
    /// retirement; the returned reference cannot outlive this borrow.
    pub(super) fn bound(&self) -> &Device<Bound> {
        // SAFETY: the original acquisition contract and live armed owner.
        unsafe { self.0.device.device().as_bound() }
    }

    /// Allocate once before either original cache command is published.
    /// A retry must reuse the original coherent address.
    pub(super) fn prepare_cache_queue(&mut self) -> Result {
        self.require_exposed()?;
        if self.0.cache_queue.is_none() {
            let prepared = ce::Prepared::cache_probe_queue(self.bound(), self.boot())?;
            self.0.cache_queue = Some(prepared.arm());
        }
        Ok(())
    }

    pub(super) fn cache_queue_address(&self) -> Result<u64> {
        self.require_exposed()?;
        Ok(self
            .0
            .cache_queue
            .as_ref()
            .ok_or(EINVAL)?
            .region()
            .address())
    }

    /// Prepare a fixed memory response only after acquiring and retaining
    /// the actual private mappings and shared MLO group allocation.
    /// A cancelled unpublished command can be prepared again without
    /// remapping or clearing the original allocation.
    pub(crate) fn prepare_memory(
        &mut self,
        boot: &mut Boot<impl AsRef<[u8]>>,
        token: &MemoryToken<'_>,
        group: &firmware_memory::Group,
        output: &mut [u8],
    ) -> Result<(Ticket, usize)> {
        self.require_exposed()?;
        if self.boot() != boot.identity().boot
            || boot.policy().memory != MemoryMode::Fixed
            || boot.policy().chip != self.chip()
        {
            return Err(EINVAL);
        }
        boot.check_memory_request(token).map_err(|_| EINVAL)?;
        let layout =
            FixedLayout::new(token.request(), self.fixed().reservations).map_err(|_| EINVAL)?;
        if let Some(memory) = &self.0.memory {
            if !memory.matches(self.boot(), group) {
                return Err(EINVAL);
            }
            return boot
                .prepare_memory(
                    token,
                    Grants::Fixed {
                        layout,
                        grants: memory.grants(),
                    },
                    output,
                )
                .map_err(|_| EINVAL);
        }
        let memory = firmware_memory::Owned::prepare(self.boot(), group, layout)?;
        let result = boot
            .prepare_memory(
                token,
                Grants::Fixed {
                    layout,
                    grants: memory.grants(),
                },
                output,
            )
            .map_err(|_| EINVAL)?;
        self.0.memory = Some(memory);
        Ok(result)
    }

    pub(super) fn uses_memory(&self, group: &firmware_memory::Group) -> bool {
        self.0
            .memory
            .as_ref()
            .is_none_or(|memory| memory.matches(self.boot(), group))
    }

    /// Map the correlated QCN6432 BAR and establish its fixed windows
    /// before advancing the firmware boot state.
    pub(crate) fn map_bar(&mut self, boot: &mut Boot<impl AsRef<[u8]>>) -> Result {
        self.require_exposed()?;
        if self.chip() != Chip::Qcn6432 || self.boot() != boot.identity().boot {
            return Err(EINVAL);
        }
        let span = boot.pending_bar().ok_or(EINVAL)?;
        let range = platform_resources::hybrid(self.chip(), span).map_err(|_| EINVAL)?;
        if self.0.mapping.is_some() {
            return Err(EBUSY);
        }
        let bar = Claim::map(self.device(), range, None)?;
        let mapping = ce::Mapping::hybrid(self.boot(), bar)?;
        // The owner retains the validated mapping even if phase advancement
        // unexpectedly fails; recovery can still release the original range.
        self.0.mapping = Some(mapping);
        boot.confirm_bar(boot.identity(), span).map_err(|_| EINVAL)
    }

    /// One HIF owner for this immutable physical boot. A successful claim
    /// is never reused, even if a later boot operation fails.
    pub(super) fn claim_hif(&mut self) -> Result {
        if self.0.hif_claimed {
            return Err(EBUSY);
        }
        self.0.hif_claimed = true;
        Ok(())
    }

    /// Claim the original notification source before registration or
    /// setup. Validate slot and disabled Linux root from the live DT.
    pub(super) fn recovery_source(&self) -> Result<RecoverySource> {
        self.require_exposed()?;
        let route = NotificationRoute::new(self.chip());
        let Some(clear) = route.pcie_clear() else {
            return Ok(RecoverySource(None));
        };
        // SAFETY: this is the original live platform binding. The helper
        // validates its DT topology without accessing any registers.
        kernel::error::to_result(unsafe {
            wireless_redox_recovery_pcie(self.0.device.raw().cast(), clear.address)
        })?;
        let range = RegisterRange::new(clear.address, 4).map_err(|_| EINVAL)?;
        let mapping = Claim::map(&self.0.device, range, None)?;
        Ok(RecoverySource(Some((clear, mapping))))
    }

    /// Immutable fixed-window access; only dynamic CMEM publication
    /// requires the exclusive mutable mapping lease.
    pub(super) fn fixed_mapping(&self) -> Result<&ce::Mapping> {
        self.require_exposed()?;
        self.0.mapping.as_ref().ok_or(ENODEV)
    }

    pub(crate) fn mapping(&mut self) -> Result<&mut ce::Mapping> {
        self.require_exposed()?;
        self.0.mapping.as_mut().ok_or(ENODEV)
    }

    /// # Safety
    /// All original register users and their Arc references are retired.
    /// This proof covers the exact original physical boot.
    pub(crate) unsafe fn release(
        mut self,
        proof: &GroupDrained<'_>,
    ) -> core::result::Result<(), Self> {
        if !proof.quiesced().contains(self.boot()) {
            return Err(self);
        }
        if ce::release_slots(core::slice::from_mut(&mut self.0.cache_queue), proof).is_err() {
            return Err(self);
        }
        self.1 = Retention::Released;
        // SAFETY: exact original group fence covers every user.
        unsafe { ManuallyDrop::drop(&mut self.0) };
        Ok(())
    }
}

#[pin_data]
struct Shared {
    boot: BootIdentity,
    chip: Chip,
    #[pin]
    resources: Mutex<Option<Armed>>,
}

/// Shared serialized access to the sole physical resource owner. The
/// WLFW worker and recovery retain clones, never separate allocations.
#[derive(Clone)]
pub(crate) struct Owner(Arc<Shared>);

impl Owner {
    pub(crate) fn boot(&self) -> BootIdentity {
        self.0.boot
    }

    pub(crate) fn chip(&self) -> Chip {
        self.0.chip
    }

    pub(super) fn same_owner(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Irreversibly retain resources before the first socket or firmware
    /// publication attempt. Even a failed external call requires recovery.
    pub(super) fn expose(&self) -> Result {
        self.with(|armed| {
            if armed.1 != Retention::Private {
                return Err(EBUSY);
            }
            armed.1 = Retention::Exposed;
            Ok(())
        })
    }

    /// Return the original resource owner to private destruction.
    /// # Safety
    /// Firmware ingress never opened, no boot was attempted and the original
    /// preboot callbacks have joined. The caller retains the group until
    /// every member has completed this rollback.
    pub(super) unsafe fn cancel_unbooted(&self) -> Result {
        self.with(|armed| {
            if armed.1 == Retention::Released
                || armed.0.memory.is_some()
                || armed.0.cache_queue.is_some()
            {
                return Err(EBUSY);
            }
            armed.1 = Retention::Private;
            Ok(())
        })
    }

    pub(super) fn exposed(&self) -> Result {
        self.with(|armed| armed.require_exposed())
    }

    /// Borrow the original resources only while this process lock is held.
    /// No synchronous callback join or reentrant resource lock is allowed.
    pub(super) fn with<R>(&self, f: impl FnOnce(&mut Armed) -> Result<R>) -> Result<R> {
        let mut resources = self.0.resources.lock();
        f(resources.as_mut().ok_or(ENODEV)?)
    }

    /// # Safety
    /// Every callback and original register user has been retired. The
    /// exact group proof must cover these original hardware resources.
    pub(super) unsafe fn release(&self, proof: &GroupDrained<'_>) -> Result {
        let mut resources = self.0.resources.lock();
        let Some(armed) = resources.take() else {
            return Ok(());
        };
        // SAFETY: caller provides the original callback and hardware fence.
        if let Err(armed) = unsafe { armed.release(proof) } {
            *resources = Some(armed);
            return Err(EINVAL);
        }
        Ok(())
    }
}
