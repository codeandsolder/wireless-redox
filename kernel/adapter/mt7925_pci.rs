// SPDX-License-Identifier: GPL-2.0-only
//! Exclusive Linux PCI resources for one native MT7925 device generation.
//!
//! The target driver owns probe/remove serialization. IRQ registration,
//! command admission and the actual PCI reset fence remain explicit.

use core::{pin::Pin, ptr::NonNull};
use kernel::{
    device::{Bound, Core, Device},
    irq::{Flags, Registration},
    pci,
    prelude::*,
    sync::{Arc, aref::ARef},
};
use wireless_mt7925::{
    board_policy::Digests,
    firmware::{ImageError, Patch, Ram},
    pci::{BAR_BYTES, RAM_FIRMWARE, ROM_PATCH},
    plane,
    session::Epoch,
};

use super::{
    firmware_blob::Firmware,
    mmio_region::{MappingOwner, MmioRegion},
    mt7925::{self, Bar, Fence},
    mt7925_irq::{ControlPlane, Service, Workers},
    streaming::DeviceRef,
};

unsafe extern "C" {
    fn sha256(data: *const u8, len: usize, out: *mut u8);
    fn wireless_redox_pci_request_bar0(device: *mut c_void) -> c_int;
    fn wireless_redox_pci_release_bar0(device: *mut c_void);
    fn wireless_redox_pci_iomap_bar0(device: *mut c_void) -> *mut c_void;
    fn wireless_redox_pci_iounmap(device: *mut c_void, address: *mut c_void);
    fn wireless_redox_pci_disable(device: *mut c_void);
    fn wireless_redox_pci_master(device: *mut c_void, enable: bool) -> c_int;
    fn wireless_redox_pci_irq_vector(device: *mut c_void) -> c_int;
    fn wireless_redox_pci_free_irq(device: *mut c_void);
    fn wireless_redox_pci_aspm(device: *mut c_void) -> c_int;
    fn wireless_redox_pci_fence_locked(device: *mut c_void) -> c_int;
    fn wireless_redox_pci_contain_locked(device: *mut c_void) -> c_int;

}

/// Retains device enablement and the exclusive BAR claim until the last
/// MMIO mapping and armed ring lease is retired.
struct Claim {
    pdev: ARef<pci::Device>,
    bar_claimed: bool,
}

impl Claim {
    fn raw(&self) -> *mut c_void {
        // pci::Device is repr(transparent) over its live pci_dev.
        core::ptr::from_ref(&*self.pdev).cast_mut().cast()
    }

    fn matches(&self, pdev: &pci::Device) -> bool {
        core::ptr::eq(&*self.pdev, pdev)
    }

    fn acquire(pdev: &pci::Device<Core>) -> Result<Arc<Self>> {
        pdev.enable_device_mem()?;
        let mut claim = Self {
            pdev: pdev.into(),
            bar_claimed: false,
        };
        // SAFETY: this is the exclusively probed PCI function; no new
        // device-owned DMA mappings have been allocated.
        kernel::error::to_result(unsafe { wireless_redox_pci_master(claim.raw(), false) })?;
        // SAFETY: claim owns the enabled PCI function. The helper validates
        // that BAR0 is an assigned memory resource.
        kernel::error::to_result(unsafe { wireless_redox_pci_request_bar0(claim.raw()) })?;
        claim.bar_claimed = true;
        Ok(Arc::new(claim, GFP_KERNEL)?)
    }

    fn map(this: &Arc<Self>, bytes: usize) -> Result<Arc<MmioRegion>> {
        // SAFETY: this exclusive BAR claim is live, sized and memory-backed.
        let address =
            NonNull::new(unsafe { wireless_redox_pci_iomap_bar0(this.raw()) }).ok_or(ENOMEM)?;
        let lease: Arc<dyn MappingOwner> = this.clone();
        // SAFETY: transfer ownership of the exact PCI iomap and retained
        // claim. MmioRegion will call its PCI-specific unmap once.
        unsafe { MmioRegion::from_mapping(address, bytes, lease) }
    }
}

impl MappingOwner for Claim {
    unsafe fn unmap(&self, address: NonNull<c_void>) {
        // SAFETY: MappingOwner's contract provides the original unique
        // pci_iomap result while the claimed device is still enabled.
        unsafe { wireless_redox_pci_iounmap(self.raw(), address.as_ptr()) };
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        // SAFETY: no armed ring can release its BAR lease before a verified
        // fence. A never-armed setup has no newly published DMA resources.
        unsafe {
            let _ = wireless_redox_pci_master(self.raw(), false);
            if self.bar_claimed {
                wireless_redox_pci_release_bar0(self.raw());
            }
            wireless_redox_pci_disable(self.raw());
        }
    }
}

/// One PCI function and epoch. BAR ownership can be transferred only once.
pub(crate) struct Resources {
    epoch: Epoch,
    claim: Arc<Claim>,
    bar: Option<Arc<MmioRegion>>,
    device: DeviceRef,
    aspm: bool,
    irq_issued: bool,
}

impl Resources {
    /// # Safety
    /// The caller holds the PCI device lock and exclusively owns this function.
    pub(super) unsafe fn acquire(pdev: &pci::Device<Core>, epoch: Epoch) -> Result<Self> {
        if !wireless_mt7925::pci::matches(pdev.vendor_id().as_raw(), pdev.device_id()) {
            return Err(ENODEV);
        }
        let bytes = usize::try_from(pdev.resource_len(0)?).map_err(|_| EOVERFLOW)?;
        if bytes < BAR_BYTES {
            return Err(EINVAL);
        }
        let claim = Claim::acquire(pdev)?;
        // SAFETY: the PCI probe holds the device mutex and owns this
        // function exclusively. Require a working physical reset route
        // before allocating or exposing any new DMA addresses.
        kernel::error::to_result(unsafe { wireless_redox_pci_fence_locked(claim.raw()) })?;
        let bar = Claim::map(&claim, bytes)?;
        let bound: &Device<Core> = pdev.as_ref();
        // SAFETY: probe owns the exclusive binding and will keep its PCI
        // resource lease until every streaming mapping is retired.
        let device = unsafe { DeviceRef::from_bound(bound) };
        // SAFETY: no coherent allocations or streaming mappings exist yet.
        unsafe { mt7925::configure_dma_mask(&device) }?;
        // SAFETY: the retained PCI function is live; both link-control
        // endpoints are read by the helper, with errors propagated.
        let aspm = unsafe { wireless_redox_pci_aspm(claim.raw()) };
        if aspm < 0 {
            return Err(Error::from_errno(aspm));
        }
        Ok(Self {
            epoch,
            claim,
            bar: Some(bar),
            device,
            aspm: aspm != 0,
            irq_issued: false,
        })
    }

    pub(super) fn matches(&self, pdev: &pci::Device<Core>) -> bool {
        self.claim.matches(pdev)
    }

    pub(crate) const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub(crate) const fn aspm(&self) -> bool {
        self.aspm
    }

    pub(crate) fn device(&self) -> &DeviceRef {
        &self.device
    }

    pub(crate) fn take_bar(&mut self) -> Result<Bar> {
        let bar = self.bar.take().ok_or(EBUSY)?;
        // SAFETY: only this one transfer may construct the exclusive
        // remap owner. Fixed ring backends borrow the same mapping lease.
        Ok(unsafe { Bar::new(self.epoch, bar) })
    }

    /// Allocate the one supported IRQ vector before starting DMA.
    pub(crate) fn irq_vector(&mut self) -> Result<Vector> {
        if self.irq_issued {
            return Err(EBUSY);
        }
        // SAFETY: the exclusively owned function has no existing vectors
        // from this generation. The returned guard owns pci_free_irq_vectors.
        let kind = unsafe { wireless_redox_pci_irq_vector(self.claim.raw()) };
        if kind < 0 {
            return Err(Error::from_errno(kind));
        }
        self.irq_issued = true;
        Ok(Vector {
            epoch: self.epoch,
            claim: self.claim.clone(),
            shared: kind == 0,
        })
    }

    /// # Safety
    /// All five native rings are armed/configured and RX is posted, the
    /// registered handler and worker owners are installed, and the platform
    /// serializes this transition against teardown.
    pub(crate) unsafe fn enable_master(&self) -> Result {
        // SAFETY: the caller establishes the complete DMA/IRQ admission
        // prerequisites; the helper verifies PCI_COMMAND readback.
        kernel::error::to_result(unsafe { wireless_redox_pci_master(self.claim.raw(), true) })
    }

    /// Best-effort containment, never a proof authorizing DMA retirement.
    ///
    /// # Safety
    /// The caller holds the original PCI device lock.
    pub(super) unsafe fn contain(&self, pdev: &pci::Device<Core>) -> Result {
        if !self.claim.matches(pdev) {
            return Err(EINVAL);
        }
        // SAFETY: original PCI binding and device mutex remain valid.
        kernel::error::to_result(unsafe { wireless_redox_pci_contain_locked(self.claim.raw()) })
    }

    /// Establish an actual PCI function reset fence, not just a WFDMA busy
    /// observation or the PCI_COMMAND master bit.
    ///
    /// # Safety
    /// Called in the serialized PCI probe/remove context with the device
    /// mutex held, after closing submissions and joining the registered
    /// IRQ, all workers, MCU commands and firmware token producers. No
    /// resource from this epoch may be rearmed after this fence.
    pub(crate) unsafe fn reset_fence_locked(&self, pdev: &pci::Device<Core>) -> Result<Fence> {
        if !self.claim.matches(pdev) {
            return Err(EINVAL);
        }
        // SAFETY: all software producers are joined and the caller holds
        // the original PCI device mutex. The helper serializes userspace
        // configuration access across the complete reset and drain.
        unsafe {
            kernel::error::to_result(wireless_redox_pci_fence_locked(self.claim.raw()))?;
            Ok(Fence::after_platform_fence(self.epoch))
        }
    }
}

/// Validated kernel firmware objects, retaining vendor bytes without copies.
pub(crate) struct Images {
    patch: Firmware,
    ram: Firmware,
}

#[derive(Debug)]
pub(crate) enum ImageFailure {
    Kernel(Error),
    Patch(ImageError),
    Ram(ImageError),
}

impl Images {
    pub(crate) fn request(pdev: &pci::Device<Core>) -> core::result::Result<Self, ImageFailure> {
        let request = |name: &core::ffi::CStr| {
            Firmware::request(pdev.as_ref() as &Device<Core>, name).map_err(ImageFailure::Kernel)
        };
        let images = Self {
            patch: request(ROM_PATCH)?,
            ram: request(RAM_FIRMWARE)?,
        };
        images.parsed()?;
        Ok(images)
    }

    /// Original retained uncompressed images, for board qualification.
    pub(crate) fn bytes(&self) -> (&[u8], &[u8]) {
        (self.patch.data(), self.ram.data())
    }

    /// Compute the exact digests of the original retained firmware bytes.
    /// Both board policy and explicit diagnostic qualification use this
    /// same image owner, not a filename or reported firmware version.
    pub(crate) fn digests(&self) -> Digests {
        fn digest(bytes: &[u8]) -> [u8; 32] {
            let mut result = [0; 32];
            // SAFETY: the retained firmware bytes are readable, result
            // provides exclusive SHA256_DIGEST_SIZE writable bytes, and
            // the synchronous Linux sha256 function retains no pointer.
            unsafe { sha256(bytes.as_ptr(), bytes.len(), result.as_mut_ptr()) };
            result
        }
        let (patch, ram) = self.bytes();
        Digests {
            ram: digest(ram),
            patch: digest(patch),
        }
    }

    pub(crate) fn parsed(&self) -> core::result::Result<(Patch<'_>, Ram<'_>), ImageFailure> {
        Ok((
            Patch::parse(self.patch.data()).map_err(ImageFailure::Patch)?,
            Ram::parse(self.ram.data()).map_err(ImageFailure::Ram)?,
        ))
    }
}

/// Unique vector allocation. Drop only after the actual IRQ registration.
pub(crate) struct Vector {
    epoch: Epoch,
    claim: Arc<Claim>,
    shared: bool,
}

impl Vector {
    pub(crate) fn register<S: Service>(
        self,
        pdev: &pci::Device<Bound>,
        workers: Workers<S>,
    ) -> Result<Registered<S>> {
        let control = workers.control();
        if self.epoch != control.epoch() || !self.claim.matches(pdev) {
            return Err(EINVAL);
        }
        let flags = if self.shared {
            Flags::SHARED
        } else {
            Flags::TRIGGER_NONE
        };
        let init = pdev.request_irq(
            0,
            flags,
            kernel::c_str!("wireless-mt7925"),
            Ok::<_, Error>(workers.retain()),
        )?;
        let registration = KBox::pin_init(init, GFP_KERNEL)?;
        Ok(Registered {
            registration: Some(registration),
            workers,
            _vector: self,
            control,
        })
    }
}

impl Drop for Vector {
    fn drop(&mut self) {
        // SAFETY: registration is dropped first, or was never established.
        unsafe { wireless_redox_pci_free_irq(self.claim.raw()) };
    }
}

#[derive(Debug)]
pub(crate) enum StartCause {
    Master(Error),
    Plane(plane::Error<Error>),
}

#[derive(Debug)]
pub(crate) enum StartFailure {
    Identity,
    Failed {
        cause: StartCause,
        close: CloseReport,
        master: Option<Error>,
    },
}

#[derive(Debug)]
pub(crate) struct CloseReport {
    pub(crate) masking: Option<plane::Error<Error>>,
    pub(crate) synchronization: Option<Error>,
    pub(crate) joining: Option<Error>,
}

impl CloseReport {
    pub(crate) fn succeeded(&self) -> bool {
        self.masking.is_none() && self.synchronization.is_none() && self.joining.is_none()
    }
}

/// Actual Rust kernel IRQ registration. Fields retire in order: IRQ first,
/// vector second, control owner last. Drop is sleepable and closes admission.
pub(crate) struct Registered<S: Service> {
    registration: Option<Pin<KBox<Registration<Workers<S>>>>>,
    workers: Workers<S>,
    _vector: Vector,
    control: Arc<ControlPlane>,
}

impl<S: Service> Registered<S> {
    /// # Safety
    /// The caller has installed all five ring owners in the workers of
    /// this registration, including the complete RX prefill, and holds
    /// exclusive probe/remove serialization.
    pub(crate) unsafe fn start(
        &self,
        resources: &Resources,
        control: &Arc<ControlPlane>,
    ) -> core::result::Result<(), StartFailure> {
        if !Arc::ptr_eq(&self.control, control)
            || !Arc::ptr_eq(&self._vector.claim, &resources.claim)
            || resources.epoch != self._vector.epoch
            || self.control.dma_state() != wireless_mt7925::dma::State::Configured
        {
            return Err(StartFailure::Identity);
        }
        // SAFETY: all ring and IRQ owners have been installed.
        let result = unsafe { resources.enable_master() }
            .map_err(StartCause::Master)
            .and_then(|()| self.control.start().map_err(StartCause::Plane));
        result.map_err(|cause| {
            let close = self.close_and_join();
            // SAFETY: submission is closed and the workers are joined.
            // Clearing master is a containment step, not a retirement fence.
            let master = kernel::error::to_result(unsafe {
                wireless_redox_pci_master(resources.claim.raw(), false)
            })
            .err();
            StartFailure::Failed {
                cause,
                close,
                master,
            }
        })
    }

    pub(crate) fn matches(&self, control: &Arc<ControlPlane>, service: &Arc<S>) -> bool {
        Arc::ptr_eq(&self.control, control)
            && self
                .registration
                .as_ref()
                .is_some_and(|registration| registration.handler().matches_service(service))
    }

    /// Preserve the IRQ registration and mailbox, but stop all callbacks.
    pub(crate) fn pause_and_join(&self) -> CloseReport {
        let masking = self.control.pause().err();
        let (synchronization, joining) =
            self.registration
                .as_ref()
                .map_or((Some(ENODEV), Some(ENODEV)), |registration| {
                    (
                        registration.try_synchronize().err(),
                        registration.handler().join_quiesced().err(),
                    )
                });
        CloseReport {
            masking,
            synchronization,
            joining,
        }
    }

    pub(crate) fn resume_retained(&self) -> core::result::Result<(), plane::Error<Error>> {
        self.workers.resume_retained()
    }

    pub(crate) fn close_and_join(&self) -> CloseReport {
        let masking = self.control.close().err();
        let (synchronization, joining) =
            self.registration
                .as_ref()
                .map_or((Some(ENODEV), Some(ENODEV)), |registration| {
                    (
                        registration.try_synchronize().err(),
                        registration.handler().join_quiesced().err(),
                    )
                });
        CloseReport {
            masking,
            synchronization,
            joining,
        }
    }
}

impl<S: Service> Registered<S> {
    /// Close all IRQ admission, unregister the actual handler, then join
    /// the original workers. An inaccessible MMIO mask is not an excuse
    /// to leave a registration or a queued callback behind.
    pub(super) fn close_registration(mut self) {
        self.unregister();
    }

    fn unregister(&mut self) {
        if let Some(registration) = self.registration.take() {
            if let Err(error) = self.control.close() {
                pr_err!("MT7925 IRQ masking during retirement: {:?}\n", error);
            }
            // Registration's Devres destructor runs free_irq, which
            // synchronizes every callback. The separate worker references
            // remain valid through the final flush.
            drop(registration);
            self.workers.join_closed();
        }
    }
}

impl<S: Service> Drop for Registered<S> {
    fn drop(&mut self) {
        self.unregister();
    }
}
