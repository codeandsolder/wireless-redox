// SPDX-License-Identifier: GPL-2.0-only
//! Native Linux PCI driver entry and the upper MAC publication gate.
//!
//! The PCI driver core owns the device mutex and DMA-domain lifetime.
//! A failed probe is returned as an error only after the native owner
//! has retired. Otherwise the closed graph stays bound for a final
//! retirement attempt on unbind. A failed non-fallible unbind is
//! terminal quarantine: Linux may now tear down DMA configuration, so
//! no subsequent callback may release, retry or replace that graph.

use core::{num::NonZeroU64, pin::Pin};
use kernel::{
    device::Core,
    device_id::IdArray,
    driver, pci,
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_mt7925::{
    lifecycle::{self, entry, power},
    session::Epoch,
};

use super::{
    mt7925::ReceiveSink,
    mt7925_association,
    mt7925_cqm::Observer,
    mt7925_device::{self, Limits, OperationFailure},
    mt7925_service::Recovery,
    mt7925_station::Stations,
    mt7925_status::Delivery,
};

unsafe extern "C" {
    fn wireless_redox_pci_address(device: *mut c_void) -> u64;
    fn wireless_redox_pci_module_hold() -> bool;
    fn wireless_redox_pci_module_release();
}

/// Exactly the two device IDs accepted by the portable MT7925 profile.
/// A real module exports this table as its PCI module device table.
pub(super) const PCI_IDS: IdArray<pci::DeviceId, (), 2> = IdArray::new([
    (pci::DeviceId::from_id(pci::Vendor::MEDIATEK, 0x7925), ()),
    (pci::DeviceId::from_id(pci::Vendor::MEDIATEK, 0x0717), ()),
]);

/// One held reference to the module containing the concrete callbacks.
/// It follows the original entry gate, including every frontend clone.
struct ModulePin;

impl ModulePin {
    fn acquire() -> Result<Self> {
        // SAFETY: the C helper references the current module, never a
        // caller-provided pointer. It rejects a module being unloaded.
        if unsafe { wireless_redox_pci_module_hold() } {
            Ok(Self)
        } else {
            Err(ENODEV)
        }
    }
}

impl Drop for ModulePin {
    fn drop(&mut self) {
        // SAFETY: acquire obtained exactly one reference.
        unsafe { wireless_redox_pci_module_release() };
    }
}

#[pin_data]
struct Slot {
    address: u64,
    epoch: Epoch,
    #[pin]
    retained: Mutex<Option<KBox<dyn Send>>>,
}

struct Registry {
    serial: u64,
    entries: KVVec<Arc<Slot>>,
}

kernel::sync::global_lock! {
    // SAFETY: register initializes this once before PCI registration.
    unsafe(uninit) static DEVICES: Mutex<Registry> = Registry {
        serial: 0,
        entries: KVVec::new(),
    };
}

/// Reserve the original PCI address and a unique host identity before
/// hardware access. Quarantine storage and the module pin are allocated
/// before exposure; neither depends on memory allocation during unbind.
struct Reservation {
    slot: Arc<Slot>,
    _module: ModulePin,
}

impl Reservation {
    fn acquire(pdev: &pci::Device<Core>) -> Result<Self> {
        // SAFETY: repr(transparent) PCI device, live under the bus callback.
        let address =
            unsafe { wireless_redox_pci_address(core::ptr::from_ref(pdev).cast_mut().cast()) };
        let module = ModulePin::acquire()?;
        let mut registry = DEVICES.lock();
        if registry.entries.iter().any(|slot| slot.address == address) {
            return Err(EBUSY);
        }
        let device = registry
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(EOVERFLOW)?;
        let epoch = Epoch {
            device,
            generation: NonZeroU64::MIN,
        };
        let slot = Arc::pin_init(
            pin_init!(Slot {
                address,
                epoch,
                retained <- kernel::new_mutex!(None, "mt7925-quarantine-owner"),
            }),
            GFP_KERNEL,
        )?;
        registry.entries.push(slot.clone(), GFP_KERNEL)?;
        registry.serial = device.get();
        Ok(Self {
            slot,
            _module: module,
        })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut registry = DEVICES.lock();
        if let Some(index) = registry
            .entries
            .iter()
            .position(|slot| Arc::ptr_eq(slot, &self.slot))
        {
            let _ = registry.entries.remove(index);
        }
        // Static storage has no module destructor. Free the empty vector
        // rather than retaining its capacity across a normal module unload.
        if registry.entries.is_empty() {
            registry.entries = KVVec::new();
        }
    }
}

type Native<P> = mt7925_device::Binding<
    <P as Frontend>::Account,
    <P as Frontend>::Status,
    <P as Frontend>::Events,
    <P as Frontend>::Receive,
    <P as Frontend>::Other,
    <P as Frontend>::Recovery,
>;

pub(super) type Live<'a, P> = mt7925_device::Live<
    'a,
    <P as Frontend>::Account,
    <P as Frontend>::Status,
    <P as Frontend>::Events,
    <P as Frontend>::Receive,
    <P as Frontend>::Other,
    <P as Frontend>::Recovery,
>;

/// The real upper MAC implementation supplies the callbacks and owns
/// registration of its wiphy/netdev/MLME. No diagnostic callback may be
/// installed as a registered production frontend.
///
/// # Safety
/// All upper hardware operations go through the original Port. Callback
/// handlers must obey the native engine's no-reentry and lock-order
/// contracts. No Live reference or raw native owner may escape the gate.
/// unpublish must synchronously close/join every upper producer and
/// return all exclusive hardware-access leases, even after partial publish
/// failure. Retain the original shared frontend and terminal accounting
/// until retire_frontend, which runs only after native physical drainage.
/// Both cleanup methods must be retryable after a partial failure.
/// Private preparation must be drop-safe without an unpublish call.
pub(crate) unsafe trait Frontend: Sized + Send + 'static {
    type Account: Send + 'static;
    type Status: Delivery<Self::Account>;
    type Events: Observer + Send + 'static;
    type Receive: mt7925_association::Delivery;
    type Other: ReceiveSink + Send + 'static;
    type Recovery: Recovery;

    fn prepare(pdev: &pci::Device<Core>, epoch: Epoch) -> Result<Self>;
    fn limits(&self) -> Limits;
    fn status(&self) -> Self::Status;
    fn recovery(&self) -> Self::Recovery;
    fn callbacks(
        &mut self,
        stations: &Arc<Stations<Self::Account, Self::Status>>,
    ) -> Result<(Self::Events, Self::Receive, [Self::Other; 2])>;
    fn publish(&mut self, port: Arc<Port<Self>>) -> Result;
    /// Join the upper graph without permanently closing publication.
    /// Retain the exact partial pause if a producer cannot join.
    fn pause_upper(&mut self) -> Result;
    /// Restore the original upper graph after native wake or rollback.
    /// Must be retryable after a partial pause or restoration.
    fn resume_upper(&mut self) -> Result;
    fn unpublish(&mut self) -> Result;
    fn retire_frontend(&mut self, retired: &DeviceRetirement<'_, Self>) -> Result;
}

/// Proof that the exact original native PCI graph has been retired.
/// Only the outer PCI retirement sequence can create this borrow, after
/// native ring/status drainage and resource release. A closed Port alone
/// is not evidence; nor is a firmware command acknowledgement.
pub(crate) struct DeviceRetirement<'a, P: Frontend> {
    port: &'a Port<P>,
}

impl<P: Frontend> DeviceRetirement<'_, P> {
    pub(crate) fn matches(&self, port: &Port<P>) -> bool {
        core::ptr::eq(self.port, port)
    }

    pub(crate) fn epoch(&self) -> Epoch {
        self.port.epoch()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AdmissionPhase {
    Private,
    Open,
    Paused,
    Closed,
}

struct Admission<P: Frontend> {
    phase: AdmissionPhase,
    native: Option<Native<P>>,
}

/// Shared upper entry handle. Holding the handle does not bypass closure.
/// The module reference and BDF reservation outlive every cloned handle.
#[pin_data]
pub(crate) struct Port<P: Frontend> {
    #[pin]
    admission: Mutex<Admission<P>>,
    reservation: Reservation,
}

impl<P: Frontend> Port<P> {
    fn new(reservation: Reservation) -> Result<Arc<Self>> {
        Ok(Arc::pin_init(
            pin_init!(Self {
                admission <- kernel::new_mutex!(Admission { phase: AdmissionPhase::Private, native: None }, "mt7925-pci-entry"),
                reservation,
            }),
            GFP_KERNEL,
        )?)
    }

    pub(crate) fn epoch(&self) -> Epoch {
        self.reservation.slot.epoch
    }

    /// Borrow the native graph under exclusive entry serialization.
    /// No operation can enter after close; an existing operation finishes
    /// before unpublish and native retirement. This is a sleepable API.
    pub(crate) fn with_live<R>(&self, operation: impl FnOnce(Live<'_, P>) -> R) -> Result<R> {
        let mut admission = self.admission.lock();
        match admission.phase {
            AdmissionPhase::Open => {}
            AdmissionPhase::Paused => return Err(EBUSY),
            AdmissionPhase::Private | AdmissionPhase::Closed => return Err(ENODEV),
        }
        let live = admission
            .native
            .as_mut()
            .and_then(Native::<P>::live)
            .ok_or(EPIPE)?;
        Ok(operation(live))
    }

    fn open(&self) -> Result {
        let mut admission = self.admission.lock();
        if admission.phase != AdmissionPhase::Private {
            return Err(EBUSY);
        }
        if admission
            .native
            .as_mut()
            .and_then(Native::<P>::live)
            .is_none()
        {
            return Err(EPIPE);
        }
        admission.phase = AdmissionPhase::Open;
        Ok(())
    }

    fn close(&self) {
        self.admission.lock().phase = AdmissionPhase::Closed;
    }
}

#[derive(Debug)]
enum Failure {
    Native(OperationFailure),
    Kernel(Error),
}

fn native_errno(error: &mt7925_device::Failure) -> Error {
    match error {
        mt7925_device::Failure::Kernel(error)
        | mt7925_device::Failure::Setup(super::mt7925_setup::Failure::Kernel(error)) => *error,
        mt7925_device::Failure::Setup(super::mt7925_setup::Failure::Image(
            super::mt7925_pci::ImageFailure::Kernel(error),
        )) => *error,
        _ => EIO,
    }
}

impl Failure {
    fn errno(&self) -> Error {
        match self {
            Self::Kernel(error) => *error,
            Self::Native(OperationFailure::Identity) => EINVAL,
            Self::Native(OperationFailure::Lifecycle(lifecycle::Failure::Stage {
                error, ..
            })) => native_errno(error),
            Self::Native(OperationFailure::Lifecycle(lifecycle::Failure::State(_))) => EBUSY,
        }
    }
}

struct Owned<P: Frontend> {
    entry: entry::Owner,
    power: power::Owner,
    frontend: P,
    port: Arc<Port<P>>,
    publication_attempted: bool,
}

impl<P: Frontend> Owned<P> {
    fn probe(
        &mut self,
        pdev: &pci::Device<Core>,
    ) -> core::result::Result<(), entry::ProbeFailure<Failure>> {
        self.entry.probe(&mut Operations {
            pdev,
            frontend: &mut self.frontend,
            port: &self.port,
            attempted: &mut self.publication_attempted,
        })
    }

    fn remove(
        &mut self,
        pdev: &pci::Device<Core>,
    ) -> core::result::Result<(), entry::RemovalFailure<Failure>> {
        self.entry.remove(&mut Operations {
            pdev,
            frontend: &mut self.frontend,
            port: &self.port,
            attempted: &mut self.publication_attempted,
        })
    }

    fn suspend(&mut self, pdev: &pci::Device<Core>) -> Result {
        if self.entry.state() != entry::State::Live {
            return Err(ENODEV);
        }
        self.power
            .suspend(&mut Operations {
                pdev,
                frontend: &mut self.frontend,
                port: &self.port,
                attempted: &mut self.publication_attempted,
            })
            .map_err(power_errno)
    }

    fn resume(&mut self, pdev: &pci::Device<Core>) -> Result {
        if self.entry.state() != entry::State::Live {
            return Err(ENODEV);
        }
        self.power
            .resume(&mut Operations {
                pdev,
                frontend: &mut self.frontend,
                port: &self.port,
                attempted: &mut self.publication_attempted,
            })
            .map_err(power_errno)
    }

    /// Deliberately retain the complete original owner in its reserved
    /// slot. There is no post-unbind hardware or DMA access, nor any
    /// replacement generation at this BDF. Only system reboot clears
    /// this terminal quarantine. No allocation occurs here.
    fn quarantine(owner: KBox<Self>) {
        owner.port.close();
        let slot = owner.port.reservation.slot.clone();
        let mut retained = slot.retained.lock();
        pr_err!(
            "MT7925 PCI {:012x}: terminal quarantine, epoch {:?}; reboot required before rebind\n",
            slot.address,
            slot.epoch
        );
        // The reservation is unique and the slot has exactly one owner.
        // Transfer rather than drop the original graph and its module pin.
        if retained.is_none() {
            *retained = Some(owner);
        } else {
            pr_err!("MT7925 duplicate quarantine ownership; retaining both graphs\n");
            core::mem::forget(owner);
        }
    }
}

struct Operations<'a, P: Frontend> {
    pdev: &'a pci::Device<Core>,
    frontend: &'a mut P,
    port: &'a Arc<Port<P>>,
    attempted: &'a mut bool,
}

impl<P: Frontend> entry::Platform for Operations<'_, P> {
    type Error = Failure;

    fn start(&mut self) -> core::result::Result<(), Failure> {
        let mut admission = self.port.admission.lock();
        let native = admission.native.as_mut().ok_or(Failure::Kernel(ENODEV))?;
        // SAFETY: original PCI probe callback holds the device lock. The
        // private Port contains the original prepared graph and is closed.
        unsafe { native.start_locked(self.pdev) }.map_err(Failure::Native)
    }

    fn publish(&mut self) -> core::result::Result<(), Failure> {
        self.port.open().map_err(Failure::Kernel)?;
        *self.attempted = true;
        // Do not retain the entry mutex across frontend registration:
        // kernel registration may invoke a synchronous upper callback.
        self.frontend
            .publish(self.port.clone())
            .map_err(Failure::Kernel)?;
        self.port.with_live(|_| ()).map_err(Failure::Kernel)
    }

    fn close(&mut self) -> core::result::Result<(), Failure> {
        self.port.close();
        if *self.attempted {
            // Gate is already closed and the mutex is not held. A partially
            // registered frontend must also join every hardware-access lease.
            // Retain attempted on failure so bound removal can retry.
            self.frontend.unpublish().map_err(Failure::Kernel)?;
            *self.attempted = false;
        }
        Ok(())
    }

    fn retire_native(&mut self) -> core::result::Result<(), Failure> {
        let mut admission = self.port.admission.lock();
        let native = admission.native.as_mut().ok_or(Failure::Kernel(ENODEV))?;
        // SAFETY: original probe/remove callback with PCI device lock;
        // upper gate is closed and all original frontend producers joined.
        unsafe { native.retire_locked(self.pdev) }.map_err(Failure::Native)?;
        admission.native = None;
        Ok(())
    }

    fn retire_frontend(&mut self) -> core::result::Result<(), Failure> {
        // The original native graph has delivered every physical terminal
        // callback. Join shared state outside the Port gate; no hardware
        // operation or new device generation may be admitted here.
        {
            let admission = self.port.admission.lock();
            if admission.phase != AdmissionPhase::Closed || admission.native.is_some() {
                return Err(Failure::Kernel(EBUSY));
            }
        }
        let retired = DeviceRetirement { port: self.port };
        self.frontend
            .retire_frontend(&retired)
            .map_err(Failure::Kernel)
    }

    fn contain(&mut self) -> core::result::Result<(), Failure> {
        let admission = self.port.admission.lock();
        let native = admission.native.as_ref().ok_or(Failure::Kernel(ENODEV))?;
        // SAFETY: this operation is confined to the original PCI callback.
        unsafe { native.contain(self.pdev) }.map_err(Failure::Kernel)
    }
}

#[inline(never)]
fn power_errno(failure: power::Failure<Error>) -> Error {
    pr_err!("MT7925 power transition failed: {:?}\n", failure);
    match failure {
        power::Failure::State(_) => EBUSY,
        power::Failure::Resume(step) => step.error,
        power::Failure::Suspend { original, .. } => original.error,
    }
}

impl<P: Frontend> power::Platform for Operations<'_, P> {
    type Error = Error;

    fn pause_upper(&mut self) -> Result {
        self.frontend.pause_upper()
    }

    fn suspend_native(&mut self) -> Result {
        // Acquire the exact Port after all upper producers have joined.
        // No callback that needs the Port is joined under its mutex.
        let mut admission = self.port.admission.lock();
        if admission.phase != AdmissionPhase::Open {
            return Err(EBUSY);
        }
        admission.phase = AdmissionPhase::Paused;
        let native = admission.native.as_mut().ok_or(ENODEV)?;
        // SAFETY: the original bus callback owns the PCI device lock;
        // upper pause completed and the entry gate excludes new access.
        // Entry to this transaction also requires HIF result exclusion.
        unsafe { native.suspend_locked(self.pdev) }.map_err(|error| {
            pr_err!("MT7925 native suspend: {:?}\n", error);
            native_errno(&error)
        })
    }

    fn resume_native(&mut self) -> Result {
        let mut admission = self.port.admission.lock();
        if admission.phase != AdmissionPhase::Paused {
            return Err(EBUSY);
        }
        let native = admission.native.as_mut().ok_or(ENODEV)?;
        // SAFETY: the original bus callback retains PCI device identity,
        // upper admission is paused and HIF result producers are fenced.
        unsafe { native.resume_locked(self.pdev) }.map_err(|error| {
            pr_err!("MT7925 native resume: {:?}\n", error);
            native_errno(&error)
        })?;
        admission.phase = AdmissionPhase::Open;
        Ok(())
    }

    fn resume_upper(&mut self) -> Result {
        self.frontend.resume_upper()
    }
}

/// Real Rust PCI driver implementation parameterized by the upper MAC.
/// The diagnostic instantiates this type without registering it.
#[pin_data(PinnedDrop)]
pub(crate) struct Driver<P: Frontend> {
    #[pin]
    owner: Mutex<Option<KBox<Owned<P>>>>,
}

impl<P: Frontend> Driver<P> {
    /// Original sleepable PCI callback entry, not registered yet.
    ///
    /// # Safety
    /// The original device lock is held and the exact firmware HIF
    /// result publication/exclusion contract is established.
    pub(crate) unsafe fn suspend_locked(pdev: &pci::Device<Core>, this: Pin<&Self>) -> Result {
        this.owner.lock().as_mut().ok_or(ENODEV)?.suspend(pdev)
    }

    /// Original sleepable PCI wake entry, not registered yet.
    ///
    /// # Safety
    /// Same original device lock and HIF exclusion contract; PCI core
    /// has restored the configuration and access before calling.
    pub(crate) unsafe fn resume_locked(pdev: &pci::Device<Core>, this: Pin<&Self>) -> Result {
        this.owner.lock().as_mut().ok_or(ENODEV)?.resume(pdev)
    }

    #[inline(never)]
    fn prepare(pdev: &pci::Device<Core>) -> Result<KBox<Owned<P>>> {
        if !wireless_mt7925::pci::matches(pdev.vendor_id().as_raw(), pdev.device_id()) {
            return Err(ENODEV);
        }
        let port = Port::new(Reservation::acquire(pdev)?)?;
        let epoch = port.epoch();
        let mut frontend = P::prepare(pdev, epoch)?;
        let owner = KBox::new_uninit(GFP_KERNEL)?;
        // SAFETY: the reserved BDF and PCI probe mutex exclude other
        // generations; Resources::acquire verifies the physical reset
        // route before new DMA allocations. Callback factory is private.
        let native = unsafe {
            Native::<P>::prepare(
                pdev,
                epoch,
                frontend.limits(),
                frontend.status(),
                frontend.recovery(),
                |stations| frontend.callbacks(stations),
            )
        }
        .map_err(|error| {
            pr_err!("MT7925 private preparation: {:?}\n", error);
            native_errno(&error)
        })?;
        port.admission.lock().native = Some(native);
        Ok(owner.write(Owned {
            entry: entry::Owner::new(),
            power: power::Owner::new(),
            frontend,
            port,
            publication_attempted: false,
        }))
    }
}

impl<P: Frontend> pci::Driver for Driver<P> {
    type IdInfo = ();
    const ID_TABLE: pci::IdTable<Self::IdInfo> = &PCI_IDS;

    fn probe(pdev: &pci::Device<Core>, _: &()) -> Result<Pin<KBox<Self>>> {
        // Allocate drvdata before the first hardware exposure. There must
        // be no fallible allocation between a retained failure and the
        // successful return of the original closed drvdata.
        let driver = KBox::pin_init(
            pin_init!(Self {
                owner <- kernel::new_mutex!(None, "mt7925-pci-owner"),
            }),
            GFP_KERNEL,
        )?;
        let mut owner = Self::prepare(pdev)?;
        match owner.probe(pdev) {
            Ok(()) => {}
            Err(entry::ProbeFailure::Retired(startup)) => {
                pr_err!("MT7925 probe failed and retired: {:?}\n", startup);
                return Err(match startup {
                    entry::Startup::Native(error) | entry::Startup::Frontend(error) => {
                        error.errno()
                    }
                });
            }
            Err(error) => {
                // In particular, never return a Linux probe failure while
                // the original DMA owner remains retained. The driver
                // core would immediately release the DMA domain.
                pr_err!(
                    "MT7925 probe retained a closed binding: {:?}; unbind to retry retirement\n",
                    error
                );
            }
        }
        *driver.owner.lock() = Some(owner);
        Ok(driver)
    }

    fn unbind(pdev: &pci::Device<Core>, this: Pin<&Self>) {
        let Some(mut owner) = this.owner.lock().take() else {
            return;
        };
        if let Err(error) = owner.remove(pdev) {
            pr_err!("MT7925 retirement failed: {:?}\n", error);
            Owned::quarantine(owner);
        }
    }
}

#[pinned_drop]
impl<P: Frontend> PinnedDrop for Driver<P> {
    fn drop(self: Pin<&mut Self>) {
        // The PCI adapter must invoke unbind before dropping successful
        // drvdata. Never silently destroy an exposed owner if violated.
        if let Some(owner) = self.owner.lock().take() {
            pr_err!("MT7925 drvdata dropped without unbind\n");
            Owned::quarantine(owner);
        }
    }
}

/// Initialize the reservation registry and register the concrete PCI
/// driver. The caller retains the pinned registration until module exit.
///
/// # Safety
/// Call exactly once per module lifetime, from its module initializer.
/// The frontend implementation must satisfy its safety contract. Module
/// unload requires normal unbind of every device and release of its Port;
/// a terminal quarantine deliberately keeps the module pinned.
pub(crate) unsafe fn register<P: Frontend>(
    name: &'static CStr,
    module: &'static ThisModule,
) -> Result<Pin<KBox<driver::Registration<pci::Adapter<Driver<P>>>>>> {
    // SAFETY: the caller guarantees one initialization before any probe.
    unsafe { DEVICES.init() };
    Ok(KBox::pin_init(
        driver::Registration::new(name, module),
        GFP_KERNEL,
    )?)
}
