// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 coherent UMAC recovery mailbox. The mailbox handshake
//! is not a physical DMA fence. Only the complete original GroupDrained
//! proof can release an advertised allocation.

use core::{mem::ManuallyDrop, num::NonZeroU32, ptr};
use kernel::{
    bindings,
    dma::CoherentAllocation,
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::{
    htt::umac_recovery::{self, Acknowledgement, Observation, Setup, State},
    platform_irq::{RecoveryError, RecoveryGate, RecoveryIo},
    platform_lifecycle::GroupDrained,
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

use super::{
    ath12k_production::ModulePin,
    irq::{IrqSave, LinuxIo},
    platform_irq,
    platform_resources::{self, RecoverySource},
    wlfw_group::Kick,
};

unsafe extern "C" {
    fn wireless_redox_dma_rmb();
    fn wireless_redox_dma_wmb();
}

const WORDS: usize = umac_recovery::MAILBOX_BYTES / size_of::<u32>();
const REQUEST: usize = umac_recovery::REQUEST_OFFSET as usize / size_of::<u32>();
const ACK: usize = umac_recovery::ACK_OFFSET as usize / size_of::<u32>();

#[pin_data]
struct Notification {
    boot: BootIdentity,
    line: NonZeroU32,
    wake: Arc<dyn Kick>,
    #[pin]
    gate: Lock<RecoveryGate, IrqSave>,
}

impl Notification {
    fn new(boot: BootIdentity, line: NonZeroU32, wake: Arc<dyn Kick>) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                boot, line, wake,
                gate <- Lock::new(
                    RecoveryGate::new(*boot, *line),
                    kernel::c_str!("wave7-umac-recovery-irq"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    fn interrupt(&self, line: NonZeroU32) -> bool {
        // The worker is queued only after the actual line has been
        // masked. Never hold the IRQ gate across the worker's own lock.
        let claimed = self.gate.lock().interrupt(self.boot, line, &mut LinuxIo) == Ok(true);
        if claimed {
            self.wake.kick();
        }
        claimed
    }
}

/// Created only after the caller establishes the original powered source.
struct LinuxRecoveryIo<'a>(&'a RecoverySource);

impl wireless_ath12k::ce_irq::Io for LinuxRecoveryIo<'_> {
    fn mask_nosync(&mut self, line: NonZeroU32) {
        wireless_ath12k::ce_irq::Io::mask_nosync(&mut LinuxIo, line);
    }

    fn unmask(&mut self, line: NonZeroU32) {
        wireless_ath12k::ce_irq::Io::unmask(&mut LinuxIo, line);
    }
}

impl RecoveryIo for LinuxRecoveryIo<'_> {
    type Error = Error;

    fn clear_source(&mut self) -> Result {
        // SAFETY: the private adapter exists only within an unsafe
        // original powered-source start/rearm operation under its gate.
        unsafe { self.0.clear() }
    }
}

fn notification_error(error: RecoveryError<Error>) -> Error {
    match error {
        RecoveryError::State => EBUSY,
        RecoveryError::Source(error) => error,
    }
}

/// Stable cookie, original dedicated line, and its serialized mask depth.
/// No CE/DP line or MSI message is reused for this registration.
struct Registration {
    cookie: KBox<Arc<Notification>>,
    _module: ModulePin,
}

impl Registration {
    fn new(boot: BootIdentity, line: NonZeroU32, wake: Arc<dyn Kick>) -> Result<Self> {
        let module = ModulePin::acquire()?;
        let cookie = KBox::new(Notification::new(boot, line, wake)?, GFP_KERNEL)?;
        // SAFETY: the exact retained exclusive direct IRQ was validated
        // against the complete original CE/DP/MSI inventory. NO_AUTOEN
        // prevents any delivery before the private owner is armed.
        kernel::error::to_result(unsafe {
            bindings::request_threaded_irq(
                line.get(),
                Some(Self::handler),
                None,
                bindings::IRQF_NO_AUTOEN as c_ulong,
                kernel::c_str!("wave7-umac-reset").as_char_ptr(),
                Self::pointer(&cookie),
            )
        })?;
        Ok(Self {
            cookie,
            _module: module,
        })
    }

    fn pointer(cookie: &Arc<Notification>) -> *mut c_void {
        ptr::from_ref(cookie).cast_mut().cast()
    }

    unsafe extern "C" fn handler(irq: c_int, cookie: *mut c_void) -> bindings::irqreturn_t {
        // SAFETY: free_irq synchronizes this callback before releasing
        // the exact stable Arc cookie.
        let notification = unsafe { &*cookie.cast::<Arc<Notification>>() };
        if let Some(line) = u32::try_from(irq).ok().and_then(NonZeroU32::new)
            && notification.interrupt(line)
        {
            bindings::irqreturn::IRQ_HANDLED
        } else {
            bindings::irqreturn::IRQ_NONE
        }
    }

    unsafe fn start(&self, source: &RecoverySource) -> Result {
        self.cookie
            .gate
            .lock()
            .start(&mut LinuxRecoveryIo(source))
            .map_err(notification_error)
    }

    unsafe fn rearm(&self, source: &RecoverySource) -> Result {
        self.cookie
            .gate
            .lock()
            .rearm(&mut LinuxRecoveryIo(source))
            .map_err(notification_error)
    }

    fn close(&self) {
        self.cookie.gate.lock().close(&mut LinuxIo);
    }

    fn join(&self) -> Result {
        if !self.cookie.gate.lock().closed() {
            return Err(EBUSY);
        }
        // SAFETY: the original line remains registered and masked.
        // Join outside the raw IRQ lock, including the queued wake call.
        unsafe { bindings::synchronize_irq(self.cookie.line.get()) };
        self.cookie.gate.lock().mark_joined().map_err(|_| EBUSY)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.close();
        // SAFETY: original registered line and cookie; callback
        // synchronization precedes destruction of the cookie.
        unsafe { bindings::free_irq(self.cookie.line.get(), Self::pointer(&self.cookie)) };
    }
}

/// The private original coherent region, not yet advertised to firmware.
pub(crate) struct Prepared {
    source: RecoverySource,
    setup: Setup,
    irq: NonZeroU32,
    allocation: CoherentAllocation<u32>,
}

impl Prepared {
    /// Match the exact retained physical IRQ allocation and original
    /// bound device. Initialization can roll back before publication.
    pub(crate) fn allocate(
        resources: &platform_resources::Armed,
        interrupts: &platform_irq::Armed,
    ) -> Result<Self> {
        let device = resources.bound();
        if resources.boot() != interrupts.boot()
            || resources.chip() != interrupts.chip()
            || ptr::from_ref(device).cast::<c_void>()
                != interrupts.device().raw().cast::<c_void>().cast_const()
        {
            return Err(EINVAL);
        }
        let source = resources.recovery_source()?;
        let irq = interrupts.routing().umac_reset_irq().ok_or(ENODEV)?;
        let allocation = CoherentAllocation::<u32>::alloc_coherent(device, WORDS, GFP_KERNEL)?;
        let region = DmaRegion::new(
            allocation.dma_handle() as u64,
            umac_recovery::MAILBOX_BYTES as u32,
        )
        .map_err(|_| EINVAL)?;
        let setup = Setup::new(interrupts.boot(), region, interrupts.chip()).map_err(|_| EINVAL)?;
        for (index, word) in umac_recovery::initial_mailbox().chunks_exact(4).enumerate() {
            let word = u32::from_le_bytes(word.try_into().map_err(|_| EINVAL)?);
            kernel::dma_write!(&allocation, index, = word.to_le())?;
        }
        // SAFETY: publish initialization to the coherent DMA observer
        // before any later transport setup doorbell can expose this region.
        unsafe { wireless_redox_dma_wmb() };
        Ok(Self {
            source,
            setup,
            irq,
            allocation,
        })
    }

    /// The exact named, validated Linux IRQ; not an MSI descriptor or
    /// firmware notification selector. Register the real handler before setup.
    pub(crate) const fn irq(&self) -> NonZeroU32 {
        self.irq
    }

    /// Register the actual original callback, initially masked.
    /// No setup can be obtained until this private owner is armed.
    /// A failed group preflight can drop it without leaking DMA memory.
    pub(crate) fn register(self, wake: Arc<dyn Kick>) -> Result<Registered> {
        let notification = Registration::new(self.setup.boot(), self.irq, wake)?;
        Ok(Registered {
            notification,
            source: self.source,
            setup: self.setup,
            allocation: self.allocation,
        })
    }
}

/// Private, initially masked registration and coherent allocation.
/// Drop synchronously destroys the IRQ before freeing unexposed memory.
pub(crate) struct Registered {
    notification: Registration,
    source: RecoverySource,
    setup: Setup,
    allocation: CoherentAllocation<u32>,
}

impl Registered {
    pub(super) fn wake(&self) -> Arc<dyn Kick> {
        self.notification.cookie.wake.clone()
    }

    /// Retain the original resources across notification activation,
    /// setup publication and any subsequent uncertain device state.
    pub(crate) fn arm(self) -> Armed {
        Armed {
            setup: self.setup,
            allocation: ManuallyDrop::new(self.allocation),
            source: ManuallyDrop::new(self.source),
            notification: ManuallyDrop::new(self.notification),
        }
    }
}

/// A mailbox that may have been published. An ordinary Drop must never
/// return its coherent address to Linux while the device may still write.
#[must_use = "retain through the original physical fence and release"]
pub(crate) struct Armed {
    setup: Setup,
    allocation: ManuallyDrop<CoherentAllocation<u32>>,
    source: ManuallyDrop<RecoverySource>,
    notification: ManuallyDrop<Registration>,
}

impl Armed {
    /// Exact HTT setup bound to this original allocation. Only submit it
    /// after the matching notification registration is retained.
    pub(crate) const fn setup(&self) -> Setup {
        self.setup
    }

    pub(crate) fn irq(&self) -> NonZeroU32 {
        self.notification.cookie.line
    }

    /// Start the original exclusive notification route.
    ///
    /// # Safety
    /// The platform owner has independently qualified the physical route,
    /// proved the original source powered, and installed its real pair
    /// process consumer. Do not enable a speculative notification route.
    pub(crate) unsafe fn start_notification(&self) -> Result {
        // SAFETY: inherited powered original route contract.
        unsafe { self.notification.start(&self.source) }
    }

    /// Service the original pending interrupt before advancing the mailbox
    /// protocol. Clear the dedicated source and rearm before any ACK can
    /// allow firmware to publish the next stage.
    ///
    /// # Safety
    /// The original physical source remains powered and this is the sole
    /// serialized pair process consumer. A pending notification is not a
    /// proof of firmware or DMA retirement.
    pub(crate) unsafe fn rearm_notification(&self) -> Result {
        // SAFETY: inherited powered original route contract.
        unsafe { self.notification.rearm(&self.source) }
    }

    pub(crate) fn notification_pending(&self) -> bool {
        self.notification.cookie.gate.lock().pending()
    }

    /// Admit setup only after the actual original callback is registered
    /// and enabled, with no outstanding notification.
    pub(crate) fn setup_for_publish(&self) -> Result<Setup> {
        if !self.notification.cookie.gate.lock().enabled() {
            return Err(EBUSY);
        }
        Ok(self.setup)
    }

    /// Close and mask this original callback before producer joins.
    pub(crate) fn close(&self) {
        self.notification.close();
    }

    /// Join the hard callback. The pair process worker is joined by its
    /// original group owner separately, before the physical fence.
    pub(crate) fn join(&self) -> Result {
        self.notification.join()
    }

    fn sample(&self) -> Result<[u8; umac_recovery::MAILBOX_BYTES]> {
        // SAFETY: this is an ordered observation of the original coherent
        // mailbox. Each load uses the DMA word accessor, not a CPU slice
        // or a purported atomic snapshot of firmware's entire transfer.
        unsafe { wireless_redox_dma_rmb() };
        let mut bytes = [0; umac_recovery::MAILBOX_BYTES];
        for (index, output) in bytes.chunks_exact_mut(4).enumerate() {
            let word = kernel::dma_read!(&*self.allocation, index,)?;
            output.copy_from_slice(&word.to_ne_bytes());
        }
        Ok(bytes)
    }

    /// Sample only within the serialized original group notification
    /// owner, after notification delivery. A changing sample requires
    /// another observation, never an acknowledgement.
    pub(crate) fn observe(&mut self, setup: Setup) -> Result<Observation> {
        if setup != self.setup {
            return Err(EINVAL);
        }
        {
            let gate = self.notification.cookie.gate.lock();
            if !gate.enabled() && !gate.pending() {
                return Err(EBUSY);
            }
        }
        let first = self.sample()?;
        let second = self.sample()?;
        if first != second {
            return Err(EAGAIN);
        }
        self.setup
            .observe(self.setup.boot(), self.setup.region(), &second)
            .map_err(|_| EIO)
    }

    /// Consume the exact firmware-initiated group indication before either
    /// member's typed start publication. A stale or changed observation
    /// cannot clear a newer request.
    pub(crate) fn consume_initiation(&mut self, observation: Observation) -> Result {
        if !matches!(observation.state(), State::Initiate(_))
            || self.observe(self.setup)? != observation
        {
            return Err(EINVAL);
        }
        kernel::dma_write!(&*self.allocation, REQUEST, = 0u32)?;
        // SAFETY: order the original request clear before start publication.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }

    /// Publish an acknowledgement generated for the completed original
    /// host stage. Revalidate the live words and exact allocation before
    /// writing the ACK, then clear the request with explicit DMA ordering.
    /// No whole-mailbox write is permitted after initialization.
    pub(crate) fn acknowledge(&mut self, acknowledgement: Acknowledgement) -> Result {
        if acknowledgement.setup() != self.setup {
            return Err(EINVAL);
        }
        let observation = self.observe(self.setup)?;
        let State::Pending(stage) = observation.state() else {
            return Err(EAGAIN);
        };
        let expected = observation
            .acknowledgement(self.setup, stage)
            .map_err(|_| EINVAL)?;
        if acknowledgement != expected {
            return Err(EINVAL);
        }
        let ack = u32::from_le_bytes(acknowledgement.ack_word()).to_le();
        let request = u32::from_le_bytes(wireless_ath12k::htt::umac_recovery::Acknowledgement::request_word()).to_le();
        kernel::dma_write!(&*self.allocation, ACK, = ack)?;
        // SAFETY: the firmware must observe ACK before the request clears.
        unsafe { wireless_redox_dma_wmb() };
        kernel::dma_write!(&*self.allocation, REQUEST, = request)?;
        // SAFETY: order the final coherent write before notification clear
        // or any subsequent platform/firmware operation.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }

    /// A recovery ACK or successful reset never licenses release. The
    /// exact group DMA and producer retirement proof remains mandatory.
    pub(crate) fn release(self, proof: &GroupDrained<'_>) -> core::result::Result<(), Self> {
        if !proof.quiesced().contains(self.setup.boot())
            || !self.notification.cookie.gate.lock().joined()
        {
            return Err(self);
        }
        let mut owner = ManuallyDrop::new(self);
        // SAFETY: original group proof and hard callback join checked
        // above. Drop the registration first, then release the coherent
        // allocation. The enclosing owner cannot be dropped again.
        unsafe {
            ManuallyDrop::drop(&mut owner.notification);
            ManuallyDrop::drop(&mut owner.source);
            ManuallyDrop::drop(&mut owner.allocation);
        }
        Ok(())
    }
}

impl Drop for Armed {
    fn drop(&mut self) {
        // An abandoned armed owner must prevent new callbacks while
        // retaining its original registration and DMA memory. Only
        // release with the matching physical proof destroys these fields.
        self.close();
    }
}
