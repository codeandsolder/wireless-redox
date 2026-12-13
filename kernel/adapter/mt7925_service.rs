// SPDX-License-Identifier: GPL-2.0-only
//! Concrete WFDMA worker service and sleepable MCU command ownership.

use core::num::{NonZeroU16, NonZeroU64, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_mt7925::{
    dma::Poll,
    dma_link::{self, DmaLink, Owners},
    filter, hif,
    inbox::Progress,
    offchannel::Ticket as NativeTicket,
    pci::{RingKind, RingMemory},
    plane::Disposition,
    pm,
    session::{CommandAdmission, Epoch, FtmTicket, Ingress, Session},
    transport::SessionTransport,
};

use super::{
    mt7925::{CommandRing, HardwareRing, Platform, ReceiveQueue, ReceiveSink, Slots},
    mt7925_inbox::{Events, Mailbox, MailboxLink, Router},
    mt7925_irq::{Fault, Pass, Service},
    mt7925_setup::Failure as SetupFailure,
    streaming::{self, DeviceRef},
};

type NativeTransport<'a, 'b, 'c, 'd, E> = SessionTransport<
    'a,
    DmaLink<'b, HardwareRing, Platform<'c, MailboxLink<'d, E>>, Slots<Owners<streaming::Tx>>>,
>;

/// Allocate all command scratch before arming coherent DMA resources.
pub(crate) struct CommandResources<E> {
    device: DeviceRef,
    mailbox: Arc<Mailbox>,
    session: Session,
    events: E,
    scratch: KVVec<u8>,
    progress: [Progress; 2],
}

impl<E> CommandResources<E> {
    pub(crate) fn prepare(
        device: DeviceRef,
        mailbox: Arc<Mailbox>,
        events: E,
        extent: NonZeroUsize,
    ) -> Result<Self> {
        let mut scratch = KVVec::with_capacity(extent.get(), GFP_KERNEL)?;
        for _ in 0..extent.get() {
            scratch.push(0, GFP_KERNEL)?;
        }
        Ok(Self {
            device,
            session: Session::new(mailbox.epoch()),
            mailbox,
            events,
            scratch,
            progress: [Progress::default(); 2],
        })
    }
}

/// Exclusive normal and firmware command-ring owner.
pub(crate) struct Commands<E> {
    resources: CommandResources<E>,
    mcu: CommandRing,
    firmware: CommandRing,
    admission: CommandAdmission,
}

impl<E: Events> Commands<E> {
    /// A failed bind returns all live resources for the platform to retire.
    pub(crate) fn bind(
        resources: CommandResources<E>,
        mcu: CommandRing,
        firmware: CommandRing,
    ) -> core::result::Result<Self, (CommandResources<E>, CommandRing, CommandRing)> {
        let epoch = resources.mailbox.epoch();
        if mcu.kind() != RingKind::TxMcu
            || firmware.kind() != RingKind::TxFirmware
            || mcu.backend().epoch() != epoch
            || firmware.backend().epoch() != epoch
        {
            return Err((resources, mcu, firmware));
        }
        Ok(Self {
            resources,
            mcu,
            firmware,
            admission: CommandAdmission::new(epoch),
        })
    }

    /// The caller serializes the whole command, including sleepable waits.
    /// No response can escape the persistent scratch buffer's lifetime.
    fn with_transport<R>(
        &mut self,
        operation: impl FnOnce(&mut NativeTransport<'_, '_, '_, '_, E>) -> R,
    ) -> Result<R> {
        let r = &mut self.resources;
        if r.mailbox.is_closed() {
            return Err(EPIPE);
        }
        let mut queues = MailboxLink::new(r.mailbox.clone(), &mut r.events, &mut r.progress);
        let mut platform = Platform::new(r.device.clone(), &mut queues);
        let mut link =
            DmaLink::new(&mut self.mcu, &mut self.firmware, &mut platform).map_err(|_| EINVAL)?;
        let mut transport =
            SessionTransport::new(&mut r.session, &mut link, r.scratch.as_mut_slice());
        Ok(operation(&mut transport))
    }

    fn reap_ring(ring: &mut CommandRing, budget: usize) -> Result<bool> {
        for _ in 0..budget {
            match ring.poll_tx().map_err(|_| EIO)? {
                Some(owner) => drop(owner),
                None => return Ok(false),
            }
        }
        Ok(true)
    }

    fn idle_events(&mut self, budget: usize) -> Result<bool> {
        let r = &mut self.resources;
        if !r.session.is_idle() {
            return Err(EIO);
        }
        for _ in 0..budget {
            let Some(frame) = r.mailbox.try_receive(r.scratch.as_mut_slice())? else {
                return Ok(false);
            };
            let bytes = r.scratch.as_slice().get(..frame.len).ok_or(EOVERFLOW)?;
            match r.session.receive(frame.epoch, bytes).map_err(|_| EIO)? {
                Ingress::Event(event) => r.events.event(event)?,
                Ingress::Unmatched => {}
                Ingress::Completed { .. } => return Err(EIO),
            }
        }
        Ok(true)
    }

    fn maintenance(&mut self, budget: usize) -> Result<Disposition> {
        // Each ring and the idle event queue receive an independent bound,
        // preventing a saturated data source from starving command progress.
        let mcu = Self::reap_ring(&mut self.mcu, budget)?;
        let firmware = Self::reap_ring(&mut self.firmware, budget)?;
        let events = self.idle_events(budget)?;
        Ok(if mcu || firmware || events {
            Disposition::More
        } else {
            Disposition::Idle
        })
    }

    /// Separate coherent ring retirement from the CPU-only command state.
    /// Caller closes admission, joins workers/command owner and then drains
    /// the returned rings only after the actual external device fence.
    pub(crate) fn into_rings(self) -> (CommandRing, CommandRing) {
        (self.mcu, self.firmware)
    }
}

/// One exclusive RX queue and its native non-MCU packet consumer.
pub(crate) struct Receive<S> {
    pub(crate) queue: ReceiveQueue,
    pub(crate) sink: S,
}

/// Native data TX reclamation is separate from the MCU command lock.
/// It must be bounded and must not wait for a synchronous MCU response.
pub(crate) trait DataTx: Send + Sync + 'static {
    fn reap(&self, budget: usize) -> Result<Disposition>;
    fn check_idle(&self) -> Result;
    fn pause_empty(&self) -> Result;
    fn resume_empty(&self) -> Result;
}

/// Recovery notification may run in hard IRQ context; schedule recovery
/// without sleeping or synchronously joining the callback.
pub(crate) trait Recovery: Send + Sync + 'static {
    fn fault(&self, fault: Fault);
}

#[derive(Debug)]
pub(crate) enum PowerFailure {
    Kernel(Error),
    Protocol(pm::Failure<dma_link::Error<Error, Error>>),
    ReceiveFilter(filter::Failure<dma_link::Error<Error, Error>>),
}

/// Independent command and RX locks. RX never waits for the command lock,
/// and TX maintenance uses try_lock rather than blocking its worker.
#[pin_data]
pub(crate) struct Engine<EV, S, T, F> {
    device: DeviceRef,
    mailbox: Arc<Mailbox>,
    budget: NonZeroUsize,
    extent: NonZeroU16,
    tx: T,
    recovery: F,
    #[pin]
    commands: Mutex<Option<Commands<EV>>>,
    #[pin]
    mcu: Mutex<Option<Receive<S>>>,
    #[pin]
    data: Mutex<Option<Receive<S>>>,
}

impl<EV: Events, S: ReceiveSink, T, F> Engine<EV, S, T, F> {
    pub(crate) fn check_data_idle(&self) -> Result
    where
        T: DataTx,
    {
        self.tx.check_idle()
    }

    /// Allocate the pinned locks before transferring any armed DMA owners.
    pub(crate) fn allocate(
        device: DeviceRef,
        mailbox: Arc<Mailbox>,
        budget: NonZeroUsize,
        extent: NonZeroU16,
        tx: T,
        recovery: F,
    ) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                device, mailbox, budget, extent, tx, recovery,
                commands <- kernel::new_mutex!(None, "mt7925-commands"),
                mcu <- kernel::new_mutex!(None, "mt7925-rx-mcu"),
                data <- kernel::new_mutex!(None, "mt7925-rx-data"),
            }),
            GFP_KERNEL,
        )
    }

    /// Transfer the private command pair before any IRQ admission.
    #[inline(never)]
    pub(super) fn install_commands(&self, commands: Commands<EV>) -> Result {
        if !Arc::ptr_eq(&self.mailbox, &commands.resources.mailbox) {
            return Err(EINVAL);
        }
        let mut slot = self.commands.lock();
        if slot.is_some() || self.mailbox.is_closed() {
            return Err(EBUSY);
        }
        *slot = Some(commands);
        Ok(())
    }

    /// Transfer one private RX owner; the final arm step requires both.
    #[inline(never)]
    pub(super) fn install_receive(&self, receive: Receive<S>) -> Result {
        if receive.queue.epoch() != self.mailbox.epoch() {
            return Err(EINVAL);
        }
        let slot = match receive.queue.kind() {
            RingKind::RxMcu => &self.mcu,
            RingKind::RxData => &self.data,
            _ => return Err(EINVAL),
        };
        let mut slot = slot.lock();
        if slot.is_some() || self.mailbox.is_closed() {
            return Err(EBUSY);
        }
        *slot = Some(receive);
        Ok(())
    }

    /// Arm the four installed command/RX ring owners, before exposing
    /// any descriptor address. Only the exclusive startup owner calls this.
    pub(super) fn arm(&self) -> Result<[RingMemory; 4]> {
        let commands = self.commands.lock();
        let mcu = self.mcu.lock();
        let data = self.data.lock();
        let commands = commands.as_ref().ok_or(ENODEV)?;
        let mcu = mcu.as_ref().ok_or(ENODEV)?;
        let data = data.as_ref().ok_or(ENODEV)?;
        commands.mcu.backend().arm();
        commands.firmware.backend().arm();
        mcu.queue.arm();
        data.queue.arm();
        Ok([
            commands.mcu.backend().memory(),
            commands.firmware.backend().memory(),
            mcu.queue.memory(),
            data.queue.memory(),
        ])
    }

    /// Fill the exact installed RX owners. Allocation pressure leaves
    /// the published prefix intact; retry only the remaining deficit.
    pub(super) fn initial_refill(
        &self,
    ) -> core::result::Result<Option<(RingKind, Error)>, SetupFailure> {
        let mut mcu = self.mcu.lock();
        let mut data = self.data.lock();
        let mcu = &mut mcu.as_mut().ok_or(SetupFailure::Kernel(ENODEV))?.queue;
        let data = &mut data.as_mut().ok_or(SetupFailure::Kernel(ENODEV))?.queue;
        let mut shortage = None;
        for queue in [mcu, data] {
            let kind = queue.kind();
            let refill = queue
                .refill(&self.device, self.extent, kind.capacity())
                .map_err(|error| SetupFailure::Refill { kind, error })?;
            if !queue.fully_posted() {
                let error = refill.shortage.ok_or(SetupFailure::Kernel(EIO))?;
                if shortage.is_none() {
                    shortage = Some((kind, error));
                }
            }
        }
        Ok(shortage)
    }

    /// Mailbox close wakes blocked MCU transactions. Take the command
    /// lock to join the final transaction, before the physical DMA fence.
    pub(super) fn join_closed(&self) -> Result {
        if !self.mailbox.is_closed() {
            return Err(EBUSY);
        }
        let mut commands = self.commands.lock();
        let commands = commands.as_mut().ok_or(ENODEV)?;
        commands.admission.close();
        Ok(())
    }

    /// Execute a sleepable firmware operation with exclusive command
    /// ownership. Event handlers must not recursively call this entry.
    pub(crate) fn command<R>(
        &self,
        operation: impl FnOnce(&mut NativeTransport<'_, '_, '_, '_, EV>) -> R,
    ) -> Result<R> {
        self.command_checked(|_| true, operation)
    }

    /// Bind an operation to the exact event owner under the same command
    /// lock, before any packet can be published.
    pub(crate) fn command_checked<R>(
        &self,
        matches: impl FnOnce(&EV) -> bool,
        operation: impl FnOnce(&mut NativeTransport<'_, '_, '_, '_, EV>) -> R,
    ) -> Result<R> {
        let mut commands = self.commands.lock();
        let commands = commands.as_mut().ok_or(ENODEV)?;
        if !commands.admission.ordinary() {
            return Err(EBUSY);
        }
        if !matches(&commands.resources.events) {
            return Err(EINVAL);
        }
        commands.with_transport(operation)
    }

    /// Exclude new ordinary MCU commands for one original FTM exchange.
    /// The command lock joins an in-flight host transaction, not work
    /// already published to firmware. No alternate command path is opened.
    pub(crate) fn reserve_ftm(&self, epoch: Epoch, serial: NonZeroU64) -> Result<FtmTicket>
    where
        T: DataTx,
    {
        let mut slot = self.commands.lock();
        let commands = slot.as_mut().ok_or(ENODEV)?;
        if self.mailbox.is_closed() || !commands.resources.session.is_idle() {
            return Err(EBUSY);
        }
        self.tx.check_idle()?;
        commands
            .admission
            .reserve_ftm(epoch, serial)
            .map_err(|_| EBUSY)
    }

    /// Revalidate the original host command reservation under its owner.
    pub(crate) fn ftm_current(&self, ticket: FtmTicket) -> bool {
        self.commands.lock().as_ref().is_some_and(|commands| {
            !self.mailbox.is_closed()
                && commands.resources.session.is_idle()
                && commands.admission.ftm_current(ticket)
        })
    }

    /// Only the original exchange may reopen ordinary host commands.
    /// Caller has separately restored the route and retired its producers.
    pub(crate) fn release_ftm(&self, ticket: FtmTicket) -> Result
    where
        T: DataTx,
    {
        let mut slot = self.commands.lock();
        let commands = slot.as_mut().ok_or(ENODEV)?;
        if self.mailbox.is_closed() || !commands.resources.session.is_idle() {
            return Err(EBUSY);
        }
        self.tx.check_idle()?;
        commands.admission.release_ftm(ticket).map_err(|_| EINVAL)
    }

    /// The original Port serializes publication with reserve/release and
    /// HIF transitions. Check the same command owner before both native
    /// staging and producer update, not merely when reporting TX credits.
    pub(crate) fn tx_admitted(&self, ftm: Option<FtmTicket>) -> bool {
        self.commands.lock().as_ref().is_some_and(|commands| {
            !self.mailbox.is_closed()
                && commands.admission.tx_allowed(ftm)
                && (ftm.is_none() || commands.resources.session.is_idle())
        })
    }

    /// Close ordinary MCU and data publication atomically under their
    /// respective owners before asking firmware to suspend HIF. Completion
    /// workers remain live to deliver the asynchronous event.
    pub(crate) fn suspend_hif(
        &self,
        owner: &mut hif::Owner,
        policy: &mut pm::Owner,
    ) -> core::result::Result<(), PowerFailure>
    where
        T: DataTx,
    {
        let mut slot = self.commands.lock();
        let commands = slot.as_mut().ok_or(PowerFailure::Kernel(ENODEV))?;
        if !commands.admission.ordinary() {
            return Err(PowerFailure::Kernel(EBUSY));
        }
        self.tx.pause_empty().map_err(PowerFailure::Kernel)?;
        commands
            .admission
            .suspend()
            .map_err(|_| PowerFailure::Kernel(EBUSY))?;
        let result = commands
            .with_transport(|transport| policy.suspend(transport, owner))
            .map_err(PowerFailure::Kernel)
            .and_then(|result| result.map_err(PowerFailure::Protocol));
        // A definitely unpublished failure did not change firmware HIF.
        // Restore the original admission only if both owners agree.
        if result.is_err()
            && owner.state() == hif::State::Active
            && policy.state() == pm::State::Runtime
            && commands.resources.session.is_idle()
            && !self.mailbox.is_closed()
        {
            self.tx.resume_empty().map_err(PowerFailure::Kernel)?;
            commands
                .admission
                .resume()
                .map_err(|_| PowerFailure::Kernel(EIO))?;
        }
        result
    }

    /// Issue HIF resume over the restored command ring. Reopen ordinary
    /// publication only after firmware confirms resumption and restores receive filtering.
    pub(crate) fn resume_hif(
        &self,
        owner: &mut hif::Owner,
        policy: &mut pm::Owner,
        filter: &mut filter::Owner,
    ) -> core::result::Result<(), PowerFailure>
    where
        T: DataTx,
    {
        let mut slot = self.commands.lock();
        let commands = slot.as_mut().ok_or(PowerFailure::Kernel(ENODEV))?;
        if !commands.admission.suspended() {
            return Err(PowerFailure::Kernel(EINVAL));
        }
        commands
            .with_transport(|transport| policy.resume(transport, owner))
            .map_err(PowerFailure::Kernel)?
            .map_err(PowerFailure::Protocol)?;
        // HIF ring retention does not qualify RFCR retention. Rebuild the
        // previous receive classes with the global drop bit cleared.
        filter.invalidate();
        commands
            .with_transport(|transport| filter.allow_other_beacons(transport))
            .map_err(PowerFailure::Kernel)?
            .map_err(PowerFailure::ReceiveFilter)?;
        self.tx.resume_empty().map_err(PowerFailure::Kernel)?;
        commands
            .admission
            .resume()
            .map_err(|_| PowerFailure::Kernel(EIO))?;
        Ok(())
    }

    pub(crate) fn matches_mailbox(&self, mailbox: &Arc<Mailbox>) -> bool {
        Arc::ptr_eq(&self.mailbox, mailbox)
    }

    pub(crate) fn ordinary_admitted(&self) -> bool {
        self.commands.lock().as_ref().is_some_and(|commands| {
            commands.admission.ordinary() && commands.resources.session.is_idle()
        }) && !self.mailbox.is_closed()
    }

    fn receive(&self, state: &Mutex<Option<Receive<S>>>) -> Result<Pass> {
        let mut state = state.lock();
        self.receive_locked(state.as_mut().ok_or(ENODEV)?)
    }

    fn receive_locked(&self, receive: &mut Receive<S>) -> Result<Pass> {
        let Receive { queue, sink } = receive;
        let mut router = Router {
            mailbox: &self.mailbox,
            other: sink,
            submitted: false,
        };
        let report = queue
            .poll(self.budget.get(), &mut router)
            .map_err(|_| EIO)?;
        let refill = queue
            .refill(&self.device, self.extent, self.budget.get())
            .map_err(|_| EIO)?;
        let disposition = if !report.idle || (refill.debt != 0 && refill.shortage.is_none()) {
            Disposition::More
        } else if refill.debt != 0 {
            Disposition::Retry
        } else {
            Disposition::Idle
        };
        Ok(Pass {
            disposition,
            maintenance: router.submitted,
        })
    }

    /// Capture and retire the original ordered RX and mailbox prefixes
    /// after the firmware-side publication barrier. Normal IRQ workers
    /// also advance these prefixes; later home traffic cannot extend them.
    /// No RX lock nests with the command lock.
    pub(super) fn drain_scan_events(&self, ticket: NativeTicket) -> Result<bool> {
        let mcu = self.drain_rx_prefix(&self.mcu, ticket)?;
        let data = self.drain_rx_prefix(&self.data, ticket)?;
        let mut slot = self.commands.lock();
        let commands = slot.as_mut().ok_or(ENODEV)?;
        if !commands.admission.ordinary() {
            return Err(EBUSY);
        }
        if !mcu || !data {
            commands.idle_events(self.budget.get())?;
            return Ok(false);
        }
        self.mailbox.begin_scan_drain(ticket)?;
        commands.idle_events(self.budget.get())?;
        if !self.mailbox.scan_drained(ticket)? {
            return Ok(false);
        }
        self.mailbox.finish_scan_drain(ticket)?;
        drop(slot);
        self.finish_rx_prefix(&self.mcu, ticket)?;
        self.finish_rx_prefix(&self.data, ticket)?;
        Ok(true)
    }

    fn drain_rx_prefix(
        &self,
        state: &Mutex<Option<Receive<S>>>,
        ticket: NativeTicket,
    ) -> Result<bool> {
        let mut state = state.lock();
        let receive = state.as_mut().ok_or(ENODEV)?;
        receive.queue.begin_scan_drain(ticket)?;
        if !receive.queue.scan_drained(ticket)? {
            self.receive_locked(receive)?;
        }
        receive.queue.scan_drained(ticket)
    }

    fn finish_rx_prefix(&self, state: &Mutex<Option<Receive<S>>>, ticket: NativeTicket) -> Result {
        state
            .lock()
            .as_mut()
            .ok_or(ENODEV)?
            .queue
            .finish_scan_drain(ticket)
    }

    /// Take the original command pair after closing and joining every
    /// producer. The caller retains the physical DMA fence independently.
    #[inline(never)]
    pub(super) fn take_closed_commands(&self) -> Result<Commands<EV>> {
        if !self.mailbox.is_closed() {
            return Err(EBUSY);
        }
        self.commands.lock().take().ok_or(ENODEV)
    }

    /// Detach one RX ring without aggregating other ring or sink owners.
    #[inline(never)]
    pub(super) fn take_closed_receive(&self, kind: RingKind) -> Result<ReceiveQueue> {
        if !self.mailbox.is_closed() {
            return Err(EBUSY);
        }
        let slot = match kind {
            RingKind::RxMcu => &self.mcu,
            RingKind::RxData => &self.data,
            _ => return Err(EINVAL),
        };
        let receive = slot.lock().take().ok_or(ENODEV)?;
        Ok(receive.queue)
    }
}

impl<EV, S, T, F> Service for Engine<EV, S, T, F>
where
    EV: Events + Send + 'static,
    S: ReceiveSink + Send + 'static,
    T: DataTx,
    F: Recovery,
{
    fn poll(&self, poll: Poll) -> Result<Pass> {
        match poll {
            Poll::RxMcu => self.receive(&self.mcu),
            Poll::RxData => self.receive(&self.data),
            Poll::Tx => {
                let command = if let Some(mut commands) = self.commands.try_lock() {
                    commands
                        .as_mut()
                        .ok_or(ENODEV)?
                        .maintenance(self.budget.get())?
                } else {
                    Disposition::Retry
                };
                let tx = self.tx.reap(self.budget.get())?;
                let disposition = if command == Disposition::More || tx == Disposition::More {
                    Disposition::More
                } else if command == Disposition::Retry || tx == Disposition::Retry {
                    Disposition::Retry
                } else {
                    Disposition::Idle
                };
                Ok(Pass {
                    disposition,
                    maintenance: false,
                })
            }
        }
    }

    fn fault(&self, fault: Fault) {
        self.recovery.fault(fault);
    }
}
