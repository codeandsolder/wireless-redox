// SPDX-License-Identifier: GPL-2.0-only
//! Concrete WFDMA worker service and sleepable MCU command ownership.

use core::num::{NonZeroU16, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_mt7925::{
    dma::Poll,
    dma_link::{self, DmaLink, Owners},
    filter, hif,
    inbox::Progress,
    pci::RingKind,
    plane::Disposition,
    pm,
    session::{Ingress, Session},
    transport::SessionTransport,
};

use super::{
    mt7925::{CommandRing, HardwareRing, Platform, ReceiveQueue, ReceiveSink, Slots},
    mt7925_inbox::{Events, Mailbox, MailboxLink, Router},
    mt7925_irq::{Fault, Pass, Service},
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
    ordinary: bool,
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
            ordinary: true,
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

/// Detached live resource owners, installable only before worker admission.
pub(crate) struct Rings<E, S> {
    pub(crate) commands: Commands<E>,
    pub(crate) mcu: Receive<S>,
    pub(crate) data: Receive<S>,
}

/// Native data TX reclamation is separate from the MCU command lock.
/// It must be bounded and must not wait for a synchronous MCU response.
pub(crate) trait DataTx: Send + Sync + 'static {
    fn reap(&self, budget: usize) -> Result<Disposition>;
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

    /// Install matching epoch resources before enabling interrupt admission.
    pub(crate) fn install(&self, rings: Rings<EV, S>) -> core::result::Result<(), Rings<EV, S>> {
        let epoch = self.mailbox.epoch();
        if !Arc::ptr_eq(&self.mailbox, &rings.commands.resources.mailbox)
            || rings.mcu.queue.epoch() != epoch
            || rings.data.queue.epoch() != epoch
            || rings.mcu.queue.kind() != RingKind::RxMcu
            || rings.data.queue.kind() != RingKind::RxData
        {
            return Err(rings);
        }
        let mut commands = self.commands.lock();
        let mut mcu = self.mcu.lock();
        let mut data = self.data.lock();
        if commands.is_some() || mcu.is_some() || data.is_some() || self.mailbox.is_closed() {
            return Err(rings);
        }
        *commands = Some(rings.commands);
        *mcu = Some(rings.mcu);
        *data = Some(rings.data);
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
        if !commands.ordinary {
            return Err(EBUSY);
        }
        if !matches(&commands.resources.events) {
            return Err(EINVAL);
        }
        commands.with_transport(operation)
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
        if !commands.ordinary {
            return Err(PowerFailure::Kernel(EBUSY));
        }
        self.tx.pause_empty().map_err(PowerFailure::Kernel)?;
        commands.ordinary = false;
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
            commands.ordinary = true;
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
        if commands.ordinary {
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
        commands.ordinary = true;
        Ok(())
    }

    pub(crate) fn matches_mailbox(&self, mailbox: &Arc<Mailbox>) -> bool {
        Arc::ptr_eq(&self.mailbox, mailbox)
    }

    pub(crate) fn ordinary_admitted(&self) -> bool {
        self.commands
            .lock()
            .as_ref()
            .is_some_and(|commands| commands.ordinary && commands.resources.session.is_idle())
            && !self.mailbox.is_closed()
    }

    fn receive(&self, state: &Mutex<Option<Receive<S>>>) -> Result<Pass> {
        let mut state = state.lock();
        let Receive { queue, sink } = state.as_mut().ok_or(ENODEV)?;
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

    /// Join the exclusive command owner and take every installed ring only
    /// after closing admission and joining all IRQ/poll workers. This does
    /// not itself authorize DMA mapping retirement.
    pub(crate) fn take_closed(&self) -> Result<Rings<EV, S>> {
        if !self.mailbox.is_closed() {
            return Err(EBUSY);
        }
        let mut commands = self.commands.lock();
        let mut mcu = self.mcu.lock();
        let mut data = self.data.lock();
        if commands.is_none() || mcu.is_none() || data.is_none() {
            return Err(ENODEV);
        }
        // All three remain locked; the preceding occupancy check is stable.
        match (commands.take(), mcu.take(), data.take()) {
            (Some(commands), Some(mcu), Some(data)) => Ok(Rings {
                commands,
                mcu,
                data,
            }),
            (command, m, d) => {
                *commands = command;
                *mcu = m;
                *data = d;
                Err(EIO)
            }
        }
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
