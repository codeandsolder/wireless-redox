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
    offchannel::Ticket as NativeTicket,
    pci::{RingKind, RingMemory},
    plane::Disposition,
    pm,
    session::{Epoch, Session},
    transport::{self, SessionTransport},
};

use super::{
    mt7925::{CommandRing, DrainOwner, HardwareRing, Platform, ReceiveQueue, ReceiveSink, Slots},
    mt7925_inbox::{Events, Mailbox, MailboxLink, Router},
    mt7925_irq::{Fault, Pass, Service},
    mt7925_setup::{Context, Failure as SetupFailure},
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
        let result = (|| {
            if !r.session.is_idle() {
                return Err(EIO);
            }
            for _ in 0..budget {
                let Some(frame) = r.mailbox.try_receive(r.scratch.as_mut_slice())? else {
                    return Ok(false);
                };
                frame
                    .dispatch_idle(&mut r.session, r.scratch.as_slice(), |event| {
                        r.events.event(event)
                    })
                    .map_err(|error| match error {
                        transport::Error::Event(error) => error,
                        _ => EIO,
                    })?;
            }
            Ok(true)
        })();
        if result.is_err() {
            // Dequeue advances the prefix under the command lock before
            // dispatch. A failed delivery invalidates this entire epoch;
            // it cannot become a successful join on the next pass.
            r.session.invalidate();
            r.mailbox.close();
        }
        result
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
    fn check_idle(&self, ordinary: bool) -> Result;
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

/// Exact removal whose ordered host event prefixes have joined. The
/// constructor is private to the physical RX/mailbox service. This does
/// not confer authority over unrelated WCIDs or a replacement incarnation.
#[derive(Clone, Copy)]
pub(crate) struct StationEventsJoined(wireless_mt7925::station::Removed);

impl StationEventsJoined {
    pub(super) const fn removal(self) -> wireless_mt7925::station::Removed {
        self.0
    }
}

/// One complete original peer scope whose two ordered physical receive
/// streams and mailbox have joined. Only the engine can mint this receipt.
#[derive(Clone, Copy)]
pub(crate) struct PeerEventsJoined(wireless_mt7925::station::RemovedPeer);

impl PeerEventsJoined {
    pub(super) const fn removal(self) -> wireless_mt7925::station::RemovedPeer {
        self.0
    }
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
        self.tx.check_idle(true)
    }

    /// Retirement checks the retained data phase, without reopening TX.
    pub(super) fn check_retirement_data_idle(&self, context: &Context, epoch: Epoch) -> Result
    where
        T: DataTx,
    {
        let slot = self.commands.lock();
        let window = self.admit_event_drain(context, epoch, slot.as_ref().ok_or(ENODEV)?)?;
        self.tx.check_idle(window.ordinary())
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
        commands.ordinary = false;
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
        validate_gate: impl FnOnce() -> Result,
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
            .with_transport(|transport| policy.resume_awake(transport, owner))
            .map_err(PowerFailure::Kernel)?
            .map_err(PowerFailure::Protocol)?;
        if policy.state() == pm::State::Validating {
            // Keep the MAC registers accessible through physical readback
            // and filter reconstruction, even for a deep-sleep preference.
            validate_gate().map_err(PowerFailure::Kernel)?;
            // HIF ring retention does not qualify RFCR retention. Rebuild
            // the receive classes with the global drop bit cleared.
            filter.invalidate();
            commands
                .with_transport(|transport| filter.allow_other_beacons(transport))
                .map_err(PowerFailure::Kernel)?
                .map_err(PowerFailure::ReceiveFilter)?;
        }
        commands
            .with_transport(|transport| policy.finish_resume(transport, owner))
            .map_err(PowerFailure::Kernel)?
            .map_err(PowerFailure::Protocol)?;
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

    /// Join only the MCU stream and mailbox after the qualified scan
    /// marker. Scan output is restricted to that ordered stream.
    pub(super) fn drain_scan_events(&self, context: &Context, ticket: NativeTicket) -> Result<bool> {
        self.drain_event_prefixes(context, DrainOwner::Scan(ticket))
    }

    /// Join both physical receive streams and the original MCU mailbox
    /// after a genuine station-event producer exclusion proof.
    ///
    /// # Safety
    /// The original station operation remains exclusively retained.
    /// The platform proved that every old WCID/key event is already
    /// visible in its physical receive stream and none can arrive later.
    /// Firmware removal ACK, empty PLE queues, HIF idle, and completed
    /// host TX alone are not sufficient. No reuse until this join succeeds.
    pub(super) unsafe fn drain_station_events(
        &self,
        context: &Context,
        receipt: wireless_mt7925::station::Removed,
    ) -> Result<Option<StationEventsJoined>> {
        self.drain_event_prefixes(context, DrainOwner::Station(receipt))
            .map(|done| done.then_some(StationEventsJoined(receipt)))
    }

    /// Join the complete peer retirement in one finite snapshot of each
    /// stream, rather than separately draining every firmware group.
    ///
    /// # Safety
    /// All original peer/key and BSS/link/BMC producers are excluded and
    /// all old events are already visible. The exact association is
    /// exclusively retained until the join and release are complete.
    pub(super) unsafe fn drain_peer_events(
        &self,
        context: &Context,
        receipt: wireless_mt7925::station::RemovedPeer,
    ) -> Result<Option<PeerEventsJoined>> {
        self.drain_event_prefixes(context, DrainOwner::Peer(receipt))
            .map(|done| done.then_some(PeerEventsJoined(receipt)))
    }

    /// Consume both finite host RX prefixes and the command mailbox.
    /// A client whose peer WCID stays reserved can make progress without
    /// claiming that no future physical event will name that WCID.
    pub(super) fn drain_retired_prefixes(
        &self,
        context: &Context,
        receipt: wireless_mt7925::station::RemovedPeer,
    ) -> Result<bool> {
        self.drain_event_prefixes(context, DrainOwner::Peer(receipt))
    }

    fn admit_event_drain<'a>(
        &self,
        context: &'a Context,
        epoch: Epoch,
        commands: &Commands<EV>,
    ) -> Result<pm::EventWindow<'a>> {
        if !self.matches_mailbox(&context.mailbox) || self.mailbox.epoch() != epoch {
            return Err(EINVAL);
        }
        if self.mailbox.is_closed() {
            return Err(EPIPE);
        }
        let window = context.event_window(epoch).ok_or(EBUSY)?;
        if !window.admits(&commands.resources.session, commands.ordinary) {
            return Err(EIO);
        }
        Ok(window)
    }

    #[inline(never)]
    fn check_event_drain(&self, context: &Context, epoch: Epoch) -> Result {
        let slot = self.commands.lock();
        self.admit_event_drain(context, epoch, slot.as_ref().ok_or(ENODEV)?)?;
        Ok(())
    }

    #[inline(never)]
    fn drain_event_prefixes(&self, context: &Context, owner: DrainOwner) -> Result<bool> {
        // Reject non-running, mismatched or faulted transport before
        // capturing a prefix or publishing replacement RX descriptors.
        self.check_event_drain(context, owner.epoch())?;
        let mcu = self.drain_rx_prefix(&self.mcu, owner)?;
        let data = match owner {
            DrainOwner::Scan(_) => true,
            DrainOwner::Station(_) | DrainOwner::Peer(_) => {
                self.drain_rx_prefix(&self.data, owner)?
            }
        };
        // No RX lock nests with the command lock. The latter excludes
        // a record taken from the mailbox but not yet handled.
        let mut slot = self.commands.lock();
        let commands = slot.as_mut().ok_or(ENODEV)?;
        // This is the original idle event consumer, not command
        // publication. HIF-held processing requires the same idle session
        // and original live Context, with ordinary publication closed.
        self.admit_event_drain(context, owner.epoch(), commands)?;
        if !mcu || !data {
            commands.idle_events(self.budget.get())?;
            return Ok(false);
        }
        self.mailbox.begin_drain(owner)?;
        commands.idle_events(self.budget.get())?;
        if !self.mailbox.drained(owner)? {
            return Ok(false);
        }
        self.mailbox.finish_drain(owner)?;
        drop(slot);
        self.finish_rx_prefix(&self.mcu, owner)?;
        if !matches!(owner, DrainOwner::Scan(_)) {
            self.finish_rx_prefix(&self.data, owner)?;
        }
        // Do not mint a joined receipt if asynchronous recovery closed
        // the original transport during the final prefix retirement.
        self.check_event_drain(context, owner.epoch())?;
        Ok(true)
    }

    fn drain_rx_prefix(
        &self,
        state: &Mutex<Option<Receive<S>>>,
        owner: DrainOwner,
    ) -> Result<bool> {
        let mut state = state.lock();
        let receive = state.as_mut().ok_or(ENODEV)?;
        receive.queue.begin_drain(owner)?;
        if !receive.queue.drained(owner)? {
            self.receive_locked(receive)?;
        }
        receive.queue.drained(owner)
    }

    fn finish_rx_prefix(&self, state: &Mutex<Option<Receive<S>>>, owner: DrainOwner) -> Result {
        state
            .lock()
            .as_mut()
            .ok_or(ENODEV)?
            .queue
            .finish_drain(owner)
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
