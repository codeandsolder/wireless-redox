// SPDX-License-Identifier: GPL-2.0-only
//! Concrete per-device CE ring service for the Linux IRQ/refill workers.
//!
//! Allocate scratch and locks before transferring any initialized owners.
//! Only cursor and descriptor operations run under the per-pipe IRQ-save
//! lock. DMA mapping, unmapping, and protocol callbacks happen outside it.

use core::{
    num::NonZeroU16,
    sync::atomic::{AtomicBool, Ordering},
};
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::{
    ce_hw::{self, PIPE_COUNT},
    ce_irq::{self, Disposition, Schedule},
    ce_owner::{self, Buffer, CpuReceived, HtcSend, Identity, IoError, Received},
    ce_profile::{self, HOST},
    ce_refill,
    platform_lifecycle::{Admission, GroupDrained, Quiesced},
    ring_io,
    transport::{BootIdentity, Transport},
};

use super::{
    ce,
    irq::{self, IrqSave},
    platform_irq, refill, streaming,
};

const COMPLETION_BATCH: u32 = 32;
const POLL_THRESHOLD: u32 = 32;

type TxPacket = Buffer<streaming::Tx>;
type RxPacket = Buffer<streaming::Rx>;
type RxCompletion = Received<streaming::Rx>;
type RingError = IoError<ring_io::Error<Error>>;
type Scratch<T> = KVec<Option<T>>;

/// Notifications to the real protocol owner. Receive may parse Ready,
/// dispatch HTC or raw HTT, or request polling of a poll-only TX pipe.
/// Fault notification may originate in hard IRQ context; it must only
/// enqueue recovery, never synchronously join or acquire sleeping locks.
pub(crate) trait Handler: Send + Sync + 'static {
    fn receive(&self, packet: CpuReceived<streaming::CpuPacket>) -> Option<u8>;
    /// Actual original TX descriptors were reclaimed. Only queue a
    /// process consumer; no synchronous reentry into a HIF or pipe lock.
    fn tx_available(&self, identity: Identity);
    fn fault(&self, pipe: Option<Identity>, reason: Fault);
}

#[derive(Debug)]
pub(crate) enum Fault {
    Owner(ce_owner::Error),
    Ring(RingError),
    Synchronize(Error),
    Irq(ce_irq::Error),
    Retry(ce_refill::Error),
    Resource(Error),
    Setup(ce_hw::Error),
}

#[derive(Default)]
pub(crate) struct Owners {
    pub tx: Option<ce::Tx>,
    pub rx: Option<ce::Rx>,
}

impl Owners {
    fn matches(&self, identity: Identity, profile: ce_profile::HostPipe) -> bool {
        let tx = match &self.tx {
            Some(tx) => tx.identity() == identity && tx.entries() == profile.source_entries,
            None => profile.source_entries == 0,
        };
        let rx = match &self.rx {
            Some(rx) => rx.identity() == identity && rx.entries() == profile.destination_entries,
            None => profile.destination_entries == 0,
        };
        tx && rx
    }

    /// Close an unregistered pipe, or the exact live owner after admission closes.
    pub(super) fn stop(&mut self, identity: Identity) -> Result<(), ce_owner::Error> {
        if let Some(tx) = &mut self.tx {
            tx.stop(identity)?;
        }
        if let Some(rx) = &mut self.rx {
            rx.stop(identity)?;
        }
        Ok(())
    }
}

fn scratch<T>(entries: u32) -> Result<Scratch<T>> {
    let count = usize::try_from(entries).map_err(|_| EOVERFLOW)?;
    let mut buffer = KVec::with_capacity(count, GFP_KERNEL)?;
    for _ in 0..count {
        buffer.push(None, GFP_KERNEL)?;
    }
    Ok(buffer)
}

/// Boot-local counters from the actual service and completed owner batches.
/// No speculative status-descriptor reads. A busy scratch lease identifies
/// an in-progress batch not yet included in the retired counts.
#[derive(Clone, Copy, Default)]
struct ServiceCounters {
    passes: u64,
    tx_retired: u64,
    rx_retired: u64,
    rx_invalid: u64,
    rx_dispatched: u64,
    rx_sync_errors: u64,
    last_rx_length: Option<u16>,
}

struct State {
    owners: Owners,
    counters: ServiceCounters,
    tx_done: Option<Scratch<TxPacket>>,
    rx_done: Option<Scratch<RxCompletion>>,
    refill: Option<Scratch<RxPacket>>,
    draining: bool,
}

#[pin_data]
struct Pipe {
    identity: Identity,
    #[pin]
    state: Lock<State, IrqSave>,
}

impl Pipe {
    fn allocate(identity: Identity, profile: ce_profile::HostPipe) -> Result<Arc<Self>> {
        let tx_done = scratch(profile.source_entries.min(COMPLETION_BATCH))?;
        let rx_done = scratch(profile.destination_entries.min(COMPLETION_BATCH))?;
        let refill = scratch(
            profile
                .destination_entries
                .saturating_sub(2)
                .min(COMPLETION_BATCH),
        )?;
        Arc::pin_init(
            pin_init!(Self {
                identity,
                state <- Lock::new(State {
                    owners: Owners::default(),
                    counters: ServiceCounters::default(),
                    tx_done: Some(tx_done),
                    rx_done: Some(rx_done),
                    refill: Some(refill),
                    draining: false,
                }, kernel::c_str!("wireless-redox-ce-pipe"), kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }
}

struct Core<H: Handler> {
    boot: BootIdentity,
    device: streaming::DeviceRef,
    handler: H,
    pipes: KVec<Arc<Pipe>>,
    open: AtomicBool,
    admission: Arc<Admission>,
}

impl<H: Handler> Core<H> {
    fn validate(boot: BootIdentity, input: &[Owners; PIPE_COUNT]) -> Result {
        for (index, (owners, profile)) in input.iter().zip(HOST).enumerate() {
            let identity = Identity {
                boot,
                pipe: u8::try_from(index).map_err(|_| EINVAL)?,
            };
            if !owners.matches(identity, profile) {
                return Err(EINVAL);
            }
        }
        Ok(())
    }

    fn allocate(
        boot: BootIdentity,
        device: streaming::DeviceRef,
        handler: H,
        admission: Arc<Admission>,
    ) -> Result<Arc<Self>> {
        let mut pipes = KVec::with_capacity(PIPE_COUNT, GFP_KERNEL)?;
        for (index, profile) in HOST.into_iter().enumerate() {
            let identity = Identity {
                boot,
                pipe: u8::try_from(index).map_err(|_| EINVAL)?,
            };
            pipes.push(Pipe::allocate(identity, profile)?, GFP_KERNEL)?;
        }
        Ok(Arc::new(
            Self {
                boot,
                device,
                handler,
                pipes,
                open: AtomicBool::new(false),
                admission,
            },
            GFP_KERNEL,
        )?)
    }

    // Only the exclusive HIF constructor calls this after all fallible
    // worker and IRQ registration operations have completed.
    fn install(&self, input: &mut [Owners; PIPE_COUNT]) {
        for (pipe, owners) in self.pipes.iter().zip(input) {
            pipe.state.lock().owners = core::mem::take(owners);
        }
    }

    fn fault(&self, pipe: Option<Identity>, reason: Fault) {
        // Close new DMA admission immediately, even from a hard handler.
        // The group recovery owner subsequently joins callbacks and fences DMA.
        if self.open.swap(false, Ordering::AcqRel) && !self.admission.crashed() {
            self.handler.fault(pipe, reason);
        }
    }

    fn pipe(&self, identity: Identity) -> Result<&Pipe, ce_owner::Error> {
        if identity.boot != self.boot {
            return Err(ce_owner::Error::WrongPipe);
        }
        self.pipes
            .get(usize::from(identity.pipe))
            .map(|pipe| &**pipe)
            .ok_or(ce_owner::Error::WrongPipe)
    }

    fn active(&self) -> bool {
        // Ordinary group closure still permits typed terminal HIF commands.
        self.open.load(Ordering::Acquire) && !self.admission.crashed()
    }

    fn tx(&self, pipe: &Pipe) -> Result<Disposition, Fault> {
        let (mut batch, progress, outstanding) = {
            let mut state = pipe.state.lock();
            state.counters.passes = state.counters.passes.saturating_add(1);
            if !self.active() || HOST[usize::from(pipe.identity.pipe)].source_entries == 0 {
                return Ok(Disposition::Rearm);
            }
            let Some(mut batch) = state.tx_done.take() else {
                return Ok(Disposition::Continue(Schedule::Immediate));
            };
            let progress = match state.owners.tx.as_mut() {
                Some(tx) => tx
                    .reap(pipe.identity, batch.as_mut_slice())
                    .map_err(|failure| Fault::Owner(failure.reason)),
                None => Err(Fault::Owner(ce_owner::Error::MissingOwner)),
            };
            let outstanding = state.owners.tx.as_ref().map_or(0, ce::Tx::in_flight);
            (batch, progress, outstanding)
        };
        // Earlier completions are valid even if a later pointer/slot failed.
        let mut retired = 0u64;
        for packet in batch.iter_mut().filter_map(Option::take) {
            drop(packet.into_owner());
            retired += 1;
        }
        {
            let mut state = pipe.state.lock();
            state.counters.tx_retired = state.counters.tx_retired.saturating_add(retired);
            state.tx_done = Some(batch);
        }
        let progress = progress?;
        if progress.completed != 0 && self.active() {
            self.handler.tx_available(pipe.identity);
        }
        let disposition = Disposition::from(progress);
        if disposition == Disposition::Rearm
            && outstanding != 0
            && HOST[usize::from(pipe.identity.pipe)].flags & ce_profile::DISABLE_INTERRUPT != 0
        {
            return Ok(Disposition::Continue(Schedule::Delayed));
        }
        Ok(disposition)
    }

    fn rx(&self, pipe: &Pipe, mut request_poll: impl FnMut(u8)) -> Result<Disposition, Fault> {
        let (mut batch, progress) = {
            let mut state = pipe.state.lock();
            if !self.active() || HOST[usize::from(pipe.identity.pipe)].destination_entries == 0 {
                return Ok(Disposition::Rearm);
            }
            let Some(mut batch) = state.rx_done.take() else {
                return Ok(Disposition::Continue(Schedule::Immediate));
            };
            let progress = match state.owners.rx.as_mut() {
                Some(rx) => rx
                    .reap(pipe.identity, batch.as_mut_slice())
                    .map_err(|failure| Fault::Ring(failure.reason)),
                None => Err(Fault::Owner(ce_owner::Error::MissingOwner)),
            };
            (batch, progress)
        };
        let mut sync_error = None;
        let mut counts = ServiceCounters::default();
        for packet in batch.iter_mut().filter_map(Option::take) {
            counts.rx_retired += 1;
            counts.last_rx_length = Some(packet.status().length());
            counts.rx_invalid += u64::from(packet.valid_length().is_none());
            match packet.sync(streaming::Rx::complete) {
                Ok(cpu) => {
                    if self.active() {
                        counts.rx_dispatched += 1;
                        if let Some(tx_pipe) = self.handler.receive(cpu) {
                            request_poll(tx_pipe);
                        }
                    }
                }
                Err(failure) => {
                    // The ring already proved terminal completion. Retire
                    // the original map even when the CPU handoff fails.
                    drop(failure.received.into_buffer().into_owner());
                    counts.rx_sync_errors += 1;
                    sync_error = Some(failure.reason);
                }
            }
        }
        {
            let mut state = pipe.state.lock();
            let counters = &mut state.counters;
            counters.rx_retired = counters.rx_retired.saturating_add(counts.rx_retired);
            counters.rx_invalid = counters.rx_invalid.saturating_add(counts.rx_invalid);
            counters.rx_dispatched = counters.rx_dispatched.saturating_add(counts.rx_dispatched);
            counters.rx_sync_errors = counters
                .rx_sync_errors
                .saturating_add(counts.rx_sync_errors);
            if counts.last_rx_length.is_some() {
                counters.last_rx_length = counts.last_rx_length;
            }
            state.rx_done = Some(batch);
        }
        if let Some(error) = sync_error {
            return Err(Fault::Synchronize(error));
        }
        progress.map(Disposition::from)
    }

    /// The caller serializes its transport owner before entering the pipe
    /// lock. RX protocol callbacks never run while a pipe lock is held.
    /// Input mappings and reservations remain with the caller on failure.
    fn submit(
        &self,
        identity: Identity,
        transport: &mut Transport,
        packets: &mut [Option<HtcSend<streaming::Tx>>],
        peers: Option<&mut wireless_ath12k::peer::Registry<'_>>,
    ) -> Result<(u32, Option<Schedule>), RingError> {
        self.submit_inner(identity, |tx| {
            tx.submit_htc(identity, transport, packets, peers)
        })
    }

    fn submit_inner(
        &self,
        identity: Identity,
        submit: impl FnOnce(&mut ce::Tx) -> Result<u32, RingError>,
    ) -> Result<(u32, Option<Schedule>), RingError> {
        let pipe = self.pipe(identity)?;
        let mut state = pipe.state.lock();
        if !self.active() {
            return Err(ce_owner::Error::Inactive.into());
        }
        let tx = state.owners.tx.as_mut().ok_or(ce_owner::Error::WrongPipe)?;
        let count = submit(tx)?;
        let poll = if count != 0
            && HOST[usize::from(identity.pipe)].flags & ce_profile::DISABLE_INTERRUPT != 0
        {
            Some(if tx.in_flight() > POLL_THRESHOLD {
                Schedule::Immediate
            } else {
                Schedule::Delayed
            })
        } else {
            None
        };
        Ok((count, poll))
    }

    fn refill(&self, identity: Identity, report: impl FnOnce(u32)) -> Result<(), Fault> {
        let pipe = self.pipe(identity).map_err(Fault::Owner)?;
        let (mut batch, needed) = {
            let mut state = pipe.state.lock();
            if !self.active() {
                report(0);
                return Ok(());
            }
            let rx = state
                .owners
                .rx
                .as_ref()
                .ok_or(Fault::Owner(ce_owner::Error::WrongPipe))?;
            let needed = rx.needed();
            if needed == 0 {
                report(0);
                return Ok(());
            }
            let Some(batch) = state.refill.take() else {
                report(needed);
                return Ok(());
            };
            (batch, needed)
        };
        // A startup deficit can span the whole ring. Bound each critical
        // section to one scratch batch, with allocation and unmap outside it,
        // and cap the entire pass by the original deficit snapshot.
        let result = self.fill_snapshot(pipe, &mut batch, needed);
        let mut state = pipe.state.lock();
        state.refill = Some(batch);
        let remaining = if self.active() && result.is_ok() {
            state.owners.rx.as_ref().map_or(0, ce::Rx::needed)
        } else {
            0
        };
        // Restore scratch and report actual debt under the same pipe lock.
        // Another refill may have observed the scratch lease while we worked.
        report(remaining);
        result
    }

    fn fill_snapshot(
        &self,
        pipe: &Pipe,
        batch: &mut Scratch<RxPacket>,
        mut budget: u32,
    ) -> Result<(), Fault> {
        let bytes = u16::try_from(HOST[usize::from(pipe.identity.pipe)].max_bytes)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(Fault::Resource(EINVAL))?;
        let mut remaining = budget;
        while budget != 0 && remaining != 0 && self.active() {
            let count = budget.min(remaining).min(COMPLETION_BATCH);
            let mut allocation_error = None;
            for slot in batch.iter_mut().take(count as usize) {
                match streaming::Rx::prepare(self.device.clone(), bytes) {
                    Ok(packet) => *slot = Some(packet),
                    Err(error) => {
                        allocation_error = Some(error);
                        break;
                    }
                }
            }
            let progress = {
                let mut state = pipe.state.lock();
                if self.active() {
                    match state.owners.rx.as_mut() {
                        Some(rx) => rx
                            .refill(pipe.identity, batch.as_mut_slice())
                            .map_err(|failure| Fault::Ring(failure.reason)),
                        None => Err(Fault::Owner(ce_owner::Error::MissingOwner)),
                    }
                } else {
                    Ok(ce_owner::Refilled {
                        posted: 0,
                        needed: 0,
                    })
                }
            };
            // Unpublished remainder maps can be dropped outside the lock,
            // including on a partially successful descriptor write.
            for packet in batch.iter_mut().filter_map(Option::take) {
                drop(packet.into_owner());
            }
            let progress = progress?;
            if let Some(error) = allocation_error {
                if error == EINVAL || error == EOVERFLOW {
                    return Err(Fault::Resource(error));
                }
                // Retry actual allocation/mapping debt after 50 jiffies.
                break;
            }
            if progress.posted == 0 {
                break;
            }
            budget = budget.saturating_sub(progress.posted);
            remaining = progress.needed;
        }
        Ok(())
    }

    /// Initial RX posting or a refill after a receive completion. Update
    /// the device's single delayed retry with the real remaining debt.
    pub(crate) fn replenish(
        &self,
        identity: Identity,
        reporter: &refill::Reporter<RefillService<H>>,
    ) -> Result<(), Fault> {
        let mut retry_error = None;
        let result = self.refill(identity, |needed| {
            if let Err(error) = reporter.update(identity, needed)
                && error != ce_refill::Error::State
            {
                retry_error = Some(error);
            }
        });
        result?;
        if let Some(error) = retry_error {
            return Err(Fault::Retry(error));
        }
        Ok(())
    }

    /// Close all admission, then serialize against any in-flight ring
    /// operations. The IRQ/refill owners still have to mask and join.
    pub(crate) fn close(&self) -> Result<(), ce_owner::Error> {
        self.open.store(false, Ordering::Release);
        for pipe in &self.pipes {
            let mut state = pipe.state.lock();
            state.owners.stop(pipe.identity)?;
        }
        Ok(())
    }

    /// Detach one pipe after callbacks are joined and group DMA is fenced.
    /// Retain all coherent allocations in output for the later group
    /// resource-release phase, including on partial retirement failure.
    pub(crate) fn drain(
        &self,
        identity: Identity,
        proof: &Quiesced,
        output: &mut Retired,
    ) -> Result<(), ce_owner::Error> {
        if self.open.load(Ordering::Acquire) || !proof.contains(self.boot) {
            return Err(ce_owner::Error::Inactive);
        }
        if output.identity != identity {
            return Err(ce_owner::Error::WrongPipe);
        }
        let pipe = self.pipe(identity)?;
        let mut owners = {
            let mut state = pipe.state.lock();
            if state.draining
                || state.tx_done.is_none()
                || state.rx_done.is_none()
                || state.refill.is_none()
            {
                return Err(ce_owner::Error::RingBusy);
            }
            state.draining = true;
            core::mem::take(&mut state.owners)
        };
        let result = output.drain(&mut owners, proof);
        let mut state = pipe.state.lock();
        state.owners = owners;
        state.draining = false;
        result
    }
}

/// Exact retired coherent resources; nothing is freed during drain.
pub(crate) struct Retired {
    identity: Identity,
    source: Option<ce::Armed>,
    destination: Option<ce::Armed>,
    status: Option<ce::Armed>,
}

impl Retired {
    pub(crate) const fn new(identity: Identity) -> Self {
        Self {
            identity,
            source: None,
            destination: None,
            status: None,
        }
    }

    pub(super) fn drain(
        &mut self,
        owners: &mut Owners,
        proof: &Quiesced,
    ) -> Result<(), ce_owner::Error> {
        if let Some(tx) = &mut owners.tx {
            if self.source.is_some() {
                return Err(ce_owner::Error::Occupied);
            }
            for index in 0..tx.entries() {
                drop(tx.drain_quiesced(proof, index as usize)?);
            }
            let tx = owners.tx.take().ok_or(ce_owner::Error::MissingOwner)?;
            match tx.retire(proof) {
                Ok((backend, _slots)) => {
                    let (memory, _pointer) = backend.into_parts();
                    self.source = Some(memory.into_storage());
                }
                Err(failure) => {
                    owners.tx = Some(failure.owner);
                    return Err(failure.reason);
                }
            }
        }
        if let Some(rx) = &mut owners.rx {
            if self.destination.is_some() || self.status.is_some() {
                return Err(ce_owner::Error::Occupied);
            }
            for index in 0..rx.entries() {
                drop(rx.drain_quiesced(proof, index as usize)?);
            }
            let rx = owners.rx.take().ok_or(ce_owner::Error::MissingOwner)?;
            match rx.retire(proof) {
                Ok((destination, status, _slots)) => {
                    let (memory, _pointer) = destination.into_parts();
                    self.destination = Some(memory.into_storage());
                    let (memory, _pointer) = status.into_parts();
                    self.status = Some(memory.into_storage());
                }
                Err(failure) => {
                    owners.rx = Some(failure.owner);
                    return Err(failure.reason);
                }
            }
        }
        Ok(())
    }

    /// Release only in the group resource-release phase. A rejected
    /// allocation remains in its slot for retry.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.identity.boot) {
            return Err(EINVAL);
        }
        for slot in [&mut self.source, &mut self.destination, &mut self.status] {
            if let Some(storage) = slot.take()
                && let Err(storage) = storage.release(proof)
            {
                *slot = Some(storage);
                return Err(EINVAL);
            }
        }
        Ok(())
    }
}

struct RefillService<H: Handler>(Arc<Core<H>>);

impl<H: Handler> RefillService<H> {
    pub(crate) fn new(core: Arc<Core<H>>) -> Self {
        Self(core)
    }
}

impl<H: Handler> refill::Service for RefillService<H> {
    fn refill(&self, identity: Identity, report: impl FnOnce(u32)) {
        if let Err(error) = self.0.refill(identity, report) {
            self.0.fault(Some(identity), error);
        }
    }

    fn fault(&self, reason: ce_refill::Error) {
        self.0.fault(None, Fault::Retry(reason));
    }
}

struct InterruptService<H: Handler> {
    core: Arc<Core<H>>,
    reporter: refill::Reporter<RefillService<H>>,
}

impl<H: Handler> InterruptService<H> {
    pub(crate) fn new(core: Arc<Core<H>>, reporter: refill::Reporter<RefillService<H>>) -> Self {
        Self { core, reporter }
    }

    fn pass(&self, identity: Identity, request_poll: impl FnMut(u8)) -> Result<Disposition, Fault> {
        if !self.core.active() {
            return Ok(Disposition::Fault);
        }
        let pipe = self.core.pipe(identity).map_err(Fault::Owner)?;
        let tx = self.core.tx(pipe)?;
        let rx = self.core.rx(pipe, request_poll)?;
        if HOST[usize::from(identity.pipe)].destination_entries != 0 {
            self.core.replenish(identity, &self.reporter)?;
        }
        if !self.core.active() {
            return Ok(Disposition::Fault);
        }
        Ok(match (tx, rx) {
            (Disposition::Fault, _) | (_, Disposition::Fault) => Disposition::Fault,
            (Disposition::Continue(Schedule::Immediate), _)
            | (_, Disposition::Continue(Schedule::Immediate)) => {
                Disposition::Continue(Schedule::Immediate)
            }
            (Disposition::Continue(Schedule::Delayed), _)
            | (_, Disposition::Continue(Schedule::Delayed)) => {
                Disposition::Continue(Schedule::Delayed)
            }
            _ => Disposition::Rearm,
        })
    }
}

impl<H: Handler> irq::Service for InterruptService<H> {
    fn service(&self, identity: Identity, request_poll: impl FnMut(u8)) -> Disposition {
        match self.pass(identity, request_poll) {
            Ok(disposition) => disposition,
            Err(error) => {
                self.core.fault(Some(identity), error);
                Disposition::Fault
            }
        }
    }

    fn fault(&self, identity: Identity, reason: Option<ce_irq::Error>) {
        // A Fault disposition already reported the concrete ring error.
        if let Some(reason) = reason {
            self.core.fault(Some(identity), Fault::Irq(reason));
        }
    }
}

/// Whole-device HIF ownership. Registration is transactional with respect
/// to the initialized DMA owners. The platform retains this value through
/// partial startup failure and through the complete group shutdown.
pub(crate) struct Hif<H: Handler> {
    boot: BootIdentity,
    core: Arc<Core<H>>,
    irqs: irq::Irqs<InterruptService<H>>,
    refill: refill::Refill<RefillService<H>>,
    phase: Phase,
    closed: Option<ce_irq::Closed>,
    joined: bool,
    drained: bool,
    retired: KVec<Retired>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Initial,
    Started,
    Closed,
}

impl<H: Handler> Hif<H> {
    /// Allocate all software storage and register every line masked before
    /// transferring initialized ring owners. On failure input is unchanged.
    ///
    /// # Safety
    /// The caller retains the exact DMA-capable device configuration, the
    /// assigned exclusive IRQ inventory and MMIO resources for the full
    /// boot epoch. Drop/join occur in process context, never in callbacks.
    pub(crate) unsafe fn register(
        interrupts: &platform_irq::Armed,
        mapping: &ce::Mapping,
        handler: H,
        admission: Arc<Admission>,
        input: &mut [Owners; PIPE_COUNT],
    ) -> Result<Self> {
        let boot = interrupts.boot();
        let device = interrupts.device().clone();
        let lines = interrupts.routing().ce();
        Core::<H>::validate(boot, input)?;
        let mut retired = KVec::with_capacity(PIPE_COUNT, GFP_KERNEL)?;
        for index in 0..PIPE_COUNT {
            let pipe = u8::try_from(index).map_err(|_| EINVAL)?;
            retired.push(Retired::new(Identity { boot, pipe }), GFP_KERNEL)?;
        }
        let core = Core::allocate(boot, device, handler, admission.clone())?;
        let refill = refill::Refill::new(boot, RefillService::new(core.clone()))?;
        let service = InterruptService::new(core.clone(), refill.reporter());
        if admission.crashed() {
            return Err(ENODEV);
        }
        let direct = ce::DirectHostInterrupts::acquire(mapping, boot, interrupts.chip())?;
        // SAFETY: the HIF registration contract retains the assigned
        // physical IRQs and device through all callback retirement.
        let irqs = unsafe { irq::Irqs::register(boot, lines, direct, admission, service) }?;
        core.install(input);
        Ok(Self {
            boot,
            core,
            irqs,
            refill,
            phase: Phase::Initial,
            closed: None,
            joined: false,
            drained: false,
            retired,
        })
    }

    /// Start the actual CE IRQ path and initial RX posting. Allocation
    /// pressure is handled by the single reference-interval retry. Fatal
    /// setup failures close admission while retaining every hardware owner.
    pub(crate) fn start(&mut self, device: &mut ce_hw::Device<'_>) -> Result<ce_hw::Ready, Fault> {
        if self.phase != Phase::Initial || self.core.admission.crashed() {
            return Err(Fault::Owner(ce_owner::Error::Inactive));
        }
        device.validate_handoff(self.boot).map_err(Fault::Setup)?;
        self.phase = Phase::Started;
        self.core.open.store(true, Ordering::Release);
        match self.start_live(device) {
            Ok(ready) => Ok(ready),
            Err(error) => {
                let _ = self.close_admission();
                let _ = self.mask_interrupts();
                Err(error)
            }
        }
    }

    fn start_live(&self, device: &mut ce_hw::Device<'_>) -> Result<ce_hw::Ready, Fault> {
        self.irqs.start().map_err(Fault::Resource)?;
        let reporter = self.refill.reporter();
        for (index, profile) in HOST.iter().enumerate() {
            if profile.destination_entries != 0 {
                let pipe = u8::try_from(index).map_err(|_| Fault::Resource(EINVAL))?;
                self.core.replenish(
                    Identity {
                        boot: self.boot,
                        pipe,
                    },
                    &reporter,
                )?;
            }
        }
        if !self.core.active() {
            return Err(Fault::Owner(ce_owner::Error::Inactive));
        }
        device.confirm_hif_started().map_err(Fault::Setup)
    }

    /// Publish under the caller's serialized transport owner. For CE4,
    /// schedule a bounded poll even at low traffic; high occupancy and
    /// incoming HTC events request immediate service.
    pub(crate) fn submit(
        &self,
        identity: Identity,
        transport: &mut Transport,
        packets: &mut [Option<HtcSend<streaming::Tx>>],
        peers: Option<&mut wireless_ath12k::peer::Registry<'_>>,
    ) -> Result<u32, RingError> {
        let result = self.core.submit(identity, transport, packets, peers)?;
        Ok(self.schedule_submission(identity, result))
    }

    /// Publish the HTC command and original independent MPDU at one doorbell.
    pub(crate) fn submit_management<
        M,
        S: AsRef<[wireless_ath12k::mgmt_tx::Slot<M>]> + AsMut<[wireless_ath12k::mgmt_tx::Slot<M>]>,
    >(
        &self,
        identity: Identity,
        transport: &mut Transport,
        packet: &mut Option<HtcSend<streaming::Tx>>,
        table: &mut wireless_ath12k::mgmt_tx::Table<M, S>,
    ) -> Result<u32, RingError> {
        let result = self.core.submit_inner(identity, |tx| {
            tx.submit_management(identity, transport, packet, None, table)
        })?;
        Ok(self.schedule_submission(identity, result))
    }

    /// Publish an original AP mapping command under the caller's serialized
    /// AP authority and transport, using the same concrete CE pipe owner.
    pub(crate) fn submit_broadcast_ttlm(
        &self,
        identity: Identity,
        transport: &mut Transport,
        packet: &mut Option<ce_owner::BroadcastSend<streaming::Tx>>,
        slot: &mut wireless_ath12k::broadcast_ttlm::Slot,
        authority: &mut wireless_mac80211::tid_link::Authority,
        evidence: wireless_ath12k::broadcast_ttlm::PublicationEvidence<'_, '_>,
    ) -> Result<u32, RingError> {
        let result = self.core.submit_inner(identity, |tx| {
            tx.submit_broadcast_ttlm(identity, transport, packet, slot, authority, evidence)
        })?;
        Ok(self.schedule_submission(identity, result))
    }

    /// Publish a qualified manual trigger using the original CE pipe and
    /// clock source. The transport revalidates the fresh scheduler request.
    pub(crate) fn submit_ul_ofdma(
        &self,
        identity: Identity,
        transport: &mut Transport,
        packet: &mut Option<HtcSend<streaming::Tx>>,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
        request: wireless_ath12k::ul_ofdma::Request<'_>,
        clock: &mut dyn FnMut() -> wireless_mac80211::telemetry::Stamp,
    ) -> Result<u32, RingError> {
        let result = self.core.submit_inner(identity, |tx| {
            tx.submit_ul_ofdma(identity, transport, packet, peers, request, clock)
        })?;
        Ok(self.schedule_submission(identity, result))
    }

    fn schedule_submission(
        &self,
        identity: Identity,
        (published, schedule): (u32, Option<Schedule>),
    ) -> u32 {
        if let Some(schedule) = schedule
            && let Err(reason) = self.irqs.poll_reporter().request(identity, schedule)
        {
            // Publication is already committed. Do not return an error
            // that would let the caller retry or refund the sent packet.
            self.core.fault(Some(identity), Fault::Irq(reason));
        }
        published
    }

    /// Close all new ring/packet admission before masking physical IRQs.
    pub(crate) fn close_admission(&mut self) -> Result<(), ce_owner::Error> {
        self.phase = Phase::Closed;
        let result = self.core.close();
        self.refill.close();
        result
    }

    pub(crate) fn mask_interrupts(&mut self) -> Result {
        if self.phase != Phase::Closed {
            return Err(EINVAL);
        }
        self.closed = Some(self.irqs.close());
        Ok(())
    }

    /// Join the exact registered callbacks and delayed work. The platform
    /// separately joins external ingress, NAPI, QRTR and firmware callbacks.
    pub(crate) fn join(&mut self) -> Result {
        let closed = self.closed.as_ref().ok_or(EINVAL)?;
        let irq_result = self.irqs.join(closed);
        let refill_result = self.refill.join();
        irq_result?;
        refill_result?;
        self.joined = true;
        Ok(())
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Request the reference Ready-timeout poll through the live IRQ gate.
    pub(super) fn poll_ready(&self) -> Result {
        if !self.core.active() {
            return Err(ENODEV);
        }
        self.irqs.poll_all()
    }

    /// Read only the original live rings, with their software ownership
    /// serialized against doorbells and reaping. Each pipe is sampled
    /// independently; hardware can progress during these sequential reads.
    /// This is deliberately not a DMA fence or a retry.
    pub(super) fn trace_startup_timeout(&self, mapping: &ce::Mapping, table: &ce::ReadPointers) {
        for pipe in &self.core.pipes {
            self.trace_pipe(pipe, mapping, table);
        }
    }

    #[inline(never)]
    fn trace_pipe(&self, pipe: &Pipe, mapping: &ce::Mapping, table: &ce::ReadPointers) {
        use ce_hw::Kind;
        let (counters, tx, rx, tx_busy, rx_busy, samples) = {
            let state = pipe.state.lock();
            if self.core.admission.crashed() {
                return;
            }
            let tx = state.owners.tx.as_ref().map(ce::Tx::in_flight);
            let rx = state.owners.rx.as_ref().map(ce::Rx::needed);
            if tx.is_none() && rx.is_none() {
                return;
            }
            let sample = |kind| mapping.observe_ce_ring(pipe.identity, kind, table);
            let samples = [
                tx.map(|_| sample(Kind::Source)),
                rx.map(|_| sample(Kind::Destination)),
                rx.map(|_| sample(Kind::Status)),
            ];
            (
                state.counters,
                tx,
                rx,
                state.tx_done.is_none(),
                state.rx_done.is_none(),
                samples,
            )
        };
        // Format outside the raw pipe lock. Counts refer to batches whose
        // scratch lease has returned; a busy lease can explain lag.
        pr_info!(
            "Wave7 CE timeout {:?}: passes={} tx_retired={} rx_retired={} rx_invalid={} rx_dispatched={} rx_sync_errors={} last_rx_length={:?} tx_in_flight={:?} rx_needed={:?} tx_busy={} rx_busy={}\n",
            pipe.identity,
            counters.passes,
            counters.tx_retired,
            counters.rx_retired,
            counters.rx_invalid,
            counters.rx_dispatched,
            counters.rx_sync_errors,
            counters.last_rx_length,
            tx,
            rx,
            tx_busy,
            rx_busy,
        );
        for (kind, sample) in [Kind::Source, Kind::Destination, Kind::Status]
            .into_iter()
            .zip(samples)
        {
            match sample {
                Some(Ok((ring, coherent))) => pr_info!(
                    "Wave7 CE timeout {:?} {:?}: base_msb={:#x} misc={:#x} hp={:#x} tp={:#x} coherent_remote={:#x}\n",
                    pipe.identity,
                    kind,
                    ring.base_msb,
                    ring.misc,
                    ring.head,
                    ring.tail,
                    coherent,
                ),
                Some(Err(error)) => pr_info!(
                    "Wave7 CE timeout {:?} {:?}: unavailable {:?}\n",
                    pipe.identity,
                    kind,
                    error
                ),
                None => {}
            }
        }
    }

    /// Retire every pipe into the HIF's own fixed resource inventory.
    /// No new allocation and no release of coherent memory occurs here.
    pub(crate) fn drain(&mut self, proof: &Quiesced) -> Result<(), ce_owner::Error> {
        if !self.joined {
            return Err(ce_owner::Error::RingBusy);
        }
        if !proof.contains(self.boot) {
            return Err(ce_owner::Error::Inactive);
        }
        for output in self.retired.iter_mut() {
            self.core.drain(output.identity, proof, output)?;
        }
        self.drained = true;
        Ok(())
    }

    /// Coherent resources remain with the HIF until group-wide release.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !self.drained || !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        for output in self.retired.iter_mut() {
            output.release(proof)?;
        }
        Ok(())
    }
}

impl<H: Handler> Drop for Hif<H> {
    fn drop(&mut self) {
        let _ = self.close_admission();
        let _ = self.mask_interrupts();
        let _ = self.join();
        // Armed resources and posted DMA mappings intentionally cannot
        // implicitly free before the group's explicit fenced drain.
    }
}
