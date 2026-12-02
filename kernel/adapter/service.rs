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
    ce_hw::PIPE_COUNT,
    ce_irq::{self, Disposition, Schedule},
    ce_owner::{self, Buffer, CpuReceived, HtcSend, Identity, IoError, Received},
    ce_profile::{self, HOST},
    ce_refill,
    platform_lifecycle::Quiesced,
    ring_io,
    transport::{BootIdentity, Transport},
};

use super::{
    ce,
    irq::{self, IrqSave},
    refill, streaming,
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
pub trait Handler: Send + Sync + 'static {
    fn receive(&self, packet: CpuReceived<streaming::CpuPacket>) -> Option<u8>;
    fn fault(&self, pipe: Option<Identity>, reason: Fault);
}

#[derive(Debug)]
pub enum Fault {
    Owner(ce_owner::Error),
    Ring(RingError),
    Synchronize(Error),
    Irq(ce_irq::Error),
    Retry(ce_refill::Error),
    Resource(Error),
}

#[derive(Default)]
pub struct Owners {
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
}

fn scratch<T>(entries: u32) -> Result<Scratch<T>> {
    let count = usize::try_from(entries).map_err(|_| EOVERFLOW)?;
    let mut buffer = KVec::with_capacity(count, GFP_KERNEL)?;
    for _ in 0..count {
        buffer.push(None, GFP_KERNEL)?;
    }
    Ok(buffer)
}

struct State {
    owners: Owners,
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
        let refill = scratch(profile.destination_entries.saturating_sub(2))?;
        Arc::pin_init(
            pin_init!(Self {
                identity,
                state <- Lock::new(State {
                    owners: Owners::default(),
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

pub struct Core<H: Handler> {
    boot: BootIdentity,
    device: streaming::DeviceRef,
    handler: H,
    pipes: KVec<Arc<Pipe>>,
    open: AtomicBool,
}

impl<H: Handler> Core<H> {
    /// Transfer all initialized owners only after preallocating service
    /// storage for the exact configured Wave 7 pipe inventory.
    pub fn new(
        boot: BootIdentity,
        device: streaming::DeviceRef,
        handler: H,
        input: &mut [Owners; PIPE_COUNT],
    ) -> Result<Arc<Self>> {
        for (index, (owners, profile)) in input.iter().zip(HOST).enumerate() {
            let identity = Identity {
                boot,
                pipe: u8::try_from(index).map_err(|_| EINVAL)?,
            };
            if !owners.matches(identity, profile) {
                return Err(EINVAL);
            }
        }
        let mut pipes = KVec::with_capacity(PIPE_COUNT, GFP_KERNEL)?;
        for (index, profile) in HOST.into_iter().enumerate() {
            let identity = Identity {
                boot,
                pipe: u8::try_from(index).map_err(|_| EINVAL)?,
            };
            pipes.push(Pipe::allocate(identity, profile)?, GFP_KERNEL)?;
        }
        let core = Arc::new(
            Self {
                boot,
                device,
                handler,
                pipes,
                open: AtomicBool::new(true),
            },
            GFP_KERNEL,
        )?;
        for (pipe, owners) in core.pipes.iter().zip(input) {
            pipe.state.lock().owners = core::mem::take(owners);
        }
        Ok(core)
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
        self.open.load(Ordering::Acquire)
    }

    fn tx(&self, pipe: &Pipe) -> Result<Disposition, Fault> {
        let (mut batch, progress) = {
            let mut state = pipe.state.lock();
            if !self.active() || state.owners.tx.is_none() {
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
            (batch, progress)
        };
        // Earlier completions are valid even if a later pointer/slot failed.
        for packet in batch.iter_mut().filter_map(Option::take) {
            drop(packet.into_owner());
        }
        pipe.state.lock().tx_done = Some(batch);
        progress.map(Disposition::from)
    }

    fn rx(&self, pipe: &Pipe, mut request_poll: impl FnMut(u8)) -> Result<Disposition, Fault> {
        let (mut batch, progress) = {
            let mut state = pipe.state.lock();
            if !self.active() || state.owners.rx.is_none() {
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
        for packet in batch.iter_mut().filter_map(Option::take) {
            match packet.sync(streaming::Rx::complete) {
                Ok(cpu) => {
                    if self.active() {
                        if let Some(tx_pipe) = self.handler.receive(cpu) {
                            request_poll(tx_pipe);
                        }
                    }
                }
                Err(failure) => {
                    // The ring already proved terminal completion. Retire
                    // the original map even when the CPU handoff fails.
                    drop(failure.received.into_buffer().into_owner());
                    sync_error = Some(failure.reason);
                }
            }
        }
        pipe.state.lock().rx_done = Some(batch);
        if let Some(error) = sync_error {
            return Err(Fault::Synchronize(error));
        }
        progress.map(Disposition::from)
    }

    /// The caller serializes its transport owner before entering the pipe
    /// lock. RX protocol callbacks never run while a pipe lock is held.
    /// Input mappings and reservations remain with the caller on failure.
    pub fn submit(
        &self,
        identity: Identity,
        transport: &mut Transport,
        packets: &mut [Option<HtcSend<streaming::Tx>>],
    ) -> Result<(u32, bool), RingError> {
        let pipe = self.pipe(identity)?;
        let mut state = pipe.state.lock();
        if !self.active() {
            return Err(ce_owner::Error::Inactive.into());
        }
        let tx = state.owners.tx.as_mut().ok_or(ce_owner::Error::WrongPipe)?;
        let count = tx.submit_htc(identity, transport, packets)?;
        let poll = HOST[usize::from(identity.pipe)].flags & ce_profile::DISABLE_INTERRUPT != 0
            && tx.in_flight() > POLL_THRESHOLD;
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
        // Preallocated metadata covers the complete receive target. The
        // only allocations here are actual skbs and their streaming maps.
        let bytes = u16::try_from(HOST[usize::from(identity.pipe)].max_bytes)
            .ok()
            .and_then(NonZeroU16::new);
        let mut allocation_error = None;
        if let Some(bytes) = bytes {
            for slot in batch.iter_mut().take(needed as usize) {
                match streaming::Rx::prepare(self.device.clone(), bytes) {
                    Ok(packet) => *slot = Some(packet),
                    Err(error) => {
                        allocation_error = Some(error);
                        break;
                    }
                }
            }
        } else {
            allocation_error = Some(EINVAL);
        }
        let result = {
            let mut state = pipe.state.lock();
            if self.active() {
                match state.owners.rx.as_mut() {
                    Some(rx) => {
                        let result = rx.refill(identity, batch.as_mut_slice());
                        // Debt and retry admission are serialized with RX progress.
                        report(rx.needed());
                        result
                            .map(|_| ())
                            .map_err(|failure| Fault::Ring(failure.reason))
                    }
                    None => Err(Fault::Owner(ce_owner::Error::MissingOwner)),
                }
            } else {
                report(0);
                Ok(())
            }
        };
        // Unpublished remainder maps can be dropped outside the ring lock.
        for packet in batch.iter_mut().filter_map(Option::take) {
            drop(packet.into_owner());
        }
        pipe.state.lock().refill = Some(batch);
        result?;
        // Allocation/mapping pressure is retried using actual remaining
        // debt. An impossible profile/extent is a configuration fault.
        if let Some(error) = allocation_error
            && (error == EINVAL || error == EOVERFLOW)
        {
            return Err(Fault::Resource(error));
        }
        Ok(())
    }

    /// Initial RX posting or a refill after a receive completion. Update
    /// the device's single delayed retry with the real remaining debt.
    pub fn replenish(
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
    pub fn close(&self) -> Result<(), ce_owner::Error> {
        self.open.store(false, Ordering::Release);
        for pipe in &self.pipes {
            let mut state = pipe.state.lock();
            if let Some(tx) = &mut state.owners.tx {
                tx.stop(pipe.identity)?;
            }
            if let Some(rx) = &mut state.owners.rx {
                rx.stop(pipe.identity)?;
            }
        }
        Ok(())
    }

    /// Detach one pipe after callbacks are joined and group DMA is fenced.
    /// Retain all coherent allocations in output for the later group
    /// resource-release phase, including on partial retirement failure.
    pub fn drain(
        &self,
        identity: Identity,
        proof: &Quiesced,
        output: &mut Retired,
    ) -> Result<(), ce_owner::Error> {
        if self.active() || !proof.contains(self.boot) {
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
pub struct Retired {
    identity: Identity,
    source: Option<ce::Armed>,
    destination: Option<ce::Armed>,
    status: Option<ce::Armed>,
}

impl Retired {
    pub const fn new(identity: Identity) -> Self {
        Self {
            identity,
            source: None,
            destination: None,
            status: None,
        }
    }

    fn drain(&mut self, owners: &mut Owners, proof: &Quiesced) -> Result<(), ce_owner::Error> {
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
    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.identity.boot) {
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

pub struct RefillService<H: Handler>(Arc<Core<H>>);

impl<H: Handler> RefillService<H> {
    pub fn new(core: Arc<Core<H>>) -> Self {
        Self(core)
    }
}

impl<H: Handler> refill::Service for RefillService<H> {
    fn refill(&self, identity: Identity, report: impl FnOnce(u32)) {
        if let Err(error) = self.0.refill(identity, report) {
            self.0.handler.fault(Some(identity), error);
        }
    }

    fn fault(&self, reason: ce_refill::Error) {
        self.0.handler.fault(None, Fault::Retry(reason));
    }
}

pub struct InterruptService<H: Handler> {
    core: Arc<Core<H>>,
    reporter: refill::Reporter<RefillService<H>>,
}

impl<H: Handler> InterruptService<H> {
    pub fn new(core: Arc<Core<H>>, reporter: refill::Reporter<RefillService<H>>) -> Self {
        Self { core, reporter }
    }

    fn pass(&self, identity: Identity, request_poll: impl FnMut(u8)) -> Result<Disposition, Fault> {
        let pipe = self.core.pipe(identity).map_err(Fault::Owner)?;
        let tx = self.core.tx(pipe)?;
        let rx = self.core.rx(pipe, request_poll)?;
        if HOST[usize::from(identity.pipe)].destination_entries != 0 {
            self.core.replenish(identity, &self.reporter)?;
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
                self.core.handler.fault(Some(identity), error);
                Disposition::Fault
            }
        }
    }

    fn fault(&self, identity: Identity, reason: Option<ce_irq::Error>) {
        // A Fault disposition already reported the concrete ring error.
        if let Some(reason) = reason {
            self.core.handler.fault(Some(identity), Fault::Irq(reason));
        }
    }
}
