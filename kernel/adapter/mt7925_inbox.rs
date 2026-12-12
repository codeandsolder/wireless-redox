// SPDX-License-Identifier: GPL-2.0-only
//! Generation-bound, IRQ-safe MCU response and TX progress wait queues.
//!
//! The producer moves complete CPU-owned skb chains into preallocated
//! records. The single command consumer copies outside the IRQ-save lock.
//! No IRQ handler needs to acquire the sleepable command-ring owner.

use core::num::{NonZeroU64, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{
        Arc, CondVar, CondVarTimeoutResult,
        lock::{Guard, Lock},
    },
    time::{ClockSource, Monotonic, msecs_to_jiffies},
};
use wireless_mac80211::telemetry::Clock;
use wireless_mt7925::{
    inbox::{self, Fifo, Message, Progress},
    mcu_rx::{Boundary, Sequencer},
    pci::RingKind,
    rx::{DrainPrefix, DrainSet, Frame, PacketKind},
    session::Epoch,
    transport::{Observation, Received},
};

use super::{
    irq_lock::IrqSave,
    mt7925::{DrainOwner, FragmentSlots, Queues, ReceiveSink, drain_error, monotonic_ms},
    streaming::CpuPacket,
};

struct Slots<T>(KVVec<Option<T>>);

impl<T> Slots<T> {
    fn allocate(count: NonZeroUsize) -> Result<Self> {
        let mut slots = KVVec::with_capacity(count.get(), GFP_KERNEL)?;
        for _ in 0..count.get() {
            slots.push(None, GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}

impl<T> inbox::Storage for Slots<T> {
    type Item = T;

    fn slots(&self) -> &[Option<T>] {
        self.0.as_slice()
    }

    fn slots_mut(&mut self) -> &mut [Option<T>] {
        self.0.as_mut_slice()
    }
}

type Record = Message<FragmentSlots>;
type RecordQueue = Fifo<Slots<Record>>;

struct State {
    closed: bool,
    free: RecordQueue,
    ready: RecordQueue,
    progress: Progress,
    drains: DrainSet<DrainOwner, 2>,
    ingress: Sequencer,
}

/// One mailbox per device epoch, shared by the IRQ-side producers and the
/// serialized MCU command consumer. Closing wakes every waiter.
#[pin_data]
pub(crate) struct Mailbox {
    epoch: Epoch,
    #[pin]
    state: Lock<State, IrqSave>,
    #[pin]
    changed: CondVar,
}

impl Mailbox {
    pub(crate) fn allocate(
        epoch: Epoch,
        records: NonZeroUsize,
        fragments_per_record: NonZeroUsize,
    ) -> Result<Arc<Self>> {
        let mut free = Fifo::new(Slots::allocate(records)?).map_err(|_| EINVAL)?;
        let ready = Fifo::new(Slots::allocate(records)?).map_err(|_| EINVAL)?;
        for _ in 0..records.get() {
            let record =
                Message::new(FragmentSlots::allocate(fragments_per_record)?).map_err(|_| EINVAL)?;
            free.push(record).map_err(|_| EINVAL)?;
        }
        let clock = Self::clock(epoch);
        Arc::pin_init(
            pin_init!(Self {
                epoch,
                state <- Lock::new(
                    State { closed: false, free, ready, progress: Progress::default(), drains: DrainSet::new(), ingress: Sequencer::new(*epoch, clock) },
                    kernel::c_str!("mt7925-inbox"),
                    kernel::static_lock_class!(),
                ),
                changed <- kernel::new_condvar!("mt7925-inbox-changed"),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// One host monotonic clock for this mailbox epoch and its consumers.
    pub(super) const fn clock(epoch: Epoch) -> Clock {
        Clock { domain: epoch.device, hz: NonZeroU64::MIN.saturating_add(999_999_999) }
    }

    /// Sample the actual IRQ-serialized admission boundary, never the
    /// consumer's current time. This does not constitute a device fence.
    pub(super) fn boundary(&self) -> Result<Boundary> {
        let state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        Ok(state.ingress.boundary())
    }

    /// Serialize the nonblocking descriptor barrier and doorbell with
    /// admission of complete MCU frames. Never wait for firmware here.
    fn with_receive_boundary<R>(&self, publish: impl FnOnce() -> R) -> Result<(Boundary, R)> {
        let state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        let boundary = state.ingress.boundary();
        let result = publish();
        drop(state);
        Ok((boundary, result))
    }

    /// May be called from an IRQ or poll worker. The original skb owners
    /// move into the queue without allocation or payload copying.
    pub(crate) fn submit(
        &self,
        epoch: Epoch,
        ring: RingKind,
        frame: &mut Frame<'_, CpuPacket>,
    ) -> Result {
        if epoch != self.epoch {
            return Err(EINVAL);
        }
        let mut state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        let Some(mut record) = state.free.pop() else {
            // Dropping a solicited response silently would leave its
            // command waiting until timeout. Fault the mailbox immediately.
            state.closed = true;
            drop(state);
            self.changed.notify_all();
            return Err(ENOSPC);
        };
        let Ok(origin) = state.ingress.stamp(ring, Monotonic::ktime_get() as u64) else {
            state.closed = true;
            drop(state);
            drop(record);
            self.changed.notify_all();
            return Err(EOVERFLOW);
        };
        if record.fill(origin, frame).is_err() {
            state.closed = true;
            drop(state);
            drop(record);
            self.changed.notify_all();
            return Err(EINVAL);
        }
        if let Err(record) = state.ready.push(record) {
            state.closed = true;
            drop(state);
            drop(record);
            self.changed.notify_all();
            return Err(ENOSPC);
        }
        drop(state);
        self.changed.notify_all();
        Ok(())
    }

    /// An IRQ is a wakeup, not a completion proof. Waiters still validate
    /// consumer cursors and retire only descriptors observed as consumed.
    pub(crate) fn notify_tx(&self, epoch: Epoch) -> Result {
        if epoch != self.epoch {
            return Err(EINVAL);
        }
        let mut state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        let advanced = state.progress.notify();
        if !advanced {
            state.closed = true;
        }
        drop(state);
        self.changed.notify_all();
        if advanced { Ok(()) } else { Err(EOVERFLOW) }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state.lock().closed
    }

    pub(crate) fn close(&self) {
        self.state.lock().closed = true;
        self.changed.notify_all();
    }

    fn wait(&self, state: &mut Guard<'_, State, IrqSave>, deadline_ms: u64) -> Result<bool> {
        let remaining = deadline_ms.saturating_sub(monotonic_ms());
        if remaining == 0 {
            return Ok(false);
        }
        let millis = u32::try_from(remaining).unwrap_or(u32::MAX);
        match self
            .changed
            .wait_interruptible_timeout(state, msecs_to_jiffies(millis))
        {
            CondVarTimeoutResult::Signal { .. } => Err(EINTR),
            CondVarTimeoutResult::Timeout | CondVarTimeoutResult::Woken { .. } => Ok(true),
        }
    }

    /// The command consumer lock excludes a dequeued, not-yet-dispatched
    /// original record. Snapshot only after all required RX prefixes joined.
    pub(super) fn begin_drain(&self, owner: DrainOwner) -> Result {
        let mut state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        if owner.epoch() != self.epoch {
            return Err(EINVAL);
        }
        let prefix = DrainPrefix::new(state.ready.len(), true);
        state.drains.begin(owner, prefix).map_err(drain_error)
    }

    pub(super) fn drained(&self, owner: DrainOwner) -> Result<bool> {
        let state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        state.drains.done(owner).map_err(drain_error)
    }

    pub(super) fn finish_drain(&self, owner: DrainOwner) -> Result {
        let mut state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        state.drains.finish(owner).map_err(drain_error)
    }

    fn pop(state: &mut State) -> Option<Record> {
        let record = state.ready.pop()?;
        state.drains.retired(true);
        Some(record)
    }

    fn take_record(&self, deadline_ms: u64) -> Result<Option<Record>> {
        let mut state = self.state.lock();
        loop {
            if state.closed {
                return Err(EPIPE);
            }
            if monotonic_ms() >= deadline_ms {
                return Ok(None);
            }
            if let Some(record) = Self::pop(&mut state) {
                return Ok(Some(record));
            }
            if !self.wait(&mut state, deadline_ms)? {
                return Ok(None);
            }
        }
    }

    fn receive(&self, scratch: &mut [u8], deadline_ms: u64) -> Result<Option<Received>> {
        let Some(record) = self.take_record(deadline_ms)? else {
            return Ok(None);
        };
        self.copy_record(record, scratch).map(Some)
    }

    /// Idle command maintenance must not wait for an event that has not
    /// arrived. The same record pool and copy path serve both consumers.
    pub(crate) fn try_receive(&self, scratch: &mut [u8]) -> Result<Option<Received>> {
        let record = {
            let mut state = self.state.lock();
            if state.closed {
                return Err(EPIPE);
            }
            Self::pop(&mut state)
        };
        record
            .map(|record| self.copy_record(record, scratch))
            .transpose()
    }

    fn copy_record(&self, mut record: Record, scratch: &mut [u8]) -> Result<Received> {
        // Contiguous copy and skb destruction can be large: neither is
        // performed under the IRQ-save lock.
        let origin = record.origin();
        let result = if origin.is_some_and(|origin| origin.epoch() == self.epoch) {
            record
                .copy_into(scratch, CpuPacket::bytes)
                .map_err(|_| EOVERFLOW)
        } else {
            Err(EINVAL)
        };
        record.clear();
        let mut state = self.state.lock();
        if let Err(record) = state.free.push(record) {
            state.closed = true;
            drop(state);
            drop(record);
            self.changed.notify_all();
            return Err(EINVAL);
        }
        if state.closed {
            return Err(EPIPE);
        }
        if result.is_err() {
            state.closed = true;
            drop(state);
            self.changed.notify_all();
        }
        let len = result?;
        Ok(Received { origin: origin.ok_or(EINVAL)?, len })
    }

    fn wait_tx(&self, cursor: &mut Progress, deadline_ms: u64) -> Result {
        let mut state = self.state.lock();
        loop {
            if state.closed {
                return Err(EPIPE);
            }
            if monotonic_ms() >= deadline_ms {
                return Err(ETIMEDOUT);
            }
            if state.progress.observe(cursor) {
                return Ok(());
            }
            if !self.wait(&mut state, deadline_ms)? {
                return Err(ETIMEDOUT);
            }
        }
    }
}

/// Native event consumer invoked by the sleepable MCU transaction owner.
pub(crate) trait Events {
    fn event(&mut self, event: Observation<'_>) -> Result;
}

/// Keep an independent observed TX generation for each command ring so a
/// notification between the last consumer read and the wait is not lost.
pub(crate) struct MailboxLink<'a, E> {
    mailbox: Arc<Mailbox>,
    events: &'a mut E,
    tx: &'a mut [Progress; 2],
}

impl<'a, E> MailboxLink<'a, E> {
    pub(crate) fn new(mailbox: Arc<Mailbox>, events: &'a mut E, tx: &'a mut [Progress; 2]) -> Self {
        Self {
            mailbox,
            events,
            tx,
        }
    }
}

impl<E: Events> Queues for MailboxLink<'_, E> {
    fn admit(&self) -> Result {
        if self.mailbox.is_closed() {
            Err(EPIPE)
        } else {
            Ok(())
        }
    }

    fn with_receive_boundary<R>(&mut self, publish: impl FnOnce() -> R) -> Result<(Boundary, R)> {
        self.mailbox.with_receive_boundary(publish)
    }

    fn wait_tx(&mut self, ring: RingKind, deadline_ms: u64) -> Result {
        let cursor = match ring {
            RingKind::TxMcu => &mut self.tx[0],
            RingKind::TxFirmware => &mut self.tx[1],
            _ => return Err(EINVAL),
        };
        self.mailbox.wait_tx(cursor, deadline_ms)
    }

    fn receive(&mut self, scratch: &mut [u8], deadline_ms: u64) -> Result<Option<Received>> {
        self.mailbox.receive(scratch, deadline_ms)
    }

    fn event(&mut self, event: Observation<'_>) -> Result {
        self.events.event(event)
    }
}

/// Both receive rings may carry MCU events. Dispatch only the complete
/// classified event frames to the mailbox; other consumers keep the
/// original fragments, including TX token and status notifications.
pub(crate) struct Router<'a, S> {
    pub(crate) mailbox: &'a Mailbox,
    pub(crate) other: &'a mut S,
    pub(crate) submitted: bool,
}

impl<S: ReceiveSink> ReceiveSink for Router<'_, S> {
    fn discontinuity(&mut self, epoch: Epoch, kind: RingKind) {
        self.other.discontinuity(epoch, kind);
    }

    fn frame(
        &mut self,
        epoch: Epoch,
        kind: RingKind,
        packet: PacketKind,
        frame: &mut Frame<'_, CpuPacket>,
    ) -> Result {
        if packet == PacketKind::McuEvent {
            self.mailbox.submit(epoch, kind, frame)?;
            self.submitted = true;
            Ok(())
        } else {
            self.other.frame(epoch, kind, packet, frame)
        }
    }
}
