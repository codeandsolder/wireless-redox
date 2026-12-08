// SPDX-License-Identifier: GPL-2.0-only
//! Generation-bound, IRQ-safe MCU response and TX progress wait queues.
//!
//! The producer moves complete CPU-owned skb chains into preallocated
//! records. The single command consumer copies outside the IRQ-save lock.
//! No IRQ handler needs to acquire the sleepable command-ring owner.

use core::num::NonZeroUsize;
use kernel::{
    prelude::*,
    sync::{
        Arc, CondVar, CondVarTimeoutResult,
        lock::{Guard, Lock},
    },
    time::msecs_to_jiffies,
};
use wireless_mt7925::{
    inbox::{self, Fifo, Message, Progress},
    offchannel::Ticket as NativeTicket,
    pci::RingKind,
    rx::{Frame, PacketKind},
    session::{Epoch, Event},
    transport::Received,
};

use super::{
    irq_lock::IrqSave,
    mt7925::{FragmentSlots, Queues, ReceiveSink, monotonic_ms},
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
    scan_drain: Option<(NativeTicket, usize)>,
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
        Arc::pin_init(
            pin_init!(Self {
                epoch,
                state <- Lock::new(
                    State { closed: false, free, ready, progress: Progress::default(), scan_drain: None },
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
        if record.fill(epoch, ring, frame).is_err() {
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

    /// The caller holds the command consumer lock and has joined the
    /// qualified scan RX prefix. Only records already queued can contain
    /// old scan output; unrelated events may continue to arrive.
    pub(super) fn begin_scan_drain(&self, ticket: NativeTicket) -> Result {
        let mut state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        match state.scan_drain {
            Some((current, _)) if current != ticket => Err(EINVAL),
            Some(_) => Ok(()),
            None => {
                state.scan_drain = Some((ticket, state.ready.len()));
                Ok(())
            }
        }
    }

    pub(super) fn scan_drained(&self, ticket: NativeTicket) -> Result<bool> {
        let state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        match state.scan_drain {
            Some((current, remaining)) if current == ticket => Ok(remaining == 0),
            _ => Err(EINVAL),
        }
    }

    pub(super) fn finish_scan_drain(&self, ticket: NativeTicket) -> Result {
        let mut state = self.state.lock();
        if state.closed {
            return Err(EPIPE);
        }
        if state.scan_drain != Some((ticket, 0)) {
            return Err(EINVAL);
        }
        state.scan_drain = None;
        Ok(())
    }

    fn pop(state: &mut State) -> Option<Record> {
        let record = state.ready.pop()?;
        if let Some((_, remaining)) = &mut state.scan_drain {
            *remaining = remaining.saturating_sub(1);
        }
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
        let result = if origin.is_some_and(|(epoch, _)| epoch == self.epoch) {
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
        let (epoch, ring) = origin.ok_or(EINVAL)?;
        Ok(Received { epoch, ring, len })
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
    fn event(&mut self, event: Event<'_>) -> Result;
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

    fn event(&mut self, event: Event<'_>) -> Result {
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
