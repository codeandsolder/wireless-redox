// SPDX-License-Identifier: GPL-2.0-only
//! Native management ingress from the WFDMA owner to sleepable control work.
//!
//! The RX callback cannot enter the shared frontend or wait for firmware.
//! Retain the exact source, key epoch and original skb owners, and deliver
//! them in arrival order from a bounded inbox. The control sink must
//! revalidate the captured source before committing replay or MLME effects.

#[path = "mt7925_runtime_control/ba.rs"]
pub(crate) mod ba;
#[path = "mt7925_runtime_control/ingress.rs"]
pub(crate) mod ingress;
#[path = "mt7925_runtime_control/integrity.rs"]
pub(crate) mod integrity;
#[path = "mt7925_runtime_control/keys.rs"]
pub(crate) mod keys;
#[path = "mt7925_runtime_control/notices.rs"]
pub(crate) mod notices;
#[path = "mt7925_runtime_control/service.rs"]
pub(crate) mod service;

use core::num::NonZeroUsize;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    workqueue::{DelayedWork, WorkItem},
};

use wireless_cfg80211::runtime::work::{DrainGate, Schedule};

use super::{
    irq_lock::{flush, reschedule},
    mt7925_rx::ManagementPacket,
};

/// Consume one original frame on the control worker, outside the inbox
/// mutex and the producer's association gate. Ordinary rejected frames are
/// terminal RX events; execute any resulting MLME work only after leaving
/// the association and shared frontend gates.
pub(crate) trait Receive: Send + Sync + 'static {
    fn receive(&self, packet: ManagementPacket);
    fn inactive(&self, event: ba::Inactive);
    fn wake(&self);
}

enum Input {
    Frame(ManagementPacket),
    Inactive(ba::Inactive),
    Wake,
}

struct Inbox {
    slots: KVVec<Option<Input>>,
    frame_limit: usize,
    frames: usize,
    wake_pending: bool,
    head: usize,
    len: usize,
    gate: DrainGate,
}

impl Inbox {
    fn allocate(capacity: NonZeroUsize) -> Result<Self> {
        // Each live station/TID can contribute at most one unresolved
        // expiry; reserve those slots independently of RX frame pressure.
        let control =
            wireless_mt7925::status::STATION_COUNT * wireless_mt7925::rx_dispatch::peer::LANES;
        // One independent coalesced wake can always join the FIFO even
        // when all RX and per-lane control receipts are retained.
        let total = capacity
            .get()
            .checked_add(control)
            .and_then(|n| n.checked_add(1))
            .ok_or(EINVAL)?;
        let mut slots = KVVec::with_capacity(total, GFP_KERNEL)?;
        for _ in 0..total {
            slots.push(None, GFP_KERNEL)?;
        }
        Ok(Self {
            slots,
            frame_limit: capacity.get(),
            frames: 0,
            wake_pending: false,
            head: 0,
            len: 0,
            gate: DrainGate::new(),
        })
    }

    fn available(&self, frame: bool) -> bool {
        self.gate.accepting()
            && self.len - usize::from(self.wake_pending) < self.slots.len() - 1
            && (!frame || self.frames < self.frame_limit)
    }

    // Only the owning mutex's typed enqueue functions call this after
    // checking capacity. No conversion/recovery of another input variant.
    fn push(&mut self, input: Input) {
        self.frames += usize::from(matches!(&input, Input::Frame(_)));
        self.wake_pending |= matches!(&input, Input::Wake);
        let index = (self.head + self.len) % self.slots.len();
        self.slots[index] = Some(input);
        self.len += 1;
    }

    fn pop(&mut self) -> Option<Input> {
        if self.len == 0 {
            return None;
        }
        let input = self.slots[self.head].take();
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        self.frames -= usize::from(matches!(&input, Some(Input::Frame(_))));
        if matches!(&input, Some(Input::Wake)) {
            self.wake_pending = false;
        }
        input
    }
}

/// One frontend's management RX inbox. No additional packet allocation,
/// key lookup or shared-core entry is performed when enqueueing.
#[pin_data]
pub(crate) struct DeferredRx<S: Receive> {
    sink: S,
    #[pin]
    inbox: Mutex<Inbox>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{S: Receive} HasDelayedWork<DeferredRx<S>> for DeferredRx<S> { self.work }
}

impl<S: Receive> DeferredRx<S> {
    pub(crate) fn allocate(sink: S, capacity: NonZeroUsize) -> Result<Arc<Self>> {
        let inbox = Inbox::allocate(capacity)?;
        Arc::pin_init(
            pin_init!(Self {
                sink,
                inbox <- kernel::new_mutex!(inbox, "mt7925-management-rx"),
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-management-rx-work"),
                    kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-management-rx-timer"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    fn arm(this: &Arc<Self>, inbox: &mut Inbox) {
        if inbox.gate.schedule(inbox.len != 0) == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
    }

    /// The caller retains the original packet on overload or closure;
    /// account for the receive drop outside the inbox lock.
    pub(crate) fn enqueue(
        this: &Arc<Self>,
        packet: ManagementPacket,
    ) -> core::result::Result<(), ManagementPacket> {
        let mut inbox = this.inbox.lock();
        if !inbox.available(true) {
            return Err(packet);
        }
        inbox.push(Input::Frame(packet));
        Self::arm(this, &mut inbox);
        Ok(())
    }

    /// Queue the exact timer receipt in the same FIFO, using reserved
    /// control capacity. Failure returns it for the original host's
    /// teardown/recovery policy.
    pub(crate) fn enqueue_inactive(
        this: &Arc<Self>,
        event: ba::Inactive,
    ) -> core::result::Result<(), ba::Inactive> {
        let mut inbox = this.inbox.lock();
        if !inbox.available(false) {
            return Err(event);
        }
        inbox.push(Input::Inactive(event));
        Self::arm(this, &mut inbox);
        Ok(())
    }

    /// Coalesce control/status/deadline wakes in the same FIFO as
    /// admitted management frames. A kick while the callback is running
    /// queues one new pass; it cannot overtake already retained RX.
    pub(crate) fn kick(this: &Arc<Self>) {
        let mut inbox = this.inbox.lock();
        if !inbox.gate.accepting() || inbox.wake_pending {
            return;
        }
        inbox.push(Input::Wake);
        Self::arm(this, &mut inbox);
    }

    /// Pause consumption, retaining the original FIFO and bounded ingress.
    /// Call outside Port, Core, association and worker ownership.
    pub(crate) fn pause_join(this: &Arc<Self>) -> Result {
        if !this.inbox.lock().gate.pause() {
            return Err(EBUSY);
        }
        flush(&this.work);
        if !this.inbox.lock().gate.joined() {
            return Err(EBUSY);
        }
        Ok(())
    }

    /// Resume the original FIFO, without reordering or regenerating entries.
    pub(crate) fn resume(this: &Arc<Self>) -> Result {
        let mut inbox = this.inbox.lock();
        if !inbox.gate.resume() {
            return Err(EBUSY);
        }
        Self::arm(this, &mut inbox);
        Ok(())
    }

    /// Stop admission and join every retained packet and active callback.
    /// Call outside Port, Core, association and worker ownership after
    /// stopping the native producers; no pending Arc is canceled.
    pub(crate) fn seal_join(this: &Arc<Self>) {
        {
            let mut inbox = this.inbox.lock();
            inbox.gate.seal();
            Self::arm(this, &mut inbox);
        }
        loop {
            flush(&this.work);
            let inbox = this.inbox.lock();
            if inbox.gate.joined() && inbox.len == 0 {
                break;
            }
        }
    }
}

impl<S: Receive> WorkItem for DeferredRx<S> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        // Bound each callback's work without changing FIFO order across
        // bursts or the two serialized native RX streams.
        if !this.inbox.lock().gate.begin() {
            return;
        }
        for _ in 0..64 {
            let packet = {
                let mut inbox = this.inbox.lock();
                if inbox.gate.consuming() {
                    inbox.pop()
                } else {
                    None
                }
            };
            let Some(packet) = packet else { break };
            match packet {
                Input::Frame(packet) => this.sink.receive(packet),
                Input::Inactive(event) => this.sink.inactive(event),
                Input::Wake => this.sink.wake(),
            }
        }
        let mut inbox = this.inbox.lock();
        let pending = inbox.len != 0;
        if inbox.gate.finish(pending) == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
    }
}
