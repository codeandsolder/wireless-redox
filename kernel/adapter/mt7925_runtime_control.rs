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
#[path = "mt7925_runtime_control/service.rs"]
pub(crate) mod service;

use core::num::NonZeroUsize;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    workqueue::{DelayedWork, WorkItem},
};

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
}

struct Inbox {
    slots: KVVec<Option<ManagementPacket>>,
    head: usize,
    len: usize,
    armed: bool,
    sealed: bool,
}

impl Inbox {
    fn allocate(capacity: NonZeroUsize) -> Result<Self> {
        let mut slots = KVVec::with_capacity(capacity.get(), GFP_KERNEL)?;
        for _ in 0..capacity.get() {
            slots.push(None, GFP_KERNEL)?;
        }
        Ok(Self {
            slots,
            head: 0,
            len: 0,
            armed: false,
            sealed: false,
        })
    }

    fn push(&mut self, packet: ManagementPacket) -> core::result::Result<(), ManagementPacket> {
        if self.sealed || self.len == self.slots.len() {
            return Err(packet);
        }
        let index = (self.head + self.len) % self.slots.len();
        self.slots[index] = Some(packet);
        self.len += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<ManagementPacket> {
        if self.len == 0 {
            return None;
        }
        let packet = self.slots[self.head].take();
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        packet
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
        if !inbox.armed && inbox.len != 0 {
            inbox.armed = true;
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
        inbox.push(packet)?;
        Self::arm(this, &mut inbox);
        Ok(())
    }

    /// Stop admission and join every retained packet and active callback.
    /// Call outside Port, Core, association and worker ownership after
    /// stopping the native producers; no pending Arc is canceled.
    pub(crate) fn seal_join(this: &Arc<Self>) {
        {
            let mut inbox = this.inbox.lock();
            inbox.sealed = true;
            Self::arm(this, &mut inbox);
        }
        loop {
            flush(&this.work);
            let inbox = this.inbox.lock();
            if !inbox.armed && inbox.len == 0 {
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
        for _ in 0..64 {
            let packet = this.inbox.lock().pop();
            let Some(packet) = packet else { break };
            this.sink.receive(packet);
        }
        let mut inbox = this.inbox.lock();
        inbox.armed = false;
        Self::arm(&this, &mut inbox);
    }
}
