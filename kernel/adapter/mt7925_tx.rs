// SPDX-License-Identifier: GPL-2.0-only
//! Serialize data submission, WFDMA reap and firmware token-free processing.
use super::{
    mt7925::{Fence, HardwareRing, ReceiveSink, Slots},
    mt7925_inbox::Mailbox,
    mt7925_service::DataTx,
    mt7925_setup::{DataRing, RetireFailure},
    streaming,
};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_mt7925::{
    descriptor::Buffer,
    pci::{RingKind, RingMemory, TX_TOKEN_COUNT},
    plane::Disposition,
    rx::{self, PacketKind},
    session::Epoch,
    status::Station,
    token::{self, Completion, FirmwareProgress, Pool, Ticket},
    tx::{self, Reap, StageError},
    txfree::{Notification, PairGroup, Record},
};

pub(crate) struct TokenSlots<T>(KVVec<token::Slot<T>>);

impl<T> TokenSlots<T> {
    pub(crate) fn allocate() -> Result<Self> {
        let count = usize::from(TX_TOKEN_COUNT);
        let mut slots = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(token::Slot::vacant(), GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}

impl<T> token::Storage for TokenSlots<T> {
    type Owner = T;
    fn slots(&self) -> &[token::Slot<T>] {
        self.0.as_slice()
    }
    fn slots_mut(&mut self) -> &mut [token::Slot<T>] {
        self.0.as_mut_slice()
    }
}

pub(crate) type Queue<T> = tx::Queue<HardwareRing, Slots<Ticket>, TokenSlots<T>>;
type Bound<T> = core::result::Result<Queue<T>, (DataRing<Ticket>, Pool<TokenSlots<T>>)>;
type Stage<T, E> = core::result::Result<Ticket, StageError<Error, E, T>>;

/// Coordinate higher-level publication under the queue mutex, then report
/// original owners after releasing it. Firmware aggregate status is not a
/// per-packet 802.11 ACK.
pub(crate) trait Completions<T>: Send + Sync + 'static {
    fn publish(
        &self,
        queue: &mut Queue<T>,
        publication: &mut impl tx::Publication<T, Error>,
    ) -> core::result::Result<usize, tx::Error<Error>>;
    fn complete(&self, completion: Completion<T>);
    /// Project the original authorized pair identity before token reuse.
    fn pair_station(&self, owner: &T, wlan: u16) -> Option<Station>;
    /// Accumulate an original pair section under queue/status lock order.
    /// Must not call the upper layer or enter the queue again.
    fn record_pair(&self, epoch: Epoch, group: &PairGroup);
    /// A bounded batch returned actual descriptor or token capacity.
    /// No TX status, ACK, or scheduler retirement is implied.
    fn credit(&self);
    fn record(&self, epoch: Epoch, record: Record);
    fn canceled(&self, owner: T);
}

/// The actual data ring and token inventory, shared by TX and both RX workers.
#[pin_data]
pub(crate) struct TxService<T, C> {
    epoch: Epoch,
    mailbox: Arc<Mailbox>,
    completions: C,
    #[pin]
    queue: Mutex<Option<Queue<T>>>,
}

impl<T, C: Completions<T>> TxService<T, C> {
    pub(crate) fn allocate(mailbox: Arc<Mailbox>, completions: C) -> Result<Arc<Self>> {
        let epoch = mailbox.epoch();
        Arc::pin_init(
            pin_init!(Self {
                epoch, mailbox, completions,
                queue <- kernel::new_mutex!(None, "mt7925-data-tx"),
            }),
            GFP_KERNEL,
        )
    }

    /// Construct the queue without discarding either armed owner on error.
    pub(crate) fn bind(ring: DataRing<Ticket>, tokens: Pool<TokenSlots<T>>) -> Bound<T> {
        if ring.backend().epoch() != tokens.epoch() {
            return Err((ring, tokens));
        }
        Queue::new(ring, tokens)
    }

    pub(crate) fn install(&self, queue: Queue<T>) -> core::result::Result<(), Queue<T>> {
        let mut slot = self.queue.lock();
        if slot.is_some() || queue.epoch() != self.epoch {
            return Err(queue);
        }
        *slot = Some(queue);
        Ok(())
    }

    /// Called only on the fully installed, still-private startup graph.
    pub(super) fn arm(&self) -> Result<RingMemory> {
        let slot = self.queue.lock();
        let queue = slot.as_ref().ok_or(ENODEV)?;
        let backend = queue.backend();
        backend.arm();
        Ok(backend.memory())
    }

    /// Capacity for the sole producer holding the original upper Port
    /// gate. Start only with an empty unpublished batch; otherwise a
    /// previous operation retained ownership and needs physical recovery.
    pub(super) fn netdev_capacity(&self) -> Result<usize> {
        let slot = self.queue.lock();
        if self.mailbox.is_closed() {
            return Err(ENODEV);
        }
        let queue = slot.as_ref().ok_or(ENODEV)?;
        if queue.staged() != 0 {
            return Err(EIO);
        }
        queue.available().map_err(|_| EIO)
    }

    pub(super) fn netdev_credit(&self) -> Result<bool> {
        self.netdev_capacity().map(|available| available != 0)
    }

    /// Stage under exclusive ownership; the builder may map sleepable DMA.
    pub(super) fn stage<E>(
        &self,
        build: impl FnOnce(u16) -> core::result::Result<(T, Buffer), E>,
    ) -> Stage<T, E> {
        let mut slot = self.queue.lock();
        // IRQ faults close the shared mailbox immediately. An operation
        // admitted before closure still belongs to this queue and must be
        // joined by the upper producer gate before the physical fence.
        if self.mailbox.is_closed() {
            return Err(StageError::Queue(tx::Error::Inactive));
        }
        slot.as_mut()
            .ok_or(StageError::Queue(tx::Error::Inactive))?
            .stage(build)
    }

    pub(super) fn publish_checked(
        &self,
        publication: &mut impl tx::Publication<T, Error>,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        let mut slot = self.queue.lock();
        if self.mailbox.is_closed() {
            return Err(tx::Error::Inactive);
        }
        self.completions
            .publish(slot.as_mut().ok_or(tx::Error::Inactive)?, publication)
    }

    pub(super) fn cancel_prepared(&self) -> core::result::Result<Option<T>, tx::Error<Error>> {
        self.queue
            .lock()
            .as_mut()
            .ok_or(tx::Error::Inactive)?
            .cancel_last()
    }

    pub(super) fn completions(&self) -> &C {
        &self.completions
    }

    /// Take the queue only once submission and IRQ work are quiesced.
    pub(crate) fn detach(&self, fence: &Fence) -> Result<Queue<T>> {
        if fence.epoch() != self.epoch {
            return Err(EINVAL);
        }
        let mut slot = self.queue.lock();
        let queue = slot.as_mut().ok_or(ENODEV)?;
        queue
            .begin_drain_after_fence(fence.epoch())
            .map_err(|_| EIO)?;
        slot.take().ok_or(ENODEV)
    }

    /// Drain off-lock after detachment. Return the queue on error, retaining
    /// any resources that cannot yet be retired.
    pub(crate) fn drain(
        &self,
        mut queue: Queue<T>,
        fence: &Fence,
    ) -> core::result::Result<(), RetireFailure<Queue<T>>> {
        if fence.epoch() != self.epoch || queue.epoch() != self.epoch {
            return Err(RetireFailure::Ring(queue));
        }
        loop {
            match queue.drain_next() {
                Ok(Some(owner)) => self.completions.canceled(owner),
                Ok(None) => break,
                Err(_) => return Err(RetireFailure::Ring(queue)),
            }
        }
        let (backend, _, _) = queue
            .into_parts_after_drain()
            .map_err(RetireFailure::Ring)?;
        backend.release(fence).map_err(RetireFailure::Backend)
    }
}

impl<T: Send + 'static, C: Completions<T>> DataTx for Arc<TxService<T, C>> {
    fn check_idle(&self, ordinary: bool) -> Result {
        self.queue
            .lock()
            .as_ref()
            .ok_or(ENODEV)?
            .check_idle(ordinary)
            .map_err(|error| if error == tx::Error::Busy { EBUSY } else { EIO })
    }

    fn pause_empty(&self) -> Result {
        self.queue
            .lock()
            .as_mut()
            .ok_or(ENODEV)?
            .pause_empty()
            .map_err(|error| if error == tx::Error::Busy { EBUSY } else { EIO })
    }

    fn resume_empty(&self) -> Result {
        self.queue
            .lock()
            .as_mut()
            .ok_or(ENODEV)?
            .resume_empty()
            .map_err(|_| EIO)
    }

    fn reap(&self, budget: usize) -> Result<Disposition> {
        let mut reclaimed = false;
        let mut disposition = Disposition::More;
        let result = (|| {
            for _ in 0..budget {
                let progress = {
                    let mut slot = self.queue.lock();
                    slot.as_mut().ok_or(ENODEV)?.reap().map_err(|_| EIO)?
                };
                match progress {
                    Reap::Idle => {
                        disposition = Disposition::Idle;
                        break;
                    }
                    Reap::Pending => reclaimed = true,
                    Reap::Complete(completion) => {
                        reclaimed = true;
                        self.completions.complete(completion);
                    }
                }
            }
            Ok(disposition)
        })();
        // One notification per bounded batch, outside the queue lock.
        // Descriptor and token capacity return independently of TXS.
        if reclaimed {
            self.completions.credit();
        }
        result
    }
}

/// Each RX worker owns a preallocated terminal batch. No token ID can be
/// reused by submission while interpreting the same counted notification.
pub(crate) struct TxFreeSink<T, C, S> {
    tx: Arc<TxService<T, C>>,
    other: S,
    retired: KVVec<Completion<T>>,
}

impl<T, C: Completions<T>, S: ReceiveSink> TxFreeSink<T, C, S> {
    pub(crate) fn new(tx: Arc<TxService<T, C>>, other: S) -> Result<Self> {
        Ok(Self {
            tx,
            other,
            retired: KVVec::with_capacity(1023, GFP_KERNEL)?,
        })
    }
}

impl<T: Send + 'static, C: Completions<T>, S: ReceiveSink> ReceiveSink for TxFreeSink<T, C, S> {
    fn discontinuity(&mut self, epoch: Epoch, kind: RingKind) {
        self.other.discontinuity(epoch, kind);
    }

    fn frame(
        &mut self,
        epoch: Epoch,
        kind: RingKind,
        packet: PacketKind,
        frame: &mut rx::Frame<'_, streaming::CpuPacket>,
    ) -> Result {
        if packet != PacketKind::TxFree {
            return self.other.frame(epoch, kind, packet, frame);
        }
        let note = Notification::parse(frame.fragments().map(|f| f.owner.bytes()))
            .map_err(|_| Error::from_errno(-(kernel::bindings::EPROTO as i32)))?;
        if epoch != self.tx.epoch {
            return Err(EINVAL);
        }
        let mut needs_reap = false;
        let result: Result = {
            let mut slot = self.tx.queue.lock();
            let queue = slot.as_mut().ok_or(ENODEV)?;
            note.observe_pairs(
                |release| {
                    let mut station = None;
                    let progress = queue
                        .firmware_free_observed(epoch, release, |owner| {
                            station = release
                                .wlan
                                .and_then(|wlan| self.tx.completions.pair_station(owner, wlan));
                        })
                        .map_err(|_| EIO)?;
                    if let FirmwareProgress::Pending = progress {
                        needs_reap = true;
                    } else if let FirmwareProgress::Complete(owner) = progress {
                        // Wire count <= 1023, each indication can return at
                        // most one owner. The entire batch capacity is reserved.
                        self.retired
                            .push_within_capacity(owner)
                            .map_err(|_| EOVERFLOW)?;
                    }
                    Ok(station)
                },
                |group| self.tx.completions.record_pair(epoch, group),
            )
        };
        // Even a later bad ownership transition must not discard earlier
        // terminal owners or report callbacks under the token mutex.
        let reclaimed = !self.retired.is_empty();
        for completion in self.retired.drain_all() {
            self.tx.completions.complete(completion);
        }
        if reclaimed {
            self.tx.completions.credit();
        }
        result?;
        for record in note.records() {
            self.tx.completions.record(epoch, record);
        }
        // A quiet queue may not generate another TX interrupt. Like
        // mt76, use a firmware release as a second trigger for DMA
        // cleanup. First consume every ID in this notification under
        // the queue lock. Only the hardware consumer index can retire
        // a descriptor, and at most one ring can predate this event.
        if needs_reap {
            let _ = self.tx.reap(RingKind::TxData.capacity())?;
        }
        Ok(())
    }
}
