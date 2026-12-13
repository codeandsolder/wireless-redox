// SPDX-License-Identifier: GPL-2.0-only
use std::{cell::RefCell, rc::Rc};
use wireless_mt7925::{
    descriptor::{Buffer, Error as DescriptorError, RawDescriptor, TxDescriptor},
    pci::{RingKind, RingMemory},
    ring::{Error, InitProblem, Io, Ring, Slot},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Write(usize, RawDescriptor),
    PublishBarrier,
    Producer(usize),
    ReadConsumer,
    ConsumeBarrier,
    ReadRx(usize),
}

#[derive(Debug)]
struct Device {
    descriptors: Vec<RawDescriptor>,
    events: Vec<Event>,
    failure: Option<Event>,
    consumer: u32,
}

#[derive(Clone, Debug)]
struct Backend(Rc<RefCell<Device>>);

impl Backend {
    fn new(count: usize) -> Self {
        Self(Rc::new(RefCell::new(Device {
            descriptors: vec![RawDescriptor::FREE; count],
            events: Vec::new(),
            failure: None,
            consumer: 0,
        })))
    }

    fn record(&self, event: Event) -> Result<(), Event> {
        let mut dev = self.0.borrow_mut();
        dev.events.push(event);
        if dev.failure == Some(event) {
            dev.failure = None;
            Err(event)
        } else {
            Ok(())
        }
    }
}

impl Io for Backend {
    type Error = Event;

    fn write_descriptor(&mut self, index: usize, descriptor: RawDescriptor) -> Result<(), Event> {
        self.0.borrow_mut().descriptors[index] = descriptor;
        self.record(Event::Write(index, descriptor))
    }
    fn publish_barrier(&mut self) -> Result<(), Event> {
        self.record(Event::PublishBarrier)
    }
    fn write_producer(&mut self, index: usize) -> Result<(), Event> {
        self.record(Event::Producer(index))
    }
    fn read_consumer(&mut self) -> Result<u32, Event> {
        self.record(Event::ReadConsumer)?;
        Ok(self.0.borrow().consumer)
    }
    fn consume_barrier(&mut self) -> Result<(), Event> {
        self.record(Event::ConsumeBarrier)
    }
    fn read_rx_descriptor(&mut self, index: usize) -> Result<RawDescriptor, Event> {
        self.record(Event::ReadRx(index))?;
        Ok(self.0.borrow().descriptors[index])
    }
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn slots(kind: RingKind) -> Vec<Slot<u32>> {
    (0..kind.spec().count).map(|_| Slot::empty()).collect()
}

type TestRing<'a> = Ring<Backend, &'a mut [Slot<u32>]>;

fn setup(
    kind: RingKind,
    slots: &mut [Slot<u32>],
    initial: usize,
) -> Result<(TestRing<'_>, Backend), String> {
    let memory = check(RingMemory::new(kind, 0x10000, kind.spec().count * 16))?;
    let backend = Backend::new(kind.spec().count);
    let ring = check(Ring::new_after_reset(
        memory,
        slots,
        initial,
        backend.clone(),
    ))?;
    Ok((ring, backend))
}

#[test]
fn tx_chain_publication_wrap_and_batched_retirement() -> Result<(), String> {
    let kind = RingKind::TxFirmware;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 126)?;
    let first = check(Buffer::new(0x4000, 10))?;
    let second = check(Buffer::new(0x8000, 20))?;
    let pair = TxDescriptor::pair(first, second, false);
    let last = TxDescriptor::single(first);
    check(ring.stage_tx(pair, 1))?;
    assert_eq!(ring.publish(), Err(Error::IncompleteChain));
    assert_eq!(check(ring.poll_tx())?, None);
    check(ring.stage_tx(last, 2))?;
    assert_eq!(check(ring.cancel_last_staged())?, Some(2));
    assert_eq!(ring.publish(), Err(Error::IncompleteChain));
    check(ring.stage_tx(last, 3))?;
    assert_eq!(check(ring.publish())?, 2);
    assert_eq!(
        backend.0.borrow().events,
        [
            Event::Write(126, pair.raw()),
            Event::Write(127, last.raw()),
            Event::Write(127, last.raw()),
            Event::PublishBarrier,
            Event::Producer(0),
        ]
    );
    backend.0.borrow_mut().consumer = 0;
    assert_eq!(check(ring.poll_tx())?, Some(1));
    assert_eq!(check(ring.poll_tx())?, Some(3));
    assert_eq!(check(ring.poll_tx())?, None);
    assert_eq!(
        &backend.0.borrow().events[5..],
        [Event::ReadConsumer, Event::ConsumeBarrier]
    );
    assert_eq!(ring.queued(), 0);
    Ok(())
}

#[test]
fn tx_capacity_and_consumer_cannot_cross_unpublished() -> Result<(), String> {
    let kind = RingKind::TxFirmware;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 0)?;
    let desc = TxDescriptor::single(check(Buffer::new(0x4000, 1))?);
    for id in 0..126 {
        check(ring.stage_tx(desc, id))?;
    }
    let error = ring.stage_tx(desc, 126).err().ok_or("full")?;
    assert_eq!(error.error, Error::Full);
    assert_eq!(error.owner, 126);
    assert_eq!(check(ring.cancel_last_staged())?, Some(125));
    assert_eq!(check(ring.publish())?, 125);
    check(ring.stage_tx(desc, 125))?;
    backend.0.borrow_mut().consumer = 126;
    assert_eq!(ring.poll_tx(), Err(Error::CompletionOutsidePublished));
    assert!(ring.is_faulted());
    assert_eq!(ring.drain_next(), Err(Error::NotDraining));
    ring.begin_drain_after_fence();
    for id in 0..126 {
        assert_eq!(check(ring.drain_next())?, Some(id));
    }
    assert_eq!(check(ring.drain_next())?, None);
    Ok(())
}

#[test]
fn failed_write_barrier_and_ambiguous_doorbell() -> Result<(), String> {
    let kind = RingKind::TxFirmware;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 0)?;
    let desc = TxDescriptor::single(check(Buffer::new(0x4000, 1))?);
    backend.0.borrow_mut().failure = Some(Event::Write(0, desc.raw()));
    let failure = ring.stage_tx(desc, 42).err().ok_or("write failure")?;
    assert_eq!(failure.owner, 42);
    assert_eq!(failure.error, Error::Io(Event::Write(0, desc.raw())));
    assert_eq!(ring.queued(), 0);
    check(ring.stage_tx(desc, 42))?;
    backend.0.borrow_mut().failure = Some(Event::PublishBarrier);
    assert_eq!(ring.publish(), Err(Error::Io(Event::PublishBarrier)));
    assert_eq!(ring.published(), 0);
    assert!(!ring.is_faulted());
    check(ring.stage_tx(desc, 43))?;
    backend.0.borrow_mut().failure = Some(Event::Producer(2));
    assert_eq!(ring.publish(), Err(Error::Io(Event::Producer(2))));
    assert!(ring.is_faulted());
    assert_eq!(ring.poll_tx(), Err(Error::Faulted));
    assert_eq!(ring.cancel_last_staged(), Err(Error::Faulted));
    assert_eq!(ring.queued(), 2);
    ring.begin_drain_after_fence();
    assert_eq!(check(ring.drain_next())?, Some(42));
    assert_eq!(check(ring.drain_next())?, Some(43));
    assert_eq!(check(ring.drain_next())?, None);
    Ok(())
}

#[test]
fn non_power_of_two_rx_wrap_and_invalid_extent() -> Result<(), String> {
    let kind = RingKind::RxData;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 1535)?;
    let buf = check(Buffer::new(0x4000, 1024))?;
    assert_eq!(ring.poll_tx(), Err(Error::WrongDirection));
    check(ring.stage_rx(buf, 1))?;
    check(ring.stage_rx(buf, 2))?;
    assert_eq!(check(ring.publish())?, 2);
    assert_eq!(backend.0.borrow().events[3], Event::Producer(1));
    assert_eq!(check(ring.poll_rx())?, None);
    backend.0.borrow_mut().descriptors[1535] = RawDescriptor([0, (3 << 30) | (512 << 16), 0, 9]);
    let received = check(ring.poll_rx())?.ok_or("RX completion")?;
    assert_eq!(received.owner, 1);
    assert_eq!(received.buffer, buf);
    assert_eq!(received.completion.len, 512);
    assert!(received.completion.last);
    backend.0.borrow_mut().descriptors[0] = RawDescriptor([0, (1 << 31) | (1025 << 16), 0, 0]);
    assert_eq!(
        ring.poll_rx(),
        Err(Error::Descriptor(DescriptorError::RxLengthExceedsBuffer))
    );
    assert!(ring.is_faulted());
    ring.begin_drain_after_fence();
    assert_eq!(check(ring.drain_next())?, Some(2));
    assert_eq!(check(ring.drain_next())?, None);
    Ok(())
}

#[test]
fn fenced_receive_prefix_excludes_posted_future_traffic() -> Result<(), String> {
    use wireless_mt7925::rx::DrainPrefix;

    let kind = RingKind::RxData;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 1535)?;
    let buf = check(Buffer::new(0x4000, 1024))?;
    for id in 1..=5 {
        check(ring.stage_rx(buf, id))?;
    }
    assert_eq!(check(ring.publish())?, 5);
    // Two complete frames straddle the non-power-of-two ring wrap.
    let complete = RawDescriptor([0, (3 << 30) | (512 << 16), 0, 9]);
    backend.0.borrow_mut().descriptors[1535] = complete;
    backend.0.borrow_mut().descriptors[0] = complete;
    let mut prefix = DrainPrefix::new(check(ring.completed_rx_prefix())?, true);
    assert_eq!(ring.published(), 5);
    // New traffic arrives before the worker consumes the snapshot.
    backend.0.borrow_mut().descriptors[1] = complete;
    backend.0.borrow_mut().descriptors[2] = complete;
    for id in 1..=2 {
        let item = check(ring.poll_rx())?.ok_or("captured RX")?;
        assert_eq!(item.owner, id);
        prefix.retired(item.completion.last);
        assert_eq!(prefix.done(), id == 2);
    }
    // Later traffic is still owned and available to the normal RX path.
    assert_eq!(ring.published(), 3);
    for id in 3..=4 {
        let item = check(ring.poll_rx())?.ok_or("later RX")?;
        assert_eq!(item.owner, id);
    }
    assert_eq!(check(ring.completed_rx_prefix())?, 0);
    ring.begin_drain_after_fence();
    assert_eq!(check(ring.drain_next())?, Some(5));
    Ok(())
}

#[test]
fn invalid_completed_receive_prefix_preserves_original_owners() -> Result<(), String> {
    let kind = RingKind::RxMcu;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 0)?;
    let buf = check(Buffer::new(0x4000, 1024))?;
    check(ring.stage_rx(buf, 1))?;
    check(ring.stage_rx(buf, 2))?;
    check(ring.publish())?;
    backend.0.borrow_mut().descriptors[0] = RawDescriptor([0, (3 << 30) | (512 << 16), 0, 9]);
    backend.0.borrow_mut().descriptors[1] = RawDescriptor([0, (3 << 30) | (1025 << 16), 0, 0]);
    assert_eq!(
        ring.completed_rx_prefix(),
        Err(Error::Descriptor(DescriptorError::RxLengthExceedsBuffer))
    );
    assert_eq!(ring.published(), 2);
    assert!(ring.is_faulted());
    ring.begin_drain_after_fence();
    assert_eq!(check(ring.drain_next())?, Some(1));
    assert_eq!(check(ring.drain_next())?, Some(2));
    Ok(())
}

#[test]
fn invalid_index_and_barrier_never_retire_owner() -> Result<(), String> {
    let kind = RingKind::TxFirmware;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 0)?;
    let desc = TxDescriptor::single(check(Buffer::new(0x4000, 1))?);
    check(ring.stage_tx(desc, 1))?;
    check(ring.publish())?;
    backend.0.borrow_mut().consumer = 1;
    backend.0.borrow_mut().failure = Some(Event::ConsumeBarrier);
    assert_eq!(ring.poll_tx(), Err(Error::Io(Event::ConsumeBarrier)));
    assert_eq!(ring.published(), 1);
    backend.0.borrow_mut().consumer = u32::MAX;
    assert_eq!(ring.poll_tx(), Err(Error::InvalidConsumer(u32::MAX)));
    assert!(ring.is_faulted());
    ring.begin_drain_after_fence();
    assert_eq!(check(ring.drain_next())?, Some(1));
    Ok(())
}

#[test]
fn initial_storage_is_exact() -> Result<(), String> {
    let kind = RingKind::TxFirmware;
    let memory = check(RingMemory::new(kind, 0, 2048))?;
    let backend = Backend::new(128);
    let mut storage = slots(kind);
    let fail = Ring::new_after_reset(memory, &mut storage[..127], 0, backend.clone())
        .err()
        .ok_or("storage error")?;
    assert_eq!(fail.problem, InitProblem::Storage);
    let fail = Ring::new_after_reset(memory, storage.as_mut_slice(), 128, backend)
        .err()
        .ok_or("index error")?;
    assert_eq!(fail.problem, InitProblem::InitialIndex);
    Ok(())
}

#[test]
fn owns_metadata_and_releases_backend_only_after_fenced_drain() -> Result<(), String> {
    use core::cell::Cell;

    #[derive(Debug)]
    struct Owner<'a>(&'a Cell<u32>);

    impl Drop for Owner<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    let drops = Cell::new(0);
    let kind = RingKind::TxFirmware;
    let memory = check(RingMemory::new(kind, 0x10000, 2048))?;
    let backend = Backend::new(128);
    let storage: [Slot<Owner<'_>>; 128] = core::array::from_fn(|_| Slot::empty());
    let mut ring = check(Ring::new_after_reset(memory, storage, 0, backend))?;
    let descriptor = TxDescriptor::single(check(Buffer::new(0x4000, 1))?);
    check(ring.stage_tx(descriptor, Owner(&drops)))?;
    check(ring.publish())?;
    let mut ring = ring
        .into_parts_after_drain()
        .err()
        .ok_or("released before fence")?;
    ring.begin_drain_after_fence();
    let mut ring = ring
        .into_parts_after_drain()
        .err()
        .ok_or("released occupied storage")?;
    drop(check(ring.drain_next())?);
    assert_eq!(drops.get(), 1);
    let (backend, storage) = check(ring.into_parts_after_drain())?;
    let mut ring = check(Ring::new_after_reset(memory, storage, 0, backend))?;
    check(ring.stage_tx(descriptor, Owner(&drops)))?;
    check(ring.publish())?;
    // Deliberate misuse of the owner is fail-retentive: a mapping cannot
    // be implicitly unmapped while the device might still access it.
    drop(ring);
    assert_eq!(drops.get(), 1);
    Ok(())
}

#[test]
fn rx_refill_batches_prefix_on_allocation_pressure_and_tracks_actual_debt() -> Result<(), String> {
    use wireless_mt7925::rx::{self, Refill};

    let kind = RingKind::RxMcu;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 0)?;
    let buffer = check(Buffer::new(0x4000, 2048))?;
    let mut count = 0;
    let result = check(rx::refill(&mut ring, 32, || {
        count += 1;
        if count == 5 {
            Err("allocation")
        } else {
            Ok((buffer, count))
        }
    }))?;
    assert_eq!(
        result,
        Refill {
            posted: 4,
            debt: kind.capacity() - 4,
            shortage: Some("allocation"),
        }
    );
    assert_eq!(ring.queued(), 4);
    assert_eq!(ring.published(), 4);
    {
        let events = &backend.0.borrow().events;
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Event::Producer(_)))
                .count(),
            1
        );
        assert_eq!(events.last(), Some(&Event::Producer(4)));
    }
    let rest = check(rx::refill(&mut ring, kind.capacity(), || {
        Ok::<_, ()>((buffer, 5))
    }))?;
    assert_eq!(rest.posted, kind.capacity() - 4);
    assert_eq!(rest.debt, 0);
    assert_eq!(ring.published(), kind.capacity());
    let mut calls = 0;
    let full = check(rx::refill(&mut ring, 32, || {
        calls += 1;
        Ok::<_, ()>((buffer, 6))
    }))?;
    assert_eq!(calls, 0);
    assert_eq!(full.posted, 0);
    assert_eq!(full.debt, 0);
    let events = &backend.0.borrow().events;
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::Producer(_)))
            .count(),
        2
    );
    Ok(())
}

#[test]
fn rx_refill_ambiguous_publication_retains_every_owner_until_fenced() -> Result<(), String> {
    use wireless_mt7925::rx::{self, RefillError};

    let kind = RingKind::RxMcu;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, 0)?;
    let buffer = check(Buffer::new(0x4000, 2048))?;
    backend.0.borrow_mut().failure = Some(Event::Producer(3));
    let mut count = 0;
    let result = rx::refill(&mut ring, 3, || {
        count += 1;
        Ok::<_, ()>((buffer, count))
    });
    assert_eq!(
        result,
        Err(RefillError::Ring(Error::Io(Event::Producer(3))))
    );
    assert_eq!(ring.queued(), 3);
    assert!(ring.is_faulted());
    assert_eq!(
        rx::refill(&mut ring, 4, || Ok::<_, ()>((buffer, 0))),
        Err(RefillError::Staged)
    );
    ring.begin_drain_after_fence();
    for owner in 1..=3 {
        assert_eq!(check(ring.drain_next())?, Some(owner));
    }
    assert_eq!(check(ring.drain_next())?, None);
    Ok(())
}

mod data_tx {
    use super::*;
    use std::{cell::Cell, num::NonZeroU64};
    use wireless_mt7925::{
        session::Epoch,
        token::{self, FirmwareProgress, Pool, Ticket},
        tx::{self, Queue, Reap, StageError},
        txfree::Release,
    };

    const EPOCH: Epoch = Epoch {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    const OLD: Epoch = Epoch {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN.saturating_add(1),
    };

    const fn release(id: u16) -> Release {
        Release { id, wlan: Some(17) }
    }

    type TestQueue<'a, T> = Queue<Backend, &'a mut [Slot<Ticket>], &'a mut [token::Slot<T>]>;

    fn queue<'a, T: core::fmt::Debug>(
        descriptors: &'a mut [Slot<Ticket>],
        tokens: &'a mut [token::Slot<T>],
        start: usize,
    ) -> Result<(TestQueue<'a, T>, Backend), String> {
        let kind = RingKind::TxData;
        let memory = check(RingMemory::new(kind, 0x10000, kind.spec().count * 16))?;
        let backend = Backend::new(kind.spec().count);
        backend.0.borrow_mut().consumer =
            u32::try_from(start).map_err(|error| error.to_string())?;
        let ring = check(Ring::new_after_reset(
            memory,
            descriptors,
            start,
            backend.clone(),
        ))?;
        let pool = check(Pool::new(EPOCH, tokens))?;
        Ok((check(Queue::new(ring, pool))?, backend))
    }

    fn descriptor_slots() -> Vec<Slot<Ticket>> {
        (0..RingKind::TxData.spec().count)
            .map(|_| Slot::empty())
            .collect()
    }

    #[test]
    fn firmware_and_dma_can_arrive_in_either_order_across_ring_wrap() -> Result<(), String> {
        let mut descriptors = descriptor_slots();
        let mut tokens = core::array::from_fn::<_, 3, _>(|_| token::Slot::vacant());
        let (mut queue, backend) = queue(&mut descriptors, &mut tokens, 2047)?;
        let metadata = check(Buffer::new(0x4000, tx::METADATA_BYTES))?;
        let a = check(queue.stage(|id| Ok::<_, ()>((100 + u32::from(id), metadata))))?;
        let b = check(queue.stage(|id| Ok::<_, ()>((100 + u32::from(id), metadata))))?;
        assert_eq!((a.id(), b.id()), (0, 1));
        assert_eq!(
            queue.firmware_free(EPOCH, release(a.id())),
            Err(tx::Error::Token(token::Error::NotPublished))
        );
        assert_eq!(check(queue.publish(&mut ()))?, 2);
        assert_eq!(
            backend.0.borrow().events,
            [
                Event::Write(2047, TxDescriptor::single(metadata).raw()),
                Event::Write(0, TxDescriptor::single(metadata).raw()),
                Event::PublishBarrier,
                Event::Producer(1),
            ]
        );
        assert_eq!(
            queue.firmware_free(OLD, release(0)),
            Err(tx::Error::Token(token::Error::WrongEpoch))
        );
        assert_eq!(
            check(queue.firmware_free(EPOCH, release(0)))?,
            FirmwareProgress::Pending
        );
        assert_eq!(
            check(queue.firmware_free(EPOCH, release(0)))?,
            FirmwareProgress::Duplicate
        );
        assert_eq!(check(queue.reap())?, Reap::Idle);
        assert_eq!(queue.occupied(), 2);
        backend.0.borrow_mut().consumer = 1;
        assert_eq!(
            check(queue.reap())?,
            Reap::Complete(token::Completion {
                ticket: a,
                firmware: release(0),
                owner: 100
            })
        );
        assert_eq!(check(queue.reap())?, Reap::Pending);
        assert_eq!(queue.occupied(), 1);
        assert_eq!(
            check(queue.firmware_free(EPOCH, release(1)))?,
            FirmwareProgress::Complete(token::Completion {
                ticket: b,
                firmware: release(1),
                owner: 101
            })
        );
        assert_eq!(
            check(queue.firmware_free(EPOCH, release(1)))?,
            FirmwareProgress::Unknown
        );
        assert_eq!(
            check(queue.firmware_free(EPOCH, release(0x7ffe)))?,
            FirmwareProgress::Unknown
        );
        let next = check(queue.stage(|id| Ok::<_, ()>((u32::from(id), metadata))))?;
        assert_eq!(next.id(), 2);
        assert_eq!(check(queue.cancel_last())?, Some(2));
        let next = check(queue.stage(|id| Ok::<_, ()>((u32::from(id), metadata))))?;
        assert_eq!(next.id(), 0);
        assert_ne!(a, next);
        assert_eq!(check(queue.cancel_last())?, Some(0));
        assert_eq!(queue.occupied(), 0);
        Ok(())
    }

    #[test]
    fn data_pause_waits_for_both_owners_and_blocks_new_publication() -> Result<(), String> {
        let mut descriptors = descriptor_slots();
        let mut tokens = core::array::from_fn::<_, 3, _>(|_| token::Slot::vacant());
        let (mut queue, backend) = queue(&mut descriptors, &mut tokens, 0)?;
        let metadata = check(Buffer::new(0x4000, tx::METADATA_BYTES))?;
        check(queue.check_idle(true))?;
        assert_eq!(queue.check_idle(false), Err(tx::Error::Inactive));
        let a = check(queue.stage(|_| Ok::<_, ()>((17, metadata))))?;
        assert_eq!(queue.check_idle(true), Err(tx::Error::Busy));
        assert_eq!(queue.pause_empty(), Err(tx::Error::Busy));
        assert!(queue.is_open());
        assert_eq!(check(queue.publish(&mut ()))?, 1);
        assert_eq!(queue.pause_empty(), Err(tx::Error::Busy));
        backend.0.borrow_mut().consumer = 1;
        assert_eq!(check(queue.reap())?, Reap::Pending);
        assert_eq!(queue.pause_empty(), Err(tx::Error::Busy));
        assert!(matches!(
            check(queue.firmware_free(EPOCH, release(a.id())))?,
            FirmwareProgress::Complete(_)
        ));
        check(queue.pause_empty())?;
        check(queue.check_idle(false))?;
        assert_eq!(queue.check_idle(true), Err(tx::Error::Inactive));
        assert!(!queue.is_open());
        assert_eq!(queue.available(), Err(tx::Error::Inactive));
        assert_eq!(
            queue.stage(|_| Ok::<_, ()>((18, metadata))),
            Err(StageError::Queue(tx::Error::Inactive))
        );
        assert_eq!(queue.publish(&mut ()), Err(tx::Error::Inactive));
        assert_eq!(check(queue.reap())?, Reap::Idle);
        assert_eq!(
            check(queue.firmware_free(EPOCH, release(a.id())))?,
            FirmwareProgress::Unknown
        );
        check(queue.resume_empty())?;
        check(queue.check_idle(true))?;
        assert_eq!(queue.check_idle(false), Err(tx::Error::Inactive));
        assert!(queue.is_open());
        assert_ne!(check(queue.stage(|_| Ok::<_, ()>((18, metadata))))?, a);
        assert_eq!(check(queue.cancel_last())?, Some(18));
        assert_eq!(queue.resume_empty(), Err(tx::Error::Inactive));
        Ok(())
    }

    #[test]
    fn predoorbell_rollback_retry_and_ambiguous_publication_fenced_drain() -> Result<(), String> {
        let mut descriptors = descriptor_slots();
        let mut tokens = core::array::from_fn::<_, 4, _>(|_| token::Slot::vacant());
        let (mut queue, backend) = queue(&mut descriptors, &mut tokens, 0)?;
        let metadata = check(Buffer::new(0x4000, tx::METADATA_BYTES))?;
        let wrong = check(Buffer::new(0x4000, tx::METADATA_BYTES - 1))?;
        assert_eq!(
            queue.stage(|_| Ok::<_, ()>((4, wrong))),
            Err(StageError::Metadata(4))
        );
        backend.0.borrow_mut().failure =
            Some(Event::Write(0, TxDescriptor::single(metadata).raw()));
        assert_eq!(
            queue.stage(|_| Ok::<_, ()>((5, metadata))),
            Err(StageError::Descriptor {
                error: Error::Io(Event::Write(0, TxDescriptor::single(metadata).raw())),
                owner: 5,
            })
        );
        let a = check(queue.stage(|_| Ok::<_, ()>((6, metadata))))?;
        let b = check(queue.stage(|_| Ok::<_, ()>((7, metadata))))?;
        backend.0.borrow_mut().failure = Some(Event::PublishBarrier);
        assert_eq!(
            queue.publish(&mut ()),
            Err(tx::Error::Ring(Error::Io(Event::PublishBarrier)))
        );
        assert_eq!(
            queue.firmware_free(EPOCH, release(a.id())),
            Err(tx::Error::Token(token::Error::NotPublished))
        );
        assert_eq!(check(queue.cancel_last())?, Some(7));
        let c = check(queue.stage(|_| Ok::<_, ()>((8, metadata))))?;
        assert_ne!(b, c);
        backend.0.borrow_mut().failure = Some(Event::Producer(2));
        assert_eq!(
            queue.publish(&mut ()),
            Err(tx::Error::Ring(Error::Io(Event::Producer(2))))
        );
        assert_eq!(queue.occupied(), 2);
        assert_eq!(queue.reap(), Err(tx::Error::Inactive));
        assert_eq!(
            queue.begin_drain_after_fence(OLD),
            Err(tx::Error::Token(token::Error::WrongEpoch))
        );
        assert_eq!(queue.drain_next(), Err(tx::Error::Inactive));
        check(queue.begin_drain_after_fence(EPOCH))?;
        let mut retired = Vec::new();
        while let Some(owner) = check(queue.drain_next())? {
            retired.push(owner);
        }
        retired.sort_unstable();
        assert_eq!(retired, [6, 8]);
        let (_, _, pool) = check(queue.into_parts_after_drain())?;
        assert_eq!(pool.occupied(), 0);
        Ok(())
    }

    struct StatusPublication<'a>(
        &'a mut wireless_mt7925::status::Pool<[wireless_mt7925::status::Slot<u32>; 2]>,
    );

    impl tx::Publication<wireless_mt7925::status::Ticket, Event> for StatusPublication<'_> {
        fn validate(&mut self, ticket: &wireless_mt7925::status::Ticket) -> Result<(), Event> {
            self.0
                .check_prepared(*ticket)
                .map_err(|_| Event::PublishBarrier)
        }

        fn arm_batch(&mut self) -> Result<(), Event> {
            Ok(())
        }

        fn arm(&mut self, ticket: &wireless_mt7925::status::Ticket) -> Result<(), Event> {
            self.0.publish(*ticket).map_err(|_| Event::PublishBarrier)
        }

        fn rollback(&mut self, ticket: &wireless_mt7925::status::Ticket) -> Result<(), Event> {
            self.0.unpublish(*ticket).map_err(|_| Event::PublishBarrier)
        }
    }

    #[test]
    fn native_status_publication_follows_real_doorbell_transaction() -> Result<(), String> {
        use wireless_mt7925::{
            mac_txs::Status,
            status::{self, ArrivalOrder, Observation, Outcome, ReportTiming},
        };

        let key = status::Station {
            epoch: EPOCH,
            wlan: 17,
            incarnation: NonZeroU64::MIN,
        };
        let mut tracker = check(status::Pool::new(
            key,
            core::array::from_fn(|_| status::Slot::vacant()),
        ))?;
        let mut descriptors = descriptor_slots();
        let mut tokens = core::array::from_fn::<_, 2, _>(|_| token::Slot::vacant());
        let (mut queue, backend) = queue(&mut descriptors, &mut tokens, 0)?;
        let metadata = check(Buffer::new(0x4000, tx::METADATA_BYTES))?;
        let a = check(tracker.reserve(wireless_mt7925::mac_txs::ReportFormat::Packet))?;
        let b = check(tracker.reserve(wireless_mt7925::mac_txs::ReportFormat::Packet))?;
        check(queue.stage(|_| Ok::<_, ()>((a, metadata))))?;
        check(queue.stage(|_| Ok::<_, ()>((b, metadata))))?;
        backend.0.borrow_mut().failure = Some(Event::PublishBarrier);
        assert_eq!(
            queue.publish(&mut StatusPublication(&mut tracker)),
            Err(tx::Error::Ring(Error::Io(Event::PublishBarrier)))
        );
        assert!(queue.is_open());
        check(tracker.check_prepared(a))?;
        check(tracker.check_prepared(b))?;
        let mut raw = [0; 12];
        raw[0] = 1 << 15;
        raw[2] = u32::from(key.wlan) << 16;
        raw[3] = u32::from(a.pid()) << 24;
        let report = Status::decode(raw);
        assert_eq!(tracker.report(EPOCH, report, 10), Observation::Unknown);
        assert_eq!(
            check(queue.publish(&mut StatusPublication(&mut tracker)))?,
            2
        );
        assert_eq!(tracker.report(EPOCH, report, 11), Observation::Stored);
        assert_eq!(
            check(queue.firmware_free(EPOCH, release(0)))?,
            FirmwareProgress::Pending
        );
        backend.0.borrow_mut().consumer = 2;
        let Reap::Complete(completion) = check(queue.reap())? else {
            return Err("missing terminal token".into());
        };
        let reported = check(tracker.retire(completion.owner, 20, 12))?.ok_or("missing status")?;
        assert_eq!(
            *reported.receipt().outcome(),
            Outcome::Reported {
                status: report,
                timing: ReportTiming {
                    report_ms: 11,
                    retirement_ms: 12,
                    order: ArrivalOrder::StatusFirst
                },
            }
        );
        assert_eq!(*reported.owner(), 20);
        assert_eq!(check(queue.reap())?, Reap::Pending);
        let FirmwareProgress::Complete(completion) = check(queue.firmware_free(EPOCH, release(1)))?
        else {
            return Err("missing terminal token".into());
        };
        assert_eq!(check(tracker.retire(completion.owner, 21, 13))?, None);
        raw[3] = u32::from(b.pid()) << 24;
        let report = Status::decode(raw);
        let Observation::Complete(completion) = tracker.report(EPOCH, report, 14) else {
            return Err("missing status".into());
        };
        assert_eq!(*completion.owner(), 21);
        assert_eq!(
            *completion.receipt().outcome(),
            Outcome::Reported {
                status: report,
                timing: ReportTiming {
                    report_ms: 14,
                    retirement_ms: 13,
                    order: ArrivalOrder::RetirementFirst
                },
            }
        );
        assert_eq!(tracker.available(), 2);
        assert_eq!(queue.occupied(), 0);
        Ok(())
    }

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum HookFailure {
        Validate,
        Batch,
        Arm,
        Rollback,
    }

    impl tx::Publication<u32, Event> for HookFailure {
        fn validate(&mut self, owner: &u32) -> Result<(), Event> {
            if *self == Self::Validate && *owner == 2 {
                Err(Event::PublishBarrier)
            } else {
                Ok(())
            }
        }

        fn arm_batch(&mut self) -> Result<(), Event> {
            if *self == Self::Batch {
                Err(Event::PublishBarrier)
            } else {
                Ok(())
            }
        }

        fn arm(&mut self, owner: &u32) -> Result<(), Event> {
            if *self == Self::Arm && *owner == 2 {
                Err(Event::PublishBarrier)
            } else {
                Ok(())
            }
        }

        fn rollback(&mut self, owner: &u32) -> Result<(), Event> {
            if *self == Self::Rollback && *owner == 2 {
                Err(Event::PublishBarrier)
            } else {
                Ok(())
            }
        }
    }

    #[derive(Debug, Eq, PartialEq)]
    enum BatchStep {
        Validate(u32),
        Batch,
        Arm(u32),
        Rollback(u32),
    }

    struct BatchTrace(Vec<BatchStep>);

    impl tx::Publication<u32, Event> for BatchTrace {
        fn validate(&mut self, owner: &u32) -> Result<(), Event> {
            self.0.push(BatchStep::Validate(*owner));
            Ok(())
        }
        fn arm_batch(&mut self) -> Result<(), Event> {
            self.0.push(BatchStep::Batch);
            Ok(())
        }
        fn arm(&mut self, owner: &u32) -> Result<(), Event> {
            self.0.push(BatchStep::Arm(*owner));
            Ok(())
        }
        fn rollback(&mut self, owner: &u32) -> Result<(), Event> {
            self.0.push(BatchStep::Rollback(*owner));
            Ok(())
        }
    }

    #[test]
    fn shared_batch_precedes_every_native_arm_and_rolls_back_only_before_doorbell()
    -> Result<(), String> {
        use BatchStep::{Arm, Batch, Rollback, Validate};

        let mut descriptors = descriptor_slots();
        let mut tokens = core::array::from_fn::<_, 2, _>(|_| token::Slot::vacant());
        let (mut queue, backend) = queue(&mut descriptors, &mut tokens, 0)?;
        let metadata = check(Buffer::new(0x4000, tx::METADATA_BYTES))?;
        let mut trace = BatchTrace(Vec::new());
        assert_eq!(check(queue.publish(&mut trace))?, 0);
        assert_eq!(trace.0, []);
        for owner in [1, 2] {
            check(queue.stage(|_| Ok::<_, ()>((owner, metadata))))?;
        }
        backend.0.borrow_mut().failure = Some(Event::PublishBarrier);
        assert_eq!(
            queue.publish(&mut trace),
            Err(tx::Error::Ring(Error::Io(Event::PublishBarrier)))
        );
        assert_eq!(
            trace.0,
            [
                Validate(1),
                Validate(2),
                Batch,
                Arm(1),
                Arm(2),
                Rollback(1),
                Rollback(2)
            ]
        );
        assert!(queue.is_open());
        trace.0.clear();
        backend.0.borrow_mut().failure = Some(Event::Producer(2));
        assert_eq!(
            queue.publish(&mut trace),
            Err(tx::Error::Ring(Error::Io(Event::Producer(2))))
        );
        assert_eq!(trace.0, [Validate(1), Validate(2), Batch, Arm(1), Arm(2)]);
        assert!(!queue.is_open());
        assert_eq!(queue.occupied(), 2);
        check(queue.begin_drain_after_fence(EPOCH))?;
        let mut owners = Vec::new();
        while let Some(owner) = check(queue.drain_next())? {
            owners.push(owner);
        }
        owners.sort_unstable();
        assert_eq!(owners, [1, 2]);
        Ok(())
    }

    #[test]
    fn failed_publication_hooks_never_release_packet_owners() -> Result<(), String> {
        for mut hook in [
            HookFailure::Validate,
            HookFailure::Batch,
            HookFailure::Arm,
            HookFailure::Rollback,
        ] {
            let mut descriptors = descriptor_slots();
            let mut tokens = core::array::from_fn::<_, 2, _>(|_| token::Slot::vacant());
            let (mut queue, backend) = queue(&mut descriptors, &mut tokens, 0)?;
            let metadata = check(Buffer::new(0x4000, tx::METADATA_BYTES))?;
            for owner in [1, 2] {
                check(queue.stage(|_| Ok::<_, ()>((owner, metadata))))?;
            }
            if hook == HookFailure::Rollback {
                backend.0.borrow_mut().failure = Some(Event::PublishBarrier);
            }
            assert_eq!(
                queue.publish(&mut hook),
                Err(tx::Error::Publication(Event::PublishBarrier))
            );
            assert!(
                !backend
                    .0
                    .borrow()
                    .events
                    .iter()
                    .any(|event| matches!(event, Event::Producer(_)))
            );
            assert_eq!(queue.occupied(), 2);
            if matches!(hook, HookFailure::Validate | HookFailure::Batch) {
                assert!(queue.is_open());
                assert_eq!(check(queue.cancel_last())?, Some(2));
                assert_eq!(check(queue.cancel_last())?, Some(1));
            } else {
                assert!(!queue.is_open());
                assert_eq!(queue.cancel_last(), Err(tx::Error::Inactive));
                check(queue.begin_drain_after_fence(EPOCH))?;
                let mut owners = Vec::new();
                while let Some(owner) = check(queue.drain_next())? {
                    owners.push(owner);
                }
                owners.sort_unstable();
                assert_eq!(owners, [1, 2]);
            }
        }
        Ok(())
    }

    #[test]
    fn all_8192_tokens_and_stale_host_tickets() -> Result<(), String> {
        let mut slots: Vec<_> = (0..wireless_mt7925::pci::TX_TOKEN_COUNT)
            .map(|_| token::Slot::vacant())
            .collect();
        let mut pool = check(Pool::new(EPOCH, slots.as_mut_slice()))?;
        let mut tickets = Vec::new();
        for id in 0..wireless_mt7925::pci::TX_TOKEN_COUNT {
            let (ticket, ()) = check(pool.reserve_with(|actual| Ok::<_, ()>((actual, ()))))?;
            assert_eq!(ticket.id(), id);
            check(pool.publish(ticket))?;
            tickets.push(ticket);
        }
        assert_eq!(pool.available(), 0);
        assert_eq!(
            pool.reserve_with(|_| Err::<(u16, ()), _>("builder called")),
            Err(token::ReserveError::Pool(token::Error::Full))
        );
        for &ticket in &tickets {
            assert_eq!(check(pool.dma_done(ticket))?, None);
            assert_eq!(pool.dma_done(ticket), Err(token::Error::DuplicateDma));
        }
        for &ticket in tickets.iter().rev() {
            assert_eq!(
                check(pool.firmware_free(EPOCH, release(ticket.id())))?,
                FirmwareProgress::Complete(token::Completion {
                    ticket,
                    firmware: release(ticket.id()),
                    owner: ticket.id(),
                })
            );
        }
        for &old in tickets.iter().rev() {
            let (ticket, ()) = check(pool.reserve_with(|id| Ok::<_, ()>((id, ()))))?;
            assert_eq!(ticket.id(), old.id());
            assert_ne!(ticket, old);
            assert_eq!(pool.dma_done(old), Err(token::Error::Stale));
            check(pool.publish(ticket))?;
        }
        check(pool.begin_drain_after_fence(EPOCH))?;
        let mut count = 0;
        while check(pool.drain_next())?.is_some() {
            count += 1;
        }
        assert_eq!(count, 8192);
        assert_eq!(pool.occupied(), 0);
        Ok(())
    }

    #[test]
    fn txfree_projection_only_observes_first_accepted_original_token() -> Result<(), String> {
        let mut slots = [token::Slot::vacant(), token::Slot::vacant()];
        let mut pool = check(Pool::new(EPOCH, slots.as_mut_slice()))?;
        for dma_first in [false, true] {
            let (ticket, ()) = check(pool.reserve_with(|_| Ok::<_, ()>((17_u32, ()))))?;
            let release = release(ticket.id());
            let mut observed = Vec::new();
            assert_eq!(
                pool.firmware_free_observed(EPOCH, release, |owner| observed.push(*owner)),
                Err(token::Error::NotPublished)
            );
            check(pool.publish(ticket))?;
            assert_eq!(
                pool.firmware_free_observed(OLD, release, |owner| observed.push(*owner)),
                Err(token::Error::WrongEpoch)
            );
            if dma_first {
                assert_eq!(check(pool.dma_done(ticket))?, None);
                let result = check(
                    pool.firmware_free_observed(EPOCH, release, |owner| observed.push(*owner)),
                )?;
                assert!(matches!(result, FirmwareProgress::Complete(done) if done.owner == 17));
            } else {
                assert_eq!(
                    check(
                        pool.firmware_free_observed(EPOCH, release, |owner| observed.push(*owner))
                    )?,
                    FirmwareProgress::Pending
                );
                assert_eq!(
                    check(
                        pool.firmware_free_observed(EPOCH, release, |owner| observed.push(*owner))
                    )?,
                    FirmwareProgress::Duplicate
                );
                assert_eq!(
                    check(pool.dma_done(ticket))?
                        .ok_or("missing original owner")?
                        .owner,
                    17
                );
            }
            assert_eq!(
                check(pool.firmware_free_observed(EPOCH, release, |owner| observed.push(*owner)))?,
                FirmwareProgress::Unknown
            );
            assert_eq!(observed, [17]);
        }
        Ok(())
    }

    #[test]
    fn published_owner_never_drops_implicitly() -> Result<(), String> {
        #[derive(Debug)]
        struct Owner<'a>(&'a Cell<u32>);
        impl Drop for Owner<'_> {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let count = Cell::new(0);
        let mut slots = [token::Slot::vacant(), token::Slot::vacant()];
        let mut pool = check(Pool::new(EPOCH, slots.as_mut_slice()))?;
        let (ticket, ()) = check(pool.reserve_with(|_| Ok::<_, ()>((Owner(&count), ()))))?;
        check(pool.publish(ticket))?;
        let _ = check(pool.reserve_with(|_| Ok::<_, ()>((Owner(&count), ()))))?;
        drop(slots);
        assert_eq!(count.get(), 1);
        Ok(())
    }
}

/// Replay the observed descriptor counts and old-WCID ordinals from the
/// stock native-sequence BSS retirement trial. Packet contents are not
/// reproduced; the ring's owners stand for the corresponding descriptors.
/// This checks finite join behavior *given* a qualified producer boundary,
/// not whether the observed STA acknowledgement establishes that boundary.
fn replay_retirement_prefix(capture: &str) -> Result<[usize; 2], String> {
    use wireless_mt7925::rx::DrainPrefix;
    let mut words = capture.split_whitespace().map(str::parse::<usize>);
    let mut next =
        || -> Result<usize, String> { check(words.next().ok_or("missing capture word")?) };
    let tail = next()?;
    let at_ack = next()?;
    let at_release = next()?;
    let observed = next()?;
    let matching = words
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    let kind = RingKind::RxData;
    let count = kind.spec().count;
    let mut storage = slots(kind);
    let (mut ring, backend) = setup(kind, &mut storage, tail)?;
    let buffer = check(Buffer::new(0x4000, 1024))?;
    let complete = RawDescriptor([0, (3 << 30) | (512 << 16), 0, 9]);
    for owner in 1..count {
        check(ring.stage_rx(buffer, check(u32::try_from(owner))?))?;
    }
    assert_eq!(check(ring.publish())?, count - 1);
    for ordinal in 0..at_ack {
        backend.0.borrow_mut().descriptors[(tail + ordinal) % count] = complete;
    }
    let mut prefix = DrainPrefix::new(check(ring.completed_rx_prefix())?, true);
    for ordinal in at_ack..at_release {
        backend.0.borrow_mut().descriptors[(tail + ordinal) % count] = complete;
    }
    let mut old = [0; 2];
    for ordinal in 1..=at_release {
        let item = check(ring.poll_rx())?.ok_or("release prefix descriptor")?;
        assert_eq!(item.owner, check(u32::try_from(ordinal))?);
        if matching.binary_search(&ordinal).is_ok() {
            old[usize::from(prefix.done())] += 1;
        }
        prefix.retired(item.completion.last);
        assert_eq!(prefix.done(), ordinal >= at_ack);
    }
    // Refill actual consumed slots, then cross the physical ring again.
    for owner in count..count + at_release {
        check(ring.stage_rx(buffer, check(u32::try_from(owner))?))?;
    }
    assert_eq!(check(ring.publish())?, at_release);
    for ordinal in at_release..observed {
        backend.0.borrow_mut().descriptors[(tail + ordinal) % count] = complete;
    }
    for ordinal in at_release + 1..=observed {
        let item = check(ring.poll_rx())?.ok_or("subsequent RX descriptor")?;
        assert_eq!(item.owner, check(u32::try_from(ordinal))?);
        assert!(prefix.done());
        if matching.binary_search(&ordinal).is_ok() {
            old[1] += 1;
        }
        prefix.retired(item.completion.last);
    }
    assert_eq!(check(ring.completed_rx_prefix())?, 0);
    ring.begin_drain_after_fence();
    for ordinal in observed + 1..count + at_release {
        assert_eq!(
            check(ring.drain_next())?,
            Some(check(u32::try_from(ordinal))?)
        );
    }
    assert_eq!(check(ring.drain_next())?, None);
    assert_eq!(old.iter().sum::<usize>(), matching.len());
    Ok(old)
}

#[test]
fn captured_retirement_prefix_survives_refill_and_physical_wrap() -> Result<(), String> {
    assert_eq!(
        replay_retirement_prefix(include_str!("fixtures/bss-retirement-prefix-wyse.txt"))?,
        [333, 0],
    );
    Ok(())
}

#[test]
fn physical_sta_ack_prefix_does_not_cover_downstream_pse_backlog() -> Result<(), String> {
    // All 1535 usable descriptors were complete at the acknowledged
    // removal. The original host prefix finished, but hardware refilled
    // another 236 matching old-WCID MAC descriptors beyond it.
    assert_eq!(
        replay_retirement_prefix(include_str!("fixtures/bss-retirement-backlog-wyse.txt"))?,
        [1530, 236],
    );
    Ok(())
}
