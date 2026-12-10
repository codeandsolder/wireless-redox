// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use wireless_ath12k::{
    reo::{
        Allocation, AllocationId, CommandHeader, CommandRing, Error, Kind, Operation, Outcome,
        Peer, Pending, Queue, QueueStageError, Reference, StageFailure, State, Status, Ticket, Tid,
    },
    srng::{Geometry, RemoteIo, Slot, Source, SourceIo},
    transport::BootIdentity,
};

fn nz(value: u64) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(value).ok_or(Error::InvalidAllocation)
}
fn boot(device: u64, generation: u64) -> Result<BootIdentity, Error> {
    Ok(BootIdentity {
        device: nz(device)?,
        generation: nz(generation)?,
    })
}
fn allocation(serial: u64, address: u64, bytes: u32, tid: Tid) -> Result<Allocation, Error> {
    Allocation::new(
        AllocationId {
            boot: boot(1, 1)?,
            serial: nz(serial)?,
        },
        address,
        bytes,
        Peer::Mld(19),
        tid,
    )
}
fn status(number: u16, kind: Kind, result: u8, flush: u32) -> Result<Status, Error> {
    let mut bytes = [0; 104];
    let word = u32::from(number) | (321 << 16) | (u32::from(result) << 26);
    bytes[..4].copy_from_slice(&word.to_le_bytes());
    bytes[4..8].copy_from_slice(&1234u32.to_le_bytes());
    bytes[8..12].copy_from_slice(&flush.to_le_bytes());
    Status::parse(kind.status_tag(), &bytes)
}

#[derive(Clone, Debug, Default)]
struct Backend(Rc<RefCell<Fake>>);
#[derive(Debug, Default)]
struct Fake {
    remote: u32,
    writes: Vec<(u32, [u8; 4])>,
    published: Vec<u32>,
    acquires: u32,
}
impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        self.0.borrow().remote
    }
    fn acquire_remote(&mut self) {
        self.0.borrow_mut().acquires += 1;
    }
}
impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().published.push(words);
    }
}
impl Backend {
    fn encode(&mut self, slot: Slot, header: CommandHeader) -> Result<(), Error> {
        if u32::from(header.number.get()) != slot.index() + 1 {
            return Err(Error::InvalidCommandNumber);
        }
        self.0
            .borrow_mut()
            .writes
            .push((slot.index(), header.encode()));
        Ok(())
    }
}

#[test]
fn status_fields_and_controller_errors() -> Result<(), Error> {
    for number in 1..=u16::MAX {
        let parsed = status(number, Kind::QueueStats, 0, 0)?;
        assert_eq!(parsed.number().get(), number);
        assert_eq!(parsed.execution_us(), 321);
        assert_eq!(parsed.timestamp(), 1234);
        assert_eq!(parsed.outcome(), Outcome::Success);
    }
    for (raw, expected) in [
        Outcome::Success,
        Outcome::Blocked,
        Outcome::Failed,
        Outcome::ResourceBlocked,
    ]
    .into_iter()
    .enumerate()
    {
        let raw = u8::try_from(raw).map_err(|_| Error::InvalidCommandNumber)?;
        for flags in 0..8 {
            let flush = (flags & 1) | ((flags & 6) << 15);
            let result = status(1, Kind::FlushCache, raw, flush)?;
            assert_eq!(
                result.outcome(),
                if expected == Outcome::Success && flags != 0 {
                    Outcome::Failed
                } else {
                    expected
                }
            );
            assert_eq!(
                status(1, Kind::UpdateQueue, raw, flush)?.outcome(),
                expected
            );
        }
    }
    assert_eq!(
        status(0, Kind::QueueStats, 0, 0),
        Err(Error::InvalidCommandNumber)
    );
    assert_eq!(
        Status::parse(65535, &[0; 12]),
        Err(Error::InvalidStatusTag(65535))
    );
    for len in 0..12 {
        let mut bytes = [0; 12];
        bytes[0] = 1;
        assert_eq!(
            Status::parse(Kind::FlushCache.status_tag(), &bytes[..len]),
            Err(Error::TruncatedStatus)
        );
    }
    Ok(())
}

#[test]
fn ring_slot_remains_reserved_after_device_consumes_descriptor() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    let backend = Backend::default();
    let source = Source::new(Geometry::new(3, 40)?, backend.clone());
    let mut pending: [Option<Pending<u32>>; 3] = core::array::from_fn(|_| None);
    let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
    let first = ring
        .stage(Kind::UpdateQueue, Some(10), 100, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(first.get(), 1);
    let premature = ring.complete(identity, status(1, Kind::UpdateQueue, 0, 0)?);
    assert!(matches!(premature, Err(Error::UnpublishedStatus)));
    assert_eq!(ring.oldest_pending_ns(200), None);
    let second = ring
        .stage(Kind::QueueStats, None, 110, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(second.get(), 2);
    let full = ring
        .stage(Kind::FlushCache, Some(11), 120, Backend::encode)
        .err()
        .ok_or(Error::WrongState)?;
    assert!(matches!(full.reason, StageFailure::State(Error::RingFull)));
    assert_eq!(full.owner, Some(11));
    assert_eq!(backend.0.borrow().published, [] as [u32; 0]);
    assert_eq!(ring.publish(), 2);
    assert_eq!(ring.oldest_pending_ns(200), Some(100));
    backend.0.borrow_mut().remote = 20;
    assert_eq!(ring.refresh()?, 2);
    let third = ring
        .stage(Kind::FlushCache, Some(11), 200, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(third.get(), 3);
    assert_eq!(ring.publish(), 1);
    backend.0.borrow_mut().remote = 0;
    assert_eq!(ring.refresh()?, 1);
    let busy = ring
        .stage(Kind::QueueStats, None, 210, Backend::encode)
        .err()
        .ok_or(Error::WrongState)?;
    assert!(matches!(busy.reason, StageFailure::State(Error::SlotBusy)));
    assert!(matches!(
        ring.complete(boot(1, 2)?, status(1, Kind::UpdateQueue, 0, 0)?),
        Err(Error::WrongBoot)
    ));
    assert!(matches!(
        ring.complete(identity, status(1, Kind::FlushCache, 0, 0)?),
        Err(Error::UnmatchedStatus)
    ));
    assert!(matches!(
        ring.complete(identity, status(2, Kind::QueueStats, 0, 0)?),
        Err(Error::UnmatchedStatus)
    ));
    let completion = ring.complete(identity, status(1, Kind::UpdateQueue, 0, 0)?)?;
    assert_eq!(completion.owner, 10);
    assert_eq!(completion.submitted_ns, 100);
    assert!(matches!(
        ring.complete(identity, status(1, Kind::UpdateQueue, 0, 0)?),
        Err(Error::UnmatchedStatus)
    ));
    let encode_error = ring
        .stage(Kind::QueueStats, Some(12), 220, |_, _, _| {
            Err(Error::WrongState)
        })
        .err()
        .ok_or(Error::WrongState)?;
    assert!(matches!(
        encode_error.reason,
        StageFailure::Encode(Error::WrongState)
    ));
    assert_eq!(encode_error.owner, Some(12));
    let reused = ring
        .stage(Kind::QueueStats, Some(12), 230, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(reused.get(), 1);
    assert_eq!(ring.publish(), 1);
    assert_eq!(
        ring.complete(identity, status(3, Kind::FlushCache, 0, 1)?)?
            .status
            .outcome(),
        Outcome::Failed
    );
    assert_eq!(
        ring.complete(identity, status(1, Kind::QueueStats, 0, 0)?)?
            .owner,
        12
    );
    assert_eq!(ring.oldest_pending_ns(1000), None);
    assert_eq!(
        backend.0.borrow().writes,
        [
            (0, [1, 0, 1, 0]),
            (1, [2, 0, 0, 0]),
            (2, [3, 0, 1, 0]),
            (0, [1, 0, 1, 0])
        ]
    );
    assert_eq!(backend.0.borrow().published, [20, 0, 10]);
    Ok(())
}

#[derive(Debug)]
struct Owner(Rc<Cell<u32>>);
impl Drop for Owner {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

fn stage(queue: &mut Queue<Owner>, now: u64) -> Result<Ticket, Error> {
    let mut ticket = None;
    let staged = queue
        .stage(now, |value| {
            ticket = Some(value);
            Ok::<_, Error>(())
        })
        .map_err(|_| Error::WrongState)?;
    assert!(staged);
    ticket.ok_or(Error::WrongState)
}

#[test]
fn every_cache_line_requires_confirmed_invalidation() -> Result<(), Error> {
    let count = Rc::new(Cell::new(0));
    // Include a partial final line and exercise the full descending order.
    let alloc = allocation(
        1,
        0x10000,
        128 * 11 + 1,
        Tid::new(5).ok_or(Error::InvalidAllocation)?,
    )?;
    let mut queue = Queue::new(alloc, Owner(count.clone()));
    let mut lookup = Some(Reference::from_allocation(alloc));
    queue
        .detach(0, |allocation| {
            if lookup == Some(Reference::from_allocation(allocation)) {
                lookup = None;
            }
            Ok::<_, Error>(())
        })
        .map_err(|_| Error::WrongState)?;
    assert_eq!(lookup, None);
    assert!(matches!(
        queue.stage(0, |_| Err(Error::RingFull)),
        Err(QueueStageError::Submit(Error::RingFull))
    ));
    assert_eq!(queue.state(), State::DeletePending { not_before_ms: 100 });
    assert!(
        !queue
            .stage(99, |_| Ok::<_, Error>(()))
            .map_err(|_| Error::WrongState)?
    );
    let delete = stage(&mut queue, 100)?;
    assert_eq!(delete.operation(), Operation::Delete { address: 0x10000 });
    // A long timeout does not retry or release an in-flight command.
    assert!(
        !queue
            .stage(10_000, |_| Ok::<_, Error>(()))
            .map_err(|_| Error::WrongState)?
    );
    let mut slot = Some(queue);
    assert!(Queue::reclaim(&mut slot).is_none());
    queue = slot.take().ok_or(Error::WrongState)?;
    assert_eq!(count.get(), 0);
    queue.complete(delete, Outcome::Blocked, 10_000)?;
    let delete_retry = stage(&mut queue, 10_100)?;
    assert_ne!(delete, delete_retry);
    assert_eq!(
        queue.complete(delete, Outcome::Success, 10_101),
        Err(Error::WrongTicket)
    );
    queue.complete(delete_retry, Outcome::Success, 10_102)?;
    assert_eq!(
        queue.state(),
        State::FlushPending {
            offset: 1408,
            not_before_ms: 11_102
        }
    );
    assert!(
        !queue
            .stage(11_101, |_| Ok::<_, Error>(()))
            .map_err(|_| Error::WrongState)?
    );
    let mut now = 11_102;
    for offset in (0..=11).rev().map(|line| line * 128) {
        let ticket = stage(&mut queue, now)?;
        assert_eq!(
            ticket.operation(),
            Operation::Flush {
                address: 0x10000 + u64::from(offset),
                offset,
                forward_all: offset == 0,
                bitmap_1k: offset == 0
            }
        );
        queue.complete(ticket, Outcome::Failed, now)?;
        now += 100;
        let retry = stage(&mut queue, now)?;
        assert_eq!(retry.operation(), ticket.operation());
        assert_ne!(retry, ticket);
        assert_eq!(
            queue.complete(ticket, Outcome::Success, now),
            Err(Error::WrongTicket)
        );
        queue.complete(retry, Outcome::Success, now)?;
        if offset != 0 {
            let mut slot = Some(queue);
            assert!(Queue::reclaim(&mut slot).is_none());
            queue = slot.take().ok_or(Error::WrongState)?;
            assert_eq!(count.get(), 0);
        }
    }
    let mut slot = Some(queue);
    let owner = Queue::reclaim(&mut slot).ok_or(Error::WrongState)?;
    assert!(slot.is_none());
    assert_eq!(count.get(), 0);
    drop(owner);
    assert_eq!(count.get(), 1);
    Ok(())
}

#[test]
fn replacement_lookup_and_quiesced_boot_are_distinct() -> Result<(), Error> {
    let counter = Rc::new(Cell::new(0));
    let old = allocation(1, 0x10000, 128, Tid::NON_QOS)?;
    // Even the address may be recycled in a new identity; compare identity.
    let replacement = allocation(2, 0x10000, 128, Tid::NON_QOS)?;
    let mut lookup = Some(Reference::from_allocation(replacement));
    let mut queue = Queue::new(old, Owner(counter.clone()));
    queue
        .detach(0, |allocation| {
            if lookup == Some(Reference::from_allocation(allocation)) {
                lookup = None;
            }
            Ok::<_, Error>(())
        })
        .map_err(|_| Error::WrongState)?;
    assert_eq!(lookup, Some(Reference::from_allocation(replacement)));
    let delete = stage(&mut queue, 0)?;
    queue.complete(delete, Outcome::Success, 1)?;
    let base = stage(&mut queue, 1001)?;
    assert_eq!(
        base.operation(),
        Operation::Flush {
            address: 0x10000,
            offset: 0,
            forward_all: true,
            bitmap_1k: false
        }
    );
    let mut slot = Some(queue);
    assert!(
        Queue::reclaim_quiesced(
            &mut slot,
            quiescence::fenced(boot(1, 2)?)
                .map_err(|_| Error::WrongState)?
                .quiesced()
                .ok_or(Error::WrongState)?,
        )
        .is_none()
    );
    assert_eq!(counter.get(), 0);
    // Model a reset that has actually quiesced the original device.
    let owner = Queue::reclaim_quiesced(
        &mut slot,
        quiescence::fenced(boot(1, 1)?)
            .map_err(|_| Error::WrongState)?
            .quiesced()
            .ok_or(Error::WrongState)?,
    )
    .ok_or(Error::WrongState)?;
    assert!(slot.is_none());
    drop(owner);
    assert_eq!(counter.get(), 1);
    Ok(())
}

#[test]
fn queue_dma_extent_and_tid_validation() -> Result<(), Error> {
    let id = AllocationId {
        boot: boot(1, 1)?,
        serial: nz(1)?,
    };
    for (address, bytes) in [
        (0, 128),
        (129, 128),
        (128, 0),
        ((1 << 40) - 128, 129),
        (1 << 40, 128),
        (u64::MAX, 128),
    ] {
        assert_eq!(
            Allocation::new(id, address, bytes, Peer::Link(1), Tid::NON_QOS),
            Err(Error::InvalidAllocation)
        );
    }
    assert!(Allocation::new(id, (1 << 40) - 128, 128, Peer::Link(1), Tid::NON_QOS).is_ok());
    for tid in 0..=u8::MAX {
        assert_eq!(Tid::new(tid).is_some(), tid <= 16);
    }
    Ok(())
}

#[path = "support/quiescence.rs"]
mod quiescence;

#[test]
fn command_status_owners_require_real_fence_for_abort() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    let backend = Backend::default();
    let source = Source::new(Geometry::new(4, 40)?, backend);
    let mut pending = core::array::from_fn::<_, 4, _>(|_| None);
    let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
    let first = ring
        .stage(Kind::UpdateQueue, Some(10), 100, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(first.get(), 1);
    assert_eq!(ring.publish(), 1);
    let second = ring
        .stage(Kind::FlushCache, Some(11), 200, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(second.get(), 2);
    let stale = quiescence::fenced(boot(1, 2)?).map_err(|_| Error::WrongState)?;
    let mut aborted = Vec::new();
    let ring = ring
        .drain_quiesced(stale.quiesced().ok_or(Error::WrongState)?, |owner| {
            aborted.push(owner);
        })
        .err()
        .ok_or(Error::WrongState)?;
    assert_eq!(aborted.len(), 0);
    let current = quiescence::fenced(identity).map_err(|_| Error::WrongState)?;
    ring.drain_quiesced(current.quiesced().ok_or(Error::WrongState)?, |owner| {
        aborted.push(owner);
    })
    .map_err(|_| Error::WrongState)?;
    assert_eq!(aborted.len(), 2);
    assert_eq!(
        (
            aborted[0].owner,
            aborted[0].kind,
            aborted[0].published,
            aborted[0].submitted_ns
        ),
        (10, Kind::UpdateQueue, true, 100)
    );
    assert_eq!(
        (
            aborted[1].owner,
            aborted[1].kind,
            aborted[1].published,
            aborted[1].submitted_ns
        ),
        (11, Kind::FlushCache, false, 200)
    );
    Ok(())
}
