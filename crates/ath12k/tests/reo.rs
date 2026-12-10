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
    retirement_writes: Vec<(u32, [u8; 48])>,
    fail_cache_write: bool,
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
    fn cache_write(&mut self, slot: Slot, bytes: &[u8; 48]) -> Result<(), Error> {
        let mut state = self.0.borrow_mut();
        if state.fail_cache_write {
            return Err(Error::WrongState);
        }
        state.retirement_writes.push((slot.index(), *bytes));
        Ok(())
    }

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
    let mut ring = Some(ring);
    assert_eq!(
        CommandRing::drain_quiesced(
            &mut ring,
            stale.quiesced().ok_or(Error::WrongState)?,
            |owner| aborted.push(owner)
        )
        .err(),
        Some(Error::WrongBoot)
    );
    assert!(ring.is_some());
    assert!(aborted.is_empty());
    let current = quiescence::fenced(identity).map_err(|_| Error::WrongState)?;
    CommandRing::drain_quiesced(
        &mut ring,
        current.quiesced().ok_or(Error::WrongState)?,
        |owner| aborted.push(owner),
    )?;
    assert!(ring.is_none());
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

#[test]
fn cache_retirement_reuses_only_correlated_slot_and_keeps_all_old_owners() -> Result<(), Error> {
    use wireless_ath12k::reo::CacheProgress;
    let identity = boot(1, 1)?;
    let backend = Backend::default();
    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut pending: [Option<Pending<u32>>; 3] = core::array::from_fn(|_| None);
    let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
    for (owner, kind) in [(10, Kind::UpdateQueue), (20, Kind::FlushCache)] {
        ring.stage(kind, Some(owner), 100, Backend::encode)
            .map_err(|_| Error::WrongState)?;
    }
    assert_eq!(ring.publish(), 2);
    backend.0.borrow_mut().remote = 24;
    ring.refresh()?;
    ring.stage(Kind::FlushCache, Some(30), 110, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(ring.publish(), 1);
    // The next command wraps to slot zero, whose original owner is
    // still waiting for a terminal status.
    ring.begin_cache_retirement(1_000)?;
    let advance = |ring: &mut CommandRing<_, _, _>, now| {
        ring.advance_cache_retirement(now, Backend::cache_write)
            .map_err(|_| Error::WrongState)
    };
    assert_eq!(advance(&mut ring, 200)?, CacheProgress::Waiting);
    backend.0.borrow_mut().remote = 0;
    assert_eq!(advance(&mut ring, 201)?, CacheProgress::Waiting);
    assert_eq!(
        backend.0.borrow().retirement_writes,
        [] as [(u32, [u8; 48]); 0]
    );
    assert!(matches!(
        ring.complete(identity, status(1, Kind::UpdateQueue, 0, 0)?),
        Err(Error::WrongState)
    ));
    let denied = ring
        .stage(Kind::UpdateQueue, Some(40), 202, Backend::encode)
        .err()
        .ok_or(Error::WrongState)?;
    assert_eq!(denied.owner, Some(40));
    assert!(matches!(
        denied.reason,
        StageFailure::State(Error::WrongState)
    ));
    assert_eq!(ring.publish(), 0);

    // Foreign status cannot release slot one. Its original terminal
    // result makes the physical slot usable but keeps the old owner.
    assert_eq!(
        ring.cache_retirement_status(boot(1, 2)?, status(1, Kind::UpdateQueue, 0, 0)?, 203),
        Err(Error::WrongBoot)
    );
    assert_eq!(advance(&mut ring, 204)?, CacheProgress::Waiting);
    ring.cache_retirement_status(identity, status(1, Kind::UpdateQueue, 0, 0)?, 205)?;
    assert!(ring.published_owner(&10));
    assert_eq!(advance(&mut ring, 206)?, CacheProgress::Waiting);
    {
        let wire = backend.0.borrow();
        assert_eq!(wire.retirement_writes.len(), 1);
        assert_eq!(wire.retirement_writes[0].0, 0);
        let entry = wire.retirement_writes[0].1;
        assert_eq!(&entry[8..12], &[1, 0, 1, 0]);
        assert_eq!(&entry[12..20], &[0, 0, 0, 0, 0, 0x40, 0, 0]);
        assert_eq!(wire.published, [24, 0, 12]);
    }
    // A previous queue's successful cache status cannot complete the
    // entire-cache operation. All old owners remain until the fence.
    ring.cache_retirement_status(identity, status(2, Kind::FlushCache, 0, 0)?, 207)?;
    assert_eq!(advance(&mut ring, 208)?, CacheProgress::Waiting);
    ring.cache_retirement_status(identity, status(1, Kind::FlushCache, 0, 0)?, 209)?;
    let CacheProgress::Complete(receipt) = advance(&mut ring, 2_000)? else {
        return Err(Error::WrongState);
    };
    assert_eq!(receipt.boot(), identity);
    assert_eq!(receipt.status().number().get(), 1);
    assert_eq!(receipt.attempt().submitted_ns, 206);
    assert_eq!(receipt.attempt().deadline_ns, 1_000);

    assert_eq!(receipt.status().outcome(), Outcome::Success);
    assert_eq!(backend.0.borrow().retirement_writes.len(), 1);
    assert!(ring.published_owner(&10) && ring.published_owner(&20) && ring.published_owner(&30));

    let mut aborted = Vec::new();
    let proof = quiescence::fenced(identity).map_err(|_| Error::WrongState)?;
    let mut ring = Some(ring);
    CommandRing::drain_quiesced(
        &mut ring,
        proof.quiesced().ok_or(Error::WrongState)?,
        |owner| {
            aborted.push(owner.owner);
        },
    )?;
    assert!(ring.is_none());
    assert_eq!(aborted, [10, 20, 30]);
    Ok(())
}

#[test]
fn cache_retirement_timeout_and_failed_status_are_terminal_without_republication()
-> Result<(), Error> {
    use wireless_ath12k::reo::{CacheAdvanceError, CacheProgress};
    let identity = boot(1, 1)?;
    for (result, expected) in [
        (None, Error::RetirementTimeout),
        (Some(1), Error::CacheFlushFailed),
    ] {
        let backend = Backend::default();
        let source = Source::new(Geometry::new(3, 48)?, backend.clone());
        let mut pending: [Option<Pending<u32>>; 3] = core::array::from_fn(|_| None);
        let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
        ring.begin_cache_retirement(500)?;
        let advance = ring
            .advance_cache_retirement(100, Backend::cache_write)
            .map_err(|_| Error::WrongState)?;
        assert_eq!(advance, CacheProgress::Waiting);
        // Reentry must not extend the original deadline.
        ring.begin_cache_retirement(50_000)?;
        let terminal = match result {
            Some(flush) => {
                ring.cache_retirement_status(identity, status(1, Kind::FlushCache, 0, flush)?, 200)
            }
            None => ring.cache_retirement_status(identity, status(1, Kind::FlushCache, 0, 0)?, 500),
        };
        assert_eq!(terminal, Err(expected));
        let attempt = ring.cache_attempt().ok_or(Error::WrongState)?;
        assert_eq!(attempt.number.get(), 1);
        assert_eq!(attempt.submitted_ns, 100);
        assert_eq!(attempt.deadline_ns, 500);
        assert_eq!(
            ring.cache_status().map(Status::outcome),
            result.map(|_| Outcome::Failed)
        );

        assert_eq!(ring.begin_cache_retirement(100_000), Err(expected));
        assert!(
            matches!(ring.advance_cache_retirement(501, Backend::cache_write),
            Err(CacheAdvanceError::State(error)) if error == expected)
        );
        assert_eq!(
            ring.cache_retirement_status(identity, status(1, Kind::FlushCache, 0, 0)?, 501),
            Err(expected)
        );
        assert_eq!(backend.0.borrow().retirement_writes.len(), 1);
        assert_eq!(backend.0.borrow().published, [12]);
    }
    Ok(())
}

#[test]
fn cache_retirement_never_publishes_private_queue_descriptors_or_wrong_status() -> Result<(), Error>
{
    let identity = boot(1, 1)?;
    let backend = Backend::default();
    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut pending: [Option<Pending<u32>>; 3] = core::array::from_fn(|_| None);
    let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
    ring.stage(Kind::UpdateQueue, Some(10), 100, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(ring.begin_cache_retirement(500), Err(Error::WrongState));
    assert_eq!(ring.publish(), 0);
    assert_eq!(backend.0.borrow().published, [] as [u32; 0]);
    assert_eq!(
        backend.0.borrow().retirement_writes,
        [] as [(u32, [u8; 48]); 0]
    );

    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut pending: [Option<Pending<u32>>; 3] = core::array::from_fn(|_| None);
    let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
    ring.begin_cache_retirement(500)?;
    ring.advance_cache_retirement(100, Backend::cache_write)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(
        ring.cache_retirement_status(identity, status(1, Kind::UpdateQueue, 0, 0)?, 200),
        Err(Error::UnmatchedStatus)
    );
    assert_eq!(
        ring.cache_retirement_status(identity, status(1, Kind::FlushCache, 0, 0)?, 201),
        Err(Error::UnmatchedStatus)
    );
    assert_eq!(backend.0.borrow().retirement_writes.len(), 1);
    Ok(())
}

#[test]
fn cache_retirement_private_write_failure_preserves_slot_and_original_deadline() -> Result<(), Error>
{
    use wireless_ath12k::reo::{CacheAdvanceError, CacheProgress, DescriptorError};
    let identity = boot(1, 1)?;
    let backend = Backend::default();
    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut pending: [Option<Pending<u32>>; 3] = core::array::from_fn(|_| None);
    let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
    ring.begin_cache_retirement(500)?;
    backend.0.borrow_mut().fail_cache_write = true;
    assert!(matches!(
        ring.advance_cache_retirement(100, Backend::cache_write),
        Err(CacheAdvanceError::Descriptor(DescriptorError::Write(
            Error::WrongState
        )))
    ));
    assert_eq!(ring.cache_attempt(), None);
    assert_eq!(backend.0.borrow().published, [] as [u32; 0]);
    backend.0.borrow_mut().fail_cache_write = false;
    ring.begin_cache_retirement(50_000)?;
    assert_eq!(
        ring.advance_cache_retirement(200, Backend::cache_write)
            .map_err(|_| Error::WrongState)?,
        CacheProgress::Waiting
    );
    let attempt = ring.cache_attempt().ok_or(Error::WrongState)?;
    assert_eq!(attempt.number.get(), 1);
    assert_eq!(attempt.deadline_ns, 500);
    assert_eq!(backend.0.borrow().published, [12]);
    assert_eq!(
        ring.cache_retirement_progress(500),
        Err(Error::RetirementTimeout)
    );
    assert_eq!(ring.cache_attempt(), Some(attempt));
    Ok(())
}
