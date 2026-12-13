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

#[path = "../examples/powered_reo_receipt/wire.rs"]
mod powered_receipt_wire;

fn nz(value: u64) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(value).ok_or(Error::InvalidAllocation)
}
fn boot(device: u64, generation: u64) -> Result<BootIdentity, Error> {
    Ok(BootIdentity {
        device: nz(device)?,
        generation: nz(generation)?,
    })
}
fn cache_block(
    identity: BootIdentity,
    word: u32,
) -> Result<wireless_ath12k::dp_hw::observation::ReoCacheBlock, Error> {
    wireless_ath12k::dp_hw::observation::ReoCacheBlock::read(identity, |register| {
        if register.offset == 0xa3_8d48 {
            Ok(word)
        } else {
            Err(())
        }
    })
    .map_err(|_| Error::WrongState)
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
fn cache_retirement_prepares_all_old_statuses_and_keeps_all_owners() -> Result<(), Error> {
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
    ring.begin_cache_prepare(1_000)?;
    let advance = |ring: &mut CommandRing<_, _, _>, now| {
        ring.advance_cache_retirement(now, cache_block(identity, 0)?, Backend::cache_write)
            .map_err(|_| Error::WrongState)
    };
    assert!(!ring.cache_prepare_progress(200)?);
    backend.0.borrow_mut().remote = 0;
    assert!(!ring.cache_prepare_progress(201)?);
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
    assert!(!ring.cache_prepare_progress(204)?);
    ring.cache_retirement_status(identity, status(1, Kind::UpdateQueue, 0, 0)?, 205)?;
    assert!(ring.published_owner(&10));
    assert!(!ring.cache_prepare_progress(206)?);
    assert!(
        ring.begin_cache_retirement(cache_block(identity, 0)?, 0x515c_d000, 1_000)
            .is_err()
    );
    ring.cache_retirement_status(identity, status(2, Kind::FlushCache, 0, 0)?, 207)?;
    assert!(!ring.cache_prepare_progress(208)?);
    ring.cache_retirement_status(identity, status(3, Kind::FlushCache, 0, 0)?, 209)?;
    assert!(ring.cache_prepare_progress(210)?);
    let target = 0xab_1234_5680;
    ring.begin_cache_retirement(cache_block(identity, 0)?, target, 1_000)?;
    assert_eq!(
        ring.begin_cache_retirement(cache_block(identity, 0)?, target + 128, 1_000),
        Err(Error::WrongState)
    );
    assert_eq!(advance(&mut ring, 211)?, CacheProgress::Waiting);
    {
        let wire = backend.0.borrow();
        assert_eq!(wire.retirement_writes.len(), 1);
        assert_eq!(wire.retirement_writes[0].0, 0);
        let entry = wire.retirement_writes[0].1;
        assert_eq!(&entry[8..12], &[1, 0, 1, 0]);
        assert_eq!(&entry[12..20], &[0x80, 0x56, 0x34, 0x12, 0xab, 0x40, 0, 0]);
        assert_eq!(wire.published, [24, 0, 12]);
    }
    // No original queue owner is released, despite consuming all old
    // statuses before taking the physical baseline and publishing.
    assert_eq!(advance(&mut ring, 212)?, CacheProgress::Waiting);
    ring.cache_retirement_status(identity, status(1, Kind::FlushCache, 0, 0)?, 213)?;
    let CacheProgress::Complete(receipt) = advance(&mut ring, 2_000)? else {
        return Err(Error::WrongState);
    };
    assert_eq!(receipt.boot(), identity);
    assert_eq!(receipt.status().number().get(), 1);
    assert_eq!(receipt.attempt().submitted_ns, 211);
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
        ring.begin_cache_prepare(500)?;
        assert!(ring.cache_prepare_progress(0)?);
        ring.begin_cache_retirement(cache_block(identity, 0)?, 0x515c_d000, 500)?;
        let advance = ring
            .advance_cache_retirement(100, cache_block(identity, 0)?, Backend::cache_write)
            .map_err(|_| Error::WrongState)?;
        assert_eq!(advance, CacheProgress::Waiting);
        // Reentry must not extend the original deadline.
        ring.begin_cache_retirement(cache_block(identity, 0)?, 0x515c_d000, 50_000)?;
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

        assert_eq!(
            ring.begin_cache_retirement(cache_block(identity, 0)?, 0x515c_d000, 100_000),
            Err(expected)
        );
        assert!(
            matches!(ring.advance_cache_retirement(501, cache_block(identity, 0)?, Backend::cache_write),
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
    assert_eq!(ring.begin_cache_prepare(500), Err(Error::WrongState));
    assert_eq!(ring.publish(), 0);
    assert_eq!(backend.0.borrow().published, [] as [u32; 0]);
    assert_eq!(
        backend.0.borrow().retirement_writes,
        [] as [(u32, [u8; 48]); 0]
    );

    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut pending: [Option<Pending<u32>>; 3] = core::array::from_fn(|_| None);
    let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
    ring.begin_cache_prepare(500)?;
    assert!(ring.cache_prepare_progress(0)?);
    ring.begin_cache_retirement(cache_block(identity, 0)?, 0x515c_d000, 500)?;
    ring.advance_cache_retirement(100, cache_block(identity, 0)?, Backend::cache_write)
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
    ring.begin_cache_prepare(500)?;
    assert!(ring.cache_prepare_progress(0)?);
    ring.begin_cache_retirement(cache_block(identity, 0)?, 0x515c_d000, 500)?;
    backend.0.borrow_mut().fail_cache_write = true;
    assert!(matches!(
        ring.advance_cache_retirement(100, cache_block(identity, 0)?, Backend::cache_write),
        Err(CacheAdvanceError::Descriptor(DescriptorError::Write(
            Error::WrongState
        )))
    ));
    assert_eq!(ring.cache_attempt(), None);
    assert_eq!(backend.0.borrow().published, [] as [u32; 0]);
    backend.0.borrow_mut().fail_cache_write = false;
    ring.begin_cache_retirement(cache_block(identity, 0)?, 0x515c_d000, 50_000)?;
    assert_eq!(
        ring.advance_cache_retirement(200, cache_block(identity, 0)?, Backend::cache_write)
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

struct ProbeRadio {
    identity: BootIdentity,
    ring: CommandRing<Backend, (), Vec<Option<Pending<()>>>>,
    backend: Backend,
    observed: wireless_ath12k::dp_hw::observation::ReoCacheBlock,
}

impl ProbeRadio {
    fn new(device: u64, blocks: u32) -> Result<Self, Error> {
        let identity = boot(device, 1)?;
        let backend = Backend::default();
        let source = Source::new(Geometry::new(3, 48)?, backend.clone());
        let pending = (0..3).map(|_| None).collect::<Vec<_>>();
        let mut ring = CommandRing::new(identity, &mut Some((source, pending)))?;
        ring.begin_cache_prepare(100)?;
        assert!(ring.cache_prepare_progress(0)?);
        Ok(Self {
            identity,
            ring,
            backend,
            observed: cache_block(identity, blocks)?,
        })
    }

    fn flush(
        &mut self,
        original: wireless_ath12k::dp_hw::observation::ReoCacheBlock,
        now: u64,
        deadline: u64,
    ) -> Result<wireless_ath12k::reo::CacheProgress, Error> {
        self.ring.begin_cache_retirement(
            original,
            0x515c_c000 + 4096 * self.identity.device.get(),
            deadline,
        )?;
        self.ring
            .advance_cache_retirement(now, self.observed, Backend::cache_write)
            .map_err(|error| cache_advance_failure(&error))
    }

    fn restore(
        &mut self,
        now: u64,
        deadline: u64,
    ) -> Result<wireless_ath12k::reo::RestoreProgress, Error> {
        self.ring
            .advance_cache_unblock(now, deadline, self.observed, Backend::cache_write)
            .map_err(|error| cache_advance_failure(&error))
    }

    fn revalidate(&mut self) -> Result<wireless_ath12k::reo::CacheRestore, Error> {
        self.ring.revalidate_cache_restored(self.observed)
    }

    fn status(&mut self, kind: Kind, result: u8, detail: u32, now: u64) -> Result<(), Error> {
        let attempt = self.ring.cache_attempt().ok_or(Error::WrongState)?;
        self.complete_status(status(attempt.number.get(), kind, result, detail)?, now)
    }

    fn complete_status(&mut self, status: Status, now: u64) -> Result<(), Error> {
        let remote = *self
            .backend
            .0
            .borrow()
            .published
            .last()
            .ok_or(Error::WrongState)?;
        self.backend.0.borrow_mut().remote = remote;
        self.ring
            .cache_retirement_status(self.identity, status, now)
    }

    fn observe(&mut self, word: u32) -> Result<(), Error> {
        self.observed = cache_block(self.identity, word)?;
        Ok(())
    }

    fn writes(&self) -> usize {
        self.backend.0.borrow().retirement_writes.len()
    }
}

const fn cache_advance_failure(error: &wireless_ath12k::reo::CacheAdvanceError<Error>) -> Error {
    match error {
        wireless_ath12k::reo::CacheAdvanceError::State(error) => *error,
        wireless_ath12k::reo::CacheAdvanceError::Descriptor(_) => Error::WrongState,
    }
}

fn probe_step(
    probe: &mut wireless_ath12k::reo::CacheProbe<Error>,
    radios: &RefCell<[ProbeRadio; 2]>,
    now: u64,
) -> wireless_ath12k::reo::ProbeProgress {
    probe.advance(
        now,
        |member, original, deadline| radios.borrow_mut()[member].flush(original, now, deadline),
        |member, deadline| radios.borrow_mut()[member].restore(now, deadline),
    )
}

#[test]
fn paired_cache_probe_restores_successful_peer_even_if_other_flush_fails_or_times_out()
-> Result<(), Error> {
    use wireless_ath12k::reo::{CacheProbe, MemberResult, ProbeFailure, ProbeProgress};
    for peer_fails in [false, true] {
        let radios = RefCell::new([ProbeRadio::new(1, 5)?, ProbeRadio::new(2, 2)?]);
        let original = radios.borrow().each_ref().map(|radio| radio.observed);
        let mut probe = CacheProbe::new(original, 100, 100).ok_or(Error::WrongState)?;
        assert_eq!(probe_step(&mut probe, &radios, 1), ProbeProgress::Waiting);
        {
            let mut radios = radios.borrow_mut();
            assert_eq!(radios.each_ref().map(ProbeRadio::writes), [1, 1]);
            radios[0].status(Kind::FlushCache, 0, 0, 2)?;
            radios[0].observe(0x15)?;
            if peer_fails {
                assert_eq!(
                    radios[1].status(Kind::FlushCache, 1, 0, 2),
                    Err(Error::CacheFlushFailed)
                );
            }
        }
        assert_eq!(probe_step(&mut probe, &radios, 3), ProbeProgress::Waiting);
        assert_eq!(radios.borrow().each_ref().map(ProbeRadio::writes), [1, 1]);
        if !peer_fails {
            assert_eq!(probe_step(&mut probe, &radios, 100), ProbeProgress::Waiting);
        }
        // The successful original member gets a fresh rollback budget,
        // even after the initial shared flush deadline has expired.
        assert_eq!(probe_step(&mut probe, &radios, 101), ProbeProgress::Waiting);
        {
            let mut radios = radios.borrow_mut();
            assert_eq!(radios.each_ref().map(ProbeRadio::writes), [2, 1]);
            let command = radios[0].backend.0.borrow().retirement_writes[1].1;
            assert_eq!(&command[..4], &0xa238_u32.to_le_bytes());
            assert_eq!(command[12], 1);
            radios[0].status(Kind::UnblockEntireCache, 0, 2, 102)?;
        }
        assert_eq!(probe_step(&mut probe, &radios, 103), ProbeProgress::Waiting);
        radios.borrow_mut()[0].observe(5)?;
        assert_eq!(probe_step(&mut probe, &radios, 104), ProbeProgress::Failed);
        let Some(MemberResult::Restored(receipt)) = probe.result(0) else {
            return Err(Error::WrongState);
        };
        assert_eq!(receipt.original(), original[0]);
        assert_eq!(receipt.status().kind(), Kind::UnblockEntireCache);
        assert_eq!(
            probe.result(1),
            Some(&MemberResult::Failed {
                flush: None,
                reason: if peer_fails {
                    ProbeFailure::Access(Error::CacheFlushFailed)
                } else {
                    ProbeFailure::Deadline
                },
            })
        );
        assert_eq!(probe_step(&mut probe, &radios, 1000), ProbeProgress::Failed);
        assert_eq!(radios.borrow().each_ref().map(ProbeRadio::writes), [2, 1]);
        assert!(probe.restored().is_none());
    }
    Ok(())
}

#[test]
fn cache_probe_rejects_rebased_block_state_and_wrong_unblock_status() -> Result<(), Error> {
    use wireless_ath12k::reo::{CacheProgress, RestoreProgress};
    for fault in [0, 1, 2, 3, 4] {
        let mut radio = ProbeRadio::new(1, 5)?;
        let original = radio.observed;
        radio
            .ring
            .begin_cache_retirement(original, 0x515c_d000, 100)?;
        if fault == 0 {
            radio.observe(6)?;
            assert_eq!(radio.flush(original, 1, 100), Err(Error::CacheBlockChanged));
            assert_eq!(radio.writes(), 0);
            continue;
        }
        assert_eq!(radio.flush(original, 1, 100)?, CacheProgress::Waiting);
        radio.status(Kind::FlushCache, 0, 0, 2)?;
        let flush = radio.ring.cache_flush_receipt().ok_or(Error::WrongState)?;
        if fault == 1 {
            radio.observe(0x16)?;
            assert_eq!(radio.restore(3, 100), Err(Error::CacheBlockChanged));
            assert_eq!(radio.writes(), 1);
            assert_eq!(radio.ring.cache_flush_receipt(), Some(flush));
            continue;
        }
        if fault == 2 {
            assert_eq!(radio.restore(3, 10)?, RestoreProgress::Waiting);
            assert_eq!(radio.restore(10, 100), Err(Error::RetirementTimeout));
            assert_eq!(radio.writes(), 1);
            continue;
        }
        radio.observe(0x15)?;
        assert_eq!(radio.restore(3, 10)?, RestoreProgress::Waiting);
        if fault == 3 {
            // Uniform SUCCESS with resource-specific subtype is not a
            // successful whole-cache restoration.
            assert_eq!(
                radio.status(Kind::UnblockEntireCache, 0, 0, 4),
                Err(Error::CacheUnblockFailed)
            );
            radio.observe(5)?;
            assert_eq!(radio.restore(5, 100), Err(Error::CacheUnblockFailed));
        } else {
            radio.status(Kind::UnblockEntireCache, 0, 2, 4)?;
            radio.observe(4)?;
            assert_eq!(radio.restore(5, 100), Err(Error::CacheBlockChanged));
        }
        assert_eq!(radio.writes(), 2);
        assert_eq!(radio.ring.cache_flush_receipt(), Some(flush));
        assert_eq!(radio.ring.publish(), 0);
    }
    Ok(())
}

// Use the original CommandRing and paired CacheProbe receipts, not
// manufactured Debug structs, to bind the physical log grammar to the
// host parser. Only the diagnostic transport is observed here.
fn verify_member_log(
    slot: usize,
    receipt: wireless_ath12k::reo::CacheRestore,
) -> Result<(), Error> {
    use powered_receipt_wire as wire;
    let flush = receipt.flush();
    let boot = flush.boot();
    let binding = wire::binding(&format!(
        "{boot:?} group=7 slot={slot} complete={}",
        slot == 1
    ))
    .map_err(|_| Error::WrongState)?;
    assert_eq!(binding.boot.device, boot.device);
    assert_eq!(binding.boot.generation, boot.generation);
    assert_eq!(binding.group, 7);
    assert_eq!(binding.slot, slot);
    assert_eq!(binding.complete, slot == 1);

    let body = format!("{slot} receipt={receipt:?}");
    let line = format!(
        "wireless_ath12k_powered_diagnostic: Wave7 powered REO member restored: slot={body}\n"
    );
    assert!(line.len() < 1024);
    let (observed_slot, restored) = wire::member(&body).map_err(|_| Error::WrongState)?;
    assert_eq!(observed_slot, slot);
    assert_eq!(restored.block, receipt.original().raw());

    for (attempt, status, now, kind, expected) in [
        (
            flush.attempt(),
            flush.status(),
            2,
            wire::Kind::Flush,
            "flush",
        ),
        (
            receipt.attempt(),
            receipt.status(),
            5,
            wire::Kind::Unblock,
            "unblock",
        ),
    ] {
        let input = format!(
            "{boot:?} attempt={:?} observed_ns={now} status={status:?}",
            Some(attempt)
        );
        let observed = wire::observation(&input).map_err(|_| Error::WrongState)?;
        assert_eq!(observed.command, restored.commands[kind.index()]);
        assert_eq!(observed.command.status.kind.name(), expected);
        assert_eq!(
            observed.command.status.word,
            status.cache_detail().ok_or(Error::WrongState)?.word
        );
        assert_eq!(observed.command.status.timestamp, status.timestamp());
        assert_eq!(observed.command.status.execution_us, status.execution_us());
        assert_eq!(observed.observed, now);
    }
    Ok(())
}

#[test]
fn successful_pair_requires_both_exact_original_restorations() -> Result<(), Error> {
    use wireless_ath12k::reo::{CacheProbe, ProbeProgress};
    let radios = RefCell::new([ProbeRadio::new(1, 5)?, ProbeRadio::new(2, 2)?]);
    let original = radios.borrow().each_ref().map(|radio| radio.observed);
    assert!(CacheProbe::<Error>::new([original[0]; 2], 100, 100).is_none());
    assert!(
        CacheProbe::<Error>::new([original[0], cache_block(boot(2, 1)?, 0x12)?], 100, 100)
            .is_none()
    );
    let mut probe = CacheProbe::new(original, 100, 100).ok_or(Error::WrongState)?;
    assert_eq!(probe_step(&mut probe, &radios, 1), ProbeProgress::Waiting);
    {
        let mut radios = radios.borrow_mut();
        for (radio, value) in radios.iter_mut().zip([0x15, 0x12]) {
            radio.status(Kind::FlushCache, 0, 0, 2)?;
            radio.observe(value)?;
        }
    }
    assert_eq!(probe_step(&mut probe, &radios, 3), ProbeProgress::Waiting);
    assert_eq!(probe_step(&mut probe, &radios, 4), ProbeProgress::Waiting);
    {
        let mut radios = radios.borrow_mut();
        radios[0].status(Kind::UnblockEntireCache, 0, 2, 5)?;
        radios[0].observe(5)?;
        radios[1].status(Kind::UnblockEntireCache, 0, 2, 5)?;
    }
    assert_eq!(probe_step(&mut probe, &radios, 6), ProbeProgress::Waiting);
    assert!(probe.restored().is_none());
    radios.borrow_mut()[1].observe(2)?;
    assert_eq!(probe_step(&mut probe, &radios, 7), ProbeProgress::Restored);
    let receipts = probe.restored().ok_or(Error::WrongState)?;
    assert_eq!(receipts.map(|receipt| receipt.original()), original);
    // Verify the exact original Rust Debug values emitted by the
    // kernel, including the paired member-specific status and block word.
    for (slot, receipt) in receipts.into_iter().enumerate() {
        verify_member_log(slot, *receipt)?;
    }
    assert_eq!(radios.borrow().each_ref().map(ProbeRadio::writes), [2, 2]);
    assert_eq!(
        probe_step(&mut probe, &radios, 1000),
        ProbeProgress::Restored
    );
    Ok(())
}

const ADDRESSED_CAPTURE: &str = include_str!("fixtures/wave7-reo-addressed-success.txt");

fn captured_commands() -> Result<Vec<Vec<u8>>, Error> {
    ADDRESSED_CAPTURE
        .lines()
        .filter_map(|line| line.split_once(" bytes=["))
        .map(|(_, words)| {
            words
                .strip_suffix(']')
                .ok_or(Error::WrongState)?
                .split(", ")
                .map(|word| u8::from_str_radix(word, 16).map_err(|_| Error::WrongState))
                .collect()
        })
        .collect()
}

fn captured_cache_statuses() -> Result<Vec<(u64, Status)>, Error> {
    use powered_receipt_wire as wire;
    ADDRESSED_CAPTURE
        .lines()
        .filter_map(|line| line.strip_prefix("Wave7 REO cache status: boot="))
        .map(|line| {
            let capture = wire::observation(line).map_err(|_| Error::WrongState)?;
            let raw = capture.command.status;
            let kind = match raw.kind {
                wire::Kind::Flush => Kind::FlushCache,
                wire::Kind::Unblock => Kind::UnblockEntireCache,
            };
            // The log preserves decoded fields, not the unused status tail.
            let mut prefix = [0; 12];
            let header = u32::from(raw.number.get()) | (u32::from(raw.execution_us) << 16);
            prefix[..4].copy_from_slice(&header.to_le_bytes());
            prefix[4..8].copy_from_slice(&raw.timestamp.to_le_bytes());
            prefix[8..].copy_from_slice(&raw.word.to_le_bytes());
            Ok((
                capture.command.boot.device.get(),
                Status::parse(kind.status_tag(), &prefix)?,
            ))
        })
        .collect()
}

#[test]
fn addressed_pair_replays_observed_physical_command_and_status_fields() -> Result<(), Error> {
    use wireless_ath12k::reo::{CacheProbe, ProbeProgress};
    let radios = RefCell::new([ProbeRadio::new(1, 0)?, ProbeRadio::new(2, 0)?]);
    let original = radios.borrow().each_ref().map(|radio| radio.observed);
    let mut probe = CacheProbe::new(original, 100, 100).ok_or(Error::WrongState)?;
    let commands = captured_commands()?;
    let statuses = captured_cache_statuses()?;
    assert_eq!(commands.len(), 2);
    assert_eq!(statuses.len(), 4);
    assert_eq!(probe_step(&mut probe, &radios, 1), ProbeProgress::Waiting);
    {
        let mut radios = radios.borrow_mut();
        for (index, radio) in radios.iter_mut().enumerate() {
            assert_eq!(
                radio.backend.0.borrow().retirement_writes[0].1.as_slice(),
                commands[index]
            );
            let (device, status) = statuses[index];
            assert_eq!(device, radio.identity.device.get());
            assert_eq!(status.kind(), Kind::FlushCache);
            radio.complete_status(status, 2)?;
            // Model the independently checked hardware block readback.
            radio.observe(0x10)?;
        }
    }
    assert_eq!(probe_step(&mut probe, &radios, 3), ProbeProgress::Waiting);
    assert_eq!(probe_step(&mut probe, &radios, 4), ProbeProgress::Waiting);
    {
        let mut radios = radios.borrow_mut();
        for (index, radio) in radios.iter_mut().enumerate() {
            let (device, status) = statuses[index + 2];
            assert_eq!(device, radio.identity.device.get());
            assert_eq!(status.kind(), Kind::UnblockEntireCache);
            radio.complete_status(status, 5)?;
            radio.observe(0)?;
        }
    }
    assert_eq!(probe_step(&mut probe, &radios, 6), ProbeProgress::Restored);
    assert_eq!(
        probe
            .restored()
            .ok_or(Error::WrongState)?
            .map(|receipt| receipt.original()),
        original
    );
    assert_eq!(radios.borrow().each_ref().map(ProbeRadio::writes), [2, 2]);
    Ok(())
}

#[test]
fn cache_prepare_timeout_retains_original_owners_and_never_takes_a_baseline() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    let backend = Backend::default();
    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut pending: [Option<Pending<u32>>; 3] = core::array::from_fn(|_| None);
    let mut ring = CommandRing::new(identity, &mut Some((source, pending.as_mut_slice())))?;
    ring.stage(Kind::FlushCache, Some(99), 1, Backend::encode)
        .map_err(|_| Error::WrongState)?;
    assert_eq!(ring.publish(), 1);
    ring.begin_cache_prepare(100)?;
    backend.0.borrow_mut().remote = 12;
    assert!(!ring.cache_prepare_progress(99)?);
    ring.begin_cache_prepare(1000)?;
    assert_eq!(
        ring.cache_prepare_progress(100),
        Err(Error::RetirementTimeout)
    );
    assert_eq!(
        ring.begin_cache_retirement(cache_block(identity, 0)?, 0x515c_d000, 1000),
        Err(Error::RetirementTimeout)
    );
    assert!(ring.published_owner(&99));
    assert_eq!(
        backend.0.borrow().retirement_writes,
        [] as [(u32, [u8; 48]); 0]
    );
    assert_eq!(ring.publish(), 0);
    Ok(())
}

#[test]
fn restored_cache_waits_for_original_unblock_source_consumption() -> Result<(), Error> {
    use wireless_ath12k::reo::{CacheProgress, RestoreProgress};
    for consume in [false, true] {
        let mut radio = ProbeRadio::new(1, 5)?;
        let original = radio.observed;
        assert_eq!(radio.flush(original, 1, 100)?, CacheProgress::Waiting);
        radio.status(Kind::FlushCache, 0, 0, 2)?;
        radio.observe(0x15)?;
        // A recheck cannot start an unblock or change the earlier flush.
        assert_eq!(radio.revalidate(), Err(Error::WrongState));
        assert_eq!(radio.writes(), 1);
        assert_eq!(radio.restore(3, 10)?, RestoreProgress::Waiting);
        assert_eq!(radio.revalidate(), Err(Error::WrongState));
        let attempt = radio.ring.cache_attempt().ok_or(Error::WrongState)?;
        // Independent source-tail publication can lag the status and
        // physical cache block word. Neither is a consumed-source proof.
        let old_tail = radio.backend.0.borrow().remote;
        radio.status(Kind::UnblockEntireCache, 0, 2, 4)?;
        let final_tail = radio.backend.0.borrow().remote;
        radio.backend.0.borrow_mut().remote = old_tail;
        radio.observe(5)?;
        assert_eq!(radio.restore(5, 100)?, RestoreProgress::Waiting);
        assert_eq!(radio.writes(), 2);
        if consume {
            radio.backend.0.borrow_mut().remote = final_tail;
            let RestoreProgress::Complete(receipt) = radio.restore(9, 100)? else {
                return Err(Error::WrongState);
            };
            assert_eq!(receipt.attempt(), attempt);
            assert_eq!(receipt.original(), original);
            assert_eq!(radio.revalidate()?, receipt);
        } else {
            assert_eq!(radio.restore(10, 100), Err(Error::RetirementTimeout));
            radio.backend.0.borrow_mut().remote = final_tail;
            assert_eq!(radio.restore(11, 100), Err(Error::RetirementTimeout));
        }
        assert_eq!(radio.writes(), 2);
    }
    Ok(())
}

#[test]
fn paired_revalidation_rejects_late_status_or_changed_readback_permanently() -> Result<(), Error> {
    use wireless_ath12k::reo::{CacheProbe, MemberResult, ProbeFailure, ProbeProgress};
    for fault in 0..3 {
        let radios = RefCell::new([ProbeRadio::new(1, 5)?, ProbeRadio::new(2, 2)?]);
        let original = radios.borrow().each_ref().map(|radio| radio.observed);
        let mut probe = CacheProbe::new(original, 100, 100).ok_or(Error::WrongState)?;
        assert_eq!(probe_step(&mut probe, &radios, 1), ProbeProgress::Waiting);
        {
            let mut radios = radios.borrow_mut();
            for (radio, value) in radios.iter_mut().zip([0x15, 0x12]) {
                radio.status(Kind::FlushCache, 0, 0, 2)?;
                radio.observe(value)?;
            }
        }
        assert_eq!(probe_step(&mut probe, &radios, 3), ProbeProgress::Waiting);
        assert_eq!(probe_step(&mut probe, &radios, 4), ProbeProgress::Waiting);
        {
            let mut radios = radios.borrow_mut();
            for (radio, word) in radios.iter_mut().zip([5, 2]) {
                radio.status(Kind::UnblockEntireCache, 0, 2, 5)?;
                radio.observe(word)?;
            }
        }
        assert_eq!(probe_step(&mut probe, &radios, 6), ProbeProgress::Restored);
        let receipts = probe
            .restored()
            .ok_or(Error::WrongState)?
            .map(|receipt| *receipt);
        assert!(probe.revalidate(|member| radios.borrow_mut()[member].revalidate()));
        let reason = match fault {
            0 => {
                radios.borrow_mut()[0].observe(0x15)?;
                Error::CacheBlockChanged
            }
            1 => {
                let error = radios.borrow_mut()[0].status(Kind::UnblockEntireCache, 0, 2, 8);
                assert_eq!(error, Err(Error::UnmatchedStatus));
                Error::UnmatchedStatus
            }
            _ => {
                // Both commands already consumed; a backwards remote
                // cursor is impossible even with the correct block word.
                radios.borrow_mut()[0].backend.0.borrow_mut().remote = 12;
                Error::Ring(wireless_ath12k::srng::Error::RemoteAdvancedBeyondPublished)
            }
        };
        let observed = Cell::new(0);
        assert!(!probe.revalidate(|member| {
            observed.set(observed.get() | (1 << member));
            radios.borrow_mut()[member].revalidate()
        }));
        assert_eq!(observed.get(), 3); // Recheck both original members.
        assert_eq!(
            probe.result(0),
            Some(&MemberResult::Invalidated {
                restoration: receipts[0],
                reason: ProbeFailure::Access(reason),
            })
        );
        assert_eq!(probe.result(1), Some(&MemberResult::Restored(receipts[1])));
        radios.borrow_mut()[0].observe(5)?;
        assert!(!probe.revalidate(|_| Err(Error::WrongState)));
        assert_eq!(probe_step(&mut probe, &radios, 10), ProbeProgress::Failed);
        assert!(probe.restored().is_none());
        assert_eq!(radios.borrow().each_ref().map(ProbeRadio::writes), [2, 2]);
    }
    Ok(())
}
