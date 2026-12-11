// SPDX-License-Identifier: GPL-2.0-only

use core::num::{NonZeroU16, NonZeroU64};
use std::cell::RefCell;
use std::rc::Rc;
use wireless_ath12k::{
    reo::{
        self, Allocation, AllocationId, CommandHeader, CommandRing, Kind, Operation, Outcome, Peer,
        Pending, Queue, Replay, State, Ticket, Tid,
    },
    reo_wire::{self, Command, Error},
    srng::{self, Geometry, RemoteIo, Slot, Source, SourceIo},
    transport::BootIdentity,
};

fn nz(value: u16) -> Result<NonZeroU16, Error> {
    NonZeroU16::new(value).ok_or(Error::Status(reo::Error::InvalidCommandNumber))
}

fn header(number: u16, status_required: bool) -> Result<CommandHeader, Error> {
    Ok(CommandHeader {
        number: nz(number)?,
        status_required,
    })
}

#[test]
fn addressed_whole_cache_command_preserves_original_queue_address() -> Result<(), Error> {
    let address = 0xab_1234_5680;
    let bytes = (Command::FlushEntireCache {
        address: Some(address),
    })
    .encode(header(1, true)?)?;
    let expected = [
        0xa236_u32,
        0,
        0x10001,
        0x1234_5680,
        0x40ab,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    assert!(
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .zip(expected)
            .all(|(word, value)| *word == value.to_le_bytes())
    );
    assert_eq!(
        Command::FlushEntireCache {
            address: Some(address)
        }
        .kind(),
        Kind::FlushCache
    );
    for invalid in [0, address + 1, 1 << 40] {
        assert_eq!(
            (Command::FlushEntireCache {
                address: Some(invalid)
            })
            .encode(header(1, true)?),
            Err(Error::InvalidAddress)
        );
    }
    Ok(())
}

#[test]
fn exact_wave7_command_descriptors() -> Result<(), Error> {
    let address = 0xab_1234_5680;
    let cases = [
        (
            Command::FlushEntireCache { address: None },
            true,
            [0xa236, 0, 0x10001, 0, 0x4000, 0, 0],
        ),
        (
            Command::UnblockEntireCache,
            true,
            [0xa238, 0, 0x10001, 1, 0, 0, 0],
        ),
        (
            Command::QueueStats {
                address,
                clear: true,
            },
            false,
            [(281 << 1) | (40 << 10), 0, 1, 0x1234_5680, 0x1ab, 0, 0],
        ),
        (
            Command::Queue(Operation::Delete { address }),
            true,
            [
                (339 << 1) | (40 << 10),
                0,
                0x10001,
                0x1234_5680,
                0x2ab,
                0x10000,
                1,
            ],
        ),
        (
            Command::Queue(Operation::Flush {
                address,
                offset: 128,
                forward_all: false,
                bitmap_1k: false,
            }),
            true,
            [(283 << 1) | (40 << 10), 0, 0x10001, 0x1234_5680, 0xab, 0, 0],
        ),
        (
            Command::Queue(Operation::Flush {
                address,
                offset: 0,
                forward_all: true,
                bitmap_1k: true,
            }),
            true,
            [
                (283 << 1) | (40 << 10),
                0,
                0x10001,
                0x1234_5680,
                0x81ab,
                0,
                0,
            ],
        ),
    ];
    for (command, required, expected) in cases {
        let bytes = command.encode(header(1, required)?)?;
        let words = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(&words[..7], &expected);
        assert_eq!(&words[7..], &[0; 5]);
    }
    assert_eq!(
        Command::Queue(Operation::Delete { address }).encode(header(1, false)?),
        Err(Error::StatusRequired)
    );
    assert_eq!(
        (Command::FlushEntireCache { address: None }).encode(header(1, false)?),
        Err(Error::StatusRequired)
    );
    assert_eq!(
        Command::UnblockEntireCache.encode(header(1, false)?),
        Err(Error::StatusRequired)
    );
    for address in [0, 127, (1 << 40), u64::MAX] {
        assert_eq!(
            Command::QueueStats {
                address,
                clear: false
            }
            .encode(header(1, true)?),
            Err(Error::InvalidAddress)
        );
    }
    Ok(())
}

fn make_status(number: u16, kind: Kind, raw: u32, flush: u32) -> [u8; reo_wire::STATUS_BYTES] {
    let length = 104;
    let mut entry = [0; reo_wire::STATUS_BYTES];
    let tlv = u32::from(kind.status_tag()) << 1 | length << 10;
    entry[..4].copy_from_slice(&tlv.to_le_bytes());
    entry[8..12].copy_from_slice(&(u32::from(number) | (raw << 26)).to_le_bytes());
    entry[16..20].copy_from_slice(&flush.to_le_bytes());
    entry
}

#[test]
fn status_tlv_geometry_and_error_indicators() -> Result<(), Error> {
    for kind in [
        Kind::QueueStats,
        Kind::FlushCache,
        Kind::UpdateQueue,
        Kind::UnblockEntireCache,
    ] {
        let mut bytes = make_status(
            1,
            kind,
            0,
            if kind == Kind::UnblockEntireCache {
                2
            } else {
                0
            },
        );
        let status = reo_wire::decode_status(&bytes)?;
        assert_eq!(status.kind(), kind);
        assert_eq!(status.outcome(), Outcome::Success);
        for len in 0..reo_wire::STATUS_BYTES {
            assert!(reo_wire::decode_status(&bytes[..len]).is_err());
        }
        // A short declared TLV cannot borrow bytes from unused ring padding.
        bytes[..4]
            .copy_from_slice(&((u32::from(kind.status_tag()) << 1) | (4 << 10)).to_le_bytes());
        assert_eq!(
            reo_wire::decode_status(&bytes),
            Err(Error::Status(reo::Error::TruncatedStatus))
        );
    }
    let bytes = make_status(7, Kind::FlushCache, 0, 1 << 16);
    assert_eq!(reo_wire::decode_status(&bytes)?.outcome(), Outcome::Failed);
    for info in [0, 1, 3] {
        let bytes = make_status(7, Kind::UnblockEntireCache, 0, info);
        assert_eq!(reo_wire::decode_status(&bytes)?.outcome(), Outcome::Failed);
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
struct Backend(Rc<RefCell<Fake>>);
#[derive(Debug, Default)]
struct Fake {
    remote: u32,
    head: u32,
    entries: Vec<(u32, [u8; reo_wire::COMMAND_BYTES])>,
}
impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        self.0.borrow().remote
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().head = words;
    }
}
impl Backend {
    fn write(
        &mut self,
        slot: Slot,
        entry: &[u8; reo_wire::COMMAND_BYTES],
    ) -> Result<(), reo::Error> {
        let number = u16::from_le_bytes([entry[8], entry[9]]);
        if u32::from(number) != slot.index() + 1 {
            return Err(reo::Error::InvalidCommandNumber);
        }
        self.0.borrow_mut().entries.push((slot.index(), *entry));
        Ok(())
    }
    fn consume_published(&self) {
        let mut state = self.0.borrow_mut();
        state.remote = state.head;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TestError {
    State(reo::Error),
    Wire(Error),
    Ring(srng::Error),
    Stage,
}
impl From<reo::Error> for TestError {
    fn from(error: reo::Error) -> Self {
        Self::State(error)
    }
}
impl From<Error> for TestError {
    fn from(error: Error) -> Self {
        Self::Wire(error)
    }
}
impl From<srng::Error> for TestError {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}

#[test]
fn actual_retirement_commands_and_status_ring_correlate() -> Result<(), TestError> {
    let serial = NonZeroU64::new(1).ok_or(TestError::Stage)?;
    let boot = BootIdentity {
        device: serial,
        generation: serial,
    };
    let allocation = Allocation::new(
        AllocationId { boot, serial },
        0x10000,
        129,
        Peer::Link(2),
        Tid::NON_QOS,
    )?;
    let mut queue = Queue::new(allocation, 77);
    let backend = Backend::default();
    let mut pending: [Option<Pending<Ticket>>; 3] = core::array::from_fn(|_| None);
    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut ring = CommandRing::new(boot, &mut Some((source, pending.as_mut_slice())))?;
    queue
        .detach(0, |_| Ok::<_, reo::Error>(()))
        .map_err(|_| TestError::Stage)?;
    assert!(
        ring.stage_queue(&mut queue, 0, Backend::write)
            .map_err(|_| TestError::Stage)?
    );
    let delete = reo_wire::decode_status(&make_status(1, Kind::UpdateQueue, 0, 0))?;
    assert!(matches!(
        ring.complete(boot, delete),
        Err(reo::Error::UnpublishedStatus)
    ));
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    queue.apply_completion(&ring.complete(boot, delete)?, 0)?;
    assert!(
        !ring
            .stage_queue(&mut queue, 999_000_000, Backend::write)
            .map_err(|_| TestError::Stage)?
    );
    assert!(
        ring.stage_queue(&mut queue, 1_000_000_000, Backend::write)
            .map_err(|_| TestError::Stage)?
    );
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    let failed = reo_wire::decode_status(&make_status(2, Kind::FlushCache, 0, 1))?;
    queue.apply_completion(&ring.complete(boot, failed)?, 1000)?;
    assert_eq!(
        queue.state(),
        State::FlushPending {
            offset: 128,
            not_before_ms: 1100
        }
    );
    assert!(
        ring.stage_queue(&mut queue, 1_100_000_000, Backend::write)
            .map_err(|_| TestError::Stage)?
    );
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    let retry = reo_wire::decode_status(&make_status(3, Kind::FlushCache, 0, 0))?;
    queue.apply_completion(&ring.complete(boot, retry)?, 1100)?;
    assert!(
        ring.stage_queue(&mut queue, 1_100_000_000, Backend::write)
            .map_err(|_| TestError::Stage)?
    );
    assert_eq!(ring.publish(), 1);
    let base = reo_wire::decode_status(&make_status(1, Kind::FlushCache, 0, 0))?;
    queue.apply_completion(&ring.complete(boot, base)?, 1100)?;
    assert_eq!(
        Queue::reclaim(&mut Some(queue)).ok_or(TestError::Stage)?,
        77
    );
    let state = backend.0.borrow();
    let addresses = state
        .entries
        .iter()
        .map(|(slot, bytes)| {
            (
                *slot,
                u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        addresses,
        [(0, 0x10000), (1, 0x10080), (2, 0x10080), (0, 0x10000)]
    );
    assert_eq!(state.entries[3].1[17], 1); // forward all, no 1K bitmap
    Ok(())
}

#[test]
fn replay_configuration_holds_queue_until_correlated_completion() -> Result<(), TestError> {
    let serial = NonZeroU64::MIN;
    let boot = BootIdentity {
        device: serial,
        generation: serial,
    };
    let allocation = Allocation::new(
        AllocationId { boot, serial },
        0x10000,
        128,
        Peer::Link(2),
        Tid::NON_QOS,
    )?;
    let mut queue = Queue::new(allocation, 77);
    let backend = Backend::default();
    let mut pending: [Option<Pending<Ticket>>; 3] = core::array::from_fn(|_| None);
    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut ring = CommandRing::new(boot, &mut Some((source, pending.as_mut_slice())))?;
    ring.stage_replay(&mut queue, Replay::Enable48, 0, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert!(matches!(queue.state(), State::InFlight { .. }));
    assert!(queue.detach(0, |_| Ok::<_, reo::Error>(())).is_err());
    let success = reo_wire::decode_status(&make_status(1, Kind::UpdateQueue, 0, 0))?;
    assert!(ring.complete(boot, success).is_err());
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    queue.apply_completion(&ring.complete(boot, success)?, 0)?;
    assert_eq!(queue.state(), State::Live);
    ring.stage_replay(&mut queue, Replay::Disable, 0, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert_eq!(ring.publish(), 1);
    let failed = reo_wire::decode_status(&make_status(2, Kind::UpdateQueue, 1, 0))?;
    queue.apply_completion(&ring.complete(boot, failed)?, 0)?;
    assert_eq!(queue.state(), State::ReplayFaulted);
    assert!(
        ring.stage_replay(&mut queue, Replay::Enable48, 0, Backend::write)
            .is_err()
    );
    queue
        .detach(0, |_| Ok::<_, reo::Error>(()))
        .map_err(|_| TestError::Stage)?;
    assert!(matches!(queue.state(), State::DeletePending { .. }));
    Ok(())
}

#[test]
fn block_ack_commit_and_teardown_follow_actual_status_and_preserve_pn() -> Result<(), TestError> {
    let serial = NonZeroU64::MIN;
    let boot = BootIdentity {
        device: serial,
        generation: serial,
    };
    let tid = Tid::new(3).ok_or(TestError::Stage)?;
    let allocation = Allocation::new(
        AllocationId { boot, serial },
        0x10000,
        1536,
        Peer::Link(2),
        tid,
    )?;
    let mut queue = Queue::new(allocation, 77);
    let agreement = test_ba_agreement()?;
    let backend = Backend::default();
    let mut pending: [Option<Pending<Ticket>>; 3] = core::array::from_fn(|_| None);
    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut ring = CommandRing::new(boot, &mut Some((source, pending.as_mut_slice())))?;
    let ticket = ring
        .stage_block_ack(&mut queue, Some(agreement), 0, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert_eq!(queue.agreement(), None);
    let success = reo_wire::decode_status(&make_status(1, Kind::UpdateQueue, 0, 0))?;
    assert!(ring.complete(boot, success).is_err());
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    let completion = ring.complete(boot, success)?;
    assert_eq!(completion.owner, ticket);
    queue.apply_completion(&completion, 0)?;
    assert_eq!(queue.agreement(), Some(agreement));
    let (_, first_epoch) = queue.acknowledged_agreement().ok_or(TestError::Stage)?;
    assert!(queue.apply_completion(&completion, 0).is_err());
    ring.stage_block_ack(&mut queue, None, 0, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert_eq!(queue.agreement(), None);
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    let success = reo_wire::decode_status(&make_status(2, Kind::UpdateQueue, 0, 0))?;
    queue.apply_completion(&ring.complete(boot, success)?, 0)?;
    assert_eq!(queue.state(), State::Live);
    assert_eq!(queue.agreement(), None);
    ring.stage_block_ack(&mut queue, Some(agreement), 0, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert_eq!(ring.publish(), 1);
    let installed = reo_wire::decode_status(&make_status(3, Kind::UpdateQueue, 0, 0))?;
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    queue.apply_completion(&ring.complete(boot, installed)?, 0)?;
    let (current, new_epoch) = queue.acknowledged_agreement().ok_or(TestError::Stage)?;
    assert_eq!(current, agreement);
    assert_ne!(first_epoch, new_epoch);
    ring.stage_block_ack(&mut queue, None, 0, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert_eq!(ring.publish(), 1);
    let failed = reo_wire::decode_status(&make_status(1, Kind::UpdateQueue, 1, 0))?;
    queue.apply_completion(&ring.complete(boot, failed)?, 0)?;
    assert_eq!(queue.state(), State::BlockAckFaulted);
    assert!(
        ring.stage_block_ack(&mut queue, Some(agreement), 0, Backend::write)
            .is_err()
    );
    let state = backend.0.borrow();
    let words = |entry: usize| {
        state.entries[entry]
            .1
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .collect::<Vec<_>>()
    };
    // Reference HAL update masks: BA window and SSN only, no PN or PN validity change.
    assert_eq!(&words(0)[4..7], &[0x0404_0000, 0, 255 | (0xabc << 11)]);
    assert_eq!(&words(1)[4..7], &[0x0004_0000, 0, 1]);
    Ok(())
}

fn test_ba_agreement() -> Result<wireless_mac80211::rx_ba::Agreement, TestError> {
    use wireless_ieee80211::{
        block_ack::{AddRequest, Encoding, Parameters},
        sequence::SequenceControl,
    };
    use wireless_mac80211::rx_ba::{self, AggregationMode, Capabilities, Decision};
    let request = AddRequest {
        encoding: Encoding::Normal,
        dialog_token: 7,
        parameters: Parameters::from_wire((256u16 << 6 | 3 << 2 | 3).to_le_bytes()),
        timeout_tu: 200,
        start: SequenceControl::from_wire((0xabc_u16 << 4).to_le_bytes()),
        elements: &[],
    };
    let Decision::Install(agreement) = rx_ba::negotiate(
        request,
        Capabilities {
            mode: Some(AggregationMode::He),
            max_window: NonZeroU16::new(256).ok_or(TestError::Stage)?,
            admit: true,
            delayed_policy: false,
            encoding: Encoding::Normal,
            receive_amsdu: true,
        },
        None,
    )
    .map_err(|_| TestError::Stage)?
    else {
        return Err(TestError::Stage);
    };
    Ok(agreement)
}

#[test]
fn live_ba_statistics_is_read_only_correlated_and_epoch_bound() -> Result<(), TestError> {
    let serial = NonZeroU64::MIN;
    let boot = BootIdentity {
        device: serial,
        generation: serial,
    };
    let allocation = Allocation::new(
        AllocationId { boot, serial },
        0x20000,
        1536,
        Peer::Link(2),
        Tid::new(3).ok_or(TestError::Stage)?,
    )?;
    let agreement = test_ba_agreement()?;
    let mut queue = Queue::new(allocation, ());
    let backend = Backend::default();
    let mut pending: [Option<Pending<Ticket>>; 4] = core::array::from_fn(|_| None);
    let source = Source::new(Geometry::new(4, 48)?, backend.clone());
    let mut ring = CommandRing::new(boot, &mut Some((source, pending.as_mut_slice())))?;
    assert!(
        ring.stage_statistics(&mut queue, 1_000_000, Backend::write)
            .is_err()
    );
    ring.stage_block_ack(&mut queue, Some(agreement), 1_000_000, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    let status = reo_wire::decode_status(&make_status(1, Kind::UpdateQueue, 0, 0))?;
    queue.apply_completion(&ring.complete(boot, status)?, 2)?;
    let (_, epoch) = queue.acknowledged_agreement().ok_or(TestError::Stage)?;

    let sample = ring
        .stage_statistics(&mut queue, 3_000_000, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert_eq!(queue.state(), State::Live);
    assert_eq!(queue.acknowledged_agreement(), Some((agreement, epoch)));
    assert_eq!(queue.pending(), Some((sample, 3)));
    assert!(!queue.can_detach());
    assert!(
        ring.stage_block_ack(&mut queue, None, 4_000_000, Backend::write)
            .is_err()
    );
    assert!(
        ring.stage_statistics(&mut queue, 4_000_000, Backend::write)
            .is_err()
    );
    let status = sample_status()?;
    assert!(ring.complete(boot, status).is_err());
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    assert_eq!(queue.finish_statistics(sample)?, None);
    assert!(
        ring.complete(
            boot,
            reo_wire::decode_status(&make_status(2, Kind::UpdateQueue, 0, 0))?
        )
        .is_err()
    );
    let completion = ring.complete(boot, status)?;
    queue.apply_completion(&completion, 5)?;
    assert!(queue.apply_completion(&completion, 5).is_err());
    assert_eq!(queue.pending(), None);
    assert!(!queue.can_detach());
    let observation = queue
        .finish_statistics(sample)?
        .ok_or(TestError::Stage)?
        .map_err(|_| TestError::Stage)?;
    assert_eq!(observation.epoch(), epoch);
    check_observation(&observation);
    assert!(queue.finish_statistics(sample).is_err());
    assert!(queue.can_detach());
    let failed = ring
        .stage_statistics(&mut queue, 6_000_000, Backend::write)
        .map_err(|_| TestError::Stage)?;
    assert_eq!(ring.publish(), 1);
    let status = reo_wire::decode_status(&make_status(3, Kind::QueueStats, 2, 0))?;
    assert!(status.statistics().is_none());
    queue.apply_completion(&ring.complete(boot, status)?, 7)?;
    assert_eq!(queue.finish_statistics(failed)?, Some(Err(Outcome::Failed)));
    assert_eq!(queue.acknowledged_agreement(), Some((agreement, epoch)));
    assert!(queue.can_detach());
    check_sample_command(&backend)?;
    Ok(())
}

fn sample_status() -> Result<reo::Status, TestError> {
    let mut wire = make_status(2, Kind::QueueStats, 0, 0);
    // Independent offsets from packed wifi7/hal_desc.h, including the TLV.
    for (offset, value) in [
        (12, 0x1234),
        (36, 0xffff_fffe),
        (40, 0x4321),
        (80, 0x75),
        (84, 0xabcd_0000),
        (88, 0xf000_0000),
        (92, 0x1234_5678),
        (96, 0x8765_4321),
    ] {
        wire[offset..offset + 4].copy_from_slice(&u32::to_le_bytes(value));
    }
    Ok(reo_wire::decode_status(&wire)?)
}

fn check_sample_command(backend: &Backend) -> Result<(), TestError> {
    let state = backend.0.borrow();
    let entry = &state.entries[1].1;
    assert_eq!(
        u32::from_le_bytes(*entry[..4].first_chunk::<4>().ok_or(TestError::Stage)?),
        (281 << 1) | (40 << 10)
    );
    assert_eq!(
        u32::from_le_bytes(*entry[16..20].first_chunk::<4>().ok_or(TestError::Stage)?),
        0
    );
    Ok(())
}

fn check_observation(observation: &reo::Observation) {
    assert_eq!(
        (
            observation.submitted_ns(),
            observation.completed_ms(),
            observation.device_timestamp()
        ),
        (3_000_000, 5, 0x1234)
    );
    assert_eq!(
        observation.statistics(),
        reo::Statistics {
            last_enqueue: 0xffff_fffe,
            last_dequeue: 0x4321,
            mpdus: 0x1234_5678,
            msdus: 0x8765_4321,
            bars: 0xf0,
            duplicates: 0xabcd,
            buffered_mpdus: 0x75,
            late_mpdus: 0,
        }
    );
}

#[test]
fn ba_activity_counts_hardware_consumed_bar_not_delayed_forwarding() -> Result<(), TestError> {
    let serial = NonZeroU64::MIN;
    let boot = BootIdentity {
        device: serial,
        generation: serial,
    };
    let allocation = Allocation::new(
        AllocationId { boot, serial },
        0x20000,
        1536,
        Peer::Link(2),
        Tid::new(3).ok_or(TestError::Stage)?,
    )?;
    let agreement = test_ba_agreement()?;
    let mut queue = Queue::new(allocation, ());
    let install = queue
        .stage_block_ack(Some(agreement), 1, |_| Ok::<_, TestError>(()))
        .map_err(|_| TestError::Stage)?;
    queue.complete(install, Outcome::Success, 2)?;
    let first = observe(&mut queue, 3, 0, 0, 255, 0)?;
    let forwarded = observe(&mut queue, 5, 0, 10, 255, 0)?;
    assert_eq!(forwarded.activity_since(&first)?, reo::Activity::Unchanged);
    let bar = observe(&mut queue, 7, 0, 10, 0, 0)?;
    assert_eq!(bar.activity_since(&forwarded)?, reo::Activity::Changed);
    let arrival = observe(&mut queue, 9, 0xffff_ffff, 10, 0, 0)?;
    assert_eq!(arrival.activity_since(&bar)?, reo::Activity::Changed);
    let late = observe(&mut queue, 11, 0xffff_ffff, 10, 0, 1)?;
    assert_eq!(late.activity_since(&arrival)?, reo::Activity::Changed);
    assert!(arrival.activity_since(&late).is_err());
    assert!(late.activity_since(&late).is_err());
    let remove = queue
        .stage_block_ack(None, 13, |_| Ok::<_, TestError>(()))
        .map_err(|_| TestError::Stage)?;
    queue.complete(remove, Outcome::Success, 14)?;
    let reinstall = queue
        .stage_block_ack(Some(agreement), 15, |_| Ok::<_, TestError>(()))
        .map_err(|_| TestError::Stage)?;
    queue.complete(reinstall, Outcome::Success, 16)?;
    let fresh = observe(&mut queue, 17, 0, 0, 0, 0)?;
    assert!(fresh.activity_since(&late).is_err());
    Ok(())
}

fn observe(
    queue: &mut Queue<()>,
    now_ms: u64,
    enqueue: u32,
    dequeue: u32,
    bars: u8,
    late: u16,
) -> Result<reo::Observation, TestError> {
    let ticket = queue
        .stage_statistics(now_ms, |_| Ok::<_, TestError>(()))
        .map_err(|_| TestError::Stage)?;
    let mut status = make_status(1, Kind::QueueStats, 0, 0);
    for (offset, value) in [
        (36, enqueue),
        (40, dequeue),
        (88, u32::from(bars) << 24),
        (104, u32::from(late)),
    ] {
        status[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    queue.apply_completion(
        &reo::Completion {
            owner: ticket,
            status: reo_wire::decode_status(&status)?,
            submitted_ns: now_ms * 1_000_000,
        },
        now_ms + 1,
    )?;
    queue
        .finish_statistics(ticket)?
        .ok_or(TestError::Stage)?
        .map_err(|_| TestError::Stage)
}

#[test]
fn physical_entire_cache_flush_failure_is_correlated_not_retirement() -> Result<(), TestError> {
    let capture = include_str!("fixtures/wave7-reo-flush-all.txt");
    let field = |line: &str, key: &str| {
        line.split_whitespace()
            .find_map(|part| part.strip_prefix(key))
            .map(str::to_owned)
            .ok_or(TestError::Stage)
    };
    let hex = |word: &str| u32::from_str_radix(word, 16).map_err(|_| TestError::Stage);
    for (device, member) in [(1, "c000000.wifi"), (2, "soc@0:wifi")] {
        let find = |kind: &str| {
            capture
                .lines()
                .find(|line| line.contains(kind) && line.contains(member))
                .ok_or(TestError::Stage)
        };
        let command = find("reo-flush-command")?;
        let result = find("reo-flush-result")?;
        let words = field(command, "words=")?;
        let bytes = words
            .split(':')
            .map(hex)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        // Mode 21 used the upstream HAL's short length. The exact chip
        // headers include the final padding dword in the declared body.
        let corrected = (Command::FlushEntireCache { address: None }).encode(header(1, true)?)?;
        assert_eq!(bytes.get(..4), Some(0x9236_u32.to_le_bytes().as_slice()));
        assert_eq!(
            corrected.get(..4),
            Some(0xa236_u32.to_le_bytes().as_slice())
        );
        assert_eq!(corrected.get(4..), bytes.get(4..));
        assert_eq!(field(result, "len=")?, "104");
        // The receipt records the observed payload prefix, not its reserved tail.
        let mut prefix = [0; 12];
        for (index, key) in ["header=", "timestamp=", "info="].into_iter().enumerate() {
            prefix[index * 4..index * 4 + 4]
                .copy_from_slice(&hex(&field(result, key)?)?.to_le_bytes());
        }
        let status = reo::Status::parse(Kind::FlushCache.status_tag(), &prefix)?;
        assert_eq!(status.outcome(), Outcome::Failed);
        assert_eq!(status.number(), nz(1)?);
        let boot = BootIdentity {
            device: NonZeroU64::new(device).ok_or(TestError::Stage)?,
            generation: NonZeroU64::MIN,
        };
        let backend = Backend::default();
        let mut pending: [Option<Pending<()>>; 3] = core::array::from_fn(|_| None);
        let source = Source::new(Geometry::new(3, 48)?, backend.clone());
        let mut ring = CommandRing::new(boot, &mut Some((source, pending.as_mut_slice())))?;
        let original =
            wireless_ath12k::dp_hw::observation::ReoCacheBlock::read(boot, |_| Ok::<_, ()>(0))
                .map_err(|_| TestError::Stage)?;
        ring.begin_cache_prepare(1_000)?;
        assert!(ring.cache_prepare_progress(0)?);
        ring.begin_cache_retirement(original, None, 1_000)?;
        assert_eq!(
            ring.advance_cache_retirement(0, original, Backend::write)
                .map_err(|_| TestError::Stage)?,
            reo::CacheProgress::Waiting
        );
        assert_eq!(
            backend.0.borrow().entries[0].1.as_slice(),
            corrected.as_slice()
        );
        // Inject the captured failed status into the corrected command
        // lane to verify terminal failure handling. The physical capture
        // used the shorter command, not this corrected publication.
        backend.consume_published();
        assert_eq!(
            ring.cache_retirement_status(boot, status, 10),
            Err(reo::Error::CacheFlushFailed)
        );
        assert_eq!(
            ring.begin_cache_retirement(original, None, 50_000),
            Err(reo::Error::CacheFlushFailed)
        );
        assert!(
            ring.advance_cache_retirement(11, original, Backend::write)
                .is_err()
        );
        assert_eq!(backend.0.borrow().entries.len(), 1);
        assert_eq!(ring.cache_status(), Some(status));
        assert_eq!(
            ring.cache_attempt().ok_or(TestError::Stage)?.number,
            status.number()
        );
    }
    Ok(())
}

#[test]
fn reversible_whole_cache_command_sequence_preserves_address_blocks() -> Result<(), TestError> {
    use wireless_ath12k::dp_hw::observation::ReoCacheBlock;

    let boot = BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let stale = BootIdentity {
        generation: NonZeroU64::new(2).ok_or(TestError::Stage)?,
        ..boot
    };
    let sample = |identity, word| {
        ReoCacheBlock::read(identity, |register| {
            if register.offset == 0xa3_8d48 {
                Ok(word)
            } else {
                Err(())
            }
        })
        .map_err(|_| TestError::Stage)
    };
    // These are simulated command-success observations, not a physical
    // success claim. The actual failed experiment is replayed separately.
    let original = sample(boot, 0x5)?;
    let blocked = sample(boot, 0x15)?;
    assert!(!sample(boot, 0x14)?.held_since(original));
    assert!(!sample(stale, 0x15)?.held_since(original));
    assert!(!sample(boot, 0x35)?.held_since(original));
    assert!(!blocked.restored_to(original));
    let backend = Backend::default();
    let mut pending: [Option<Pending<Command>>; 3] = core::array::from_fn(|_| None);
    let source = Source::new(Geometry::new(3, 48)?, backend.clone());
    let mut ring = CommandRing::new(boot, &mut Some((source, pending.as_mut_slice())))?;
    ring.begin_cache_prepare(100)?;
    assert!(ring.cache_prepare_progress(0)?);
    ring.begin_cache_retirement(original, None, 100)?;
    assert_eq!(
        ring.advance_cache_retirement(0, original, Backend::write)
            .map_err(|_| TestError::Stage)?,
        reo::CacheProgress::Waiting
    );
    let success = reo_wire::decode_status(&make_status(1, Kind::FlushCache, 0, 0))?;
    assert_eq!(backend.0.borrow().entries.len(), 1);
    backend.consume_published();
    assert_eq!(
        ring.cache_retirement_status(stale, success, 1),
        Err(reo::Error::WrongBoot)
    );
    ring.cache_retirement_status(boot, success, 1)?;
    let reo::CacheProgress::Complete(flush) = ring.cache_retirement_progress(1)? else {
        return Err(TestError::Stage);
    };
    assert_eq!(flush.status(), success);
    // A successful uniform status cannot publish an unblock until the
    // original physical block bit actually asserts.
    assert_eq!(
        ring.advance_cache_unblock(2, 100, original, Backend::write)
            .map_err(|_| TestError::Stage)?,
        reo::RestoreProgress::Waiting
    );
    assert_eq!(backend.0.borrow().entries.len(), 1);
    assert_eq!(
        ring.advance_cache_unblock(3, 100, blocked, Backend::write)
            .map_err(|_| TestError::Stage)?,
        reo::RestoreProgress::Waiting
    );
    {
        let wire = backend.0.borrow();
        assert_eq!(wire.entries.len(), 2);
        let expected = Command::UnblockEntireCache.encode(header(2, true)?)?;
        assert_eq!(wire.entries[1].1.as_slice(), expected.as_slice());
    }
    let success = reo_wire::decode_status(&make_status(2, Kind::UnblockEntireCache, 0, 2))?;
    backend.consume_published();
    ring.cache_retirement_status(boot, success, 4)?;
    assert_eq!(
        ring.advance_cache_unblock(5, 100, blocked, Backend::write)
            .map_err(|_| TestError::Stage)?,
        reo::RestoreProgress::Waiting
    );
    let reo::RestoreProgress::Complete(receipt) = ring
        .advance_cache_unblock(6, 100, original, Backend::write)
        .map_err(|_| TestError::Stage)?
    else {
        return Err(TestError::Stage);
    };
    assert_eq!(receipt.flush(), flush);
    assert_eq!(receipt.status(), success);
    assert_eq!(receipt.original(), original);
    assert_eq!(backend.0.borrow().entries.len(), 2);
    assert_eq!(ring.publish(), 0);
    assert!(!sample(boot, 4)?.restored_to(original));
    assert!(!sample(stale, 5)?.restored_to(original));
    assert!(sample(boot, 5)?.restored_to(original));
    Ok(())
}

#[test]
fn cache_status_preserves_original_execution_and_controller_detail() -> Result<(), Error> {
    use reo::CacheStatusDetail;
    for (kind, execution, word, outcome) in [
        (Kind::FlushCache, 0, (37 << 18) | (1 << 8), Outcome::Success),
        (Kind::FlushCache, 0, 3 << 16, Outcome::Failed),
        (Kind::FlushCache, 0, 3, Outcome::Failed),
        (Kind::FlushCache, 2, 0, Outcome::Failed),
        (Kind::UnblockEntireCache, 0, 2, Outcome::Success),
        (Kind::UnblockEntireCache, 0, 3, Outcome::Failed),
        (Kind::UnblockEntireCache, 0, 0, Outcome::Failed),
        (Kind::UnblockEntireCache, 2, 2, Outcome::Failed),
    ] {
        let bytes = make_status(7, kind, execution, word);
        let status = reo_wire::decode_status(&bytes)?;
        assert_eq!(status.outcome(), outcome);
        assert_eq!(
            status.cache_detail(),
            Some(CacheStatusDetail {
                execution: if execution == 0 {
                    Outcome::Success
                } else {
                    Outcome::Failed
                },
                word,
            })
        );
        assert_eq!(status.statistics(), None);
    }
    let status = reo_wire::decode_status(&make_status(1, Kind::UpdateQueue, 0, 0))?;
    assert_eq!(status.cache_detail(), None);
    Ok(())
}
