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
fn exact_wave7_command_descriptors() -> Result<(), Error> {
    let address = 0xab_1234_5680;
    let cases = [
        (
            Command::FlushEntireCache,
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
        Command::FlushEntireCache.encode(header(1, false)?),
        Err(Error::StatusRequired)
    );
    assert_eq!(Command::FlushEntireCache.kind(), Kind::FlushCache);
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
    assert_eq!(queue.reclaim().map_err(|_| TestError::Stage)?, 77);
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
        let corrected = Command::FlushEntireCache.encode(header(1, true)?)?;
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
        ring.stage(
            Command::FlushEntireCache.kind(),
            Some(()),
            0,
            |backend, slot, header| {
                Backend::write(backend, slot, &Command::FlushEntireCache.encode(header)?)
                    .map_err(TestError::from)
            },
        )
        .map_err(|_| TestError::Stage)?;
        assert!(matches!(
            ring.complete(boot, status),
            Err(reo::Error::UnpublishedStatus)
        ));
        assert_eq!(ring.publish(), 1);
        backend.consume_published();
        assert_eq!(ring.refresh()?, 1);
        let completion = ring.complete(boot, status)?;
        assert_eq!(completion.status.outcome(), Outcome::Failed);
        assert!(ring.complete(boot, status).is_err());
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
    let flush = Command::FlushEntireCache;
    let number = ring
        .stage(flush.kind(), Some(flush), 0, |backend, slot, header| {
            Backend::write(backend, slot, &flush.encode(header)?).map_err(TestError::from)
        })
        .map_err(|_| TestError::Stage)?;
    let success = reo_wire::decode_status(&make_status(number.get(), flush.kind(), 0, 0))?;
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    assert!(matches!(
        ring.complete(stale, success),
        Err(reo::Error::WrongBoot)
    ));
    let completion = ring.complete(boot, success)?;
    assert_eq!(completion.owner, flush);
    assert_eq!(completion.status.outcome(), Outcome::Success);
    assert!(blocked.held_since(original));

    let unblock = Command::UnblockEntireCache;
    let number = ring
        .stage(unblock.kind(), Some(unblock), 1, |backend, slot, header| {
            Backend::write(backend, slot, &unblock.encode(header)?).map_err(TestError::from)
        })
        .map_err(|_| TestError::Stage)?;
    let wrong = reo_wire::decode_status(&make_status(number.get(), flush.kind(), 0, 0))?;
    let success = reo_wire::decode_status(&make_status(number.get(), unblock.kind(), 0, 2))?;
    assert!(matches!(
        ring.complete(boot, success),
        Err(reo::Error::UnpublishedStatus)
    ));
    assert_eq!(ring.publish(), 1);
    backend.consume_published();
    assert_eq!(ring.refresh()?, 1);
    assert!(matches!(
        ring.complete(boot, wrong),
        Err(reo::Error::UnmatchedStatus)
    ));
    let completion = ring.complete(boot, success)?;
    assert_eq!(completion.owner, unblock);
    assert_eq!(completion.status.outcome(), Outcome::Success);
    assert!(!sample(boot, 4)?.restored_to(original));
    assert!(!sample(stale, 5)?.restored_to(original));
    assert!(sample(boot, 5)?.restored_to(original));
    Ok(())
}
