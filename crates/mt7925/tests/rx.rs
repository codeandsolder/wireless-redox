// SPDX-License-Identifier: GPL-2.0-only
use core::{cell::Cell, num::NonZeroUsize};
use wireless_mt7925::{
    descriptor::RxCompletion,
    rx::{Assembler, DrainPrefix, Fragment, PacketKind, Progress, classify, classify_fragments},
};

#[derive(Debug)]
struct Owner<'a> {
    id: u8,
    drops: &'a Cell<u32>,
}

impl Drop for Owner<'_> {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

fn fragment(drops: &Cell<u32>, id: u8, len: u16, last: bool, discard: bool) -> Fragment<Owner<'_>> {
    Fragment {
        owner: Owner { id, drops },
        completion: RxCompletion {
            len,
            last,
            drop: discard,
            info: u32::from(id),
        },
    }
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn chain_survives_poll_boundaries_and_transfers_original_owners() -> Result<(), String> {
    let drops = Cell::new(0);
    let limit = NonZeroUsize::new(100).ok_or("limit")?;
    let mut assembler = check(Assembler::new([None, None, None], limit))?;
    assert_eq!(
        check(assembler.push(fragment(&drops, 1, 50, false, false)))?,
        Progress::Pending
    );
    assert!(assembler.take_ready().is_none());
    assert_eq!(drops.get(), 0);
    assert_eq!(
        check(assembler.push(fragment(&drops, 2, 50, true, false)))?,
        Progress::Complete
    );
    let rejected = assembler
        .push(fragment(&drops, 3, 5, true, false))
        .err()
        .ok_or("overwrote complete frame")?;
    drop(rejected);
    let mut frame = assembler.take_ready().ok_or("missing frame")?;
    assert_eq!(frame.length(), 100);
    assert_eq!(frame.first_info(), 1);
    assert_eq!(frame.last_info(), 2);
    assert_eq!(
        frame.fragments().map(|f| f.owner.id).collect::<Vec<_>>(),
        [1, 2]
    );
    let first = frame.take_fragments().next().ok_or("missing fragment")?;
    assert_eq!(first.owner.id, 1);
    drop(frame);
    assert_eq!(drops.get(), 2);
    drop(first);
    assert_eq!(drops.get(), 3);
    assert_eq!(
        check(assembler.push(fragment(&drops, 4, 1, true, false)))?,
        Progress::Complete
    );
    drop(assembler.take_ready());
    assert_eq!(drops.get(), 4);
    Ok(())
}

#[test]
fn every_bad_segment_discards_through_the_terminal_boundary() -> Result<(), String> {
    let limit = NonZeroUsize::new(100).ok_or("limit")?;
    for bad in 0..4 {
        let drops = Cell::new(0);
        let mut assembler = check(Assembler::new([None, None, None, None], limit))?;
        for index in 0..4 {
            let last = index == 3;
            assert_eq!(
                check(assembler.push(fragment(&drops, index, 10, last, index == bad)))?,
                if last {
                    Progress::Discarded
                } else {
                    Progress::Pending
                }
            );
            assert!(assembler.take_ready().is_none());
        }
        assert_eq!(drops.get(), 4);
        assert_eq!(
            check(assembler.push(fragment(&drops, 5, 1, true, false)))?,
            Progress::Complete
        );
        let frame = assembler.take_ready().ok_or("lost next frame")?;
        assert_eq!(frame.length(), 1);
        assert_eq!(frame.first_info(), 5);
        drop(frame);
        assert_eq!(drops.get(), 5);
    }
    Ok(())
}

#[test]
fn capacity_length_zero_and_reset_discard_owners() -> Result<(), String> {
    let drops = Cell::new(0);
    let limit = NonZeroUsize::new(100).ok_or("limit")?;
    let mut assembler = check(Assembler::new([None, None], limit))?;
    for (lengths, expected) in [([20, 20, 20], 3), ([90, 20, 1], 6), ([0, 1, 1], 9)] {
        for (index, length) in lengths.into_iter().enumerate() {
            let last = index == 2;
            assert_eq!(
                check(assembler.push(fragment(&drops, 0, length, last, false)))?,
                if last {
                    Progress::Discarded
                } else {
                    Progress::Pending
                }
            );
        }
        assert_eq!(drops.get(), expected);
        assert!(assembler.take_ready().is_none());
    }
    check(assembler.push(fragment(&drops, 0, 5, false, false)))?;
    assembler.reset_after_fence();
    assert_eq!(drops.get(), 10);
    check(assembler.push(fragment(&drops, 0, 5, false, true)))?;
    assembler.reset_after_fence();
    assert_eq!(drops.get(), 11);
    assert_eq!(
        check(assembler.push(fragment(&drops, 0, 5, true, false)))?,
        Progress::Complete
    );
    assembler.reset_after_fence();
    assert_eq!(drops.get(), 12);
    Ok(())
}

#[test]
fn all_type_flag_combinations_and_every_prefix_partition() {
    for upper in 0_u32..=u32::from(u16::MAX) {
        let word = upper << 16;
        let raw = word.to_le_bytes()[3] >> 3;
        let normalized = if raw != 2 && upper & 0x380f == 0x3801 {
            2
        } else if raw == 7 && upper & 0xf == 1 {
            8
        } else {
            raw
        };
        let expected = match normalized {
            0 => PacketKind::TxStatus,
            2 => PacketKind::Normal,
            4 => PacketKind::TimingReport,
            6 => PacketKind::TxFree,
            7 => PacketKind::McuEvent,
            8 => PacketKind::NormalMcu,
            other => PacketKind::Other(other),
        };
        assert_eq!(classify(word), expected);
        let bytes = word.to_le_bytes();
        for split in 0..=4 {
            assert_eq!(
                classify_fragments([&bytes[..split], &bytes[split..]].into_iter()),
                Some(expected)
            );
        }
    }
    assert_eq!(classify_fragments([&[1, 2, 3][..]].into_iter()), None);
}

#[test]
fn forgotten_frame_lease_blocks_reuse_until_explicit_reset() -> Result<(), String> {
    let drops = Cell::new(0);
    let limit = NonZeroUsize::new(100).ok_or("limit")?;
    let mut assembler = check(Assembler::new([None, None], limit))?;
    check(assembler.push(fragment(&drops, 1, 5, true, false)))?;
    let frame = assembler.take_ready().ok_or("missing frame")?;
    core::mem::forget(frame);
    assert!(assembler.take_ready().is_none());
    let rejected = assembler
        .push(fragment(&drops, 2, 1, true, false))
        .err()
        .ok_or("overwrote leased frame")?;
    drop(rejected);
    assert_eq!(drops.get(), 1);
    assembler.reset_after_fence();
    assert_eq!(drops.get(), 2);
    check(assembler.push(fragment(&drops, 3, 5, true, false)))?;
    drop(assembler.take_ready());
    assert_eq!(drops.get(), 3);
    Ok(())
}

#[test]
fn fenced_prefix_finishes_under_continuous_receive() {
    for outstanding in 1..=1536 {
        let mut drain = DrainPrefix::new(outstanding, true);
        for _ in 1..outstanding {
            drain.retired(true);
            assert!(!drain.done());
        }
        drain.retired(true);
        assert!(drain.done());
        drain.retired(false);
        assert!(drain.done());
    }
}

#[test]
fn fenced_prefix_waits_for_terminal_chain_and_accepts_real_idle() {
    let mut drain = DrainPrefix::new(2, false);
    drain.retired(false);
    drain.idle(false);
    drain.retired(false);
    assert!(!drain.done());
    drain.retired(true);
    assert!(drain.done());

    let mut drain = DrainPrefix::new(1536, true);
    drain.retired(true);
    assert!(!drain.done());
    drain.idle(true);
    assert!(drain.done());
    assert!(DrainPrefix::new(0, true).done());
    assert!(!DrainPrefix::new(0, false).done());
}

#[test]
fn assembly_boundary_requires_retirement_of_partial_and_discarded_chains() -> Result<(), String> {
    let drops = Cell::new(0);
    let mut assembler = check(Assembler::new(
        [None, None],
        NonZeroUsize::new(100).ok_or("limit")?,
    ))?;
    assert!(assembler.at_frame_boundary());
    check(assembler.push(fragment(&drops, 1, 10, false, false)))?;
    assert!(!assembler.at_frame_boundary());
    check(assembler.push(fragment(&drops, 2, 10, true, false)))?;
    assert!(!assembler.at_frame_boundary());
    drop(assembler.take_ready().ok_or("frame")?);
    assert!(assembler.at_frame_boundary());
    check(assembler.push(fragment(&drops, 3, 10, false, true)))?;
    assert!(!assembler.at_frame_boundary());
    check(assembler.push(fragment(&drops, 4, 10, true, false)))?;
    assert!(assembler.at_frame_boundary());
    Ok(())
}
