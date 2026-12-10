// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU64, NonZeroUsize};
use wireless_mt7925::{
    descriptor::RxCompletion,
    inbox::{Error, Fifo, Message, Progress},
    mcu_rx::{self, Sequencer},
    pci::RingKind,
    rx::{Assembler, Fragment},
    session::Epoch,
};

const CLOCK: wireless_mac80211::telemetry::Clock = wireless_mac80211::telemetry::Clock {
    domain: NonZeroU64::MIN,
    hz: NonZeroU64::MIN,
};
const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn fifo_preserves_owners_and_order_for_non_power_of_two_capacity() -> Result<(), String> {
    let mut fifo = check(Fifo::new([None; 3]))?;
    for cycle in 0..100 {
        let start = cycle * 3;
        assert!(fifo.is_empty());
        assert_eq!(fifo.available(), 3);
        for i in start..start + 3 {
            check(fifo.push(i))?;
        }
        assert_eq!(fifo.len(), 3);
        assert_eq!(fifo.push(999), Err(999));
        assert_eq!(fifo.pop(), Some(start));
        check(fifo.push(start + 3))?;
        assert_eq!(fifo.pop(), Some(start + 1));
        assert_eq!(fifo.pop(), Some(start + 2));
        assert_eq!(fifo.pop(), Some(start + 3));
        assert_eq!(fifo.pop(), None);
    }
    assert!(Fifo::new([Some(5), None]).is_err());
    assert!(Fifo::new([] as [Option<u8>; 0]).is_err());
    Ok(())
}

fn fragment(bytes: Vec<u8>, last: bool) -> Result<Fragment<Vec<u8>>, String> {
    let len = u16::try_from(bytes.len()).map_err(|error| error.to_string())?;
    Ok(Fragment {
        owner: bytes,
        completion: RxCompletion {
            len,
            last,
            drop: false,
            info: 0,
        },
    })
}

#[test]
fn transfer_complete_original_fragments_and_copy_outside_queue() -> Result<(), String> {
    let mut assembler = check(Assembler::new(
        [None, None, None],
        NonZeroUsize::new(100).ok_or("limit")?,
    ))?;
    let first = vec![1, 2, 3];
    let pointer = first.as_ptr();
    check(assembler.push(fragment(first, false)?))?;
    check(assembler.push(fragment(vec![4, 5], true)?))?;
    let mut frame = assembler.take_ready().ok_or("frame")?;
    let mut message = check(Message::new([None, None]))?;
    assert_eq!(message.origin(), None);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    assert_eq!(
        ingress.stamp(RingKind::TxMcu, 10),
        Err(mcu_rx::Error::Source)
    );
    assert_eq!(frame.fragments().count(), 2);
    let origin = check(ingress.stamp(RingKind::RxMcu, 11))?;
    check(message.fill(origin, &mut frame))?;
    assert_eq!(frame.fragments().count(), 0);
    drop(frame);
    assert_eq!(message.origin(), Some(origin));
    let mut short = [99; 4];
    assert_eq!(
        message.copy_into(&mut short, Vec::as_slice),
        Err(Error::Extent)
    );
    assert_eq!(short, [99; 4]);
    let mut output = [0; 8];
    let saw_pointer = core::cell::Cell::new(false);
    assert_eq!(
        check(message.copy_into(&mut output, |owner| {
            if owner.as_ptr() == pointer {
                saw_pointer.set(true);
            }
            owner.as_slice()
        }))?,
        5
    );
    assert!(saw_pointer.get());
    assert_eq!(output, [1, 2, 3, 4, 5, 0, 0, 0]);
    message.clear();
    assert_eq!(message.origin(), None);
    assert_eq!(
        message.copy_into(&mut output, Vec::as_slice),
        Err(Error::Incomplete)
    );
    check(assembler.push(fragment(vec![7], true)?))?;
    let mut frame = assembler.take_ready().ok_or("frame")?;
    let origin = check(ingress.stamp(RingKind::RxData, 12))?;
    check(message.fill(origin, &mut frame))?;
    assert_eq!(message.origin(), Some(origin));
    assert_eq!(check(message.copy_into(&mut output, Vec::as_slice))?, 1);
    assert_eq!(output[0], 7);
    Ok(())
}

#[test]
fn admission_rejects_partial_or_oversized_handoff_without_moving_owners() -> Result<(), String> {
    let mut assembler = check(Assembler::new(
        [None, None],
        NonZeroUsize::new(100).ok_or("limit")?,
    ))?;
    check(assembler.push(fragment(vec![1], false)?))?;
    check(assembler.push(fragment(vec![2], true)?))?;
    let mut frame = assembler.take_ready().ok_or("frame")?;
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let mut small = check(Message::new([None]))?;
    assert_eq!(
        small.fill(check(ingress.stamp(RingKind::RxMcu, 10))?, &mut frame),
        Err(Error::Storage)
    );
    assert_eq!(frame.fragments().count(), 2);
    drop(frame.take_fragments().next());
    let mut message = check(Message::new([None, None]))?;
    assert_eq!(
        message.fill(check(ingress.stamp(RingKind::RxMcu, 10))?, &mut frame),
        Err(Error::Incomplete)
    );
    assert_eq!(frame.fragments().count(), 1);
    drop(frame);
    check(assembler.push(fragment(vec![3], true)?))?;
    let mut frame = assembler.take_ready().ok_or("frame")?;
    check(message.fill(check(ingress.stamp(RingKind::RxMcu, 10))?, &mut frame))?;
    drop(frame);
    check(assembler.push(fragment(vec![4], true)?))?;
    let mut frame = assembler.take_ready().ok_or("frame")?;
    assert_eq!(
        message.fill(check(ingress.stamp(RingKind::RxMcu, 10))?, &mut frame),
        Err(Error::Storage)
    );
    assert_eq!(frame.fragments().count(), 1);
    Ok(())
}

#[test]
fn notifications_are_observed_independently_without_lost_pre_wait_wake() {
    let mut progress = Progress::default();
    let mut first = Progress::default();
    let mut second = Progress::default();
    assert!(!progress.observe(&mut first));
    assert!(progress.notify());
    assert!(progress.notify());
    assert!(progress.observe(&mut first));
    assert!(!progress.observe(&mut first));
    assert!(progress.observe(&mut second));
    assert!(!progress.observe(&mut second));
    assert!(progress.notify());
    assert!(progress.observe(&mut first));
    assert!(progress.observe(&mut second));
}
