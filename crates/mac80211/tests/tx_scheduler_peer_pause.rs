// SPDX-License-Identifier: GPL-2.0-only
//! A reversible peer-wide fence must join real queue and packet ownership.

use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU64},
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::tx_scheduler::{
    Ac, Cancel, Completion, Error, Limits, OwnerId, OwnerKind, OwnerSlot, PacketSlot, Policy,
    QueueId, QueueKey, QueueSlot, Scheduler, Selection, StopReason, Traffic,
};

type Test<T = ()> = Result<T, String>;
type Tx = Scheduler<u32, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<u32>>>;

fn check<T, E: Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

fn scheduler() -> Test<Tx> {
    check(Scheduler::new(
        NonZeroU64::MIN,
        Policy {
            aql: false,
            tx_airtime: true,
            rx_airtime: true,
            threshold: 240,
            limits: [Limits::new(200, 400).ok_or("limits")?; 4],
            weight: NonZeroU16::new(512).ok_or("weight")?,
            active_us: 100_000,
        },
        (0..4).map(|_| OwnerSlot::default()).collect(),
        (0..8).map(|_| QueueSlot::default()).collect(),
        (0..16).map(|_| PacketSlot::default()).collect(),
    ))
}

fn queue(tx: &mut Tx, owner: OwnerId, link: u8, traffic: Traffic) -> Test<QueueId> {
    check(tx.add_queue(QueueKey {
        owner,
        link: Some(link),
        traffic,
    }))
}

#[test]
fn pause_rejects_all_new_peer_ownership_and_waits_for_selected_and_zero_airtime_flights() -> Test {
    let mut tx = scheduler()?;
    let owner = check(tx.add_owner(OwnerKind::Peer))?;
    let unrelated = check(tx.add_owner(OwnerKind::Peer))?;
    let data = queue(&mut tx, owner, 1, Traffic::Data(Tid::ZERO))?;
    let control = queue(
        &mut tx,
        owner,
        9,
        Traffic::ControlPort(Some(Tid::new(6).ok_or("tid")?)),
    )?;
    let other = queue(&mut tx, unrelated, 1, Traffic::NonQos)?;
    for value in [10, 11] {
        check(tx.enqueue(data, value, 0))?;
    }
    check(tx.enqueue(control, 12, 0))?;
    assert!(tx.start_round(Ac::BestEffort));
    assert_eq!(
        check(tx.next_queue(Ac::BestEffort))?,
        Selection::Ready(data)
    );
    let (a, first) = check(tx.reserve(data, |_| 0))?.into_parts();
    let first = check(tx.prepare_publication(first))?;
    check(tx.arm(first))?;
    let (b, second) = check(tx.reserve(data, |_| 0))?.into_parts();
    let second_receipt = check(tx.prepare_publication(second))?;
    assert_eq!(tx.total_pending_us(), 0);
    let pause = check(tx.pause_owner(owner))?;
    assert_eq!(tx.pause_owner(owner), Err(Error::Busy));
    assert!(!check(tx.pause_drained(pause))?);
    assert!(!check(tx.pause_quiescent(pause))?);
    assert_eq!(
        tx.enqueue(control, 13, 1).err().ok_or("accepted")?.packet,
        13
    );
    assert!(
        tx.add_queue(QueueKey {
            owner,
            link: Some(12),
            traffic: Traffic::NonQos
        })
        .is_err()
    );
    assert_eq!(tx.reserve(data, |_| 0).err(), Some(Error::Stopped));
    assert_eq!(tx.arm(second_receipt), Err(Error::Stopped));
    check(tx.stop_queue(data, StopReason::Driver, false, 1))?;
    check(tx.stop_ac(Ac::BestEffort, StopReason::Driver, false))?;
    assert!(check(tx.queue_state(data))?.stopped);
    assert_eq!(check(tx.cancel(second, b, Cancel::Requeue, 1))?, Some(11));
    assert_eq!(check(tx.drain(control))?, Some(12));
    check(tx.complete(first, Completion::Unmeasured, 1))?;
    assert_eq!(a, 10);
    // The original driver selection is a separate owner even after all
    // packets have returned.
    assert!(!check(tx.pause_drained(pause))?);
    assert!(!check(tx.pause_quiescent(pause))?);
    check(tx.return_queue(data, 1))?;
    assert!(check(tx.pause_drained(pause))?);

    check(tx.enqueue(other, 21, 2))?;
    assert!(tx.start_round(Ac::BestEffort));
    assert_eq!(
        check(tx.next_queue(Ac::BestEffort))?,
        Selection::Ready(other)
    );
    let (packet, ticket) = check(tx.reserve(other, |_| 0))?.into_parts();
    assert_eq!(
        check(tx.cancel(ticket, packet, Cancel::Return, 2))?,
        Some(21)
    );
    check(tx.return_queue(other, 2))?;

    check(tx.resume_owner(pause, 3))?;
    assert_eq!(tx.pause_drained(pause), Err(Error::Stale));
    let next = check(tx.pause_owner(owner))?;
    assert_eq!(tx.resume_owner(pause, 3), Err(Error::Stale));
    assert!(check(tx.pause_drained(next))?);
    check(tx.close_owner(owner))?;
    assert_eq!(tx.resume_owner(next, 3), Err(Error::Stopped));
    check(tx.retire_queue(data))?;
    check(tx.retire_queue(control))?;
    check(tx.retire_owner(owner))?;
    Ok(())
}

#[test]
fn cancelled_pause_preserves_fifo_and_independent_power_save() -> Test {
    let mut tx = scheduler()?;
    let owner = check(tx.add_owner(OwnerKind::Peer))?;
    let data = queue(&mut tx, owner, 2, Traffic::Data(Tid::ZERO))?;
    for value in [1, 2] {
        check(tx.enqueue(data, value, 0))?;
    }
    check(tx.stop_queue(data, StopReason::PowerSave, true, 0))?;
    let pause = check(tx.pause_owner(owner))?;
    assert!(!check(tx.pause_drained(pause))?);
    assert!(check(tx.pause_quiescent(pause))?);
    check(tx.resume_owner(pause, 1))?;
    assert_eq!(tx.pause_quiescent(pause), Err(Error::Stale));
    assert!(check(tx.queue_state(data))?.stopped);
    assert!(!tx.start_round(Ac::BestEffort));
    check(tx.stop_queue(data, StopReason::PowerSave, false, 2))?;
    assert!(tx.start_round(Ac::BestEffort));
    assert_eq!(
        check(tx.next_queue(Ac::BestEffort))?,
        Selection::Ready(data)
    );
    for expected in [1, 2] {
        let (packet, ticket) = check(tx.reserve(data, |_| 0))?.into_parts();
        assert_eq!(
            check(tx.cancel(ticket, packet, Cancel::Return, 2))?,
            Some(expected)
        );
    }
    check(tx.return_queue(data, 2))?;
    Ok(())
}
