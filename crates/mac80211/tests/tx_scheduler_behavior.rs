// SPDX-License-Identifier: GPL-2.0-only
//! Observable TX service and credit contracts; no reference scheduler trace.

use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU64},
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::tx_scheduler::{
    Ac, Cancel, Completion, Error, Limits, OwnerId, OwnerKind, OwnerSlot, PacketSlot, Policy,
    QueueId, QueueKey, QueueSlot, Receipt, Scheduler, Selection, StopReason, Traffic, Wmm,
};

type Test<T = ()> = Result<T, String>;
type Tx = Scheduler<u32, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<u32>>>;

fn checked<T, E: Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

fn policy() -> Test<Policy> {
    Ok(Policy {
        aql: true,
        tx_airtime: true,
        rx_airtime: true,
        threshold: 240,
        limits: [Limits::new(200, 400).ok_or("limits")?; 4],
        weight: NonZeroU16::new(512).ok_or("weight")?,
        active_us: 100_000,
    })
}

fn scheduler(policy: Policy) -> Test<Tx> {
    checked(Scheduler::new(
        NonZeroU64::MIN,
        policy,
        (0..4).map(|_| OwnerSlot::default()).collect(),
        (0..8).map(|_| QueueSlot::default()).collect(),
        (0..32).map(|_| PacketSlot::default()).collect(),
    ))
}

fn data(tx: &mut Tx, owner: OwnerId, link: u8, tid: u8) -> Test<QueueId> {
    checked(tx.add_queue(QueueKey {
        owner,
        link: Some(link),
        traffic: Traffic::Data(Tid::new(tid).ok_or("TID")?),
    }))
}

// Retry is permitted while a station pays back debt. Bound the total
// work, but never require a particular number of passes or queue order.
fn select(tx: &mut Tx, ac: Ac) -> Test<Option<QueueId>> {
    for _ in 0..1024 {
        match checked(tx.next_queue(ac))? {
            Selection::Ready(id) => return Ok(Some(id)),
            Selection::Blocked => return Ok(None),
            Selection::Retry => {}
        }
    }
    Err("eligible scheduling round did not converge".into())
}

fn publish(tx: &mut Tx, queue: QueueId, estimate: u32) -> Test<(u32, Receipt)> {
    let (packet, ticket) = checked(tx.reserve(queue, |_| estimate))?.into_parts();
    let receipt = checked(tx.prepare_publication(ticket))?;
    checked(tx.arm(receipt))?;
    Ok((packet, receipt))
}

#[test]
fn cross_link_and_cross_ac_airtime_credits_remain_independent() -> Test {
    let mut tx = scheduler(policy()?)?;
    let a = checked(tx.add_owner(OwnerKind::Peer))?;
    let b = checked(tx.add_owner(OwnerKind::Peer))?;
    let a0 = data(&mut tx, a, 0, 0)?;
    let a1 = data(&mut tx, a, 1, 3)?;
    let voice = data(&mut tx, b, 0, 6)?;
    let limits = [Limits::new(80, 160).ok_or("limits")?; 4];
    checked(tx.set_limits(a, Some(limits)))?;

    // A separate station/AC consumes the global threshold, not A's AC credits.
    for packet in [10, 11] {
        checked(tx.enqueue(voice, packet, 0))?;
    }
    assert!(tx.start_round(Ac::Voice));
    assert_eq!(select(&mut tx, Ac::Voice)?, Some(voice));
    let (v0, r0) = publish(&mut tx, voice, 120)?;
    let (v1, r1) = publish(&mut tx, voice, 120)?;
    checked(tx.return_queue(voice, 0))?;
    assert_eq!((v0, v1), (10, 11));
    assert_eq!(tx.total_pending_us(), 240);
    assert_eq!(tx.ac_pending_us(Ac::BestEffort), 0);

    checked(tx.enqueue(a0, 20, 1))?;
    assert!(tx.start_round(Ac::BestEffort));
    assert_eq!(select(&mut tx, Ac::BestEffort)?, Some(a0));
    let (p0, first) = publish(&mut tx, a0, 80)?;
    assert_eq!(p0, 20);
    checked(tx.return_queue(a0, 1))?;
    checked(tx.stop_queue(a0, StopReason::Driver, true, 1))?;
    for packet in [21, 22] {
        checked(tx.enqueue(a1, packet, 1))?;
    }
    assert!(tx.start_round(Ac::BestEffort));
    // The second link must not escape the same peer's low limit.
    assert_eq!(select(&mut tx, Ac::BestEffort)?, None);
    assert_eq!(checked(tx.airtime(a, Ac::BestEffort))?.pending_us, 80);
    assert_eq!(tx.total_pending_us(), 320);

    // Releasing the unrelated voice queue lowers global pressure. It must
    // not release A's original packet or claim an unmeasured transmission.
    checked(tx.complete(r0, Completion::Unmeasured, 2))?;
    assert_eq!(tx.total_pending_us(), 200);
    assert_eq!(checked(tx.airtime(b, Ac::Voice))?.tx_us, 0);
    assert!(tx.start_round(Ac::BestEffort));
    assert_eq!(select(&mut tx, Ac::BestEffort)?, Some(a1));
    let (p1, second) = publish(&mut tx, a1, 80)?;
    assert_eq!(p1, 21);
    // Admission must reject before invoking the estimate callback or taking
    // the queued packet. Removing the global load does not lift the high limit.
    checked(tx.complete(r1, Completion::Measured(45), 3))?;
    let mut estimated = false;
    assert_eq!(
        tx.reserve(a1, |_| {
            estimated = true;
            80
        })
        .err(),
        Some(Error::Airtime)
    );
    assert!(!estimated);
    assert_eq!(checked(tx.queue_state(a1))?.queued, 1);
    assert_eq!(tx.total_pending_us(), 160);
    assert_eq!(tx.ac_pending_us(Ac::Voice), 0);

    checked(tx.complete(second, Completion::Measured(37), 3))?;
    assert_eq!(tx.total_pending_us(), 80);
    assert_eq!(
        tx.complete(second, Completion::Measured(999), 3),
        Err(Error::Stale)
    );
    assert_eq!(checked(tx.airtime(a, Ac::BestEffort))?.tx_us, 37);
    let (packet, ticket) = checked(tx.reserve(a1, |_| 80))?.into_parts();
    assert_eq!(packet, 22);
    assert_eq!(
        checked(tx.cancel(ticket, packet, Cancel::Return, 3))?,
        Some(22)
    );
    checked(tx.return_queue(a1, 3))?;
    checked(tx.complete(first, Completion::Measured(63), 4))?;
    assert_eq!(checked(tx.airtime(a, Ac::BestEffort))?.tx_us, 100);
    assert_eq!(checked(tx.airtime(b, Ac::Voice))?.tx_us, 45);
    assert_eq!(tx.total_pending_us(), 0);
    assert_eq!(tx.ac_pending_us(Ac::BestEffort), 0);
    Ok(())
}

#[test]
fn unsupported_airtime_estimation_is_not_invoked_or_reported_as_measurement() -> Test {
    let mut tx = scheduler(Policy {
        aql: false,
        tx_airtime: false,
        rx_airtime: false,
        ..policy()?
    })?;
    let peer = checked(tx.add_owner(OwnerKind::Peer))?;
    let queue = data(&mut tx, peer, 0, 0)?;
    for packet in 0..4 {
        checked(tx.enqueue(queue, packet, 0))?;
    }
    assert!(tx.start_round(Ac::BestEffort));
    assert_eq!(select(&mut tx, Ac::BestEffort)?, Some(queue));
    let mut receipts = Vec::new();
    for expected in 0..4 {
        let mut estimated = false;
        let (packet, ticket) = checked(tx.reserve(queue, |_| {
            estimated = true;
            u32::MAX
        }))?
        .into_parts();
        assert_eq!(packet, expected);
        assert!(!estimated);
        let receipt = checked(tx.prepare_publication(ticket))?;
        checked(tx.arm(receipt))?;
        receipts.push(receipt);
    }
    checked(tx.return_queue(queue, 0))?;
    assert_eq!(tx.total_pending_us(), 0);
    assert_eq!(checked(tx.queue_state(queue))?.outstanding, 4);
    for receipt in receipts.into_iter().rev() {
        checked(tx.complete(receipt, Completion::Unmeasured, 1))?;
    }
    assert_eq!(checked(tx.airtime(peer, Ac::BestEffort))?.tx_us, 0);
    checked(tx.record_airtime(peer, Ac::BestEffort, 125, 75, 2))?;
    let measured = checked(tx.airtime(peer, Ac::BestEffort))?;
    assert_eq!(
        (measured.tx_us, measured.rx_us, measured.pending_us),
        (125, 75, 0)
    );
    Ok(())
}

fn weighted_service(weights: [u16; 2], costs: [u32; 2], reverse: bool) -> Test<[u64; 2]> {
    let mut tx = scheduler(Policy {
        aql: false,
        ..policy()?
    })?;
    let owners = [
        checked(tx.add_owner(OwnerKind::Peer))?,
        checked(tx.add_owner(OwnerKind::Peer))?,
    ];
    let queues = [
        data(&mut tx, owners[0], 0, 0)?,
        data(&mut tx, owners[1], 0, 0)?,
    ];
    let order = if reverse { [1, 0] } else { [0, 1] };
    for i in order {
        checked(tx.set_weight(owners[i], NonZeroU16::new(weights[i]).ok_or("weight")?))?;
        checked(tx.enqueue(queues[i], 0, 0))?;
    }
    let mut served = [0_u32; 2];
    let mut airtime = [0_u64; 2];
    for now in 1..=4096 {
        assert!(tx.start_round(Ac::BestEffort));
        let queue = select(&mut tx, Ac::BestEffort)?.ok_or("backlogged stations stalled")?;
        let i = usize::from(queue == queues[1]);
        assert_eq!(queue, queues[i]);
        let (packet, receipt) = publish(&mut tx, queue, 0)?;
        assert_eq!(packet, served[i]);
        checked(tx.complete(receipt, Completion::Measured(costs[i]), now))?;
        served[i] += 1;
        airtime[i] += u64::from(costs[i]);
        checked(tx.enqueue(queue, served[i], now))?;
        checked(tx.return_queue(queue, now))?;
    }
    for i in 0..2 {
        assert!(served[i] > 0, "station {i} starved");
        assert_eq!(
            checked(tx.airtime(owners[i], Ac::BestEffort))?.tx_us,
            airtime[i]
        );
    }
    Ok(airtime)
}

#[test]
fn sustained_service_is_weighted_by_airtime_not_packet_count_or_activation_order() -> Test {
    // The offered load is permanently backlogged. Check only the long-run
    // airtime share, allowing arbitrary short-term ordering and burst policy.
    for (weights, costs) in [
        ([100, 100], [80, 400]),
        ([100, 200], [80, 400]),
        ([200, 100], [400, 80]),
    ] {
        for reverse in [false, true] {
            let time = weighted_service(weights, costs, reverse)?;
            let actual = time[0] * u64::from(weights[1]);
            let expected = time[1] * u64::from(weights[0]);
            assert!(
                actual.abs_diff(expected) * 10 <= actual.max(expected),
                "airtime shares outside 10%: {weights:?}, {costs:?}, {time:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn wmm_admission_preserves_ordinary_qos_and_honors_explicit_reservation() -> Test {
    for (up, ac) in [
        (0, Ac::BestEffort),
        (1, Ac::Background),
        (2, Ac::Background),
        (3, Ac::BestEffort),
        (4, Ac::Video),
        (5, Ac::Video),
        (6, Ac::Voice),
        (7, Ac::Voice),
    ] {
        let tid = Tid::new(up).ok_or("priority")?;
        assert_eq!(Wmm::default().classify(tid, true, false).ac, ac);
        let reserved = Wmm {
            reserved: Some(tid),
            ..Wmm::default()
        };
        let other = reserved.classify(tid, true, false);
        assert_eq!(other.ac, ac);
        assert_ne!(other.tid, tid);
        let admission = Wmm {
            admission_required: 1 << up,
            admitted: [None; 4],
            reserved: None,
        };
        if !matches!(ac, Ac::Background) {
            assert_ne!(admission.classify(tid, true, false).ac, ac);
        }
        let mut admitted = admission;
        admitted.admitted[ac.index()] = Some(tid);
        assert_eq!(admitted.classify(tid, true, false).tid, tid);
    }
    let voice = Tid::new(6).ok_or("priority")?;
    let background = Tid::new(1).ok_or("priority")?;
    assert_eq!(
        Wmm::default().classify(voice, false, false).ac,
        Ac::BestEffort
    );
    assert_eq!(
        Wmm::default().classify(background, true, true).ac,
        Ac::Voice
    );
    Ok(())
}
