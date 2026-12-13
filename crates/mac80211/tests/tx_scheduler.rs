// SPDX-License-Identifier: GPL-2.0-only

use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU64},
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::tx_scheduler::{
    Ac, Cancel, Completion, Dispatch, Error, Limits, OwnerId, OwnerKind, OwnerSlot, PacketSlot,
    Policy, QueueId, QueueKey, QueueSlot, Receipt, Scheduler, Selection, StopReason, Traffic, Wmm,
    estimate_us,
};

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn policy() -> Result<Policy, String> {
    Ok(Policy {
        aql: true,
        tx_airtime: true,
        rx_airtime: true,
        threshold: 300,
        limits: [Limits::new(100, 200).ok_or("limits")?; 4],
        weight: NonZeroU16::new(100).ok_or("weight")?,
        active_us: 100_000,
    })
}

type TestScheduler<P> = Scheduler<P, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<P>>>;

fn new_scheduler<P: Debug>(epoch: u64) -> Result<TestScheduler<P>, String> {
    let owners = (0..4).map(|_| OwnerSlot::default()).collect();
    let queues = (0..16).map(|_| QueueSlot::default()).collect();
    let packets = (0..64).map(|_| PacketSlot::default()).collect();
    check(Scheduler::new(
        NonZeroU64::new(epoch).ok_or("epoch")?,
        policy()?,
        owners,
        queues,
        packets,
    ))
}

fn with_scheduler<P: Debug, R>(
    epoch: u64,
    f: impl FnOnce(&mut TestScheduler<P>) -> Result<R, String>,
) -> Result<R, String> {
    let mut scheduler = new_scheduler(epoch)?;
    f(&mut scheduler)
}

fn queue<P>(
    scheduler: &mut TestScheduler<P>,
    owner: OwnerId,
    link: u8,
    tid: u8,
) -> Result<QueueId, String> {
    check(scheduler.add_queue(QueueKey {
        owner,
        link: Some(link),
        traffic: Traffic::Data(Tid::new(tid).ok_or("TID")?),
    }))
}

fn next<P>(scheduler: &mut TestScheduler<P>, ac: Ac) -> Result<Option<QueueId>, String> {
    for _ in 0..100 {
        match check(scheduler.next_queue(ac))? {
            Selection::Ready(id) => return Ok(Some(id)),
            Selection::Blocked => return Ok(None),
            Selection::Retry => {}
        }
    }
    Err("scheduler did not settle".into())
}

fn arm<P: Debug>(
    scheduler: &mut TestScheduler<P>,
    dispatch: Dispatch<P>,
) -> Result<(P, Receipt), String> {
    let (packet, ticket) = dispatch.into_parts();
    let receipt = check(scheduler.prepare_publication(ticket))?;
    check(scheduler.arm(receipt))?;
    Ok((packet, receipt))
}

fn terminal<P, Q>(
    scheduler: &mut TestScheduler<P>,
    (packet, ticket): (Q, Receipt),
    outcome: Completion,
    now: u64,
) -> Result<Q, String> {
    check(scheduler.complete(ticket, outcome, now))?;
    Ok(packet)
}

fn cancel<P: Debug>(
    scheduler: &mut TestScheduler<P>,
    dispatch: Dispatch<P>,
    how: Cancel,
    now: u64,
) -> Result<Option<P>, String> {
    let (packet, ticket) = dispatch.into_parts();
    check(scheduler.cancel(ticket, packet, how, now))
}

#[test]
fn original_packet_priority_matches_reference_precedence_and_all_dscp() -> Result<(), String> {
    use wireless_ieee80211::scatter::Span;
    use wireless_mac80211::tx_scheduler::{PriorityInput, QosMap};
    let expected = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, 1, 0, 2, 3, 2, 3, 2, 3, 2, 4, 3, 4, 3, 4, 3,
        4, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 6, 5, 6, 5, 7, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7,
        7, 7, 7, 7,
    ];
    let mut map = [255; 20];
    map[..4].copy_from_slice(&[46, 1, 46, 2]);
    map[4 + 2 * 3..4 + 2 * 4].copy_from_slice(&[0, 63]);
    let map = QosMap::new(&map).ok_or("map")?;
    for (dscp, expected) in (0u8..64).zip(expected) {
        for ecn in 0..4 {
            let tc = (dscp << 2) | ecn;
            let mut ipv4 = [0; 20];
            ipv4[0] = 0x45;
            ipv4[1] = tc;
            let mut ipv6 = [0; 40];
            ipv6[0] = 0x60 | tc >> 4;
            ipv6[1] = tc << 4;
            let chunks = [&ipv6[..1], &ipv6[1..7], &ipv6[7..]];
            let a = PriorityInput::capture(0, Some(0), 0x0800, Span::linear(&ipv4));
            let b = PriorityInput::capture(0, None, 0x86dd, check(Span::new(&chunks))?);
            assert_eq!(a, PriorityInput::Dscp(dscp));
            assert_eq!(a, b);
            assert_eq!(a.classify(None).get(), expected);
            assert_eq!(a.classify(Some(map)).get(), if dscp == 46 { 1 } else { 3 });
            for pcp in 1..8 {
                assert_eq!(
                    PriorityInput::capture(0, Some(pcp), 0x0800, Span::linear(&ipv4))
                        .classify(Some(map))
                        .get(),
                    pcp
                );
                for direct in 0..8 {
                    assert_eq!(
                        PriorityInput::capture(
                            256 + u32::from(direct),
                            Some(pcp),
                            0x0800,
                            Span::linear(&ipv4)
                        )
                        .classify(Some(map))
                        .get(),
                        direct
                    );
                }
            }
        }
    }
    for tc in 0..8 {
        let label = [0, 0, tc << 1, 0];
        for protocol in [0x8847, 0x8848] {
            assert_eq!(
                PriorityInput::capture(0, None, protocol, Span::linear(&label))
                    .classify(Some(map))
                    .get(),
                tc
            );
        }
    }
    for protocol in [0x0800, 0x86dd, 0x8847, 0x8848, 0x0806] {
        assert_eq!(
            PriorityInput::capture(0, None, protocol, Span::linear(&[0; 3])),
            PriorityInput::Default
        );
    }
    assert_eq!(
        PriorityInput::capture(0, None, 0x8917, Span::linear(&[]))
            .classify(Some(map))
            .get(),
        7
    );
    assert!(QosMap::new(&[0; 15]).is_none());
    assert!(QosMap::new(&[0; 17]).is_none());
    assert!(QosMap::new(&[0; 60]).is_none());
    let mut invalid = [0; 18];
    invalid[1] = 8;
    assert!(QosMap::new(&invalid).is_none());
    Ok(())
}

#[test]
fn classification_and_aql_boundaries() -> Result<(), String> {
    let map = [
        Ac::BestEffort,
        Ac::Background,
        Ac::Background,
        Ac::BestEffort,
        Ac::Video,
        Ac::Video,
        Ac::Voice,
        Ac::Voice,
    ];
    for tid in 0..16 {
        let tid = Tid::new(tid).ok_or("TID")?;
        assert_eq!(Ac::from_tid(tid), map[usize::from(tid.get() & 7)]);
        let result = Wmm::default().classify(tid, false, true);
        assert_eq!(result.tid.get(), 0);
        assert_eq!(result.ac, Ac::BestEffort);
        assert_eq!(Wmm::default().classify(tid, true, true).tid.get(), 7);
    }
    let voice = Tid::new(6).ok_or("TID")?;
    let policy = Wmm {
        admission_required: 0b1111_1001,
        ..Wmm::default()
    };
    assert_eq!(policy.classify(voice, true, false).tid.get(), 2);
    let admitted = Wmm {
        admitted: [None, Tid::new(5), None, None],
        ..policy
    };
    assert_eq!(admitted.classify(voice, true, false).tid.get(), 5);
    for up in 0..8 {
        let tid = Tid::new(up).ok_or("TID")?;
        let policy = Wmm {
            reserved: Some(tid),
            ..Wmm::default()
        };
        let other = policy.classify(tid, true, false);
        assert_eq!(other.ac, Ac::from_tid(tid));
        assert_ne!(other.tid, tid);
    }
    let limits = Limits::new(100, 200).ok_or("limits")?;
    assert_eq!(Limits::new(200, 100), None);
    assert!(limits.allows(99, 900, 300));
    assert!(limits.allows(100, 299, 300));
    assert!(!limits.allows(100, 300, 300));
    assert!(!limits.allows(200, 0, 300));
    assert_eq!(limits.ac_limit(0), 200);
    assert_eq!(limits.ac_limit(3), 300);
    for raw in 0..=u32::from(u16::MAX) {
        assert_eq!(u32::from(estimate_us(raw)), raw.min(4095) & !3);
    }
    assert_eq!(estimate_us(u32::MAX), 4092);
    Ok(())
}

#[test]
fn shared_peer_ac_credits_and_exact_terminal_retirement() -> Result<(), String> {
    with_scheduler(1, |scheduler| {
        let peer = check(scheduler.add_owner(OwnerKind::Peer))?;
        let other = check(scheduler.add_owner(OwnerKind::Peer))?;
        let q0 = queue(scheduler, peer, 0, 0)?;
        let q1 = queue(scheduler, peer, 1, 3)?;
        let q2 = queue(scheduler, other, 0, 0)?;
        assert_eq!(
            scheduler.add_queue(check(scheduler.key(q0))?),
            Err(Error::Duplicate)
        );
        for value in 0..3 {
            check(scheduler.enqueue(q0, value, 1_000_000))?;
        }
        check(scheduler.enqueue(q1, 10, 1_000_000))?;
        check(scheduler.enqueue(q2, 20, 1_000_000))?;
        // Each queue must get its own packet and receipt. The relative
        // order of independent queues is not part of this contract.
        assert!(scheduler.start_round(Ac::BestEffort));
        let ids = [q0, q1, q2];
        let mut packets = [None; 3];
        let mut ticket = None;
        for _ in 0..3 {
            let q = next(scheduler, Ac::BestEffort)?.ok_or("queue starved")?;
            let i = ids.iter().position(|id| *id == q).ok_or("foreign queue")?;
            assert!(packets[i].is_none());
            let p = check(scheduler.reserve(q, |_| 100))?;
            if i == 0 {
                ticket = Some(p.ticket());
            }
            packets[i] = Some(arm(scheduler, p)?);
            if i < 2 && packets[0].is_some() && packets[1].is_some() {
                assert_eq!(scheduler.reserve(q, |_| 100).err(), Some(Error::Airtime));
            }
            check(scheduler.return_queue(q, 1_000_000))?;
        }
        let [p0, p1, p2] = packets.map(|p| p.ok_or("missing packet"));
        let (p0, p1, p2) = (p0?, p1?, p2?);
        let ticket = ticket.ok_or("missing ticket")?;
        assert_eq!(
            check(scheduler.airtime(peer, Ac::BestEffort))?.pending_us,
            200
        );
        assert_eq!(scheduler.total_pending_us(), 300);
        assert_eq!(scheduler.ac_pending_us(Ac::BestEffort), 300);
        assert!(!scheduler.start_round(Ac::BestEffort));
        assert_eq!(
            terminal(scheduler, p1, Completion::Measured(125), 1_000_010)?,
            10
        );
        assert_eq!(
            check(scheduler.airtime(peer, Ac::BestEffort))?.pending_us,
            100
        );
        assert_eq!(scheduler.total_pending_us(), 200);
        assert_eq!(check(scheduler.airtime(peer, Ac::BestEffort))?.tx_us, 125);
        assert_eq!(
            terminal(scheduler, p2, Completion::Unmeasured, 1_000_010)?,
            20
        );
        assert_eq!(
            terminal(scheduler, p0, Completion::Measured(200), 1_000_010)?,
            0
        );
        assert_eq!(scheduler.total_pending_us(), 0);
        assert_eq!(check(scheduler.airtime(peer, Ac::BestEffort))?.tx_us, 325);
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q0));
        let p = check(scheduler.reserve(q0, |_| 0))?;
        assert_ne!(p.ticket(), ticket);
        assert_eq!(cancel(scheduler, p, Cancel::Return, 1_000_020)?, Some(1));
        check(scheduler.return_queue(q0, 1_000_020))?;
        Ok(())
    })
}

#[test]
fn cancellation_preserves_fifo_even_out_of_order_and_stop_reasons() -> Result<(), String> {
    with_scheduler(2, |scheduler| {
        let owner = check(scheduler.add_owner(OwnerKind::Peer))?;
        let q = queue(scheduler, owner, 0, 0)?;
        for packet in 0..5 {
            check(scheduler.enqueue(q, packet, 100))?;
        }
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        let first = check(scheduler.reserve(q, |_| 12))?;
        let second = check(scheduler.reserve(q, |_| 16))?;
        let third = check(scheduler.reserve(q, |_| 20))?;
        let first_receipt = check(scheduler.prepare_publication(first.ticket()))?;
        check(scheduler.stop_queue(q, StopReason::Aggregation, true, 110))?;
        check(scheduler.stop_queue(q, StopReason::Driver, true, 110))?;
        assert_eq!(scheduler.arm(first_receipt), Err(Error::Stopped));
        assert_eq!(cancel(scheduler, second, Cancel::Requeue, 120)?, None);
        assert_eq!(cancel(scheduler, first, Cancel::Requeue, 120)?, None);
        assert_eq!(cancel(scheduler, third, Cancel::Requeue, 120)?, None);
        assert_eq!(scheduler.total_pending_us(), 0);
        check(scheduler.return_queue(q, 120))?;
        check(scheduler.stop_queue(q, StopReason::Driver, false, 130))?;
        assert!(!scheduler.start_round(Ac::BestEffort));
        assert!(check(scheduler.queue_state(q))?.stopped);
        check(scheduler.stop_queue(q, StopReason::Aggregation, false, 140))?;
        assert!(!check(scheduler.queue_state(q))?.stopped);
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        for expected in 0..5 {
            let packet = check(scheduler.reserve(q, |_| 0))?;
            assert_eq!(*packet.packet(), expected);
            let packet = arm(scheduler, packet)?;
            assert_eq!(
                terminal(scheduler, packet, Completion::Unmeasured, 150)?,
                expected
            );
        }
        assert_eq!(scheduler.reserve(q, |_| 0).err(), Some(Error::Empty));
        check(scheduler.return_queue(q, 150))?;
        assert_eq!(scheduler.total_pending_us(), 0);
        Ok(())
    })
}

#[test]
fn close_retain_published_owners_and_reject_other_epochs() -> Result<(), String> {
    with_scheduler(3, |scheduler| {
        let owner = check(scheduler.add_owner(OwnerKind::Peer))?;
        let q = queue(scheduler, owner, 14, 6)?;
        let packet = Box::new([42_u8; 64]);
        let address = packet.as_ptr();
        check(scheduler.enqueue(q, packet, 100))?;
        check(scheduler.enqueue(q, Box::new([43_u8; 64]), 100))?;
        check(scheduler.enqueue(q, Box::new([44_u8; 64]), 100))?;
        assert!(scheduler.start_round(Ac::Voice));
        assert_eq!(next(scheduler, Ac::Voice)?, Some(q));
        let p = check(scheduler.reserve(q, |_| 80))?;
        assert_eq!(p.packet().as_ptr(), address);
        let (packet, ticket) = arm(scheduler, p)?;
        let p = ((packet, 123_u32), ticket);
        let staged = check(scheduler.reserve(q, |_| 16))?;
        let staged_receipt = check(scheduler.prepare_publication(staged.ticket()))?;
        check(scheduler.close_owner(owner))?;
        assert_eq!(scheduler.retire_queue(q), Err(Error::Busy));
        assert_eq!(scheduler.retire_owner(owner), Err(Error::Busy));
        assert_eq!(queue(scheduler, owner, 0, 0).err(), Some("Stopped".into()));
        assert_eq!(scheduler.arm(staged_receipt), Err(Error::Stopped));
        let staged = cancel(scheduler, staged, Cancel::Requeue, 200)?.ok_or("resurrected")?;
        assert_eq!(staged[0], 43);
        assert_eq!(check(scheduler.drain(q))?.ok_or("packet")?[0], 44);
        assert!(check(scheduler.drain(q))?.is_none());
        check(scheduler.return_queue(q, 200))?;
        assert_eq!(scheduler.retire_queue(q), Err(Error::Busy));
        assert_eq!(scheduler.total_pending_us(), 80);
        let p = with_scheduler::<Box<[u8; 64]>, _>(4, |replacement| {
            let foreign = check(replacement.add_owner(OwnerKind::Peer))?;
            let foreign_queue = queue(replacement, foreign, 14, 6)?;
            check(replacement.enqueue(foreign_queue, Box::new([45_u8; 64]), 100))?;
            assert!(replacement.start_round(Ac::Voice));
            assert_eq!(next(replacement, Ac::Voice)?, Some(foreign_queue));
            let dispatch = check(replacement.reserve(foreign_queue, |_| 80))?;
            let foreign_packet = arm(replacement, dispatch)?;
            assert_eq!(
                replacement.complete(p.1, Completion::Unmeasured, 200),
                Err(Error::Stale)
            );
            assert_eq!(replacement.total_pending_us(), 80);
            assert_eq!(
                terminal(replacement, foreign_packet, Completion::Unmeasured, 200)?[0],
                45
            );
            Ok(p)
        })?;
        let (packet, mapping) = terminal(scheduler, p, Completion::Unmeasured, 200)?;
        assert_eq!(packet.as_ptr(), address);
        assert_eq!(mapping, 123);
        assert_eq!(scheduler.total_pending_us(), 0);
        check(scheduler.retire_queue(q))?;
        check(scheduler.retire_owner(owner))?;
        let replacement = check(scheduler.add_owner(OwnerKind::Peer))?;
        let replacement_queue = queue(scheduler, replacement, 14, 6)?;
        assert_ne!(replacement, owner);
        assert_ne!(replacement_queue, q);
        assert_eq!(scheduler.queue_state(q), Err(Error::Stale));
        assert_eq!(scheduler.airtime(owner, Ac::Voice), Err(Error::Stale));
        Ok(())
    })
}

#[test]
fn yielding_a_selected_head_preserves_fair_round_progress() -> Result<(), String> {
    with_scheduler(51, |scheduler| {
        let a = check(scheduler.add_owner(OwnerKind::Peer))?;
        let b = check(scheduler.add_owner(OwnerKind::Peer))?;
        let aq = queue(scheduler, a, 0, 0)?;
        let bq = queue(scheduler, b, 0, 3)?;
        check(scheduler.enqueue(bq, 20, 1))?;
        check(scheduler.enqueue(aq, 10, 1))?;
        check(scheduler.enqueue(aq, 11, 1))?;
        check(scheduler.stop_queue(bq, StopReason::Channel, true, 1))?;
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(aq));
        check(scheduler.stop_queue(bq, StopReason::Channel, false, 2))?;
        // A rejected RF/MLME head must not stop this entire AC round.
        check(scheduler.return_queue(aq, 2))?;
        assert_eq!(check(scheduler.queue_state(aq))?.queued, 2);
        assert_eq!(scheduler.return_queue(aq, 2), Err(Error::Busy));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(bq));
        let packet = check(scheduler.reserve(bq, |_| 32))?;
        assert_eq!(cancel(scheduler, packet, Cancel::Return, 3)?, Some(20));
        check(scheduler.return_queue(bq, 3))?;
        assert_eq!(next(scheduler, Ac::BestEffort)?, None);
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(aq));
        let packet = check(scheduler.reserve(aq, |_| 32))?;
        assert_eq!(cancel(scheduler, packet, Cancel::Return, 4)?, Some(10));
        check(scheduler.return_queue(aq, 4))?;
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(aq));
        let packet = check(scheduler.reserve(aq, |_| 32))?;
        assert_eq!(cancel(scheduler, packet, Cancel::Return, 5)?, Some(11));
        check(scheduler.return_queue(aq, 5))?;
        assert_eq!(scheduler.total_pending_us(), 0);
        Ok(())
    })
}

#[test]
fn yielding_round_retries_unserved_deficit_behind_served_head() -> Result<(), String> {
    with_scheduler(52, |scheduler| {
        let a = check(scheduler.add_owner(OwnerKind::Peer))?;
        let b = check(scheduler.add_owner(OwnerKind::Peer))?;
        let aq = queue(scheduler, a, 0, 0)?;
        let bq = queue(scheduler, b, 0, 3)?;
        check(scheduler.enqueue(bq, 20, 1))?;
        check(scheduler.enqueue(aq, 10, 1))?;
        check(scheduler.record_airtime(b, Ac::BestEffort, 500, 0, 2))?;
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(
            check(scheduler.next_queue(Ac::BestEffort))?,
            Selection::Ready(aq)
        );
        check(scheduler.return_queue(aq, 2))?;
        // The rejected head must not strand the other indebted peer.
        for _ in 0..8 {
            match check(scheduler.next_queue(Ac::BestEffort))? {
                Selection::Ready(id) => {
                    assert_eq!(id, bq);
                    let packet = check(scheduler.reserve(bq, |_| 32))?;
                    assert_eq!(cancel(scheduler, packet, Cancel::Return, 3)?, Some(20));
                    check(scheduler.return_queue(bq, 3))?;
                    assert_eq!(
                        check(scheduler.next_queue(Ac::BestEffort))?,
                        Selection::Blocked
                    );
                    return Ok(());
                }
                Selection::Retry => {}
                Selection::Blocked => return Err("unserved deficit was stranded".into()),
            }
        }
        Err("deficit did not replenish".into())
    })
}

#[test]
fn fairness_activity_and_wraparound() -> Result<(), String> {
    with_scheduler(5, |scheduler| {
        let a = check(scheduler.add_owner(OwnerKind::Peer))?;
        let b = check(scheduler.add_owner(OwnerKind::Peer))?;
        let aq = queue(scheduler, a, 0, 0)?;
        let bq = queue(scheduler, b, 0, 3)?;
        let now = u64::MAX - 10;
        check(scheduler.enqueue(aq, 0, now))?;
        check(scheduler.enqueue(bq, 1, now))?;
        check(scheduler.set_weight(b, NonZeroU16::new(50).ok_or("weight")?))?;
        check(scheduler.record_airtime(b, Ac::BestEffort, 400, 50, 5))?;
        assert_eq!(
            check(scheduler.airtime(b, Ac::BestEffort))?.deficit_us,
            -350
        );
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(aq));
        let a = check(scheduler.reserve(aq, |_| 0))?;
        cancel(scheduler, a, Cancel::Return, 5)?;
        check(scheduler.return_queue(aq, 5))?;
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(bq));
        let b_packet = check(scheduler.reserve(bq, |_| 0))?;
        cancel(scheduler, b_packet, Cancel::Return, 5)?;
        check(scheduler.return_queue(bq, 5))?;
        let before = check(scheduler.airtime(b, Ac::BestEffort))?;
        check(scheduler.record_airtime(b, Ac::BestEffort, 1, 1, 200_000))?;
        let after = check(scheduler.airtime(b, Ac::BestEffort))?;
        assert_eq!(after.deficit_us, before.deficit_us);
        assert_eq!(after.tx_us, before.tx_us + 1);
        assert_eq!(after.rx_us, before.rx_us + 1);
        Ok(())
    })
}

#[test]
fn capacity_ac_stop_and_interface_admission() -> Result<(), String> {
    with_scheduler(6, |scheduler| {
        let peer = check(scheduler.add_owner(OwnerKind::Peer))?;
        let interface = check(scheduler.add_owner(OwnerKind::Interface))?;
        let data = queue(scheduler, peer, 0, 0)?;
        let management = check(scheduler.add_queue(QueueKey {
            owner: interface,
            link: None,
            traffic: Traffic::Management,
        }))?;
        assert_eq!(
            scheduler.add_queue(QueueKey {
                owner: peer,
                link: Some(15),
                traffic: Traffic::NonQos
            }),
            Err(Error::Invalid)
        );
        for packet in 0..63 {
            check(scheduler.enqueue(data, packet, 1))?;
        }
        check(scheduler.enqueue(management, 63, 1))?;
        let rejected = scheduler.enqueue(data, 64, 1).err().ok_or("overfull")?;
        assert_eq!((rejected.reason, rejected.packet), (Error::Full, 64));
        check(scheduler.stop_ac(Ac::BestEffort, StopReason::Channel, true))?;
        check(scheduler.stop_ac(Ac::BestEffort, StopReason::Recovery, true))?;
        assert!(!scheduler.start_round(Ac::BestEffort));
        assert!(scheduler.start_round(Ac::Voice));
        assert_eq!(next(scheduler, Ac::Voice)?, Some(management));
        let p = check(scheduler.reserve(management, |_| 4092))?;
        assert_eq!(scheduler.total_pending_us(), 0);
        let p = arm(scheduler, p)?;
        assert_eq!(terminal(scheduler, p, Completion::Unmeasured, 1)?, 63);
        check(scheduler.return_queue(management, 1))?;
        check(scheduler.enqueue(data, 64, 1))?;
        check(scheduler.stop_ac(Ac::BestEffort, StopReason::Channel, false))?;
        assert!(!scheduler.start_round(Ac::BestEffort));
        check(scheduler.stop_ac(Ac::BestEffort, StopReason::Recovery, false))?;
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(data));
        let p = check(scheduler.reserve(data, |_| 100))?;
        let receipt = check(scheduler.prepare_publication(p.ticket()))?;
        check(scheduler.stop_ac(Ac::BestEffort, StopReason::Channel, true))?;
        assert_eq!(scheduler.reserve(data, |_| 100).err(), Some(Error::Stopped));
        assert_eq!(scheduler.arm(receipt), Err(Error::Stopped));
        cancel(scheduler, p, Cancel::Requeue, 2)?;
        check(scheduler.return_queue(data, 2))?;
        check(scheduler.stop_queue(data, StopReason::Flush, true, 2))?;
        for packet in (0..63).chain(core::iter::once(64)) {
            assert_eq!(check(scheduler.drain(data))?, Some(packet));
        }
        assert_eq!(check(scheduler.drain(data))?, None);
        assert_eq!(scheduler.total_pending_us(), 0);
        Ok(())
    })
}

#[test]
fn flush_waits_for_reserved_published_and_selected_owners() -> Result<(), String> {
    with_scheduler(7, |scheduler| {
        let peer = check(scheduler.add_owner(OwnerKind::Peer))?;
        let q = queue(scheduler, peer, 0, 0)?;
        let other = queue(scheduler, peer, 1, 3)?;
        check(scheduler.enqueue(q, 1, 1))?;
        check(scheduler.enqueue(q, 2, 1))?;
        check(scheduler.enqueue(q, 3, 1))?;
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        let p = check(scheduler.reserve(q, |_| 32))?;
        let p = arm(scheduler, p)?;
        let reserved = check(scheduler.reserve(q, |_| 16))?;
        let reserved_receipt = check(scheduler.prepare_publication(reserved.ticket()))?;
        check(scheduler.enqueue(other, 4, 1))?;
        check(scheduler.stop_ac(Ac::BestEffort, StopReason::Flush, true))?;
        assert_eq!(
            scheduler.stop_ac(Ac::BestEffort, StopReason::Flush, false),
            Err(Error::Busy)
        );
        let rejected = scheduler.enqueue(q, 5, 2).err().ok_or("admitted")?;
        assert_eq!((rejected.reason, rejected.packet), (Error::Stopped, 5));
        assert!(check(scheduler.queue_state(other))?.stopped);
        assert_eq!(scheduler.arm(reserved_receipt), Err(Error::Stopped));
        assert_eq!(cancel(scheduler, reserved, Cancel::Requeue, 2)?, Some(2));
        assert_eq!(check(scheduler.drain(q))?, Some(3));
        assert_eq!(check(scheduler.drain(other))?, Some(4));
        check(scheduler.return_queue(q, 2))?;
        assert_eq!(
            scheduler.stop_ac(Ac::BestEffort, StopReason::Flush, false),
            Err(Error::Busy)
        );
        assert_eq!(scheduler.total_pending_us(), 32);
        assert_eq!(terminal(scheduler, p, Completion::Unmeasured, 3)?, 1);
        check(scheduler.stop_ac(Ac::BestEffort, StopReason::Flush, false))?;
        assert!(!scheduler.start_round(Ac::BestEffort));
        check(scheduler.enqueue(q, 6, 4))?;
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        let reserved = check(scheduler.reserve(q, |_| 20))?;
        check(scheduler.stop_queue(q, StopReason::Flush, true, 4))?;
        assert_eq!(
            scheduler.stop_queue(q, StopReason::Flush, false, 4),
            Err(Error::Busy)
        );
        assert_eq!(cancel(scheduler, reserved, Cancel::Requeue, 4)?, Some(6));
        assert_eq!(
            scheduler.stop_queue(q, StopReason::Flush, false, 4),
            Err(Error::Busy)
        );
        check(scheduler.return_queue(q, 4))?;
        check(scheduler.stop_queue(q, StopReason::Flush, false, 4))?;
        assert_eq!(scheduler.total_pending_us(), 0);
        Ok(())
    })
}

#[test]
fn aql_blocked_round_does_not_alias_previous_selection() -> Result<(), String> {
    with_scheduler(8, |scheduler| {
        let peer = check(scheduler.add_owner(OwnerKind::Peer))?;
        let q = queue(scheduler, peer, 0, 4)?;
        check(scheduler.enqueue(q, 1, 1))?;
        check(scheduler.enqueue(q, 2, 1))?;
        assert!(scheduler.start_round(Ac::Video));
        assert_eq!(next(scheduler, Ac::Video)?, Some(q));
        let p = check(scheduler.reserve(q, |_| 200))?;
        let p = arm(scheduler, p)?;
        check(scheduler.return_queue(q, 1))?;
        assert!(!scheduler.start_round(Ac::Video));
        assert_eq!(next(scheduler, Ac::Video)?, None);
        assert_eq!(terminal(scheduler, p, Completion::Unmeasured, 2)?, 1);
        assert!(scheduler.start_round(Ac::Video));
        assert_eq!(next(scheduler, Ac::Video)?, Some(q));
        let p = check(scheduler.reserve(q, |_| 0))?;
        assert_eq!(cancel(scheduler, p, Cancel::Return, 2)?, Some(2));
        check(scheduler.return_queue(q, 2))?;
        Ok(())
    })
}

#[test]
fn owned_storage_moves_and_retires_without_reallocating() -> Result<(), String> {
    let owners: Vec<_> = (0..2).map(|_| OwnerSlot::default()).collect();
    let queues: Vec<_> = (0..3).map(|_| QueueSlot::default()).collect();
    let packets: Vec<PacketSlot<Box<[u8; 64]>>> = (0..4).map(|_| PacketSlot::default()).collect();
    let addresses = (owners.as_ptr(), queues.as_ptr(), packets.as_ptr());
    let mut scheduler = Box::new(check(Scheduler::new(
        NonZeroU64::MIN,
        policy()?,
        owners,
        queues,
        packets,
    ))?);
    assert!(scheduler.drained());
    let owner = check(scheduler.add_owner(OwnerKind::Peer))?;
    assert!(!scheduler.drained());
    let legacy = check(scheduler.add_queue(QueueKey {
        owner,
        link: None,
        traffic: Traffic::NonQos,
    }))?;
    let explicit = check(scheduler.add_queue(QueueKey {
        owner,
        link: Some(0),
        traffic: Traffic::NonQos,
    }))?;
    assert_ne!(legacy, explicit);
    assert_eq!(check(scheduler.key(legacy))?.link, None);
    assert_eq!(check(scheduler.key(explicit))?.link, Some(0));
    for id in 15..=u8::MAX {
        assert_eq!(
            scheduler.add_queue(QueueKey {
                owner,
                link: Some(id),
                traffic: Traffic::NonQos,
            }),
            Err(Error::Invalid)
        );
    }
    let packet = Box::new([9; 64]);
    let address = packet.as_ptr();
    check(scheduler.enqueue(explicit, packet, 100))?;
    assert!(scheduler.start_round(Ac::BestEffort));
    assert_eq!(next(&mut scheduler, Ac::BestEffort)?, Some(explicit));
    let (packet, ticket) = check(scheduler.reserve(explicit, |_| 80))?.into_parts();
    let receipt = check(scheduler.prepare_publication(ticket))?;
    check(scheduler.arm(receipt))?;
    // The entire scheduler can be moved into a lock or enclosing runtime.
    let mut slot = Some(*scheduler);
    assert_eq!(Scheduler::take_empty(&mut slot).err(), Some(Error::Busy));
    let scheduler = slot.as_mut().ok_or("lost live arenas")?;
    assert!(!scheduler.drained());
    check(scheduler.close_owner(owner))?;
    check(scheduler.return_queue(explicit, 101))?;
    assert_eq!(scheduler.retire_queue(explicit), Err(Error::Busy));
    check(scheduler.complete(receipt, Completion::Unmeasured, 102))?;
    assert_eq!(packet.as_ptr(), address);
    check(scheduler.retire_queue(explicit))?;
    check(scheduler.retire_queue(legacy))?;
    assert!(!scheduler.drained());
    check(scheduler.retire_owner(owner))?;
    assert!(scheduler.drained());
    let (owners, queues, packets) = check(Scheduler::take_empty(&mut slot))?;
    assert!(slot.is_none());
    assert_eq!(Scheduler::take_empty(&mut slot).err(), Some(Error::Stale));
    assert_eq!(
        addresses,
        (owners.as_ptr(), queues.as_ptr(), packets.as_ptr())
    );
    let mut replacement = check(Scheduler::new(
        NonZeroU64::new(2).ok_or("epoch")?,
        policy()?,
        owners,
        queues,
        packets,
    ))?;
    assert_eq!(
        replacement.complete(receipt, Completion::Unmeasured, 103),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn checked_publication_rollback_and_terminal_credit() -> Result<(), String> {
    with_scheduler(10, |scheduler| {
        let owner = check(scheduler.add_owner(OwnerKind::Peer))?;
        let q = queue(scheduler, owner, 0, 0)?;
        let packet = Box::new([11_u8; 32]);
        let address = packet.as_ptr();
        check(scheduler.enqueue(q, packet, 100))?;
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        let (packet, ticket) = check(scheduler.reserve(q, |_| 80))?.into_parts();
        assert_eq!(scheduler.total_pending_us(), 80);
        let receipt = check(scheduler.prepare_publication(ticket))?;
        assert_eq!(check(scheduler.prepare_publication(ticket))?, receipt);
        assert_eq!(receipt.reservation(), ticket);
        check(scheduler.validate_publication(receipt))?;
        assert_eq!(
            scheduler.complete(receipt, Completion::Unmeasured, 100),
            Err(Error::Busy)
        );
        check(scheduler.arm(receipt))?;
        assert_eq!(scheduler.arm(receipt), Err(Error::Busy));
        // A possibly visible descriptor must keep the original owner/credit.
        let rejected = scheduler
            .cancel(receipt.reservation(), packet, Cancel::Requeue, 101)
            .err()
            .ok_or("canceled an armed receipt")?;
        assert_eq!(rejected.reason, Error::Busy);
        assert_eq!(rejected.packet.as_ptr(), address);
        assert_eq!(scheduler.total_pending_us(), 80);
        // Definite pre-doorbell rollback retains the pending reservation.
        assert_eq!(check(scheduler.rollback_unpublished(receipt))?, ticket);
        assert_eq!(scheduler.rollback_unpublished(receipt), Err(Error::Busy));
        assert_eq!(scheduler.total_pending_us(), 80);
        assert_eq!(
            scheduler.complete(receipt, Completion::Unmeasured, 102),
            Err(Error::Busy)
        );
        // Retry the same reservation without losing its pending charge.
        // Old physical publication attempts cannot retire or roll back the new one.
        assert_eq!(scheduler.arm(receipt), Err(Error::Stale));
        let second = check(scheduler.prepare_publication(ticket))?;
        check(scheduler.arm(second))?;
        assert_ne!(receipt, second);
        assert_eq!(
            scheduler.complete(receipt, Completion::Measured(100), 102),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.rollback_unpublished(receipt), Err(Error::Stale));
        assert_eq!(scheduler.total_pending_us(), 80);
        assert_eq!(check(scheduler.rollback_unpublished(second))?, ticket);
        assert_eq!(
            check(scheduler.cancel(ticket, rejected.packet, Cancel::Requeue, 103))?,
            None
        );
        assert_eq!(scheduler.total_pending_us(), 0);
        let (packet, retry) = check(scheduler.reserve(q, |_| 64))?.into_parts();
        assert_ne!(ticket, retry);
        assert_eq!(packet.as_ptr(), address);
        assert_eq!(scheduler.arm(receipt), Err(Error::Stale));
        let retry = check(scheduler.prepare_publication(retry))?;
        check(scheduler.arm(retry))?;
        check(scheduler.close_owner(owner))?;
        check(scheduler.return_queue(q, 104))?;
        assert_eq!(scheduler.retire_queue(q), Err(Error::Busy));
        // Final original-packet release is separate from ACK/rate reporting.
        check(scheduler.complete(retry, Completion::Unmeasured, 105))?;
        assert_eq!(scheduler.total_pending_us(), 0);
        assert_eq!(check(scheduler.airtime(owner, Ac::BestEffort))?.tx_us, 0);
        assert_eq!(
            scheduler.complete(retry, Completion::Measured(80), 105),
            Err(Error::Stale)
        );
        assert_eq!(check(scheduler.airtime(owner, Ac::BestEffort))?.tx_us, 0);
        assert_eq!(packet.as_ptr(), address);
        check(scheduler.retire_queue(q))?;
        check(scheduler.retire_owner(owner))?;
        Ok(())
    })
}

#[test]
fn fenced_retirement_discharges_private_rolled_back_and_armed_owners() -> Result<(), String> {
    with_scheduler(11, |scheduler| {
        let owner = check(scheduler.add_owner(OwnerKind::Peer))?;
        let q = queue(scheduler, owner, 0, 0)?;
        for packet in 0..4 {
            check(scheduler.enqueue(q, packet, 100))?;
        }
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        let (_, private) = check(scheduler.reserve(q, |_| 32))?.into_parts();
        let (_, rolled) = check(scheduler.reserve(q, |_| 32))?.into_parts();
        let (_, active) = check(scheduler.reserve(q, |_| 32))?.into_parts();
        let (_, retried) = check(scheduler.reserve(q, |_| 32))?.into_parts();
        let private = check(scheduler.prepare_publication(private))?;
        let rolled = check(scheduler.prepare_publication(rolled))?;
        let active = check(scheduler.prepare_publication(active))?;
        let prior = check(scheduler.prepare_publication(retried))?;
        check(scheduler.arm_batch(&[rolled, active, prior]))?;
        check(scheduler.rollback_unpublished(rolled))?;
        check(scheduler.rollback_unpublished(prior))?;
        let current = check(scheduler.prepare_publication(retried))?;
        check(scheduler.arm(current))?;
        check(scheduler.close_owner(owner))?;
        check(scheduler.return_queue(q, 101))?;
        assert_eq!(scheduler.total_pending_us(), 128);
        assert_eq!(scheduler.discard_after_fence(prior), Err(Error::Stale));
        assert_eq!(scheduler.discard_unpublished(active), Err(Error::Busy));
        assert_eq!(scheduler.total_pending_us(), 128);
        check(scheduler.discard_unpublished(private))?;
        assert_eq!(scheduler.discard_after_fence(private), Err(Error::Stale));
        assert_eq!(scheduler.total_pending_us(), 96);
        for (receipt, pending) in [rolled, active, current].into_iter().zip([64, 32, 0]) {
            check(scheduler.discard_after_fence(receipt))?;
            assert_eq!(scheduler.discard_after_fence(receipt), Err(Error::Stale));
            assert_eq!(
                scheduler.complete(receipt, Completion::Unmeasured, 102),
                Err(Error::Stale)
            );
            assert_eq!(scheduler.total_pending_us(), pending);
        }
        assert_eq!(check(scheduler.airtime(owner, Ac::BestEffort))?.tx_us, 0);
        check(scheduler.retire_queue(q))?;
        check(scheduler.retire_owner(owner))?;
        Ok(())
    })
}

#[test]
fn batch_arming_is_atomic_and_qualified_per_original_packet() -> Result<(), String> {
    with_scheduler(11, |scheduler| {
        let owner = check(scheduler.add_owner(OwnerKind::Peer))?;
        let q = queue(scheduler, owner, 0, 0)?;
        for packet in 0..3 {
            check(scheduler.enqueue(q, packet, 100))?;
        }
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        let (p0, t0) = check(scheduler.reserve(q, |_| 32))?.into_parts();
        let (p1, t1) = check(scheduler.reserve(q, |_| 32))?.into_parts();
        let (p2, t2) = check(scheduler.reserve(q, |_| 32))?.into_parts();
        let r0 = check(scheduler.prepare_publication(t0))?;
        let r1 = check(scheduler.prepare_publication(t1))?;
        let prior = check(scheduler.prepare_publication(t2))?;
        assert_eq!(scheduler.arm_batch(&[r0, r1, r0]), Err(Error::Busy));
        assert_eq!(scheduler.total_pending_us(), 96);
        assert_eq!(check(scheduler.queue_state(q))?.outstanding, 3);

        // A foreign already-armed packet is never affected by a batch failure.
        check(scheduler.arm(prior))?;
        assert_eq!(scheduler.arm_batch(&[r0, r1, prior]), Err(Error::Busy));
        // Failed whole-batch arming did not consume the staged receipts.
        check(scheduler.validate_publication(r0))?;
        check(scheduler.validate_publication(r1))?;
        assert_eq!(check(scheduler.rollback_unpublished(prior))?, t2);
        let r2 = check(scheduler.prepare_publication(t2))?;
        assert_ne!(prior, r2);
        // Old attempts cannot be armed even within a new batch.
        assert_eq!(scheduler.arm_batch(&[r0, r1, prior]), Err(Error::Stale));
        check(scheduler.arm_batch(&[r0, r1, r2]))?;
        assert_eq!(
            scheduler.complete(prior, Completion::Unmeasured, 101),
            Err(Error::Stale)
        );
        assert_eq!(scheduler.total_pending_us(), 96);
        assert_eq!(scheduler.rollback_unpublished(prior), Err(Error::Stale));

        // One original skb may have several descriptors, but its AQL
        // charge is retained until its single terminal retirement.
        check(scheduler.complete(r1, Completion::Measured(45), 102))?;
        assert_eq!(scheduler.total_pending_us(), 64);
        assert_eq!(
            scheduler.complete(r1, Completion::Measured(45), 103),
            Err(Error::Stale)
        );
        assert_eq!(check(scheduler.airtime(owner, Ac::BestEffort))?.tx_us, 45);

        // If a checked producer rejects before visibility, its exact
        // owners can be rolled back even after a concurrent stop.
        check(scheduler.stop_queue(q, StopReason::Driver, true, 104))?;
        assert_eq!(check(scheduler.rollback_unpublished(r2))?, t2);
        assert_eq!(check(scheduler.rollback_unpublished(r0))?, t0);
        assert_eq!(check(scheduler.cancel(t2, p2, Cancel::Requeue, 104))?, None);
        assert_eq!(check(scheduler.cancel(t0, p0, Cancel::Requeue, 104))?, None);
        assert_eq!(scheduler.total_pending_us(), 0);
        assert_eq!(p1, 1);
        check(scheduler.return_queue(q, 104))?;
        assert!(!scheduler.start_round(Ac::BestEffort));
        check(scheduler.stop_queue(q, StopReason::Driver, false, 105))?;
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        for expected in [0, 2] {
            let dispatch = check(scheduler.reserve(q, |_| 0))?;
            assert_eq!(
                cancel(scheduler, dispatch, Cancel::Return, 106)?,
                Some(expected)
            );
        }
        check(scheduler.return_queue(q, 106))?;
        check(scheduler.close_owner(owner))?;
        check(scheduler.retire_queue(q))?;
        check(scheduler.retire_owner(owner))?;
        Ok(())
    })
}

#[test]
fn same_boot_recovery_joins_zero_airtime_attempts_without_draining_queued_packets()
-> Result<(), String> {
    with_scheduler(27, |scheduler| {
        // Interface owners have no AQL charge, but still have real private
        // and published packet receipts and an outstanding queue selection.
        let owner = check(scheduler.add_owner(OwnerKind::Interface))?;
        let q = check(scheduler.add_queue(QueueKey {
            owner,
            link: Some(0),
            traffic: Traffic::Data(Tid::new(0).ok_or("TID")?),
        }))?;
        for packet in [10, 20, 30] {
            check(scheduler.enqueue(q, packet, 100))?;
        }
        assert!(scheduler.recovery_joined());
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        assert!(!scheduler.recovery_joined());
        let first = check(scheduler.reserve(q, |_| 32))?;
        let (first, published) = arm(scheduler, first)?;
        let private = check(scheduler.reserve(q, |_| 32))?;
        assert_eq!(first, 10);
        assert_eq!(scheduler.total_pending_us(), 0);
        assert!(!scheduler.recovery_joined());
        check(scheduler.return_queue(q, 101))?;
        check(scheduler.discard_after_fence(published))?;
        assert!(!scheduler.recovery_joined());
        assert!(cancel(scheduler, private, Cancel::Requeue, 102)?.is_none());
        assert!(scheduler.recovery_joined());
        // The returned private packet and never-selected queued packet
        // are still ordered and usable under the original scheduler.
        assert!(scheduler.start_round(Ac::BestEffort));
        assert_eq!(next(scheduler, Ac::BestEffort)?, Some(q));
        let next = check(scheduler.reserve(q, |_| 32))?;
        let (packet, receipt) = arm(scheduler, next)?;
        assert_eq!(packet, 20);
        assert_eq!(
            terminal(scheduler, (packet, receipt), Completion::Unmeasured, 103)?,
            20
        );
        let next = check(scheduler.reserve(q, |_| 32))?;
        let (packet, receipt) = arm(scheduler, next)?;
        assert_eq!(
            terminal(scheduler, (packet, receipt), Completion::Unmeasured, 104)?,
            30
        );
        check(scheduler.return_queue(q, 104))?;
        assert!(scheduler.recovery_joined());
        Ok(())
    })
}
