// SPDX-License-Identifier: GPL-2.0-only
//! AP lifecycle, beacon and packet-owner regression tests.
use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::ap::{
    AccessCategories, Aid, BeaconClock, BeaconOwner, BeaconTemplate, CsaOffsets, Error, GroupOwner,
    Tim,
    lifecycle::{AccessPoint, ApLink, Configuration, LinkId, Outcome, Phase, Role, Switch},
    power_save::{
        Ac, FrameCompletion, GroupQueue, MaxService, PowerSaveOwner, Queue, QueueKind, Response,
        Station, StationPolicy, Trigger,
    },
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(n: u8) -> Result<NonZeroU8, &'static str> {
    match NonZeroU8::new(n) {
        Some(period) => Ok(period),
        None => Err("positive test period"),
    }
}
type TestAp<'a> =
    AccessPoint<u32, u32, &'a mut [Option<NonZeroU64>], Vec<Option<ApLink<u32, u32>>>>;

fn ap(storage: &mut [Option<NonZeroU64>]) -> Result<TestAp<'_>, String> {
    let links = (0..15).map(|_| None).collect::<Vec<_>>();
    check(AccessPoint::new(NonZeroU64::MIN, Role::Ap, storage, links))
}
fn config(channel: u32, template: u32, period: u8) -> Result<Configuration<u32, u32>, String> {
    Ok(Configuration {
        channel,
        template,
        dtim_period: nz(period)?,
        beacon_owner: BeaconOwner::Host,
        group_owner: GroupOwner::Host,
    })
}
fn start(link: &mut ApLink<u32, u32>, c: Configuration<u32, u32>) -> Result<(), String> {
    let t = check(link.start(c))?;
    check(link.publish(t))?;
    check(link.complete(t, Outcome::Applied))?;
    Ok(())
}
fn clock(link: &mut ApLink<u32, u32>) -> Result<&mut BeaconClock, String> {
    link.clock_mut().ok_or_else(|| "started link".to_owned())
}
fn transmit(
    c: &mut BeaconClock,
    group: bool,
) -> Result<wireless_mac80211::ap::BeaconTicket, String> {
    let t = check(c.reserve(group))?;
    check(c.publish(t))?;
    check(c.complete(t, true))?;
    Ok(t)
}

#[test]
fn all_individual_aids_and_atomic_short_buffer() -> Result<(), String> {
    assert_eq!(Aid::new(0), Err(Error::Aid));
    assert_eq!(Aid::new(2008), Err(Error::Aid));
    let mut t = Tim::new();
    let mut out = [0; 256];
    assert_eq!(
        check(t.write(nz(3)?, 0, true, &mut out))?,
        [5, 4, 0, 3, 1, 0]
    );
    for n in 1..=2007 {
        let a = check(Aid::new(n))?;
        assert!(t.set(a, true));
        assert!(!t.set(a, true));
        let b = check(t.write(nz(3)?, 1, true, &mut out))?;
        let byte = usize::from(n / 8);
        let offset = byte & !1;
        assert_eq!(usize::from(b[4]), offset);
        assert_eq!(b.len(), 6 + byte - offset);
        assert_eq!(b[5 + byte - offset], 1 << (n % 8));
        assert!(t.set(a, false));
        assert!(!t.set(a, false));
    }
    t.set(check(Aid::new(1))?, true);
    t.set(check(Aid::new(2007))?, true);
    assert_eq!(check(t.write(nz(255)?, 254, false, &mut out))?.len(), 256);
    let mut short = [0xa5; 255];
    assert_eq!(t.write(nz(2)?, 0, false, &mut short), Err(Error::Buffer));
    assert_eq!(short, [0xa5; 255]);
    assert_eq!(t.write(nz(2)?, 2, false, &mut out), Err(Error::State));
    Ok(())
}
#[test]
fn beacon_regions_and_csa_offsets() -> Result<(), String> {
    let mut head = [0; 38];
    head[0] = 0x80;
    head[32] = 100;
    let tail = [37, 3, 1, 6, 9, 60, 4, 1, 81, 6, 9];
    let b = check(BeaconTemplate::new(&head, &tail))?;
    assert_eq!(b.head(), head);
    assert_eq!(b.tail(), tail);
    assert_eq!(
        BeaconTemplate::new(&head[..35], &tail),
        Err(Error::Template)
    );
    assert_eq!(BeaconTemplate::new(&head, &[5, 0]), Err(Error::Template));
    assert_eq!(
        BeaconTemplate::new(&head, &[37, 3, 1]),
        Err(Error::Template)
    );
    head[22] = 1;
    assert_eq!(BeaconTemplate::new(&head, &tail), Err(Error::Template));
    let c = check(CsaOffsets::new(&tail, &[4, 10], 9))?;
    let mut dest = [0; 11];
    assert_eq!(
        check(c.write(2, &mut dest))?,
        [37, 3, 1, 6, 2, 60, 4, 1, 81, 6, 2]
    );
    assert_eq!(c.region(), tail);
    for offsets in [&[0_u16][..], &[11], &[4, 4], &[4, 10, 6], &[3]] {
        assert!(matches!(
            CsaOffsets::new(&tail, offsets, 9),
            Err(Error::Template)
        ));
    }
    assert_eq!(c.write(0, &mut dest), Err(Error::State));
    Ok(())
}
#[test]
fn all_access_category_masks() -> Result<(), String> {
    for pending in 0..16 {
        for delivery in 0..16 {
            let expected = if delivery == 15 {
                pending != 0
            } else {
                pending & !delivery != 0
            };
            assert_eq!(
                check(AccessCategories::new(pending))?
                    .indicates(check(AccessCategories::new(delivery))?),
                expected
            );
        }
    }
    for tids in 0..=255 {
        let mask = [0xc0, 0x30, 9, 6]
            .into_iter()
            .enumerate()
            .fold(0, |m, (i, ac)| m | if tids & ac != 0 { 1 << i } else { 0 });
        assert_eq!(
            AccessCategories::from_tids(tids),
            check(AccessCategories::new(mask))?
        );
    }
    assert_eq!(AccessCategories::new(16), Err(Error::AccessCategories));
    Ok(())
}
#[test]
fn independent_link_clocks_shared_tim_and_stale_aid() -> Result<(), String> {
    let mut storage = [None; 32];
    let mut ap = ap(&mut storage)?;
    let a = check(ap.add_link(check(LinkId::new(0))?))?;
    let b = check(ap.add_link(check(LinkId::new(14))?))?;
    assert_eq!(LinkId::new(15), Err(Error::Link));
    start(check(ap.link_mut(a))?, config(1, 10, 3)?)?;
    start(check(ap.link_mut(b))?, config(6, 20, 2)?)?;
    let peer = check(ap.associate(check(Aid::new(17))?))?;
    assert!(check(ap.indicate(peer, true))?);
    let mut out = [0; 256];
    assert_eq!(
        check(ap.preview_tim(a, false, &mut out))?,
        [5, 4, 0, 3, 2, 2]
    );
    let t = check(clock(check(ap.link_mut(a))?)?.reserve(true))?;
    assert_eq!(t.count(), 2);
    assert_eq!(check(ap.write_tim(a, t, &mut out))?, [5, 4, 2, 3, 2, 2]);
    assert_eq!(ap.write_tim(b, t, &mut out), Err(Error::Stale));
    let ca = clock(check(ap.link_mut(a))?)?;
    check(ca.cancel(t))?;
    assert_eq!(ca.count(), 0);
    let t = check(ca.reserve(true))?;
    check(ca.publish(t))?;
    assert_eq!(ca.cancel(t), Err(Error::Stale));
    check(ca.complete(t, false))?;
    assert_eq!(ca.count(), 0);
    assert_eq!(transmit(ca, true)?.count(), 2);
    assert_eq!(transmit(clock(check(ap.link_mut(b))?)?, false)?.count(), 1);
    check(ap.disassociate(peer))?;
    let replacement = check(ap.associate(peer.aid()))?;
    assert_ne!(peer, replacement);
    assert_eq!(ap.indicate(peer, true), Err(Error::Stale));
    assert_eq!(
        check(ap.preview_tim(a, false, &mut out))?,
        [5, 4, 2, 3, 0, 0]
    );
    Ok(())
}
#[test]
fn group_delivery_and_incarnation_fence() -> Result<(), String> {
    let mut storage = [];
    let mut ap = ap(&mut storage)?;
    let id = check(ap.add_link(check(LinkId::new(1))?))?;
    let link = check(ap.link_mut(id))?;
    start(link, config(1, 10, 2)?)?;
    let mut packets = [None; 2];
    let c = clock(link)?;
    let mut q = check(GroupQueue::new(c, NonZeroU64::MIN, &mut packets))?;
    check(q.push(c, 1))?;
    check(q.push(c, 2))?;
    assert_eq!(check(q.push_evict(c, 3))?, Some(1));
    let ordinary = transmit(c, true)?;
    assert!(matches!(q.reserve(c, ordinary), Err(Error::Stale)));
    let dtim = check(c.reserve(true))?;
    assert!(matches!(q.reserve(c, dtim), Err(Error::Stale)));
    check(c.publish(dtim))?;
    check(c.complete(dtim, true))?;
    let (packet, ticket) = check(q.reserve(c, dtim))?
        .ok_or("missing first")?
        .into_parts();
    let (first, more) = check(q.arm(c, ticket))?;
    assert_eq!((packet, more), (2, true));
    check(q.commit(c, ticket))?;
    let (packet, ticket) = check(q.reserve(c, dtim))?
        .ok_or("missing last")?
        .into_parts();
    let (last, more) = check(q.arm(c, ticket))?;
    assert_eq!((packet, more), (3, false));
    assert!(c.group_allowed(dtim));
    check(q.commit(c, ticket))?;
    assert!(!q.drained());
    check(q.complete(last))?;
    check(q.complete(first))?;
    assert!(q.drained());
    assert!(!c.group_allowed(dtim));
    check(q.push(c, 4))?;
    assert!(matches!(q.reserve(c, dtim), Err(Error::Stale)));
    let stop = check(link.stop())?;
    check(link.publish(stop))?;
    assert_eq!(
        check(link.complete(stop, Outcome::Applied))?
            .active
            .ok_or("owner")?
            .template,
        10
    );
    start(link, config(6, 20, 1)?)?;
    let c = clock(link)?;
    assert_eq!(q.push(c, 5), Err(5));
    assert!(matches!(q.reserve(c, dtim), Err(Error::Stale)));
    assert_eq!(q.retire_next(), Some(4));
    Ok(())
}
#[test]
fn firmware_offload_contract_and_ordered_receipts() -> Result<(), String> {
    let mut storage = [];
    let mut ap = ap(&mut storage)?;
    let id = check(ap.add_link(check(LinkId::new(0))?))?;
    let link = check(ap.link_mut(id))?;
    let mut cfg = config(1, 10, 2)?;
    cfg.beacon_owner = BeaconOwner::Firmware;
    cfg.group_owner = GroupOwner::Firmware;
    start(link, cfg)?;
    let c = clock(link)?;
    let identity = c.identity();
    assert_eq!(c.reserve(true), Err(Error::Offload));
    assert_eq!(
        c.firmware_transmitted(identity, 1, 1, true),
        Err(Error::State)
    );
    let ticket = check(c.firmware_transmitted(identity, 1, 0, true))?;
    assert!(!c.group_allowed(ticket));
    assert_eq!(
        c.firmware_transmitted(identity, 1, 0, true),
        Err(Error::Stale)
    );
    let mut slots = [None::<u32>; 1];
    assert!(matches!(
        GroupQueue::new(c, NonZeroU64::MIN, &mut slots),
        Err((Error::Offload, _))
    ));
    Ok(())
}
#[test]
fn lifecycle_update_cancel_uncertainty_and_recovery() -> Result<(), String> {
    let mut storage = [];
    let mut ap = ap(&mut storage)?;
    let id = check(ap.add_link(check(LinkId::new(0))?))?;
    let link = check(ap.link_mut(id))?;
    let t = check(link.start(config(1, 10, 1)?))?;
    assert!(!link.data_allowed());
    assert!(matches!(
        link.complete(t, Outcome::Applied),
        Err(Error::Stale)
    ));
    assert_eq!(check(link.cancel(t))?.active.ok_or("owner")?.template, 10);
    start(link, config(1, 11, 1)?)?;
    let old = check(clock(link)?.reserve(false))?;
    let t = check(link.update(12))?;
    assert_eq!(clock(link)?.publish(old), Err(Error::Stale));
    assert_eq!(link.active().ok_or("active")?.template, 11);
    assert_eq!(link.replacement(), Some(&12));
    check(link.publish(t))?;
    assert_eq!(
        check(link.complete(t, Outcome::Applied))?.template,
        Some(11)
    );
    assert_eq!(link.active().ok_or("active")?.template, 12);
    let b = check(clock(link)?.reserve(false))?;
    check(clock(link)?.publish(b))?;
    let t = check(link.update(13))?;
    check(link.publish(t))?;
    assert!(matches!(
        link.complete(t, Outcome::Applied),
        Err(Error::Busy)
    ));
    check(clock(link)?.complete(b, true))?;
    assert_eq!(
        check(link.complete(t, Outcome::Rejected))?.template,
        Some(13)
    );
    let t = check(link.update(14))?;
    check(link.publish(t))?;
    assert!(
        check(link.complete(t, Outcome::Uncertain))?
            .template
            .is_none()
    );
    assert_eq!(link.phase(), Phase::Faulted);
    assert!(!link.data_allowed());
    assert_eq!(clock(link)?.reserve(false), Err(Error::State));
    let recovered = check(ap.reclaim_link_quiesced(id))?;
    assert_eq!(recovered.active.ok_or("owner")?.template, 12);
    assert_eq!(recovered.template, Some(14));
    let new = check(ap.add_link(check(LinkId::new(0))?))?;
    assert_ne!(new, id);
    assert!(matches!(ap.link_mut(id), Err(Error::Stale)));
    Ok(())
}
#[test]
fn every_csa_count_and_stop_during_announcement() -> Result<(), String> {
    let mut storage = [];
    let mut ap = ap(&mut storage)?;
    let id = check(ap.add_link(check(LinkId::new(0))?))?;
    let link = check(ap.link_mut(id))?;
    start(link, config(1, 10, 3)?)?;
    for count in 0..=255 {
        let announcement = check(link.announce(Switch {
            target: config(6, 11, 3)?,
            announcement: (count > 1).then_some(99),
            count,
            block_tx: true,
        }))?;
        assert!(!link.data_allowed());
        for expected in (1..count).rev() {
            assert_eq!(link.announcement_count(), Some(expected));
            let b = transmit(clock(link)?, false)?;
            check(link.announcement_transmitted(announcement, b, expected))?;
            assert!(
                link.announcement_transmitted(announcement, b, expected)
                    .is_err()
            );
        }
        assert_eq!(link.phase(), Phase::SwitchReady);
        let t = check(link.switch())?;
        check(link.cancel(t))?;
        let t = check(link.switch())?;
        check(link.publish(t))?;
        check(link.complete(t, Outcome::Rejected))?;
        let t = check(link.switch())?;
        check(link.publish(t))?;
        let retired = check(link.complete(t, Outcome::Applied))?;
        assert_eq!(retired.template, (count > 1).then_some(99));
        assert!(retired.active.is_some());
        assert_eq!(link.phase(), Phase::Running);
    }
    let request = Switch {
        target: config(11, 12, 3)?,
        announcement: Some(100),
        count: 4,
        block_tx: false,
    };
    check(link.announce(request))?;
    let t = check(link.stop())?;
    check(link.publish(t))?;
    check(link.complete(t, Outcome::Rejected))?;
    assert_eq!(link.phase(), Phase::Announcing);
    let t = check(link.stop())?;
    check(link.publish(t))?;
    let retired = check(link.complete(t, Outcome::Applied))?;
    assert_eq!(retired.target.ok_or("CSA owner")?.announcement, Some(100));
    assert_eq!(link.phase(), Phase::Stopped);
    Ok(())
}
type BorrowedQueues<'a> = [Queue<u32, &'a mut [Option<u32>; 4]>; 4];
type OwnedQueues = [Queue<u32, Vec<Option<u32>>>; 4];

fn queues(storage: &mut [[Option<u32>; 4]; 4]) -> Result<BorrowedQueues<'_>, String> {
    let [voice, video, best_effort, background] = storage;
    Ok([
        check(Queue::new(voice))?,
        check(Queue::new(video))?,
        check(Queue::new(best_effort))?,
        check(Queue::new(background))?,
    ])
}
#[test]
fn station_service_rollback_priority_and_completion() -> Result<(), String> {
    let mut storage = [None; 2];
    let mut ap = ap(&mut storage)?;
    let peer = check(ap.associate(check(Aid::new(1))?))?;
    let foreign = check(ap.associate(check(Aid::new(2))?))?;
    let mut normal = [[None; 4]; 4];
    let mut filtered = [[None; 4]; 4];
    let policy = StationPolicy {
        sleep: PowerSaveOwner::Firmware,
        service: PowerSaveOwner::Host,
        tim: PowerSaveOwner::Host,
    };
    let mut sta = Station::new(
        peer,
        policy,
        check(AccessCategories::new(15))?,
        MaxService::Two,
        check(queues(&mut normal))?,
        check(queues(&mut filtered))?,
    );
    assert_eq!(
        sta.set_asleep(peer, PowerSaveOwner::Host, true),
        Err(Error::Offload)
    );
    assert_eq!(
        sta.set_asleep(foreign, PowerSaveOwner::Firmware, true),
        Err(Error::Stale)
    );
    check(sta.set_asleep(peer, PowerSaveOwner::Firmware, true))?;
    check(sta.buffer(Ac::Voice, QueueKind::Buffered, 1))?;
    check(sta.buffer(Ac::Voice, QueueKind::Filtered, 2))?;
    check(sta.buffer(Ac::BestEffort, QueueKind::Buffered, 3))?;
    let mut batch = [const { None }; 2];
    assert_eq!(sta.tim_pending(), Some(true));
    assert_eq!(
        sta.trigger(Trigger::Uapsd(Ac::Voice), &mut batch[..1]),
        Err(Error::Buffer)
    );
    let s = check(sta.trigger(Trigger::Uapsd(Ac::Voice), &mut batch))?;
    assert_eq!(
        s.response,
        Response::Host {
            count: 2,
            more_data: true
        }
    );
    assert_eq!(batch[0].as_ref().map(|p| *p.packet()), Some(2));
    assert_eq!(batch[1].as_ref().map(|p| *p.packet()), Some(1));
    assert_eq!(sta.finish_service(s.ticket), Err(Error::Stale));
    check(sta.buffer(Ac::Voice, QueueKind::Buffered, 4))?;
    batch.swap(0, 1);
    assert_eq!(sta.cancel_service(s.ticket, &mut batch), Err(Error::Stale));
    batch.swap(0, 1);
    check(sta.cancel_service(s.ticket, &mut batch))?;
    assert!(batch.iter().all(Option::is_none));
    let next = check(sta.trigger(Trigger::Uapsd(Ac::Voice), &mut batch))?;
    assert_ne!(next.ticket, s.ticket);
    assert_eq!(batch[0].as_ref().map(|p| *p.packet()), Some(2));
    assert_eq!(batch[1].as_ref().map(|p| *p.packet()), Some(1));
    let first = next.frame_policy(0, true).ok_or("policy")?;
    assert!(first.more_data);
    assert!(!first.eosp);
    assert_eq!(first.completion, FrameCompletion::Continue);
    let last = next.frame_policy(1, false).ok_or("policy")?;
    assert!(last.more_data);
    assert_eq!(last.completion, FrameCompletion::AppendQosNull);
    let last = next.frame_policy(1, true).ok_or("policy")?;
    assert!(last.eosp);
    assert_eq!(last.completion, FrameCompletion::Terminal);
    check(sta.arm_service(next.ticket))?;
    check(sta.commit_service(next.ticket))?;
    assert_eq!(
        sta.cancel_service(next.ticket, &mut batch),
        Err(Error::Stale)
    );
    assert_eq!(batch[0].take().ok_or("frame")?.into_packet(), 2);
    assert_eq!(batch[1].take().ok_or("frame")?.into_packet(), 1);
    check(sta.set_asleep(peer, PowerSaveOwner::Firmware, false))?;
    assert_eq!(sta.wake_next(), None);
    assert_eq!(sta.finish_service(s.ticket), Err(Error::Stale));
    check(sta.finish_service(next.ticket))?;
    assert_eq!(sta.wake_next(), Some(4));
    assert_eq!(sta.wake_next(), Some(3));
    assert_eq!(sta.wake_next(), None);
    Ok(())
}
#[test]
fn poll_external_priority_and_autonomous_offload() -> Result<(), String> {
    let mut storage = [None; 1];
    let mut ap = ap(&mut storage)?;
    let peer = check(ap.associate(check(Aid::new(1))?))?;
    let mut n = [[None; 4]; 4];
    let mut f = [[None; 4]; 4];
    let policy = StationPolicy {
        sleep: PowerSaveOwner::Host,
        service: PowerSaveOwner::Host,
        tim: PowerSaveOwner::Host,
    };
    let mut sta = Station::new(
        peer,
        policy,
        check(AccessCategories::new(1))?,
        MaxService::Unlimited,
        check(queues(&mut n))?,
        check(queues(&mut f))?,
    );
    check(sta.set_asleep(peer, PowerSaveOwner::Host, true))?;
    check(sta.buffer(Ac::Voice, QueueKind::Buffered, 1))?;
    assert_eq!(sta.tim_pending(), Some(false));
    check(sta.set_external(peer, 1 | 2, 4))?;
    assert_eq!(sta.tim_pending(), Some(true));
    let s = check(sta.trigger(Trigger::Poll, &mut []))?;
    assert_eq!(
        s.response,
        Response::External {
            tids: 1,
            limit: 1,
            more_data: true
        }
    );
    check(sta.arm_service(s.ticket))?;
    check(sta.commit_service(s.ticket))?;
    check(sta.finish_service(s.ticket))?;
    check(sta.set_external(peer, 0, 0))?;
    let s = check(sta.trigger(Trigger::Poll, &mut []))?;
    assert_eq!(s.response, Response::Null { tid: 5 });
    check(sta.cancel_service(s.ticket, &mut []))?;
    let mut n = [[None; 4]; 4];
    let mut f = [[None; 4]; 4];
    let policy = StationPolicy {
        sleep: PowerSaveOwner::Firmware,
        service: PowerSaveOwner::Firmware,
        tim: PowerSaveOwner::Firmware,
    };
    let mut sta = Station::new(
        peer,
        policy,
        check(AccessCategories::new(15))?,
        MaxService::Unlimited,
        check(queues(&mut n))?,
        check(queues(&mut f))?,
    );
    check(sta.set_asleep(peer, PowerSaveOwner::Firmware, true))?;
    assert_eq!(sta.tim_pending(), None);
    assert_eq!(sta.buffer(Ac::Voice, QueueKind::Buffered, 1), Err(1));
    assert_eq!(sta.trigger(Trigger::Poll, &mut []), Err(Error::Offload));
    Ok(())
}
#[test]
fn fifo_wrap_and_eviction() -> Result<(), String> {
    let mut s = [None; 3];
    let mut q = check(Queue::new(&mut s))?;
    for i in 0..3 {
        check(q.push(i))?;
    }
    assert_eq!(q.push(3), Err(3));
    assert_eq!(check(q.push_evict(3))?, Some(0));
    assert_eq!(q.pop(), Some(1));
    check(q.push(4))?;
    assert_eq!(
        [q.pop(), q.pop(), q.pop(), q.pop()],
        [Some(2), Some(3), Some(4), None]
    );
    Ok(())
}

#[test]
fn owned_sparse_links_and_storage_rejection() -> Result<(), String> {
    let associations = vec![None; 2];
    let links: Vec<Option<ApLink<u32, u32>>> = vec![None];
    let mut ap = Box::new(check(AccessPoint::new(
        NonZeroU64::MIN,
        Role::Ap,
        associations,
        links,
    ))?);
    let legacy = check(ap.add_link(LinkId::LEGACY))?;
    assert_eq!(legacy.link().get(), None);
    assert_eq!(ap.add_link(check(LinkId::new(0))?), Err(Error::Busy));
    check(ap.remove_link(legacy))?;
    let explicit = check(ap.add_link(check(LinkId::new(14))?))?;
    assert_eq!(explicit.link().get(), Some(14));
    assert_ne!(explicit, legacy);
    assert_eq!(ap.add_link(LinkId::LEGACY), Err(Error::Busy));
    assert_eq!(ap.add_link(check(LinkId::new(0))?), Err(Error::Buffer));
    let mut ap = *ap;
    start(check(ap.link_mut(explicit))?, config(1, 10, 1)?)?;
    assert!(matches!(ap.link_mut(legacy), Err(Error::Stale)));
    let packet = Box::new([7_u8; 16]);
    let ptr = packet.as_ptr();
    let rejected = Queue::new(vec![Some(packet)])
        .err()
        .ok_or("occupied storage accepted")?;
    assert_eq!(rejected.0, Error::Busy);
    assert_eq!(rejected.1[0].as_ref().ok_or("owner lost")?.as_ptr(), ptr);
    Ok(())
}

#[test]
fn group_rollback_preserves_capacity_and_revalidates_dtim() -> Result<(), String> {
    let mut storage = [];
    let mut ap = ap(&mut storage)?;
    let id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(id))?;
    start(link, config(1, 10, 2)?)?;
    let c = clock(link)?;
    let mut q = check(GroupQueue::new(c, NonZeroU64::MIN, vec![None; 2]))?;
    check(q.push(c, 1))?;
    let _ordinary = transmit(c, true)?;
    let dtim = transmit(c, true)?;
    let (packet, ticket) = check(q.reserve(c, dtim))?
        .ok_or("reservation")?
        .into_parts();
    assert!(q.pending());
    assert!(c.group_allowed(dtim));
    assert!(matches!(q.reserve(c, dtim), Err(Error::Busy)));
    assert!(!check(q.validate_publication(c, ticket))?);
    check(q.push(c, 2))?;
    assert_eq!(q.push(c, 3), Err(3));
    let (receipt, more) = check(q.arm(c, ticket))?;
    assert!(more);
    assert_eq!(q.retire_next(), None);
    let rejected = q.complete(receipt).err().ok_or("retired uncommitted")?;
    assert_eq!(rejected.0, Error::Busy);
    check(q.rollback_unpublished(rejected.1, packet))?;
    assert!(c.group_allowed(dtim));
    let (packet, ticket) = check(q.reserve(c, dtim))?.ok_or("retry")?.into_parts();
    assert_eq!(packet, 1);
    let _ordinary = transmit(c, true)?;
    assert_eq!(q.validate_publication(c, ticket), Err(Error::Stale));
    check(q.cancel(ticket, packet))?;
    assert!(matches!(q.reserve(c, dtim), Err(Error::Stale)));
    let newer = transmit(c, true)?;
    let (packet, ticket) = check(q.reserve(c, newer))?.ok_or("new DTIM")?.into_parts();
    assert_eq!(packet, 1);
    let (first, more) = check(q.arm(c, ticket))?;
    assert!(more);
    check(q.commit(c, ticket))?;
    let (packet, ticket) = check(q.reserve(c, newer))?.ok_or("second")?.into_parts();
    assert_eq!(packet, 2);
    let (last, more) = check(q.arm(c, ticket))?;
    assert!(!more);
    check(q.rollback_unpublished(last, packet))?;
    assert!(c.group_allowed(newer));
    let (packet, ticket) = check(q.reserve(c, newer))?
        .ok_or("last retry")?
        .into_parts();
    let (last, more) = check(q.arm(c, ticket))?;
    assert_eq!((packet, more), (2, false));
    check(q.commit(c, ticket))?;
    assert!(!c.group_allowed(newer));
    assert!(!q.drained());
    let mut foreign = check(GroupQueue::new(
        c,
        NonZeroU64::new(2).ok_or("epoch")?,
        vec![None::<u32>],
    ))?;
    let rejected = foreign
        .complete(first)
        .err()
        .ok_or("foreign receipt retired")?;
    assert_eq!(rejected.0, Error::Stale);
    check(q.complete(last))?;
    check(q.complete(rejected.1))?;
    assert!(q.drained());
    Ok(())
}

#[test]
fn partial_service_restores_suffix_and_requires_terminal_status() -> Result<(), String> {
    let mut storage = [None; 1];
    let mut ap = ap(&mut storage)?;
    let peer = check(ap.associate(check(Aid::new(1))?))?;
    let owned = || -> Result<OwnedQueues, String> {
        Ok([
            check(Queue::new(vec![None; 4]))?,
            check(Queue::new(vec![None; 4]))?,
            check(Queue::new(vec![None; 4]))?,
            check(Queue::new(vec![None; 4]))?,
        ])
    };
    let mut sta = Box::new(Station::new(
        peer,
        StationPolicy {
            sleep: PowerSaveOwner::Host,
            service: PowerSaveOwner::Host,
            tim: PowerSaveOwner::Host,
        },
        check(AccessCategories::new(15))?,
        MaxService::Four,
        owned()?,
        owned()?,
    ));
    check(sta.set_asleep(peer, PowerSaveOwner::Host, true))?;
    for packet in 1..=4 {
        check(sta.buffer(Ac::Voice, QueueKind::Buffered, packet))?;
    }
    let mut batch = [const { None }; 4];
    let s = check(sta.trigger(Trigger::Uapsd(Ac::Voice), &mut batch))?;
    check(sta.arm_service(s.ticket))?;
    assert_eq!(sta.buffer(Ac::Voice, QueueKind::Buffered, 5), Err(5));
    assert_eq!(sta.cancel_service(s.ticket, &mut batch), Err(Error::Stale));
    check(sta.rollback_service(s.ticket))?;
    let frame = batch[0].take().ok_or("missing frame")?;
    batch[0] = Some(frame.map(|p| (p, 42)).map(|(p, _mapping)| p));
    check(sta.cancel_service(s.ticket, &mut batch))?;
    let s = check(sta.trigger(Trigger::Uapsd(Ac::Voice), &mut batch))?;
    check(sta.set_asleep(peer, PowerSaveOwner::Host, false))?;
    assert_eq!(sta.arm_service(s.ticket), Err(Error::State));
    check(sta.cancel_service(s.ticket, &mut batch))?;
    check(sta.set_asleep(peer, PowerSaveOwner::Host, true))?;
    let s = check(sta.trigger(Trigger::Uapsd(Ac::Voice), &mut batch))?;
    check(sta.arm_service(s.ticket))?;
    assert_eq!(
        sta.commit_partial_service(s.ticket, 2, &mut batch),
        Err(Error::Stale)
    );
    assert_eq!(batch[0].take().ok_or("first")?.into_packet(), 1);
    assert_eq!(batch[1].take().ok_or("second")?.into_packet(), 2);
    let terminal = check(sta.commit_partial_service(s.ticket, 2, &mut batch))?;
    assert_eq!(terminal.tid, 7);
    assert!(terminal.more_data);
    assert!(batch.iter().all(Option::is_none));
    check(sta.buffer(Ac::Voice, QueueKind::Buffered, 5))?;
    assert!(!sta.drained());
    assert_eq!(sta.retire_next(), None);
    assert_eq!(
        sta.trigger(Trigger::Uapsd(Ac::Voice), &mut batch),
        Err(Error::State)
    );
    check(sta.finish_service(s.ticket))?;
    let next = check(sta.trigger(Trigger::Uapsd(Ac::Voice), &mut batch))?;
    assert_eq!(batch[0].as_ref().map(|p| *p.packet()), Some(3));
    assert_eq!(batch[1].as_ref().map(|p| *p.packet()), Some(4));
    assert_eq!(batch[2].as_ref().map(|p| *p.packet()), Some(5));
    check(sta.arm_service(next.ticket))?;
    // All data accepted, but the appended EOSP Null was definitely rejected.
    for slot in &mut batch[..3] {
        let _owner = slot.take().ok_or("missing accepted owner")?.into_packet();
    }
    let terminal = check(sta.commit_partial_service(next.ticket, 3, &mut batch))?;
    assert!(!terminal.more_data);
    assert!(!sta.drained());
    assert_eq!(sta.finish_service(s.ticket), Err(Error::Stale));
    check(sta.finish_service(next.ticket))?;
    assert!(sta.drained());
    Ok(())
}
