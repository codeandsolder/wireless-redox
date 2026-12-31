// SPDX-License-Identifier: GPL-2.0-only
//! AP lifecycle, beacon and packet-owner regression tests.
use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::ap::{
    AccessCategories, Aid, BeaconClock, BeaconOwner, BeaconTemplate, CsaOffsets, Error, GroupOwner,
    Tim,
    buffer::{Limits, OwnerSlot, PacketSlot, Pool},
    lifecycle::{AccessPoint, ApLink, Configuration, LinkId, Outcome, Phase, Role, Switch},
    power_save::{
        Ac, FrameCompletion, GroupQueue, MaxService, PowerSaveOwner, QueueKind, Response, Station,
        StationPolicy, Trigger,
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
    assert!(!ap.has_associations());
    let peer = check(ap.associate(check(Aid::new(17))?))?;
    assert!(ap.has_associations());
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
    assert!(!ap.has_associations());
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
    let mut arena = pool(2, 0)?;
    let c = clock(link)?;
    let mut q = check(GroupQueue::new(&mut arena, c))?;
    check(q.push(&mut arena, c, 1, 0, &mut []))?;
    check(q.push(&mut arena, c, 2, 0, &mut []))?;
    let mut removed = [None];
    assert_eq!(check(q.push(&mut arena, c, 3, 0, &mut removed))?, 1);
    assert_eq!(removed[0].take().map(|r| r.packet), Some(1));
    let ordinary = transmit(c, true)?;
    assert!(matches!(
        q.reserve(&mut arena, c, ordinary),
        Err(Error::Stale)
    ));
    let dtim = check(c.reserve(true))?;
    assert!(matches!(q.reserve(&mut arena, c, dtim), Err(Error::Stale)));
    check(c.publish(dtim))?;
    check(c.complete(dtim, true))?;
    let (packet, ticket) = check(q.reserve(&mut arena, c, dtim))?
        .ok_or("missing first")?
        .into_parts();
    let (first, more) = check(q.arm(&arena, c, ticket))?;
    assert_eq!((packet, more), (2, true));
    check(q.commit(&mut arena, c, ticket))?;
    let (packet, ticket) = check(q.reserve(&mut arena, c, dtim))?
        .ok_or("missing last")?
        .into_parts();
    let (last, more) = check(q.arm(&arena, c, ticket))?;
    assert_eq!((packet, more), (3, false));
    assert!(c.group_allowed(dtim));
    check(q.commit(&mut arena, c, ticket))?;
    assert!(!check(q.drained(&arena))?);
    check(q.complete(last))?;
    check(q.complete(first))?;
    assert!(check(q.drained(&arena))?);
    assert!(!c.group_allowed(dtim));
    check(q.push(&mut arena, c, 4, 0, &mut []))?;
    assert!(matches!(q.reserve(&mut arena, c, dtim), Err(Error::Stale)));
    check(q.close(&mut arena))?;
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
    assert_eq!(
        q.push(&mut arena, c, 5, 0, &mut []).err().map(|r| r.packet),
        Some(5)
    );
    assert!(matches!(q.reserve(&mut arena, c, dtim), Err(Error::Stale)));
    assert_eq!(check(q.retire_next(&mut arena))?.map(|r| r.packet), Some(4));
    check(q.retire(&mut arena))?;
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
    let mut arena = pool::<u32>(1, 0)?;
    assert!(matches!(
        GroupQueue::new(&mut arena, c),
        Err(Error::Offload)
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
type TestPool<P> = Pool<P, Vec<OwnerSlot>, Vec<PacketSlot<P>>>;

fn pool<P: core::fmt::Debug>(normal: usize, filtered: usize) -> Result<TestPool<P>, String> {
    pool_at(NonZeroU64::MIN, normal, filtered)
}

fn pool_at<P: core::fmt::Debug>(
    epoch: NonZeroU64,
    normal: usize,
    filtered: usize,
) -> Result<TestPool<P>, String> {
    check(Pool::new(
        epoch,
        Limits { normal, filtered },
        (0..8).map(|_| OwnerSlot::default()).collect::<Vec<_>>(),
        (0..normal + filtered)
            .map(|_| PacketSlot::default())
            .collect::<Vec<_>>(),
    ))
}

#[test]
fn station_service_rollback_priority_and_completion() -> Result<(), String> {
    let mut storage = [None; 2];
    let mut ap = ap(&mut storage)?;
    let peer = check(ap.associate(check(Aid::new(1))?))?;
    let foreign = check(ap.associate(check(Aid::new(2))?))?;
    let mut arena = pool(16, 16)?;
    let policy = StationPolicy {
        sleep: PowerSaveOwner::Firmware,
        service: PowerSaveOwner::Host,
        tim: PowerSaveOwner::Host,
    };
    let mut sta = check(Station::new(
        &mut arena,
        peer,
        policy,
        check(AccessCategories::new(15))?,
        MaxService::Two,
    ))?;
    assert_eq!(
        sta.set_asleep(peer, PowerSaveOwner::Host, true),
        Err(Error::Offload)
    );
    assert_eq!(
        sta.set_asleep(foreign, PowerSaveOwner::Firmware, true),
        Err(Error::Stale)
    );
    check(sta.set_asleep(peer, PowerSaveOwner::Firmware, true))?;
    check(sta.buffer(&mut arena, Ac::Voice, QueueKind::Buffered, 1, 0, &mut []))?;
    check(sta.buffer(&mut arena, Ac::Voice, QueueKind::Filtered, 2, 0, &mut []))?;
    check(sta.buffer(
        &mut arena,
        Ac::BestEffort,
        QueueKind::Buffered,
        3,
        0,
        &mut [],
    ))?;
    let mut batch = [const { None }; 2];
    assert_eq!(check(sta.tim_pending(&arena))?, Some(true));
    assert_eq!(
        sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch[..1]),
        Err(Error::Buffer)
    );
    let s = check(sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch))?;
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
    check(sta.buffer(&mut arena, Ac::Voice, QueueKind::Buffered, 4, 0, &mut []))?;
    batch.swap(0, 1);
    assert_eq!(
        sta.cancel_service(&mut arena, s.ticket, &mut batch),
        Err(Error::Stale)
    );
    batch.swap(0, 1);
    check(sta.cancel_service(&mut arena, s.ticket, &mut batch))?;
    assert!(batch.iter().all(Option::is_none));
    let next = check(sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch))?;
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
    check(sta.arm_service(&arena, next.ticket))?;
    check(sta.commit_service(&mut arena, next.ticket))?;
    assert_eq!(
        sta.cancel_service(&mut arena, next.ticket, &mut batch),
        Err(Error::Stale)
    );
    assert_eq!(batch[0].take().ok_or("frame")?.into_packet(), 2);
    assert_eq!(batch[1].take().ok_or("frame")?.into_packet(), 1);
    check(sta.set_asleep(peer, PowerSaveOwner::Firmware, false))?;
    assert_eq!(check(sta.wake_next(&mut arena))?.map(|r| r.packet), None);
    assert_eq!(sta.finish_service(s.ticket), Err(Error::Stale));
    check(sta.finish_service(next.ticket))?;
    assert_eq!(check(sta.wake_next(&mut arena))?.map(|r| r.packet), Some(4));
    assert_eq!(check(sta.wake_next(&mut arena))?.map(|r| r.packet), Some(3));
    assert_eq!(check(sta.wake_next(&mut arena))?.map(|r| r.packet), None);
    Ok(())
}
#[test]
fn poll_external_priority_and_autonomous_offload() -> Result<(), String> {
    let mut storage = [None; 1];
    let mut ap = ap(&mut storage)?;
    let peer = check(ap.associate(check(Aid::new(1))?))?;
    let mut arena = pool(16, 16)?;
    let policy = StationPolicy {
        sleep: PowerSaveOwner::Host,
        service: PowerSaveOwner::Host,
        tim: PowerSaveOwner::Host,
    };
    let mut sta = check(Station::new(
        &mut arena,
        peer,
        policy,
        check(AccessCategories::new(1))?,
        MaxService::Unlimited,
    ))?;
    check(sta.set_asleep(peer, PowerSaveOwner::Host, true))?;
    check(sta.buffer(&mut arena, Ac::Voice, QueueKind::Buffered, 1, 0, &mut []))?;
    assert_eq!(check(sta.tim_pending(&arena))?, Some(false));
    check(sta.set_external(peer, 1 | 2, 4))?;
    assert_eq!(check(sta.tim_pending(&arena))?, Some(true));
    let s = check(sta.trigger(&mut arena, Trigger::Poll, &mut []))?;
    assert_eq!(
        s.response,
        Response::External {
            tids: 1,
            limit: 1,
            more_data: true
        }
    );
    check(sta.arm_service(&arena, s.ticket))?;
    check(sta.commit_service(&mut arena, s.ticket))?;
    check(sta.finish_service(s.ticket))?;
    check(sta.set_external(peer, 0, 0))?;
    let s = check(sta.trigger(&mut arena, Trigger::Poll, &mut []))?;
    assert_eq!(s.response, Response::Null { tid: 5 });
    check(sta.cancel_service(&mut arena, s.ticket, &mut []))?;
    let mut arena = pool(16, 16)?;
    let policy = StationPolicy {
        sleep: PowerSaveOwner::Firmware,
        service: PowerSaveOwner::Firmware,
        tim: PowerSaveOwner::Firmware,
    };
    let mut sta = check(Station::new(
        &mut arena,
        peer,
        policy,
        check(AccessCategories::new(15))?,
        MaxService::Unlimited,
    ))?;
    check(sta.set_asleep(peer, PowerSaveOwner::Firmware, true))?;
    assert_eq!(check(sta.tim_pending(&arena))?, None);
    assert_eq!(
        sta.buffer(&mut arena, Ac::Voice, QueueKind::Buffered, 1, 0, &mut [])
            .err()
            .map(|r| r.packet),
        Some(1)
    );
    assert_eq!(
        sta.trigger(&mut arena, Trigger::Poll, &mut []),
        Err(Error::Offload)
    );
    Ok(())
}
#[test]
fn owned_sparse_links() -> Result<(), String> {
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
    let mut arena = pool(2, 0)?;
    let mut q = check(GroupQueue::new(&mut arena, c))?;
    check(q.push(&mut arena, c, 1, 0, &mut []))?;
    let _ordinary = transmit(c, true)?;
    let dtim = transmit(c, true)?;
    let (packet, ticket) = check(q.reserve(&mut arena, c, dtim))?
        .ok_or("reservation")?
        .into_parts();
    assert!(check(q.pending(&arena))?);
    assert!(c.group_allowed(dtim));
    assert!(matches!(q.reserve(&mut arena, c, dtim), Err(Error::Busy)));
    assert!(!check(q.validate_publication(&arena, c, ticket))?);
    check(q.push(&mut arena, c, 2, 0, &mut []))?;
    assert_eq!(
        q.push(&mut arena, c, 3, 0, &mut []).err().map(|r| r.packet),
        Some(3)
    );
    let (receipt, more) = check(q.arm(&arena, c, ticket))?;
    assert!(more);
    assert_eq!(check(q.retire_next(&mut arena))?.map(|r| r.packet), None);
    let rejected = q.complete(receipt).err().ok_or("retired uncommitted")?;
    assert_eq!(rejected.0, Error::Busy);
    check(q.rollback_unpublished(&mut arena, rejected.1, packet))?;
    assert!(c.group_allowed(dtim));
    let (packet, ticket) = check(q.reserve(&mut arena, c, dtim))?
        .ok_or("retry")?
        .into_parts();
    assert_eq!(packet, 1);
    let _ordinary = transmit(c, true)?;
    assert_eq!(q.validate_publication(&arena, c, ticket), Err(Error::Stale));
    check(q.cancel(&mut arena, ticket, packet))?;
    assert!(matches!(q.reserve(&mut arena, c, dtim), Err(Error::Stale)));
    let newer = transmit(c, true)?;
    let (packet, ticket) = check(q.reserve(&mut arena, c, newer))?
        .ok_or("new DTIM")?
        .into_parts();
    assert_eq!(packet, 1);
    let (first, more) = check(q.arm(&arena, c, ticket))?;
    assert!(more);
    check(q.commit(&mut arena, c, ticket))?;
    let (packet, ticket) = check(q.reserve(&mut arena, c, newer))?
        .ok_or("second")?
        .into_parts();
    assert_eq!(packet, 2);
    let (last, more) = check(q.arm(&arena, c, ticket))?;
    assert!(!more);
    check(q.rollback_unpublished(&mut arena, last, packet))?;
    assert!(c.group_allowed(newer));
    let (packet, ticket) = check(q.reserve(&mut arena, c, newer))?
        .ok_or("last retry")?
        .into_parts();
    let (last, more) = check(q.arm(&arena, c, ticket))?;
    assert_eq!((packet, more), (2, false));
    check(q.commit(&mut arena, c, ticket))?;
    assert!(!c.group_allowed(newer));
    assert!(!check(q.drained(&arena))?);
    let mut foreign_arena = pool_at::<u32>(NonZeroU64::new(2).ok_or("epoch")?, 1, 0)?;
    let mut foreign = check(GroupQueue::new(&mut foreign_arena, c))?;
    let rejected = foreign
        .complete(first)
        .err()
        .ok_or("foreign receipt retired")?;
    assert_eq!(rejected.0, Error::Stale);
    check(q.complete(last))?;
    check(q.complete(rejected.1))?;
    assert!(check(q.drained(&arena))?);
    Ok(())
}

#[test]
fn partial_service_restores_suffix_and_requires_terminal_status() -> Result<(), String> {
    let mut storage = [None; 1];
    let mut ap = ap(&mut storage)?;
    let peer = check(ap.associate(check(Aid::new(1))?))?;
    let mut arena = pool(4, 4)?;
    let mut sta = Box::new(check(Station::new(
        &mut arena,
        peer,
        StationPolicy {
            sleep: PowerSaveOwner::Host,
            service: PowerSaveOwner::Host,
            tim: PowerSaveOwner::Host,
        },
        check(AccessCategories::new(15))?,
        MaxService::Four,
    ))?);
    check(sta.set_asleep(peer, PowerSaveOwner::Host, true))?;
    for packet in 1..=4 {
        check(sta.buffer(
            &mut arena,
            Ac::Voice,
            QueueKind::Buffered,
            packet,
            0,
            &mut [],
        ))?;
    }
    let mut batch = [const { None }; 4];
    let s = check(sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    check(sta.arm_service(&arena, s.ticket))?;
    assert_eq!(
        sta.buffer(&mut arena, Ac::Voice, QueueKind::Buffered, 5, 0, &mut [])
            .err()
            .map(|r| r.packet),
        Some(5)
    );
    assert_eq!(
        sta.cancel_service(&mut arena, s.ticket, &mut batch),
        Err(Error::Stale)
    );
    check(sta.rollback_service(s.ticket))?;
    let frame = batch[0].take().ok_or("missing frame")?;
    batch[0] = Some(frame.map(|p| (p, 42)).map(|(p, _mapping)| p));
    check(sta.cancel_service(&mut arena, s.ticket, &mut batch))?;
    let s = check(sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    check(sta.set_asleep(peer, PowerSaveOwner::Host, false))?;
    assert_eq!(sta.arm_service(&arena, s.ticket), Err(Error::State));
    check(sta.cancel_service(&mut arena, s.ticket, &mut batch))?;
    check(sta.set_asleep(peer, PowerSaveOwner::Host, true))?;
    let s = check(sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    check(sta.arm_service(&arena, s.ticket))?;
    assert_eq!(
        sta.commit_partial_service(&mut arena, s.ticket, 2, &mut batch),
        Err(Error::Stale)
    );
    assert_eq!(batch[0].take().ok_or("first")?.into_packet(), 1);
    assert_eq!(batch[1].take().ok_or("second")?.into_packet(), 2);
    let terminal = check(sta.commit_partial_service(&mut arena, s.ticket, 2, &mut batch))?;
    assert_eq!(terminal.tid, 7);
    assert!(terminal.more_data);
    assert!(batch.iter().all(Option::is_none));
    check(sta.buffer(&mut arena, Ac::Voice, QueueKind::Buffered, 5, 0, &mut []))?;
    assert!(!check(sta.drained(&arena))?);
    assert_eq!(check(sta.retire_next(&mut arena))?.map(|r| r.packet), None);
    assert_eq!(
        sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch),
        Err(Error::State)
    );
    check(sta.finish_service(s.ticket))?;
    let next = check(sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    assert_eq!(batch[0].as_ref().map(|p| *p.packet()), Some(3));
    assert_eq!(batch[1].as_ref().map(|p| *p.packet()), Some(4));
    assert_eq!(batch[2].as_ref().map(|p| *p.packet()), Some(5));
    check(sta.arm_service(&arena, next.ticket))?;
    // All data accepted, but the appended EOSP Null was definitely rejected.
    for slot in &mut batch[..3] {
        let _owner = slot.take().ok_or("missing accepted owner")?.into_packet();
    }
    let terminal = check(sta.commit_partial_service(&mut arena, next.ticket, 3, &mut batch))?;
    assert!(!terminal.more_data);
    assert!(!check(sta.drained(&arena))?);
    assert_eq!(sta.finish_service(s.ticket), Err(Error::Stale));
    check(sta.finish_service(next.ticket))?;
    assert!(check(sta.drained(&arena))?);
    Ok(())
}

fn sleeping_station<P: core::fmt::Debug>(
    pool: &mut TestPool<P>,
    peer: wireless_mac80211::ap::lifecycle::Association,
) -> Result<Station, String> {
    let policy = StationPolicy {
        sleep: PowerSaveOwner::Host,
        service: PowerSaveOwner::Host,
        tim: PowerSaveOwner::Host,
    };
    let mut station = check(Station::new(
        pool,
        peer,
        policy,
        check(AccessCategories::new(0))?,
        MaxService::Two,
    ))?;
    check(station.set_asleep(peer, PowerSaveOwner::Host, true))?;
    Ok(station)
}

#[test]
fn shared_radio_pressure_preserves_held_station_and_group_owners() -> Result<(), String> {
    let mut storage = [None; 2];
    let mut ap = ap(&mut storage)?;
    let first = check(ap.associate(check(Aid::new(1))?))?;
    let second = check(ap.associate(check(Aid::new(2))?))?;
    let link_id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(link_id))?;
    start(link, config(1, 10, 1)?)?;
    let clock = clock(link)?;
    let mut arena = pool(4, 1)?;
    let mut a = sleeping_station(&mut arena, first)?;
    let b = sleeping_station(&mut arena, second)?;
    let mut group = check(GroupQueue::new(&mut arena, clock))?;
    check(a.buffer(&mut arena, Ac::Voice, QueueKind::Buffered, 1, 10, &mut []))?;
    check(a.buffer(
        &mut arena,
        Ac::Background,
        QueueKind::Buffered,
        2,
        11,
        &mut [],
    ))?;
    check(b.buffer(
        &mut arena,
        Ac::BestEffort,
        QueueKind::Buffered,
        3,
        12,
        &mut [],
    ))?;
    check(group.push(&mut arena, clock, 4, 13, &mut []))?;
    let mut batch = [None];
    let service = check(a.trigger(&mut arena, Trigger::Poll, &mut batch))?;
    let dtim = transmit(clock, true)?;
    let (packet, ticket) = check(group.reserve(&mut arena, clock, dtim))?
        .ok_or("group reservation")?
        .into_parts();
    assert_eq!(packet, 4);
    assert_eq!(arena.normal(), 4);
    assert_eq!(check(a.tim_pending(&arena))?, Some(true));
    assert!(check(group.pending(&arena))?);
    let mut victims = [None, None];
    assert_eq!(
        check(b.buffer(
            &mut arena,
            Ac::Voice,
            QueueKind::Buffered,
            5,
            20,
            &mut victims
        ))?,
        2
    );
    let removed = victims.map(|entry| entry.map(|r| (r.queue.owner(), r.packet, r.queued_at)));
    assert_eq!(
        removed,
        [Some((a.owner(), 2, 11)), Some((b.owner(), 3, 12))]
    );
    assert_eq!(arena.normal(), 3);
    assert!(check(group.pending(&arena))?);
    assert_eq!(check(a.tim_pending(&arena))?, Some(true));
    assert!(check(a.expire_next(&mut arena, 1000, 100))?.is_none());
    let expired = check(b.expire_next(&mut arena, 1000, 100))?.ok_or("expired owner")?;
    assert_eq!((expired.packet, expired.queued_at), (5, 20));
    assert_eq!(check(b.tim_pending(&arena))?, Some(false));
    check(a.cancel_service(&mut arena, service.ticket, &mut batch))?;
    let restored = check(a.expire_next(&mut arena, 1000, 100))?.ok_or("restored expiry")?;
    assert_eq!((restored.packet, restored.queued_at), (1, 10));
    assert_eq!(check(a.tim_pending(&arena))?, Some(false));
    check(group.cancel(&mut arena, ticket, packet))?;
    let (packet, ticket) = check(group.reserve(&mut arena, clock, dtim))?
        .ok_or("restored group")?
        .into_parts();
    let (receipt, more) = check(group.arm(&arena, clock, ticket))?;
    assert!(!more);
    assert_eq!(packet, 4);
    check(group.commit(&mut arena, clock, ticket))?;
    assert_eq!(arena.normal(), 0);
    check(group.close(&mut arena))?;
    assert_eq!(group.retire(&mut arena), Err(Error::Busy));
    check(group.complete(receipt))?;
    check(group.retire(&mut arena))?;
    check(a.close(&mut arena))?;
    check(a.retire(&mut arena))?;
    check(b.close(&mut arena))?;
    check(b.retire(&mut arena))?;
    Ok(())
}

#[test]
fn station_registration_and_service_tickets_fence_foreign_and_retired_arenas() -> Result<(), String>
{
    let mut storage = [None; 1];
    let mut ap = ap(&mut storage)?;
    let peer = check(ap.associate(check(Aid::new(1))?))?;
    let policy = StationPolicy {
        sleep: PowerSaveOwner::Host,
        service: PowerSaveOwner::Host,
        tim: PowerSaveOwner::Host,
    };
    let delivery = check(AccessCategories::new(0))?;
    let mut arena = pool::<Box<[u8; 8]>>(4, 1)?;
    let mut foreign = pool_at::<Box<[u8; 8]>>(NonZeroU64::new(2).ok_or("epoch")?, 4, 1)?;
    let mut station = check(Station::new(
        &mut arena,
        peer,
        policy,
        delivery,
        MaxService::Two,
    ))?;
    assert!(matches!(
        Station::new(&mut arena, peer, policy, delivery, MaxService::Two),
        Err(Error::Busy)
    ));
    check(station.set_asleep(peer, PowerSaveOwner::Host, true))?;
    let packet = Box::new([42; 8]);
    let ptr = packet.as_ptr();
    let rejected = station
        .buffer(
            &mut foreign,
            Ac::Voice,
            QueueKind::Buffered,
            packet,
            7,
            &mut [],
        )
        .err()
        .ok_or("foreign admission accepted")?;
    assert_eq!(rejected.reason, Error::Stale);
    assert_eq!(rejected.packet.as_ptr(), ptr);
    check(station.buffer(
        &mut arena,
        Ac::Voice,
        QueueKind::Buffered,
        rejected.packet,
        7,
        &mut [],
    ))?;
    let mut batch = [None];
    let service = check(station.trigger(&mut arena, Trigger::Poll, &mut batch))?;
    assert_eq!(
        station.cancel_service(&mut foreign, service.ticket, &mut batch),
        Err(Error::Stale)
    );
    assert_eq!(
        batch[0].as_ref().ok_or("owner lost")?.packet().as_ptr(),
        ptr
    );
    check(station.close(&mut arena))?;
    assert_eq!(
        station.arm_service(&arena, service.ticket),
        Err(Error::State)
    );
    assert_eq!(station.retire(&mut arena), Err(Error::Busy));
    check(station.cancel_service(&mut arena, service.ticket, &mut batch))?;
    let drained = check(station.retire_next(&mut arena))?.ok_or("owner missing")?;
    assert_eq!((drained.packet.as_ptr(), drained.queued_at), (ptr, 7));
    check(station.retire(&mut arena))?;
    let mut replacement = check(Station::new(
        &mut arena,
        peer,
        policy,
        delivery,
        MaxService::Two,
    ))?;
    assert_ne!(replacement.owner(), station.owner());
    check(replacement.set_asleep(peer, PowerSaveOwner::Host, true))?;
    let new = check(replacement.trigger(&mut arena, Trigger::Poll, &mut []))?;
    assert_ne!(service.ticket, new.ticket);
    assert_eq!(
        replacement.arm_service(&arena, service.ticket),
        Err(Error::Stale)
    );
    check(replacement.cancel_service(&mut arena, new.ticket, &mut []))?;
    Ok(())
}

#[test]
fn tim_sparse_station_membership_and_dtim_group_bit() -> Result<(), String> {
    let mut tim = Tim::new();
    for aid in [16, 23, 24, 40] {
        assert!(tim.set(check(Aid::new(aid))?, true));
    }
    let mut out = [0xa5; 256];
    // Offset two octets; byte 4 is an empty interior octet, not removable.
    assert_eq!(
        check(tim.write(nz(3)?, 0, true, &mut out))?,
        [5, 7, 0, 3, 3, 0x81, 1, 0, 1]
    );
    assert_eq!(out[9..], [0xa5; 247]);
    assert!(tim.set(check(Aid::new(40))?, false));
    assert_eq!(
        check(tim.write(nz(3)?, 1, true, &mut out))?,
        [5, 5, 1, 3, 2, 0x81, 1]
    );

    // Interpret the emitted element as a sleeping receiver would: its own
    // AID may lie before, inside or after the transmitted partial bitmap.
    // The expected set is the traffic we actually enqueued, not a second
    // implementation of bitmap compression.
    for pattern in 0..64_u16 {
        let mut tim = Tim::new();
        let pending: Vec<_> = (1..=2007_u16)
            .filter(|aid| (aid * 17 + pattern * 31) % 211 < pattern % 13)
            .collect();
        for &aid in &pending {
            assert!(tim.set(check(Aid::new(aid))?, true));
        }
        for (count, group) in [(0, false), (0, true), (2, true), (2, false)] {
            out.fill(0xa5);
            let element = check(tim.write(nz(3)?, count, group, &mut out))?;
            assert_eq!(element[..1], [5]);
            assert_eq!(usize::from(element[1]) + 2, element.len());
            assert_eq!(element[2..4], [count, 3]);
            assert_eq!(element[4] & 1 != 0, count == 0 && group);
            let offset = usize::from(element[4] & 0xfe);
            let bitmap = &element[5..];
            assert_ne!(bitmap, []);
            for aid in 0..=2007_u16 {
                let byte = usize::from(aid / 8)
                    .checked_sub(offset)
                    .and_then(|index| bitmap.get(index));
                let indicated = byte.is_some_and(|byte| byte & (1 << (aid % 8)) != 0);
                assert_eq!(
                    indicated,
                    pending.binary_search(&aid).is_ok(),
                    "AID {aid}, pattern {pattern}"
                );
            }
            if pending.is_empty() {
                assert_eq!(bitmap, [0]);
                assert_eq!(offset, 0);
            } else {
                // A legal partial bitmap must not omit pending traffic or
                // retain a redundant trailing zero or leading zero pair.
                assert_ne!(bitmap.last(), Some(&0));
                assert!(!bitmap.starts_with(&[0, 0]));
            }
            let used = element.len();
            assert!(out[used..].iter().all(|byte| *byte == 0xa5));
        }
    }
    Ok(())
}

#[test]
fn negotiated_uapsd_limits_do_not_release_legacy_poll_traffic() -> Result<(), String> {
    for (maximum, batches) in [
        (MaxService::Two, &[2, 2, 2, 1][..]),
        (MaxService::Four, &[4, 3][..]),
        (MaxService::Six, &[6, 1][..]),
        (MaxService::Unlimited, &[7][..]),
    ] {
        let mut storage = [None; 1];
        let mut ap = ap(&mut storage)?;
        let peer = check(ap.associate(check(Aid::new(1))?))?;
        let mut arena = pool(16, 1)?;
        let mut sta = check(Station::new(
            &mut arena,
            peer,
            StationPolicy {
                sleep: PowerSaveOwner::Host,
                service: PowerSaveOwner::Host,
                tim: PowerSaveOwner::Host,
            },
            check(AccessCategories::new(1))?,
            maximum,
        ))?;
        check(sta.set_asleep(peer, PowerSaveOwner::Host, true))?;
        for packet in 1..=7 {
            check(sta.buffer(
                &mut arena,
                Ac::Voice,
                QueueKind::Buffered,
                packet,
                0,
                &mut [],
            ))?;
        }
        assert_eq!(check(sta.tim_pending(&arena))?, Some(false));
        check(sta.buffer(
            &mut arena,
            Ac::BestEffort,
            QueueKind::Buffered,
            100,
            0,
            &mut [],
        ))?;
        let mut batch = [const { None }; 7];
        assert_eq!(
            sta.trigger(&mut arena, Trigger::Uapsd(Ac::BestEffort), &mut batch),
            Err(Error::AccessCategories)
        );
        let mut delivered = Vec::new();
        for (index, &count) in batches.iter().enumerate() {
            let service = check(sta.trigger(&mut arena, Trigger::Uapsd(Ac::Voice), &mut batch))?;
            let more_data = index + 1 < batches.len();
            assert_eq!(service.response, Response::Host { count, more_data });
            assert!(
                service
                    .frame_policy(count - 1, true)
                    .ok_or("terminal")?
                    .eosp
            );
            assert!(service.frame_policy(count, true).is_none());
            check(sta.arm_service(&arena, service.ticket))?;
            check(sta.commit_service(&mut arena, service.ticket))?;
            for packet in batch.iter_mut().take(count) {
                delivered.push(packet.take().ok_or("packet")?.into_packet());
            }
            check(sta.finish_service(service.ticket))?;
            assert_eq!(check(sta.tim_pending(&arena))?, Some(true));
        }
        assert_eq!(delivered, [1, 2, 3, 4, 5, 6, 7]);
        let poll = check(sta.trigger(&mut arena, Trigger::Poll, &mut batch))?;
        assert_eq!(
            poll.response,
            Response::Host {
                count: 1,
                more_data: false
            }
        );
        check(sta.arm_service(&arena, poll.ticket))?;
        check(sta.commit_service(&mut arena, poll.ticket))?;
        assert_eq!(batch[0].take().ok_or("legacy packet")?.into_packet(), 100);
        check(sta.finish_service(poll.ticket))?;
        assert_eq!(check(sta.tim_pending(&arena))?, Some(false));
        assert_eq!(arena.normal(), 0);
    }
    Ok(())
}

#[test]
fn beacon_wmm_admission_uses_actual_ac_records() -> Result<(), String> {
    use wireless_ieee80211::qos::Tid;
    use wireless_mac80211::tx_scheduler::{Ac, Wmm};
    let mut head = [0; 36];
    head[0] = 0x80;
    head[32] = 100;
    let default = check(BeaconTemplate::new(&head, &[]))?;
    assert_eq!(check(default.wmm())?, Wmm::default());
    // AC records deliberately reordered: VO and VI both require admission.
    let mut tail = [
        221, 24, 0x00, 0x50, 0xf2, 2, 1, 1, 0, 0, 0x73, 0x43, 0x2f, 0, 0x03, 0xa4, 0, 0, 0x53,
        0x43, 0x5e, 0, 0x27, 0xa4, 0, 0,
    ];
    let wmm = check(check(BeaconTemplate::new(&head, &tail))?.wmm())?;
    assert_eq!(wmm.admission_required, 0xf0);
    let voice = Tid::new(6).ok_or("voice TID")?;
    assert_eq!(wmm.classify(voice, true, false).ac, Ac::BestEffort);
    // Duplicate ACI must not turn a malformed advertisement into open ACs.
    tail[22] = 0x03;
    assert_eq!(
        check(BeaconTemplate::new(&head, &tail))?.wmm(),
        Err(Error::Template)
    );
    tail[22] = 0x27;
    let mut twice = tail.to_vec();
    twice.extend_from_slice(&tail);
    assert_eq!(
        check(BeaconTemplate::new(&head, &twice))?.wmm(),
        Err(Error::Template)
    );
    tail[6] = 0; // station-only WMM Information element is not AP Parameters.
    assert_eq!(
        check(BeaconTemplate::new(&head, &tail))?.wmm(),
        Err(Error::Template)
    );
    Ok(())
}
