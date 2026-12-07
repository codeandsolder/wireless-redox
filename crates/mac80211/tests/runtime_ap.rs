// SPDX-License-Identifier: GPL-2.0-only
//! Runtime composition across power-save arenas.
use core::num::NonZeroU64;
use wireless_mac80211::{
    ap::{
        AccessCategories, Aid, BeaconOwner, Error, GroupOwner,
        buffer::{Limits, OwnerSlot, PacketSlot, Pool},
        lifecycle::{AccessPoint, ApLink, Configuration, LinkId, Outcome, Role},
        power_save::{
            Ac, MaxService, PowerSaveOwner, QueueKind, Response, Station, StationPolicy, Trigger,
        },
    },
    runtime::ap::{self, TimSource},
};

const HOST: StationPolicy = StationPolicy {
    sleep: PowerSaveOwner::Host,
    service: PowerSaveOwner::Host,
    tim: PowerSaveOwner::Host,
};
type Arena = Pool<Box<u32>, Vec<OwnerSlot>, Vec<PacketSlot<Box<u32>>>>;
type Ap = AccessPoint<u32, u32, [Option<NonZeroU64>; 1], Vec<Option<ApLink<u32, u32>>>>;

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn arena(epoch: u64, owners: usize) -> Result<Arena, String> {
    check(Pool::new(
        NonZeroU64::new(epoch).ok_or("epoch")?,
        Limits {
            normal: 4,
            filtered: 0,
        },
        (0..owners)
            .map(|_| OwnerSlot::default())
            .collect::<Vec<_>>(),
        (0..4).map(|_| PacketSlot::default()).collect::<Vec<_>>(),
    ))
}
fn access_point() -> Result<Ap, String> {
    check(AccessPoint::new(
        NonZeroU64::MIN,
        Role::Ap,
        [None; 1],
        vec![None],
    ))
}
fn associate(ap: &mut Ap, pool: &mut Arena) -> Result<Station, String> {
    let station = check(ap::associate(
        ap,
        pool,
        check(Aid::new(1))?,
        HOST,
        check(AccessCategories::new(15))?,
        MaxService::Two,
    ))?;
    Ok(station)
}
fn enqueue(station: &Station, pool: &mut Arena, value: u32) -> Result<(), String> {
    check(station.buffer(
        pool,
        Ac::Voice,
        QueueKind::Buffered,
        Box::new(value),
        0,
        &mut [],
    ))?;
    Ok(())
}

#[test]
fn shared_tim_preserves_pending_on_other_radio() -> Result<(), String> {
    let mut ap = access_point()?;
    let id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(id))?;
    let ticket = check(link.start(Configuration {
        channel: 1,
        template: 1,
        dtim_period: core::num::NonZeroU8::MIN,
        beacon_owner: BeaconOwner::Host,
        group_owner: GroupOwner::Host,
    }))?;
    check(link.publish(ticket))?;
    check(link.complete(ticket, Outcome::Applied))?;
    let mut a = arena(1, 1)?;
    let mut b = arena(2, 1)?;
    let sta = associate(&mut ap, &mut a)?;
    let peer = sta.association();
    let mut second = check(Station::new(
        &mut b,
        peer,
        HOST,
        check(AccessCategories::new(15))?,
        MaxService::Two,
    ))?;
    check(second.set_asleep(peer, PowerSaveOwner::Host, true))?;
    enqueue(&second, &mut b, 42)?;
    let sources = [
        check(TimSource::sample(&sta, &a))?,
        check(TimSource::sample(&second, &b))?,
    ];
    assert_eq!(ap::refresh_tim(&mut ap, peer, sources), Ok(Some(true)));
    let mut tim = [0; 256];
    assert_eq!(
        check(ap.preview_tim(id, false, &mut tim))?,
        [5, 4, 0, 1, 0, 2]
    );
    let removed = check(second.expire_next(&mut b, 2, 1))?.ok_or("expired frame")?;
    assert_eq!(*removed.packet, 42);
    assert_eq!(
        check(ap::victim(&b, &removed))?,
        wireless_mac80211::ap::buffer::Kind::Station(peer)
    );
    let sources = [
        check(TimSource::sample(&sta, &a))?,
        check(TimSource::sample(&second, &b))?,
    ];
    assert_eq!(ap::refresh_tim(&mut ap, peer, sources), Ok(Some(true)));
    assert_eq!(
        check(ap.preview_tim(id, false, &mut tim))?,
        [5, 4, 0, 1, 0, 0]
    );
    check(second.close(&mut b))?;
    check(second.retire(&mut b))?;
    let mut slot = Some(sta);
    assert!(ap::retire_last(&mut ap, &mut a, &mut slot).is_err());
    check(slot.as_ref().ok_or("station")?.close(&mut a))?;
    check(ap::retire_last(&mut ap, &mut a, &mut slot))?;
    assert!(slot.is_none());
    assert_eq!(ap.validate_association(peer), Err(Error::Stale));
    Ok(())
}

#[test]
fn association_allocation_failure_releases_aid() -> Result<(), String> {
    let mut ap = access_point()?;
    let mut full = arena(1, 0)?;
    let aid = check(Aid::new(1))?;
    let delivery = check(AccessCategories::new(15))?;
    assert_eq!(
        ap::associate(&mut ap, &mut full, aid, HOST, delivery, MaxService::Two).err(),
        Some(Error::Buffer)
    );
    let mut available = arena(2, 1)?;
    let mut station = associate(&mut ap, &mut available)?;
    let association = station.association();
    assert_eq!(association.aid(), aid);
    check(ap.validate_association(association))?;
    assert_eq!(ap.associate(aid), Err(Error::Busy));
    check(station.set_asleep(association, PowerSaveOwner::Host, true))?;
    enqueue(&station, &mut available, 42)?;
    assert_eq!(check(station.tim_pending(&available))?, Some(true));
    Ok(())
}

#[test]
fn staged_more_data_and_null_are_revalidated_without_losing_packets() -> Result<(), String> {
    let mut ap = access_point()?;
    let mut pool = arena(1, 1)?;
    let mut sta = associate(&mut ap, &mut pool)?;
    check(sta.set_asleep(sta.association(), PowerSaveOwner::Host, true))?;
    let mut batch = [const { None }; 2];
    let null = check(sta.trigger(&mut pool, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    assert!(matches!(null.response, Response::Null { .. }));
    enqueue(&sta, &mut pool, 1)?;
    assert_eq!(sta.arm_service(&pool, null.ticket), Err(Error::Busy));
    check(sta.cancel_service(&mut pool, null.ticket, &mut batch))?;
    let first = check(sta.trigger(&mut pool, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    assert_eq!(
        first.response,
        Response::Host {
            count: 1,
            more_data: false
        }
    );
    let pointer = core::ptr::from_ref(batch[0].as_ref().ok_or("packet")?.packet().as_ref());
    enqueue(&sta, &mut pool, 2)?;
    assert_eq!(sta.arm_service(&pool, first.ticket), Err(Error::Busy));
    check(sta.cancel_service(&mut pool, first.ticket, &mut batch))?;
    let second = check(sta.trigger(&mut pool, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    assert_eq!(
        second.response,
        Response::Host {
            count: 2,
            more_data: false
        }
    );
    assert_eq!(
        core::ptr::from_ref(batch[0].as_ref().ok_or("packet")?.packet().as_ref()),
        pointer
    );
    check(sta.set_external(sta.association(), 0x80, 0))?;
    assert_eq!(sta.arm_service(&pool, second.ticket), Err(Error::Busy));
    check(sta.cancel_service(&mut pool, second.ticket, &mut batch))?;
    let external = check(sta.trigger(&mut pool, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    assert!(matches!(external.response, Response::External { .. }));
    check(sta.set_external(sta.association(), 0, 0))?;
    assert_eq!(sta.arm_service(&pool, external.ticket), Err(Error::Busy));
    check(sta.cancel_service(&mut pool, external.ticket, &mut batch))?;
    let final_service = check(sta.trigger(&mut pool, Trigger::Uapsd(Ac::Voice), &mut batch))?;
    check(sta.arm_service(&pool, final_service.ticket))?;
    check(sta.commit_service(&mut pool, final_service.ticket))?;
    assert_eq!(*batch[0].take().ok_or("packet")?.into_packet(), 1);
    assert_eq!(*batch[1].take().ok_or("packet")?.into_packet(), 2);
    check(sta.finish_service(final_service.ticket))?;
    Ok(())
}
