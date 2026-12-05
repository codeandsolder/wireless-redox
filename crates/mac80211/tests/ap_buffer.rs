// SPDX-License-Identifier: GPL-2.0-only
//! Shared radio power-save arena ownership and pressure.
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_mac80211::ap::{
    Aid, BeaconIdentity, BeaconOwner, Error, GroupOwner,
    buffer::{
        Class, Counts, Kind, Limits, OwnerId, OwnerSlot, PacketSlot, Pool, QueueId, expired,
        expiry_ticks,
    },
    lifecycle::{AccessPoint, ApLink, Configuration, LinkId, Outcome, Role},
    power_save::Ac,
};

type Radio<P> = Pool<P, Vec<OwnerSlot>, Vec<PacketSlot<P>>>;

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

fn radio<P: core::fmt::Debug>(normal: usize, filtered: usize) -> Result<Radio<P>, String> {
    let owners = (0..32).map(|_| OwnerSlot::default()).collect();
    let packets = (0..normal + filtered)
        .map(|_| PacketSlot::default())
        .collect();
    check(Pool::new(
        NonZeroU64::MIN,
        Limits { normal, filtered },
        owners,
        packets,
    ))
}

fn station<P: core::fmt::Debug>(pool: &mut Radio<P>, n: u16) -> Result<OwnerId, String> {
    let storage = vec![None; usize::from(n)];
    let links: [Option<ApLink<(), ()>>; 0] = [];
    let mut ap = check(AccessPoint::new(
        NonZeroU64::new(u64::from(n) + 32).ok_or("interface")?,
        Role::Ap,
        storage,
        links,
    ))?;
    check(pool.register(Kind::Station(check(ap.associate(check(Aid::new(n))?))?)))
}

fn group_id(interface: NonZeroU64, link_number: u8) -> Result<BeaconIdentity, String> {
    let links: [Option<ApLink<(), ()>>; 1] = [None];
    let mut ap = check(AccessPoint::new(interface, Role::Ap, [], links))?;
    let link = check(ap.add_link(check(LinkId::new(link_number))?))?;
    let link = check(ap.link_mut(link))?;
    let ticket = check(link.start(Configuration {
        channel: (),
        template: (),
        dtim_period: NonZeroU8::MIN,
        beacon_owner: BeaconOwner::Host,
        group_owner: GroupOwner::Host,
    }))?;
    check(link.publish(ticket))?;
    check(link.complete(ticket, Outcome::Applied))?;
    Ok(link.clock_mut().ok_or("clock")?.identity())
}

fn admit(pool: &mut Radio<u32>, q: QueueId, packet: u32) -> Result<(), String> {
    assert_eq!(check(pool.admit(q, packet, u64::from(packet), &mut []))?, 0);
    Ok(())
}

#[test]
fn exact_radio_pressure_and_atomic_scratch_rejection() -> Result<(), String> {
    let mut pool = radio(7, 1)?;
    let a = station(&mut pool, 1)?;
    let b = station(&mut pool, 2)?;
    let voice = check(pool.qualify(a, Class::Normal(Ac::Voice)))?;
    let back = check(pool.qualify(a, Class::Normal(Ac::Background)))?;
    let filtered = check(pool.qualify(a, Class::Filtered(Ac::Background)))?;
    let video = check(pool.qualify(b, Class::Normal(Ac::Video)))?;
    let group = check(pool.register(Kind::Group(group_id(NonZeroU64::MIN, 0)?)))?;
    let group = check(pool.qualify(group, Class::Group))?;
    for (q, packet) in [
        (voice, 1),
        (back, 2),
        (back, 3),
        (video, 4),
        (video, 5),
        (group, 6),
        (group, 7),
        (filtered, 8),
    ] {
        admit(&mut pool, q, packet)?;
    }
    let (reserved, receipt) = check(pool.reserve(back))?.ok_or("reserve")?.into_parts();
    assert_eq!(reserved, 2);
    assert_eq!(pool.normal(), 7);
    let mut scratch = [const { None }; 3];
    let rejected = pool
        .admit(voice, 9, 9, &mut scratch[..2])
        .err()
        .ok_or("admitted without scratch")?;
    assert_eq!((rejected.reason, rejected.packet), (Error::Buffer, 9));
    assert!(scratch.iter().all(Option::is_none));
    assert_eq!(pool.normal(), 7);
    assert_eq!(check(pool.admit(voice, 9, 9, &mut scratch))?, 3);
    let removed = scratch
        .each_mut()
        .map(Option::take)
        .map(|entry| entry.map(|p| p.packet));
    assert_eq!(removed, [Some(6), Some(3), Some(4)]);
    assert_eq!(pool.normal(), 5);
    assert_eq!(pool.filtered(), 1);
    check(pool.restore(receipt, reserved))?;
    assert_eq!(check(pool.pop(back))?.ok_or("restored")?.packet, 2);
    assert_eq!(check(pool.pop(voice))?.ok_or("voice")?.packet, 1);
    assert_eq!(check(pool.pop(voice))?.ok_or("new")?.packet, 9);
    assert_eq!(check(pool.pop(video))?.ok_or("video")?.packet, 5);
    assert_eq!(check(pool.pop(group))?.ok_or("group")?.packet, 7);
    assert_eq!(pool.normal(), 0);
    assert_eq!(check(pool.pop(filtered))?.ok_or("filtered")?.packet, 8);
    assert_eq!(pool.filtered(), 0);
    Ok(())
}

#[test]
fn held_slots_survive_pressure_rollback_and_reused_owner() -> Result<(), String> {
    let mut pool = radio(4, 1)?;
    let owner = station(&mut pool, 1)?;
    let q = check(pool.qualify(owner, Class::Normal(Ac::BestEffort)))?;
    for packet in 1..=4 {
        admit(&mut pool, q, packet)?;
    }
    let mut reserved = Vec::new();
    for _ in 0..4 {
        reserved.push(check(pool.reserve(q))?.ok_or("reservation")?.into_parts());
    }
    let (a, ar) = reserved[0];
    let (_b, br) = reserved[1];
    let (c, cr) = reserved[2];
    let (d, dr) = reserved[3];
    assert_eq!(check(pool.counts(q))?, Counts { queued: 0, held: 4 });
    assert!(matches!(pool.pop(q), Err(Error::Busy)));
    assert_eq!(
        pool.admit(q, 9, 9, &mut []).err().ok_or("all held")?.reason,
        Error::Buffer
    );
    check(pool.restore(cr, c))?;
    check(pool.restore(ar, a))?;
    check(pool.commit(br))?;
    check(pool.restore(dr, d))?;
    assert_eq!(pool.commit(br), Err(Error::Stale));
    admit(&mut pool, q, 5)?;
    let (packet, newest) = check(pool.reserve(q))?.ok_or("reserve")?.into_parts();
    assert_eq!(packet, 1);
    assert_ne!(newest, ar);
    assert_eq!(pool.commit(ar), Err(Error::Stale));
    check(pool.close(owner))?;
    assert!(matches!(pool.reserve(q), Err(Error::State)));
    assert_eq!(pool.retire(owner), Err(Error::Busy));
    check(pool.restore(newest, packet))?;
    for expected in [1, 3, 4, 5] {
        assert_eq!(check(pool.pop(q))?.ok_or("fifo")?.packet, expected);
    }
    assert!(check(pool.drained(owner))?);
    let kind = check(pool.kind(owner))?;
    check(pool.retire(owner))?;
    let replacement = check(pool.register(kind))?;
    assert_ne!(replacement, owner);
    assert!(matches!(pool.counts(q), Err(Error::Stale)));
    assert_eq!(pool.commit(newest), Err(Error::Stale));
    Ok(())
}

#[test]
fn per_ac_and_aggregate_group_limits_and_filtered_isolation() -> Result<(), String> {
    let mut pool = radio(512, 64)?;
    let station = station(&mut pool, 1)?;
    let normal = check(pool.qualify(station, Class::Normal(Ac::Voice)))?;
    let filtered = check(pool.qualify(station, Class::Filtered(Ac::Voice)))?;
    let first = check(pool.register(Kind::Group(group_id(NonZeroU64::MIN, 0)?)))?;
    let second = check(pool.register(Kind::Group(group_id(NonZeroU64::MIN, 14)?)))?;
    let first = check(pool.qualify(first, Class::Group))?;
    let second = check(pool.qualify(second, Class::Group))?;
    for packet in 1..=64 {
        admit(&mut pool, normal, packet)?;
        admit(&mut pool, filtered, packet)?;
    }
    for packet in 65..=192 {
        admit(
            &mut pool,
            if packet % 2 == 0 { first } else { second },
            packet,
        )?;
    }
    let mut scratch = [None];
    assert_eq!(check(pool.admit(second, 193, 193, &mut scratch))?, 1);
    assert_eq!(
        scratch[0].take().map(|p| (p.queue, p.packet)),
        Some((second, 65))
    );
    assert_eq!(check(pool.admit(normal, 194, 194, &mut scratch))?, 1);
    assert_eq!(
        scratch[0].take().map(|p| (p.queue, p.packet)),
        Some((normal, 1))
    );
    assert_eq!(pool.normal(), 192);
    assert_eq!(pool.filtered(), 64);
    assert_eq!(
        pool.admit(filtered, 195, 195, &mut scratch)
            .err()
            .ok_or("filtered full")?
            .reason,
        Error::Buffer
    );
    assert!(scratch[0].is_none());
    assert_eq!(check(pool.pop(filtered))?.ok_or("filtered")?.packet, 1);
    Ok(())
}

#[test]
fn expiry_is_strict_wrap_safe_and_preserves_original_timestamp() -> Result<(), String> {
    let hz = NonZeroU32::new(1000).ok_or("HZ")?;
    assert_eq!(expiry_ticks(1, 100, hz), 10_000);
    assert_eq!(expiry_ticks(100, 100, hz), 20_000);
    assert!(!expired(100, 90, 10));
    assert!(expired(101, 90, 10));
    assert!(!expired(90, 100, 10));
    assert!(expired(6, u64::MAX - 4, 10));
    let mut pool = radio(8, 8)?;
    let peer = station(&mut pool, 1)?;
    let normal = check(pool.qualify(peer, Class::Normal(Ac::Voice)))?;
    let filtered = check(pool.qualify(peer, Class::Filtered(Ac::Voice)))?;
    for (q, packet, stamp) in [
        (normal, 1, 90),
        (normal, 2, 95),
        (filtered, 3, 90),
        (filtered, 4, 101),
    ] {
        assert_eq!(check(pool.admit(q, packet, stamp, &mut []))?, 0);
    }
    let (packet, receipt) = check(pool.reserve(normal))?.ok_or("reserve")?.into_parts();
    assert_eq!(packet, 1);
    let removed = check(pool.expire_next(peer, 101, 10))?.ok_or("filtered expired")?;
    assert_eq!((removed.queue, removed.packet), (filtered, 3));
    assert!(check(pool.expire_next(peer, 101, 10))?.is_none());
    check(pool.restore(receipt, packet))?;
    let removed = check(pool.expire_next(peer, 101, 10))?.ok_or("restored expired")?;
    assert_eq!(
        (removed.queue, removed.packet, removed.queued_at),
        (normal, 1, 90)
    );
    assert!(check(pool.expire_next(peer, 105, 10))?.is_none());
    assert_eq!(
        check(pool.expire_next(peer, 106, 10))?
            .ok_or("next")?
            .packet,
        2
    );
    assert_eq!(pool.normal(), 0);
    assert_eq!(pool.filtered(), 1);
    Ok(())
}

#[test]
fn whole_service_commit_keeps_queued_and_other_owner_credits() -> Result<(), String> {
    let mut pool = radio(8, 4)?;
    let a = station(&mut pool, 1)?;
    let b = station(&mut pool, 2)?;
    let q = check(pool.qualify(a, Class::Normal(Ac::Video)))?;
    let f = check(pool.qualify(a, Class::Filtered(Ac::Voice)))?;
    let other = check(pool.qualify(b, Class::Normal(Ac::Background)))?;
    for (id, packet) in [(q, 1), (q, 2), (q, 3), (f, 4), (other, 5)] {
        admit(&mut pool, id, packet)?;
    }
    let (a_packet, a_receipt) = check(pool.reserve(q))?.ok_or("reserve")?.into_parts();
    let (b_packet, b_receipt) = check(pool.reserve(q))?.ok_or("reserve")?.into_parts();
    let (_, f_receipt) = check(pool.reserve(f))?.ok_or("reserve")?.into_parts();
    let (_, other_receipt) = check(pool.reserve(other))?.ok_or("reserve")?.into_parts();
    check(pool.restore(b_receipt, b_packet))?;
    check(pool.commit_owner(a))?;
    assert_eq!(a_packet, 1);
    assert_eq!(pool.commit(a_receipt), Err(Error::Stale));
    assert_eq!(pool.commit(f_receipt), Err(Error::Stale));
    assert_eq!(pool.normal(), 3);
    assert_eq!(pool.filtered(), 0);
    assert_eq!(check(pool.pop(q))?.ok_or("suffix")?.packet, 2);
    assert_eq!(check(pool.pop(q))?.ok_or("queued")?.packet, 3);
    check(pool.commit(other_receipt))?;
    assert_eq!(pool.normal(), 0);
    Ok(())
}
