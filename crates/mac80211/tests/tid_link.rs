// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use wireless_mac80211::{
    telemetry::{Clock, Stamp},
    tid_link::{
        Authority, BssTime, Direction, Element, Error, Link, MAX_LEN, Mapping, Outcome, TIDS,
        Width, WireError, switch_time,
    },
};

fn nz(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap()
}
fn link(id: u8) -> Link {
    Link {
        incarnation: nz(100 + u64::from(id)),
        clock: Clock {
            domain: nz(200 + u64::from(id)),
            hz: nz(1_000_000),
        },
    }
}
fn time(id: u8, ticks: u64) -> BssTime {
    let link = link(id);
    BssTime {
        id,
        incarnation: link.incarnation,
        stamp: Stamp {
            clock: link.clock,
            ticks,
        },
    }
}
fn authority() -> Authority {
    let mut links = [None; 15];
    for id in [0, 1, 8] {
        links[usize::from(id)] = Some(link(id));
    }
    Authority::new(nz(1), links).unwrap()
}
fn element(direction: Direction, mask: u16, switch: Option<u16>, duration: Option<u32>) -> Element {
    Element::new(
        direction,
        Mapping::Explicit([NonZeroU16::new(mask); TIDS]),
        Width::Two,
        switch,
        duration,
    )
    .unwrap()
}
fn sparse(direction: Direction, tid: usize, mask: u16) -> Element {
    let mut maps = [None; TIDS];
    maps[tid] = NonZeroU16::new(mask);
    Element::new(direction, Mapping::Explicit(maps), Width::Two, None, None).unwrap()
}

#[test]
fn roundtrip_all_presence_width_direction_and_optional_fields() {
    for direction in [Direction::Downlink, Direction::Uplink, Direction::Both] {
        for width in [Width::One, Width::Two] {
            for presence in 0..=u8::MAX {
                let maps = core::array::from_fn(|tid| {
                    if presence & (1 << tid) == 0 {
                        None
                    } else {
                        NonZeroU16::new(if width == Width::One {
                            1 << tid
                        } else {
                            (1 << tid) | 0x4000
                        })
                    }
                });
                for switch in [None, Some(0), Some(65535)] {
                    for duration in [None, Some(0), Some(0xff_ffff)] {
                        let element = Element::new(
                            direction,
                            Mapping::Explicit(maps),
                            width,
                            switch,
                            duration,
                        )
                        .unwrap();
                        let mut bytes = [0xa5; MAX_LEN];
                        let len = element.encode(&mut bytes).unwrap();
                        assert_eq!(Element::decode(&bytes[..len]), Ok(element));
                        for end in 0..len {
                            assert!(Element::decode(&bytes[..end]).is_err());
                        }
                        let mut short = [0xa5; MAX_LEN];
                        assert_eq!(element.encode(&mut short[..len - 1]), Err(WireError::Space));
                        assert_eq!(short, [0xa5; MAX_LEN]);
                        assert!(bytes[len..].iter().all(|&b| b == 0xa5));
                    }
                }
            }
        }
    }
}

#[test]
fn default_has_no_presence_and_bad_fields_do_not_alias() {
    for direction in [Direction::Downlink, Direction::Uplink, Direction::Both] {
        for width in [Width::One, Width::Two] {
            for switch in [None, Some(0), Some(65535)] {
                for duration in [None, Some(0x12_3456)] {
                    let element =
                        Element::new(direction, Mapping::Default, width, switch, duration).unwrap();
                    let mut bytes = [0; MAX_LEN];
                    let len = element.encode(&mut bytes).unwrap();
                    assert_eq!(
                        len,
                        1 + 2 * usize::from(switch.is_some()) + 3 * usize::from(duration.is_some())
                    );
                    assert_eq!(Element::decode(&bytes[..len]), Ok(element));
                }
            }
        }
    }
    assert_eq!(
        Element::decode(&[0x06]),
        Element::new(Direction::Both, Mapping::Default, Width::Two, None, None)
    );
    assert_eq!(Element::decode(&[0x06, 0]), Err(WireError::Trailing));
    assert_eq!(Element::decode(&[3]), Err(WireError::Control));
    assert_eq!(Element::decode(&[0x42]), Err(WireError::Control));
    assert_eq!(Element::decode(&[2, 1, 0, 0]), Err(WireError::Links));
    assert_eq!(Element::decode(&[2, 1, 0, 0x80]), Err(WireError::Links));
    assert_eq!(
        Element::new(
            Direction::Both,
            Mapping::Default,
            Width::Two,
            None,
            Some(1 << 24)
        ),
        Err(WireError::Duration)
    );
}

#[test]
fn timed_switch_wrap_expiry_and_stale_permits() {
    let mut owner = authority();
    let beacon = time(0, 65535 * 1024 + 500);
    let at = 65536 * 1024;
    let old = owner
        .permit(1, link(1).incarnation, Direction::Uplink, 0, &[])
        .unwrap();
    let revision = owner
        .advertise(beacon, &[element(Direction::Both, 1, Some(0), Some(3))])
        .unwrap();
    assert_eq!(owner.deadlines()[0].unwrap().at, time(0, at));
    assert_eq!(owner.validate(old, &[beacon]), Err(Error::Stale));
    assert_eq!(owner.allowed(Direction::Uplink, 0, &[]), Err(Error::Time));
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[time(1, at - 1)]),
        Err(Error::Time)
    );
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[time(0, at - 1)]),
        Ok(0x103)
    );
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[time(0, at)]),
        Err(Error::Due)
    );
    let next = owner.advance(revision, &[time(0, at)]).unwrap();
    assert_eq!(owner.allowed(Direction::Uplink, 0, &[time(0, at)]), Ok(1));
    assert_eq!(owner.advance(revision, &[time(0, at)]), Err(Error::Stale));
    assert_eq!(owner.deadlines()[1].unwrap().at, time(0, at + 3 * 1024));
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[time(0, at + 3 * 1024)]),
        Err(Error::Due)
    );
    owner.advance(next, &[time(0, at + 3 * 1024)]).unwrap();
    assert_eq!(owner.allowed(Direction::Uplink, 0, &[]), Ok(0x103));
}

#[test]
fn supersede_cancel_and_current_future_coexist() {
    let mut owner = authority();
    let first = owner
        .advertise(
            time(0, 1024),
            &[
                element(Direction::Both, 3, None, None),
                element(Direction::Both, 0x100, Some(6), None),
            ],
        )
        .unwrap();
    assert_eq!(
        owner.allowed(Direction::Downlink, 7, &[time(0, 2048)]),
        Ok(3)
    );
    let second = owner
        .advertise(time(0, 2048), &[element(Direction::Both, 3, None, None)])
        .unwrap();
    assert_ne!(first, second);
    assert_eq!(owner.advance(first, &[time(0, 6144)]), Err(Error::Stale));
    assert_eq!(owner.allowed(Direction::Downlink, 7, &[]), Ok(3));
    assert_eq!(owner.advertise(time(0, 1024), &[]), Err(Error::Time));
    owner.advertise(time(0, 3072), &[]).unwrap();
    assert_eq!(owner.allowed(Direction::Downlink, 7, &[]), Ok(0x103));
    assert_eq!(switch_time(time(0, 10 * 1024), 9), Err(Error::Time));
    assert_eq!(
        switch_time(time(0, u64::MAX - 511), 0).unwrap().stamp.ticks,
        0
    );
}

#[test]
fn negotiated_sparse_directions_and_uncertain_outcomes() {
    let mut owner = authority();
    let pending = owner
        .negotiate(
            1,
            &[
                sparse(Direction::Downlink, 7, 1),
                sparse(Direction::Uplink, 7, 2),
            ],
        )
        .unwrap();
    assert_eq!(owner.allowed(Direction::Downlink, 7, &[]), Ok(1));
    assert_eq!(owner.allowed(Direction::Uplink, 7, &[]), Ok(2));
    assert_eq!(owner.allowed(Direction::Both, 7, &[]), Ok(0));
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(0x103));
    owner.finish(pending, Outcome::Unknown).unwrap();
    assert_eq!(
        owner.negotiate(2, &[sparse(Direction::Both, 0, 1)]),
        Err(Error::Busy)
    );
    owner.finish(pending, Outcome::Accepted).unwrap();
    let other = owner
        .negotiate(1, &[sparse(Direction::Uplink, 7, 1)])
        .unwrap();
    assert_eq!(owner.allowed(Direction::Uplink, 7, &[]), Ok(0));
    assert_eq!(owner.finish(pending, Outcome::Accepted), Err(Error::Stale));
    owner.finish(other, Outcome::Rejected).unwrap();
    assert_eq!(owner.allowed(Direction::Uplink, 7, &[]), Ok(2));
    owner.teardown(owner.revision()).unwrap();
    assert_eq!(owner.allowed(Direction::Uplink, 7, &[]), Ok(0x103));
}

#[test]
fn coverage_identity_and_disabled_links_are_transactional() {
    let mut owner = authority();
    let revision = owner.revision();
    assert_eq!(
        owner.advertise(time(0, 0), &[element(Direction::Both, 4, None, None)]),
        Err(Error::Coverage)
    );
    assert_eq!(
        owner.negotiate(1, &[sparse(Direction::Both, 1, 4)]),
        Err(Error::Coverage)
    );
    assert_eq!(owner.revision(), revision);
    owner
        .advertise(time(0, 1), &[element(Direction::Both, 1, None, None)])
        .unwrap();
    let permit = owner
        .permit(0, link(0).incarnation, Direction::Downlink, 0, &[])
        .unwrap();
    assert_eq!(owner.set_disabled(0, nz(1), true), Err(Error::Identity));
    owner.set_disabled(0, link(0).incarnation, true).unwrap();
    assert_eq!(owner.validate(permit, &[]), Err(Error::Stale));
    assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(0));
    assert_eq!(
        owner.permit(1, link(1).incarnation, Direction::Downlink, 0, &[]),
        Err(Error::Denied)
    );
    owner.set_disabled(0, link(0).incarnation, false).unwrap();
    assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(1));
}
