// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use wireless_mac80211::{
    telemetry::{Clock, Stamp},
    tid_link::{
        Authority, BssTime, Direction, Element, Error, Link, MAX_LEN, Mapping, Outcome, TIDS,
        TimeWindow, Width, WireError, switch_time,
    },
};

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
const fn nz(value: u64) -> Result<NonZeroU64, &'static str> {
    match NonZeroU64::new(value) {
        Some(value) => Ok(value),
        None => Err("zero identity"),
    }
}
fn link(id: u8) -> Result<Link, String> {
    Ok(Link {
        incarnation: nz(100 + u64::from(id))?,
        clock: Clock {
            domain: nz(200 + u64::from(id))?,
            hz: nz(1_000_000)?,
        },
    })
}
fn time(id: u8, ticks: u64) -> Result<BssTime, String> {
    let link = link(id)?;
    Ok(BssTime {
        id,
        incarnation: link.incarnation,
        stamp: Stamp {
            clock: link.clock,
            ticks,
        },
    })
}
fn window(id: u8, ticks: u64) -> Result<TimeWindow, String> {
    Ok(TimeWindow::exact(time(id, ticks)?))
}
fn authority() -> Result<Authority, String> {
    let mut links = [None; 15];
    for id in [0, 1, 8] {
        links[usize::from(id)] = Some(link(id)?);
    }
    check(Authority::new(nz(1)?, &links))
}
fn element(
    direction: Direction,
    mask: u16,
    switch: Option<u16>,
    duration: Option<u32>,
) -> Result<Element, String> {
    check(Element::new(
        direction,
        Mapping::Explicit([NonZeroU16::new(mask); TIDS]),
        Width::Two,
        switch,
        duration,
    ))
}
fn sparse(direction: Direction, tid: usize, mask: u16) -> Result<Element, String> {
    let mut maps = [None; TIDS];
    maps[tid] = NonZeroU16::new(mask);
    check(Element::new(
        direction,
        Mapping::Explicit(maps),
        Width::Two,
        None,
        None,
    ))
}

// Wire fixture built from the requested fields, not from Element's
// constructor or encoder. Control bits and field sizes are protocol values.
fn wire_header(
    direction: Direction,
    width: Width,
    presence: Option<u8>,
    switch: Option<u16>,
    duration: Option<u32>,
) -> Vec<u8> {
    let dir = match direction {
        Direction::Downlink => 0,
        Direction::Uplink => 1,
        Direction::Both => 2,
    };
    let mut bytes = vec![
        dir | if presence.is_none() { 4 } else { 0 }
            | if switch.is_some() { 8 } else { 0 }
            | if duration.is_some() { 16 } else { 0 }
            | if width == Width::One { 32 } else { 0 },
    ];
    bytes.extend(presence);
    if let Some(value) = switch {
        bytes.extend(value.to_le_bytes());
    }
    if let Some(value) = duration {
        bytes.extend(&value.to_le_bytes()[..3]);
    }
    bytes
}
fn assert_fields(
    bytes: &[u8],
    direction: Direction,
    width: Width,
    mapping: Mapping,
    switch: Option<u16>,
    duration: Option<u32>,
) -> Result<(), String> {
    let decoded = check(Element::decode(bytes))?;
    assert_eq!(decoded.direction(), direction);
    assert_eq!(decoded.width(), width);
    assert_eq!(decoded.mapping(), mapping);
    assert_eq!(decoded.switch(), switch);
    assert_eq!(decoded.duration(), duration);
    Ok(())
}

#[test]
fn all_presence_width_direction_and_optional_fields_match_wire() -> Result<(), String> {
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
                for switch in [None, Some(0), Some(0x1234), Some(65535)] {
                    for duration in [None, Some(0), Some(0x12_3456), Some(0xff_ffff)] {
                        let element = check(Element::new(
                            direction,
                            Mapping::Explicit(maps),
                            width,
                            switch,
                            duration,
                        ))?;
                        let mut bytes = [0xa5; MAX_LEN];
                        let len = check(element.encode(&mut bytes))?;
                        let mut expected =
                            wire_header(direction, width, Some(presence), switch, duration);
                        for (tid, mask) in (0..8).zip(maps) {
                            if presence & (1 << tid) != 0 {
                                let map = mask.ok_or("fixture")?.get().to_le_bytes();
                                expected.push(map[0]);
                                if width == Width::Two {
                                    expected.push(map[1]);
                                }
                            }
                        }
                        assert_eq!(&bytes[..len], expected);
                        assert_fields(
                            &expected,
                            direction,
                            width,
                            Mapping::Explicit(maps),
                            switch,
                            duration,
                        )?;
                        for end in 0..len {
                            assert!(Element::decode(&expected[..end]).is_err());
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
    Ok(())
}

#[test]
fn default_has_no_presence_and_bad_fields_do_not_alias() -> Result<(), String> {
    for direction in [Direction::Downlink, Direction::Uplink, Direction::Both] {
        for width in [Width::One, Width::Two] {
            for switch in [None, Some(0), Some(0x1234), Some(65535)] {
                for duration in [None, Some(0x12_3456)] {
                    let element = check(Element::new(
                        direction,
                        Mapping::Default,
                        width,
                        switch,
                        duration,
                    ))?;
                    let mut bytes = [0; MAX_LEN];
                    let len = check(element.encode(&mut bytes))?;
                    assert_eq!(
                        len,
                        1 + 2 * usize::from(switch.is_some()) + 3 * usize::from(duration.is_some())
                    );
                    let expected = wire_header(direction, width, None, switch, duration);
                    assert_eq!(&bytes[..len], expected);
                    assert_fields(
                        &expected,
                        direction,
                        width,
                        Mapping::Default,
                        switch,
                        duration,
                    )?;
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
    Ok(())
}

#[test]
fn timed_switch_wrap_expiry_and_stale_permits() -> Result<(), String> {
    let mut owner = authority()?;
    let beacon = time(0, 65535 * 1024 + 500)?;
    let at = 65536 * 1024;
    let old = check(owner.permit(1, link(1)?.incarnation, Direction::Uplink, 0, &[]))?;
    let revision =
        check(owner.advertise(beacon, &[element(Direction::Both, 1, Some(0), Some(3))?]))?;
    assert_eq!(
        owner.deadlines()[0].ok_or("switch deadline")?.at,
        time(0, at)?
    );
    assert_eq!(
        owner.validate(old, &[TimeWindow::exact(beacon)]),
        Err(Error::Stale)
    );
    assert_eq!(owner.allowed(Direction::Uplink, 0, &[]), Err(Error::Time));
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[window(1, at - 1)?]),
        Err(Error::Time)
    );
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[window(0, at - 1)?]),
        Ok(0x103)
    );
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[window(0, at)?]),
        Err(Error::Due)
    );
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[window(0, at - 1)?]),
        Err(Error::Time)
    );
    let next = check(owner.advance(revision, &[window(0, at)?]))?;
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[window(0, at)?]),
        Ok(1)
    );
    assert_eq!(
        owner.advance(revision, &[window(0, at)?]),
        Err(Error::Stale)
    );
    assert_eq!(
        owner.deadlines()[1].ok_or("expiry deadline")?.at,
        time(0, at + 3 * 1024)?
    );
    assert_eq!(
        owner.allowed(Direction::Uplink, 0, &[window(0, at + 3 * 1024)?]),
        Err(Error::Due)
    );
    check(owner.advance(next, &[window(0, at + 3 * 1024)?]))?;
    assert_eq!(owner.allowed(Direction::Uplink, 0, &[]), Ok(0x103));
    Ok(())
}

#[test]
fn supersede_cancel_and_current_future_coexist() -> Result<(), String> {
    let mut owner = authority()?;
    let first = check(owner.advertise(
        time(0, 1024)?,
        &[
            element(Direction::Both, 3, None, None)?,
            element(Direction::Both, 0x100, Some(6), None)?,
        ],
    ))?;
    assert_eq!(
        owner.allowed(Direction::Downlink, 7, &[window(0, 2048)?]),
        Ok(3)
    );
    let second =
        check(owner.advertise(time(0, 2048)?, &[element(Direction::Both, 3, None, None)?]))?;
    assert_ne!(first, second);
    assert_eq!(owner.advance(first, &[window(0, 6144)?]), Err(Error::Stale));
    assert_eq!(owner.allowed(Direction::Downlink, 7, &[]), Ok(3));
    assert_eq!(owner.advertise(time(0, 1024)?, &[]), Err(Error::Time));
    check(owner.advertise(time(0, 3072)?, &[]))?;
    assert_eq!(owner.allowed(Direction::Downlink, 7, &[]), Ok(0x103));
    assert_eq!(switch_time(time(0, 10 * 1024)?, 9), Err(Error::Time));
    assert_eq!(
        check(switch_time(time(0, u64::MAX - 511)?, 0))?.stamp.ticks,
        0
    );
    Ok(())
}

#[test]
fn negotiated_sparse_directions_and_uncertain_outcomes() -> Result<(), String> {
    let mut owner = authority()?;
    let pending = check(owner.negotiate(
        1,
        &[
            sparse(Direction::Downlink, 7, 1)?,
            sparse(Direction::Uplink, 7, 2)?,
        ],
    ))?;
    assert_eq!(owner.allowed(Direction::Downlink, 7, &[]), Ok(1));
    assert_eq!(owner.allowed(Direction::Uplink, 7, &[]), Ok(2));
    assert_eq!(owner.allowed(Direction::Both, 7, &[]), Ok(0));
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(0x103));
    check(owner.finish(pending, Outcome::Unknown))?;
    assert_eq!(
        owner.negotiate(2, &[sparse(Direction::Both, 0, 1)?]),
        Err(Error::Busy)
    );
    check(owner.finish(pending, Outcome::Accepted))?;
    let other = check(owner.negotiate(1, &[sparse(Direction::Uplink, 7, 1)?]))?;
    assert_eq!(owner.allowed(Direction::Uplink, 7, &[]), Ok(0));
    assert_eq!(owner.finish(pending, Outcome::Accepted), Err(Error::Stale));
    check(owner.finish(other, Outcome::Rejected))?;
    assert_eq!(owner.allowed(Direction::Uplink, 7, &[]), Ok(2));
    check(owner.teardown(owner.revision()))?;
    assert_eq!(owner.allowed(Direction::Uplink, 7, &[]), Ok(0x103));
    Ok(())
}

#[test]
fn coverage_identity_and_disabled_links_are_transactional() -> Result<(), String> {
    let mut owner = authority()?;
    let revision = owner.revision();
    assert_eq!(
        owner.advertise(time(0, 0)?, &[element(Direction::Both, 4, None, None)?]),
        Err(Error::Coverage)
    );
    assert_eq!(
        owner.negotiate(1, &[sparse(Direction::Both, 1, 4)?]),
        Err(Error::Coverage)
    );
    assert_eq!(owner.revision(), revision);
    check(owner.advertise(time(0, 1)?, &[element(Direction::Both, 1, None, None)?]))?;
    let permit = check(owner.permit(0, link(0)?.incarnation, Direction::Downlink, 0, &[]))?;
    assert_eq!(owner.set_disabled(0, nz(1)?, true), Err(Error::Identity));
    check(owner.set_disabled(0, link(0)?.incarnation, true))?;
    assert_eq!(owner.validate(permit, &[]), Err(Error::Stale));
    assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(0));
    assert_eq!(
        owner.permit(1, link(1)?.incarnation, Direction::Downlink, 0, &[]),
        Err(Error::Denied)
    );
    check(owner.set_disabled(0, link(0)?.incarnation, false))?;
    assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(1));
    Ok(())
}

#[test]
fn uncertainty_holds_old_and_new_permissions_until_switch_confirmed() -> Result<(), String> {
    let mut owner = authority()?;
    let at = 10 * 1024;
    let revision =
        check(owner.advertise(time(0, 0)?, &[element(Direction::Both, 1, Some(10), None)?]))?;
    let before = check(TimeWindow::new(time(0, at - 5)?, time(0, at - 1)?))?;
    let permit = check(owner.permit(1, link(1)?.incarnation, Direction::Uplink, 2, &[before]))?;
    let crossing = check(TimeWindow::new(time(0, at - 2)?, time(0, at + 2)?))?;
    assert_eq!(owner.validate(permit, &[crossing]), Err(Error::Due));
    assert_eq!(owner.advance(revision, &[crossing]), Ok(revision));
    assert_eq!(
        owner.allowed(Direction::Uplink, 2, &[crossing]),
        Err(Error::Due)
    );
    let after = check(TimeWindow::new(time(0, at)?, time(0, at + 5)?))?;
    let advanced = check(owner.advance(revision, &[after]))?;
    assert_ne!(advanced, revision);
    assert_eq!(owner.allowed(Direction::Uplink, 2, &[after]), Ok(1));
    assert_eq!(
        owner.allowed(Direction::Uplink, 2, &[before]),
        Err(Error::Time)
    );
    assert_eq!(
        TimeWindow::new(time(0, at)?, time(1, at + 5)?),
        Err(Error::Time)
    );
    assert_eq!(
        TimeWindow::new(time(0, at)?, time(0, at - 1)?),
        Err(Error::Time)
    );
    Ok(())
}

#[test]
fn complete_information_element_uses_shared_parser() -> Result<(), String> {
    use wireless_ieee80211::element::Elements;
    let mapping = sparse(Direction::Uplink, 7, 0x100)?;
    let mut buffer = [0xa5; MAX_LEN + 3];
    let length = check(mapping.encode_ie(&mut buffer))?;
    let fixture = [255, 5, 109, 1, 0x80, 0, 1];
    assert_eq!(&buffer[..length], fixture);
    let mut elements = Elements::new(&fixture);
    assert_eq!(
        Element::from_ie(check(elements.next().ok_or("missing IE")?)?),
        Ok(mapping)
    );
    assert!(elements.next().is_none());
    assert!(buffer[length..].iter().all(|byte| *byte == 0xa5));
    let mut short = [0xa5; MAX_LEN + 3];
    for capacity in 0..length {
        assert_eq!(
            mapping.encode_ie(&mut short[..capacity]),
            Err(WireError::Space)
        );
        assert_eq!(short, [0xa5; MAX_LEN + 3]);
    }
    buffer[2] = 110;
    assert_eq!(
        Element::from_ie(check(
            Elements::new(&buffer[..length])
                .next()
                .ok_or("missing IE")?
        )?),
        Err(WireError::Identifier)
    );
    Ok(())
}

#[test]
fn distinct_clock_domains_and_exact_preparation_snapshot() -> Result<(), String> {
    let mut owner = authority()?;
    check(owner.advertise(time(0, 0)?, &[element(Direction::Both, 1, None, Some(10))?]))?;
    let revision = check(owner.advertise(
        time(1, 200 * 1024)?,
        &[element(Direction::Both, 2, Some(205), None)?],
    ))?;
    let [Some(future), Some(expiry)] = owner.deadlines() else {
        return Err("missing deadlines".into());
    };
    assert_eq!(future.at, time(1, 205 * 1024)?);
    assert_eq!(expiry.at, time(0, 10 * 1024)?);
    assert_eq!(
        check(owner.planned(future))?.mask(Direction::Both, 0),
        Some(2)
    );
    assert_eq!(
        owner.allowed(Direction::Both, 0, &[window(1, 201 * 1024)?]),
        Err(Error::Time)
    );
    let samples = [window(0, 2 * 1024)?, window(1, 202 * 1024)?];
    assert_eq!(owner.allowed(Direction::Both, 0, &samples), Ok(1));
    assert_eq!(
        owner.allowed(Direction::Both, 0, &[samples[0], samples[0]]),
        Err(Error::Time)
    );
    let advanced = check(owner.advance(revision, &[window(1, 205 * 1024)?]))?;
    assert_ne!(advanced, revision);
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(2));
    assert_eq!(owner.planned(future), Err(Error::Stale));
    Ok(())
}
