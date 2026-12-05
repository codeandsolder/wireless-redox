// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};

use wireless_mac80211::{
    telemetry::{Clock, Stamp},
    tid_link::{
        Authority, BssTime, Direction, Element, Error, Link, Mapping, Outcome, TIDS, TimeWindow,
        Width,
    },
};

type Test<T = ()> = Result<T, String>;

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

fn nz(value: u64) -> Test<NonZeroU64> {
    NonZeroU64::new(value).ok_or_else(|| "zero identity".into())
}

fn link(incarnation: u64) -> Test<Link> {
    Ok(Link {
        incarnation: nz(incarnation)?,
        clock: Clock {
            domain: nz(1000 + incarnation)?,
            hz: nz(1_000_000)?,
        },
    })
}

const fn time(id: u8, link: Link, ticks: u64) -> BssTime {
    BssTime {
        id,
        incarnation: link.incarnation,
        stamp: Stamp {
            clock: link.clock,
            ticks,
        },
    }
}

const fn window(id: u8, link: Link, ticks: u64) -> TimeWindow {
    TimeWindow::exact(time(id, link, ticks))
}

fn setup() -> Test<[Option<Link>; 15]> {
    let mut links = [None; 15];
    links[0] = Some(link(1)?);
    links[1] = Some(link(2)?);
    links[2] = Some(link(3)?);
    Ok(links)
}

fn sparse(direction: Direction, tid: usize, mask: u16) -> Test<Element> {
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

fn timed(mask: u16, switch: Option<u16>, duration: Option<u32>) -> Test<Element> {
    check(Element::new(
        Direction::Both,
        Mapping::Explicit([NonZeroU16::new(mask); TIDS]),
        Width::Two,
        switch,
        duration,
    ))
}

#[test]
fn explicit_full_setup_is_not_default_and_reused_id_never_inherits() -> Test {
    let mut links = setup()?;
    let mut owner = check(Authority::new(nz(1)?, &links))?;
    let original = link(1)?;
    check(owner.advertise(time(0, original, 0), &[sparse(Direction::Downlink, 0, 7)?]))?;
    let permit = check(owner.permit(2, link(3)?.incarnation, Direction::Downlink, 0, &[]))?;
    let prior = owner.revision();
    links[3] = Some(link(4)?);
    let next = check(owner.topology(prior, &links, 15))?;
    assert_ne!(prior, next);
    assert_eq!(owner.validate(permit, &[]), Err(Error::Stale));
    // New setup is still dormant until separately qualified.
    assert_eq!(owner.allowed(Direction::Downlink, 1, &[]), Ok(7));
    check(owner.set_disabled(3, link(4)?.incarnation, false))?;
    assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(7));
    assert_eq!(owner.allowed(Direction::Downlink, 1, &[]), Ok(15));
    assert_eq!(owner.allowed(Direction::Uplink, 0, &[]), Ok(15));
    links[2] = Some(link(5)?);
    check(owner.topology(owner.revision(), &links, 15))?;
    check(owner.set_disabled(2, link(5)?.incarnation, false))?;
    assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(3));
    assert_eq!(owner.allowed(Direction::Downlink, 1, &[]), Ok(15));
    assert_eq!(
        owner.set_disabled(2, link(3)?.incarnation, false),
        Err(Error::Identity)
    );
    check(owner.advertise(time(0, original, 1), &[sparse(Direction::Downlink, 0, 7)?]))?;
    assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(7));
    Ok(())
}

#[test]
fn close_before_peer_response_is_independent_of_dormancy() -> Test {
    let mut links = setup()?;
    let mut owner = check(Authority::new(nz(1)?, &links))?;
    check(owner.advertise(time(0, link(1)?, 0), &[sparse(Direction::Both, 0, 1)?]))?;
    let prior = owner.revision();
    let closed = check(owner.topology(prior, &links, 6))?;
    assert_eq!(owner.topology(prior, &links, 7), Err(Error::Stale));
    check(owner.set_disabled(0, link(1)?.incarnation, false))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(0));
    assert_eq!(owner.allowed(Direction::Both, 1, &[]), Ok(6));
    assert_eq!(owner.topology(closed, &links, 6), Ok(closed));
    links[0] = None;
    // Loss of coverage is a real topology outcome, not a transaction error.
    check(owner.topology(closed, &links, 6))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(0));
    assert_eq!(owner.allowed(Direction::Both, 1, &[]), Ok(6));
    // Peer accepted new setup but installation isn't live yet.
    links[0] = Some(link(9)?);
    check(owner.topology(owner.revision(), &links, 6))?;
    check(owner.set_disabled(0, link(9)?.incarnation, false))?;
    assert_eq!(owner.allowed(Direction::Both, 1, &[]), Ok(6));
    check(owner.topology(owner.revision(), &links, 7))?;
    assert_eq!(owner.allowed(Direction::Both, 1, &[]), Ok(7));
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(0));
    Ok(())
}

#[test]
fn pending_and_accepted_negotiation_keep_exact_identity_across_topology() -> Test {
    let mut links = setup()?;
    let mut owner = check(Authority::new(nz(1)?, &links))?;
    let first = check(owner.negotiate(1, &[sparse(Direction::Downlink, 4, 3)?]))?;
    check(owner.finish(first, Outcome::Accepted))?;
    let second = check(owner.negotiate(2, &[sparse(Direction::Uplink, 6, 2)?]))?;
    check(owner.finish(second, Outcome::Unknown))?;
    links[1] = Some(link(9)?);
    links[3] = Some(link(4)?);
    check(owner.topology(owner.revision(), &links, 15))?;
    check(owner.set_disabled(1, link(9)?.incarnation, false))?;
    check(owner.set_disabled(3, link(4)?.incarnation, false))?;
    assert_eq!(
        check(owner.proposed(second))?.mask(Direction::Uplink, 6),
        Some(0)
    );
    assert_eq!(owner.allowed(Direction::Downlink, 4, &[]), Ok(1));
    assert_eq!(owner.allowed(Direction::Uplink, 6, &[]), Ok(0));
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(15));
    assert_eq!(owner.finish(first, Outcome::Rejected), Err(Error::Stale));
    check(owner.finish(second, Outcome::Rejected))?;
    assert_eq!(owner.allowed(Direction::Uplink, 6, &[]), Ok(15));
    assert_eq!(owner.allowed(Direction::Downlink, 4, &[]), Ok(1));
    // Negotiation can also accept after a topology-only rebase.
    let third = check(owner.negotiate(2, &[sparse(Direction::Uplink, 6, 8)?]))?;
    links[3] = None;
    check(owner.topology(owner.revision(), &links, 7))?;
    check(owner.finish(third, Outcome::Accepted))?;
    assert_eq!(owner.allowed(Direction::Uplink, 6, &[]), Ok(0));
    check(owner.teardown(owner.revision()))?;
    assert_eq!(owner.allowed(Direction::Both, 6, &[]), Ok(7));
    Ok(())
}

#[test]
fn retired_tsf_keeps_common_permissions_and_recovers_exact_deadline() -> Test {
    let mut links = setup()?;
    let mut owner = check(Authority::new(nz(1)?, &links))?;
    let old = link(1)?;
    check(owner.advertise(
        time(0, old, 1024),
        &[timed(7, None, None)?, timed(6, Some(10), Some(3))?],
    ))?;
    let prior = owner.revision();
    let old_deadline = owner.deadlines()[0].ok_or("missing switch")?;
    check(owner.allowed(Direction::Both, 0, &[window(0, old, 4096)]))?;
    links[0] = Some(link(9)?);
    let next = check(owner.topology(prior, &links, 7))?;
    check(owner.set_disabled(0, link(9)?.incarnation, false))?;
    assert_eq!(owner.planned(old_deadline), Err(Error::Stale));
    assert_eq!(owner.advance(next, &[]), Err(Error::Stale)); // dormancy changed revision
    let current = owner.revision();
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(6));
    assert_eq!(
        owner.allowed(Direction::Both, 0, &[window(0, link(9)?, 20_000)]),
        Ok(6)
    );
    assert_eq!(
        owner.allowed(Direction::Both, 0, &[window(0, old, 2048)]),
        Err(Error::Time)
    );
    let samples = [window(0, old, 10 * 1024), window(0, link(9)?, 20_001)];
    assert_eq!(owner.allowed(Direction::Both, 0, &samples), Err(Error::Due));
    let switched = check(owner.advance(current, &samples))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(6));
    assert_eq!(
        owner.deadlines()[1].ok_or("missing expiry")?.at,
        time(0, old, 13 * 1024)
    );
    check(owner.advance(switched, &[window(0, old, 13 * 1024)]))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(7));
    assert_eq!(
        owner.allowed(Direction::Both, 0, &[window(0, old, 14 * 1024)]),
        Err(Error::Time)
    );
    Ok(())
}

#[test]
fn uncertain_switch_must_not_clear_negotiation_on_old_expiry() -> Test {
    let mut links = setup()?;
    let mut owner = check(Authority::new(nz(1)?, &links))?;
    let origin = link(1)?;
    let future_clock = link(2)?;
    check(owner.advertise(time(0, origin, 0), &[timed(7, None, Some(10))?]))?;
    let negotiation = check(owner.negotiate(1, &[sparse(Direction::Both, 0, 4)?]))?;
    check(owner.finish(negotiation, Outcome::Accepted))?;
    check(owner.advertise(time(1, future_clock, 0), &[timed(7, Some(5), Some(30))?]))?;
    links[1] = None;
    let revision = check(owner.topology(owner.revision(), &links, 5))?;
    let expired = [window(0, origin, 15 * 1024)];
    assert_eq!(owner.advance(revision, &expired), Ok(revision));
    assert_eq!(owner.allowed(Direction::Both, 0, &expired), Ok(4));
    // Fresh original clock evidence confirms the switch. Because maps
    // are identical, it does not implicitly discard the negotiated map.
    let switched = check(owner.advance(revision, &[window(1, future_clock, 5 * 1024)]))?;
    assert_ne!(switched, revision);
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(4));
    check(owner.advance(switched, &[window(1, future_clock, 35 * 1024)]))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(5));
    Ok(())
}

#[test]
fn invalid_topology_is_transactional_and_empty_setup_holds_every_tid() -> Test {
    let mut links = setup()?;
    let mut owner = check(Authority::new(nz(1)?, &links))?;
    let revision = owner.revision();
    links[3] = links[0];
    assert_eq!(owner.topology(revision, &links, 15), Err(Error::Identity));
    links[3] = None;
    assert_eq!(
        owner.topology(revision, &links, 0x8007),
        Err(Error::Identity)
    );
    assert_eq!(owner.revision(), revision);
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(7));
    check(owner.topology(revision, &[None; 15], 0))?;
    for tid in 0..8 {
        assert_eq!(owner.allowed(Direction::Both, tid, &[]), Ok(0));
    }
    Ok(())
}

mod actual_reconfiguration {
    use super::*;
    use wireless_ieee80211::channel::{Band, Channel};
    use wireless_mac80211::{
        clock_correlation::{CrossTime, Interval},
        link_reconfiguration::{self as reconf, Change, Mld, Support, wire},
        mlme::topology::{Address, Link as NativeLink},
    };

    fn address(id: u8) -> Test<Address> {
        Address::new([2, 0, 0, 0, 0, id]).ok_or_else(|| "address".into())
    }

    fn native(id: u8, lifetime: u64) -> Test<NativeLink> {
        Ok(NativeLink {
            lifetime: nz(lifetime)?,
            local: address(id + 10)?,
            peer: address(id + 30)?,
            channel: Channel {
                band: Band::Ghz5,
                number: 36,
            },
        })
    }

    fn membership() -> Test<reconf::Authority> {
        let mut links = [None; 15];
        for id in 0..3 {
            links[usize::from(id)] = Some(native(id, u64::from(id) + 1)?);
        }
        let mld = Mld {
            device: nz(10)?,
            interface: nz(11)?,
            peer: nz(1)?,
            local: address(1)?,
            remote: address(2)?,
        };
        let clock = Clock {
            domain: nz(300)?,
            hz: nz(1_000_000_000)?,
        };
        check(reconf::Authority::new(
            mld,
            Support {
                add: true,
                delete: true,
                timed: true,
            },
            clock,
            &links,
        ))
    }

    #[test]
    fn actual_partial_response_and_installation_derive_distinct_setup_and_live_masks() -> Test {
        let mut membership = membership()?;
        let links = setup()?;
        let mut owner = check(Authority::new(nz(1)?, &links))?;
        let mut clocks = links.map(|link| link.map(|link| link.clock));
        check(owner.advertise(time(0, link(1)?, 0), &[sparse(Direction::Downlink, 0, 7)?]))?;
        let old = membership.id(1).ok_or("old link")?;
        let transport = membership.id(0).ok_or("transport")?;
        let mut change = Change {
            add: [None; 15],
            remove: [None; 15],
            transport,
            dialog: 17,
        };
        change.remove[1] = Some(old);
        change.add[3] = Some(native(3, 4)?);
        change.add[4] = Some(native(4, 5)?);
        let pending = check(membership.begin(&change, 7))?;
        assert_eq!(membership.setup_mask(), 7);
        assert_eq!(membership.live_mask(), 5);
        check(owner.reconfigure(owner.revision(), &membership, &clocks))?;
        assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(5));
        check(membership.fenced(old))?;
        check(membership.submit(pending.ticket))?;
        let response = check(wire::Response::parse(
            &[37, 12, 17, 3, 1, 0, 0, 3, 0, 0, 4, 19, 0, 2, 0xab, 0xcd],
            24,
            2,
        ))?;
        check(membership.response(pending.ticket, transport, &response))?;
        assert_eq!(membership.setup_mask(), 13);
        assert_eq!(membership.live_mask(), 5);
        let revision = owner.revision();
        assert_eq!(
            owner.reconfigure(revision, &membership, &clocks),
            Err(Error::Identity)
        );
        clocks[1] = None;
        clocks[3] = Some(link(4)?.clock);
        check(owner.reconfigure(revision, &membership, &clocks))?;
        check(owner.set_disabled(3, link(4)?.incarnation, false))?;
        assert_eq!(owner.allowed(Direction::Downlink, 1, &[]), Ok(5));
        check(membership.installed(membership.id(3).ok_or("accepted link")?, true))?;
        check(owner.reconfigure(owner.revision(), &membership, &clocks))?;
        assert_eq!(owner.allowed(Direction::Downlink, 1, &[]), Ok(13));
        assert_eq!(owner.allowed(Direction::Downlink, 0, &[]), Ok(5));
        membership.disconnect();
        assert_eq!(membership.setup_mask(), 0);
        check(owner.reconfigure(owner.revision(), &membership, &[None; 15]))?;
        assert_eq!(owner.allowed(Direction::Both, 1, &[]), Ok(0));
        Ok(())
    }

    #[test]
    fn shared_clock_correlation_bounds_are_not_rounded_to_nominal_instant() -> Test {
        let mut owner = check(Authority::new(nz(1)?, &setup()?))?;
        let original = link(1)?;
        let revision = check(owner.advertise(time(0, original, 0), &[timed(1, Some(10), None)?]))?;
        let boundary = time(0, original, 10 * 1024);
        let bounds = check(Interval::new(-100, 100))?;
        let crossing = CrossTime::new(boundary.stamp, bounds);
        let correlated = check(TimeWindow::correlated(0, original, crossing))?;
        assert_eq!(
            owner.allowed(Direction::Both, 0, &[correlated]),
            Err(Error::Due)
        );
        assert_eq!(owner.advance(revision, &[correlated]), Ok(revision));
        assert_eq!(
            TimeWindow::correlated(0, link(2)?, crossing),
            Err(Error::Time)
        );
        let confirmed = check(TimeWindow::correlated(
            0,
            original,
            CrossTime::point(boundary.stamp),
        ))?;
        check(owner.advance(revision, &[confirmed]))?;
        assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(1));
        Ok(())
    }
}

#[test]
fn closed_clock_retains_timed_restrictions_until_authenticated_cancellation() -> Test {
    let links = setup()?;
    let mut owner = check(Authority::new(nz(1)?, &links))?;
    let original = link(1)?;
    check(owner.advertise(
        time(0, original, 0),
        &[timed(7, None, None)?, timed(2, Some(10), None)?],
    ))?;
    check(owner.topology(owner.revision(), &links, 6))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(2));
    // Clock may still be qualified through correlation even after its
    // producer closes. This does not reopen transmission on the old link.
    assert_eq!(
        owner.allowed(Direction::Both, 0, &[window(0, original, 1024)]),
        Ok(6)
    );
    let old = owner.revision();
    assert_eq!(owner.advance(old, &[]), Ok(old));
    check(owner.advertise(time(2, link(3)?, 10), &[]))?;
    assert_eq!(owner.advance(old, &[]), Err(Error::Stale));
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(6));
    Ok(())
}

#[test]
fn two_retired_clock_domains_keep_independent_deadlines_and_watermarks() -> Test {
    let mut links = setup()?;
    let mut owner = check(Authority::new(nz(1)?, &links))?;
    let first = link(1)?;
    let second = link(2)?;
    check(owner.advertise(time(0, first, 0), &[timed(7, None, Some(5))?]))?;
    check(owner.advertise(time(1, second, 0), &[timed(4, Some(10), Some(5))?]))?;
    links[0] = Some(link(4)?);
    links[1] = Some(link(5)?);
    let revision = check(owner.topology(owner.revision(), &links, 7))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(4));
    let samples = [window(0, first, 5 * 1024), window(1, second, 6 * 1024)];
    let expired = check(owner.advance(revision, &samples))?;
    assert_ne!(expired, revision);
    assert_eq!(owner.deadlines()[1], None);
    assert_eq!(
        owner.allowed(Direction::Both, 0, &[window(0, first, 6 * 1024)]),
        Err(Error::Time)
    );
    assert_eq!(
        owner.allowed(Direction::Both, 0, &[window(1, second, 5 * 1024)]),
        Err(Error::Time)
    );
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(4));
    check(owner.set_disabled(0, link(4)?.incarnation, false))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(4));
    let switched = check(owner.advance(owner.revision(), &[window(1, second, 10 * 1024)]))?;
    check(owner.advance(switched, &[window(1, second, 15 * 1024)]))?;
    assert_eq!(owner.allowed(Direction::Both, 0, &[]), Ok(5));
    Ok(())
}
