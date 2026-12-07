// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::{
    clock_correlation::{
        Class, CrossTime, Domain, Estimator, Limits, Pair, Radio, Sample, Slot, Workspace,
    },
    link_reconfiguration::*,
    mlme::topology::{Address, LINK_COUNT, Link},
    telemetry::{Clock, Stamp},
};

type TestResult<T = ()> = core::result::Result<T, String>;
fn checked<T, E: core::fmt::Debug>(r: core::result::Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}
fn addr(n: u8) -> TestResult<Address> {
    Address::new([2, 0, 0, 0, 0, n]).ok_or_else(|| "address".into())
}
fn mld() -> TestResult<Mld> {
    Ok(Mld {
        device: nz(1),
        interface: nz(2),
        peer: nz(3),
        local: addr(1)?,
        remote: addr(2)?,
    })
}
fn link(n: u8, epoch: u64) -> TestResult<Link> {
    Ok(Link {
        lifetime: nz(epoch),
        local: addr(n + 10)?,
        peer: addr(n + 30)?,
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
    })
}
const CLOCK: Clock = Clock {
    domain: nz(40),
    hz: nz(1_000_000_000),
};
const TSF: Clock = Clock {
    domain: nz(41),
    hz: nz(1_000_000),
};
const SUPPORT: Support = Support {
    add: true,
    delete: true,
    timed: true,
};
const fn stamp(clock: Clock, ticks: u64) -> Stamp {
    Stamp { clock, ticks }
}
const fn now(ticks: u64) -> CrossTime {
    CrossTime::point(stamp(CLOCK, ticks))
}

fn authority() -> TestResult<Authority> {
    let mut links = [None; LINK_COUNT];
    links[0] = Some(link(0, 100)?);
    links[1] = Some(link(1, 101)?);
    links[2] = Some(link(2, 102)?);
    checked(Authority::new(mld()?, SUPPORT, CLOCK, &links))
}
fn id(a: &Authority, n: u8) -> TestResult<Id> {
    a.id(n).ok_or_else(|| "id".into())
}
fn change(a: &Authority) -> TestResult<Change> {
    let mut change = Change {
        add: [None; LINK_COUNT],
        remove: [None; LINK_COUNT],
        transport: id(a, 0)?,
        dialog: 17,
    };
    change.add[3] = Some(link(3, 103)?);
    change.remove[1] = Some(id(a, 1)?);
    Ok(change)
}
fn state(a: &Authority, id: Id) -> TestResult<LinkState> {
    Ok(a.view(id).ok_or("state")?.1)
}

#[test]
fn mixed_transaction_preserves_survivors_and_exact_retirement_receipts() -> TestResult {
    let mut a = authority()?;
    let request = change(&a)?;
    let removed = id(&a, 1)?;
    let pending = checked(a.begin(&request, 7))?;
    let added = id(&a, 3)?;
    assert_eq!(a.live_mask(), 5);
    assert_eq!(state(&a, added)?, LinkState::Reserved);
    assert_eq!(a.submit(pending.ticket), Err(Error::State));
    checked(a.fenced(removed))?;
    checked(a.hardware_absent(removed))?;
    assert_eq!(a.retire(removed), Err(Error::State));
    checked(a.submit(pending.ticket))?;
    let body = [37, 12, 17, 2, 1, 0, 0, 3, 0, 0, 2, 0xab, 0xcd];
    let response = checked(wire::Response::parse(&body, 8, 2))?;
    assert_eq!(response.group_keys, Some(&[0xab, 0xcd][..]));
    assert_eq!(
        a.response(pending.ticket, removed, &response),
        Err(Error::Stale)
    );
    checked(a.response(pending.ticket, request.transport, &response))?;
    assert_eq!(a.live_mask(), 5);
    assert_eq!(state(&a, added)?, LinkState::Installing);
    assert_eq!(checked(a.retire(removed))?.lifetime, nz(101));
    checked(a.installed(added, true))?;
    assert_eq!(a.live_mask(), 13);
    assert_eq!(
        a.response(pending.ticket, request.transport, &response),
        Err(Error::Stale)
    );
    let mut next = Change {
        add: [None; LINK_COUNT],
        remove: [None; LINK_COUNT],
        transport: request.transport,
        dialog: 17,
    };
    next.add[1] = Some(link(1, 201)?);
    let next = checked(a.begin(&next, 13))?;
    assert_ne!(next.ticket, pending.ticket);
    assert_eq!(a.fenced(removed), Err(Error::Stale));
    assert_ne!(id(&a, 1)?, removed);
    checked(a.cancel(next.ticket))?;
    let canceled = id(&a, 1)?;
    checked(a.fenced(canceled))?;
    assert_eq!(a.retire(canceled), Err(Error::State));
    checked(a.hardware_absent(canceled))?;
    checked(a.retire(canceled))?;
    assert_eq!(a.live_mask(), 13);
    Ok(())
}

#[test]
fn rejection_of_removal_or_failed_install_disconnects_without_fake_absence() -> TestResult {
    let mut a = authority()?;
    let req = change(&a)?;
    let pending = checked(a.begin(&req, 7))?;
    checked(a.fenced(id(&a, 1)?))?;
    checked(a.submit(pending.ticket))?;
    let response = checked(wire::Response::parse(
        &[37, 12, 17, 2, 1, 37, 0, 3, 0, 0, 0],
        8,
        2,
    ))?;
    checked(a.response(pending.ticket, req.transport, &response))?;
    assert!(a.closed());
    assert_eq!(a.live_mask(), 0);
    for n in 0..4 {
        let original = id(&a, n)?;
        assert_eq!(a.retire(original), Err(Error::State));
        checked(a.fenced(original))?;
        assert_eq!(a.retire(original), Err(Error::State));
        checked(a.hardware_absent(original))?;
        checked(a.retire(original))?;
    }
    assert!(a.drained());
    let mut a = authority()?;
    let mut req = change(&a)?;
    req.remove[1] = None;
    req.add[4] = Some(link(4, 104)?);
    let pending = checked(a.begin(&req, 7))?;
    checked(a.submit(pending.ticket))?;
    let response = checked(wire::Response::parse(
        &[37, 12, 17, 2, 3, 0, 0, 4, 19, 0, 0],
        24,
        0,
    ))?;
    checked(a.response(pending.ticket, req.transport, &response))?;
    assert_eq!(
        state(&a, id(&a, 4)?)?,
        LinkState::Retiring {
            fenced: false,
            absent: false
        }
    );
    assert_eq!(a.live_mask(), 7);
    checked(a.installed(id(&a, 3)?, false))?;
    assert!(a.closed());
    Ok(())
}

fn removal(a: &Authority, n: u8, t: u64) -> TestResult<Removal> {
    Ok(Removal {
        id: id(a, n)?,
        deadline: checked(Deadline::new(now(t)))?,
    })
}

#[test]
fn independent_removal_deadlines_cancel_without_reopening_due_links() -> TestResult {
    let mut a = authority()?;
    let mut plan = [None; LINK_COUNT];
    plan[1] = Some(removal(&a, 1, 20)?);
    plan[2] = Some(removal(&a, 2, 40)?);
    let owner = a.mld();
    assert_eq!(a.announce(owner, nz(1), &plan, now(10), 7), Ok(0));
    assert_eq!(a.next_deadline(), Some(checked(Deadline::new(now(20)))?));
    // A repeated countdown may tighten but may not move the deadline later.
    plan[1] = Some(removal(&a, 1, 30)?);
    plan[2] = None;
    assert_eq!(a.announce(owner, nz(2), &plan, now(12), 7), Ok(0));
    assert_eq!(a.view(id(&a, 2)?).ok_or("view")?.2, None);
    assert_eq!(
        a.announce(owner, nz(1), &[None; LINK_COUNT], now(13), 7),
        Err(Error::Stale)
    );
    // Uncertain current time crossing the deadline closes the link early.
    assert_eq!(
        a.advance(CrossTime::around(stamp(CLOCK, 18), 0, 2), 7),
        Ok(2)
    );
    assert_eq!(a.live_mask(), 5);
    assert_eq!(
        a.announce(owner, nz(3), &[None; LINK_COUNT], now(21), 7),
        Ok(0)
    );
    assert_eq!(
        state(&a, id(&a, 1)?)?,
        LinkState::Retiring {
            fenced: false,
            absent: false
        }
    );
    assert_eq!(a.advance(now(19), 7), Err(Error::Clock));
    let mut plan = [None; LINK_COUNT];
    plan[0] = Some(removal(&a, 0, 22)?);
    // Link 2 is dormant according to the existing owner; loss of link 0
    // must disconnect, not manufacture an active survivor.
    assert_eq!(a.announce(owner, nz(4), &plan, now(22), 1), Ok(5));
    assert!(a.closed());
    Ok(())
}

#[test]
fn timer_wrap_and_outstanding_negotiation_are_exact() -> TestResult {
    let mut a = authority()?;
    let mut plan = [None; LINK_COUNT];
    plan[2] = Some(removal(&a, 2, 3)?);
    let owner = a.mld();
    assert_eq!(a.announce(owner, nz(1), &plan, now(u64::MAX - 4), 7), Ok(0));
    let mut req = change(&a)?;
    req.remove[1] = None;
    let pending = checked(a.begin(&req, 7))?;
    checked(a.submit(pending.ticket))?;
    assert_eq!(a.advance(now(2), 7), Ok(0));
    assert_eq!(a.advance(now(3), 7), Ok(4));
    assert!(!a.closed());
    assert_eq!(
        a.pending(),
        Some(Pending {
            submitted: true,
            ..pending
        })
    );
    let mut plan = [None; LINK_COUNT];
    plan[0] = Some(removal(&a, 0, 4)?);
    assert_eq!(a.announce(owner, nz(2), &plan, now(4), 7), Ok(3));
    assert!(a.closed());
    assert_eq!(a.timeout(pending.ticket), Err(Error::Stale));
    assert_eq!(
        state(&a, id(&a, 3)?)?,
        LinkState::Retiring {
            fenced: false,
            absent: false
        }
    );
    Ok(())
}

#[test]
fn qualified_tbtt_deadline_uses_correlated_clock_and_uncertainty() -> TestResult {
    let source = Domain {
        clock: TSF,
        class: Class::Tsf {
            radio: Radio {
                device: nz(1),
                radio: nz(20),
            },
            link: Some(nz(101)),
        },
    };
    let target = Domain {
        clock: CLOCK,
        class: Class::HostMonotonic(nz(2)),
    };
    let mut estimator = checked(Estimator::new(
        checked(Pair::new(source, target))?,
        stamp(TSF, 0),
        stamp(CLOCK, 0),
        Limits {
            drift_ppb: 0,
            wander_ppb: 0,
            outliers: 0,
            min_span_ns: 1_000_000,
            extrapolation_ns: 100_000_000,
        },
        [Slot::EMPTY; 4],
    ))?;
    for i in 0..4 {
        checked(estimator.push(Sample::point(
            stamp(TSF, i * 100_000),
            stamp(CLOCK, i * 100_000_000 + 100),
            0,
            10,
        )))?;
    }
    let mapping = checked(estimator.fit(&mut [Workspace::EMPTY; 6]))?;
    let interval = NonZeroU16::new(100).ok_or("interval")?;
    let reference = CrossTime::around(stamp(TSF, 10_000), 0, 1000);
    let a = authority()?;
    let original = id(&a, 1)?;
    let deadline = checked(Removal::from_tbtt(
        original, reference, 2, interval, &mapping,
    ))?
    .deadline;
    assert_eq!(deadline.stamp(), stamp(CLOCK, 112_399_090));
    assert_eq!(
        Removal::from_tbtt(id(&a, 2)?, reference, 2, interval, &mapping),
        Err(Error::Clock)
    );
    assert_eq!(
        checked(Removal::from_tbtt(
            original, reference, 0, interval, &mapping
        ))?,
        checked(Removal::from_tbtt(
            original, reference, 1, interval, &mapping
        ))?
    );
    assert_eq!(
        Removal::from_tbtt(original, reference, u16::MAX, interval, &mapping),
        Err(Error::Clock)
    );
    Ok(())
}

fn push_profile(
    ies: &mut Vec<u8>,
    control: u16,
    address: Option<Address>,
    timer: Option<u16>,
    body: &[u8],
) -> TestResult {
    let mut info = vec![0];
    if let Some(address) = address {
        info.extend(address.bytes());
    }
    if let Some(timer) = timer {
        info.extend(timer.to_le_bytes());
    }
    info[0] = checked(u8::try_from(info.len()))?;
    ies.extend([0, checked(u8::try_from(2 + info.len() + body.len()))?]);
    ies.extend(control.to_le_bytes());
    ies.extend(info);
    ies.extend(body);
    Ok(())
}

#[test]
fn wire_request_and_announcements_bind_actual_mld_and_link_addresses() -> TestResult {
    let mut a = authority()?;
    let change = change(&a)?;
    let pending = checked(a.begin(&change, 7))?;
    let mut payload = vec![0x12, 0, 7];
    payload.extend(a.mld().local.bytes());
    push_profile(&mut payload, 0x01a1, Some(link(1, 101)?.local), None, &[])?;
    push_profile(
        &mut payload,
        0x0133,
        Some(link(3, 103)?.local),
        None,
        &[0x01, 0x00],
    )?;
    let mut body = vec![
        37,
        11,
        17,
        255,
        checked(u8::try_from(payload.len() + 1))?,
        107,
    ];
    body.extend(&payload);
    let mut scratch = [0; 512];
    let request = checked(wire::Request::parse(&body, &mut scratch))?;
    checked(a.verify_request(pending.ticket, request, &mut [0; 512]))?;
    assert_eq!(
        a.verify_request(
            pending.ticket,
            wire::Request {
                dialog: 18,
                ..request
            },
            &mut [0; 512]
        ),
        Err(Error::Wire)
    );
    for n in 0..body.len() {
        assert!(wire::Request::parse(&body[..n], &mut scratch).is_err());
    }
    let mut announcement = vec![0x12, 0, 7];
    announcement.extend(a.mld().remote.bytes());
    push_profile(
        &mut announcement,
        0x0062,
        Some(link(2, 102)?.peer),
        Some(8),
        &[],
    )?;
    // An operation update must never be treated as AP removal.
    push_profile(&mut announcement, 0x0080, None, None, &[])?;
    let element = checked(wire::Element::parse(&announcement))?;
    let notices = checked(a.notices(element, &mut []))?;
    assert_eq!(
        notices[2],
        Some(Notice {
            id: id(&a, 2)?,
            count: 8
        })
    );
    assert_eq!(notices[0], None);
    announcement[3] ^= 2;
    assert_eq!(
        a.notices(checked(wire::Element::parse(&announcement))?, &mut []),
        Err(Error::Wire)
    );
    Ok(())
}

#[test]
fn status_coverage_and_nested_fragment_geometry() -> TestResult {
    // Two requested links, one removal and one addition. Status order
    // need not match link numbering, and key data is length-prefixed.
    for body in [
        &[37, 12, 9, 2, 1, 0x34, 0x12, 3, 0, 0, 2, 0xab, 0xcd, 0x55][..],
        &[37, 12, 9, 2, 3, 0, 0, 1, 0x34, 0x12, 2, 0xab, 0xcd, 0x55][..],
    ] {
        let response = checked(wire::Response::parse(body, 8, 2))?;
        assert_eq!(response.dialog, 9);
        let mut expected = [None; LINK_COUNT];
        expected[1] = Some(0x1234);
        expected[3] = Some(0);
        assert_eq!(response.status, expected);
        assert_eq!(response.group_keys, Some(&[0xab, 0xcd][..]));
        assert_eq!(response.extra, [0x55]);
    }
    let rejected = checked(wire::Response::parse(
        &[37, 12, 9, 2, 1, 0, 0, 3, 17, 0],
        8,
        2,
    ))?;
    assert_eq!(rejected.status[3], Some(17));
    assert_eq!(rejected.group_keys, None);
    for body in [
        // Duplicate, missing, unexpected/reserved link, missing key length,
        // truncated key payload and truncated status tuple respectively.
        &[37, 12, 9, 2, 1, 0, 0, 1, 0, 0, 0][..],
        &[37, 12, 9, 1, 1, 0, 0][..],
        &[37, 12, 9, 2, 1, 0, 0, 2, 0, 0, 0][..],
        &[37, 12, 9, 2, 1, 0, 0, 15, 0, 0, 0][..],
        &[37, 12, 9, 2, 1, 0, 0, 3, 0, 0][..],
        &[37, 12, 9, 2, 1, 0, 0, 3, 0, 0, 2, 0xab][..],
        &[37, 12, 9, 2, 1, 0, 0, 3, 0][..],
    ] {
        assert_eq!(wire::Response::parse(body, 8, 2), Err(Error::Wire));
    }
    let mut profile = vec![0x33, 1, 7];
    profile.extend(link(3, 103)?.local.bytes());
    profile.extend([0x01, 0x00]);
    profile.resize(300, 0x42);
    let mut mle = vec![2, 0, 1, 0, 255];
    mle.extend(&profile[..255]);
    mle.extend([254, 45]);
    mle.extend(&profile[255..]);
    let mut ies = vec![255, 255, 107];
    ies.extend(&mle[..254]);
    ies.extend([242, checked(u8::try_from(mle.len() - 254))?]);
    ies.extend(&mle[254..]);
    assert!(matches!(
        wire::Element::find(&ies, &mut []),
        Err(Error::Capacity)
    ));
    let mut outer = [0; 512];
    let element = checked(wire::Element::find(&ies, &mut outer))?.ok_or("element")?;
    let mut profiles = element.profiles();
    assert_eq!(profiles.read(&mut []), Err(Error::Capacity));
    let mut nested = [0; 512];
    let parsed = checked(profiles.read(&mut nested))?.ok_or("profile")?;
    assert_eq!(parsed.link, 3);
    assert_eq!(parsed.operation, wire::Operation::Add);
    assert_eq!(parsed.body, &profile[9..]);
    assert_eq!(checked(profiles.read(&mut nested))?, None);
    Ok(())
}

#[test]
fn validation_and_timeout_do_not_reuse_or_restore_resources() -> TestResult {
    let mut a = authority()?;
    let old = id(&a, 1)?;
    let mut req = change(&a)?;
    let initial_mask = a.live_mask();
    req.transport = old;
    assert_eq!(a.begin(&req, 7), Err(Error::NoSurvivor));
    req.transport = id(&a, 0)?;
    req.remove[1] = Some(Id {
        lifetime: nz(999),
        ..old
    });
    assert_eq!(a.begin(&req, 7), Err(Error::Stale));
    req.remove[1] = Some(old);
    req.add[3] = Some(link(0, 999)?);
    assert_eq!(a.begin(&req, 7), Err(Error::Invalid));
    req.add[3] = Some(link(3, 103)?);
    assert_eq!(a.live_mask(), initial_mask);
    assert_eq!(a.pending(), None);
    let pending = checked(a.begin(&req, 7))?;
    assert_eq!(a.timeout(pending.ticket), Err(Error::State));
    checked(a.fenced(old))?;
    checked(a.submit(pending.ticket))?;
    checked(a.timeout(pending.ticket))?;
    assert!(a.closed());
    assert_eq!(a.retire(old), Err(Error::State));
    checked(a.hardware_absent(old))?;
    checked(a.retire(old))?;
    assert_eq!(a.id(1), None);

    let mut links = [None; LINK_COUNT];
    links[0] = Some(link(0, 200)?);
    links[1] = Some(link(1, 201)?);
    let mld = Mld {
        peer: nz(4),
        ..a.mld()
    };
    let mut fresh = checked(Authority::new(
        mld,
        Support {
            add: false,
            delete: false,
            timed: false,
        },
        CLOCK,
        &links,
    ))?;
    let mut req = Change {
        add: [None; LINK_COUNT],
        remove: [None; LINK_COUNT],
        transport: id(&fresh, 0)?,
        dialog: 17,
    };
    req.remove[1] = Some(id(&fresh, 1)?);
    assert_eq!(fresh.begin(&req, 3), Err(Error::Unsupported));
    req.remove[1] = None;
    req.add[3] = Some(link(3, 203)?);
    assert_eq!(fresh.begin(&req, 3), Err(Error::Unsupported));
    assert_eq!(
        fresh.announce(mld, nz(1), &[None; LINK_COUNT], now(0), 3),
        Err(Error::Unsupported)
    );
    assert_eq!(fresh.fenced(old), Err(Error::Stale));
    assert!(!wire::change_masks_ok(0x8001, 2, 0));
    assert!(!wire::change_masks_ok(1, 0x8000, 0));
    assert!(!wire::change_masks_ok(1, 0, 0));
    Ok(())
}
