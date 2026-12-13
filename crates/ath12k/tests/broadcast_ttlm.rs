// SPDX-License-Identifier: GPL-2.0-only
//! Independent stock WMI vectors and shared timed-map ownership transitions.

use core::num::{NonZeroU16, NonZeroU64};
use wireless_ath12k::{
    broadcast_ttlm::{
        self, Binding, Disables, DurationClock, Error, MAX_BYTES, Observation, Prepared, Report,
        Request, Schema, Slot, Status, Timing,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi::Message,
};
use wireless_mac80211::{
    telemetry::{Clock, Stamp},
    tid_link::{
        Authority, BssTime, Direction, Element, Link, Mapping, Revision, TIDS, TimeWindow, Width,
    },
};

type Test<T = ()> = Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}
const TU: u64 = 1024;
const FIRST: u16 = 1 << 1;
const SECOND: u16 = 1 << 4;
const SETUP: u16 = FIRST | SECOND;

fn fixture(timed: bool) -> Test<(Authority, [Binding; 2])> {
    let mut routes = [(1u8, 5u8), (4, 2)].map(|(ieee, hardware)| Binding {
        vif: VifTarget {
            radio: Radio {
                boot: BootIdentity {
                    device: nz(u64::from(ieee)),
                    generation: nz(8),
                },
                firmware_pdev: u32::from(ieee) + 10,
            },
            vdev: 7,
            incarnation: nz(50 + u64::from(ieee)),
        },
        ieee,
        link: Link {
            incarnation: nz(100 + u64::from(ieee)),
            clock: Clock {
                domain: nz(200 + u64::from(ieee)),
                hz: nz(1_000_000),
            },
        },
        hardware,
        timing: Timing::default(),
        switch_token: timed.then_some(0x1234_5670 + u32::from(ieee)),
    });
    let reference = routes[0];
    for route in &mut routes {
        route.timing = Timing {
            switch_origin: timed.then_some(time(reference, 100)),
            current_duration: Some(DurationClock {
                origin: time(reference, 100),
                interval: NonZeroU16::MIN,
            }),
            planned_duration: Some(DurationClock {
                origin: time(reference, 110),
                interval: NonZeroU16::MIN,
            }),
        };
    }
    let mut links = [None; 15];
    for route in routes {
        links[usize::from(route.ieee)] = Some(route.link);
    }
    Ok((check(Authority::new(nz(42), &links))?, routes))
}

const fn time(route: Binding, tu: u64) -> BssTime {
    BssTime {
        id: route.ieee,
        incarnation: route.link.incarnation,
        stamp: Stamp {
            clock: route.link.clock,
            ticks: tu * TU,
        },
    }
}

fn element(
    direction: Direction,
    mapping: Mapping,
    switch: Option<u16>,
    duration: Option<u32>,
) -> Test<Element> {
    check(Element::new(
        direction,
        mapping,
        Width::Two,
        switch,
        duration,
    ))
}
fn full(
    direction: Direction,
    mask: u16,
    switch: Option<u16>,
    duration: Option<u32>,
) -> Test<Element> {
    element(
        direction,
        Mapping::Explicit([NonZeroU16::new(mask); TIDS]),
        switch,
        duration,
    )
}
fn publish(
    slot: &mut Slot,
    authority: &mut Authority,
    prepared: Prepared,
    bytes: &[u8],
) -> Result<Revision, Error> {
    slot.publication(
        prepared.ticket,
        authority,
        prepared.ticket.target(),
        &bytes[..prepared.bytes],
    )?
    .published()
}

fn request<'a>(routes: &'a [Binding; 2], elements: &'a [Element]) -> Request<'a> {
    Request {
        schema: Schema::Stock067,
        bindings: routes,
        target: routes[0].vif,
        beacon: time(routes[0], 100),
        elements,
        disables: Disables {
            current: 0,
            planned: elements.iter().any(|e| e.switch().is_some()).then_some(0),
        },
    }
}

// Independently recovered stock command framing. These vectors deliberately
// use distinct IEEE and hardware namespaces, including the
// same numeric VDEV on different physical firmware instances.
#[test]
fn exact_stock_command_and_disabled_bitmap() -> Test {
    let (a, routes) = fixture(false)?;
    let elements = [full(Direction::Both, SECOND, None, None)?];
    let mut req = request(&routes, &elements);
    req.disables.current = FIRST;
    let mut bytes = [0xa5; MAX_BYTES];
    let original = a.advertisement();
    let len = check(broadcast_ttlm::encode(&a, req, &mut bytes))?;
    let expected: [u8; 76] = [
        7, 0x80, 4, 0, 12, 0, 0x72, 4, 11, 0, 0, 0, 7, 0, 0, 0, 32, 0, 0, 0, 52, 0, 18, 0, 48, 0,
        0x74, 4, 2, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 16, 0, 16, 0, 16, 0, 16, 0, 16, 0,
        16, 0, 16, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 0, 0, 0, 0,
    ];
    assert_eq!(len, expected.len());
    assert_eq!(&bytes[..len], &expected);
    assert_eq!(&bytes[len..], &[0xa5; MAX_BYTES - 76]);
    assert_eq!(a.advertisement(), original);

    let mut short = [0x77; 75];
    assert_eq!(
        broadcast_ttlm::encode(&a, req, &mut short),
        Err(Error::Geometry)
    );
    assert_eq!(short, [0x77; 75]);
    req.disables.current = SECOND;
    assert_eq!(
        broadcast_ttlm::encode(&a, req, &mut bytes),
        Err(Error::Geometry)
    );
    Ok(())
}

#[test]
fn sparse_projection_and_default_reset_use_shared_rules() -> Test {
    let (mut a, routes) = fixture(false)?;
    let mut maps = [None; TIDS];
    maps[0] = NonZeroU16::new(SECOND);
    let elements = [element(
        Direction::Downlink,
        Mapping::Explicit(maps),
        None,
        None,
    )?];
    let mut bytes = [0xa5; MAX_BYTES];
    let mut slot = Slot::default();
    let original = a.advertisement();
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let ticket = prepared.ticket;
    let len = prepared.bytes;
    assert_eq!(len, 76);
    assert_eq!(&bytes[28..32], &[0, 0xff, 0, 0]);
    assert_eq!(
        &bytes[40..56],
        &[16, 0, 18, 0, 18, 0, 18, 0, 18, 0, 18, 0, 18, 0, 18, 0]
    );
    assert_eq!(
        &bytes[56..76],
        &[
            4, 0, 36, 0, 36, 0, 36, 0, 36, 0, 36, 0, 36, 0, 36, 0, 0, 0, 0, 0
        ]
    );
    assert_eq!(a.advertisement(), original);
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Downlink, 0),
        Some(SECOND)
    );
    assert_eq!(
        a.advertisement().current.mask(Direction::Uplink, 0),
        Some(SETUP)
    );
    assert_eq!(
        a.advertisement().current.mask(Direction::Downlink, 7),
        Some(SETUP)
    );
    assert!(slot.timers_complete(ticket, &a)); // No timer, not a firmware ACK.
    assert_eq!(
        slot.begin(&a, request(&routes, &[]), &mut bytes),
        Err(Error::Busy)
    );
    check(slot.ingress_fenced(ticket))?;
    let prepared = check(slot.begin(&a, request(&routes, &[]), &mut bytes))?;
    let size = prepared.bytes;
    assert_eq!(size, 76);
    assert_eq!(&bytes[28..32], &[6, 0, 0, 0]);
    assert_eq!(&bytes[32..76], &[0; 44]);
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SETUP)
    );
    Ok(())
}

#[test]
fn future_only_retains_current_and_materializes_inherited_tids() -> Test {
    let (mut a, routes) = fixture(true)?;
    let original = [full(Direction::Both, FIRST, None, Some(10))?];
    check(a.advertise(time(routes[0], 95), &original))?;
    let mut maps = [None; TIDS];
    maps[0] = NonZeroU16::new(SECOND);
    let elements = [element(
        Direction::Both,
        Mapping::Explicit(maps),
        Some(110),
        Some(3),
    )?];
    let mut bytes = [0; MAX_BYTES];
    let original_snapshot = a.advertisement();
    let len = check(broadcast_ttlm::encode(
        &a,
        request(&routes, &elements),
        &mut bytes,
    ))?;
    assert_eq!(len, 128);
    assert_eq!(&bytes[20..24], &[104, 0, 18, 0]);
    // Synthetic current expiry stays at TU 105, not a new ten-TU timer.
    assert_eq!(
        &bytes[24..40],
        &[48, 0, 0x74, 4, 0x12, 0xff, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]
    );
    assert_eq!(
        &bytes[40..56],
        &[2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0]
    );
    assert_eq!(
        &bytes[56..72],
        &[32, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0]
    );
    assert_eq!(
        &bytes[76..92],
        &[48, 0, 0x74, 4, 0x1a, 0xff, 0, 0, 10, 0, 0, 0, 3, 0, 0, 0]
    );
    assert_eq!(
        &bytes[92..108],
        &[16, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0]
    );
    assert_eq!(
        &bytes[108..124],
        &[4, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0]
    );
    assert_eq!(a.advertisement(), original_snapshot);
    Ok(())
}

#[test]
fn exact_event_layout_and_reserved_status_rejection() -> Test {
    // All four recovered PD images construct 0x48005 with TLV 0x473/12.
    let mut raw = [
        5, 0x80, 4, 0, 12, 0, 0x73, 4, 7, 0, 0, 0, 0, 0, 0, 0, 0x71, 0x56, 0x34, 0x12,
    ];
    assert_eq!(
        check(Report::parse(check(Message::parse(&raw))?))?,
        Report {
            vdev: 7,
            status: Status::SwitchTime,
            switch_tsf: 0x1234_5671
        }
    );
    raw[12] = 1;
    assert_eq!(
        check(Report::parse(check(Message::parse(&raw))?))?.status,
        Status::Switched
    );
    raw[12] = 2;
    assert_eq!(
        Report::parse(check(Message::parse(&raw))?),
        Err(Error::Wire)
    );
    raw[16..].fill(0);
    assert_eq!(
        check(Report::parse(check(Message::parse(&raw))?))?.status,
        Status::Expired
    );
    raw[12] = 3;
    assert_eq!(
        Report::parse(check(Message::parse(&raw))?),
        Err(Error::Wire)
    );
    raw[12] = 0;
    raw[9] = 1;
    assert_eq!(
        Report::parse(check(Message::parse(&raw))?),
        Err(Error::Wire)
    );
    raw[9] = 0;
    raw[0] = 7;
    assert_eq!(
        Report::parse(check(Message::parse(&raw))?),
        Err(Error::Wire)
    );
    Ok(())
}

const fn report(route: Binding, status: Status) -> Observation {
    Observation::Switch(Report {
        vdev: 7,
        status,
        switch_tsf: match route.switch_token {
            Some(token) => token,
            None => 0,
        },
    })
}
const fn expired(deadline: BssTime) -> Observation {
    Observation::Expiry {
        report: Report {
            vdev: 7,
            status: Status::Expired,
            switch_tsf: 0,
        },
        deadline,
    }
}

#[test]
fn timed_switch_and_expiry_require_all_original_routes_and_clock_proof() -> Test {
    let (mut a, routes) = fixture(true)?;
    let elements = [full(Direction::Both, SECOND, Some(110), Some(3))?];
    let mut slot = Slot::default();
    let mut out = [0; MAX_BYTES];
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut out))?;
    let ticket = prepared.ticket;
    let observed = report(routes[0], Status::SwitchTime);
    assert_eq!(
        slot.observe(ticket, &a, routes[0].vif, observed),
        Err(Error::State)
    );
    let revision = check(publish(&mut slot, &mut a, prepared, &out))?;
    let before = a.advertisement();
    assert_eq!(before.current.mask(Direction::Both, 0), Some(SETUP));
    assert_eq!(
        before
            .planned
            .ok_or("planned")?
            .links
            .mask(Direction::Both, 0),
        Some(SECOND)
    );

    let mut stale = routes[0];
    stale.vif.radio.boot.generation = nz(9);
    assert_eq!(
        slot.observe(ticket, &a, stale.vif, observed),
        Err(Error::Identity)
    );
    assert_eq!(
        slot.observe(ticket, &a, routes[1].vif, observed),
        Err(Error::Evidence)
    );
    assert_eq!(
        slot.observe(
            ticket,
            &a,
            routes[0].vif,
            report(routes[0], Status::Switched)
        ),
        Err(Error::State)
    );
    check(slot.observe(ticket, &a, routes[0].vif, observed))?;
    assert_eq!(
        slot.observe(ticket, &a, routes[0].vif, observed),
        Err(Error::State)
    );
    check(slot.observe(
        ticket,
        &a,
        routes[0].vif,
        report(routes[0], Status::Switched),
    ))?;
    let due = [TimeWindow::exact(time(routes[0], 110))];
    assert_eq!(slot.advance(ticket, &mut a, &due), Err(Error::Evidence));
    assert_eq!(a.advertisement(), before);
    check(slot.observe(
        ticket,
        &a,
        routes[1].vif,
        report(routes[1], Status::SwitchTime),
    ))?;
    check(slot.observe(
        ticket,
        &a,
        routes[1].vif,
        report(routes[1], Status::Switched),
    ))?;
    // Even complete firmware reports cannot make the shared deadline occur early.
    let early = [TimeWindow::exact(time(routes[0], 109))];
    assert_eq!(check(slot.advance(ticket, &mut a, &early))?, revision);
    let uncertain = [check(TimeWindow::new(
        time(routes[0], 109),
        time(routes[0], 111),
    ))?];
    assert_eq!(check(slot.advance(ticket, &mut a, &uncertain))?, revision);
    check(slot.advance(ticket, &mut a, &due))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SECOND)
    );
    assert!(!slot.timers_complete(ticket, &a));

    let late = [TimeWindow::exact(time(routes[0], 113))];
    check(slot.observe(ticket, &a, routes[1].vif, expired(time(routes[0], 113))))?;
    let switched = a.advertisement();
    assert_eq!(slot.advance(ticket, &mut a, &late), Err(Error::Evidence));
    assert_eq!(a.advertisement(), switched);
    check(slot.observe(ticket, &a, routes[0].vif, expired(time(routes[0], 113))))?;
    check(slot.advance(ticket, &mut a, &late))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SETUP)
    );
    assert!(slot.timers_complete(ticket, &a));
    assert_eq!(
        slot.observe(ticket, &a, routes[0].vif, expired(time(routes[0], 113))),
        Err(Error::State)
    );
    Ok(())
}

#[test]
fn delayed_sample_crossing_two_deadlines_cannot_skip_expiry_evidence() -> Test {
    let (mut a, routes) = fixture(true)?;
    let elements = [
        full(Direction::Both, FIRST, None, Some(5))?,
        full(Direction::Both, SECOND, Some(110), Some(3))?,
    ];
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let ticket = prepared.ticket;
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    let before = a.advertisement();
    for route in routes {
        check(slot.observe(ticket, &a, route.vif, report(route, Status::SwitchTime)))?;
        assert_eq!(
            slot.observe(ticket, &a, route.vif, report(route, Status::Switched)),
            Err(Error::State)
        );
        check(slot.observe(ticket, &a, route.vif, expired(time(routes[0], 105))))?;
        check(slot.observe(ticket, &a, route.vif, report(route, Status::Switched)))?;
        assert_eq!(
            slot.observe(ticket, &a, route.vif, expired(time(routes[0], 105))),
            Err(Error::State)
        );
    }
    let late = [TimeWindow::exact(time(routes[0], 114))];
    assert_eq!(slot.advance(ticket, &mut a, &late), Err(Error::Evidence));
    assert_eq!(a.advertisement(), before);
    for route in routes {
        check(slot.observe(ticket, &a, route.vif, expired(time(routes[0], 113))))?;
    }
    check(slot.advance(ticket, &mut a, &late))?;
    assert!(slot.timers_complete(ticket, &a));
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SETUP)
    );
    Ok(())
}

#[test]
fn topology_revision_and_publication_failure_require_fence() -> Test {
    let (mut a, mut routes) = fixture(false)?;
    let elements = [full(Direction::Both, SECOND, None, None)?];
    let mut bytes = [0xa5; MAX_BYTES];
    routes[1].hardware = routes[0].hardware;
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Identity)
    );
    assert_eq!(bytes, [0xa5; MAX_BYTES]);
    routes[1].hardware = 2;
    routes[1].ieee = 8;
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Geometry)
    );
    routes[1].ieee = 4;
    let mut slot = Slot::default();
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let ticket = prepared.ticket;
    check(a.set_disabled(1, routes[0].link.incarnation, true))?;
    assert_eq!(
        publish(&mut slot, &mut a, prepared, &bytes),
        Err(Error::Identity)
    );
    assert_eq!(
        slot.begin(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Busy)
    );
    check(slot.ingress_fenced(ticket))?;
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let ticket = prepared.ticket;
    check(slot.abandon(ticket))?;
    assert_eq!(
        slot.begin(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Busy)
    );
    check(slot.ingress_fenced(ticket))?;
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SECOND)
    );
    Ok(())
}

#[test]
fn shared_preview_does_not_change_live_owner() -> Test {
    let (mut a, routes) = fixture(true)?;
    let elements = [full(Direction::Both, FIRST, None, None)?];
    let original = a.advertisement();
    let preview = check(a.preview_advertisement(time(routes[0], 100), &elements))?;
    assert_eq!(a.advertisement(), original);
    assert_eq!(preview.current.mask(Direction::Both, 0), Some(FIRST));
    check(a.advertise(time(routes[0], 100), &elements))?;
    assert_eq!(a.advertisement(), preview);
    let future = [full(Direction::Both, SECOND, Some(110), Some(3))?];
    check(a.advertise(time(routes[0], 101), &future))?;
    let before = a.advertisement();
    let late = [TimeWindow::exact(time(routes[0], 114))];
    let projected = check(a.preview_advance(before.revision, &late))?;
    assert_eq!(a.advertisement(), before);
    assert_eq!(projected.current.mask(Direction::Both, 0), Some(SETUP));
    check(a.advance(before.revision, &late))?;
    assert_eq!(a.advertisement(), projected);
    Ok(())
}

#[test]
fn wbe_per_record_disables_do_not_alias_stock_fixed_bitmap() -> Test {
    let (a, routes) = fixture(true)?;
    let elements = [
        full(Direction::Both, FIRST, None, Some(5))?,
        full(Direction::Both, SECOND, Some(110), Some(3))?,
    ];
    let mut req = request(&routes, &elements);
    req.disables = Disables {
        current: SECOND,
        planned: Some(FIRST),
    };
    let mut bytes = [0xa5; MAX_BYTES];
    assert_eq!(
        broadcast_ttlm::encode(&a, req, &mut bytes),
        Err(Error::Geometry)
    );
    assert_eq!(bytes, [0xa5; MAX_BYTES]);
    req.schema = Schema::Wbe14;
    assert_eq!(check(broadcast_ttlm::encode(&a, req, &mut bytes))?, 128);
    // New schema has the same 52-byte records and a zero deprecated
    // fixed word. Each record ends with its own internal disable bitmap.
    assert_eq!(&bytes[16..24], &[0, 0, 0, 0, 104, 0, 18, 0]);
    assert_eq!(
        &bytes[24..40],
        &[48, 0, 0x74, 4, 0x12, 0xff, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]
    );
    assert_eq!(
        &bytes[40..56],
        &[2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0, 2, 0]
    );
    assert_eq!(
        &bytes[56..72],
        &[32, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0, 32, 0]
    );
    assert_eq!(&bytes[72..76], &[4, 0, 0, 0]);
    assert_eq!(
        &bytes[76..92],
        &[48, 0, 0x74, 4, 0x1a, 0xff, 0, 0, 10, 0, 0, 0, 3, 0, 0, 0]
    );
    assert_eq!(
        &bytes[92..108],
        &[16, 0, 16, 0, 16, 0, 16, 0, 16, 0, 16, 0, 16, 0, 16, 0]
    );
    assert_eq!(
        &bytes[108..124],
        &[4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0, 4, 0]
    );
    assert_eq!(&bytes[124..128], &[32, 0, 0, 0]);
    Ok(())
}

#[test]
fn current_only_duration_and_current_expiry_before_switch() -> Test {
    let (mut a, routes) = fixture(false)?;
    let elements = [full(Direction::Both, FIRST, None, Some(5))?];
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let ticket = prepared.ticket;
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    let due = [TimeWindow::exact(time(routes[0], 105))];
    assert_eq!(slot.advance(ticket, &mut a, &due), Err(Error::Evidence));
    for route in routes {
        check(slot.observe(ticket, &a, route.vif, expired(time(routes[0], 105))))?;
    }
    check(slot.advance(ticket, &mut a, &due))?;
    assert!(slot.timers_complete(ticket, &a));
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SETUP)
    );

    let (mut a, routes) = fixture(true)?;
    let elements = [
        full(Direction::Both, FIRST, None, Some(5))?,
        full(Direction::Both, SECOND, Some(110), None)?,
    ];
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let ticket = prepared.ticket;
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    for route in routes {
        check(slot.observe(ticket, &a, route.vif, expired(time(routes[0], 105))))?;
    }
    check(slot.advance(ticket, &mut a, &due))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SETUP)
    );
    assert!(a.advertisement().planned.is_some());
    for route in routes {
        check(slot.observe(ticket, &a, route.vif, report(route, Status::SwitchTime)))?;
        check(slot.observe(ticket, &a, route.vif, report(route, Status::Switched)))?;
    }
    check(slot.advance(ticket, &mut a, &[TimeWindow::exact(time(routes[0], 110))]))?;
    assert!(slot.timers_complete(ticket, &a));
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SECOND)
    );
    Ok(())
}

#[test]
fn relative_switch_and_countdown_are_qualified_per_route() -> Test {
    let (a, mut routes) = fixture(true)?;
    let elements = [
        full(Direction::Both, FIRST, None, Some(8))?,
        full(Direction::Both, SECOND, Some(110), Some(4))?,
    ];
    let reference = routes[0];
    for route in &mut routes {
        route.timing = Timing {
            switch_origin: Some(time(reference, 102)),
            current_duration: Some(DurationClock {
                origin: time(reference, 102),
                interval: nz16(3)?,
            }),
            planned_duration: Some(DurationClock {
                origin: time(reference, 110),
                interval: nz16(2)?,
            }),
        };
    }
    let mut bytes = [0; MAX_BYTES];
    assert_eq!(
        check(broadcast_ttlm::encode(
            &a,
            request(&routes, &elements),
            &mut bytes
        ))?,
        128
    );
    // Shared absolute deadlines: TU 108, TU 110, TU 114. Firmware origin
    // TU 102 is not the beacon sample (TU 100). The wire countdown is 6 TU,
    // the switch delay 8 TU, and the next countdown 4 TU.
    assert_eq!(&bytes[32..40], &[0, 0, 0, 0, 6, 0, 0, 0]);
    assert_eq!(&bytes[84..92], &[8, 0, 0, 0, 4, 0, 0, 0]);
    let original = bytes;
    let valid = routes[1].timing;
    routes[1].timing.switch_origin = Some(time(reference, 103));
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Evidence)
    );
    routes[1].timing.switch_origin = Some(time(routes[1], 102));
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Evidence)
    );
    routes[1].timing.switch_origin = None;
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Evidence)
    );
    routes[1].timing = valid;
    routes[1].timing.current_duration = Some(DurationClock {
        origin: time(reference, 102),
        interval: nz16(4)?,
    });
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Geometry)
    );
    routes[1].timing.current_duration = Some(DurationClock {
        origin: time(reference, 108),
        interval: nz16(2)?,
    });
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Geometry)
    );
    assert_eq!(bytes, original);
    Ok(())
}

fn nz16(value: u16) -> Test<NonZeroU16> {
    NonZeroU16::new(value).ok_or_else(|| "zero beacon interval".into())
}

#[test]
fn inventory_represents_phases_not_independent_directional_timers() -> Test {
    let (a, routes) = fixture(true)?;
    let mut bytes = [0xa5; MAX_BYTES];
    let timeless = [
        full(Direction::Both, FIRST, None, None)?,
        full(Direction::Both, SECOND, Some(110), None)?,
    ];
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &timeless), &mut bytes),
        Err(Error::Geometry)
    );
    let late = [
        full(Direction::Both, FIRST, None, Some(11))?,
        full(Direction::Both, SECOND, Some(110), None)?,
    ];
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &late), &mut bytes),
        Err(Error::Geometry)
    );
    assert_eq!(bytes, [0xa5; MAX_BYTES]);
    let (a, routes) = fixture(false)?;
    let different = [
        full(Direction::Downlink, FIRST, None, None)?,
        full(Direction::Uplink, SECOND, None, None)?,
    ];
    assert_eq!(
        broadcast_ttlm::encode(&a, request(&routes, &different), &mut bytes),
        Err(Error::Geometry)
    );
    let same = [
        full(Direction::Downlink, FIRST, None, None)?,
        full(Direction::Uplink, FIRST, None, None)?,
    ];
    assert_eq!(
        check(broadcast_ttlm::encode(
            &a,
            request(&routes, &same),
            &mut bytes
        ))?,
        76
    );
    assert_eq!(&bytes[28..32], &[2, 0xff, 0, 0]);
    Ok(())
}

#[test]
fn pending_publication_owns_original_topology_and_both_elements() -> Test {
    let (mut a, original_routes) = fixture(true)?;
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let before = a.advertisement();
    let prepared = {
        let routes = original_routes;
        let elements = [
            full(Direction::Both, FIRST, None, Some(5))?,
            full(Direction::Both, SECOND, Some(110), Some(3))?,
        ];
        check(slot.begin(&a, request(&routes, &elements), &mut bytes))?
    };
    let ticket = prepared.ticket;
    assert_eq!(a.advertisement(), before);
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(FIRST)
    );
    let mut replacement = original_routes[0];
    replacement.vif.incarnation = nz(999);
    assert_eq!(
        slot.observe(
            ticket,
            &a,
            replacement.vif,
            report(replacement, Status::SwitchTime)
        ),
        Err(Error::Identity)
    );
    for route in original_routes {
        check(slot.observe(ticket, &a, route.vif, report(route, Status::SwitchTime)))?;
        check(slot.observe(
            ticket,
            &a,
            route.vif,
            expired(time(original_routes[0], 105)),
        ))?;
        check(slot.observe(ticket, &a, route.vif, report(route, Status::Switched)))?;
    }
    check(slot.advance(
        ticket,
        &mut a,
        &[TimeWindow::exact(time(original_routes[0], 110))],
    ))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SECOND)
    );
    for route in original_routes {
        check(slot.observe(
            ticket,
            &a,
            route.vif,
            expired(time(original_routes[0], 113)),
        ))?;
    }
    check(slot.advance(
        ticket,
        &mut a,
        &[TimeWindow::exact(time(original_routes[0], 113))],
    ))?;
    assert!(slot.timers_complete(ticket, &a));
    Ok(())
}

#[test]
fn old_callbacks_cannot_publish_or_retire_a_reused_slot() -> Test {
    let (mut a, routes) = fixture(true)?;
    let elements = [full(Direction::Both, SECOND, Some(110), None)?];
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let initial = a.advertisement();
    let first_prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let first = first_prepared.ticket;
    // The original owner proves that the first reservation never published.
    check(slot.ingress_fenced(first))?;
    let second_prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let second = second_prepared.ticket;
    // Same authority revision, identical wire command and physical VIF;
    // only the reservation lifetime distinguishes them.
    assert_ne!(first, second);
    assert_eq!(second.target(), routes[0].vif);
    assert_eq!(
        publish(&mut slot, &mut a, first_prepared, &bytes),
        Err(Error::Identity)
    );
    assert_eq!(slot.abandon(first), Err(Error::Identity));
    assert_eq!(slot.ingress_fenced(first), Err(Error::Identity));
    assert_eq!(a.advertisement(), initial);
    assert_eq!(
        slot.begin(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Busy)
    );
    check(publish(&mut slot, &mut a, second_prepared, &bytes))?;
    let published = a.advertisement();
    let due = [TimeWindow::exact(time(routes[0], 110))];
    for route in routes {
        assert_eq!(
            slot.observe(first, &a, route.vif, report(route, Status::SwitchTime)),
            Err(Error::Identity)
        );
        check(slot.observe(second, &a, route.vif, report(route, Status::SwitchTime)))?;
        check(slot.observe(second, &a, route.vif, report(route, Status::Switched)))?;
    }
    assert_eq!(slot.advance(first, &mut a, &due), Err(Error::Identity));
    assert_eq!(a.advertisement(), published);
    check(slot.advance(second, &mut a, &due))?;
    assert!(!slot.timers_complete(first, &a));
    assert!(slot.timers_complete(second, &a));
    check(slot.ingress_fenced(second))?;
    Ok(())
}

#[test]
fn raw_timer_ingress_uses_original_vif_and_explicit_expiry_attribution() -> Test {
    let (mut a, routes) = fixture(true)?;
    let elements = [full(Direction::Both, SECOND, Some(110), Some(3))?];
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let ticket = prepared.ticket;
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    let mut raw = [
        5, 0x80, 4, 0, 12, 0, 0x73, 4, 7, 0, 0, 0, 0, 0, 0, 0, 0x71, 0x56, 0x34, 0x12,
    ];
    let expiry = time(routes[0], 113);
    assert_eq!(
        Observation::decode(check(Message::parse(&raw))?, Some(expiry)),
        Err(Error::Evidence)
    );
    let first = check(Observation::decode(check(Message::parse(&raw))?, None))?;
    // Both firmware instances use numeric VDEV 7. Their raw TSFs differ.
    assert_eq!(
        slot.observe(ticket, &a, routes[1].vif, first),
        Err(Error::Evidence)
    );
    let mut stale = routes[0].vif;
    stale.incarnation = nz(999);
    assert_eq!(slot.observe(ticket, &a, stale, first), Err(Error::Identity));
    check(slot.observe(ticket, &a, routes[0].vif, first))?;
    raw[12] = 1;
    check(slot.observe(
        ticket,
        &a,
        routes[0].vif,
        check(Observation::decode(check(Message::parse(&raw))?, None))?,
    ))?;
    raw[12] = 0;
    raw[16] = 0x74;
    check(slot.observe(
        ticket,
        &a,
        routes[1].vif,
        check(Observation::decode(check(Message::parse(&raw))?, None))?,
    ))?;
    raw[12] = 1;
    check(slot.observe(
        ticket,
        &a,
        routes[1].vif,
        check(Observation::decode(check(Message::parse(&raw))?, None))?,
    ))?;
    check(slot.advance(ticket, &mut a, &[TimeWindow::exact(time(routes[0], 110))]))?;
    raw[12] = 2;
    raw[16..].fill(0);
    assert_eq!(
        Observation::decode(check(Message::parse(&raw))?, None),
        Err(Error::Evidence)
    );
    let due = [TimeWindow::exact(expiry)];
    assert_eq!(slot.advance(ticket, &mut a, &due), Err(Error::Evidence));
    let observed = check(Observation::decode(
        check(Message::parse(&raw))?,
        Some(expiry),
    ))?;
    check(slot.observe(ticket, &a, routes[0].vif, observed))?;
    assert_eq!(slot.advance(ticket, &mut a, &due), Err(Error::Evidence));
    check(slot.observe(ticket, &a, routes[1].vif, observed))?;
    check(slot.advance(ticket, &mut a, &due))?;
    assert!(slot.timers_complete(ticket, &a));
    Ok(())
}

#[test]
fn publication_requires_exact_mapped_bytes_and_original_command_route() -> Test {
    let (mut a, routes) = fixture(false)?;
    let elements = [full(Direction::Both, SECOND, None, None)?];
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let initial = a.advertisement();
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    let ticket = prepared.ticket;
    let payload = &bytes[..prepared.bytes];
    assert_eq!(
        slot.publication(ticket, &mut a, routes[1].vif, payload)
            .err(),
        Some(Error::Identity)
    );
    assert_eq!(
        slot.publication(ticket, &mut a, routes[0].vif, &payload[..payload.len() - 1])
            .err(),
        Some(Error::Wire)
    );
    let mut altered = bytes;
    altered[40] ^= 0x02; // Change actual IEEE TID map, keeping the WMI header.
    assert_eq!(
        slot.publication(ticket, &mut a, routes[0].vif, &altered[..prepared.bytes])
            .err(),
        Some(Error::Wire)
    );
    {
        // A prevalidated send which is not doorbelled must not install intent.
        let _publication = check(slot.publication(ticket, &mut a, routes[0].vif, payload))?;
    }
    assert_eq!(a.advertisement(), initial);
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    assert_eq!(
        a.advertisement().current.mask(Direction::Both, 0),
        Some(SECOND)
    );
    assert_eq!(
        slot.publication(ticket, &mut a, routes[0].vif, payload)
            .err(),
        Some(Error::State)
    );
    Ok(())
}

#[test]
fn physical_reset_retirement_requires_every_original_boot() -> Test {
    use wireless_ath12k::platform_lifecycle::Recovery;
    fn drained(mut recovery: Recovery) -> Test<Recovery> {
        while recovery.devices_drained().is_none() {
            check(recovery.advance(&mut quiescence::quiescence_inventory::Mock))?;
        }
        Ok(recovery)
    }
    let (mut a, routes) = fixture(true)?;
    let elements = [full(Direction::Both, SECOND, Some(110), None)?];
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let prepared = check(slot.begin(&a, request(&routes, &elements), &mut bytes))?;
    check(publish(&mut slot, &mut a, prepared, &bytes))?;
    check(slot.abandon(prepared.ticket))?;
    let boots = routes.map(|route| route.vif.radio.boot);
    let partial = drained(check(quiescence::fenced(boots[0]))?)?;
    assert_eq!(
        slot.retire_after_reset(
            prepared.ticket,
            &partial.devices_drained().ok_or("partial proof")?
        ),
        Err(Error::Identity)
    );
    assert_eq!(
        slot.begin(&a, request(&routes, &elements), &mut bytes),
        Err(Error::Busy)
    );
    let full = drained(check(quiescence::fenced_group(&boots))?)?;
    let proof = full.devices_drained().ok_or("complete proof")?;
    check(slot.retire_after_reset(prepared.ticket, &proof))?;
    assert_eq!(
        slot.retire_after_reset(prepared.ticket, &proof),
        Err(Error::Identity)
    );
    Ok(())
}

#[path = "support/quiescence.rs"]
mod quiescence;

#[path = "support/broadcast_ttlm_beacons.rs"]
mod beacon_cohort;
