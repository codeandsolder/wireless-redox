// SPDX-License-Identifier: GPL-2.0-only
//! Drive the existing VDEV, peer and shared association owners through
//! their real reservation/acknowledgement transitions before admitting a query.

use core::num::NonZeroU64;
use wireless_ath12k::{
    dynamic_link::{
        AssociationLink, Completed, Countdown, Error, MgmtCountdowns, MldAddress, Query, QuerySlot,
        Report,
    },
    htt::PeerMap,
    peer::{
        self, Generations, LinkId, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, StationId,
        StationSlot,
    },
    platform_lifecycle::MAX_DEVICES,
    transport::{BootIdentity, Radio, VifTarget},
    vdev::{Command, Lane, Snapshot},
    wmi::Message,
    wmi_assoc::{self, Association, LinkFlags, Mlo},
    wmi_peer,
    wmi_vdev::{self as wire, Kind},
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::{
    ap::BeaconTemplate,
    clock_correlation::CrossTime,
    link_reconfiguration::{Authority, Deadline, LinkState, Mld, Removal, Support},
    mlme::topology::{Address, LINK_COUNT, Link},
    telemetry::{Clock, Stamp},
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
const LOCAL_MLD: [u8; 6] = [2, 0, 0, 0, 0, 1];
const PEER_MLD: [u8; 6] = [2, 0, 0, 0, 0, 2];
const fn addr(n: u8) -> [u8; 6] {
    [2, 0, 0, 0, 0, n]
}
fn address(bytes: [u8; 6]) -> Test<Address> {
    Address::new(bytes).ok_or_else(|| "invalid address".into())
}
const fn target(device: u8) -> VifTarget {
    VifTarget {
        radio: Radio {
            boot: BootIdentity {
                device: nz(10 + device as u64),
                generation: nz(8),
            },
            firmware_pdev: 0,
        },
        // Deliberately the same wire VDEV on separate firmware boots.
        vdev: 7,
        incarnation: nz(50 + device as u64),
    }
}
const fn spec(number: u8) -> LinkSpec {
    let device = number * 2;
    LinkSpec {
        device,
        pdev: 0,
        hardware_link: 2 + number * 3,
        logical_link: number,
        ieee_link: number,
        vif: target(device),
        address: addr(30 + number),
    }
}
const STREAMS: wire::Streams = wire::Streams { tx: 1, rx: 1 };
const MBSSID: wire::Mbssid = wire::Mbssid {
    flags: 0,
    transmitting_vdev: 0,
};
fn publish(lane: &mut Lane, command: Command<'_>) -> Test {
    let ticket = check(lane.prepare(command, &mut [0; 512]))?.ticket;
    check(lane.publish(ticket))
}
const fn create(
    target: VifTarget,
    kind: Kind,
    local: [u8; 6],
    mld: Option<[u8; 6]>,
) -> wire::Create {
    wire::Create {
        target,
        kind,
        subtype: wire::Subtype::None,
        address: local,
        streams_2g: STREAMS,
        streams_5g: STREAMS,
        mbssid: MBSSID,
        stats_id: None,
        mld,
    }
}
fn lane_up(number: u8, kind: Kind) -> Test<Lane> {
    let spec = spec(number);
    let local = addr(10 + number);
    let mut lane = Lane::new(spec.vif);
    let create = create(spec.vif, kind, local, Some(LOCAL_MLD));
    // Preparation and cancellation must not commit an MLD or local address.
    let pending = check(lane.prepare(Command::Create(create), &mut [0; 104]))?;
    assert_eq!(lane.snapshot().mld, None);
    check(lane.cancel(pending.ticket))?;
    assert_eq!(lane.snapshot().mld, None);
    publish(&mut lane, Command::Create(create))?;
    assert_eq!(lane.snapshot().mld, Some(LOCAL_MLD));
    let freq = 5180 + 40 * u32::from(number);
    publish(
        &mut lane,
        Command::Start(wire::Start {
            target: spec.vif,
            kind: wire::StartKind::Initial {
                ssid: b"native",
                hidden: false,
                pmf: true,
                multi_link: Some(wire::MultiLink {
                    association_link: number == 0,
                    multicast_link: false,
                    link_add: false,
                    partners: &[],
                }),
            },
            channel: wire::Channel {
                primary_mhz: freq,
                center_mhz: freq,
                mode: 0,
                flags: 0,
                max_power: 20,
                max_reg_power: 20,
                max_antenna_gain: 0,
            },
            beacon_interval: 100,
            dtim_period: 2,
            beacon_tx_rate: 6,
            streams: STREAMS,
            he_ops: 0,
            cac_duration_ms: 0,
            regdomain: 0,
            mbssid: MBSSID,
            punct_bitmap: 0,
        }),
    )?;
    check(lane.receive(
        spec.vif.radio.boot,
        wire::Event::Started(wire::Started {
            vdev: spec.vif.vdev,
            requestor: 0,
            restart: false,
            status: 0,
            chain_mask: 1,
            smps_mode: 0,
            mac_or_pdev: 0,
            tx_streams: 1,
            rx_streams: 1,
            max_allowed_tx_power: 20,
        }),
    ))?;
    if kind == Kind::Ap {
        let mut head = [0; 36];
        head[0] = 0x80;
        head[4..10].fill(255);
        head[10..16].copy_from_slice(&local);
        head[16..22].copy_from_slice(&local);
        head[32] = 100;
        let frame = check(BeaconTemplate::new(&head, &[]))?;
        let template = check(wireless_ath12k::wmi_beacon::Template::new(
            spec.vif,
            frame,
            &[5, 4, 0, 2, 0, 0],
        ))?;
        publish(&mut lane, Command::Beacon(template))?;
    }
    let bssid = if kind == Kind::Ap {
        local
    } else {
        spec.address
    };
    publish(
        &mut lane,
        Command::Up(wire::Up {
            target: spec.vif,
            aid: u32::from(kind == Kind::Station),
            bssid,
            non_transmitting: None,
        }),
    )?;
    assert_eq!(lane.snapshot().bssid, Some(bssid));
    Ok(lane)
}
fn add_peer(registry: &mut Registry<'_>, station: StationId, spec: LinkSpec) -> Test<LinkId> {
    let id = check(registry.create_link(station, spec))?;
    let create = check(registry.prepare_create(id, wmi_peer::Kind::Default, &mut [0; 36]))?;
    check(registry.publication(create.ticket()))?.commit();
    check(registry.map_link(
        spec.device,
        spec.vif.radio.boot,
        PeerMap {
            vdev: 7,
            address: spec.address,
            peer: 42,
            hardware: None,
        },
    ))?;
    let params = Association {
        nss: 1,
        new_assoc: true,
        mlo: Some(Mlo {
            address: PEER_MLD,
            flags: LinkFlags {
                association: spec.ieee_link == 0,
                ..LinkFlags::default()
            },
            peer_id: Some(17),
            ieee_link: u32::from(spec.ieee_link),
            eml_cap: 0,
            partners: &[],
        }),
        ..Association::default()
    };
    let assoc = check(registry.prepare_associate(id, &params, &mut [0; wmi_assoc::MAX_BYTES]))?;
    check(registry.publication(assoc.ticket()))?.commit();
    check(registry.receive(
        spec.vif.radio.boot,
        peer::WireEvent::Wmi(wmi_peer::Event::Associated(wmi_peer::Address {
            vdev: spec.vif.vdev,
            peer: spec.address,
        })),
    ))?;
    check(registry.activate(id))?;
    Ok(id)
}
fn with_fixture(
    kind: Kind,
    test: impl FnOnce(&mut Registry<'_>, &mut Authority, &mut [Lane; 2], [LinkId; 2]) -> Test,
) -> Test {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 4];
    let mut links = [LinkSlot::default(); 8];
    let mut by_link = vec![None; 2048];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(target(0).radio.boot);
    boots[2] = Some(target(2).radio.boot);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        1024,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let station = check(registry.create_station(PEER_MLD, Mode::HostMld(17)))?;
    let ids = [
        add_peer(&mut registry, station, spec(0))?,
        add_peer(&mut registry, station, spec(1))?,
    ];
    let mut topology = [None; LINK_COUNT];
    for number in [0u8, 1] {
        topology[usize::from(number)] = Some(Link {
            lifetime: nz(100 + u64::from(number)),
            local: address(addr(10 + number))?,
            peer: address(spec(number).address)?,
            channel: Channel {
                band: Band::Ghz5,
                number: 36 + 8 * u16::from(number),
            },
        });
    }
    let mut authority = check(Authority::new(
        Mld {
            device: nz(1),
            interface: nz(2),
            peer: nz(3),
            local: address(LOCAL_MLD)?,
            remote: address(PEER_MLD)?,
        },
        Support {
            add: true,
            delete: true,
            timed: true,
        },
        Clock {
            domain: nz(40),
            hz: nz(1_000_000_000),
        },
        &topology,
    ))?;
    let mut lanes = [lane_up(0, kind)?, lane_up(1, kind)?];
    test(&mut registry, &mut authority, &mut lanes, ids)
}
fn resolve_routes<'a>(
    registry: &'a Registry<'_>,
    a: &'a Authority,
    snapshots: &'a [Snapshot; 2],
    ids: [LinkId; 2],
) -> Test<[AssociationLink<'a>; 2]> {
    Ok([
        check(AssociationLink::resolve(
            a,
            a.id(0).ok_or("link 0")?,
            registry,
            ids[0],
            &snapshots[0],
        ))?,
        check(AssociationLink::resolve(
            a,
            a.id(1).ok_or("link 1")?,
            registry,
            ids[1],
            &snapshots[1],
        ))?,
    ])
}
fn snapshots(lanes: &[Lane; 2]) -> [Snapshot; 2] {
    [lanes[0].snapshot(), lanes[1].snapshot()]
}
const fn query(route: AssociationLink<'_>) -> Query {
    Query {
        binding: route.binding(),
        address: MldAddress::Peer,
    }
}
fn parse_report(bytes: &[u8]) -> Test<Report> {
    check(Report::parse(check(Message::parse(bytes))?))
}
fn cohort<'a, 'b>(
    routes: &'b [AssociationLink<'a>],
) -> impl Iterator<Item = Result<AssociationLink<'a>, Error>> + 'b
where
    'a: 'b,
{
    routes.iter().copied().map(Ok)
}

fn complete_report<'a>(
    slot: &'a mut QuerySlot,
    source: Radio,
    route: AssociationLink<'_>,
    authority: &Authority,
    report: Report,
) -> Result<Completed<'a>, Error> {
    let stamp = slot.receive_report(source, report)?;
    slot.complete(stamp, route, authority)
}
const REPORT: [u8; 56] = [
    6, 0x80, 4, 0, 20, 0, 0x8a, 4, 0, 0, 0, 0, 7, 0, 0, 0, 2, 0, 0, 0, 0, 2, 0, 0, 9, 0, 0, 0, 24,
    0, 0x12, 0, 8, 0, 0x8b, 4, 7, 0, 1, 0, 0x3c, 0x14, 0, 0, 8, 0, 0x8b, 4, 7, 1, 0, 0, 0x64, 0x14,
    0, 0,
];

#[test]
fn original_owner_join_and_role_admission() -> Test {
    for kind in [Kind::Station, Kind::Ap] {
        with_fixture(kind, |registry, a, lanes, ids| {
            let snapshots = snapshots(lanes);
            let routes = resolve_routes(registry, a, &snapshots, ids)?;
            assert!(routes.iter().all(|route| route.is_live()));
            assert_eq!(routes[1].ingress().hardware_link(), 5);
            let link = a.id(0).ok_or("link")?;
            for wrong in [snapshots[0]; 4]
                .into_iter()
                .enumerate()
                .map(|(index, mut snap)| {
                    match index {
                        0 => snap.mld = None,
                        1 => snap.mld = Some(addr(99)),
                        2 => snap.address = addr(98),
                        _ => snap.target.incarnation = nz(90),
                    }
                    snap
                })
            {
                assert!(matches!(
                    AssociationLink::resolve(a, link, registry, ids[0], &wrong),
                    Err(Error::Identity)
                ));
            }
            assert!(matches!(
                AssociationLink::resolve(a, link, registry, ids[1], &snapshots[0]),
                Err(Error::Identity)
            ));
            let mut out = [0xaa; 64];
            let ie = [255, 9, 107, 2, 0, 1, 0, 3, 0, 0, 1];
            let result = routes[0].encode_ap_removal(a, &ie, &mut out);
            if kind == Kind::Ap {
                assert_eq!(check(result)?, 32);
            } else {
                assert_eq!(result, Err(Error::State));
                assert_eq!(out, [0xaa; 64]);
            }
            // A real DOWN commits removal of BSSID, not local MLD identity.
            let target = lanes[0].target();
            publish(&mut lanes[0], Command::Down(target))?;
            let down = lanes[0].snapshot();
            assert_eq!(down.mld, Some(LOCAL_MLD));
            assert_eq!(down.bssid, None);
            let retained = check(AssociationLink::resolve(a, link, registry, ids[0], &down))?;
            assert!(!retained.is_live());
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn exact_publication_and_drain_lifecycle() -> Test {
    with_fixture(Kind::Station, |registry, a, lanes, ids| {
        let snapshot = snapshots(lanes);
        let routes = resolve_routes(registry, a, &snapshot, ids)?;
        let q = query(routes[0]);
        let source = q.binding.vif.radio;
        let mut slot = QuerySlot::new(source);
        let mut out = [0xaa; 20];
        assert_eq!(
            slot.begin(query(routes[1]), cohort(&routes), a, &mut out),
            Err(Error::Identity)
        );
        assert_eq!(
            slot.begin(q, core::iter::empty(), a, &mut out),
            Err(Error::Identity)
        );
        assert_eq!(
            slot.begin(q, [routes[0], routes[0]].into_iter().map(Ok), a, &mut out),
            Err(Error::Identity)
        );
        assert_eq!(out, [0xaa; 20]);
        let first = check(slot.begin(q, cohort(&routes), a, &mut out))?;
        assert_eq!(first.bytes, 20);
        assert_eq!(first.ticket.query(), q);
        let report = parse_report(&REPORT)?;
        assert!(matches!(
            complete_report(&mut slot, source, routes[0], a, report),
            Err(Error::State)
        ));
        assert_eq!(slot.ingress_fenced(first.ticket), Err(Error::State));
        check(slot.cancel_unpublished(first.ticket))?;
        let second = check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket;
        assert_ne!(first.ticket, second);
        assert!(matches!(
            slot.publication(first.ticket, cohort(&routes), a),
            Err(Error::State)
        ));
        assert_eq!(slot.cancel_unpublished(first.ticket), Err(Error::State));
        assert_eq!(slot.abandon(first.ticket), Err(Error::State));
        assert!(matches!(
            slot.publication(second, cohort(&routes[..1]), a),
            Err(Error::Identity)
        ));
        assert!(matches!(
            slot.publication(second, [routes[0], routes[0]].into_iter().map(Ok), a),
            Err(Error::Identity)
        ));
        // A preflight whose staging fails leaves the query prepared.
        {
            let _uncommitted = check(slot.publication(second, cohort(&routes), a))?;
        }
        assert!(matches!(
            complete_report(&mut slot, source, routes[0], a, report),
            Err(Error::State)
        ));
        // Reordering a valid inventory does not change identities.
        check(slot.publication(second, [routes[1], routes[0]].into_iter().map(Ok), a))?.commit();
        assert_eq!(slot.cancel_unpublished(second), Err(Error::State));
        assert!(matches!(
            slot.publication(second, cohort(&routes), a),
            Err(Error::State)
        ));
        assert!(matches!(
            complete_report(&mut slot, lanes[1].target().radio, routes[1], a, report),
            Err(Error::Identity)
        ));
        let completed = check(complete_report(&mut slot, source, routes[0], a, report))?;
        assert_eq!(completed.ticket(), second);
        assert_eq!(completed.report(), &report);
        assert_eq!(check(completed.observe(routes[0], a))?, report.link(0));
        assert_eq!(check(completed.observe(routes[1], a))?, report.link(1));
        assert_eq!(a.live_mask(), 3);
        assert_eq!(slot.ingress_fenced(first.ticket), Err(Error::State));
        assert!(matches!(
            complete_report(&mut slot, source, routes[0], a, report),
            Err(Error::State)
        ));
        assert_eq!(
            slot.begin(q, cohort(&routes), a, &mut out),
            Err(Error::Busy)
        );
        check(slot.ingress_fenced(second))?;
        let third = check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket;
        check(slot.abandon(third))?;
        assert_eq!(slot.cancel_unpublished(third), Err(Error::State));
        assert!(matches!(
            complete_report(&mut slot, source, routes[0], a, report),
            Err(Error::State)
        ));
        assert_eq!(slot.ingress_fenced(second), Err(Error::State));
        check(slot.ingress_fenced(third))?;
        let fourth = check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket;
        check(slot.cancel_unpublished(fourth))?;
        Ok(())
    })
}

#[test]
fn report_requires_original_ingress_radio() -> Test {
    with_fixture(Kind::Station, |registry, a, lanes, ids| {
        let snapshot = snapshots(lanes);
        let routes = resolve_routes(registry, a, &snapshot, ids)?;
        let q = query(routes[0]);
        let source = lanes[0].target().radio;
        let mut slot = QuerySlot::new(source);
        let mut out = [0; 20];
        let ticket = check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket;
        check(slot.publication(ticket, cohort(&routes), a))?.commit();
        let report = parse_report(&REPORT)?;
        // Perfectly matching wire report and resolved VDEV, but ingress
        // belongs to another device, PDEV, or a stale boot generation.
        let wrong_pdev = Radio {
            firmware_pdev: 1,
            ..source
        };
        let stale_boot = Radio {
            boot: BootIdentity {
                generation: nz(7),
                ..source.boot
            },
            ..source
        };
        for foreign in [lanes[1].target().radio, wrong_pdev, stale_boot] {
            assert!(matches!(
                complete_report(&mut slot, foreign, routes[0], a, report),
                Err(Error::Identity)
            ));
        }
        let mut wrong_mld = REPORT;
        wrong_mld[21] = 99;
        assert!(matches!(
            complete_report(&mut slot, source, routes[0], a, parse_report(&wrong_mld)?),
            Err(Error::Identity)
        ));
        let completed = check(complete_report(&mut slot, source, routes[0], a, report))?;
        assert_eq!(completed.ticket(), ticket);
        check(slot.ingress_fenced(ticket))?;
        Ok(())
    })
}

fn replace_peer(registry: &mut Registry<'_>, id: LinkId) -> Test<LinkId> {
    let (station, spec, _) = check(registry.retained_mld_link(id))?;
    check(registry.begin_delete(id))?;
    let delete = check(registry.prepare_delete(id, &mut [0; 20]))?;
    check(registry.publication(delete.ticket()))?.commit();
    check(registry.unmap_link(spec.device, spec.vif.radio.boot, 42))?;
    check(registry.delete_response(
        spec.device,
        spec.vif.radio.boot,
        wmi_peer::Address {
            vdev: spec.vif.vdev,
            peer: spec.address,
        },
    ))?;
    check(registry.retire_link_drained(id))?;
    add_peer(registry, station, spec)
}

#[test]
fn peer_replacement_rejects_stale_query_and_observation_even_with_same_vdev_and_shared_id() -> Test
{
    with_fixture(Kind::Station, |registry, a, lanes, mut ids| {
        let mut slot = QuerySlot::new(lanes[0].target().radio);
        let mut out = [0; 20];
        let ticket = {
            let snapshot = snapshots(lanes);
            let routes = resolve_routes(registry, a, &snapshot, ids)?;
            check(slot.begin(query(routes[0]), cohort(&routes), a, &mut out))?.ticket
        };
        let old = ids[1];
        ids[1] = replace_peer(registry, old)?;
        assert_ne!(old, ids[1]);
        let ticket = {
            let snapshot = snapshots(lanes);
            let routes = resolve_routes(registry, a, &snapshot, ids)?;
            assert!(matches!(
                slot.publication(ticket, cohort(&routes), a),
                Err(Error::Identity)
            ));
            check(slot.cancel_unpublished(ticket))?;
            let next = check(slot.begin(query(routes[0]), cohort(&routes), a, &mut out))?.ticket;
            check(slot.publication(next, cohort(&routes), a))?.commit();
            next
        };
        // Reuse inventory scratch and change the actual partner after publication.
        ids[1] = replace_peer(registry, ids[1])?;
        let snapshot = snapshots(lanes);
        let routes = resolve_routes(registry, a, &snapshot, ids)?;
        let report = parse_report(&REPORT)?;
        let completed = check(complete_report(
            &mut slot,
            lanes[0].target().radio,
            routes[0],
            a,
            report,
        ))?;
        assert_eq!(check(completed.observe(routes[0], a))?, report.link(0));
        assert_eq!(completed.observe(routes[1], a), Err(Error::Identity));
        check(slot.ingress_fenced(ticket))?;
        Ok(())
    })
}

#[test]
fn closed_target_cannot_publish_but_retained_route_can_receive_original_report() -> Test {
    with_fixture(Kind::Station, |registry, a, lanes, ids| {
        let mut slot = QuerySlot::new(lanes[0].target().radio);
        let mut out = [0; 20];
        let (q, ticket) = {
            let snapshot = snapshots(lanes);
            let routes = resolve_routes(registry, a, &snapshot, ids)?;
            let q = query(routes[0]);
            (
                q,
                check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket,
            )
        };
        let target = lanes[0].target();
        let down = check(lanes[0].prepare(Command::Down(target), &mut [0; 12]))?;
        let ticket = {
            let snapshot = snapshots(lanes);
            let routes = resolve_routes(registry, a, &snapshot, ids)?;
            assert!(!routes[0].is_live());
            assert!(matches!(
                slot.publication(ticket, cohort(&routes), a),
                Err(Error::Identity)
            ));
            check(slot.cancel_unpublished(ticket))?;
            assert_eq!(
                slot.begin(q, cohort(&routes), a, &mut out),
                Err(Error::Identity)
            );
            check(lanes[0].cancel(down.ticket))?;
            let snapshot = snapshots(lanes);
            let routes = resolve_routes(registry, a, &snapshot, ids)?;
            let ticket = check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket;
            check(slot.publication(ticket, cohort(&routes), a))?.commit();
            ticket
        };
        publish(&mut lanes[0], Command::Down(target))?;
        check(registry.begin_delete(ids[0]))?;
        let snapshot = snapshots(lanes);
        let routes = resolve_routes(registry, a, &snapshot, ids)?;
        assert!(!routes[0].is_live());
        let mut failure = REPORT;
        failure[8] = 2; // firmware reports VDEV not up
        let r = parse_report(&failure[..28])?;
        let completed = check(complete_report(
            &mut slot,
            lanes[0].target().radio,
            routes[0],
            a,
            r,
        ))?;
        assert_eq!(completed.report().status, 2);
        assert_eq!(check(completed.observe(routes[0], a))?, None);
        check(slot.ingress_fenced(ticket))?;
        assert_eq!(a.live_mask(), 3); // no synthetic shared retirement
        Ok(())
    })
}

#[test]
fn empty_report_is_observation_not_hardware_absence() -> Test {
    with_fixture(Kind::Station, |registry, a, lanes, ids| {
        let snapshot = snapshots(lanes);
        let routes = resolve_routes(registry, a, &snapshot, ids)?;
        let q = query(routes[0]);
        let mut slot = QuerySlot::new(q.binding.vif.radio);
        let mut out = [0; 20];
        let ticket = check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket;
        check(slot.publication(ticket, cohort(&routes), a))?.commit();
        let mut empty = REPORT[..32].to_vec();
        empty[28..32].fill(0);
        let completed = check(complete_report(
            &mut slot,
            lanes[0].target().radio,
            routes[0],
            a,
            parse_report(&empty)?,
        ))?;
        assert_eq!(completed.report().status, 0);
        for route in routes {
            assert_eq!(check(completed.observe(route, a))?, None);
        }
        assert_eq!(a.live_mask(), 3);
        Ok(())
    })
}

// Two identical numeric VDEVs are live on different original firmware
// boots. The management metadata carries hardware rather than IEEE link IDs.
const COUNTDOWN: [u8; 36] = [
    4, 0x80, 4, 0, 4, 0, 0x63, 4, 7, 0, 0, 0, 20, 0, 0x62, 4, 3, 0, 0, 0, 0x78, 0x56, 0x34, 0x12,
    0xef, 0xcd, 0xab, 0x90, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55,
];
const MGMT: [u8; 16] = [1, 0x70, 0, 0, 8, 0, 0x12, 0, 4, 0, 0x61, 4, 7, 5, 0, 0];

#[test]
fn removal_ingress_preserves_original_peer_and_firmware_boot() -> Test {
    with_fixture(Kind::Station, |registry, a, lanes, mut ids| {
        let source = target(2).radio.boot;
        let foreign = target(0).radio.boot;
        let countdown = check(Countdown::parse(check(Message::parse(&COUNTDOWN))?))?;
        let records = check(MgmtCountdowns::parse(check(Message::parse(&MGMT))?))?;
        let original = {
            let snapshots = snapshots(lanes);
            let routes = resolve_routes(registry, a, &snapshots, ids)?;
            let original = routes[1].ingress();
            let notice = check(countdown.notice(source, original, routes[1]))?;
            assert_eq!(notice.id, a.id(1).ok_or("link")?);
            assert_eq!(notice.count, 3);
            assert_eq!(
                countdown.notice(foreign, original, routes[1]),
                Err(Error::Identity)
            );
            assert_eq!(
                countdown.notice(source, original, routes[0]),
                Err(Error::Identity)
            );
            let notice = check(records.notice(source, original, routes[1]))?.ok_or("notice")?;
            assert_eq!(notice.id, a.id(1).ok_or("link")?);
            assert_eq!(notice.count, 0);
            assert_eq!(
                records.notice(foreign, original, routes[1]),
                Err(Error::Identity)
            );
            assert_eq!(
                records.notice(source, original, routes[0]),
                Err(Error::Identity)
            );
            assert_eq!(
                check(records.notice(foreign, routes[0].ingress(), routes[0]))?,
                None
            );
            let mut ieee = MGMT;
            ieee[13] = 1;
            let ieee = check(MgmtCountdowns::parse(check(Message::parse(&ieee))?))?;
            assert_eq!(check(ieee.notice(source, original, routes[1]))?, None);
            let mut duplicate = MGMT.to_vec();
            duplicate[4] = 16;
            duplicate.extend_from_slice(&MGMT[8..]);
            let duplicate = check(MgmtCountdowns::parse(check(Message::parse(&duplicate))?))?;
            assert_eq!(
                duplicate.notice(source, original, routes[1]),
                Err(Error::Wire)
            );
            original
        };
        // The retained shared link, VDEV and wire peer address are unchanged;
        // the actual peer generation is not.
        ids[1] = replace_peer(registry, ids[1])?;
        let snapshots = snapshots(lanes);
        let routes = resolve_routes(registry, a, &snapshots, ids)?;
        assert_eq!(
            countdown.notice(source, original, routes[1]),
            Err(Error::Identity)
        );
        assert_eq!(
            records.notice(source, original, routes[1]),
            Err(Error::Identity)
        );
        assert!(
            countdown
                .notice(source, routes[1].ingress(), routes[1])
                .is_ok()
        );
        Ok(())
    })
}

#[test]
fn zero_countdown_does_not_authorize_resource_retirement() -> Test {
    with_fixture(Kind::Station, |registry, a, lanes, ids| {
        let source = target(2).radio.boot;
        let snapshots = snapshots(lanes);
        let mut zero = COUNTDOWN;
        zero[16] = 0;
        let countdown = check(Countdown::parse(check(Message::parse(&zero))?))?;
        let (original, notice) = {
            let routes = resolve_routes(registry, a, &snapshots, ids)?;
            let original = routes[1].ingress();
            (
                original,
                check(countdown.notice(source, original, routes[1]))?,
            )
        };
        assert_eq!(notice.count, 0);
        assert_eq!(a.live_mask(), 3);
        assert!(a.retire(notice.id).is_err());
        let clock = Clock {
            domain: nz(40),
            hz: nz(1_000_000_000),
        };
        let now = |ticks| CrossTime::point(Stamp { clock, ticks });
        let mut plan = [None; LINK_COUNT];
        plan[1] = Some(Removal {
            id: notice.id,
            deadline: check(Deadline::new(now(20)))?,
        });
        assert_eq!(check(a.announce(a.mld(), nz(1), &plan, now(10), 3))?, 0);
        assert_eq!(check(a.advance(now(20), 3))?, 2);
        assert_eq!(
            a.view(notice.id).ok_or("retained")?.1,
            LinkState::Retiring {
                fenced: false,
                absent: false
            }
        );
        {
            let routes = resolve_routes(registry, a, &snapshots, ids)?;
            assert!(!routes[1].is_live());
            check(countdown.notice(source, original, routes[1]))?;
        }
        assert!(a.retire(notice.id).is_err());
        check(a.fenced(notice.id))?;
        assert!(a.retire(notice.id).is_err());
        check(a.hardware_absent(notice.id))?;
        check(a.retire(notice.id))?;
        assert!(matches!(
            AssociationLink::resolve(a, notice.id, registry, ids[1], &snapshots[1]),
            Err(Error::Identity)
        ));
        Ok(())
    })
}

#[test]
fn queued_report_stamp_cannot_consume_a_replacement_query() -> Test {
    with_fixture(Kind::Station, |registry, a, lanes, ids| {
        let snapshot = snapshots(lanes);
        let routes = resolve_routes(registry, a, &snapshot, ids)?;
        let q = query(routes[0]);
        let source = lanes[0].target().radio;
        let mut slot = QuerySlot::new(source);
        let mut out = [0; 20];
        let first = check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket;
        check(slot.publication(first, cohort(&routes), a))?.commit();
        let report = parse_report(&REPORT)?;
        let queued = check(slot.receive_report(source, report))?;
        assert_eq!(queued.ticket(), first);
        assert_eq!(slot.receive_report(source, report), Err(Error::State));
        assert!(matches!(
            slot.complete(queued, routes[1], a),
            Err(Error::Identity)
        ));
        check(slot.abandon(first))?;
        assert_eq!(
            slot.begin(q, cohort(&routes), a, &mut out),
            Err(Error::Busy)
        );
        check(slot.ingress_fenced(first))?;
        let next = check(slot.begin(q, cohort(&routes), a, &mut out))?.ticket;
        check(slot.publication(next, cohort(&routes), a))?.commit();
        let current = check(slot.receive_report(source, report))?;
        assert!(matches!(
            slot.complete(queued, routes[0], a),
            Err(Error::State)
        ));
        assert_eq!(check(slot.complete(current, routes[0], a))?.ticket(), next);
        check(slot.ingress_fenced(next))?;
        Ok(())
    })
}
