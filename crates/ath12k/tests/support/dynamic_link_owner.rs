// SPDX-License-Identifier: GPL-2.0-only
//! Exercise typed link-info commands through the actual CE and WMI owners.
use super::{
    Backend, HTC_PIPE, PIPE, buffer, check, initialize, peer_map, regulatory_fixture, vdev_create,
    vdev_response, vdev_runtime, vdev_start, with_peer_registry, wmi_fixture,
};
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot, Tx},
    dynamic_link::{
        Error as LinkError, MldAddress, QUERY_CMD, Query, REMOVE_CMD, RouteCohort, RouteInput,
    },
    htc::Endpoint,
    peer::{self, LinkId, LinkSpec, Mode, Registry, StationId},
    transport::{self, Error, Inbound, Transport, VifTarget},
    vdev::Command,
    wmi::MessageId,
    wmi_assoc::{self, Association, LinkFlags, Mlo},
    wmi_peer,
    wmi_vdev::{Kind, MultiLink, StartKind, Up},
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::{
    link_reconfiguration::{Authority, Mld, Support},
    mlme::topology::{Address, LINK_COUNT, Link},
    telemetry::Clock,
};

type Test<T = ()> = Result<T, String>;
const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];
const PEER: [u8; 6] = [2, 0, 0, 0, 0, 1];
const PARTNER_LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 6];
const PARTNER_PEER: [u8; 6] = [2, 0, 0, 0, 0, 2];
const LOCAL_MLD: [u8; 6] = [2, 1, 1, 1, 1, 1];
const PEER_MLD: [u8; 6] = [2, 2, 2, 2, 2, 2];

const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}
fn addr(bytes: [u8; 6]) -> Test<Address> {
    Address::new(bytes).ok_or_else(|| "address".into())
}
fn send(
    transport: &mut Transport,
    reservation: transport::Reservation,
    peers: Option<&mut Registry<'_>>,
) -> Test {
    let endpoint = reservation.header().endpoint;
    let credits = reservation.credits();
    check(transport.published(reservation, peers))?;
    regulatory_fixture::credits_on(
        transport,
        transport.radio_ready().ok_or("ready")?.radio().boot,
        endpoint,
        credits,
    )
}
fn setup_vdev(transport: &mut Transport, endpoint: Endpoint) -> Test<VifTarget> {
    setup_vdev_on(transport, endpoint, LOCAL, PEER)
}

fn setup_vdev_on(
    transport: &mut Transport,
    endpoint: Endpoint,
    local: [u8; 6],
    remote: [u8; 6],
) -> Test<VifTarget> {
    let vif = check(transport.allocate_vdev())?;
    let Command::Create(mut create) = vdev_create(vif) else {
        return Err("create fixture".into());
    };
    create.kind = Kind::Station;
    create.address = local;
    create.mld = Some(LOCAL_MLD);
    create.mbssid.flags = 0;
    let create = check(transport.prepare_vdev(Command::Create(create), None))?;
    send(transport, create.into_reservation(), None)?;
    let Command::Start(mut start) = vdev_start(vif) else {
        return Err("start fixture".into());
    };
    start.kind = StartKind::Initial {
        ssid: b"native",
        hidden: false,
        pmf: true,
        multi_link: Some(MultiLink {
            association_link: local == LOCAL,
            multicast_link: false,
            link_add: false,
            partners: &[],
        }),
    };
    start.mbssid.flags = 0;
    let start = check(transport.prepare_vdev(Command::Start(start), None))?;
    send(transport, start.into_reservation(), None)?;
    let event = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[vif.vdev, 0, 0, 0, 3, 0, 42, 2, 2, 24],
    )?;
    check(transport.receive(vif.radio.boot, 2, &event, None))?;
    let up = check(transport.prepare_vdev(
        Command::Up(Up {
            target: vif,
            aid: 1,
            bssid: remote,
            non_transmitting: None,
        }),
        None,
    ))?;
    send(transport, up.into_reservation(), None)?;
    Ok(vif)
}
fn setup_peer(
    transport: &mut Transport,
    endpoint: Endpoint,
    peers: &mut Registry<'_>,
    vif: VifTarget,
) -> Test<LinkId> {
    let station = check(peers.create_station(PEER_MLD, Mode::HostMld(17)))?;
    setup_peer_on(
        transport,
        endpoint,
        peers,
        station,
        LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 5,
            logical_link: 0,
            ieee_link: 0,
            vif,
            address: PEER,
        },
    )
}

fn setup_peer_on(
    transport: &mut Transport,
    endpoint: Endpoint,
    peers: &mut Registry<'_>,
    station: StationId,
    spec: LinkSpec,
) -> Test<LinkId> {
    let vif = spec.vif;
    let link = check(peers.create_link(station, spec))?;
    let mut scratch = [0; wmi_assoc::MAX_BYTES];
    let create = check(transport.prepare_peer(
        peers,
        peer::Command::Create {
            link,
            kind: wmi_peer::Kind::Default,
        },
        &mut scratch,
    ))?;
    send(transport, create.into_reservation(), Some(peers))?;
    check(transport.receive(
        vif.radio.boot,
        5,
        &peer_map(vif, 11, spec.address)?,
        Some(peers),
    ))?;
    let parameters = Association {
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
    let assoc = check(transport.prepare_peer(
        peers,
        peer::Command::Associate {
            link,
            parameters: &parameters,
        },
        &mut scratch,
    ))?;
    send(transport, assoc.into_reservation(), Some(peers))?;
    let lo = u32::from_le_bytes([
        spec.address[0],
        spec.address[1],
        spec.address[2],
        spec.address[3],
    ]);
    let hi = u32::from(u16::from_le_bytes([spec.address[4], spec.address[5]]));
    let confirmation = vdev_response(
        endpoint,
        MessageId::PEER_ASSOCIATED,
        434,
        &[vif.vdev, lo, hi],
    )?;
    check(transport.receive(vif.radio.boot, 2, &confirmation, Some(peers)))?;
    check(peers.activate(link))?;
    Ok(link)
}
fn authority() -> Test<Authority> {
    authority_for(false)
}

fn authority_for(partner: bool) -> Test<Authority> {
    let mut topology = [None; LINK_COUNT];
    topology[0] = Some(Link {
        lifetime: nz(10),
        local: addr(LOCAL)?,
        peer: addr(PEER)?,
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
    });
    if partner {
        topology[1] = Some(Link {
            lifetime: nz(11),
            local: addr(PARTNER_LOCAL)?,
            peer: addr(PARTNER_PEER)?,
            channel: Channel {
                band: Band::Ghz5,
                number: 36,
            },
        });
    }
    check(Authority::new(
        Mld {
            device: nz(1),
            interface: nz(2),
            peer: nz(3),
            local: addr(LOCAL_MLD)?,
            remote: addr(PEER_MLD)?,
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
    ))
}
fn response(endpoint: Endpoint, vif: VifTarget) -> Test<Vec<u8>> {
    report(endpoint, vif, None)
}

fn report(endpoint: Endpoint, vif: VifTarget, partner: Option<VifTarget>) -> Test<Vec<u8>> {
    let mut payload = vec![6, 0x80, 4, 0, 20, 0, 0x8a, 4, 0, 0, 0, 0];
    payload.extend_from_slice(&vif.vdev.to_le_bytes());
    payload.extend_from_slice(&PEER_MLD);
    payload.extend_from_slice(&[
        0,
        0,
        9,
        0,
        0,
        0,
        if partner.is_some() { 24 } else { 12 },
        0,
        0x12,
        0,
        8,
        0,
        0x8b,
        4,
    ]);
    payload.extend_from_slice(&[check(u8::try_from(vif.vdev))?, 0, 1, 0, 0x3c, 0x14, 0, 0]);
    if let Some(partner) = partner {
        payload.extend_from_slice(&[
            8,
            0,
            0x8b,
            4,
            check(u8::try_from(partner.vdev))?,
            1,
            0,
            0,
            0x6c,
            0x14,
            0,
            0,
        ]);
    }
    wmi_fixture::htc_event(endpoint, &payload)
}
fn pending(
    frame: transport::ScratchFrame<wireless_ath12k::dynamic_link::Ticket>,
) -> Test<Option<ce_owner::HtcSend<u32>>> {
    let len = check(u16::try_from(frame.bytes() + 8))?;
    Ok(Some(ce_owner::HtcSend {
        buffer: buffer(99, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    }))
}

fn with_query(
    test: impl FnOnce(
        &mut Transport,
        Endpoint,
        &mut Registry<'_>,
        &Authority,
        RouteInput<'_>,
        Query,
    ) -> Test,
) -> Test {
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = vdev_runtime()?;
        let vif = setup_vdev(&mut transport, endpoint)?;
        let link = setup_peer(&mut transport, endpoint, peers, vif)?;
        let authority = authority()?;
        let snapshot = check(transport.vdev_snapshot(vif))?;
        let route = RouteInput {
            link: authority.id(0).ok_or("link")?,
            peer: link,
            vif: &snapshot,
        };
        let query = Query {
            binding: check(route.resolve(&authority, peers))?.binding(),
            address: MldAddress::Peer,
        };
        test(&mut transport, endpoint, peers, &authority, route, query)
    })
}

fn local_cohort<'a>(query: Query, routes: &'a [RouteInput<'a>]) -> Test<RouteCohort<'a>> {
    check(RouteCohort::verify(query.binding.vif.radio, routes, |_| {
        Err(LinkError::Identity)
    }))
}

#[test]
fn link_query_generic_publication_and_credit_rollback() -> Test {
    with_query(|transport, endpoint, peers, authority, route, query| {
        let routes = [route];
        for command in [QUERY_CMD, REMOVE_CMD] {
            assert_eq!(
                transport.prepare(endpoint, &command.to_le_bytes()).err(),
                Some(Error::ControlState)
            );
        }
        let available = transport.available(endpoint);
        let mut scratch = [0; 20];
        let cancelled = check(transport.prepare_link_query(
            query,
            &local_cohort(query, &routes)?,
            peers,
            authority,
            &mut scratch,
        ))?;
        let rejected = transport
            .published(cancelled.into_reservation(), None)
            .err()
            .ok_or("generic publication")?;
        assert_eq!(rejected.reason, Error::InvalidReservation);
        check(transport.cancel(rejected.reservation, None))?;
        assert_eq!(transport.available(endpoint), available);
        // Exhaust the endpoint without inventing a firmware response.
        let mut held = Vec::new();
        for _ in 0..available {
            held.push(check(transport.prepare(endpoint, &[0; 4]))?);
        }
        assert!(matches!(
            transport.prepare_link_query(
                query,
                &local_cohort(query, &routes)?,
                peers,
                authority,
                &mut scratch
            ),
            Err(Error::NoCredits { .. })
        ));
        for reservation in held {
            check(transport.cancel(reservation, None))?;
        }
        let retry = check(transport.prepare_link_query(
            query,
            &local_cohort(query, &routes)?,
            peers,
            authority,
            &mut scratch,
        ))?;
        check(transport.cancel(retry.into_reservation(), None))?;
        assert_eq!(transport.available(endpoint), available);
        Ok(())
    })
}

#[test]
fn link_query_ce_publication_and_stamped_ingress_share_one_owner() -> Test {
    with_query(|transport, endpoint, peers, authority, route, query| {
        let routes = [route];
        let report = response(endpoint, route.vif.target)?;
        let mut scratch = [0; 20];
        let frame = check(transport.prepare_link_query(
            query,
            &local_cohort(query, &routes)?,
            peers,
            authority,
            &mut scratch,
        ))?;
        let ticket = frame.ticket();
        assert_eq!(&scratch[..4], &QUERY_CMD.to_le_bytes());
        let credits = transport.reserved(endpoint);
        let mut pending = [pending(frame)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        assert_eq!(
            transport.receive(PIPE.boot, 2, &report, None),
            Err(Error::DynamicLink(LinkError::State))
        );
        assert!(
            tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
                .is_err()
        );
        backend.fail(true);
        assert_eq!(
            check(transport.publish_link_query(
                ticket,
                &local_cohort(query, &routes)?,
                peers,
                authority,
                |transport| tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
            ))?,
            Err(IoError::Io("write"))
        );
        assert!(pending[0].is_some());
        assert_eq!(transport.reserved(endpoint), credits);
        assert_eq!(
            transport.receive(PIPE.boot, 2, &report, None),
            Err(Error::DynamicLink(LinkError::State))
        );
        backend.fail(false);
        assert_eq!(
            check(check(transport.publish_link_query(
                ticket,
                &local_cohort(query, &routes)?,
                peers,
                authority,
                |transport| tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
            ))?)?,
            1
        );
        assert!(pending[0].is_none());
        assert_eq!(transport.reserved(endpoint), 0);
        assert!(transport.link_query_awaiting(ticket));
        assert_eq!(
            transport.link_query_ingress_fenced(ticket),
            Err(Error::DynamicLink(LinkError::State))
        );
        backend.remote(4);
        assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("complete")?
                .into_owner(),
            99
        );
        let Inbound::LinkQueryReport {
            stamp,
            poll_tx_pipe,
        } = check(transport.receive(PIPE.boot, 2, &report, None))?
        else {
            return Err("link report was not stamped at WMI ingress".into());
        };
        assert_eq!(stamp.ticket(), ticket);
        assert!(!transport.link_query_awaiting(ticket));
        assert_eq!(poll_tx_pipe, HTC_PIPE.pipe);
        // DMA completion and a stamped firmware reply do not retire the
        // response route while the original report is still unconsumed.
        assert_eq!(
            transport.link_query_ingress_fenced(ticket),
            Err(Error::DynamicLink(LinkError::State))
        );
        assert_eq!(
            transport.receive(PIPE.boot, 2, &report, None),
            Err(Error::DynamicLink(LinkError::State))
        );
        verify_report_retirement(transport, peers, authority, route, query, stamp)
    })
}

#[test]
fn link_and_sawf_publication_owners_cannot_enter_each_others_scope() -> Test {
    use super::sawf_fixture;
    use wireless_ath12k::sawf;
    with_query(|transport, endpoint, peers, authority, route, query| {
        let routes = [route];
        let cohort = local_cohort(query, &routes)?;
        let mut scratch = [0; 20];
        let query_frame =
            check(transport.prepare_link_query(query, &cohort, peers, authority, &mut scratch))?;
        let query_ticket = query_frame.ticket();

        let original = check(peers.live_link(route.peer))?;
        let binding = sawf::Binding {
            route: original,
            interface: original.spec.vif.incarnation,
            peer: original.station.generation(),
        };
        let (policy, install) = sawf_fixture::admit(binding)?;
        let entry = sawf_fixture::entry(&policy, install)?;
        let mut classes = sawf_fixture::class_table(NonZeroU64::MIN, PIPE.boot)?;
        let consumer = check(classes.attach(peers, binding, entry, sawf::Extras::default()))?;
        let class_frame = check(transport.prepare_sawf_class(&mut classes, consumer.class()))?
            .ok_or("class frame")?;
        let class_ticket = class_frame.ticket();
        let before = (transport.available(endpoint), transport.reserved(endpoint));

        // Both independently legitimate authorities exist; neither may
        // enter the other's exclusive scope or consume its original owner.
        let mut called = false;
        check(transport.publish_link_query(
            query_ticket,
            &cohort,
            peers,
            authority,
            |transport| {
                assert_eq!(
                    transport.publish_sawf_class(&mut classes, class_ticket, |_| {
                        called = true;
                    }),
                    Err(Error::InvalidReservation)
                );
            },
        ))?;
        check(
            transport.publish_sawf_class(&mut classes, class_ticket, |transport| {
                assert_eq!(
                    transport.publish_link_query(query_ticket, &cohort, peers, authority, |_| {
                        called = true;
                    }),
                    Err(Error::InvalidReservation)
                );
            }),
        )?;
        assert!(!called);
        assert_eq!(
            (transport.available(endpoint), transport.reserved(endpoint)),
            before
        );
        assert!(!transport.link_query_awaiting(query_ticket));
        assert_eq!(classes.submitted(consumer), Ok(false));

        check(transport.cancel(query_frame.into_reservation(), None))?;
        check(transport.cancel_sawf_class(&mut classes, class_frame.into_reservation()))?;
        assert_eq!(transport.reserved(endpoint), 0);
        Ok(())
    })
}

#[test]
fn link_publication_scope_rejects_unrelated_singletons_and_armed_retirement() -> Test {
    with_query(|transport, endpoint, peers, authority, route, query| {
        let routes = [route];
        let cohort = local_cohort(query, &routes)?;
        let mut scratch = [0; 20];
        let frame =
            check(transport.prepare_link_query(query, &cohort, peers, authority, &mut scratch))?;
        let ticket = frame.ticket();
        let mut query_pending = pending(frame)?;
        let mut echo = super::vdev_packet(check(transport.prepare_echo())?, 42)?;
        let credits = transport.reserved(endpoint);
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            Backend::default(),
            &mut slots,
        ))))?;
        let rejected = Err(IoError::Owner(ce_owner::Error::Transport(
            Error::InvalidReservation,
        )));
        assert_eq!(
            check(
                transport.publish_link_query(ticket, &cohort, peers, authority, |transport| {
                    tx.submit_htc(HTC_PIPE, transport, core::slice::from_mut(&mut echo), None)
                })
            )?,
            rejected
        );
        let mut send = echo.take().ok_or("echo retained")?;
        send.reservation = check(check(transport.publish_link_query(
            ticket,
            &cohort,
            peers,
            authority,
            |transport| {
                let error = transport
                    .published(send.reservation, None)
                    .err()
                    .ok_or("unrelated direct retirement accepted")?;
                assert_eq!(error.reason, Error::InvalidReservation);
                Ok::<_, String>(error.reservation)
            },
        ))?)?;
        let mut query_send = query_pending.take().ok_or("query retained")?;
        query_send.reservation = check(check(transport.publish_link_query(
            ticket,
            &cohort,
            peers,
            authority,
            |transport| {
                let error = transport
                    .cancel(query_send.reservation, None)
                    .err()
                    .ok_or("armed cancellation accepted")?;
                assert_eq!(error.reason, Error::InvalidReservation);
                Ok::<_, String>(error.reservation)
            },
        ))?)?;
        let mut batch = [Some(query_send), Some(send)];
        for _ in 0..2 {
            assert_eq!(
                check(transport.publish_link_query(
                    ticket,
                    &cohort,
                    peers,
                    authority,
                    |transport| { tx.submit_htc(HTC_PIPE, transport, &mut batch, None) }
                ))?,
                rejected
            );
            assert_eq!(transport.reserved(endpoint), credits);
            batch.swap(0, 1);
        }
        let echo = batch[1].take().ok_or("echo retained")?;
        check(transport.cancel(echo.reservation, None))?;
        assert_eq!(
            check(check(transport.publish_link_query(
                ticket,
                &cohort,
                peers,
                authority,
                |transport| { tx.submit_htc(HTC_PIPE, transport, &mut batch[..1], None) }
            ))?)?,
            1
        );
        assert!(transport.link_query_awaiting(ticket));
        assert_eq!(transport.reserved(endpoint), 0);
        Ok(())
    })
}

#[test]
fn echo_receipt_does_not_retire_an_unqualified_link_response_route() -> Test {
    with_query(|transport, endpoint, peers, authority, route, query| {
        let routes = [route];
        let cohort = local_cohort(query, &routes)?;
        let mut scratch = [0; 20];
        let frame =
            check(transport.prepare_link_query(query, &cohort, peers, authority, &mut scratch))?;
        let ticket = frame.ticket();
        let mut query_pending = [pending(frame)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend,
            &mut slots,
        ))))?;
        assert_eq!(
            check(check(transport.publish_link_query(
                ticket,
                &cohort,
                peers,
                authority,
                |transport| tx.submit_htc(HTC_PIPE, transport, &mut query_pending, None)
            ))?)?,
            1
        );

        // Send a real echo after the query on the same CE owner. Ingress
        // is deliberately reordered: the firmware ordering contract is not
        // qualified, so a valid echo receipt cannot stand in for that fence.
        let echo = check(transport.prepare_echo())?;
        let echo_ticket = echo.ticket();
        assert_eq!(echo_ticket.endpoint(), endpoint);
        let mut echo_pending = [super::vdev_packet(echo, 42)?];
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, transport, &mut echo_pending, None))?,
            1
        );
        let mut payload = [1, 0xd0, 1, 0, 4, 0, 0x36, 0, 0, 0, 0, 0];
        payload[8..].copy_from_slice(&echo_ticket.cookie().get().to_le_bytes());
        let reply = wmi_fixture::htc_event(endpoint, &payload)?;
        let Inbound::Echo {
            receipt: Some(receipt),
            poll_tx_pipe,
        } = check(transport.receive(PIPE.boot, 2, &reply, None))?
        else {
            return Err("echo receipt".into());
        };
        assert_eq!(receipt.ticket(), echo_ticket);
        assert_eq!(poll_tx_pipe, HTC_PIPE.pipe);
        assert_eq!(transport.take_echo_receipt(echo_ticket), Some(receipt));
        assert!(transport.link_query_awaiting(ticket));
        assert_eq!(
            transport.link_query_ingress_fenced(ticket),
            Err(Error::DynamicLink(LinkError::State))
        );

        let report = response(endpoint, route.vif.target)?;
        let Inbound::LinkQueryReport { stamp, .. } =
            check(transport.receive(PIPE.boot, 2, &report, None))?
        else {
            return Err("delayed link report".into());
        };
        assert_eq!(stamp.ticket(), ticket);
        verify_report_retirement(transport, peers, authority, route, query, stamp)
    })
}

fn verify_report_retirement(
    transport: &mut Transport,
    peers: &Registry<'_>,
    authority: &Authority,
    route: RouteInput<'_>,
    query: Query,
    stamp: wireless_ath12k::dynamic_link::ReportStamp,
) -> Test {
    let routes = [route];
    let ticket = stamp.ticket();
    let mut scratch = [0; 20];
    let completed = check(transport.complete_link_query(
        stamp,
        local_cohort(query, &routes)?,
        peers,
        authority,
    ))?;
    assert_eq!(completed.ticket(), ticket);
    assert_eq!(
        check(completed.observe(route.link))?
            .ok_or("link info")?
            .frequency_mhz,
        5180
    );
    assert_eq!(
        transport
            .prepare_link_query(
                query,
                &local_cohort(query, &routes)?,
                peers,
                authority,
                &mut scratch
            )
            .err(),
        Some(Error::DynamicLink(LinkError::Busy))
    );
    check(transport.link_query_ingress_fenced(ticket))?;
    let next = check(transport.prepare_link_query(
        query,
        &local_cohort(query, &routes)?,
        peers,
        authority,
        &mut scratch,
    ))?;
    assert_ne!(next.ticket(), ticket);
    assert_eq!(
        transport.link_query_ingress_fenced(ticket),
        Err(Error::DynamicLink(LinkError::State))
    );
    assert!(matches!(
        transport.complete_link_query(stamp, local_cohort(query, &routes)?, peers, authority),
        Err(Error::DynamicLink(LinkError::State))
    ));
    check(transport.cancel(next.into_reservation(), None))?;
    Ok(())
}

fn partner_cohort<'a>(
    query: Query,
    routes: &'a [RouteInput<'a>],
    partner: &Transport,
) -> Result<RouteCohort<'a>, LinkError> {
    RouteCohort::verify(query.binding.vif.radio, routes, |target| {
        partner
            .vdev_snapshot(target)
            .map_err(|_| LinkError::Identity)
    })
}

fn with_partner_query(
    test: impl FnOnce(
        &mut Transport,
        &mut Transport,
        Endpoint,
        &mut Registry<'_>,
        &Authority,
        [RouteInput<'_>; 2],
        Query,
    ) -> Test,
) -> Test {
    use wireless_ath12k::{
        peer::{Generations, LinkSlot, MLD_COUNT, StationSlot},
        platform_lifecycle::MAX_DEVICES,
    };
    let second_boot = transport::BootIdentity {
        device: PIPE.boot.device.saturating_add(1),
        ..PIPE.boot
    };
    let (mut first, endpoint) = vdev_runtime()?;
    let (mut second, second_endpoint) = super::vdev_runtime_on(second_boot, 6)?;
    let first_vif = setup_vdev(&mut first, endpoint)?;
    let second_vif = setup_vdev_on(&mut second, second_endpoint, PARTNER_LOCAL, PARTNER_PEER)?;
    assert_eq!(first_vif.vdev, second_vif.vdev);
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    boots[2] = Some(second_boot);
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 4];
    let mut links = [LinkSlot::default(); 4];
    let mut by_link = [None; 128];
    let mut by_mld = [None; MLD_COUNT];
    let mut peers = check(Registry::new(
        &mut generations,
        boots,
        64,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let station = check(peers.create_station(PEER_MLD, Mode::HostMld(17)))?;
    let first_link = setup_peer_on(
        &mut first,
        endpoint,
        &mut peers,
        station,
        LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 5,
            logical_link: 0,
            ieee_link: 0,
            vif: first_vif,
            address: PEER,
        },
    )?;
    let second_link = setup_peer_on(
        &mut second,
        second_endpoint,
        &mut peers,
        station,
        LinkSpec {
            device: 2,
            pdev: 0,
            hardware_link: 6,
            logical_link: 1,
            ieee_link: 1,
            vif: second_vif,
            address: PARTNER_PEER,
        },
    )?;
    let authority = authority_for(true)?;
    let a = check(first.vdev_snapshot(first_vif))?;
    let b = check(second.vdev_snapshot(second_vif))?;
    let routes = [
        RouteInput {
            link: authority.id(0).ok_or("first link")?,
            peer: first_link,
            vif: &a,
        },
        RouteInput {
            link: authority.id(1).ok_or("partner link")?,
            peer: second_link,
            vif: &b,
        },
    ];
    let query = Query {
        binding: check(routes[0].resolve(&authority, &peers))?.binding(),
        address: MldAddress::Peer,
    };
    test(
        &mut first,
        &mut second,
        endpoint,
        &mut peers,
        &authority,
        routes,
        query,
    )
}

#[test]
fn link_query_partner_route_is_rechecked_before_publication_and_consumption() -> Test {
    with_partner_query(|first, second, endpoint, peers, authority, routes, query| {
        let target = routes[1].vif.target;
        let mut scratch = [0; 20];
        let frame = check(first.prepare_link_query(
            query,
            &check(partner_cohort(query, &routes, second))?,
            peers,
            authority,
            &mut scratch,
        ))?;
        let ticket = frame.ticket();
        let change = check(second.prepare_vdev(Command::Down(target), Some(peers)))?;
        assert!(matches!(
            partner_cohort(query, &routes, second),
            Err(LinkError::Identity)
        ));
        check(second.cancel(change.into_reservation(), Some(peers)))?;
        let mut pending = [pending(frame)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend,
            &mut slots,
        ))))?;
        assert_eq!(
            check(check(first.publish_link_query(
                ticket,
                &check(partner_cohort(query, &routes, second))?,
                peers,
                authority,
                |transport| tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
            ))?)?,
            1
        );
        let Inbound::LinkQueryReport { stamp, .. } = check(first.receive(
            PIPE.boot,
            2,
            &report(endpoint, routes[0].vif.target, Some(target))?,
            None,
        ))?
        else {
            return Err("link report".into());
        };
        let change = check(second.prepare_vdev(Command::Down(target), Some(peers)))?;
        send(second, change.into_reservation(), Some(peers))?;
        assert!(matches!(
            partner_cohort(query, &routes, second),
            Err(LinkError::Identity)
        ));
        // A missing partner is not silently replaced by the identical local wire VDEV.
        assert!(local_cohort(query, &routes).is_err());
        let fresh = check(second.vdev_snapshot(target))?;
        let current = [
            routes[0],
            RouteInput {
                vif: &fresh,
                ..routes[1]
            },
        ];
        let completed = check(first.complete_link_query(
            stamp,
            check(partner_cohort(query, &current, second))?,
            peers,
            authority,
        ))?;
        assert_eq!(completed.ticket(), ticket);
        let observed = check(completed.observe(current[1].link))?.ok_or("partner report")?;
        assert_eq!(observed.frequency_mhz, 5228);
        assert_eq!(
            observed.activity,
            wireless_ath12k::dynamic_link::Activity::Inactive
        );
        let mut stale_id = current[1].link;
        stale_id.lifetime = stale_id.lifetime.saturating_add(1);
        assert_eq!(completed.observe(stale_id), Err(LinkError::Identity));
        assert!(check(completed.observe(current[0].link))?.is_some());
        Ok(())
    })
}
