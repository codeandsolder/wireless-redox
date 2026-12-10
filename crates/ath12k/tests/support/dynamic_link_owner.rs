// SPDX-License-Identifier: GPL-2.0-only
//! Exercise typed link-info commands through the actual CE and WMI owners.
use super::{
    Backend, HTC_PIPE, PIPE, buffer, check, initialize, peer_map, regulatory_fixture, vdev_create,
    vdev_response, vdev_runtime, vdev_start, with_peer_registry, wmi_fixture,
};
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot, Tx},
    dynamic_link::{Error as LinkError, MldAddress, QUERY_CMD, Query, REMOVE_CMD, RouteInput},
    htc::Endpoint,
    peer::{self, LinkId, LinkSpec, Mode, Registry},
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
    regulatory_fixture::credits(transport, endpoint, credits)
}
fn setup_vdev(transport: &mut Transport, endpoint: Endpoint) -> Test<VifTarget> {
    let vif = check(transport.allocate_vdev())?;
    let Command::Create(mut create) = vdev_create(vif) else {
        return Err("create fixture".into());
    };
    create.kind = Kind::Station;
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
            association_link: true,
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
    check(transport.receive(PIPE.boot, 2, &event, None))?;
    let up = check(transport.prepare_vdev(
        Command::Up(Up {
            target: vif,
            aid: 1,
            bssid: PEER,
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
    let link = check(peers.create_link(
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
    ))?;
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
    check(transport.receive(PIPE.boot, 5, &peer_map(vif, 11, PEER)?, Some(peers)))?;
    let parameters = Association {
        nss: 1,
        new_assoc: true,
        mlo: Some(Mlo {
            address: PEER_MLD,
            flags: LinkFlags {
                association: true,
                ..LinkFlags::default()
            },
            peer_id: Some(17),
            ieee_link: 0,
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
    let confirmation = vdev_response(
        endpoint,
        MessageId::PEER_ASSOCIATED,
        434,
        &[vif.vdev, 2, 0x0100],
    )?;
    check(transport.receive(PIPE.boot, 2, &confirmation, Some(peers)))?;
    check(peers.activate(link))?;
    Ok(link)
}
fn authority() -> Test<Authority> {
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
    let mut payload = vec![6, 0x80, 4, 0, 20, 0, 0x8a, 4, 0, 0, 0, 0];
    payload.extend_from_slice(&vif.vdev.to_le_bytes());
    payload.extend_from_slice(&PEER_MLD);
    payload.extend_from_slice(&[0, 0, 9, 0, 0, 0, 12, 0, 0x12, 0, 8, 0, 0x8b, 4]);
    payload.extend_from_slice(&[check(u8::try_from(vif.vdev))?, 0, 1, 0, 0x3c, 0x14, 0, 0]);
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
        let cancelled =
            check(transport.prepare_link_query(query, &routes, peers, authority, &mut scratch))?;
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
            transport.prepare_link_query(query, &routes, peers, authority, &mut scratch),
            Err(Error::NoCredits { .. })
        ));
        for reservation in held {
            check(transport.cancel(reservation, None))?;
        }
        let retry =
            check(transport.prepare_link_query(query, &routes, peers, authority, &mut scratch))?;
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
        let frame =
            check(transport.prepare_link_query(query, &routes, peers, authority, &mut scratch))?;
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
            check(
                transport.publish_link_query(ticket, &routes, peers, authority, |transport| tx
                    .submit_htc(HTC_PIPE, transport, &mut pending, None))
            )?,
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
                &routes,
                peers,
                authority,
                |transport| tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
            ))?)?,
            1
        );
        assert!(pending[0].is_none());
        assert_eq!(transport.reserved(endpoint), 0);
        assert!(transport.link_query_awaiting(ticket));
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
        assert_eq!(
            transport.receive(PIPE.boot, 2, &report, None),
            Err(Error::DynamicLink(LinkError::State))
        );
        let completed = check(transport.complete_link_query(stamp, routes[0], peers, authority))?;
        assert_eq!(completed.ticket(), ticket);
        assert_eq!(
            check(completed.observe(check(routes[0].resolve(authority, peers))?, authority))?
                .ok_or("link info")?
                .frequency_mhz,
            5180
        );
        assert_eq!(
            transport
                .prepare_link_query(query, &routes, peers, authority, &mut scratch)
                .err(),
            Some(Error::DynamicLink(LinkError::Busy))
        );
        check(transport.link_query_ingress_fenced(ticket))?;
        let next =
            check(transport.prepare_link_query(query, &routes, peers, authority, &mut scratch))?;
        assert_ne!(next.ticket(), ticket);
        assert!(matches!(
            transport.complete_link_query(stamp, routes[0], peers, authority),
            Err(Error::DynamicLink(LinkError::State))
        ));
        check(transport.cancel(next.into_reservation(), None))?;
        Ok(())
    })
}
