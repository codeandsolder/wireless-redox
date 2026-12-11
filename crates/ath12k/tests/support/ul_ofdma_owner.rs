// SPDX-License-Identifier: GPL-2.0-only
use super::{
    Backend, HTC_PIPE, PIPE, beacon_owner, check, initialize, mapped_association_peer,
    publish_vdev_start, publish_vdev_up, receive_frame, regulatory_fixture, vdev_create,
    vdev_packet, vdev_response, vdev_runtime_with_ul, with_peer_registry, wmi_fixture,
};
use core::num::{NonZeroU8, NonZeroU16, NonZeroU64};
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot},
    htc::Endpoint,
    peer::{self, Registry, Resolved},
    transport::{self, Transport, VifTarget},
    ul_ofdma::{
        self, Admission, Error, Phase, RateCodes, Request, Route, Su, Ticket, Trigger, User,
    },
    wmi::MessageId,
    wmi_assoc::Association,
    wmi_vdev::Kind,
};
use wireless_ieee80211::phy::{Bandwidth, Ru};
use wireless_mac80211::{
    telemetry::{Clock, Scope, Stamp},
    tx_mode::{BasicRu, Channel, Identity, Part, Placement},
    tx_scheduler::Ac,
};

const ONE: NonZeroU64 = NonZeroU64::MIN;
const CLOCK: Clock = Clock {
    domain: ONE,
    hz: ONE.saturating_add(999_999_999),
};
const PARTS: [Part; 1] = [Part {
    size: BasicRu::R242,
    ordinal: 0,
}];
const SU: Su = Su {
    count: NonZeroU8::MIN,
    length: NonZeroU16::MIN.saturating_add(1022),
    mcs: 9,
    nss_code: 2,
    target_rssi: -65,
};

const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: CLOCK,
        ticks,
    }
}

fn runtime(
    peers: &mut Registry<'_>,
    manual_ul: bool,
) -> Result<(Transport, Endpoint, VifTarget, Resolved), String> {
    let (mut transport, endpoint) = vdev_runtime_with_ul(manual_ul)?;
    let vif = check(transport.allocate_vdev())?;
    let credits = transport.available(endpoint);
    let create = check(transport.prepare_vdev(vdev_create(vif), Some(peers)))?;
    check(transport.published(create.into_reservation(), Some(peers)))?;
    publish_vdev_start(&mut transport, vif, endpoint)?;
    beacon_owner::publish_fixture(&mut transport, vif)?;
    publish_vdev_up(&mut transport, vif)?;
    let returned = credits - transport.available(endpoint);
    regulatory_fixture::credits(&mut transport, endpoint, returned)?;
    let link = mapped_association_peer(&mut transport, peers, vif)?;
    let returned = credits - transport.available(endpoint);
    regulatory_fixture::credits(&mut transport, endpoint, returned)?;
    associate(&mut transport, endpoint, peers, vif, link, true)?;
    check(peers.activate(link))?;
    let resolved = check(peers.live_link(link))?;
    Ok((transport, endpoint, vif, resolved))
}

fn associate(
    transport: &mut Transport,
    endpoint: Endpoint,
    peers: &mut Registry<'_>,
    vif: VifTarget,
    link: peer::LinkId,
    new_assoc: bool,
) -> Result<(), String> {
    let parameters = Association {
        nss: 2,
        new_assoc,
        ..Association::default()
    };
    let frame = check(transport.prepare_peer(
        peers,
        peer::Command::Associate {
            link,
            parameters: &parameters,
        },
        &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES],
    ))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    let event = vdev_response(
        endpoint,
        MessageId::PEER_ASSOCIATED,
        434,
        &[vif.vdev, 2, 0x0100],
    )?;
    check(transport.receive(PIPE.boot, 2, &event, Some(peers)))?;
    regulatory_fixture::credits(transport, endpoint, credits)?;
    Ok(())
}

const fn user(peer: Resolved) -> User<'static> {
    User {
        peer,
        scope: Scope {
            device: ONE,
            radio: ONE,
            interface: Some(ONE),
            link: Some(ONE),
            peer: Some(ONE),
        },
        placement: Placement::Ru {
            shape: Ru::R242,
            parts: &PARTS,
        },
        admission: Admission::Qualified,
        rates: RateCodes {
            mcs: 1 << 9,
            nss: 1 << 2,
        },
    }
}

const fn request<'a>(vif: VifTarget, users: &'a [User<'a>], generation: NonZeroU64) -> Request<'a> {
    Request {
        route: Route {
            vif,
            identity: Identity {
                device: ONE,
                radio: ONE,
                interface: ONE,
                channel: ONE,
                chains: ONE,
                geometry: ONE,
                policy: ONE,
            },
            channel: Channel {
                width: Bandwidth::M80,
                primary: 0,
                punctured: 0,
            },
        },
        generation,
        role: Kind::Ap,
        admission: Admission::Qualified,
        ac: Ac::Voice,
        trigger: Trigger::Su(SU),
        users,
        timeout_ns: ONE.saturating_add(99),
    }
}

fn feedback(endpoint: Endpoint, vif: VifTarget) -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    for word in [
        0x4d001_u32,
        0x048e_0018,
        vif.vdev,
        0,
        1,
        0,
        0,
        0,
        0x0013_0008,
        2,
        0x0100,
    ] {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    wmi_fixture::htc_event(endpoint, &payload)
}

fn rx(endpoint: Endpoint, vif: VifTarget) -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    for word in [
        0x4d002_u32,
        0x0496_0010,
        vif.vdev,
        (-57_i32).cast_unsigned(),
        0,
        2,
        0x0012_0030,
        0x0495_002c,
        2,
        0x0100,
        1 | (9 << 1) | (2 << 6),
        (-56_i32).cast_unsigned(),
        (-59_i32).cast_unsigned(),
        0,
        0,
        0,
        0,
        0,
        0,
    ] {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    wmi_fixture::htc_event(endpoint, &payload)
}

fn observe(
    transport: &mut Transport,
    peers: &mut Registry<'_>,
    ticket: Ticket,
    time: u64,
    packet: &[u8],
) -> Result<ul_ofdma::Event, transport::Error> {
    let received = transport.receive(PIPE.boot, 2, packet, Some(peers))?;
    transport.observe_ul_ofdma(ticket, stamp(time), received, peers)
}

fn receive_notice(
    transport: &mut Transport,
    peers: &mut Registry<'_>,
    time: u64,
    packet: Vec<u8>,
) -> Result<wireless_ath12k::htc_ingress::Event, String> {
    use wireless_ath12k::htc_ingress::Event;
    let length = u16::try_from(packet.len()).map_err(|error| error.to_string())?;
    let payload = packet[8..].to_vec();
    let received = receive_frame(ce_owner::Identity { pipe: 2, ..PIPE }, packet, length)?;
    let cpu = check(received.sync(|bytes, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(bytes)))?;
    let mut clock_sampled = false;
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    let mut group = wireless_ath12k::dynamic_link::group_probe::GroupProbe::new(&check(
        wireless_ath12k::platform_lifecycle::Inventory::new(&boots),
    )?);
    let delivered = wireless_ath12k::htc_ingress::receive_runtime(
        transport,
        cpu,
        Some(peers),
        &mut group,
        || {
            clock_sampled = true;
            stamp(time)
        },
    );
    let event = check(delivered.result())?;
    match event {
        Event::UlOfdma {
            payload: extent, ..
        } => {
            assert_eq!(extent.bytes(delivered.owner()), Some(payload.as_slice()));
            assert!(clock_sampled);
        }
        Event::Twt {
            payload: extent, ..
        } => {
            assert_eq!(extent.bytes(delivered.owner()), Some(payload.as_slice()));
            assert!(!clock_sampled);
        }
        Event::ClockSnapshot { .. } | Event::MloOffset { .. } => {
            assert!(!clock_sampled);
        }
        _ => {}
    }
    assert_eq!(delivered.owner().len(), 2048);
    Ok(event)
}

#[test]
fn manual_ul_requires_advertised_service_and_exact_geometry() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, peer) = runtime(peers, false)?;
        let users = [user(peer)];
        let req = request(vif, &users, ONE);
        let credits = transport.available(endpoint);
        assert_eq!(
            transport.prepare_ul_ofdma(req, peers).err(),
            Some(transport::Error::UlOfdma(Error::Unsupported))
        );
        assert_eq!(transport.ul_ofdma_phase(), Phase::Retired);
        assert_eq!(transport.available(endpoint), credits);
        Ok(())
    })?;
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, peer) = runtime(peers, true)?;
        let users = [user(peer)];
        let req = request(vif, &users, ONE);
        let mut wrong = req;
        wrong.route.channel.primary = 1;
        let credits = transport.available(endpoint);
        assert_eq!(
            transport.prepare_ul_ofdma(wrong, peers).err(),
            Some(transport::Error::UlOfdma(Error::Geometry))
        );
        assert_eq!(transport.ul_ofdma_phase(), Phase::Retired);
        assert_eq!(transport.available(endpoint), credits);
        let frame = check(transport.prepare_ul_ofdma(req, peers))?;
        let ticket = frame.ticket();
        assert_eq!(ticket.generation(), ONE);
        assert_eq!(ticket.vif(), req.route.vif);
        assert_eq!(&frame.bytes()[8..12], &0x4d001_u32.to_le_bytes());
        assert_eq!(transport.ul_ofdma_phase(), Phase::Armed);
        assert!(transport.ul_ofdma_ticket().is_none());
        let error = transport
            .published(frame.into_reservation(), Some(peers))
            .err()
            .ok_or("generic publication")?;
        assert_eq!(error.reason, transport::Error::InvalidReservation);
        check(transport.cancel(error.reservation, Some(peers)))?;
        assert_eq!(transport.ul_ofdma_phase(), Phase::Retired);
        assert_eq!(transport.available(endpoint), credits);
        assert_eq!(
            transport.prepare_ul_ofdma(req, peers).err(),
            Some(transport::Error::UlOfdma(Error::Identity))
        );
        Ok(())
    })
}

#[test]
fn manual_ul_ce_doorbell_revalidates_current_authorization() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, peer) = runtime(peers, true)?;
        let users = [user(peer)];
        let req = request(vif, &users, ONE);
        let frame = check(transport.prepare_ul_ofdma(req, peers))?;
        let ticket = frame.ticket();
        let mut pending = vdev_packet(frame, 99)?;
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut ring = check(ce_owner::Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        let mut samples = 0;
        let mut clock = || {
            samples += 1;
            stamp(100)
        };
        let report = feedback(endpoint, vif)?;
        assert_eq!(
            observe(&mut transport, peers, ticket, 99, &report),
            Err(transport::Error::UlOfdma(Error::Identity))
        );
        assert_eq!(
            ring.submit_htc(
                HTC_PIPE,
                &mut transport,
                core::slice::from_mut(&mut pending),
                Some(peers)
            ),
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::InvalidReservation
            )))
        );
        let blocked = Request {
            admission: Admission::Blocked,
            ..req
        };
        assert_eq!(
            ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                blocked,
                &mut clock
            ),
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::UlOfdma(Error::Admission)
            )))
        );
        backend.fail(true);
        assert_eq!(
            ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                req,
                &mut clock
            ),
            Err(IoError::Io("write"))
        );
        assert!(pending.is_some());
        assert_eq!(transport.ul_ofdma_phase(), Phase::Armed);
        assert!(transport.ul_ofdma_ticket().is_none());
        assert_eq!(samples, 0);
        backend.fail(false);
        let mut clock = || {
            samples += 1;
            stamp(100)
        };
        assert_eq!(
            check(ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                req,
                &mut clock
            ))?,
            1
        );
        assert_eq!(samples, 1);
        assert!(pending.is_none());
        assert_eq!(transport.ul_ofdma_ticket(), Some(ticket));
        assert_eq!(transport.ul_ofdma_phase(), Phase::Active);
        backend.remote(4);
        check(ring.refresh(HTC_PIPE))?;
        assert_eq!(
            check(ring.complete(HTC_PIPE))?
                .ok_or("command owner")?
                .into_owner(),
            99
        );
        Ok(())
    })
}

fn interleaved_twt_ack(
    transport: &mut Transport,
    peers: &mut Registry<'_>,
    endpoint: Endpoint,
    ticket: Ticket,
) -> Result<(), String> {
    use wireless_ath12k::{htc_ingress::Event, twt_dialog::owner::Observed};
    let vif = ticket.vif();
    let payload: Vec<u8> = [0x3e00c_u32, 0x03ec_0018, vif.vdev, 2, 0x0100, 9, 0x3e003, 0]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let packet = wmi_fixture::htc_event(endpoint, &payload)?;
    let Event::Twt {
        radio,
        observation: Some(observation),
        poll_tx_pipe: 3,
        ..
    } = receive_notice(transport, peers, 109, packet)?
    else {
        return Err("interleaved TWT ACK not routed".into());
    };
    assert_eq!(radio, vif.radio);
    assert!(matches!(observation.record(), Observed::Ack(ack)
        if ack.command == 0x3e003 && ack.dialog.id == 9));
    assert_eq!(transport.ul_ofdma_ticket(), Some(ticket));
    assert_eq!(transport.ul_ofdma_phase(), Phase::Active);
    Ok(())
}

fn interleaved_clock_snapshot(
    transport: &mut Transport,
    peers: &mut Registry<'_>,
    endpoint: Endpoint,
    ticket: Ticket,
) -> Result<(), String> {
    use wireless_ath12k::{
        clock_telemetry::{self, Origin, ReceivedSnapshot, Snapshot},
        htc_ingress::Event,
    };
    let mut payload = [0; 64];
    payload[..8].copy_from_slice(&[5, 0x50, 0, 0x7f, 56, 0, 0x8b, 1]);
    payload[8..12].copy_from_slice(&ticket.vif().vdev.to_le_bytes());
    payload[36] = 7;
    let expected = ReceivedSnapshot::new(
        Origin::Radio(ticket.vif().radio),
        endpoint,
        check(Snapshot::parse(&payload))?,
    );
    for (bytes, report) in [
        (&payload[..], Ok(expected)),
        (
            &payload[..63],
            Err(clock_telemetry::Error::Wmi(
                wireless_ath12k::wmi::Error::TruncatedValue {
                    tag: wireless_ath12k::wmi::Tag(0x18b),
                    declared: 56,
                    remaining: 55,
                },
            )),
        ),
    ] {
        let packet = wmi_fixture::htc_event(endpoint, bytes)?;
        assert_eq!(
            receive_notice(transport, peers, 109, packet)?,
            Event::ClockSnapshot {
                report,
                poll_tx_pipe: HTC_PIPE.pipe,
            },
        );
        assert_eq!(transport.ul_ofdma_ticket(), Some(ticket));
        assert_eq!(transport.ul_ofdma_phase(), Phase::Active);
    }
    Ok(())
}

#[test]
fn manual_ul_ce_retirement_keeps_original_event_generation() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, peer) = runtime(peers, true)?;
        let users = [user(peer)];
        let req = request(vif, &users, ONE);
        let frame = check(transport.prepare_ul_ofdma(req, peers))?;
        let ticket = frame.ticket();
        let mut pending = vdev_packet(frame, 99)?;
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut ring = check(ce_owner::Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        assert_eq!(
            check(ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                req,
                &mut || stamp(100)
            ))?,
            1
        );
        backend.remote(4);
        check(ring.refresh(HTC_PIPE))?;
        assert_eq!(
            check(ring.complete(HTC_PIPE))?
                .ok_or("command owner")?
                .into_owner(),
            99
        );
        let report = feedback(endpoint, vif)?;
        regulatory_fixture::credits(&mut transport, endpoint, 1)?;
        assert_eq!(transport.ul_ofdma_phase(), Phase::Active);
        interleaved_twt_ack(&mut transport, peers, endpoint, ticket)?;
        interleaved_clock_snapshot(&mut transport, peers, endpoint, ticket)?;
        let event = receive_notice(&mut transport, peers, 110, report)?;
        assert!(matches!(event,
            wireless_ath12k::htc_ingress::Event::UlOfdma {
                vif: original, generation: ONE, latency_ns: 10, poll_tx_pipe: 3, ..
            } if original == vif));

        assert_eq!(transport.ul_ofdma_phase(), Phase::FeedbackEnded);
        let next = Request {
            generation: ONE.saturating_add(1),
            ..req
        };
        assert_eq!(
            transport.prepare_ul_ofdma(next, peers).err(),
            Some(transport::Error::UlOfdma(Error::Phase))
        );
        let rx_report = rx(endpoint, vif)?;
        let event = receive_notice(&mut transport, peers, 111, rx_report.clone())?;
        assert!(matches!(event,
            wireless_ath12k::htc_ingress::Event::UlOfdma {
                vif: original, generation: ONE, latency_ns: 11, poll_tx_pipe: 3, ..
            } if original == vif));

        assert!(check(transport.expire_ul_ofdma(ticket, stamp(201)))?);
        assert_eq!(transport.ul_ofdma_phase(), Phase::Drain);
        // Model the original producer fence, not descriptor completion.
        check(transport.retire_ul_ofdma_fenced(ticket))?;
        let frame = check(transport.prepare_ul_ofdma(next, peers))?;
        let newer = frame.ticket();
        assert_ne!(newer, ticket);
        let mut pending = vdev_packet(frame, 100)?;
        assert_eq!(
            check(ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                next,
                &mut || stamp(300)
            ))?,
            1
        );
        assert_eq!(
            observe(&mut transport, peers, ticket, 301, &rx_report),
            Err(transport::Error::UlOfdma(Error::Identity))
        );
        assert!(
            matches!(check(observe(&mut transport, peers, newer, 301, &rx_report))?,
            ul_ofdma::Event::Rx(observation) if observation.latency_ns == 1)
        );
        check(transport.drain_ul_ofdma(newer))?;
        check(transport.retire_ul_ofdma_fenced(newer))?;
        backend.remote(8);
        check(ring.refresh(HTC_PIPE))?;
        assert_eq!(
            check(ring.complete(HTC_PIPE))?
                .ok_or("second command owner")?
                .into_owner(),
            100
        );
        Ok(())
    })
}

#[test]
fn manual_ul_pending_publication_rejects_reassociation_and_regulatory_revocation()
-> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, peer) = runtime(peers, true)?;
        let users = [user(peer)];
        let req = request(vif, &users, ONE);
        let frame = check(transport.prepare_ul_ofdma(req, peers))?;
        let mut pending = vdev_packet(frame, 1)?;
        associate(&mut transport, endpoint, peers, vif, peer.link, false)?;
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut ring = check(ce_owner::Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend,
            &mut slots,
        ))))?;
        assert_eq!(
            ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                req,
                &mut || stamp(10)
            ),
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::UlOfdma(Error::Identity)
            )))
        );
        check(transport.cancel(pending.take().ok_or("pending")?.reservation, Some(peers)))?;
        let next = Request {
            generation: ONE.saturating_add(1),
            ..req
        };
        let frame = check(transport.prepare_ul_ofdma(next, peers))?;
        let mut pending = vdev_packet(frame, 2)?;
        check(transport.revoke_regulatory(None))?;
        assert!(
            ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                next,
                &mut || stamp(20)
            )
            .is_err()
        );
        assert_eq!(transport.ul_ofdma_phase(), Phase::Armed);
        check(transport.cancel(pending.take().ok_or("pending")?.reservation, Some(peers)))?;
        assert_eq!(transport.ul_ofdma_phase(), Phase::Retired);
        Ok(())
    })
}

#[test]
fn rejected_manual_ul_report_still_returns_htc_credits_and_poll_pipe() -> Result<(), String> {
    use wireless_ath12k::{htc, htc_ingress::Event};
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, _) = runtime(peers, true)?;
        // Spend a real credit first; the stale optional report carries
        // the firmware's returned credit for that independent service.
        let command = check(transport.prepare(endpoint, &[0; 4]))?;
        let credits = command.credits();
        check(transport.published(command, Some(peers)))?;
        let available = transport.available(endpoint);
        let mut report = feedback(endpoint, vif)?;
        let mut header = check(htc::Header::tx(endpoint, report.len(), 0, false))?;
        header.flags = 2;
        header.control[0] = 8;
        report[..8].copy_from_slice(&header.to_wire());
        let credit = u8::try_from(credits).map_err(|error| error.to_string())?;
        report.extend_from_slice(&[1, 4, 0, 0, endpoint.get(), credit, 0, 0]);
        assert_eq!(
            receive_notice(&mut transport, peers, 100, report)?,
            Event::UlOfdmaRejected {
                reason: transport::Error::UlOfdma(Error::Identity),
                poll_tx_pipe: 3,
            }
        );
        assert_eq!(transport.available(endpoint), available + credits);
        assert_eq!(transport.ul_ofdma_phase(), Phase::Retired);
        Ok(())
    })
}

fn start_monitor(transport: &mut Transport, endpoint: Endpoint) -> Result<VifTarget, String> {
    let credits = transport.available(endpoint);
    let monitor = check(transport.allocate_monitor())?;
    let create = check(transport.prepare_vdev(super::monitor_create(monitor)?, None))?;
    check(transport.published(create.into_reservation(), None))?;
    publish_vdev_start(transport, monitor, endpoint)?;
    publish_vdev_up(transport, monitor)?;
    regulatory_fixture::credits(transport, endpoint, credits - transport.available(endpoint))?;
    Ok(monitor)
}

#[test]
fn revoked_published_manual_ul_retains_original_fence_obligation() -> Result<(), String> {
    use wireless_ath12k::{dp_lmac, htc_ingress::Event};
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, peer) = runtime(peers, true)?;
        let monitor = start_monitor(&mut transport, endpoint)?;
        let capture = dp_lmac::MonitorMode::Capture(monitor);
        // Establish that this is a genuinely admissible monitor capture
        // before any manual trigger reservation exists.
        let control = check(transport.prepare_monitor(capture))?.ok_or("monitor capture")?;
        check(transport.cancel(control.into_reservation(), None))?;
        let users = [user(peer)];
        let req = request(vif, &users, ONE);
        let frame = check(transport.prepare_ul_ofdma(req, peers))?;
        let ticket = frame.ticket();
        let mut pending = vdev_packet(frame, 99)?;
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut ring = check(ce_owner::Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        assert_eq!(
            transport.prepare_monitor(capture).err(),
            Some(transport::Error::UlOfdma(Error::Admission))
        );
        check(ring.submit_ul_ofdma(
            HTC_PIPE,
            &mut transport,
            &mut pending,
            peers,
            req,
            &mut || stamp(100),
        ))?;
        backend.remote(4);
        check(ring.refresh(HTC_PIPE))?;
        assert_eq!(
            check(ring.complete(HTC_PIPE))?
                .ok_or("command owner")?
                .into_owner(),
            99
        );
        assert_eq!(transport.ul_ofdma_phase(), Phase::Active);
        assert_eq!(
            transport.prepare_monitor(capture).err(),
            Some(transport::Error::UlOfdma(Error::Admission))
        );
        let _host = check(transport.revoke_regulatory(None))?;
        assert_eq!(transport.ul_ofdma_phase(), Phase::Drain);
        assert!(transport.ul_ofdma_ticket().is_none());
        assert_eq!(
            receive_notice(&mut transport, peers, 101, rx(endpoint, vif)?)?,
            Event::UlOfdmaRejected {
                reason: transport::Error::UlOfdma(Error::Identity),
                poll_tx_pipe: 3,
            }
        );
        assert_eq!(transport.ul_ofdma_phase(), Phase::Drain);
        // Model the original physical producer and ingress fence.
        check(transport.retire_ul_ofdma_fenced(ticket))?;
        assert_eq!(transport.ul_ofdma_phase(), Phase::Retired);
        Ok(())
    })
}

#[test]
fn radar_handoff_invalidates_unpublished_manual_trigger() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, peer) = runtime(peers, true)?;
        let users = [user(peer)];
        let req = request(vif, &users, ONE);
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ul_ofdma(req, peers))?;
        let mut pending = vdev_packet(frame, 99)?;
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut ring = check(ce_owner::Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        let receipt = regulatory_fixture::radar(&mut transport, endpoint)?;
        assert_eq!(
            ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                req,
                &mut || stamp(10)
            ),
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::UlOfdma(Error::Admission)
            )))
        );
        check(transport.complete_radar(receipt))?;
        assert_eq!(
            ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                req,
                &mut || stamp(20)
            ),
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::RegulatoryState(wireless_ath12k::regulatory::Error::Stale)
            )))
        );
        assert_eq!(transport.ul_ofdma_phase(), Phase::Armed);
        assert!(
            !backend
                .0
                .borrow()
                .events
                .iter()
                .any(|e| matches!(e, super::Event::Head(_)))
        );
        check(transport.cancel(pending.take().ok_or("pending")?.reservation, Some(peers)))?;
        assert_eq!(transport.available(endpoint), initial);
        let next = Request {
            generation: ONE.saturating_add(1),
            ..req
        };
        let frame = check(transport.prepare_ul_ofdma(next, peers))?;
        check(transport.cancel(frame.into_reservation(), Some(peers)))?;
        assert_eq!(transport.available(endpoint), initial);
        Ok(())
    })
}

#[test]
fn radar_handoff_revokes_manual_trigger_until_actual_retirement() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, peer) = runtime(peers, true)?;
        let users = [user(peer)];
        let req = request(vif, &users, ONE);
        let next = req;
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut ring = check(ce_owner::Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        let frame = check(transport.prepare_ul_ofdma(next, peers))?;
        let ticket = frame.ticket();
        let mut pending = vdev_packet(frame, 100)?;
        assert_eq!(
            check(ring.submit_ul_ofdma(
                HTC_PIPE,
                &mut transport,
                &mut pending,
                peers,
                next,
                &mut || stamp(100)
            ))?,
            1
        );
        let receipt = regulatory_fixture::radar(&mut transport, endpoint)?;
        assert_eq!(transport.ul_ofdma_phase(), Phase::Drain);
        check(transport.complete_radar(receipt))?;
        assert_eq!(transport.ul_ofdma_phase(), Phase::Drain);
        assert!(transport.ul_ofdma_ticket().is_none());
        assert!(
            observe(
                &mut transport,
                peers,
                ticket,
                101,
                &feedback(endpoint, vif)?
            )
            .is_err()
        );
        // Completing a detector handoff is not a producer fence.
        assert!(
            transport
                .prepare_ul_ofdma(
                    Request {
                        generation: ONE.saturating_add(2),
                        ..req
                    },
                    peers
                )
                .is_err()
        );
        backend.remote(4);
        check(ring.refresh(HTC_PIPE))?;
        assert_eq!(
            check(ring.complete(HTC_PIPE))?
                .ok_or("original command")?
                .into_owner(),
            100
        );
        check(transport.retire_ul_ofdma_fenced(ticket))?;
        assert_eq!(transport.ul_ofdma_phase(), Phase::Retired);
        Ok(())
    })
}
