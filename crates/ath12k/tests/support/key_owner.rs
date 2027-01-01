// SPDX-License-Identifier: GPL-2.0-only
use super::{
    Backend, HTC_PIPE, PIPE, STALE, buffer, check, initialize, peer_map, regulatory_fixture,
    vdev_create, vdev_runtime, with_peer_registry, wmi_fixture,
};
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot, Tx},
    htc::Endpoint,
    key_program::{self, Transaction},
    peer::{self, LinkId, LinkSpec, Mode, Registry, StationId},
    transport::{self, ControlPhase, Inbound, Transport, VifTarget},
    vdev, wmi,
    wmi_key::{self, Disposition, Kind, Target},
};
use wireless_mac80211::rx_security::{Algorithm, Install, Keys, Operation, Outcome, Phase, Scope};

const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];
const WRONG: transport::Error =
    transport::Error::Key(key_program::Error::Wmi(wmi_key::Error::WrongOperation));
const BUSY: transport::Error = transport::Error::Key(key_program::Error::Wmi(wmi_key::Error::Busy));

struct Fixture {
    transport: Transport,
    endpoint: Endpoint,
    station: StationId,
    link: LinkId,
    vif: VifTarget,
    target: Target,
}

fn fixture(peers: &mut Registry<'_>) -> Result<Fixture, String> {
    let (mut transport, endpoint) = vdev_runtime()?;
    let vif = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(vif), Some(peers)))?;
    let reservation = create.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    let station = check(peers.create_station(ADDRESS, Mode::Single))?;
    let link = check(peers.create_link(
        station,
        LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 0,
            logical_link: 0,
            ieee_link: 0,
            vif,
            address: ADDRESS,
        },
    ))?;
    let create = check(transport.prepare_peer(
        peers,
        peer::Command::Create {
            link,
            kind: wireless_ath12k::wmi_peer::Kind::Default,
        },
        &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES],
    ))?;
    let reservation = create.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    check(transport.receive(PIPE.boot, 5, &peer_map(vif, 11, ADDRESS)?, Some(peers)))?;
    let route =
        check(transport.prepare_peer(peers, peer::Command::DefaultRouting(link), &mut [0; 28]))?;
    let reservation = route.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    let state = check(peers.snapshot(link))?;
    assert_eq!(state.default_routing, peer::ReceiveRoute::HostHash);
    assert!(!state.busy && state.awaiting.is_none());
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    check(peers.activate(link))?;
    Ok(Fixture {
        transport,
        endpoint,
        station,
        link,
        vif,
        target: Target {
            vdev: vif.vdev,
            peer: ADDRESS,
            index: 0,
            kind: Kind::Pairwise,
        },
    })
}

fn staged(station: StationId) -> Result<(Keys<[u8; 16]>, Operation), String> {
    let mut keys = Keys::new(
        Scope::Pairwise {
            peer: station.generation(),
        },
        false,
    );
    let mut material = Some([0x42; 16]);
    let Install::Program(operation) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut material, &mut None))?
    else {
        return Err("expected new key".into());
    };
    Ok((keys, operation))
}

fn notice(endpoint: Endpoint, target: Target, status: u32) -> Result<Vec<u8>, String> {
    let mut event = [0; 32];
    event[..8].copy_from_slice(&[3, 0x50, 0, 0, 24, 0, 42, 0]);
    event[8..12].copy_from_slice(&target.vdev.to_le_bytes());
    event[12..18].copy_from_slice(&target.peer);
    event[20..24].copy_from_slice(&u32::from(target.index).to_le_bytes());
    event[24..28].copy_from_slice(&u32::from(target.kind == Kind::Group).to_le_bytes());
    event[28..32].copy_from_slice(&status.to_le_bytes());
    wmi_fixture::htc_event(endpoint, &event)
}

fn receipt(event: Inbound<'_>) -> Result<wmi_key::Receipt, String> {
    match event {
        Inbound::Key { receipt, .. } => Ok(receipt),
        _ => Err("expected exact key receipt".into()),
    }
}

fn assert_admission_failures(
    transport: &mut Transport,
    endpoint: Endpoint,
    peers: &Registry<'_>,
    tx: &mut Transaction<
        impl wireless_ath12k::key_program::Storage<Option<wireless_ath12k::key_program::LinkStep>>,
        impl wireless_ath12k::key_program::Storage<wireless_ath12k::key_program::QueueStep>,
    >,
    keys: &Keys<[u8; 16]>,
    link: LinkId,
    scratch: &mut [u8],
) -> Result<(), String> {
    assert_eq!(
        transport
            .prepare(endpoint, &wmi::MessageId::INSTALL_KEY.get().to_le_bytes())
            .err(),
        Some(transport::Error::ControlState)
    );
    assert_eq!(
        transport.prepare_key(peers, tx, keys, link, &mut []).err(),
        Some(transport::Error::Key(key_program::Error::Wmi(
            wmi_key::Error::ShortBuffer
        )))
    );
    let mut held = Vec::new();
    while transport.available(endpoint) != 0 {
        held.push(check(transport.prepare(endpoint, &[0]))?);
    }
    assert!(matches!(
        transport.prepare_key(peers, tx, keys, link, scratch),
        Err(transport::Error::NoCredits { .. })
    ));
    assert_eq!(tx.pending_ticket(link), None);
    for reservation in held {
        assert_eq!(check(transport.cancel(reservation, None))?, None);
    }
    Ok(())
}

fn assert_ce_publication(
    transport: &mut Transport,
    peers: &mut Registry<'_>,
    tx: &mut Transaction<
        impl wireless_ath12k::key_program::Storage<Option<wireless_ath12k::key_program::LinkStep>>,
        impl wireless_ath12k::key_program::Storage<wireless_ath12k::key_program::QueueStep>,
    >,
    keys: &mut Keys<[u8; 16]>,
    frame: transport::KeyFrame,
    endpoint: Endpoint,
    target: Target,
) -> Result<(), String> {
    let event = notice(endpoint, target, 0)?;
    let bytes = check(u16::try_from(frame.bytes() + 8))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut ring = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(2, bytes)?.ok_or("buffer")?,
        reservation,
    })];
    assert_eq!(
        ring.submit_htc(HTC_PIPE, transport, &mut pending, None),
        Err(IoError::Owner(ce_owner::Error::Transport(
            transport::Error::PeerRegistryRequired
        )))
    );
    backend.fail(true);
    assert_eq!(
        ring.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)),
        Err(IoError::Io("write"))
    );
    assert_eq!(
        transport.receive(PIPE.boot, 2, &event, Some(peers)),
        Err(WRONG)
    );
    assert_eq!(
        tx.finish(peers, keys, &[]),
        Err(key_program::Error::Pending)
    );
    backend.fail(false);
    assert_eq!(
        check(ring.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)))?,
        1
    );
    assert_eq!(
        transport.receive(STALE.boot, 2, &event, Some(peers)),
        Err(transport::Error::WrongBoot)
    );
    let wrong = notice(endpoint, Target { index: 1, ..target }, 0)?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &wrong, Some(peers)),
        Err(WRONG)
    );
    backend.remote(4);
    check(ring.refresh(HTC_PIPE))?;
    assert!(check(ring.complete(HTC_PIPE))?.is_some());
    regulatory_fixture::credits(transport, endpoint, credits)?;
    assert_eq!(
        tx.finish(peers, keys, &[]),
        Err(key_program::Error::Pending)
    );

    Ok(())
}

#[test]
fn firmware_key_ce_commit_and_shared_mac_barrier() -> Result<(), String> {
    with_peer_registry(|peers| {
        let Fixture {
            mut transport,
            endpoint,
            station,
            link,
            vif,
            target,
        } = fixture(peers)?;
        let (mut keys, operation) = staged(station)?;
        let mut steps = [None];
        let mut tx = check(Transaction::new(
            peers,
            station,
            &mut keys,
            operation,
            &mut steps,
            &mut [],
        ))?;
        let mut scratch = [0; wmi_key::MAX_COMMAND_BYTES];
        assert_admission_failures(
            &mut transport,
            endpoint,
            peers,
            &mut tx,
            &keys,
            link,
            &mut scratch,
        )?;
        let frame = check(transport.prepare_key(peers, &mut tx, &keys, link, &mut scratch))?;
        let ticket = frame.ticket();
        assert_eq!(ticket.operation(), operation);
        assert_eq!(ticket.radio(), vif.radio);
        assert_eq!(tx.pending_ticket(link), Some(ticket));
        assert_eq!(frame.bytes(), 128);
        assert_eq!(&scratch[112..128], &[0x42; 16]);
        assert_eq!(transport.key_timeout(ticket), Err(WRONG));
        let event = notice(endpoint, target, 0)?;
        assert_eq!(
            transport.receive(PIPE.boot, 2, &event, Some(peers)),
            Err(WRONG)
        );
        assert_eq!(
            transport
                .prepare_vdev(vdev::Command::Delete(vif), Some(peers))
                .err(),
            Some(BUSY)
        );
        assert_eq!(
            transport
                .prepare_peer(
                    peers,
                    peer::Command::Delete(link),
                    &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES]
                )
                .err(),
            Some(BUSY)
        );

        assert_ce_publication(
            &mut transport,
            peers,
            &mut tx,
            &mut keys,
            frame,
            endpoint,
            target,
        )?;
        let host = check(transport.revoke_regulatory(None))?;
        assert!(matches!(
            transport.prepare_country(host),
            Err(transport::Error::RegulatoryState(
                wireless_ath12k::regulatory::Error::Busy
            ))
        ));
        let completed = receipt(check(transport.receive(PIPE.boot, 2, &event, Some(peers)))?)?;
        assert_eq!(completed.ticket(), ticket);
        assert_eq!(completed.disposition(), Disposition::Completed(0));
        check(tx.retire_wmi(completed))?;
        assert_eq!(tx.retire_wmi(completed), Err(key_program::Error::WrongStep));
        assert_eq!(keys.live(0), None);
        assert_eq!(check(tx.finish(peers, &mut keys, &[]))?, Outcome::Accepted);
        assert_eq!(keys.live(0), Some(operation.identity()));
        assert_eq!(
            transport.receive(PIPE.boot, 2, &event, Some(peers)),
            Err(WRONG)
        );
        Ok(())
    })
}

#[test]
fn key_cancellation_and_topology_revalidation_preserve_ownership() -> Result<(), String> {
    with_peer_registry(|peers| {
        let Fixture {
            mut transport,
            endpoint,
            station,
            link,
            ..
        } = fixture(peers)?;
        let (mut keys, operation) = staged(station)?;
        let mut steps = [None];
        let mut tx = check(Transaction::new(
            peers,
            station,
            &mut keys,
            operation,
            &mut steps,
            &mut [],
        ))?;
        let mut scratch = [0; wmi_key::MAX_COMMAND_BYTES];
        let available = transport.available(endpoint);
        let frame = check(transport.prepare_key(peers, &mut tx, &keys, link, &mut scratch))?;
        let old = frame.ticket();
        let cancelled =
            check(transport.cancel(frame.into_reservation(), None))?.ok_or("key cancellation")?;
        assert_eq!(cancelled.ticket(), old);
        assert_eq!(cancelled.disposition(), Disposition::Cancelled);
        check(tx.retire_wmi(cancelled))?;
        assert_eq!(tx.pending_ticket(link), None);
        assert_eq!(transport.available(endpoint), available);
        let next = check(transport.prepare_key(peers, &mut tx, &keys, link, &mut scratch))?;
        assert_ne!(next.ticket(), old);
        assert_eq!(tx.retire_wmi(cancelled), Err(key_program::Error::WrongStep));
        assert_eq!(transport.key_timeout(old), Err(WRONG));
        check(peers.begin_delete(link))?;
        let failure = transport
            .published(next.into_reservation(), Some(peers))
            .err()
            .ok_or("changed peer")?;
        assert!(matches!(
            failure.reason,
            transport::Error::Peer(_) | transport::Error::Key(_)
        ));
        let cancelled =
            check(transport.cancel(failure.reservation, None))?.ok_or("key cancellation")?;
        check(tx.retire_wmi(cancelled))?;
        assert_eq!(transport.available(endpoint), available);
        assert_eq!(tx.pending_ticket(link), None);
        tx.abort();
        assert_eq!(check(tx.finish(peers, &mut keys, &[]))?, Outcome::Unknown);
        Ok(())
    })
}

#[test]
fn ambiguous_key_status_or_timeout_faults_exact_boot() -> Result<(), String> {
    for firmware_reply in [false, true] {
        with_peer_registry(|peers| {
            let Fixture {
                mut transport,
                endpoint,
                station,
                link,
                target,
                ..
            } = fixture(peers)?;
            let (mut keys, operation) = staged(station)?;
            let mut steps = [None];
            let mut tx = check(Transaction::new(
                peers,
                station,
                &mut keys,
                operation,
                &mut steps,
                &mut [],
            ))?;
            let mut scratch = [0; wmi_key::MAX_COMMAND_BYTES];
            let frame = check(transport.prepare_key(peers, &mut tx, &keys, link, &mut scratch))?;
            let ticket = frame.ticket();
            check(transport.published(frame.into_reservation(), Some(peers)))?;
            let event = notice(endpoint, target, 7)?;
            let result = if firmware_reply {
                receipt(check(transport.receive(PIPE.boot, 2, &event, Some(peers)))?)?
            } else {
                check(transport.key_timeout(ticket))?
            };
            assert_eq!(result.ticket(), ticket);
            assert_eq!(result.outcome(), Some(Outcome::Unknown));
            assert_eq!(transport.control_phase(), ControlPhase::Faulted);
            check(tx.retire_wmi(result))?;
            assert_eq!(check(tx.finish(peers, &mut keys, &[]))?, Outcome::Unknown);
            assert_eq!(check(keys.phase(operation.identity()))?, Phase::Faulted);
            assert_eq!(
                transport.receive(PIPE.boot, 2, &event, Some(peers)),
                Err(transport::Error::ControlState)
            );
            Ok(())
        })?;
    }
    Ok(())
}
