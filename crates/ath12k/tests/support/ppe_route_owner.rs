// SPDX-License-Identifier: GPL-2.0-only
//! Actual scoped WMI/HTC/CE publication against the original PPE VP.

use super::{
    Backend, HTC_PIPE, PIPE, beacon_owner, check, htc_send, initialize, ppe_owner_fixture as ppe,
    publish_vdev_start, publish_vdev_up, regulatory_fixture, reserve_link, vdev_create,
    vdev_packet, vdev_response, vdev_runtime, with_peer_registry,
};
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot, Tx},
    htc::Endpoint,
    htt::PeerHardware,
    peer::{self, LinkId, Registry},
    ppe_direct_switch::{
        self, AstPeer, AstSelection, Owner, Port, Profile, RouteMode, peer_route::RouteParameters,
    },
    transport::{self, Transport, VifTarget},
    vdev::Command,
    wmi::MessageId,
    wmi_assoc::Association,
    wmi_vdev::{DataFormat, Kind, Parameter, SetParam, Up},
};

const ENABLE: RouteParameters = RouteParameters {
    mode: RouteMode::EnabledWithoutFlowTag,
    service_code: 12,
    priority_valid: false,
    source_info: 0,
};
const DISABLE: RouteParameters = RouteParameters {
    mode: RouteMode::Ordinary,
    ..ENABLE
};
const PROFILE: Profile = Profile {
    selector_low: 0,
    selector_high: 0,
    flags: 0,
    search: true,
};

const BSS: [u8; 6] = [2, 0, 0, 0, 0, 1];
const HARDWARE: PeerHardware = PeerHardware {
    ast_hash: 0x912b,
    hardware_peer: 0x351,
};

fn associated(
    peers: &mut Registry<'_>,
) -> Result<(Transport, Endpoint, VifTarget, LinkId), String> {
    associated_vif(peers, Kind::Ap)
}

fn associated_vif(
    peers: &mut Registry<'_>,
    kind: Kind,
) -> Result<(Transport, Endpoint, VifTarget, LinkId), String> {
    let (mut transport, endpoint) = vdev_runtime()?;
    let vif = check(transport.allocate_vdev())?;
    let credits = transport.available(endpoint);
    let Command::Create(mut create) = vdev_create(vif) else {
        return Err("VDEV fixture".into());
    };
    create.kind = kind;
    for command in [
        Command::Create(create),
        Command::SetParam(SetParam {
            target: vif,
            parameter: Parameter::TxEncap(DataFormat::Ethernet),
        }),
    ] {
        let frame = check(transport.prepare_vdev(command, Some(peers)))?;
        check(transport.published(frame.into_reservation(), Some(peers)))?;
    }
    publish_vdev_start(&mut transport, vif, endpoint)?;
    if kind == Kind::Ap {
        beacon_owner::publish_fixture(&mut transport, vif)?;
        publish_vdev_up(&mut transport, vif)?;
    } else {
        let up = check(transport.prepare_vdev(
            Command::Up(Up {
                target: vif,
                aid: 1,
                bssid: BSS,
                non_transmitting: None,
            }),
            Some(peers),
        ))?;
        check(transport.published(up.into_reservation(), Some(peers)))?;
    }
    let returned = credits - transport.available(endpoint);
    regulatory_fixture::credits(&mut transport, endpoint, returned)?;
    let link = add_peer(&mut transport, endpoint, peers, vif, BSS, 11)?;
    check(transport.tx_config(vif))?;
    Ok((transport, endpoint, vif, link))
}

// Feed the actual HTT map2 event with the original hardware AST fields,
// then the WMI association confirmation. No synthetic live registry entry.
fn add_peer(
    transport: &mut Transport,
    endpoint: Endpoint,
    peers: &mut Registry<'_>,
    vif: VifTarget,
    address: [u8; 6],
    id: u8,
) -> Result<LinkId, String> {
    let initial = transport.available(endpoint);
    let link = reserve_link(peers, vif, address)?;
    let mut scratch = [0; wireless_ath12k::wmi_assoc::MAX_BYTES];
    let create = check(transport.prepare_peer(
        peers,
        peer::Command::Create {
            link,
            kind: wireless_ath12k::wmi_peer::Kind::Default,
        },
        &mut scratch,
    ))?;
    check(transport.published(create.into_reservation(), Some(peers)))?;
    let mut map = [0; 16];
    map[..4].copy_from_slice(&[0x1e, check(u8::try_from(vif.vdev))?, id, 0]);
    map[4..10].copy_from_slice(&address);
    map[10..12].copy_from_slice(&(HARDWARE.hardware_peer + u16::from(id)).to_le_bytes());
    map[12..14].copy_from_slice(&HARDWARE.ast_hash.to_le_bytes());
    check(transport.receive(PIPE.boot, 5, &map, Some(peers)))?;
    let frame = check(transport.prepare_peer(
        peers,
        peer::Command::Associate {
            link,
            parameters: &Association {
                nss: 2,
                new_assoc: true,
                ..Association::default()
            },
        },
        &mut scratch,
    ))?;
    check(transport.published(frame.into_reservation(), Some(peers)))?;
    let event = vdev_response(
        endpoint,
        MessageId::PEER_ASSOCIATED,
        434,
        &[
            vif.vdev,
            u32::from_le_bytes([address[0], address[1], address[2], address[3]]),
            u32::from(u16::from_le_bytes([address[4], address[5]])),
        ],
    )?;
    check(transport.receive(PIPE.boot, 2, &event, Some(peers)))?;
    let returned = initial - transport.available(endpoint);
    regulatory_fixture::credits(transport, endpoint, returned)?;
    check(peers.activate(link))?;
    Ok(link)
}

fn owner(
    vif: VifTarget,
) -> Result<
    (
        ppe::TestOwner,
        std::rc::Rc<std::cell::RefCell<ppe::Trace>>,
        Port,
    ),
    String,
> {
    let (mut owner, trace) = ppe::fixture(NonZeroU64::MIN)?;
    check(ppe::activate(&mut owner))?;
    let port = check(owner.attach(&mut (), vif, PROFILE))?;
    Ok((owner, trace, port))
}

fn retire(
    mut owner: ppe::TestOwner,
    trace: &std::rc::Rc<std::cell::RefCell<ppe::Trace>>,
) -> Result<(), String> {
    check(owner.stop(&mut ()))?;
    trace.borrow_mut().fenced = true;
    assert!(check(owner.poll_fence(&mut ()))?);
    drop(check(Owner::retire(&mut Some(owner), &mut ()))?);
    Ok(())
}

#[test]
fn ppe_route_requires_exact_scoped_ce_submission() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, link) = associated(peers)?;
        let (owner, trace, port) = owner(vif)?;
        let permit = check(owner.route_port(port))?;
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ppe_route(permit, peers, link, ENABLE))?;
        let ticket = frame.ticket();
        let original = check(peers.live_link(link))?;
        assert_eq!(
            &frame.bytes()[8..],
            &check(
                ppe_direct_switch::RouteRequest {
                    target: wireless_ath12k::wmi_peer::Target {
                        vif,
                        address: original.spec.address
                    },
                    mode: ENABLE.mode,
                    service_code: ENABLE.service_code,
                    priority_valid: ENABLE.priority_valid,
                    source_info: ENABLE.source_info,
                }
                .encode()
            )?
        );
        assert_eq!(
            transport.prepare(endpoint, &frame.bytes()[8..]).err(),
            Some(transport::Error::ControlState)
        );
        let mut pending = [vdev_packet(frame, 1)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots[..],
        ))))?;
        let rejected = Err(IoError::Owner(ce_owner::Error::Transport(
            transport::Error::InvalidReservation,
        )));
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers)),
            rejected
        );
        assert_eq!(transport.reserved(endpoint), 1);
        backend.fail(true);
        assert_eq!(
            check(
                transport.publish_ppe_route(permit, peers, ticket, |transport, peers| tx
                    .submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)))
            )?,
            Err(IoError::Io("write"))
        );
        assert!(pending[0].is_some());
        assert_eq!(transport.reserved(endpoint), 1);
        backend.fail(false);
        assert_eq!(
            check(check(transport.publish_ppe_route(
                permit,
                peers,
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
            ))?)?,
            1
        );
        assert!(pending[0].is_none());
        assert_eq!(transport.reserved(endpoint), 0);
        backend.remote(4);
        assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("completion")?
                .into_owner(),
            1
        );
        regulatory_fixture::credits(&mut transport, endpoint, 1)?;
        assert_eq!(transport.available(endpoint), initial);
        retire(owner, &trace)
    })
}

#[test]
fn ppe_route_ast_revision_and_closure_invalidate_pending_enable() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, link) = associated(peers)?;
        let (mut owner, trace, port) = owner(vif)?;
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ppe_route(
            check(owner.route_port(port))?,
            peers,
            link,
            ENABLE,
        ))?;
        let ticket = frame.ticket();
        let update = check(owner.begin_ast(&mut (), port, AstSelection::Clear))?;
        let permit = check(owner.route_port(port))?;
        assert_eq!(
            transport.publish_ppe_route(permit, peers, ticket, |_, _| ()),
            Err(transport::Error::PpeRoute(
                ppe_direct_switch::Error::Identity
            ))
        );
        check(transport.cancel(frame.into_reservation(), Some(peers)))?;
        assert_eq!(
            transport
                .prepare_ppe_route(permit, peers, link, ENABLE)
                .err(),
            Some(transport::Error::PpeRoute(ppe_direct_switch::Error::Phase))
        );
        let disable = check(transport.prepare_ppe_route(permit, peers, link, DISABLE))?;
        check(transport.cancel(disable.into_reservation(), Some(peers)))?;
        trace.borrow_mut().drained = true;
        assert_eq!(
            check(owner.poll_ast(&mut (), update))?,
            ppe_direct_switch::AstProgress::Applied
        );
        let frame = check(transport.prepare_ppe_route(
            check(owner.route_port(port))?,
            peers,
            link,
            ENABLE,
        ))?;
        let ticket = frame.ticket();
        check(peers.begin_delete(link))?;
        assert_eq!(
            transport.publish_ppe_route(check(owner.route_port(port))?, peers, ticket, |_, _| ()),
            Err(transport::Error::PpeRoute(
                ppe_direct_switch::Error::Identity
            ))
        );
        check(transport.cancel(frame.into_reservation(), Some(peers)))?;
        assert_eq!(transport.available(endpoint), initial);
        retire(owner, &trace)
    })
}

#[test]
fn ppe_route_scope_rejects_unrelated_direct_retirement() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, link) = associated(peers)?;
        let (owner, trace, port) = owner(vif)?;
        let permit = check(owner.route_port(port))?;
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ppe_route(permit, peers, link, ENABLE))?;
        let ticket = frame.ticket();
        let extra = htc_send(&mut transport, endpoint, 2, 12)?.ok_or("ordinary command")?;
        let before = (transport.available(endpoint), transport.reserved(endpoint));
        let reservation =
            check(
                transport.publish_ppe_route(permit, peers, ticket, |transport, peers| {
                    let rejected = transport
                        .published(extra.reservation, Some(peers))
                        .err()
                        .ok_or("unrelated direct publish")?;
                    assert_eq!(rejected.reason, transport::Error::InvalidReservation);
                    let rejected = transport
                        .cancel(rejected.reservation, Some(peers))
                        .err()
                        .ok_or("unrelated direct cancel")?;
                    assert_eq!(rejected.reason, transport::Error::InvalidReservation);
                    Ok::<_, String>(rejected.reservation)
                }),
            )??;
        assert_eq!(
            (transport.available(endpoint), transport.reserved(endpoint)),
            before
        );
        assert_eq!(extra.buffer.into_owner(), 2);
        // Both original reservations remain cancellable after leaving the scope.
        check(transport.cancel(reservation, Some(peers)))?;
        check(transport.cancel(frame.into_reservation(), Some(peers)))?;
        assert_eq!(transport.available(endpoint), initial);
        assert_eq!(transport.reserved(endpoint), 0);
        retire(owner, &trace)
    })
}

#[test]
fn ppe_route_scope_rejects_mixed_and_foreign_commands_and_reuse() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, link) = associated(peers)?;
        let (mut owner, trace, port) = owner(vif)?;
        let permit = check(owner.route_port(port))?;
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ppe_route(permit, peers, link, ENABLE))?;
        let ticket = frame.ticket();
        let err = transport
            .published(frame.into_reservation(), Some(peers))
            .err()
            .ok_or("generic PPE publication")?;
        assert_eq!(err.reason, transport::Error::InvalidReservation);
        let mut pending = [
            Some(ce_owner::HtcSend {
                buffer: super::buffer(1, 44)?.ok_or("buffer")?,
                reservation: err.reservation,
            }),
            htc_send(&mut transport, endpoint, 2, 12)?,
        ];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots[..],
        ))))?;
        let rejected = Err(IoError::Owner(ce_owner::Error::Transport(
            transport::Error::InvalidReservation,
        )));
        for _ in 0..2 {
            assert_eq!(
                check(
                    transport.publish_ppe_route(permit, peers, ticket, |transport, peers| tx
                        .submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)))
                )?,
                rejected
            );
            pending.swap(0, 1);
        }
        assert_eq!(
            check(
                transport.publish_ppe_route(permit, peers, ticket, |transport, peers| tx
                    .submit_htc(HTC_PIPE, transport, &mut pending[1..], Some(peers)))
            )?,
            rejected
        );
        assert!(pending.iter().all(Option::is_some));
        assert_eq!(transport.reserved(endpoint), 2);
        // Detach and reuse the numeric slot; no stale enable may follow it.
        check(owner.detach(&mut (), port))?;
        trace.borrow_mut().drained = true;
        assert!(check(owner.poll_detach(&mut (), port))?);
        let replacement = check(owner.attach(&mut (), vif, PROFILE))?;
        assert_ne!(replacement, port);
        let fresh = check(owner.route_port(replacement))?;
        assert_eq!(
            transport.publish_ppe_route(fresh, peers, ticket, |_, _| ()),
            Err(transport::Error::PpeRoute(
                ppe_direct_switch::Error::Identity
            ))
        );
        for send in pending.into_iter().flatten() {
            check(transport.cancel(send.reservation, Some(peers)))?;
        }
        assert_eq!(transport.available(endpoint), initial);
        let frame = check(transport.prepare_ppe_route(fresh, peers, link, ENABLE))?;
        let ticket = frame.ticket();
        let mut pending = [vdev_packet(frame, 3)?];
        let result =
            check(
                transport.publish_ppe_route(fresh, peers, ticket, |transport, peers| {
                    let count =
                        check(tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)))?;
                    assert_eq!(
                        transport
                            .prepare_ppe_route(fresh, peers, link, ENABLE)
                            .err(),
                        Some(transport::Error::InvalidReservation)
                    );
                    Ok::<_, String>(count)
                }),
            )?;
        assert_eq!(result?, 1);
        backend.remote(4);
        assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("completion")?
                .into_owner(),
            3
        );
        regulatory_fixture::credits(&mut transport, endpoint, 1)?;
        assert_eq!(transport.available(endpoint), initial);
        retire(owner, &trace)
    })
}

#[test]
fn ppe_route_revoked_rf_still_admits_original_ordinary_path() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, link) = associated(peers)?;
        let (owner, trace, port) = owner(vif)?;
        let permit = check(owner.route_port(port))?;
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ppe_route(permit, peers, link, ENABLE))?;
        let ticket = frame.ticket();
        check(transport.revoke_regulatory(None))?;
        assert_eq!(
            transport.publish_ppe_route(permit, peers, ticket, |_, _| ()),
            Err(transport::Error::PpeRoute(ppe_direct_switch::Error::Phase))
        );
        check(transport.cancel(frame.into_reservation(), Some(peers)))?;
        let frame = check(transport.prepare_ppe_route(permit, peers, link, DISABLE))?;
        let ticket = frame.ticket();
        let mut pending = [vdev_packet(frame, 1)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots[..],
        ))))?;
        assert_eq!(
            check(check(transport.publish_ppe_route(
                permit,
                peers,
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
            ))?)?,
            1
        );
        backend.remote(4);
        assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("completion")?
                .into_owner(),
            1
        );
        regulatory_fixture::credits(&mut transport, endpoint, 1)?;
        assert_eq!(transport.available(endpoint), initial);
        retire(owner, &trace)
    })
}

#[test]
fn station_route_requires_current_bss_ast_for_the_exact_peer() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, bss) = associated_vif(peers, Kind::Station)?;
        let other = add_peer(&mut transport, endpoint, peers, vif, [2, 0, 0, 0, 0, 2], 12)?;
        let (mut owner, trace, port) = owner(vif)?;
        let permit = check(owner.route_port(port))?;
        let initial = transport.available(endpoint);
        assert_eq!(
            transport
                .prepare_ppe_route(permit, peers, bss, ENABLE)
                .err(),
            Some(transport::Error::PpeRoute(ppe_direct_switch::Error::Phase))
        );
        let ordinary = check(transport.prepare_ppe_route(permit, peers, bss, DISABLE))?;
        check(transport.cancel(ordinary.into_reservation(), Some(peers)))?;

        let ast = check(AstPeer::capture(
            peers,
            port,
            check(transport.tx_config(vif))?,
            bss,
        ))?;
        trace.borrow_mut().ast_authorized = Some(ast);
        trace.borrow_mut().drained = true;
        let update = check(owner.begin_ast(&mut (), port, AstSelection::Peer(ast)))?;
        assert_eq!(
            check(owner.poll_ast(&mut (), update))?,
            ppe_direct_switch::AstProgress::Applied
        );
        let permit = check(owner.route_port(port))?;
        assert_eq!(
            transport
                .prepare_ppe_route(permit, peers, other, ENABLE)
                .err(),
            Some(transport::Error::PpeRoute(
                ppe_direct_switch::Error::Identity
            ))
        );
        let original = check(transport.prepare_ppe_route(permit, peers, bss, ENABLE))?;
        let ticket = original.ticket();
        let change = check(transport.prepare_vdev(
            Command::SetParam(SetParam {
                target: vif,
                parameter: Parameter::TxEncap(DataFormat::NativeWifi),
            }),
            Some(peers),
        ))?;
        let reservation = change.into_reservation();
        let used = reservation.credits();
        check(transport.published(reservation, Some(peers)))?;
        regulatory_fixture::credits(&mut transport, endpoint, used)?;
        assert_eq!(
            transport.publish_ppe_route(permit, peers, ticket, |_, _| ()),
            Err(transport::Error::PpeRoute(
                ppe_direct_switch::Error::Identity
            ))
        );
        check(transport.cancel(original.into_reservation(), Some(peers)))?;
        assert_eq!(
            transport
                .prepare_ppe_route(permit, peers, bss, ENABLE)
                .err(),
            Some(transport::Error::PpeRoute(
                ppe_direct_switch::Error::Identity
            ))
        );
        let ordinary = check(transport.prepare_ppe_route(permit, peers, bss, DISABLE))?;
        check(transport.cancel(ordinary.into_reservation(), Some(peers)))?;
        assert_eq!(transport.available(endpoint), initial);
        retire(owner, &trace)
    })
}

#[test]
fn radar_handoff_invalidates_ppe_enable_but_allows_route_shutdown() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, vif, link) = associated(peers)?;
        let (owner, trace, port) = owner(vif)?;
        let permit = check(owner.route_port(port))?;
        let initial = transport.available(endpoint);
        let frame = check(transport.prepare_ppe_route(permit, peers, link, ENABLE))?;
        let ticket = frame.ticket();
        let mut pending = [vdev_packet(frame, 1)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots[..],
        ))))?;
        let receipt = regulatory_fixture::radar(&mut transport, endpoint)?;
        assert!(
            transport
                .publish_ppe_route(permit, peers, ticket, |_, _| ())
                .is_err()
        );
        check(transport.complete_radar(receipt))?;
        assert_eq!(
            check(
                transport.publish_ppe_route(permit, peers, ticket, |transport, peers| {
                    tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
                })
            )?,
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::RegulatoryState(wireless_ath12k::regulatory::Error::Stale)
            )))
        );
        assert!(
            !backend
                .0
                .borrow()
                .events
                .iter()
                .any(|e| matches!(e, super::Event::Head(_)))
        );
        check(transport.cancel(
            pending[0].take().ok_or("pending enable")?.reservation,
            Some(peers),
        ))?;
        assert_eq!(transport.available(endpoint), initial);
        let receipt = regulatory_fixture::radar(&mut transport, endpoint)?;
        assert!(
            transport
                .prepare_ppe_route(permit, peers, link, ENABLE)
                .is_err()
        );
        let frame = check(transport.prepare_ppe_route(permit, peers, link, DISABLE))?;
        let ticket = frame.ticket();
        let mut pending = [vdev_packet(frame, 2)?];
        assert_eq!(
            check(check(transport.publish_ppe_route(
                permit,
                peers,
                ticket,
                |transport, peers| {
                    tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
                }
            ))?)?,
            1
        );
        backend.remote(4);
        check(tx.refresh(HTC_PIPE))?;
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("shutdown owner")?
                .into_owner(),
            2
        );
        check(transport.complete_radar(receipt))?;
        regulatory_fixture::credits(&mut transport, endpoint, 1)?;
        assert_eq!(transport.available(endpoint), initial);
        retire(owner, &trace)
    })
}
