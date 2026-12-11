// SPDX-License-Identifier: GPL-2.0-only
//! Actual transport and CE publication checks for original SMPS ownership.

use super::{
    Backend, HTC_PIPE, PIPE, check, htc_transport, initialize, peer_map, program_vdev_runtime,
    radio_initialized_with_plan, regulatory_fixture, reserve_link, vdev_create, vdev_packet,
    vdev_response, vdev_runtime_from, vdev_start, with_peer_registry, wmi_fixture,
};
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    ce_owner::{self, IoError, OwnerSlot, Tx},
    htc::Endpoint,
    peer,
    smps_control::{
        self, Authorization, Coverage, FirmwareControl, Parameter, PolicyEvidence, Profile,
        Publication, Route,
    },
    transport::{self, Transport, VifTarget},
    vdev,
    wmi::{MessageId, Services},
    wmi_init::{Decap, MemoryProfile},
    wmi_peer::Kind as PeerKind,
    wmi_vdev::{Kind, Up},
};
use wireless_mac80211::{
    smps::{
        Addresses, Admission, Authority, Binding, Capabilities, ChainProfile, ChainProfiles,
        Context, Demand, Features, Initial, Managed, Mode, Role, Smps, Streams, Uplink, Width,
        wire::Notification,
    },
    telemetry::Scope,
};

const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];
const PEER: [u8; 6] = [2, 6, 7, 8, 9, 10];
const ONE: NonZeroU64 = NonZeroU64::MIN;

fn streams(n: u8) -> Result<Streams, String> {
    Streams::new(n).ok_or_else(|| "NSS".into())
}

fn discovered_radio(smps_service: bool) -> Result<(Transport, Endpoint), String> {
    let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let [mut base, ext] = wmi_fixture::discovery_events()?;
    // WMI header, fixed service-ready TLV (32 words), array TLV header,
    // service 33 is bit 1 in the ninth base service word.
    if smps_service {
        *base.get_mut(172).ok_or("service array")? |= 2;
    }
    for payload in [&base, &ext] {
        check(transport.receive(
            PIPE.boot,
            2,
            &wmi_fixture::htc_event(endpoint, payload)?,
            None,
        ))?;
    }
    let plan = check(transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))?
        .ok_or("radio plan")?;
    let (transport, _) = radio_initialized_with_plan(transport, endpoint, plan)?;
    assert_eq!(
        transport
            .phy_capabilities()
            .ok_or("capabilities")?
            .services
            .contains(smps_control::SERVICE),
        smps_service
    );
    Ok((transport, endpoint))
}

fn runtime(smps_service: bool) -> Result<(Transport, Endpoint), String> {
    let (transport, _) = discovered_radio(smps_service)?;
    let (transport, endpoint) = vdev_runtime_from(transport)?;
    program_vdev_runtime(transport, endpoint)
}

fn publish(
    transport: &mut Transport,
    endpoint: Endpoint,
    command: vdev::Command<'_>,
) -> Result<(), String> {
    let frame = check(transport.prepare_vdev(command, None))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, None))?;
    regulatory_fixture::credits(transport, endpoint, credits)
}

fn up(transport: &mut Transport, endpoint: Endpoint, kind: Kind) -> Result<VifTarget, String> {
    let target = check(transport.allocate_vdev())?;
    let vdev::Command::Create(mut create) = vdev_create(target) else {
        return Err("create fixture".into());
    };
    create.kind = kind;
    if kind == Kind::Station {
        create.mbssid.flags = 0;
    }
    publish(transport, endpoint, vdev::Command::Create(create))?;
    let vdev::Command::Start(mut start) = vdev_start(target) else {
        return Err("start fixture".into());
    };
    if kind == Kind::Station {
        start.mbssid.flags = 0;
    }
    publish(transport, endpoint, vdev::Command::Start(start))?;
    let event = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[target.vdev, 0, 0, 0, 3, 0, 42, 2, 2, 24],
    )?;
    check(transport.receive(PIPE.boot, 2, &event, None))?;
    if kind == Kind::Ap {
        super::beacon_owner::publish_fixture(transport, target)?;
    }
    publish(
        transport,
        endpoint,
        vdev::Command::Up(Up {
            target,
            aid: u32::from(kind == Kind::Station),
            bssid: if kind == Kind::Station { PEER } else { LOCAL },
            non_transmitting: None,
        }),
    )?;
    Ok(target)
}

fn authority(target: VifTarget, role: Role) -> Result<(Authority, Route, Context), String> {
    authority_with_address(target, role, LOCAL)
}

fn authority_with_address(
    target: VifTarget,
    role: Role,
    local: [u8; 6],
) -> Result<(Authority, Route, Context), String> {
    let binding = Binding {
        scope: Scope {
            device: target.radio.boot.generation,
            radio: ONE,
            interface: Some(target.incarnation),
            link: Some(ONE),
            peer: Some(ONE),
        },
        channel: ONE,
    };
    let capabilities = Capabilities {
        rx: streams(2)?,
        tx: streams(2)?,
        width: Width::Mhz80,
        features: Features::HT_SMPS,
    };
    let mode = Mode {
        rx: streams(2)?,
        tx: streams(2)?,
        width: Width::Mhz80,
        smps: Smps::Off,
        uplink: Uplink::Enabled,
        er_su_disabled: false,
    };
    let authority = check(Authority::new(Initial {
        incarnation: ONE,
        binding,
        addresses: Addresses {
            local,
            peer: PEER,
            bssid: if role == Role::Station { PEER } else { local },
        },
        role,
        local_caps: capabilities,
        peer_caps: capabilities,
        chains: ChainProfiles {
            widths: [ChainProfile::DIRECT; 5],
        },
        local: mode,
        peer: mode,
        timeout_ms: NonZeroU32::new(100).ok_or("timeout")?,
    }))?;
    let two = NonZeroU8::new(2).ok_or("chains")?;
    let demand = Demand {
        static_rx: two,
        dynamic_rx: two,
        tx: two,
        width: Width::Mhz80,
    };
    Ok((
        authority,
        Route {
            vif: target,
            shared: binding,
        },
        Context {
            binding,
            admission: Admission::Awake,
            siblings: demand,
            capacity: demand,
            link_width: Width::Mhz80,
            managed: Managed {
                power_save: false,
                tdls: false,
                eml_active: false,
            },
        },
    ))
}

fn claimed_service() -> Result<Services, String> {
    let mut services = Services::default();
    let mut bytes = [0; 128];
    bytes[32] = 2;
    check(services.add_base(&bytes))?;
    Ok(services)
}

fn reject_mixed(
    transport: &mut Transport,
    endpoint: Endpoint,
    tx: &mut Tx<u32, Backend, &mut [OwnerSlot<u32>]>,
    pending: &mut [Option<ce_owner::HtcSend<u32>>; 1],
    transport_ticket: transport::ControlTicket,
    controller: &mut FirmwareControl,
    evidence: PolicyEvidence,
) -> Result<(), String> {
    let rejected = Err(IoError::Owner(ce_owner::Error::Transport(
        transport::Error::InvalidReservation,
    )));
    // A mixed doorbell cannot interleave another command with the
    // live authorization. Test both positions, retaining both owners.
    let unrelated = check(transport.prepare(endpoint, &0x4003_u32.to_le_bytes()))?;
    let mut unrelated = [Some(ce_owner::HtcSend {
        buffer: super::buffer(2, 12)?.ok_or("unrelated mapping")?,
        reservation: unrelated,
    })];
    // Even an otherwise valid singleton cannot satisfy the scoped
    // publication by substituting an unrelated reservation.
    assert_eq!(
        check(transport.publish_smps(
            transport_ticket,
            Authorization::Policy {
                controller,
                evidence
            },
            None,
            |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut unrelated, peers),
        ))?,
        rejected
    );
    assert!(unrelated[0].is_some());
    assert_eq!(transport.reserved(endpoint), 2);
    let mut send = unrelated[0].take().ok_or("unrelated")?;
    send.reservation = check(check(transport.publish_smps(
        transport_ticket,
        Authorization::Policy {
            controller,
            evidence,
        },
        None,
        |transport, peers| {
            let error = transport
                .published(send.reservation, peers)
                .err()
                .ok_or("unrelated retirement")?;
            assert_eq!(error.reason, transport::Error::InvalidReservation);
            Ok::<_, String>(error.reservation)
        },
    ))?)?;
    assert_eq!(transport.reserved(endpoint), 2);
    let mut batch = [pending[0].take(), Some(send)];
    for _ in 0..2 {
        assert_eq!(
            check(transport.publish_smps(
                transport_ticket,
                Authorization::Policy {
                    controller,
                    evidence
                },
                None,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut batch, peers),
            ))?,
            rejected
        );
        assert_eq!(transport.reserved(endpoint), 2);
        batch.swap(0, 1);
    }
    pending[0] = batch[0].take();
    check(transport.cancel(batch[1].take().ok_or("unrelated")?.reservation, None))?;
    Ok(())
}

fn exercise_policy_ce(
    transport: &mut Transport,
    endpoint: Endpoint,
    controller: &mut FirmwareControl,
    frame: transport::SmpsPolicyFrame,
    ticket: smps_control::Ticket,
    evidence: PolicyEvidence,
) -> Result<(), String> {
    let transport_ticket = frame.ticket();
    assert_eq!(
        &frame.bytes()[8..],
        &[
            2, 0x20, 2, 0, 12, 0, 0xda, 0, 0, 0, 0, 0, 3, 0, 0, 0, 17, 0, 0, 0
        ]
    );
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots[..],
    ))))?;
    let mut pending = [vdev_packet(frame, 1)?];
    let rejected = Err(IoError::Owner(ce_owner::Error::Transport(
        transport::Error::InvalidReservation,
    )));
    assert_eq!(
        tx.submit_htc(HTC_PIPE, transport, &mut pending, None),
        rejected
    );
    reject_mixed(
        transport,
        endpoint,
        &mut tx,
        &mut pending,
        transport_ticket,
        controller,
        evidence,
    )?;
    let mut sleeping = evidence;
    sleeping.context.admission = Admission::Blocked;
    assert_eq!(
        transport.publish_smps(
            transport_ticket,
            Authorization::Policy {
                controller,
                evidence: sleeping
            },
            None,
            |_, _| (),
        ),
        Err(transport::Error::Smps(smps_control::Error::Blocked))
    );
    backend.fail(true);
    assert_eq!(
        check(transport.publish_smps(
            transport_ticket,
            Authorization::Policy {
                controller,
                evidence
            },
            None,
            |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, peers),
        ))?,
        Err(IoError::Io("write"))
    );
    assert!(!controller.idle());
    assert_eq!(transport.reserved(endpoint), 1);
    backend.fail(false);
    assert_eq!(
        check(check(transport.publish_smps(
            transport_ticket,
            Authorization::Policy {
                controller,
                evidence
            },
            None,
            |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, peers),
        ))?)?,
        1
    );
    assert_eq!(
        controller.publication(ticket, Publication::Sent),
        Err(smps_control::Error::State)
    );
    assert!(!controller.idle());
    assert_eq!(
        controller.reserve(Parameter::DtimSingleRx(true)),
        Err(smps_control::Error::Busy)
    );
    check(controller.reconciled(ticket, evidence.route, evidence.owner, evidence.coverage))?;
    assert!(controller.idle());
    assert_eq!(transport.reserved(endpoint), 0);
    backend.remote(4);
    assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
    assert_eq!(
        check(tx.complete(HTC_PIPE))?
            .ok_or("completion")?
            .into_owner(),
        1
    );
    Ok(())
}

#[test]
fn smps_policy_uses_actual_service_and_original_ce_publication() -> Result<(), String> {
    for supported in [false, true] {
        let (mut transport, endpoint) = runtime(supported)?;
        let target = up(&mut transport, endpoint, Kind::Station)?;
        let (mut shared, route, ctx) = authority(target, Role::Station)?;
        check(shared.close())?;
        let profile = check(Profile::new(target.radio, &claimed_service()?, 0x38))?;
        let mut controller = check(FirmwareControl::new(
            route,
            ONE,
            profile,
            Coverage::Device,
            Role::Station,
            ctx,
            Some(&shared),
        ))?;
        let credits = transport.available(endpoint);
        for id in [0x22001_u32, smps_control::PARAM, smps_control::PEER_PARAM] {
            assert_eq!(
                transport.prepare(endpoint, &id.to_le_bytes()).err(),
                Some(transport::Error::ControlState)
            );
        }
        assert_eq!(transport.available(endpoint), credits);
        let ticket = check(controller.reserve(Parameter::UpperBeaconRssi(17)))?;
        let command = check(controller.arm(ticket, route, ONE, Coverage::Device, ctx))?;
        let result = transport.prepare_smps_policy(command);
        if !supported {
            assert_eq!(
                result.err(),
                Some(transport::Error::Smps(smps_control::Error::Unsupported))
            );
            check(controller.publication(ticket, Publication::NotSent))?;
            assert!(controller.idle());
            assert_eq!(transport.available(endpoint), credits);
            continue;
        }
        let frame = check(result)?;
        exercise_policy_ce(
            &mut transport,
            endpoint,
            &mut controller,
            frame,
            ticket,
            PolicyEvidence {
                route,
                owner: ONE,
                coverage: Coverage::Device,
                context: ctx,
            },
        )?;
    }
    Ok(())
}

fn live_ap_peer(
    peers: &mut peer::Registry<'_>,
) -> Result<(Transport, Endpoint, peer::Resolved), String> {
    let (mut transport, endpoint) = runtime(true)?;
    let target = up(&mut transport, endpoint, Kind::Ap)?;
    let link = reserve_link(peers, target, PEER)?;
    let create = check(transport.prepare_peer(
        peers,
        peer::Command::Create {
            link,
            kind: PeerKind::Default,
        },
        &mut [0; wireless_ath12k::wmi_assoc::MAX_BYTES],
    ))?;
    let reservation = create.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    check(transport.receive(PIPE.boot, 5, &peer_map(target, 11, PEER)?, Some(peers)))?;
    check(peers.activate(link))?;
    let original = check(peers.live_link(link))?;
    Ok((transport, endpoint, original))
}

fn prepare_current_peer_projection(
    transport: &mut Transport,
    peers: &peer::Registry<'_>,
    shared: &mut Authority,
    route: Route,
    ctx: Context,
    original: peer::Resolved,
) -> Result<smps_control::PeerProjection, String> {
    let projection = check(smps_control::peer_projection(
        peers,
        original,
        route,
        shared,
        ctx,
        streams(2)?,
    ))?;
    check(shared.observe(route.shared, Notification::Smps(Smps::Static)))?;
    assert_eq!(
        transport
            .prepare_smps_peer(&projection, peers, shared, ctx, streams(2)?)
            .err(),
        Some(transport::Error::Smps(smps_control::Error::Identity))
    );
    let projection = check(smps_control::peer_projection(
        peers,
        original,
        route,
        shared,
        ctx,
        streams(2)?,
    ))?;
    Ok(projection)
}

#[test]
fn smps_scope_holds_original_vdev_identity_and_slot_until_return() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, original) = live_ap_peer(peers)?;
        let (shared, route, ctx) = authority(original.spec.vif, Role::Ap)?;
        let projection = check(smps_control::peer_projection(
            peers,
            original,
            route,
            &shared,
            ctx,
            streams(2)?,
        ))?;
        let initial = transport.available(endpoint);
        let frame =
            check(transport.prepare_smps_peer(&projection, peers, &shared, ctx, streams(2)?))?;
        let ticket = frame.ticket();
        let mut pending = [vdev_packet(frame, 1)?];
        for (role, local) in [(Role::Station, LOCAL), (Role::Ap, [2, 1, 2, 3, 4, 6])] {
            let (foreign, _, _) = authority_with_address(original.spec.vif, role, local)?;
            // Identical scheduler projection alone does not establish
            // the actual original VDEV role or link address.
            assert_eq!(
                check(foreign.selection(ctx, streams(2)?))?,
                projection.selection()
            );
            assert_eq!(
                transport.publish_smps(
                    ticket,
                    Authorization::Peer {
                        authority: &foreign,
                        context: ctx,
                        local_tx_nss: streams(2)?
                    },
                    Some(peers),
                    |_, _| (),
                ),
                Err(transport::Error::Smps(smps_control::Error::Identity))
            );
        }
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend,
            &mut slots[..],
        ))))?;
        check(check(transport.publish_smps(
            ticket,
            Authorization::Peer {
                authority: &shared,
                context: ctx,
                local_tx_nss: streams(2)?,
            },
            Some(peers),
            |transport, peers| {
                let peers = peers.ok_or("peer registry")?;
                assert_eq!(
                    check(tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)))?,
                    1
                );
                // The doorbell consumed the prepared record, but the
                // original scoped controller has not yet retired.
                assert_eq!(
                    transport
                        .prepare_smps_peer(&projection, peers, &shared, ctx, streams(2)?)
                        .err(),
                    Some(transport::Error::Smps(smps_control::Error::Busy)),
                );
                Ok::<_, String>(())
            },
        ))?)?;
        assert_eq!(transport.reserved(endpoint), 0);
        regulatory_fixture::credits(&mut transport, endpoint, 1)?;
        assert_eq!(transport.available(endpoint), initial);
        let next =
            check(transport.prepare_smps_peer(&projection, peers, &shared, ctx, streams(2)?))?;
        check(transport.cancel(next.into_reservation(), Some(peers)))?;
        assert_eq!(transport.available(endpoint), initial);
        Ok(())
    })
}

#[test]
fn smps_peer_ce_rejects_replaced_or_retired_peer_and_preserves_credit() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint, original) = live_ap_peer(peers)?;
        let link = original.link;
        let (mut shared, route, ctx) = authority(original.spec.vif, Role::Ap)?;
        let projection = prepare_current_peer_projection(
            &mut transport,
            peers,
            &mut shared,
            route,
            ctx,
            original,
        )?;
        let initial = transport.available(endpoint);
        let frame =
            check(transport.prepare_smps_peer(&projection, peers, &shared, ctx, streams(2)?))?;
        let transport_ticket = frame.ticket();
        assert_eq!(&frame.bytes()[8..], projection.bytes());
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots[..],
        ))))?;
        let mut pending = [vdev_packet(frame, 1)?];
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers)),
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::InvalidReservation
            )))
        );
        assert_eq!(
            check(check(transport.publish_smps(
                transport_ticket,
                Authorization::Peer {
                    authority: &shared,
                    context: ctx,
                    local_tx_nss: streams(2)?
                },
                Some(peers),
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, peers),
            ))?)?,
            1
        );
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
        let frame =
            check(transport.prepare_smps_peer(&projection, peers, &shared, ctx, streams(2)?))?;
        let transport_ticket = frame.ticket();
        pending[0] = vdev_packet(frame, 2)?;
        check(shared.observe(route.shared, Notification::Smps(Smps::Dynamic)))?;
        assert_eq!(
            transport.publish_smps(
                transport_ticket,
                Authorization::Peer {
                    authority: &shared,
                    context: ctx,
                    local_tx_nss: streams(2)?
                },
                Some(peers),
                |_, _| (),
            ),
            Err(transport::Error::Smps(smps_control::Error::Identity))
        );
        check(peers.begin_delete(link))?;
        assert!(
            transport
                .publish_smps(
                    transport_ticket,
                    Authorization::Peer {
                        authority: &shared,
                        context: ctx,
                        local_tx_nss: streams(2)?
                    },
                    Some(peers),
                    |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, peers),
                )
                .is_err()
        );
        assert_eq!(transport.reserved(endpoint), 1);
        check(transport.cancel(
            pending[0].take().ok_or("retained")?.reservation,
            Some(peers),
        ))?;
        assert_eq!(transport.available(endpoint), initial);
        assert_eq!(transport.reserved(endpoint), 0);
        Ok(())
    })
}
