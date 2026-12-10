// SPDX-License-Identifier: GPL-2.0-only
//! Actual transport and CE publication checks for original SMPS ownership.

use super::{
    Backend, HTC_PIPE, PIPE, check, htc_transport, initialize, peer_map, program_vdev_runtime,
    radio_initialized_with_plan, regulatory_fixture, reserve_link, vdev_create,
    vdev_packet, vdev_response, vdev_runtime_from, vdev_start, with_peer_registry, wmi_fixture,
};
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    ce_owner::{self, IoError, OwnerSlot, Tx},
    htc::Endpoint,
    peer,
    smps_control::{self, Coverage, FirmwareControl, Parameter, Profile, Publication, Route},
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

fn runtime(smps_service: bool) -> Result<(Transport, Endpoint), String> {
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
            local: LOCAL,
            peer: PEER,
            bssid: if role == Role::Station { PEER } else { LOCAL },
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
        assert_eq!(frame.ticket(), ticket);
        assert_eq!(
            &frame.bytes()[8..],
            &[
                2, 0x20, 2, 0, 12, 0, 0xda, 0, 0, 0, 0, 0, 3, 0, 0, 0, 17, 0, 0, 0
            ]
        );
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((initialize(HTC_PIPE)?.tx.ok_or("source")?, backend.clone(), &mut slots[..]))))?;
        let mut pending = [vdev_packet(frame, 1)?];
        backend.fail(true);
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
            Err(IoError::Io("write"))
        );
        assert!(!controller.idle());
        assert_eq!(transport.reserved(endpoint), 1);
        backend.fail(false);
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
            1
        );
        check(controller.publication(ticket, Publication::Sent))?;
        assert!(!controller.idle());
        assert_eq!(
            controller.reserve(Parameter::DtimSingleRx(true)),
            Err(smps_control::Error::Busy)
        );
        check(controller.reconciled(ticket, route, ONE, Coverage::Device))?;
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
    }
    Ok(())
}

#[test]
fn smps_peer_ce_rejects_replaced_or_retired_peer_and_preserves_credit() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, endpoint) = runtime(true)?;
        let target = up(&mut transport, endpoint, Kind::Ap)?;
        let (mut shared, route, ctx) = authority(target, Role::Ap)?;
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
        let projection = check(smps_control::peer_projection(
            peers,
            original,
            route,
            &shared,
            ctx,
            streams(2)?,
        ))?;
        check(shared.observe(route.shared, Notification::Smps(Smps::Static)))?;
        assert_eq!(
            transport
                .prepare_smps_peer(&projection, peers, &shared, ctx, streams(2)?)
                .err(),
            Some(transport::Error::Smps(smps_control::Error::Identity))
        );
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
        assert_eq!(&frame.bytes()[8..], projection.bytes());
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((initialize(HTC_PIPE)?.tx.ok_or("source")?, backend, &mut slots[..]))))?;
        let mut pending = [vdev_packet(frame, 1)?];
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
            Err(IoError::Owner(ce_owner::Error::Transport(
                transport::Error::PeerRegistryRequired
            )))
        );
        check(peers.begin_delete(link))?;
        assert!(
            tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, Some(peers))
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
