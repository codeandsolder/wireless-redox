// SPDX-License-Identifier: GPL-2.0-only
//! Independent wire vectors and physical/shared operating-mode boundaries.

use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    htt::PeerMap,
    peer::{Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode as PeerMode, Registry, StationSlot},
    platform_lifecycle::MAX_DEVICES,
    smps_control::{
        ChainResult, ChainStage, Coverage, Error, FirmwareControl, Inventory, Masks, Parameter,
        Profile, Publication, Route, peer_projection,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi::Services,
    wmi_peer::Kind,
};
use wireless_mac80211::{
    smps::{
        Addresses, Admission, Authority, Binding, Capabilities, ChainProfile, ChainProfiles,
        Change, Completion, Context, Demand, Effect, Features, Initial, Managed, Mode, Phase,
        Request, Role, Smps, Step, Streams, Ticket, Uplink, Width, wire::Notification,
    },
    telemetry::{Clock, Scope, Stamp},
};

type Test<T = ()> = Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
const ONE: NonZeroU64 = NonZeroU64::MIN;
const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];
const PEER: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(v) => v,
        None => ONE,
    }
}
fn count(value: u8) -> Test<NonZeroU8> {
    NonZeroU8::new(value).ok_or_else(|| "chain count".into())
}
fn streams(value: u8) -> Test<Streams> {
    Streams::new(value).ok_or_else(|| "NSS".into())
}
const fn time(ms: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: nz(100),
            hz: nz(1000),
        },
        ticks: ms,
    }
}
fn demand(s: u8, d: u8, tx: u8) -> Test<Demand> {
    Ok(Demand {
        static_rx: count(s)?,
        dynamic_rx: count(d)?,
        tx: count(tx)?,
        width: Width::Mhz80,
    })
}

fn fixture(local_smps: Smps, peer_smps: Smps) -> Test<(Authority, Route, Context)> {
    fixture_role(Role::Station, local_smps, peer_smps)
}
fn fixture_role(
    role: Role,
    local_smps: Smps,
    peer_smps: Smps,
) -> Test<(Authority, Route, Context)> {
    let route = Route {
        vif: VifTarget {
            radio: Radio {
                boot: BootIdentity {
                    device: nz(101),
                    generation: nz(102),
                },
                firmware_pdev: 1,
            },
            vdev: 7,
            incarnation: nz(103),
        },
        shared: Binding {
            scope: Scope {
                device: nz(1),
                radio: nz(2),
                interface: Some(nz(3)),
                link: Some(nz(4)),
                peer: Some(nz(5)),
            },
            channel: nz(6),
        },
    };
    let caps = Capabilities {
        rx: streams(4)?,
        tx: streams(4)?,
        width: Width::Mhz160,
        features: Features::HT_SMPS.union(Features::VHT).union(Features::HE),
    };
    let local = Mode {
        rx: streams(4)?,
        tx: streams(2)?,
        width: Width::Mhz80,
        smps: local_smps,
        uplink: Uplink::Enabled,
        er_su_disabled: false,
    };
    let peer = Mode {
        smps: peer_smps,
        ..local
    };
    let a = check(Authority::new(Initial {
        incarnation: nz(7),
        binding: route.shared,
        addresses: Addresses {
            local: LOCAL,
            peer: PEER,
            bssid: PEER,
        },
        role,
        local_caps: caps,
        peer_caps: caps,
        chains: ChainProfiles {
            widths: [ChainProfile::DIRECT; 5],
        },
        local,
        peer,
        timeout_ms: NonZeroU32::new(100).ok_or("timeout")?,
    }))?;
    let ctx = Context {
        binding: route.shared,
        admission: Admission::Awake,
        siblings: demand(2, 2, 3)?,
        capacity: demand(4, 4, 4)?,
        link_width: Width::Mhz80,
        managed: Managed {
            power_save: false,
            tdls: false,
            eml_active: false,
        },
    };
    Ok((a, route, ctx))
}

fn services() -> Test<Services> {
    let mut result = Services::default();
    let mut bits = [0; 128];
    bits[32] = 2; // base service 33: second bit in ninth word
    check(result.add_base(&bits))?;
    Ok(result)
}
fn profile(route: Route) -> Test<Profile> {
    check(Profile::new(route.vif.radio, &services()?, 0x38))
}
fn word_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|v| v.to_le_bytes()).collect()
}

#[test]
fn exact_implemented_parameter_wire_vectors() -> Test {
    let (mut a, route, ctx) = fixture(Smps::Off, Smps::Off)?;
    check(a.close())?;
    let owner = nz(200);
    let coverage = Coverage::Device;
    let mut slot = check(FirmwareControl::new(
        route,
        owner,
        profile(route)?,
        coverage,
        Role::Station,
        ctx,
        Some(&a),
    ))?;
    for (param, selector, value) in [
        (Parameter::UpperBeaconRssi(17), 3, 17),
        (Parameter::UpperBeaconRssi(0x80), 3, 0x80),
        (Parameter::LowerBeaconRssi(255), 4, 255),
        (Parameter::DtimSingleRx(true), 5, 1),
        (Parameter::DtimSingleRx(false), 5, 0),
    ] {
        let t = check(slot.reserve(param))?;
        let command = check(slot.arm(t, route, owner, coverage, ctx))?;
        assert_eq!(
            command.bytes(),
            word_bytes(&[0x0002_2002, 0x00da_000c, 7, selector, value])
        );
        check(slot.publication(t, Publication::Sent))?;
        assert!(!slot.idle());
        assert_eq!(slot.reserve(param), Err(Error::Busy));
        check(slot.reconciled(t, route, owner, coverage))?;
    }
    assert!(slot.idle());
    assert_eq!(a.view().phase, Phase::Closed);
    Ok(())
}

#[test]
fn service_qualification_and_exclusive_controller_handoff() -> Test {
    let (mut a, route, ctx) = fixture(Smps::Off, Smps::Off)?;
    let owner = nz(201);
    let coverage = Coverage::VirtualChannel;
    assert_eq!(
        Profile::new(route.vif.radio, &Services::default(), 0x38),
        Err(Error::Unsupported)
    );
    for mask in [0, 1, 2, 4, 0x40, 0x80, 0x7f] {
        assert_eq!(
            Profile::new(route.vif.radio, &services()?, mask),
            Err(Error::Unsupported)
        );
    }
    let limited = check(Profile::new(
        route.vif.radio,
        &services()?,
        (1 << 3) | (1 << 5),
    ))?;
    assert!(matches!(
        FirmwareControl::new(
            route,
            owner,
            limited,
            coverage,
            Role::Station,
            ctx,
            Some(&a)
        ),
        Err(Error::Blocked)
    ));
    check(a.close())?;
    assert!(matches!(
        FirmwareControl::new(route, owner, limited, coverage, Role::Ap, ctx, Some(&a)),
        Err(Error::Blocked)
    ));
    let mut eml = ctx;
    eml.managed.eml_active = true;
    assert!(matches!(
        FirmwareControl::new(
            route,
            owner,
            limited,
            coverage,
            Role::Station,
            eml,
            Some(&a)
        ),
        Err(Error::Blocked)
    ));
    // A closed controller for a different channel or role is not the
    // original controller's retirement proof.
    let mut foreign_route = route;
    foreign_route.shared.channel = nz(66);
    let mut foreign_context = ctx;
    foreign_context.binding = foreign_route.shared;
    assert!(matches!(
        FirmwareControl::new(
            foreign_route,
            owner,
            limited,
            coverage,
            Role::Station,
            foreign_context,
            Some(&a)
        ),
        Err(Error::Identity)
    ));
    let (mut foreign_ap, _, _) = fixture_role(Role::Ap, Smps::Off, Smps::Off)?;
    check(foreign_ap.close())?;
    assert!(matches!(
        FirmwareControl::new(
            route,
            owner,
            limited,
            coverage,
            Role::Station,
            ctx,
            Some(&foreign_ap)
        ),
        Err(Error::Identity)
    ));
    let mut slot = check(FirmwareControl::new(
        route,
        owner,
        limited,
        coverage,
        Role::Station,
        ctx,
        Some(&a),
    ))?;
    assert_eq!(
        slot.reserve(Parameter::LowerBeaconRssi(3)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        slot.reserve(Parameter::DtimSingleRx(false)),
        Err(Error::Blocked)
    );
    let t = check(slot.reserve(Parameter::UpperBeaconRssi(17)))?;
    assert_eq!(
        slot.arm(t, route, owner, coverage, eml),
        Err(Error::Blocked)
    );
    let mut sleeping = ctx;
    sleeping.admission = Admission::Blocked;
    assert_eq!(
        slot.arm(t, route, owner, coverage, sleeping),
        Err(Error::Blocked)
    );
    let mut retuned = ctx;
    retuned.binding.channel = nz(66);
    assert_eq!(
        slot.arm(t, route, owner, coverage, retuned),
        Err(Error::Identity)
    );
    assert_eq!(
        slot.arm(t, route, nz(202), coverage, ctx),
        Err(Error::Identity)
    );
    check(slot.cancel(t))?;
    assert!(slot.idle());
    Ok(())
}

#[test]
fn policy_publication_requires_actual_scope_reconciliation() -> Test {
    let (mut a, route, ctx) = fixture(Smps::Off, Smps::Off)?;
    check(a.close())?;
    let owner = nz(200);
    let coverage = Coverage::Device;
    let mut slot = check(FirmwareControl::new(
        route,
        owner,
        profile(route)?,
        coverage,
        Role::Station,
        ctx,
        Some(&a),
    ))?;
    let op = Parameter::DtimSingleRx(true);
    let t = check(slot.reserve(op))?;
    assert_eq!(slot.publication(t, Publication::Sent), Err(Error::State));
    assert_eq!(
        slot.arm(t, route, owner, Coverage::VirtualChannel, ctx),
        Err(Error::Identity)
    );
    let mut stale = route;
    stale.vif.radio.boot.generation = nz(999);
    assert_eq!(
        slot.arm(t, stale, owner, coverage, ctx),
        Err(Error::Identity)
    );
    let _command = check(slot.arm(t, route, owner, coverage, ctx))?;
    assert_eq!(slot.cancel(t), Err(Error::State));
    check(slot.publication(t, Publication::Sent))?;
    assert_eq!(slot.reserve(op), Err(Error::Busy));
    assert_eq!(
        slot.reconciled(t, stale, owner, coverage),
        Err(Error::Identity)
    );
    assert_eq!(
        slot.reconciled(t, route, owner, Coverage::VirtualChannel),
        Err(Error::Identity)
    );
    check(slot.reconciled(t, route, owner, coverage))?;
    let next = check(slot.reserve(op))?;
    assert_ne!(next, t);
    assert_eq!(slot.arm(t, route, owner, coverage, ctx), Err(Error::State));
    let _command = check(slot.arm(next, route, owner, coverage, ctx))?;
    check(slot.publication(next, Publication::Unknown))?;
    assert_eq!(
        slot.reconciled(t, route, owner, coverage),
        Err(Error::Identity)
    );
    check(slot.reconciled(next, route, owner, coverage))?;
    let t = check(slot.reserve(op))?;
    let _command = check(slot.arm(t, route, owner, coverage, ctx))?;
    check(slot.publication(t, Publication::NotSent))?;
    assert!(slot.idle());
    let t = check(slot.reserve(op))?;
    let _command = check(slot.arm(t, route, owner, coverage, ctx))?;
    check(slot.abandon(t))?;
    assert_eq!(slot.reserve(op), Err(Error::Busy));
    check(slot.reconciled(t, route, owner, coverage))?;
    Ok(())
}

const INVENTORY: Inventory = Inventory {
    rx: 0x95,
    tx: 0x2a5,
};
const WIDE: Masks = Masks {
    static_rx: 0x95,
    dynamic_rx: 0x95,
    tx: 0xa5,
    width: Width::Mhz80,
};
const NARROW: Masks = Masks {
    static_rx: 0x5,
    dynamic_rx: 0x5,
    tx: 0xa1,
    width: Width::Mhz80,
};

fn chains(effect: Effect, step: Step) -> Test<Ticket> {
    let Effect::Chains(t, _) = effect else {
        return Err("chain stage expected".into());
    };
    assert_eq!(t.step(), step);
    Ok(t)
}
fn acknowledge(
    a: &mut Authority,
    effect: Effect,
    ctx: Context,
    ms: u64,
    expected: Smps,
) -> Test<Effect> {
    let Effect::Notify(t, Notification::Smps(mode)) = effect else {
        return Err("SMPS action expected".into());
    };
    assert_eq!(mode, expected);
    assert_eq!(check(a.authorize(t, ctx, time(ms)))?, None);
    check(a.complete(t, Completion::Acknowledged, time(ms + 1)))
}

#[test]
fn shared_chain_transition_preserves_siblings_and_notification_order() -> Test {
    let (mut a, route, ctx) = fixture(Smps::Off, Smps::Off)?;
    let notify = check(a.begin(Change::Smps(Request::Fixed(Smps::Static)), ctx, time(0)))?;
    // Narrow only after the actual peer ACK.
    let before = a.view();
    assert_eq!(before.advertised.ok_or("advertised")?.value.smps, Smps::Off);
    let finalize = acknowledge(&mut a, notify, ctx, 1, Smps::Static)?;
    assert_eq!(a.view().applied.ok_or("applied")?.value.static_rx.get(), 4);
    let t = chains(finalize, Step::Finalize)?;
    let mut stage = check(ChainStage::authorize(&mut a, route, t, ctx, time(3)))?;
    assert_eq!(stage.demand(), demand(2, 2, 3)?);
    let invalid = Masks {
        static_rx: 1,
        ..NARROW
    };
    assert_eq!(stage.plan(INVENTORY, invalid), Err(Error::Blocked));
    let invalid = Masks {
        static_rx: 0x10,
        dynamic_rx: 0x5,
        ..NARROW
    };
    assert_eq!(stage.plan(INVENTORY, invalid), Err(Error::Invalid));
    let invalid = Masks { tx: 0x80, ..NARROW };
    assert_eq!(stage.plan(INVENTORY, invalid), Err(Error::Blocked));
    check(stage.plan(INVENTORY, NARROW))?;
    assert_eq!(stage.plan(INVENTORY, NARROW), Err(Error::Busy));
    let mut foreign = route;
    foreign.vif.incarnation = nz(999);
    assert_eq!(
        stage.complete(&mut a, foreign, t, ChainResult::Applied(NARROW), time(4)),
        Err(Error::Identity)
    );
    assert_eq!(
        check(stage.complete(&mut a, route, t, ChainResult::Applied(NARROW), time(4)))?,
        Effect::None
    );
    assert_eq!(a.view().applied.ok_or("applied")?.value.static_rx.get(), 1);
    // Widen before publishing a higher receive capability.
    let t = chains(
        check(a.begin(Change::Smps(Request::Fixed(Smps::Off)), ctx, time(5)))?,
        Step::Prepare,
    )?;
    let mut stage = check(ChainStage::authorize(&mut a, route, t, ctx, time(6)))?;
    assert_eq!(stage.demand(), demand(4, 4, 3)?);
    check(stage.plan(INVENTORY, WIDE))?;
    let notify = check(stage.complete(&mut a, route, t, ChainResult::Applied(WIDE), time(7)))?;
    assert_eq!(
        a.view().advertised.ok_or("advertised")?.value.smps,
        Smps::Static
    );
    assert_eq!(a.view().applied.ok_or("applied")?.value.static_rx.get(), 4);
    assert_eq!(
        acknowledge(&mut a, notify, ctx, 8, Smps::Off)?,
        Effect::None
    );
    assert_eq!(
        a.view().advertised.ok_or("advertised")?.value.smps,
        Smps::Off
    );
    Ok(())
}

#[test]
fn actual_mask_mismatch_is_uncertain_not_chain_success() -> Test {
    let (mut a, route, ctx) = fixture(Smps::Static, Smps::Off)?;
    let t = chains(
        check(a.begin(Change::Smps(Request::Fixed(Smps::Off)), ctx, time(0)))?,
        Step::Prepare,
    )?;
    let mut stage = check(ChainStage::authorize(&mut a, route, t, ctx, time(1)))?;
    check(stage.plan(INVENTORY, WIDE))?;
    // Same physical chain counts but different observed TX mask.
    let other = Masks { tx: 0x2a1, ..WIDE };
    let fence = check(stage.complete(&mut a, route, t, ChainResult::Applied(other), time(2)))?;
    let Effect::Fence(fence) = fence else {
        return Err("uncertainty must fence".into());
    };
    assert_eq!(a.view().phase, Phase::Fencing);
    assert_eq!(a.view().applied, None);
    assert!(
        stage
            .complete(&mut a, route, t, ChainResult::Applied(WIDE), time(3))
            .is_err()
    );
    check(a.fenced(fence))?;
    assert_eq!(a.view().phase, Phase::Closed);
    Ok(())
}

#[test]
fn peer_projection_uses_peer_not_local_mode_and_original_registry_binding() -> Test {
    let (mut a, route, ctx) = fixture_role(Role::Ap, Smps::Off, Smps::Off)?;
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 2];
    let mut links = [LinkSlot::default(); 2];
    let mut by_link = vec![None; 1024];
    let mut by_mld = vec![None; MLD_COUNT];
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(route.vif.radio.boot);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        1024,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let station = check(registry.create_station(PEER, PeerMode::HostMld(17)))?;
    let link = check(registry.create_link(
        station,
        LinkSpec {
            device: 0,
            pdev: 1,
            hardware_link: 2,
            logical_link: 0,
            ieee_link: 1,
            vif: route.vif,
            address: PEER,
        },
    ))?;
    let command = check(registry.prepare_create(link, Kind::Default, &mut [0; 36]))?;
    check(registry.publication(command.ticket()))?.commit();
    check(registry.map_link(
        0,
        route.vif.radio.boot,
        PeerMap {
            vdev: 7,
            address: PEER,
            peer: 42,
            hardware: None,
        },
    ))?;
    check(registry.activate(link))?;
    let live = check(registry.live_link(link))?;
    let mut previous = None::<wireless_ath12k::smps_control::PeerProjection>;
    for (mode, value, nss, rts) in [
        (Smps::Off, 0, 2, false),
        (Smps::Static, 1, 1, false),
        (Smps::Dynamic, 2, 2, true),
    ] {
        check(a.observe(route.shared, Notification::Smps(mode)))?;
        let projection = check(peer_projection(
            &registry,
            live,
            route,
            &a,
            ctx,
            streams(2)?,
        ))?;
        assert_eq!(projection.peer(), live);
        assert_eq!(
            projection.bytes(),
            word_bytes(&[0x6004, 0x0064_0014, 7, 0x3322_1102, 0x5544, 1, value])
        );
        assert_eq!(projection.selection().limit.streams.get(), nss);
        assert_eq!(projection.selection().limit.rts_for_multiple, rts);
        check(projection.validate(&registry, &a, ctx, streams(2)?))?;
        if let Some(old) = previous {
            assert_eq!(
                old.validate(&registry, &a, ctx, streams(2)?),
                Err(Error::Identity)
            );
        }
        previous = Some(projection);
        assert_eq!(
            a.view().advertised.ok_or("advertised")?.value.smps,
            Smps::Off
        );
    }
    // Another live station on the same VDEV cannot receive the first
    // station's mode projection, even though its firmware VDEV matches.
    let other_address = [2, 0x11, 0x22, 0x33, 0x44, 0x56];
    let other_station = check(registry.create_station(other_address, PeerMode::Single))?;
    let other_link = check(registry.create_link(
        other_station,
        LinkSpec {
            address: other_address,
            ..live.spec
        },
    ))?;
    let command = check(registry.prepare_create(other_link, Kind::Default, &mut [0; 36]))?;
    check(registry.publication(command.ticket()))?.commit();
    check(registry.map_link(
        0,
        route.vif.radio.boot,
        PeerMap {
            vdev: u8::try_from(route.vif.vdev).map_err(|e| e.to_string())?,
            address: other_address,
            peer: 43,
            hardware: None,
        },
    ))?;
    check(registry.activate(other_link))?;
    let other = check(registry.live_link(other_link))?;
    assert_eq!(
        peer_projection(&registry, other, route, &a, ctx, streams(2)?),
        Err(Error::Identity)
    );
    check(registry.begin_delete(link))?;
    assert!(peer_projection(&registry, live, route, &a, ctx, streams(2)?).is_err());
    assert!(
        previous
            .ok_or("missing staged projection")?
            .validate(&registry, &a, ctx, streams(2)?)
            .is_err()
    );
    Ok(())
}
