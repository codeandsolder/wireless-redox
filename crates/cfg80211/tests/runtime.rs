// SPDX-License-Identifier: GPL-2.0-only
//! Actual inventory, RF and MAC ownership at physical TX publication.

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use wireless_cfg80211::{
    dispatch::Error,
    inventory::{
        self as inv,
        capability::{Common, Role},
    },
    regulatory as rf,
    runtime::station::{self, LinkBinding},
};
use wireless_ieee80211::{
    channel::{Band, Channel},
    msdu::Ethernet,
    scatter::Span,
};
use wireless_mac80211::{
    mlme::{
        self, AuthOwner, Request, RequestKind, Security, Ssid, Timing, Work,
        topology::{Address, Association, LINK_COUNT, Link, Target},
    },
    runtime::tx::{self as mac, KeyOwner, Peer, PortPolicy, Radio, Route},
    tx_scheduler::{
        Ac, Cancel, Completion, Limits, OwnerSlot, PacketSlot, Policy, QueueId, QueueSlot,
        Selection, Traffic,
    },
};

type Test<T = ()> = Result<T, String>;
type Packet = Box<[u8; 32]>;
type Tx = Radio<Packet, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<mac::Packet<Packet>>>>;
type TestPeer = Peer<wireless_mac80211::rx_security::Keys<[u8; 16]>>;
type Inventory = inv::Authority<
    inv::Profile<'static>,
    Vec<Option<inv::Wiphy<inv::Profile<'static>>>>,
    Vec<Option<inv::Interface>>,
    Vec<Option<inv::Link>>,
>;
type Rf =
    rf::Authority<rf::Policy<'static>, [rf::DfsSlot; 2], [rf::GrantSlot; 4], [rf::NetworkSlot; 3]>;

const NS: NonZeroU64 = NonZeroU64::MIN;
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const BSSID: [u8; 6] = [2, 0, 0, 0, 0, 2];
const CH: Channel = Channel {
    band: Band::Ghz5,
    number: 36,
};
const FREQUENCY: inv::FrequencyRange = inv::FrequencyRange {
    low: 5_150_000,
    high: 5_250_000,
};
const PROFILE: inv::Profile<'static> = inv::Profile {
    radios: &[inv::Radio {
        id: NS,
        common: Common {
            roles: Role::Station.bit() | Role::Ap.bit(),
            features: 0,
            extended: [0; 4],
            mlo_roles: 0,
            max_links: 1,
            netns: true,
        },
        frequencies: &[FREQUENCY],
        combinations: &[],
    }],
    software_roles: 0,
    combinations: &[],
};
const RADIO_CHANNEL: rf::RadioChannel = rf::RadioChannel {
    channel: CH,
    max_bw_khz: 20_000,
    ofdm_bw_khz: 20_000,
    he_bw_khz: 20_000,
    eht_bw_khz: 20_000,
    restrictions: rf::Restrictions::NONE,
    features: rf::RadioFeatures::RADAR,
    radar_regions: rf::DfsRegions::one(rf::DfsRegion::Etsi),
};
const CHANNELS: [rf::RadioChannel; 2] = [
    RADIO_CHANNEL,
    rf::RadioChannel {
        channel: Channel {
            band: Band::Ghz5,
            number: 44,
        },
        ..RADIO_CHANNEL
    },
];
const RULES: [rf::Rule; 1] = [rf::Rule {
    start_khz: 5_150_000,
    end_khz: 5_250_000,
    max_bw_khz: 20_000,
    auto_bw: false,
    classes: rf::Classes::ALL,
    restrictions: rf::Restrictions::NONE,
    limits: rf::Limits {
        eirp_mbm: Some(2300),
        antenna_gain_mbi: Some(600),
        conducted_mbm: Some(2000),
        psd_mbm_mhz: None,
    },
    cac_ms: 0,
    wmm: None,
}];

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(n: u64) -> Test<NonZeroU64> {
    NonZeroU64::new(n).ok_or_else(|| "identity".into())
}
fn rf_authority() -> Test<Rf> {
    let history =
        rf::History::fresh(NS, 0, [rf::DfsSlot::empty(); 2]).map_err(|(e, _)| format!("{e:?}"))?;
    let policy = rf::Policy {
        channels: &CHANNELS,
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(rf::Source::constraints(&RULES)),
        firmware: rf::Source::constraints(&RULES),
        board: rf::Source::constraints(&RULES),
        environment: rf::Environment::Indoor,
        expires_ms: 100_000,
        dfs_region: rf::DfsRegion::Etsi,
        nop_ms: 1_800_000,
        pre_cac_ms: 1000,
        afc: None,
    };
    rf::Authority::start(
        rf::Resources {
            history,
            policy,
            grants: [rf::GrantSlot::empty(); 4],
            networks: [rf::NetworkSlot::empty(); 3],
        },
        0,
    )
    .map_err(|_| "rf authority".into())
}
fn grant(rf: &mut rf::Owner<'_, rf::Policy<'_>>, bssid: [u8; 6], now: u64) -> Test<rf::Grant> {
    let channel = check(rf::ChannelDef::new(
        CH,
        rf::Width::Mhz20,
        5_180_000,
        None,
        0,
    ))?;
    let network = check(rf.authorize_network(
        rf::NetworkEvidence {
            bssid,
            channel,
            class: rf::PowerClass::Legacy,
            limits: rf::Limits::default(),
            expires_ms: 5000,
        },
        now,
    ))?;
    check(rf.request(
        rf::Request {
            channel,
            operation: rf::Operation::Client(network),
            phy: rf::Phy::Eht,
            power: Some(rf::PowerEvidence {
                eirp_gain: 600,
                antenna_gain: 400,
                spectral_spreading: 1000,
            }),
            expires_ms: 1000,
        },
        now,
    ))
}
fn inventory() -> Test<Inventory> {
    check(inv::Authority::new(
        inv::Generations::default(),
        Vec::from([None]),
        Vec::from([None]),
        (0..2).map(|_| None).collect::<Vec<_>>(),
    ))
}
fn publish_link(
    reg: &mut inv::Registry<'_, inv::Profile<'static>>,
    grant: &rf::Grant,
) -> Test<(inv::Activation, inv::LinkId)> {
    publish_role(reg, grant, Role::Station)
}
fn publish_role(
    reg: &mut inv::Registry<'_, inv::Profile<'static>>,
    grant: &rf::Grant,
    role: Role,
) -> Test<(inv::Activation, inv::LinkId)> {
    let wiphy = check(reg.reserve_wiphy(NS, PROFILE))?;
    check(reg.publish_wiphy(wiphy))?;
    let id = check(reg.reserve_interface(
        wiphy,
        inv::InterfaceRegistration {
            role,
            address: MAC,
            radio: NS,
        },
    ))?;
    check(reg.bind_ifindex(NS, id, NonZeroU32::MIN))?;
    check(reg.publish_interface(id))?;
    let activation = check(reg.start(id))?;
    let link = check(reg.reserve_link(
        activation,
        inv::LinkSpec {
            number: inv::LinkNumber::Legacy,
            radio: NS,
            address: MAC,
            channel: Some(station::channel_use(grant)),
            beacon_interval: Some(100),
        },
    ))?;
    check(reg.publish_link(link))?;
    check(reg.publish_start(activation))?;
    Ok((activation, link))
}
fn connected(
    activation: inv::Activation,
    link: inv::LinkId,
) -> Test<(mlme::Station, mlme::ConnectionId)> {
    // Simulated acknowledged firmware SME: the actual state machine still
    // requires install and controlled-port driver acknowledgments.
    let ms = NonZeroU32::new(1000).ok_or("timing")?;
    let mut sta = mlme::Station::new(
        activation.interface().wire(),
        Timing {
            reports_ack: true,
            firmware_sme: true,
            driver_ms: ms,
            external_ms: ms,
            firmware_ms: ms,
        },
    );
    check(sta.up())?;
    let target = check(Target::single(Link {
        lifetime: link.lifetime(),
        local: Address::new(MAC).ok_or("mac")?,
        peer: Address::new(BSSID).ok_or("bssid")?,
        channel: CH,
    }))?;
    let (id, effect) = check(sta.start(
        Request {
            target,
            peer_lifetime: nz(99)?,
            ssid: Ssid::new(b"network").ok_or("ssid")?,
            authentication: AuthOwner::Firmware,
            kind: RequestKind::Connect,
            security: Security::Open,
        },
        0,
    ))?;
    let Work::Prepare(prep) = effect.work else {
        return Err("prepare".into());
    };
    let Work::FirmwareConnect(fw) = check(sta.prepared(prep, true, 1))?.work else {
        return Err("firmware".into());
    };
    let mut status = [None; LINK_COUNT];
    status[0] = Some(0);
    let Work::InstallAssociation(install, _) = check(sta.firmware_result(
        fw,
        Ok(Association {
            capability: 1,
            aid: NonZeroU16::new(1),
            links: 1,
            dormant: 0,
            status,
        }),
        2,
    ))?
    .work
    else {
        return Err("install".into());
    };
    let Work::SetPort(port, true) = check(sta.installed(install, true, 3))?.work else {
        return Err("port".into());
    };
    check(sta.port_result(port, true, 4))?;
    Ok((sta, id))
}
fn tx(sta: &mlme::Station, id: mlme::ConnectionId) -> Test<(Tx, TestPeer, Route)> {
    let mut radio = check(Radio::new(
        nz(71)?,
        Policy {
            aql: true,
            tx_airtime: true,
            rx_airtime: true,
            threshold: 1024,
            limits: [Limits::new(512, 1024).ok_or("limits")?; 4],
            weight: NonZeroU16::new(256).ok_or("weight")?,
            active_us: 100_000,
        },
        vec![OwnerSlot::default()],
        vec![QueueSlot::default()],
        (0..8).map(|_| PacketSlot::default()).collect::<Vec<_>>(),
    ))?;
    let peer = check(radio.register(
        sta,
        id,
        PortPolicy {
            ethertype: 0x888e,
            clear_control: false,
            protected_data: false,
        },
        KeyOwner::Hardware,
        [wireless_mac80211::runtime::tx::SequenceSource::Device; 16],
    ))?;
    let route = check(radio.add_queue(&peer, sta, 0, Traffic::NonQos))?;
    Ok((radio, peer, route))
}
fn reserve(
    radio: &mut Tx,
    peer: &TestPeer,
    sta: &mlme::Station,
    route: Route,
) -> Test<(Packet, mac::Reservation, QueueId)> {
    let mut bytes = Box::new([0; 32]);
    bytes[..6].copy_from_slice(&BSSID);
    bytes[6..12].copy_from_slice(&MAC);
    bytes[12..14].copy_from_slice(&[8, 0]);
    check(radio.enqueue(
        peer,
        sta,
        route,
        bytes,
        |p| {
            Ethernet::from_wire(Span::linear(p.as_slice()))
                .ok()
                .map(|f| f.header)
        },
        10000,
    ))?;
    assert!(radio.start_round(Ac::BestEffort));
    let Selection::Ready(q) = check(radio.next_queue(Ac::BestEffort))? else {
        return Err("selection".into());
    };
    let (packet, reservation) = check(radio.reserve(peer, sta, q, |_| 100))?.into_parts();
    Ok((packet, reservation, q))
}

#[test]
fn rf_renewal_and_revocation_between_mapping_and_publication_are_fenced() -> Test {
    let mut rf = rf_authority()?;
    let mut rf = rf.owner();
    let grant = grant(&mut rf, BSSID, 1)?;
    let mut inv = inventory()?;
    let mut reg = inv.registry();
    let (activation, link) = publish_link(&mut reg, &grant)?;
    let (sta, id) = connected(activation, link)?;
    let (mut radio, peer, route) = tx(&sta, id)?;
    let binding = check(LinkBinding::new(
        &reg,
        &mut rf,
        &sta,
        route,
        (activation, link),
        grant.ticket,
        5,
    ))?;
    let (packet, reservation, q) = reserve(&mut radio, &peer, &sta, route)?;
    let first = check(binding.prepare(&reg, &mut rf, &radio, (&peer, &sta), reservation, 6))?;
    assert_eq!(first.grant(), grant);
    check(rf.renew(grant.ticket, 2000, 7))?;
    assert_eq!(
        station::arm_batch(
            &reg,
            &mut rf,
            &mut radio,
            &[(first, 7u8)],
            |p| &p.0,
            8,
            |_| Ok((&peer, &sta))
        ),
        Err(Error::STALE)
    );
    let renewed = check(binding.prepare(&reg, &mut rf, &radio, (&peer, &sta), reservation, 9))?;
    assert_ne!(renewed, first);
    check(station::arm_batch(
        &reg,
        &mut rf,
        &mut radio,
        &[renewed],
        |p| p,
        10,
        |_| Ok((&peer, &sta)),
    ))?;
    check(radio.return_queue(q, 10001))?;
    assert_eq!(radio.pending_us(), 100);
    check(rf.revoke(grant.ticket, 11))?;
    assert_eq!(
        binding.validate(&reg, &mut rf, &sta, route, 12),
        Err(Error::STALE)
    );
    // RF revoke cannot release the old DMA owner. Actual terminal retirement
    // remains valid even after the control/RF identity has been closed.
    assert_eq!(radio.pending_us(), 100);
    check(radio.complete(renewed.mac(), Completion::Unmeasured, 12001))?;
    assert_eq!(radio.pending_us(), 0);
    assert_eq!(&packet[12..14], &[8, 0]);
    check(rf.release_after_drain(grant.ticket, None, 13))?;
    Ok(())
}

#[test]
fn wrong_network_and_closed_inventory_cannot_arm_qualified_mac_receipt() -> Test {
    let mut rf = rf_authority()?;
    let mut rf = rf.owner();
    let good = grant(&mut rf, BSSID, 1)?;
    let foreign = grant(&mut rf, [2, 0, 0, 0, 0, 3], 2)?;
    let mut inv = inventory()?;
    let mut reg = inv.registry();
    let (activation, link) = publish_link(&mut reg, &good)?;
    let (sta, id) = connected(activation, link)?;
    let (mut radio, peer, route) = tx(&sta, id)?;
    assert_eq!(
        LinkBinding::new(
            &reg,
            &mut rf,
            &sta,
            route,
            (activation, link),
            foreign.ticket,
            5
        ),
        Err(Error::PERMISSION)
    );
    let binding = check(LinkBinding::new(
        &reg,
        &mut rf,
        &sta,
        route,
        (activation, link),
        good.ticket,
        6,
    ))?;
    let (packet, reservation, q) = reserve(&mut radio, &peer, &sta, route)?;
    let pointer = packet.as_ptr();
    let staged = check(binding.prepare(&reg, &mut rf, &radio, (&peer, &sta), reservation, 7))?;
    check(reg.close_link(link))?;
    assert!(
        station::arm_batch(
            &reg,
            &mut rf,
            &mut radio,
            &[staged],
            |p| p,
            8,
            |_| Ok((&peer, &sta))
        )
        .is_err()
    );
    assert_eq!(radio.pending_us(), 100);
    check(radio.return_queue(q, 8000))?;
    check(radio.close_queue(route))?;
    let packet = check(radio.cancel(reservation, packet, Cancel::Requeue, 8001))?
        .ok_or("closed queue resurrected")?;
    assert_eq!(packet.packet().as_ptr(), pointer);
    assert_eq!(radio.pending_us(), 0);
    check(radio.retire_queue(&peer, q))?;
    check(reg.retire_link_drained(link))?;
    Ok(())
}

#[test]
fn scoped_gate_preserves_packet_and_fences_revoked_authority() -> Test {
    let mut rf = rf_authority()?;
    let mut rf = rf.owner();
    let grant = grant(&mut rf, BSSID, 1)?;
    let mut inv = inventory()?;
    let mut reg = inv.registry();
    let (activation, link) = publish_link(&mut reg, &grant)?;
    let (sta, id) = connected(activation, link)?;
    let (mut radio, peer, route) = tx(&sta, id)?;
    let binding = check(LinkBinding::new(
        &reg,
        &mut rf,
        &sta,
        route,
        (activation, link),
        grant.ticket,
        5,
    ))?;
    let live = station::TxLink {
        binding,
        peer: &peer,
        station: &sta,
    };
    let mut packet = Box::new([0; 32]);
    packet[..6].copy_from_slice(&BSSID);
    packet[6..12].copy_from_slice(&MAC);
    packet[12..14].copy_from_slice(&[8, 0]);
    let pointer = packet.as_ptr();
    let header = |p: &Packet| {
        Ethernet::from_wire(Span::linear(p.as_slice()))
            .ok()
            .map(|f| f.header)
    };
    check(
        station::Gate::new(&reg, &mut rf, &mut radio, (6, 6000))
            .enqueue(&live, route, packet, header),
    )?;
    assert!(radio.start_round(Ac::BestEffort));
    let Selection::Ready(q) = check(radio.next_queue(Ac::BestEffort))? else {
        return Err("selection".into());
    };
    let mut slot = None;
    let mut gate = station::Gate::new(&reg, &mut rf, &mut radio, (7, 7000));
    let reservation = check(gate.reserve(&live, q, |_| 100, &mut slot))?;
    let staged = check(gate.prepare(&live, reservation))?;
    let (packet, reservation) = slot.take().ok_or("lost packet")?.into_parts();
    assert_eq!(packet.as_ptr(), pointer);
    check(rf.revoke(grant.ticket, 8))?;
    let mut gate = station::Gate::new(&reg, &mut rf, &mut radio, (9, 9000));
    assert_eq!(
        gate.arm_batch(&[(staged, 42u32)], |item| &item.0, |_| Ok((&peer, &sta))),
        Err(Error::STALE)
    );
    let Err(rejected) = gate.enqueue(&live, route, packet, header) else {
        return Err("revoked authority admitted".into());
    };
    assert_eq!(rejected.reason, Error::STALE);
    assert_eq!(rejected.packet.as_ptr(), pointer);
    let returned = check(radio.cancel(reservation, rejected.packet, Cancel::Return, 9001))?
        .ok_or("lost cancelled packet")?;
    assert_eq!(returned.packet().as_ptr(), pointer);
    check(radio.return_queue(q, 9002))?;
    assert_eq!(radio.pending_us(), 0);
    check(rf.release_after_drain(grant.ticket, None, 10))?;
    Ok(())
}

#[path = "runtime/ap.rs"]
mod ap;

#[path = "runtime/mode.rs"]
mod mode;
