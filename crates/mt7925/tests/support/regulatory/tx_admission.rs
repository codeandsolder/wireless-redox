// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use wireless_ieee80211::scatter::Span;
use wireless_mac80211::{
    rx_data::{Cleartext, Role},
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, Install, KeyEpoch, Keys, Scope},
};
use wireless_mt7925::{
    control::{
        self, Authentication, BasicBss, Bss, BssMembership, BssMode, BssState, Cipher, Connection,
        EncryptionStatus, Plan, Security, Selectors,
    },
    key::{Batch, Binding, Inventory, PAYLOAD_LEN, local},
    mac_tx::{self, Flags, Format, Protection, Queue, Request, Timing},
    rx_admission::{Link as RxLink, Offload, Policy as RxPolicy, TkipMic},
    rx_normalize::Context,
    station::{Operation, Outcome, Registry},
    status::Station,
    tx_admission::{self, Authority, Error, Grant, Intent, OwnerContext, PeerContext},
};

const LOCAL: [u8; 6] = [2, 0, 0, 0, 0, 1];
const REMOTE: [u8; 6] = [2, 0, 0, 0, 0, 2];
const PEER: NonZeroU64 = NonZeroU64::MIN;
const CHANNELS: [HostChannel<'static>; 9] = [
    host(Band::Ghz5, 36, 36),
    host(Band::Ghz5, 40, 36),
    host(Band::Ghz5, 44, 36),
    host(Band::Ghz5, 48, 36),
    host(Band::Ghz2, 1, 30),
    host(Band::Ghz6, 1, 18),
    host(Band::Ghz6, 5, 16),
    host(Band::Ghz6, 9, 20),
    host(Band::Ghz6, 13, 22),
];
const HOME: ChannelContext = channel(Band::Ghz5, 36, 36, Bandwidth::Mhz20);
const OTHER: ChannelContext = channel(Band::Ghz5, 40, 40, Bandwidth::Mhz20);
const DATA: [u8; 18] = [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 1, 2, 3, 4];
const EAPOL: [u8; 18] = [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x88, 0x8e, 1, 2, 3, 4];

fn policy() -> Result<Policy<'static>, String> {
    Ok(Policy {
        country: check(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        world_fallback: false,
        unii: 0x1f,
        eht: true,
        streams: 4,
        channels: &CHANNELS,
    })
}

fn radio() -> Result<(Regulatory, Table), String> {
    let image = image()?;
    let config = configure(&image, 1)?;
    let mut radio = Regulatory::new(EPOCH);
    let mut table = Table::new();
    let mut link = RegulatoryLink::default();
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 1024];
    let mut tx = [0; 8192];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(radio.apply(config, policy()?, &mut table, &mut transport, &mut tx))?;
    Ok((radio, table))
}

const fn selectors(id: u8) -> Selectors {
    Selectors {
        own_mac: id,
        radio: Some(id),
        wmm: id,
        firmware_link: id,
    }
}

fn install_interface(
    registry: &mut Registry,
    interface: Station,
    id: u8,
    primary: Option<Station>,
    channel: ChannelContext,
    connection: Connection,
) -> Result<(), String> {
    let ticket = check(registry.begin(interface, Operation::Install))?;
    let target = check(registry.target(ticket))?;
    let mut device = [0; 16];
    let mut payload = [0; 128];
    let dev = check(control::device(
        target,
        selectors(id),
        LOCAL,
        true,
        &mut device,
    ))?;
    let mut bss = check(Bss::new(target, selectors(id), &mut payload))?;
    check(bss.basic(
        registry,
        BasicBss {
            connection,
            state: BssState::Connected,
            broadcast: interface,
            station: interface,
            bssid: if connection == Connection::InfrastructureAp {
                LOCAL
            } else {
                REMOTE
            },
            beacon_interval: 100,
            dtim_period: 2,
            phy_mode: if channel.control.band == Band::Ghz6 {
                [0, 9]
            } else {
                [0x81, 4]
            },
            non_ht_phy: 1,
        },
    ))?;
    check(bss.channel(channel))?;
    if connection == Connection::InfrastructureAp {
        check(bss.security(Security {
            authentication: Authentication::Wpa2Psk,
            status: EncryptionStatus::Ccmp,
            cipher: Cipher::Ccmp,
        }))?;
    }
    check(bss.mld(
        registry,
        BssMembership {
            mode: primary.map_or(BssMode::Single, |primary| BssMode::Multi {
                primary,
                link: id,
                eml: false,
            }),
            mac: LOCAL,
        },
    ))?;
    let requests = [dev, check(bss.finish())?];
    check(check(Plan::new(registry, ticket, &requests))?.complete(registry, Outcome::Accepted))?;
    check(registry.activate(interface))
}

fn install_peer(
    registry: &mut Registry,
    interface: Station,
    id: u8,
) -> Result<PeerContext, String> {
    let lifetime = NonZeroU64::MIN.saturating_add(100 + u64::from(id));
    let station = check(registry.reserve_peer(interface, PEER, id, lifetime))?;
    let ticket = check(registry.begin(station, Operation::Install))?;
    check(registry.complete(ticket, Outcome::Accepted))?;
    check(registry.activate(station))?;
    Ok(PeerContext {
        link: RxLink {
            station,
            peer: PEER,
            id,
            lifetime,
            revision: NonZeroU64::MIN,
            addresses: Context {
                local: LOCAL,
                peer: REMOTE,
                bssid: REMOTE,
            },
        },
        key: None,
        policy: RxPolicy {
            role: Role::Station,
            four_address: false,
            direct_link_peer: false,
            admission: wireless_mac80211::mlme::Admission::Data,
            protocol: 0x888e,
            cleartext: Cleartext::Allowed,
            offload: Offload {
                translation: true,
                tkip: TkipMic::Unverified,
            },
        },
    })
}

const fn request(peer: PeerContext, mld: bool) -> Request {
    let sel = selectors(peer.link.id);
    Request {
        wlan: peer.link.station.wlan,
        link: Some(mac_tx::Link {
            own_mac: sel.own_mac,
            wmm: sel.wmm,
            band: sel.radio,
            mld,
            basic_rate: 18,
            multicast_rate: None,
            beacon_rate: None,
        }),
        queue: Queue::Access(0),
        format: Format::Ethernet { qos: true },
        tid: 0,
        pid: 1,
        protection: Protection::None,
        flags: Flags::NONE,
        timing: Timing::Normal,
    }
}

const fn grant(interface: Station) -> Grant {
    Grant {
        interface,
        usage: Usage::Client(Client::Legacy),
    }
}

fn resolve(peers: &[PeerContext], station: Station) -> Option<OwnerContext> {
    peers
        .iter()
        .copied()
        .find(|peer| peer.link.station == station)
        .map(OwnerContext::Peer)
}

fn admit(
    registry: &Registry,
    rf: &(Regulatory, Table),
    intent: Intent<'_>,
    bytes: &[u8],
    peers: &[PeerContext],
) -> Result<Authority, Error> {
    tx_admission::authorize(
        registry,
        &rf.0,
        intent,
        Span::linear(bytes),
        |station| resolve(peers, station),
        |w| rf.0.permit(&rf.1, w.channel, w.usage, w.phy),
    )
}

#[test]
fn station_and_regulatory_revisions_reject_staged_packets() -> Result<(), String> {
    let mut rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    install_interface(
        &mut registry,
        interface,
        0,
        None,
        HOME,
        Connection::InfrastructureStation,
    )?;
    let peer = install_peer(&mut registry, interface, 0)?;
    let station = peer.link.station;
    let grants = [grant(interface)];
    let intent = Intent {
        station,
        request: request(peer, false),
        key: None,
        grants: &grants,
    };
    let authority = check(admit(&registry, &rf, intent, &DATA, &[peer]))?;
    check(authority.check(&registry, &rf.0, |_| Some(OwnerContext::Peer(peer))))?;
    check(registry.close(station))?;
    assert_eq!(
        authority.check(&registry, &rf.0, |_| Some(OwnerContext::Peer(peer))),
        Err(Error::Station)
    );
    check(registry.cancel_close(station))?;
    check(registry.activate(station))?;
    assert_eq!(
        authority.check(&registry, &rf.0, |_| Some(OwnerContext::Peer(peer))),
        Err(Error::Station)
    );
    let authority = check(admit(&registry, &rf, intent, &DATA, &[peer]))?;
    rf.0.close();
    assert_eq!(
        authority.check(&registry, &rf.0, |_| Some(OwnerContext::Peer(peer))),
        Err(Error::Radio)
    );
    Ok(())
}

#[test]
fn multilink_requires_all_egress_permits_and_current_associations() -> Result<(), String> {
    let rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let first = check(registry.reserve_interface())?;
    let second = check(registry.reserve_interface())?;
    install_interface(
        &mut registry,
        first,
        0,
        Some(first),
        HOME,
        Connection::InfrastructureStation,
    )?;
    install_interface(
        &mut registry,
        second,
        1,
        Some(first),
        OTHER,
        Connection::InfrastructureStation,
    )?;
    let left = install_peer(&mut registry, first, 0)?;
    let right = install_peer(&mut registry, second, 1)?;
    let grants = [grant(first), grant(second)];
    let mut peers = [left, right];
    let mut intent = Intent {
        station: left.link.station,
        request: request(left, true),
        key: None,
        grants: &grants,
    };
    let mut observed = Vec::new();
    let authority = check(tx_admission::authorize(
        &registry,
        &rf.0,
        intent,
        Span::linear(&DATA),
        |station| resolve(&peers, station),
        |w| {
            observed.push((w.channel.control.number, w.phy));
            rf.0.permit(&rf.1, w.channel, w.usage, w.phy)
        },
    ))?;
    assert_eq!(
        observed,
        [
            (36, Phy::Ofdm),
            (36, Phy::He),
            (36, Phy::Eht),
            (40, Phy::Ofdm),
            (40, Phy::He),
            (40, Phy::Eht)
        ]
    );
    intent.grants = &grants[..1];
    assert_eq!(
        admit(&registry, &rf, intent, &DATA, &peers),
        Err(Error::Radio)
    );
    intent.grants = &grants;
    assert_eq!(
        tx_admission::authorize(
            &registry,
            &rf.0,
            intent,
            Span::linear(&DATA),
            |station| resolve(&peers, station),
            |w| rf.0.permit(&rf.1, HOME, w.usage, w.phy)
        ),
        Err(Error::Radio)
    );
    peers[1].link.revision = check(NonZeroU64::try_from(2u64))?;
    assert_eq!(
        authority.check(&registry, &rf.0, |station| resolve(&peers, station)),
        Err(Error::Station)
    );
    check(registry.close(right.link.station))?;
    assert_eq!(
        admit(&registry, &rf, intent, &DATA, &peers),
        Err(Error::Station)
    );
    Ok(())
}

#[test]
fn controlled_port_and_exact_key_identity() -> Result<(), String> {
    let rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    install_interface(
        &mut registry,
        interface,
        0,
        None,
        HOME,
        Connection::InfrastructureStation,
    )?;
    let mut peer = install_peer(&mut registry, interface, 0)?;
    let station = peer.link.station;
    let grants = [grant(interface)];
    let mut intent = Intent {
        station,
        request: request(peer, false),
        key: None,
        grants: &grants,
    };
    peer.policy.admission = wireless_mac80211::mlme::Admission::Closed;
    assert_eq!(
        admit(&registry, &rf, intent, &EAPOL, &[peer]),
        Err(Error::Port)
    );
    peer.policy.admission = wireless_mac80211::mlme::Admission::ControlPort;
    assert_eq!(
        admit(&registry, &rf, intent, &DATA, &[peer]),
        Err(Error::Port)
    );
    check(admit(&registry, &rf, intent, &EAPOL, &[peer]))?;
    let mut custom = EAPOL;
    custom[12..14].copy_from_slice(&0x88b5_u16.to_be_bytes());
    peer.policy.protocol = 0x88b5;
    assert_eq!(
        admit(&registry, &rf, intent, &EAPOL, &[peer]),
        Err(Error::Port)
    );
    check(admit(&registry, &rf, intent, &custom, &[peer]))?;
    peer.policy.protocol = 0x888e;
    peer.policy.admission = wireless_mac80211::mlme::Admission::Data;
    peer.policy.cleartext = Cleartext::ControlPortOnly;
    assert_eq!(
        admit(&registry, &rf, intent, &DATA, &[peer]),
        Err(Error::Port)
    );
    let (identity, stale) = install_key(&mut registry, station)?;
    peer.key = Some(identity);
    intent.request.protection = Protection::Encrypt;
    assert_eq!(
        admit(&registry, &rf, intent, &DATA, &[peer]),
        Err(Error::Key)
    );
    intent.key = Some(identity);
    let authority = check(admit(&registry, &rf, intent, &DATA, &[peer]))?;
    let mut reprogrammed = peer;
    reprogrammed.key = Some(stale);
    assert_eq!(
        authority.check(&registry, &rf.0, |_| Some(OwnerContext::Peer(reprogrammed))),
        Err(Error::Key)
    );
    intent.key = Some(stale);
    assert_eq!(
        admit(&registry, &rf, intent, &DATA, &[peer]),
        Err(Error::Key)
    );
    Ok(())
}

fn install_key(registry: &mut Registry, station: Station) -> Result<(KeyEpoch, KeyEpoch), String> {
    check(registry.close(station))?;
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let mut material = Some([0x42; 16]);
    let Install::Program(op) = check(keys.stage(
        0,
        Algorithm::Ccmp128,
        PacketNumber::new(0),
        &mut material,
        &mut None,
    ))?
    else {
        return Err("unexpected existing key".into());
    };
    let bindings = [Binding {
        station,
        address: REMOTE,
        bssid: REMOTE,
        own_mac: 0,
    }];
    let mut inventory = Inventory::new();
    let batch = check(Batch::new(registry, &keys, op, &bindings, &mut inventory))?;
    let mut session = Session::new(EPOCH);
    let mut link = RegulatoryLink::default();
    let mut rx = [0; 1024];
    let mut tx = [0; PAYLOAD_LEN];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(check(batch.execute(&mut keys, &mut transport, &mut tx))?.commit(registry))?;
    check(registry.cancel_close(station))?;
    check(registry.activate(station))?;
    let original = keys.epoch(0).ok_or("installed epoch")?;
    // A reprogram of the same original material retains Identity but
    // invalidates its epoch. Construct that exact stale authority without
    // changing the registry used by this test.
    let reprogram = check(keys.reprogram_quiesced(op.identity()))?;
    check(keys.finish_install(reprogram, wireless_mac80211::rx_security::Outcome::Accepted))?;
    let newer = keys.epoch(0).ok_or("reprogrammed epoch")?;
    assert_eq!(original.identity(), newer.identity());
    assert_ne!(original, newer);
    Ok((original, newer))
}

#[test]
fn local_group_lease_and_tx_authority() -> Result<(), String> {
    let rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    let mut group = check(local::Group::new(
        &registry,
        interface,
        Box::new(Keys::new(local::scope(interface), false)),
    ))?;
    install_interface(
        &mut registry,
        interface,
        0,
        None,
        HOME,
        Connection::InfrastructureAp,
    )?;
    assert!(group.take(&registry).is_err());
    check(registry.close(interface))?;
    let mut lease = check(group.take(&registry))?;
    assert!(!group.returned());
    assert!(group.take(&registry).is_err());
    let mut material = Some([0x42; 16]);
    let Install::Program(op) = check(lease.keys().stage(
        1,
        Algorithm::Ccmp128,
        PacketNumber::new(0),
        &mut material,
        &mut None,
    ))?
    else {
        return Err("unexpected existing key".into());
    };
    program_group(&mut registry, interface, lease.keys(), op)?;
    check(group.restore(lease))?;
    assert_eq!(group.current(), Some(op.identity()));
    check(registry.cancel_close(interface))?;
    check(registry.activate(interface))?;
    verify_group_tx(&registry, &rf, interface, group.current_epoch())?;
    check(registry.close(interface))?;
    let mut lease = check(group.take(&registry))?;
    let remove = check(lease.keys().begin_remove(op.identity()))?;
    program_group(&mut registry, interface, lease.keys(), remove)?;
    check(group.restore(lease))?;
    assert_eq!(group.current(), None);
    let ticket = check(registry.begin(interface, Operation::Remove))?;
    check(registry.complete(ticket, Outcome::Accepted))?;
    check(group.can_retire(&registry))?;
    Ok(())
}

fn verify_group_tx(
    registry: &Registry,
    rf: &(Regulatory, Table),
    interface: Station,
    key: Option<KeyEpoch>,
) -> Result<(), String> {
    let grants = [Grant {
        interface,
        usage: Usage::Initiate,
    }];
    let mut req = Request {
        wlan: interface.wlan,
        link: Some(mac_tx::Link {
            own_mac: 0,
            wmm: 0,
            band: Some(0),
            mld: false,
            basic_rate: 18,
            multicast_rate: None,
            beacon_rate: None,
        }),
        queue: Queue::Access(0),
        format: Format::Native,
        tid: 0,
        pid: 1,
        protection: Protection::Encrypt,
        flags: Flags::NONE,
        timing: Timing::Normal,
    };
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&[0x08, 0x42]);
    bytes[4..10].fill(0xff);
    bytes[10..16].copy_from_slice(&LOCAL);
    bytes[16..22].copy_from_slice(&REMOTE);
    let intent = Intent {
        station: interface,
        request: req,
        key,
        grants: &grants,
    };
    let owner = |_| Some(OwnerContext::Group { interface, key });
    let authority = check(tx_admission::authorize(
        registry,
        &rf.0,
        intent,
        Span::linear(&bytes),
        owner,
        |w| rf.0.permit(&rf.1, w.channel, w.usage, w.phy),
    ))?;
    assert_eq!(authority.check(registry, &rf.0, |_| None), Err(Error::Key));
    check(authority.check(registry, &rf.0, owner))?;
    req.protection = Protection::None;
    bytes[1] = 2;
    assert_eq!(
        tx_admission::authorize(
            registry,
            &rf.0,
            Intent {
                request: req,
                key: None,
                ..intent
            },
            Span::linear(&bytes),
            owner,
            |w| rf.0.permit(&rf.1, w.channel, w.usage, w.phy)
        ),
        Err(Error::Key)
    );
    Ok(())
}

fn program_group(
    registry: &mut Registry,
    interface: Station,
    keys: &mut Keys<[u8; 16]>,
    op: wireless_mac80211::rx_security::Operation,
) -> Result<(), String> {
    let bindings = [Binding {
        station: interface,
        address: LOCAL,
        bssid: LOCAL,
        own_mac: 0,
    }];
    let mut inventory = Inventory::new();
    let batch = check(Batch::new(registry, keys, op, &bindings, &mut inventory))?;
    let mut session = Session::new(EPOCH);
    let mut link = RegulatoryLink::default();
    let mut rx = [0; 1024];
    let mut tx = [0; PAYLOAD_LEN];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
    check(check(batch.execute(keys, &mut transport, &mut tx))?.commit(registry))
}

#[test]
fn acknowledged_bss_revision_follows_firmware_outcome() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    install_interface(
        &mut registry,
        interface,
        0,
        None,
        HOME,
        Connection::InfrastructureStation,
    )?;
    let original = check(registry.tx_bss(interface))?.ok_or("missing BSS")?;
    check(registry.close(interface))?;
    for outcome in [Outcome::Unpublished, Outcome::Accepted, Outcome::Failed] {
        let ticket = check(registry.begin(interface, Operation::Update))?;
        let target = check(registry.target(ticket))?;
        let mut bytes = [0; 128];
        let mut bss = check(Bss::new(target, selectors(0), &mut bytes))?;
        check(bss.channel(OTHER))?;
        let requests = [check(bss.finish())?];
        check(check(Plan::new(&registry, ticket, &requests))?.complete(&mut registry, outcome))?;
        let retained = check(registry.tx_bss(interface))?;
        match outcome {
            Outcome::Unpublished => assert_eq!(retained, Some(original)),
            Outcome::Accepted => {
                let updated = retained.ok_or("missing acknowledged update")?;
                assert_eq!(updated.channel, Some(OTHER));
                assert_eq!(updated.membership, original.membership);
                assert_ne!(updated.revision(), original.revision());
                check(registry.activate(interface))?;
                check(registry.close(interface))?;
            }
            Outcome::Failed => assert!(retained.is_none()),
        }
    }
    Ok(())
}

#[test]
fn fixed_rates_require_primary_channel_and_known_table_entry() -> Result<(), String> {
    let rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    let wide = channel(Band::Ghz5, 36, 42, Bandwidth::Mhz80);
    install_interface(
        &mut registry,
        interface,
        0,
        None,
        wide,
        Connection::InfrastructureStation,
    )?;
    let peer = install_peer(&mut registry, interface, 0)?;
    let grants = [grant(interface)];
    let mut req = request(peer, false);
    req.format = Format::Native;
    req.flags = Flags::MIN_RATE;
    let mut bytes = [0; 32];
    bytes[..2].copy_from_slice(&[8, 1]);
    bytes[4..10].copy_from_slice(&REMOTE);
    bytes[10..16].copy_from_slice(&LOCAL);
    bytes[16..22].copy_from_slice(&REMOTE);
    let mut seen = Vec::new();
    check(tx_admission::authorize(
        &registry,
        &rf.0,
        Intent {
            station: peer.link.station,
            request: req,
            key: None,
            grants: &grants,
        },
        Span::linear(&bytes),
        |_| Some(OwnerContext::Peer(peer)),
        |w| {
            seen.push((w.channel, w.phy));
            rf.0.permit(&rf.1, w.channel, w.usage, w.phy)
        },
    ))?;
    assert_eq!(seen, [(HOME, Phy::Ofdm)]);
    for rate in [14, 27] {
        let link = req.link.as_mut().ok_or("missing descriptor link")?;
        link.basic_rate = rate;
        assert_eq!(
            admit(
                &registry,
                &rf,
                Intent {
                    station: peer.link.station,
                    request: req,
                    key: None,
                    grants: &grants
                },
                &bytes,
                &[peer]
            ),
            Err(Error::Radio)
        );
    }
    Ok(())
}

#[test]
fn netdev_route_matches_only_original_primary_and_mld_members() -> Result<(), String> {
    use tx_admission::InterfaceRoute;

    let mut registry = Registry::new(EPOCH);
    let primary = check(registry.reserve_interface())?;
    let secondary = check(registry.reserve_interface())?;
    let unrelated = check(registry.reserve_interface())?;
    install_interface(
        &mut registry,
        primary,
        0,
        Some(primary),
        HOME,
        Connection::InfrastructureStation,
    )?;
    install_interface(
        &mut registry,
        secondary,
        1,
        Some(primary),
        OTHER,
        Connection::InfrastructureStation,
    )?;
    install_interface(
        &mut registry,
        unrelated,
        2,
        None,
        HOME,
        Connection::InfrastructureStation,
    )?;
    let left = install_peer(&mut registry, primary, 0)?;
    let right = install_peer(&mut registry, secondary, 1)?;
    let foreign = check(registry.reserve_peer(
        unrelated,
        NonZeroU64::MIN.saturating_add(1),
        0,
        NonZeroU64::MIN.saturating_add(102),
    ))?;
    let ticket = check(registry.begin(foreign, Operation::Install))?;
    check(registry.complete(ticket, Outcome::Accepted))?;
    check(registry.activate(foreign))?;
    let route = check(InterfaceRoute::new(&registry, primary))?;
    check(route.check(&registry, left.link.station))?;
    check(route.check(&registry, right.link.station))?;
    assert_eq!(route.check(&registry, foreign), Err(Error::Topology));
    assert_eq!(
        InterfaceRoute::new(&registry, secondary),
        Err(Error::Topology)
    );
    check(registry.close(left.link.station))?;
    check(registry.close(primary))?;
    assert_eq!(
        route.check(&registry, right.link.station),
        Err(Error::Station)
    );
    check(registry.cancel_close(primary))?;
    check(registry.activate(primary))?;
    check(registry.cancel_close(left.link.station))?;
    check(registry.activate(left.link.station))?;
    assert_eq!(
        route.check(&registry, left.link.station),
        Err(Error::Station)
    );
    let current = check(InterfaceRoute::new(&registry, primary))?;
    assert_ne!(current, route);
    check(current.check(&registry, right.link.station))?;
    Ok(())
}

#[test]
fn autonomous_rate_fallback_requires_every_primary_aligned_waveform() -> Result<(), String> {
    let rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    let wide = channel(Band::Ghz5, 48, 42, Bandwidth::Mhz80);
    install_interface(
        &mut registry,
        interface,
        0,
        None,
        wide,
        Connection::InfrastructureStation,
    )?;
    let peer = install_peer(&mut registry, interface, 0)?;
    let grants = [grant(interface)];
    let intent = Intent {
        station: peer.link.station,
        request: request(peer, false),
        key: None,
        grants: &grants,
    };
    let mut seen = Vec::new();
    check(tx_admission::authorize(
        &registry,
        &rf.0,
        intent,
        Span::linear(&DATA),
        |_| Some(OwnerContext::Peer(peer)),
        |w| {
            assert_eq!(w.interface, interface);
            assert_eq!(w.peer, Some(peer.link));
            assert_eq!(w.station, peer.link.station);
            assert_eq!(w.usage, Usage::Client(Client::Legacy));
            seen.push((w.channel.center.number, w.channel.width, w.phy));
            rf.0.permit(&rf.1, w.channel, w.usage, w.phy)
        },
    ))?;
    let expected = [Phy::Ofdm, Phy::He, Phy::Eht]
        .into_iter()
        .flat_map(|phy| {
            [
                (42, Bandwidth::Mhz80, phy),
                (46, Bandwidth::Mhz40, phy),
                (48, Bandwidth::Mhz20, phy),
            ]
        })
        .collect::<Vec<_>>();
    assert_eq!(seen, expected);
    for missing in expected {
        assert_eq!(
            tx_admission::authorize(
                &registry,
                &rf.0,
                intent,
                Span::linear(&DATA),
                |_| Some(OwnerContext::Peer(peer)),
                |w| {
                    if (w.channel.center.number, w.channel.width, w.phy) == missing {
                        return Err(regulatory::Error::Denied);
                    }
                    rf.0.permit(&rf.1, w.channel, w.usage, w.phy)
                },
            ),
            Err(Error::Radio)
        );
    }
    Ok(())
}

#[test]
fn six_ghz_management_uses_actual_fixed_he_rate_and_all_possible_widths() -> Result<(), String> {
    let rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    let wide = channel(Band::Ghz6, 1, 7, Bandwidth::Mhz80);
    install_interface(
        &mut registry,
        interface,
        0,
        None,
        wide,
        Connection::InfrastructureStation,
    )?;
    let mut peer = install_peer(&mut registry, interface, 0)?;
    peer.policy.admission = wireless_mac80211::mlme::Admission::Closed;
    let bss = check(registry.tx_bss_ref(interface))?.ok_or("no acknowledged BSS")?;
    let link = check(mac_tx::Link::management(
        bss,
        control::PeerPhy {
            band: Band::Ghz6,
            modes: 0xc8,
            basic_rates: 0x15,
            ampdu_exponent: 3,
            ampdu_density: 0,
        },
    ))?;
    assert_eq!(link.basic_rate, 26);
    assert_eq!(link.own_mac, bss.selectors.own_mac);
    let mut req = request(peer, false);
    req.link = Some(link);
    req.format = Format::Native;
    req.queue = Queue::Alternate;
    let mut bytes = [0; 30];
    bytes[..2].copy_from_slice(&[0xb0, 0]);
    bytes[4..10].copy_from_slice(&REMOTE);
    bytes[10..16].copy_from_slice(&LOCAL);
    bytes[16..22].copy_from_slice(&REMOTE);
    bytes[26..28].copy_from_slice(&1u16.to_le_bytes());
    let grants = [Grant {
        interface,
        usage: Usage::Client(Client::Lpi),
    }];
    let mut seen = Vec::new();
    let mut authorize = |req, refused| {
        tx_admission::authorize(
            &registry,
            &rf.0,
            Intent {
                station: peer.link.station,
                request: req,
                key: None,
                grants: &grants,
            },
            Span::linear(&bytes),
            |_| Some(OwnerContext::Peer(peer)),
            |w| {
                seen.push((w.channel, w.phy));
                if refused == Some(w.channel.width) {
                    return Err(wireless_mt7925::regulatory::Error::State);
                }
                rf.0.permit(&rf.1, w.channel, w.usage, w.phy)
            },
        )
    };
    check(authorize(req, None))?;
    assert_eq!(authorize(req, Some(Bandwidth::Mhz40)), Err(Error::Radio));
    let mut legacy = link;
    legacy.basic_rate = 18;
    req.link = Some(legacy);
    assert_eq!(authorize(req, None), Err(Error::Radio));
    assert_eq!(
        &seen[..3],
        &[
            (wide, Phy::He),
            (channel(Band::Ghz6, 1, 3, Bandwidth::Mhz40), Phy::He),
            (channel(Band::Ghz6, 1, 1, Bandwidth::Mhz20), Phy::He),
        ]
    );
    Ok(())
}

#[test]
fn reservation_plan_covers_legacy_and_wide_fallback_on_mixed_phy_bss() -> Result<(), String> {
    let wide = channel(Band::Ghz2, 1, 3, Bandwidth::Mhz40);
    let modes = [2 | 4 | 64, 2];
    let actual = check(tx_admission::required_waveforms(wide, modes, None))?
        .map(|(geometry, phy)| (geometry.center.number, geometry.width, phy))
        .collect::<Vec<_>>();
    let mut expected = vec![(1, Bandwidth::Mhz20, Phy::Cck)];
    for phy in [Phy::Ofdm, Phy::He, Phy::Eht] {
        expected.extend([(3, Bandwidth::Mhz40, phy), (1, Bandwidth::Mhz20, phy)]);
    }
    assert_eq!(actual, expected);
    let fixed =
        wireless_mt7925::legacy::management_slot(Band::Ghz2, 1).ok_or("missing basic rate")?;
    let actual =
        check(tx_admission::required_waveforms(wide, modes, Some(fixed)))?.collect::<Vec<_>>();
    assert_eq!(
        actual,
        [(channel(Band::Ghz2, 1, 1, Bandwidth::Mhz20), Phy::Cck)]
    );
    let invalid = channel(Band::Ghz2, 1, 3, Bandwidth::Mhz80);
    assert!(tx_admission::required_waveforms(invalid, modes, None).is_err());
    assert!(tx_admission::required_waveforms(wide, [0, 0], None).is_err());
    Ok(())
}
