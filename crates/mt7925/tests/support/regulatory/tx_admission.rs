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
    selector: Selectors,
    primary: Option<Station>,
    channel: ChannelContext,
    connection: Connection,
) -> Result<(), String> {
    let ticket = check(registry.begin(interface, Operation::Install))?;
    let target = check(registry.target(ticket))?;
    let mut device = [0; 16];
    let mut payload = [0; 128];
    let dev = check(control::device(target, selector, LOCAL, true, &mut device))?;
    let mut bss = check(Bss::new(target, selector, &mut payload))?;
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
                link: selector.firmware_link,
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
            interface_wlan: interface.wlan,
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
        report_format: wireless_mt7925::mac_txs::ReportFormat::Packet,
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
        selectors(0),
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
        selectors(0),
        Some(first),
        HOME,
        Connection::InfrastructureStation,
    )?;
    install_interface(
        &mut registry,
        second,
        selectors(1),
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
        selectors(0),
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
        selectors(0),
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
        report_format: wireless_mt7925::mac_txs::ReportFormat::Packet,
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
        selectors(0),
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
        selectors(0),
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
        selectors(0),
        Some(primary),
        HOME,
        Connection::InfrastructureStation,
    )?;
    install_interface(
        &mut registry,
        secondary,
        selectors(1),
        Some(primary),
        OTHER,
        Connection::InfrastructureStation,
    )?;
    install_interface(
        &mut registry,
        unrelated,
        selectors(2),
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
        selectors(0),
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
    let authority = check(tx_admission::authorize(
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
    let receipt = txs_receipt(peer.link.station, 0, 0, 0)?;
    let egress = authority
        .packet_egress(receipt.telemetry().ok_or("report")?)
        .ok_or("egress")?;
    for phy in [Phy::Cck, Phy::Ofdm, Phy::He, Phy::Eht] {
        for width in [5, 10, 20, 40, 80, 160, 320] {
            assert_eq!(
                egress.waveforms.contains(phy, width),
                phy != Phy::Cck && matches!(width, 20 | 40 | 80)
            );
        }
    }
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
        selectors(0),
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

fn txs_receipt(
    station: Station,
    radio: u8,
    format: u8,
    tid: u8,
) -> Result<wireless_mt7925::status::Receipt, String> {
    txs_receipt_rate(station, radio, format, tid, (8 << 6) | 3)
}

fn txs_receipt_rate(
    station: Station,
    radio: u8,
    format: u8,
    tid: u8,
    rate: u32,
) -> Result<wireless_mt7925::status::Receipt, String> {
    use wireless_mt7925::status::{Pool, Slot};
    let mut pool = check(Pool::new(station, [Slot::vacant()]))?;
    txs_receipt_from_pool(&mut pool, radio, format, tid, rate)
}

fn txs_receipt_from_pool(
    pool: &mut wireless_mt7925::status::Pool<[wireless_mt7925::status::Slot<()>; 1]>,
    radio: u8,
    format: u8,
    tid: u8,
    rate: u32,
) -> Result<wireless_mt7925::status::Receipt, String> {
    use wireless_mt7925::{mac_txs::Status, status::Observation};
    let station = pool.station();
    let requested = wireless_mt7925::mac_txs::ReportFormat::decode(format)
        .ok_or("unsupported test report format")?;
    let ticket = check(pool.reserve(requested))?;
    check(pool.publish(ticket))?;
    let mut raw = [0; 12];
    raw[0] = (u32::from(format) << 23) | (u32::from(tid) << 26) | (1 << 15) | rate;
    raw[2] = (u32::from(station.wlan) << 16) | (u32::from(radio) << 28);
    raw[3] = u32::from(ticket.pid()) << 24;
    raw[5] = 0xc200_0000; // final QoS packet, raw count 1
    assert_eq!(
        pool.report(station.epoch, Status::decode(raw), 100),
        Observation::Stored
    );
    let completion = check(pool.retire(ticket, (), 105))?.ok_or("missing receipt")?;
    Ok(completion.into_parts().1)
}

#[test]
fn original_mlo_egress_resolves_unique_hardware_band_not_selected_wcid() -> Result<(), String> {
    let rf = radio()?;
    for (left_selector, right_selector, expected) in [
        (Some(0), Some(1), [Some(0), Some(1), None, None]),
        (Some(0), Some(0), [None, None, None, None]),
        (Some(0), None, [None, Some(1), Some(1), None]),
        (None, Some(1), [Some(0), None, Some(0), None]),
        (None, None, [None, None, None, None]),
        (Some(2), Some(1), [None, Some(1), Some(0), None]),
    ] {
        let mut registry = Registry::new(EPOCH);
        let first = check(registry.reserve_interface())?;
        let second = check(registry.reserve_interface())?;
        install_interface(
            &mut registry,
            first,
            Selectors {
                radio: left_selector,
                ..selectors(0)
            },
            Some(first),
            HOME,
            Connection::InfrastructureStation,
        )?;
        install_interface(
            &mut registry,
            second,
            Selectors {
                radio: right_selector,
                ..selectors(1)
            },
            Some(first),
            OTHER,
            Connection::InfrastructureStation,
        )?;
        let left = install_peer(&mut registry, first, 0)?;
        let right = install_peer(&mut registry, second, 1)?;
        let grants = [grant(first), grant(second)];
        let peers = [left, right];
        let mut selected = request(left, true);
        selected.link.as_mut().ok_or("link")?.band = left_selector;
        let authority = check(admit(
            &registry,
            &rf,
            Intent {
                station: left.link.station,
                request: selected,
                key: None,
                grants: &grants,
            },
            &DATA,
            &peers,
        ))?;
        assert_eq!(
            authority.pair_station(left.link.station.wlan),
            Some(left.link.station)
        );
        assert_eq!(
            authority.pair_station(right.link.station.wlan),
            Some(right.link.station)
        );
        assert_eq!(authority.pair_station(first.wlan), None);
        assert_eq!(authority.pair_station(u16::MAX), None);
        for (band, expected_link) in (0..4).zip(expected) {
            let receipt = txs_receipt(left.link.station, band, 0, 0)?;
            let report = receipt.telemetry().ok_or("report")?;
            let actual = authority.packet_egress(report);
            if let Some(expected_link) = expected_link {
                let (interface, peer, expected_band) = if expected_link == 0 {
                    (first, left, Band::Ghz5)
                } else {
                    (second, right, Band::Ghz5)
                };
                let actual = actual.ok_or("unique egress")?;
                assert_eq!(actual.interface, interface.incarnation);
                assert_eq!(actual.link, peer.link.lifetime);
                assert_eq!(actual.peer, peer.link.peer);
                assert_eq!(actual.association_revision, peer.link.revision);
                assert_eq!(actual.primary.band, expected_band);
                assert_eq!(
                    actual.primary.number,
                    if expected_link == 0 { 36 } else { 40 }
                );
            } else {
                assert_eq!(actual, None);
            }
        }
        let foreign = txs_receipt(right.link.station, 0, 0, 0)?;
        assert_eq!(
            authority.packet_egress(foreign.telemetry().ok_or("foreign report")?),
            None
        );
    }
    Ok(())
}

fn shared_context(channel: Channel) -> Result<wireless_cfg80211::regulatory::Context, String> {
    use wireless_cfg80211::regulatory as rf;
    let center = channel.frequency_khz().ok_or("frequency")?;
    let channel = check(rf::ChannelDef::new(
        channel,
        rf::Width::Mhz20,
        center,
        None,
        0,
    ))?;
    let channels = [rf::RadioChannel {
        channel: channel.primary(),
        max_bw_khz: 20_000,
        ofdm_bw_khz: 20_000,
        he_bw_khz: 20_000,
        eht_bw_khz: 20_000,
        restrictions: rf::Restrictions::NONE,
        features: rf::RadioFeatures::CCK,
        radar_regions: rf::DfsRegions::one(rf::DfsRegion::Etsi),
    }];
    let rules = [rf::Rule {
        start_khz: center - 10_000,
        end_khz: center + 10_000,
        max_bw_khz: 20_000,
        auto_bw: false,
        classes: rf::Classes::ALL,
        restrictions: rf::Restrictions::NONE,
        limits: rf::Limits {
            eirp_mbm: Some(2000),
            conducted_mbm: Some(1500),
            antenna_gain_mbi: Some(500),
            psd_mbm_mhz: None,
        },
        cac_ms: 0,
        wmm: None,
    }];
    let policy = rf::Policy {
        channels: &channels,
        kernel: rf::HostDomain::Managed(rf::Source::constraints(&rules)),
        firmware: rf::Source::constraints(&rules),
        board: rf::Source::constraints(&rules),
        environment: rf::Environment::Indoor,
        expires_ms: 10000,
        dfs_region: rf::DfsRegion::Etsi,
        nop_ms: 1_800_000,
        pre_cac_ms: 1000,
        afc: None,
    };
    let history = check(rf::History::fresh(
        NonZeroU64::MIN.saturating_add(5),
        0,
        [rf::DfsSlot::empty()],
    ))?;
    let mut authority = rf::Authority::start(
        rf::Resources {
            history,
            policy,
            grants: [rf::GrantSlot::empty(); 2],
            networks: [rf::NetworkSlot::empty()],
        },
        0,
    )
    .map_err(|(error, _)| format!("{error:?}"))?;
    Ok(check(authority.owner().request(
        rf::Request {
            channel,
            operation: rf::Operation::Initiate(rf::PowerClass::Legacy),
            phy: rf::Phy::He,
            power: Some(rf::PowerEvidence::Measured {
                eirp_gain: 500,
                antenna_gain: 400,
                spectral_spreading: 1000,
            }),
            expires_ms: 5000,
        },
        0,
    ))?
    .context)
}

#[test]
fn original_txs_packet_projects_to_shared_discrete_estimator() -> Result<(), String> {
    use wireless_mac80211::rate_quality as rq;
    use wireless_mt7925::tx_status_telemetry::{AckPolicy, PacketBinding, PacketObservation};
    let rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    install_interface(
        &mut registry,
        interface,
        selectors(0),
        None,
        HOME,
        Connection::InfrastructureStation,
    )?;
    let peer = install_peer(&mut registry, interface, 0)?;
    let grants = [grant(interface)];
    let authority = check(admit(
        &registry,
        &rf,
        Intent {
            station: peer.link.station,
            request: request(peer, false),
            key: None,
            grants: &grants,
        },
        &DATA,
        &[peer],
    ))?;
    let receipt = txs_receipt(peer.link.station, 0, 0, 0)?;
    let binding = PacketBinding {
        ticket: receipt.ticket(),
        interface: NonZeroU64::MIN.saturating_add(10),
        peer: peer.link.peer,
        traffic: rq::Traffic::Qos(wireless_ieee80211::qos::Tid::new(0).ok_or("TID")?),
        payload_bytes: 4,
        context: shared_context(HOME.control)?,
        ack: AckPolicy::Required,
    };
    let observation = PacketObservation::new(receipt, &authority, &binding).ok_or("observation")?;
    assert_eq!(observation.egress().link, peer.link.lifetime);
    assert_eq!(observation.context(), binding.context.id);
    assert_eq!(observation.interface(), binding.interface);
    assert_discrete_projection(
        &observation,
        &binding,
        peer.link.lifetime,
        peer.link.station.incarnation,
    )?;
    for wrong in [
        PacketBinding {
            peer: binding.peer.saturating_add(1),
            ..binding
        },
        PacketBinding {
            traffic: rq::Traffic::NonQos,
            ..binding
        },
        PacketBinding {
            context: shared_context(Channel {
                band: Band::Ghz2,
                number: 1,
            })?,
            ..binding
        },
        PacketBinding {
            context: shared_context(OTHER.control)?,
            ..binding
        },
    ] {
        assert_eq!(PacketObservation::new(receipt, &authority, &wrong), None);
    }
    // Distinct allocations may reuse the same wire PID but cannot reuse
    // the original host reservation sequence within the same pool.
    assert_reused_pid_rejected(&authority, &binding, peer.link.station)?;
    let too_wide = txs_receipt_rate(peer.link.station, 0, 0, 0, (1 << 29) | (8 << 6) | 3)?;
    assert_eq!(PacketObservation::new(too_wide, &authority, &binding), None);
    for (band, format, tid) in [(1, 0, 0), (0, 1, 0), (0, 0, 1)] {
        let receipt = txs_receipt(peer.link.station, band, format, tid)?;
        assert_eq!(PacketObservation::new(receipt, &authority, &binding), None);
    }
    Ok(())
}

fn assert_discrete_projection(
    observation: &wireless_mt7925::tx_status_telemetry::PacketObservation,
    binding: &wireless_mt7925::tx_status_telemetry::PacketBinding,
    lifetime: NonZeroU64,
    incarnation: NonZeroU64,
) -> Result<(), String> {
    use wireless_mac80211::rate_quality as rq;
    let point = observation.point().ok_or("point")?;
    assert_eq!(point.at.ticks, 100); // first report, not CPU join at 105
    assert_eq!(point.at.clock.hz.get(), 1000);
    assert_eq!(point.key.scope.interface, Some(binding.interface));
    assert_eq!(point.key.scope.link, Some(lifetime));
    assert_eq!(point.key.scope.peer, Some(binding.peer));
    assert_eq!(point.key.scope.radio, binding.context.id.radio());
    assert_eq!(point.key.channel, binding.context.id.serial());
    let [tx_streams, rx_streams] = HOME.streams;
    assert_eq!(
        point.key.chains,
        rq::ChainDomain::FirmwareManaged {
            revision: observation.egress().bss_revision,
            tx_streams,
            rx_streams,
        }
    );
    assert_eq!(
        point.key.size_class,
        rq::SizeClass::Range { min: 4, max: 4 }
    );
    assert_eq!(point.key.scope.device, EPOCH.device);
    assert_eq!(point.at.clock.domain, EPOCH.device);
    assert_eq!(point.source, incarnation);
    assert_eq!(point.sequence, NonZeroU64::MIN);
    assert_eq!(point.key.rate.index, rq::Index::Mcs(3));
    assert_eq!(point.key.rate.gi_ns, None);
    assert_eq!(
        point.counts,
        rq::Counts {
            packet_ack: Some(rq::Fraction {
                count: 1,
                total: NonZeroU64::MIN
            }),
            delivered_bytes: Some(4),
            ..rq::Counts::default()
        }
    );
    let mut series = check(rq::Series::new_point(
        [rq::Slot::default(); 2],
        &point,
        point.at,
        NonZeroU64::MIN.saturating_add(1_000_000_000),
    ))?;
    assert_eq!(
        series.observe_point(&point, point.at),
        Err(rq::Error::Stale)
    );
    let snap = check(series.snapshot(point.at))?.ok_or("snapshot")?;
    assert_eq!((snap.points, snap.intervals), (1, 0));
    assert_eq!(snap.metrics.delivered_bytes.ok_or("bytes")?.value, 4);
    assert!(snap.metrics.success.is_none());
    assert_eq!(
        snap.metrics.packet_ack.ok_or("ACK")?.value.permille(),
        Some(1000)
    );
    assert!(snap.metrics.airtime_ns.is_none());
    Ok(())
}

#[test]
fn single_automatic_radio_has_one_original_egress() -> Result<(), String> {
    let rf = radio()?;
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    install_interface(
        &mut registry,
        interface,
        Selectors {
            radio: None,
            ..selectors(0)
        },
        None,
        HOME,
        Connection::InfrastructureStation,
    )?;
    let peer = install_peer(&mut registry, interface, 0)?;
    let grants = [grant(interface)];
    let mut request = request(peer, false);
    request.link.as_mut().ok_or("link")?.band = None;
    let authority = check(admit(
        &registry,
        &rf,
        Intent {
            station: peer.link.station,
            request,
            key: None,
            grants: &grants,
        },
        &DATA,
        &[peer],
    ))?;
    for band in 0..4 {
        let receipt = txs_receipt(peer.link.station, band, 0, 0)?;
        let actual = authority.packet_egress(receipt.telemetry().ok_or("report")?);
        if band < 3 {
            assert_eq!(actual.ok_or("unique link")?.link, peer.link.lifetime);
        } else {
            assert_eq!(actual, None);
        }
    }
    Ok(())
}

fn assert_reused_pid_rejected(
    authority: &tx_admission::Authority,
    binding: &wireless_mt7925::tx_status_telemetry::PacketBinding,
    station: Station,
) -> Result<(), String> {
    use wireless_mt7925::{
        status::{Pool, Slot},
        tx_status_telemetry::{PacketBinding, PacketObservation},
    };
    let mut pool = check(Pool::new(station, [Slot::vacant()]))?;
    let first = txs_receipt_from_pool(&mut pool, 0, 0, 0, (8 << 6) | 3)?;
    let second = txs_receipt_from_pool(&mut pool, 0, 0, 0, (8 << 6) | 3)?;
    assert_eq!(first.ticket().pid(), second.ticket().pid());
    assert_eq!(first.ticket().station(), second.ticket().station());
    assert_ne!(first.ticket(), second.ticket());
    let original = PacketBinding {
        ticket: first.ticket(),
        ..*binding
    };
    assert!(PacketObservation::new(first, authority, &original).is_some());
    assert!(PacketObservation::new(second, authority, &original).is_none());
    let next = PacketBinding {
        ticket: second.ticket(),
        ..*binding
    };
    assert!(PacketObservation::new(second, authority, &next).is_some());
    assert!(PacketObservation::new(first, authority, &next).is_none());
    Ok(())
}
