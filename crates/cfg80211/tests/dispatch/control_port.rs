// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use core::num::NonZeroU16;
use wireless_cfg80211::{
    inventory::{LinkNumber, LinkSpec},
    runtime::{
        connection::{Authentication, Connection, Selection},
        control_port::{self as port, Binding, Cookies, Delivery},
    },
};
use wireless_ieee80211::{
    msdu::{Ethernet, EthernetHeader},
    scatter::Span,
};
use wireless_mac80211::{
    mlme::{
        self, AuthOwner, RxLink, Timing, Work,
        topology::{Association, LINK_COUNT},
    },
    runtime::tx::{self as mac, KeyOwner, Peer, Radio},
    tx_scheduler::{
        Ac, Cancel, Completion, Limits as QueueLimits, OwnerSlot, PacketSlot, Policy as TxPolicy,
        QueueSlot, Selection as QueueSelection, Traffic,
    },
};

type Tx = Radio<Vec<u8>, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<mac::Packet<Vec<u8>>>>>;
type TestPeer = Peer<[u8; 16]>;

fn connect_bytes(netlink: bool, owner: bool, no_preauth: bool) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_CONNECT, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.push(u::NL80211_ATTR_SSID, b"test")?;
        a.u32(u::NL80211_ATTR_WIPHY_FREQ, 2412)?;
        a.flag(u::NL80211_ATTR_CONTROL_PORT)?;
        a.flag(u::NL80211_ATTR_PRIVACY)?;
        a.push(
            u::NL80211_ATTR_CIPHER_SUITES_PAIRWISE,
            &CIPHERS[0].to_ne_bytes(),
        )?;
        if owner {
            a.flag(u::NL80211_ATTR_SOCKET_OWNER)?;
        }
        if netlink {
            a.flag(u::NL80211_ATTR_CONTROL_PORT_OVER_NL80211)?;
        }
        if no_preauth {
            a.flag(u::NL80211_ATTR_CONTROL_PORT_NO_PREAUTH)?;
        }
        Ok(())
    })
}

fn raw_control(no_status: bool, link: Option<u8>) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_CONTROL_PORT_FRAME, |a| {
        index(a)?;
        a.push(u::NL80211_ATTR_MAC, &PEER)?;
        a.u16(u::NL80211_ATTR_CONTROL_PORT_ETHERTYPE, 0x888e)?;
        a.push(u::NL80211_ATTR_FRAME, &[1, 2, 3, 4])?;
        a.flag(u::NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT)?;
        if no_status {
            a.flag(u::NL80211_ATTR_DONT_WAIT_FOR_ACK)?;
        }
        if let Some(id) = link {
            a.u8(u::NL80211_ATTR_MLO_LINK_ID, id)?;
        }
        Ok(())
    })
}

#[test]
fn control_request_requires_socket_owner_and_preserves_flags() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let mut frontend = Frontend::new(target.id().wiphy());
    let ctx = context();
    let missing = connect_bytes(true, false, false)?;
    assert_eq!(
        error(prepare(ctx, &missing, 0, &registry, &frontend)),
        Some(-22)
    );
    let packet = raw_control(true, Some(0))?;
    assert_eq!(
        error(prepare(ctx, &packet, 0, &registry, &frontend)),
        Some(-107)
    );
    frontend.state.connected = true;
    let Operation::ControlPort(_, control) =
        checked(prepare(ctx, &packet, 0, &registry, &frontend))?.operation
    else {
        return Err("control".into());
    };
    assert_eq!(control.link, Some(0));
    assert!(!control.status);
    assert!(control.no_encrypt);
    assert_eq!(control.payload, [1, 2, 3, 4]);
    Ok(())
}

fn connect(
    registry: &mut Registry<'_, Profile<'static>>,
    target: Target,
    frontend: &Frontend,
    cache: &mut bss::Cache<Vec<u8>, &mut [bss::Slot<Vec<u8>>]>,
    flags: (bool, bool),
) -> TestResult<(Connection<Vec<u8>>, mlme::Station, RxLink)> {
    let activation = target.activation.ok_or("activation")?;
    let link = checked(registry.reserve_link(
        activation,
        LinkSpec {
            number: LinkNumber::Legacy,
            address: MAC,
            radio: NS,
            channel: None,
            beacon_interval: None,
        },
    ))?;
    checked(registry.publish_link(link))?;
    let entry = checked(cache.inform(advertisement(PEER, b"test", false)?, meta(0, -5000)))?;
    let topology = station_topology()?;
    let mut primary = topology.link(0).ok_or("link")?;
    primary.lifetime = link.lifetime();
    let topology = checked(mlme::topology::Target::single(primary))?;
    let mut selected = Selection {
        bss: Some(checked(cache.hold(entry.id, 0))?),
        topology,
        peer: NS,
        authentication: Authentication {
            algorithm: 0,
            owner: AuthOwner::Firmware,
        },
    };
    let mut bytes = Some(connect_bytes(flags.0, true, flags.1)?);
    let mut request = Some(retained_request(context(), &mut bytes, registry, frontend)?);
    let ms = NonZeroU32::new(1000).ok_or("clock")?;
    let mut sta = mlme::Station::new(
        target.id().wire(),
        Timing {
            reports_ack: true,
            firmware_sme: true,
            driver_ms: ms,
            external_ms: ms,
            firmware_ms: ms,
        },
    );
    checked(sta.up())?;
    let mut scratch = [0; INDEX_LEN];
    let mut decode = connection_decode(frontend, target, &mut scratch);
    let (connection, effect) = checked(Connection::begin(
        registry,
        cache,
        &mut sta,
        &mut request,
        &mut selected,
        &mut decode,
        0,
    ))?;
    let Work::Prepare(prep) = effect.work else {
        return Err("prepare".into());
    };
    let Work::FirmwareConnect(fw) = checked(sta.prepared(prep, true, 1))?.work else {
        return Err("firmware".into());
    };
    let mut status = [None; LINK_COUNT];
    status[0] = Some(0);
    let Work::InstallAssociation(install, _) = checked(sta.firmware_result(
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
    checked(sta.installed(install, true, 3))?;
    let source = RxLink {
        connection: connection.binding().id(),
        id: 0,
        lifetime: link.lifetime(),
    };
    Ok((connection, sta, source))
}

fn tx(connection: &Connection<Vec<u8>>, sta: &mlme::Station) -> TestResult<(Tx, TestPeer)> {
    let mut radio = checked(Radio::new(
        NS,
        TxPolicy {
            aql: true,
            tx_airtime: true,
            rx_airtime: true,
            threshold: 1024,
            limits: [QueueLimits::new(512, 1024).ok_or("limits")?; 4],
            weight: NonZeroU16::new(256).ok_or("weight")?,
            active_us: 100_000,
        },
        vec![OwnerSlot::default()],
        vec![QueueSlot::default(), QueueSlot::default()],
        (0..4).map(|_| PacketSlot::default()).collect::<Vec<_>>(),
    ))?;
    let peer = checked(radio.register(
        sta,
        connection.binding().id(),
        connection.association().ok_or("association")?.port_policy(),
        KeyOwner::Hardware,
        [wireless_mac80211::runtime::tx::SequenceSource::Device; 16],
    ))?;
    Ok((radio, peer))
}

fn key(peer: &mut TestPeer) -> TestResult {
    use wireless_mac80211::rx_security::{Algorithm, Install, Outcome};
    let mut proposed = Some([0x42; 16]);
    let Install::Program(op) =
        checked(
            peer.keys_mut()
                .stage(0, Algorithm::Ccmp128, None, &mut proposed, &mut None),
        )?
    else {
        return Err("key".into());
    };
    checked(peer.keys_mut().finish_install(op, Outcome::Accepted))?;
    checked(peer.select_key(Some(0)))
}

const fn frame(destination: [u8; 6], protocol: u16) -> Ethernet<'static> {
    Ethernet {
        header: EthernetHeader {
            destination,
            source: PEER,
            protocol,
        },
        payload: Span::linear(&[1, 2, 3, 4]),
    }
}

fn header(bytes: &[u8]) -> Option<EthernetHeader> {
    Ethernet::from_wire(Span::linear(bytes))
        .ok()
        .map(|f| f.header)
}

fn rx_check(scope: &port::Receive<'_>, netlink: bool) -> TestResult {
    let delivered = checked(scope.deliver(frame(port::PAE_GROUP, 0x888e), false))?;
    match delivered {
        Delivery::Ethernet(header) if !netlink => assert_eq!(header.destination, MAC),
        Delivery::Netlink(rx) if netlink => {
            assert_eq!(rx.socket, context().socket);
            assert!(rx.unencrypted);
            let mut wire = [0; 256];
            let event = checked(rx.event(replies::Encoding::new(&mut wire, 0, false)))?;
            assert_eq!(
                event.destination,
                replies::Destination::Unicast(context().socket)
            );
            assert_eq!(wire[0], u::NL80211_CMD_CONTROL_PORT_FRAME);
            let mut expected = message(u::NL80211_CMD_CONTROL_PORT_FRAME, |a| {
                a.u32(u::NL80211_ATTR_WIPHY, rx.interface.id.wiphy().index())?;
                index(a)?;
                a.u64(
                    u::NL80211_ATTR_WDEV,
                    rx.interface.id.wire().get(),
                    u::NL80211_ATTR_PAD,
                    false,
                )?;
                a.push(u::NL80211_ATTR_MAC, &PEER)?;
                a.u16(u::NL80211_ATTR_CONTROL_PORT_ETHERTYPE, 0x888e)?;
                a.flag(u::NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT)?;
                a.push(u::NL80211_ATTR_FRAME, &[1, 2, 3, 4])
            })?;
            assert_eq!(&wire[..event.length], expected.as_mut_slice());
        }
        _ => return Err("incorrect transport".into()),
    }
    assert!(scope.deliver(frame([0xff; 6], 0x888e), false).is_err());
    assert!(scope.deliver(frame(MAC, port::PREAUTH), true).is_err());
    assert!(scope.deliver(frame(MAC, 0x0800), true).is_err());
    Ok(())
}

fn select(radio: &mut Tx) -> TestResult<wireless_mac80211::tx_scheduler::QueueId> {
    assert!(radio.start_round(Ac::BestEffort));
    for _ in 0..8 {
        match checked(radio.next_queue(Ac::BestEffort))? {
            QueueSelection::Ready(q) => return Ok(q),
            QueueSelection::Retry => (),
            QueueSelection::Blocked => return Err("blocked".into()),
        }
    }
    Err("selection".into())
}

fn send_control(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
    binding: &Binding,
    link: &port::Link<'_, [u8; 16]>,
    radio: &mut Tx,
) -> TestResult {
    let route = checked(radio.add_queue(link.peer, link.station, 0, Traffic::ControlPort(None)))?;
    let bytes = raw_control(false, None)?;
    let Operation::ControlPort(t, request) =
        checked(prepare(context(), &bytes, 0, reg, frontend))?.operation
    else {
        return Err("request".into());
    };
    let qualified = checked(binding.transmit(reg, link, route, t, request))?;
    assert_eq!(qualified.header().source, MAC);
    assert_eq!(qualified.payload(), [1, 2, 3, 4]);
    let mut packet = qualified.header().to_wire().to_vec();
    packet.extend_from_slice(qualified.payload());
    let pointer = packet.as_ptr();
    let mut cookies = Cookies::default();
    let cookie = checked(port::enqueue(
        radio,
        link,
        &qualified,
        packet,
        |bytes| header(bytes),
        &mut cookies,
        10_000,
    ))?
    .ok_or("cookie")?;
    let q = select(radio)?;
    let (packet, reservation) =
        checked(radio.reserve(link.peer, link.station, q, |_| 100))?.into_parts();
    assert_eq!(packet.as_ptr(), pointer);
    let staged = checked(radio.prepare(link.peer, link.station, reservation))?;
    assert_eq!(staged.protection(), mac::Protection::Clear);
    assert!(staged.status_requested());
    checked(radio.arm_batch(&[staged], |p| *p, |_| Ok((link.peer, link.station))))?;
    let rolled = checked(radio.rollback_unpublished(staged))?;
    checked(radio.cancel(rolled, packet, Cancel::Requeue, 10_001))?;
    let (packet, reservation) =
        checked(radio.reserve(link.peer, link.station, q, |_| 100))?.into_parts();
    assert_eq!(packet.as_ptr(), pointer);
    let retry = checked(radio.prepare(link.peer, link.station, reservation))?;
    assert_ne!(retry, staged);
    assert_eq!(retry.protection(), mac::Protection::Clear);
    checked(radio.arm_batch(&[retry], |p| *p, |_| Ok((link.peer, link.station))))?;
    checked(radio.return_queue(q, 10_002))?;
    let terminal = checked(radio.complete(retry, Completion::Unmeasured, 10_003))?;
    assert_eq!(terminal.status(), Some((route, cookie, true)));
    assert!(
        radio
            .complete(staged, Completion::Unmeasured, 10_004)
            .is_err()
    );
    assert!(
        radio
            .complete(retry, Completion::Unmeasured, 10_004)
            .is_err()
    );
    let mut wire = [0; 256];
    let status =
        checked(binding.status(reg, &terminal, Span::linear(&packet), false))?.ok_or("status")?;
    let event = checked(status.event(replies::Encoding::new(&mut wire, 0, false)))?;
    assert_eq!(
        event.destination,
        replies::Destination::Multicast(NS, Multicast::Mlme)
    );
    assert_eq!(wire[0], u::NL80211_CMD_CONTROL_PORT_FRAME_TX_STATUS);
    let pointer = packet.as_ptr();
    let next = checked(port::enqueue(
        radio,
        link,
        &qualified,
        packet,
        |bytes| header(bytes),
        &mut cookies,
        10_005,
    ))?
    .ok_or("cancelled cookie")?;
    assert_ne!(next, cookie);
    checked(radio.close_queue(route))?;
    let (packet, terminal) = checked(radio.drain(link.peer, q))?
        .ok_or("drained skb")?
        .retire();
    assert_eq!(packet.as_ptr(), pointer);
    assert_eq!(terminal.status(), Some((route, next, false)));
    let frame = Span::linear(&packet);
    assert!(matches!(
        binding.status(reg, &terminal, frame, true),
        Err(Error::PROTOCOL)
    ));
    assert!(checked(binding.status(reg, &terminal, frame, false))?.is_some());
    Ok(())
}

fn authorized_receive(
    registry: &Registry<'_, Profile<'static>>,
    binding: &Binding,
    sta: &mut mlme::Station,
    peer: &mut TestPeer,
    source: RxLink,
    netlink_preauth: bool,
) -> TestResult {
    use wireless_mac80211::{rx_fragments::PacketNumber, rx_security::Traffic};

    let Work::SetPort(ticket, true) = checked(peer.port(sta, true, 11_000))?.work else {
        return Err("authorize".into());
    };
    checked(sta.port_result(ticket, true, 11_001))?;
    checked(
        binding.with_receive(registry, sta, peer, source, |scope, keys| -> TestResult {
            let identity = keys.epoch(0).ok_or("live key")?.identity();
            let pn = PacketNumber::new(1).ok_or("PN")?;
            let replay = checked(keys.preflight(identity, Traffic::NonQos, &[pn]))?;
            let proof = checked(keys.commit_authenticated(replay))?;
            checked(keys.check_proof(&proof))?;
            assert!(matches!(
                checked(scope.deliver(frame(MAC, 0x0800), true))?,
                Delivery::Ethernet(header) if header.destination == MAC
            ));
            assert!(scope.deliver(frame(MAC, 0x0800), false).is_err());
            match checked(scope.deliver(frame(MAC, port::PREAUTH), true))? {
                Delivery::Netlink(rx) if netlink_preauth => {
                    assert_eq!(rx.socket, context().socket);
                    assert!(!rx.unencrypted);
                }
                Delivery::Ethernet(header) if !netlink_preauth => {
                    assert_eq!(header.destination, MAC);
                }
                _ => return Err("incorrect preauth transport".into()),
            }
            Ok(())
        }),
    )??;
    // Replay was committed to the original shared peer, not a copy.
    let keys = peer.keys();
    let identity = keys.epoch(0).ok_or("live key")?.identity();
    assert!(
        keys.preflight(
            identity,
            Traffic::NonQos,
            &[PacketNumber::new(1).ok_or("PN")?]
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn real_association_control_port_transport_and_status() -> TestResult {
    for (netlink, no_preauth) in [(false, false), (true, false), (true, true)] {
        let mut authority = authority()?;
        let mut registry = authority.registry();
        let target = setup(&mut registry, Role::Station)?;
        let mut frontend = Frontend::new(target.id().wiphy());
        let mut slots = [bss::Slot::empty()];
        let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots[..]))?;
        let (mut connection, mut sta, source) = connect(
            &mut registry,
            target,
            &frontend,
            &mut cache,
            (netlink, no_preauth),
        )?;
        let binding = checked(Binding::new(&connection))?;
        let (mut radio, mut peer) = tx(&connection, &sta)?;
        key(&mut peer)?;
        checked(
            binding.with_receive(&registry, &sta, &mut peer, source, |scope, keys| {
                assert_eq!(
                    scope.identity().peer_lifetime,
                    sta.request(source.connection)
                        .ok_or("association")?
                        .peer_lifetime
                );
                assert_eq!(scope.identity().local, MAC);
                assert_eq!(scope.identity().remote, PEER);
                assert!(keys.epoch(0).is_some());
                rx_check(scope, netlink)
            }),
        )??;
        let link = port::Link {
            station: &sta,
            peer: &peer,
            source,
        };
        frontend.state.connected = true;
        send_control(&registry, &frontend, &binding, &link, &mut radio)?;
        authorized_receive(
            &registry,
            &binding,
            &mut sta,
            &mut peer,
            source,
            netlink && !no_preauth,
        )?;
        let _ = checked(connection.socket_closed(&mut sta, context().socket, 11_002))?;
        assert!(
            binding
                .with_receive(&registry, &sta, &mut peer, source, |_, _| ())
                .is_err()
        );
    }
    Ok(())
}
