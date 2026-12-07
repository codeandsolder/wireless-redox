// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use core::num::NonZeroU16;
use wireless_cfg80211::{
    inventory::{LinkNumber, LinkSpec},
    runtime::{
        connection::{Authentication, Connection, Selection},
        control_port::{self as port, Binding, Cookies, Delivery, status},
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
type TestPeer = Peer<wireless_mac80211::rx_security::Keys<[u8; 16]>>;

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

fn tx_radio() -> TestResult<Tx> {
    checked(Radio::new(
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
    ))
}

fn tx(connection: &Connection<Vec<u8>>, sta: &mlme::Station) -> TestResult<(Tx, TestPeer)> {
    let mut radio = tx_radio()?;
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

const fn frame(destination: [u8; 6], protocol: u16) -> EthernetHeader {
    EthernetHeader {
        destination,
        source: PEER,
        protocol,
    }
}

fn header(bytes: &[u8]) -> Option<EthernetHeader> {
    Ethernet::from_wire(Span::linear(bytes))
        .ok()
        .map(|f| f.header)
}

fn rx_check(
    reg: &Registry<'_, Profile<'static>>,
    binding: &Binding,
    link: &port::Link<'_, wireless_mac80211::rx_security::Keys<[u8; 16]>>,
    netlink: bool,
) -> TestResult {
    let delivered = checked(binding.receive(reg, link, frame(port::PAE_GROUP, 0x888e), false))?;
    match delivered {
        Delivery::Ethernet(header) if !netlink => assert_eq!(header.destination, MAC),
        Delivery::Netlink(rx) if netlink => {
            assert_eq!(rx.socket, context().socket);
            assert!(rx.unencrypted);
            let mut wire = [0; 256];
            let event = checked(
                rx.event(replies::Encoding::new(&mut wire, 0, false), 4, |out| {
                    out.copy_from_slice(&[1, 2, 3, 4]);
                    Ok(())
                }),
            )?;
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
            for capacity in 0..event.length {
                let mut invoked = false;
                let result = rx.event(
                    replies::Encoding::new(&mut wire[..capacity], 0, false),
                    4,
                    |_| {
                        invoked = true;
                        Ok(())
                    },
                );
                assert_eq!(result.err(), Some(Error::MESSAGE_SIZE));
                assert!(!invoked, "payload read before the complete attribute fits");
            }
            let failed = rx.event(replies::Encoding::new(&mut wire, 0, false), 4, |out| {
                out[0] = 0xff;
                Err(wireless_cfg80211::nl80211::Error::Payload)
            });
            assert_eq!(failed.err(), Some(Error::PROTOCOL));
        }
        _ => return Err("incorrect transport".into()),
    }
    assert!(
        binding
            .receive(reg, link, frame([0xff; 6], 0x888e), false)
            .is_err()
    );
    assert!(
        binding
            .receive(reg, link, frame(MAC, port::PREAUTH), true)
            .is_err()
    );
    assert!(
        binding
            .receive(reg, link, frame(MAC, 0x0800), true)
            .is_err()
    );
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

fn retain_control(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
    binding: &Binding,
    link: &port::Link<'_, wireless_mac80211::rx_security::Keys<[u8; 16]>>,
    route: mac::Route,
) -> TestResult<port::Request<Vec<u8>>> {
    let bytes = raw_control(false, None)?;
    let command = checked(prepare(context(), &bytes, 0, reg, frontend))?;
    let Operation::ControlPort(t, request) = command.operation else {
        return Err("request".into());
    };
    let qualified = checked(binding.transmit(reg, link, route, t, request))?;
    let mut wrong = Some(bytes.clone());
    wrong.as_mut().ok_or("storage")?.push(0);
    assert!(matches!(
        port::Request::retain(&mut wrong, &bytes, &command, qualified),
        Err(Error::INVALID)
    ));
    assert!(wrong.is_some());
    let mut original = Some(bytes.clone());
    let retained = checked(port::Request::retain(
        &mut original,
        &bytes,
        &command,
        qualified,
    ))?;
    assert!(original.is_none());
    Ok(retained)
}

fn send_control(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
    binding: &Binding,
    link: &port::Link<'_, wireless_mac80211::rx_security::Keys<[u8; 16]>>,
    radio: &mut Tx,
) -> TestResult {
    let route = checked(radio.add_queue(link.peer, link.station, 0, Traffic::ControlPort(None)))?;
    let retained = retain_control(reg, frontend, binding, link, route)?;
    // The original borrowed decoder bytes are gone. Use the retained
    // request for actual transmission and complete the original status.
    let (target, request, prepared) = checked(retained.view())?;
    let qualified = checked(binding.transmit(reg, link, route, target, request))?;
    assert_eq!(qualified, prepared);
    assert_eq!(qualified.header().source, MAC);
    assert_eq!(qualified.payload(), [1, 2, 3, 4]);
    let mut packet = qualified.header().to_wire().to_vec();
    packet.extend_from_slice(qualified.payload());
    let pointer = packet.as_ptr();
    let mut statuses = checked(status::Queue::new(
        Cookies::default(),
        vec![status::Slot::EMPTY],
    ))?;
    // Abandon an uncommitted credit, then accept the next one.
    let abandoned = checked(statuses.reserve(*binding, &qualified, NS, NS))?.cookie();
    let credit = checked(statuses.reserve(*binding, &qualified, NS, NS))?;
    let cookie = credit.cookie();
    assert_ne!(abandoned, cookie);
    checked(port::enqueue(
        radio,
        link,
        &qualified,
        packet,
        |bytes| header(bytes),
        Some(cookie),
        10_000,
    ))?;
    credit.commit();
    assert!(matches!(
        statuses.reserve(*binding, &qualified, NS, NS),
        Err(Error::NO_SPACE)
    ));
    checked(statuses.awaiting(route, Some(cookie)))?;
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
    let packet = finish_status(
        reg,
        *binding,
        &qualified,
        &mut statuses,
        status::Completed {
            packet,
            terminal,
            acked: false,
        },
    )?;
    drain_status(
        reg,
        *binding,
        &qualified,
        link,
        radio,
        &mut statuses,
        packet,
    )
}

type StatusQueue = status::Queue<Vec<u8>, NonZeroU64, Vec<status::Slot<Vec<u8>, NonZeroU64>>>;

fn finish_status(
    reg: &Registry<'_, Profile<'static>>,
    binding: Binding,
    qualified: &port::Transmit<'_>,
    statuses: &mut StatusQueue,
    completed: status::Completed<Vec<u8>>,
) -> TestResult<Vec<u8>> {
    let mut wire = [0; 256];
    let (route, cookie, _) = completed.terminal.status().ok_or("cookie")?;
    let pointer = completed.packet.as_ptr();
    checked(statuses.complete(completed))?;
    assert!(statuses.awaiting(route, Some(cookie)).is_err());
    assert_eq!(statuses.ready(), Some((cookie, &NS)));
    assert!(statuses.finish(cookie).is_err());
    assert!(matches!(
        statuses.prepare(
            reg,
            cookie,
            |p| Span::linear(p),
            replies::Encoding::new(&mut [], 0, false)
        ),
        Err(Error::MESSAGE_SIZE)
    ));
    assert_eq!(statuses.ready(), Some((cookie, &NS)));
    let event = checked(statuses.prepare(
        reg,
        cookie,
        |p| Span::linear(p),
        replies::Encoding::new(&mut wire, 0, false),
    ))?;
    assert!(statuses.ready().is_none());
    assert!(
        statuses
            .prepare(
                reg,
                cookie,
                |p| Span::linear(p),
                replies::Encoding::new(&mut wire, 0, false)
            )
            .is_err()
    );
    assert_eq!(
        event.destination,
        replies::Destination::Multicast(NS, Multicast::Mlme)
    );
    assert_eq!(wire[0], u::NL80211_CMD_CONTROL_PORT_FRAME_TX_STATUS);
    assert!(matches!(
        statuses.reserve(binding, qualified, NS, NS),
        Err(Error::NO_SPACE)
    ));
    let (completed, namespace) = checked(statuses.finish(cookie))?;
    assert_eq!(namespace, NS);
    assert_eq!(completed.packet.as_ptr(), pointer);
    assert!(statuses.empty());
    assert!(statuses.finish(cookie).is_err());
    Ok(completed.packet)
}

fn drain_status(
    reg: &Registry<'_, Profile<'static>>,
    binding: Binding,
    qualified: &port::Transmit<'_>,
    link: &port::Link<'_, wireless_mac80211::rx_security::Keys<[u8; 16]>>,
    radio: &mut Tx,
    statuses: &mut StatusQueue,
    packet: Vec<u8>,
) -> TestResult {
    let pointer = packet.as_ptr();
    let credit = checked(statuses.reserve(binding, qualified, NS, NS))?;
    let next = credit.cookie();
    checked(port::enqueue(
        radio,
        link,
        qualified,
        packet,
        |bytes| header(bytes),
        Some(next),
        10_005,
    ))?;
    credit.commit();
    let mut wire = [0; 256];
    let route = qualified.route();
    let q = route.queue();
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
    let mut completed = statuses
        .complete(status::Completed {
            packet,
            terminal,
            acked: true,
        })
        .err()
        .ok_or("invalid ACK accepted")?;
    completed.acked = false;
    checked(statuses.complete(completed))?;
    checked(statuses.prepare(
        reg,
        next,
        |p| Span::linear(p),
        replies::Encoding::new(&mut wire, 0, false),
    ))?;
    let (completed, _) = checked(statuses.finish(next))?;
    assert_eq!(completed.packet.as_ptr(), pointer);
    assert!(statuses.empty());
    Ok(())
}

#[test]
fn real_association_control_port_transport_and_status() -> TestResult {
    for netlink in [false, true] {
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
            (netlink, false),
        )?;
        let binding = checked(Binding::new(&connection))?;
        let (mut radio, mut peer) = tx(&connection, &sta)?;
        key(&mut peer)?;
        let link = port::Link {
            station: &sta,
            peer: &peer,
            source,
        };
        rx_check(&registry, &binding, &link, netlink)?;
        frontend.state.connected = true;
        send_control(&registry, &frontend, &binding, &link, &mut radio)?;
        let _ = checked(connection.socket_closed(&mut sta, context().socket, 20))?;
        let retired = port::Link {
            station: &sta,
            peer: &peer,
            source,
        };
        assert!(
            binding
                .receive(&registry, &retired, frame(MAC, 0x888e), false)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn terminal_status_survives_closing_but_not_retired_destination() -> TestResult {
    for retire in [false, true] {
        let mut authority = authority()?;
        let mut registry = authority.registry();
        let target = setup(&mut registry, Role::Station)?;
        let mut frontend = Frontend::new(target.id().wiphy());
        let mut slots = [bss::Slot::empty()];
        let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots[..]))?;
        let (connection, sta, source) =
            connect(&mut registry, target, &frontend, &mut cache, (true, false))?;
        let binding = checked(Binding::new(&connection))?;
        let (mut radio, peer) = tx(&connection, &sta)?;
        let link = port::Link {
            station: &sta,
            peer: &peer,
            source,
        };
        let route = checked(radio.add_queue(&peer, &sta, 0, Traffic::ControlPort(None)))?;
        frontend.state.connected = true;
        let bytes = raw_control(false, None)?;
        let Operation::ControlPort(t, request) =
            checked(prepare(context(), &bytes, 0, &registry, &frontend))?.operation
        else {
            return Err("control request".into());
        };
        let qualified = checked(binding.transmit(&registry, &link, route, t, request))?;
        let mut packet = qualified.header().to_wire().to_vec();
        packet.extend_from_slice(qualified.payload());
        let pointer = packet.as_ptr();
        let mut statuses = checked(StatusQueue::new(
            Cookies::default(),
            vec![status::Slot::EMPTY],
        ))?;
        let credit = checked(statuses.reserve(binding, &qualified, NS, NS))?;
        let cookie = credit.cookie();
        checked(port::enqueue(
            &mut radio,
            &link,
            &qualified,
            packet,
            |p| header(p),
            Some(cookie),
            0,
        ))?;
        credit.commit();
        checked(radio.close_queue(route))?;
        let (packet, terminal) = checked(radio.drain(&peer, route.queue()))?
            .ok_or("packet")?
            .retire();
        checked(statuses.complete(status::Completed {
            packet,
            terminal,
            acked: false,
        }))?;
        let inventory_link = checked(registry.resolve_link(target.id(), LinkNumber::Legacy))?;
        checked(registry.close_interface(target.id()))?;
        checked(registry.close_wiphy(target.id().wiphy()))?;
        assert!(registry.running(target.id()).is_err());
        assert!(statuses.owns_interface(target.id()));
        assert!(matches!(
            statuses.discard_lost(&registry, cookie),
            Err(Error::BUSY)
        ));
        let (completed, namespace) = finish_closing_status(
            &mut registry,
            &mut statuses,
            target,
            inventory_link,
            cookie,
            retire,
        )?;
        assert_eq!(completed.packet.as_ptr(), pointer);
        assert_eq!(namespace, NS);
        assert!(!statuses.owns_interface(target.id()));
        assert!(statuses.empty());
        assert!(statuses.finish(cookie).is_err());
    }
    Ok(())
}

fn finish_closing_status(
    registry: &mut Registry<'_, Profile<'static>>,
    statuses: &mut StatusQueue,
    target: Target,
    inventory_link: wireless_cfg80211::inventory::LinkId,
    cookie: NonZeroU64,
    retire: bool,
) -> TestResult<(status::Completed<Vec<u8>>, NonZeroU64)> {
    let mut output = [0; 256];
    if retire {
        checked(registry.close_link(inventory_link))?;
        checked(registry.retire_link_drained(inventory_link))?;
        checked(registry.stopped_drained(target.activation.ok_or("activation")?))?;
        checked(registry.retire_interface_drained(target.id()))?;
        assert!(
            statuses
                .prepare(
                    registry,
                    cookie,
                    |p| Span::linear(p),
                    replies::Encoding::new(&mut output, 0, false)
                )
                .is_err()
        );
        checked(statuses.discard_lost(registry, cookie))
    } else {
        let event = checked(statuses.prepare(
            registry,
            cookie,
            |p| Span::linear(p),
            replies::Encoding::new(&mut output, 0, false),
        ))?;
        assert_eq!(
            event.destination,
            replies::Destination::Multicast(NS, Multicast::Mlme)
        );
        assert!(matches!(
            statuses.discard_lost(registry, cookie),
            Err(Error::BUSY)
        ));
        checked(statuses.finish(cookie))
    }
}

#[test]
fn scoped_receive_uses_original_replay_owner_and_header_only_delivery() -> TestResult {
    use wireless_mac80211::{rx_fragments::PacketNumber, rx_security::Traffic as RxTraffic};

    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut slots = [bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots[..]))?;
    let (connection, mut sta, source) =
        connect(&mut registry, target, &frontend, &mut cache, (true, false))?;
    let binding = checked(Binding::new(&connection))?;
    let (_radio, mut peer) = tx(&connection, &sta)?;
    key(&mut peer)?;
    let lifetime = peer.lifetime();
    let link = checked(registry.resolve_link(target.id(), LinkNumber::Legacy))?;
    let Work::SetPort(ticket, true) = checked(peer.port(&mut sta, true, 11_000))?.work else {
        return Err("authorize".into());
    };
    checked(sta.port_result(ticket, true, 11_001))?;
    let pn = PacketNumber::new(1).ok_or("PN")?;
    let identity = peer.keys().epoch(0).ok_or("live key")?.identity();
    checked(binding.with_receive(
        &registry,
        &sta,
        &mut peer,
        source,
        |scope, keys| -> TestResult {
            assert_eq!(
                scope.identity(),
                port::ReceiveIdentity {
                    link,
                    peer_lifetime: lifetime,
                    local: MAC,
                    remote: PEER
                }
            );
            assert!(scope.policy().0.authorized);
            let replay = checked(keys.preflight(identity, RxTraffic::NonQos, &[pn]))?;
            let proof = checked(keys.commit_authenticated(replay))?;
            checked(keys.check_proof(&proof))?;
            assert!(matches!(checked(scope.deliver(frame(MAC,0x0800),true))?,
            Delivery::Ethernet(header) if header.destination == MAC));
            assert!(scope.deliver(frame(MAC, 0x0800), false).is_err());
            let Delivery::Netlink(rx) = checked(scope.deliver(frame(MAC, port::PREAUTH), true))?
            else {
                return Err("preauth transport".into());
            };
            assert_eq!(rx.socket, context().socket);
            assert!(!rx.unencrypted);
            let mut wire = [0; 256];
            let event = checked(
                rx.event(replies::Encoding::new(&mut wire, 0, false), 4, |out| {
                    out.copy_from_slice(&[1, 2, 3, 4]);
                    Ok(())
                }),
            )?;
            assert_eq!(
                event.destination,
                replies::Destination::Unicast(context().socket)
            );
            Ok(())
        },
    ))??;
    assert!(
        peer.keys()
            .preflight(identity, RxTraffic::NonQos, &[pn])
            .is_err()
    );
    let mut invoked = false;
    let stale = RxLink {
        lifetime: core::num::NonZeroU64::MAX,
        ..source
    };
    assert!(
        binding
            .with_receive(&registry, &sta, &mut peer, stale, |_, _| {
                invoked = true;
            })
            .is_err()
    );
    assert!(!invoked);
    Ok(())
}

#[test]
fn externally_owned_replay_and_header_delivery_use_the_same_live_association() -> TestResult {
    use wireless_mac80211::{
        runtime::tx::key::HardwareKeys,
        rx_fragments::PacketNumber,
        rx_security::{Algorithm, Install, Keys, Outcome, Scope, Traffic as RxTraffic},
    };
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut slots = [bss::Slot::empty()];
    let mut cache = checked(bss::Cache::new(target.id().wiphy(), &mut slots[..]))?;
    let (connection, mut sta, source) =
        connect(&mut registry, target, &frontend, &mut cache, (true, false))?;
    let binding = checked(Binding::new(&connection))?;
    let lifetime = sta
        .request(source.connection)
        .ok_or("association")?
        .peer_lifetime;
    let mut radio = tx_radio()?;
    let mut peer = checked(radio.register_authority(
        &sta,
        source.connection,
        connection.association().ok_or("association")?.port_policy(),
        HardwareKeys::new(lifetime),
        [mac::SequenceSource::Device; 16],
    ))?;
    let mut keys = Keys::new(Scope::Pairwise { peer: lifetime }, false);
    let mut proposed = Some([0x42; 16]);
    let Install::Program(op) =
        checked(keys.stage(0, Algorithm::Ccmp128, None, &mut proposed, &mut None))?
    else {
        return Err("key program".into());
    };
    checked(keys.finish_install(op, Outcome::Accepted))?;
    checked(peer.refresh_hardware_keys(&keys))?;
    checked(peer.select_key(Some(0)))?;
    let Work::SetPort(ticket, true) = checked(peer.port(&mut sta, true, 11_000))?.work else {
        return Err("authorize".into());
    };
    checked(sta.port_result(ticket, true, 11_001))?;
    let pn = PacketNumber::new(1).ok_or("PN")?;
    let identity = keys.epoch(0).ok_or("key epoch")?.identity();
    let receipt = checked(keys.preflight(identity, RxTraffic::NonQos, &[pn]))?;
    let proof = checked(keys.commit_authenticated(receipt))?;
    checked(keys.check_proof(&proof))?;
    let link = port::Link {
        station: &sta,
        peer: &peer,
        source,
    };
    assert!(
        matches!(checked(binding.receive(&registry,&link,frame(MAC,0x0800),true))?,
        Delivery::Ethernet(header) if header.destination == MAC)
    );
    let Delivery::Netlink(rx) =
        checked(binding.receive(&registry, &link, frame(MAC, port::PREAUTH), true))?
    else {
        return Err("preauth transport".into());
    };
    assert_eq!(rx.socket, context().socket);
    assert!(!rx.unencrypted);
    assert!(
        binding
            .receive(&registry, &link, frame(MAC, 0x0800), false)
            .is_err()
    );
    assert!(keys.preflight(identity, RxTraffic::NonQos, &[pn]).is_err());
    assert!(
        binding
            .receive(
                &registry,
                &port::Link {
                    source: RxLink {
                        lifetime: core::num::NonZeroU64::MAX,
                        ..source
                    },
                    ..link
                },
                frame(MAC, port::PREAUTH),
                true
            )
            .is_err()
    );
    Ok(())
}
