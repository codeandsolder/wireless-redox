// SPDX-License-Identifier: GPL-2.0-only
//! Native MLME/security/scheduler composition, retaining real packet owners.

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use wireless_ieee80211::{
    channel::{Band, Channel},
    frame::Frame,
    management::Header,
    msdu::Ethernet,
    qos::Tid,
    scatter::Span,
};
use wireless_mac80211::{
    mlme::{
        self, AuthOwner, ConnectionId, Effect, Request, RequestKind, RxLink, Security, Ssid,
        Timing, Work,
        topology::{Address, Link, Scratch, Target},
    },
    pmf::Admitted,
    runtime::tx::{self as runtime, Error, KeyOwner, Peer, PortPolicy, Protection, Radio, Route},
    rx_security::{Algorithm, Identity, Install, Outcome},
    tx_scheduler::{
        Ac, Cancel, Completion, Limits, OwnerSlot, PacketSlot, Policy, QueueId, QueueSlot,
        Selection, Traffic,
    },
};

type Test<T = ()> = Result<T, String>;
type Skb = Box<[u8]>;
type TestRadio = Radio<Skb, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<runtime::Packet<Skb>>>>;
type TestPeer = Peer<wireless_mac80211::rx_security::Keys<[u8; 16]>>;

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(n: u64) -> Test<NonZeroU64> {
    NonZeroU64::new(n).ok_or_else(|| "identity".into())
}
fn address(last: u8) -> Test<Address> {
    Address::new([2, 0, 0, 0, 0, last]).ok_or_else(|| "address".into())
}
fn radio() -> Test<TestRadio> {
    check(Radio::new(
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
        (0..8).map(|_| OwnerSlot::default()).collect::<Vec<_>>(),
        (0..32).map(|_| QueueSlot::default()).collect::<Vec<_>>(),
        (0..64).map(|_| PacketSlot::default()).collect::<Vec<_>>(),
    ))
}

fn station(
    serial: u8,
    security: Security,
) -> Test<(mlme::Station, ConnectionId, Link, mlme::Ticket)> {
    let ms = NonZeroU32::new(1000).ok_or("timing")?;
    let mut station = mlme::Station::new(
        nz(u64::from(serial))?,
        Timing {
            reports_ack: true,
            firmware_sme: false,
            driver_ms: ms,
            external_ms: ms,
            firmware_ms: ms,
        },
    );
    check(station.up())?;
    let link = Link {
        lifetime: nz(u64::from(serial) + 100)?,
        local: address(serial)?,
        peer: address(serial + 1)?,
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
    };
    let (id, effect) = check(station.start(
        Request {
            target: check(Target::single(link))?,
            peer_lifetime: nz(u64::from(serial) + 200)?,
            ssid: Ssid::new(b"network").ok_or("ssid")?,
            authentication: AuthOwner::Open,
            kind: RequestKind::Connect,
            security,
        },
        0,
    ))?;
    let Work::Prepare(prep) = effect.work else {
        return Err("prepare".into());
    };
    Ok((station, id, link, prep))
}

fn receive(
    station: &mut mlme::Station,
    id: ConnectionId,
    link: Link,
    subtype: u8,
    body: &[u8],
    now: u64,
) -> Test<Effect> {
    let mut bytes = vec![0; 24 + body.len()];
    check(mlme::wire::write_header(
        &mut bytes,
        subtype,
        link.peer.bytes(),
        link.local.bytes(),
    ))?;
    bytes[16..22].copy_from_slice(&link.peer.bytes());
    bytes[24..].copy_from_slice(body);
    let frame = check(Frame::parse(&bytes))?;
    let frame = Admitted {
        header: check(Header::parse(frame))?,
        wire_header: &bytes[..24],
        body: &bytes[24..],
        proof: None,
    };
    check(station.receive(
        RxLink {
            connection: id,
            id: 0,
            lifetime: link.lifetime,
        },
        &frame,
        &mut Scratch {
            multi_link: &mut [0; 2048],
            profile: &mut [0; 1024],
        },
        now,
    ))
}

fn ba_frame(
    station: &mlme::Station,
    source: RxLink,
    action: wireless_ieee80211::block_ack::Action<'_>,
) -> Test<Vec<u8>> {
    let link = station
        .request(source.connection)
        .ok_or("connection")?
        .target
        .link(source.id)
        .ok_or("link")?;
    let mut bytes = vec![0; 128];
    check(mlme::wire::write_header(
        &mut bytes,
        13,
        link.peer.bytes(),
        link.local.bytes(),
    ))?;
    bytes[16..22].copy_from_slice(&link.peer.bytes());
    let length = check(action.write_body(&mut bytes[24..]))?.len();
    bytes.truncate(24 + length);
    Ok(bytes)
}

fn ba_admitted(bytes: &[u8]) -> Test<Admitted<'_>> {
    Ok(Admitted {
        header: check(Header::parse(check(Frame::parse(bytes))?))?,
        wire_header: bytes.get(..24).ok_or("header")?,
        body: bytes.get(24..).ok_or("body")?,
        proof: None,
    })
}

fn associate(
    station: &mut mlme::Station,
    id: ConnectionId,
    link: Link,
    prep: mlme::Ticket,
) -> Test<Effect> {
    assert!(matches!(
        check(station.prepared(prep, true, 1))?.work,
        Work::SendAuthentication(_)
    ));
    let Work::MarkAuthenticated(mark) =
        receive(station, id, link, 11, &[0, 0, 2, 0, 0, 0], 2)?.work
    else {
        return Err("auth".into());
    };
    assert!(matches!(
        check(station.authenticated(mark, true, 3))?.work,
        Work::SendAssociation(..)
    ));
    let Work::InstallAssociation(install, _) =
        receive(station, id, link, 1, &[1, 0, 0, 0, 7, 0xc0], 4)?.work
    else {
        return Err("assoc".into());
    };
    check(station.installed(install, true, 5))
}

fn packet(protocol: u16) -> Skb {
    let mut bytes = Box::new([0; 32]);
    bytes[..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
    bytes[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
    bytes[12..14].copy_from_slice(&protocol.to_be_bytes());
    bytes
}
fn enqueue(
    radio: &mut TestRadio,
    peer: &TestPeer,
    station: &mlme::Station,
    route: Route,
    skb: Skb,
) -> Result<(), runtime::Rejected<Skb>> {
    radio.enqueue(
        peer,
        station,
        route,
        skb,
        |skb| {
            Ethernet::from_wire(Span::linear(skb.as_ref()))
                .ok()
                .map(|f| f.header)
        },
        6000,
    )
}
fn next(radio: &mut TestRadio, ac: Ac) -> Test<QueueId> {
    if !radio.start_round(ac) {
        return Err("blocked round".into());
    }
    for _ in 0..64 {
        match check(radio.next_queue(ac))? {
            Selection::Ready(q) => return Ok(q),
            Selection::Blocked => return Err("blocked".into()),
            Selection::Retry => (),
        }
    }
    Err("round did not settle".into())
}
fn stage_key(peer: &mut TestPeer, byte: u8) -> Test<Identity> {
    let mut proposed = Some([byte; 16]);
    let mut retired = None;
    let Install::Program(op) =
        check(
            peer.keys_mut()
                .stage(0, Algorithm::Ccmp128, None, &mut proposed, &mut retired),
        )?
    else {
        return Err("key program".into());
    };
    check(peer.keys_mut().finish_install(op, Outcome::Accepted))?;
    check(peer.select_key(Some(0)))?;
    Ok(op.identity())
}
fn authorize(peer: &TestPeer, station: &mut mlme::Station, open: bool, now: u64) -> Test {
    let Work::SetPort(ticket, requested) = check(peer.port(station, open, now))?.work else {
        return Err("port request".into());
    };
    assert_eq!(requested, open);
    check(station.port_result(ticket, true, now + 1))?;
    Ok(())
}
const POLICY: PortPolicy = PortPolicy {
    ethertype: 0x888e,
    clear_control: true,
    protected_data: true,
};

#[test]
fn actual_mlme_gates_control_then_data_and_exact_terminal_retirement() -> Test {
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let mut peer = check(radio.register(
        &sta,
        id,
        POLICY,
        KeyOwner::Hardware,
        [wireless_mac80211::runtime::tx::SequenceSource::Device; 16],
    ))?;
    assert!(matches!(
        radio.register::<[u8; 16]>(
            &sta,
            id,
            POLICY,
            KeyOwner::Hardware,
            [wireless_mac80211::runtime::tx::SequenceSource::Device; 16]
        ),
        Err(Error::Queue(_))
    ));
    let data = check(radio.add_queue(&peer, &sta, 0, Traffic::NonQos))?;
    let control = check(radio.add_queue(
        &peer,
        &sta,
        0,
        Traffic::ControlPort(Some(Tid::new(7).ok_or("tid")?)),
    ))?;
    let skb = packet(0x888e);
    let pointer = skb.as_ptr();
    let rejected = enqueue(&mut radio, &peer, &sta, control, skb)
        .err()
        .ok_or("preassociation accepted")?;
    assert_eq!(rejected.reason, Error::Admission);
    assert_eq!(rejected.packet.as_ptr(), pointer);
    associate(&mut sta, id, link, prep)?;
    assert_eq!(
        enqueue(&mut radio, &peer, &sta, data, packet(0x888e))
            .err()
            .ok_or("misroute")?
            .reason,
        Error::Protocol
    );
    assert_eq!(
        enqueue(&mut radio, &peer, &sta, data, packet(0x800))
            .err()
            .ok_or("unauthorized")?
            .reason,
        Error::Admission
    );
    assert_eq!(peer.port(&mut sta, true, 6), Err(Error::Protection));
    check(enqueue(&mut radio, &peer, &sta, control, rejected.packet))?;
    let q = next(&mut radio, Ac::Voice)?;
    let (skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 31))?.into_parts();
    assert_eq!(skb.as_ptr(), pointer);
    assert_eq!(radio.pending_us(), 28);
    let pub_control = check(radio.prepare(&peer, &sta, reservation))?;
    assert_eq!(pub_control.protection(), Protection::Clear);
    check(radio.arm_batch(
        &[pub_control],
        |publication| *publication,
        |_| Ok((&peer, &sta)),
    ))?;
    check(radio.return_queue(q, 6001))?;
    assert_eq!(radio.pending_us(), 28);
    check(radio.complete(pub_control, Completion::Unmeasured, 6002))?;
    assert!(
        radio
            .complete(pub_control, Completion::Measured(100), 6003)
            .is_err()
    );
    assert_eq!(radio.pending_us(), 0);
    stage_key(&mut peer, 1)?;
    authorize(&peer, &mut sta, true, 7)?;
    check(enqueue(&mut radio, &peer, &sta, data, packet(0x800)))?;
    let q = next(&mut radio, Ac::BestEffort)?;
    let (_skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 63))?.into_parts();
    let publication = check(radio.prepare(&peer, &sta, reservation))?;
    assert!(matches!(publication.protection(), Protection::Hardware(_)));
    check(radio.arm_batch(
        &[publication],
        |publication| *publication,
        |_| Ok((&peer, &sta)),
    ))?;
    check(radio.return_queue(q, 10000))?;
    check(radio.close(&peer))?;
    assert!(radio.retire_queue(&peer, q).is_err());
    check(radio.complete(publication, Completion::Measured(120), 10001))?;
    check(radio.retire_queue(&peer, q))?;
    check(radio.retire_queue(&peer, control.queue()))?;
    let keys = check(radio.retire(&mut Some(peer)))?;
    assert!(keys.epoch(0).is_some());
    Ok(())
}

#[test]
fn saturated_data_queue_keeps_credit_for_the_group_key_reply() -> Test {
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let mut peer = check(radio.register(
        &sta,
        id,
        PortPolicy {
            clear_control: false,
            ..POLICY
        },
        KeyOwner::Hardware,
        [runtime::SequenceSource::Device; 16],
    ))?;
    associate(&mut sta, id, link, prep)?;
    stage_key(&mut peer, 1)?;
    let epoch = peer.keys().epoch(0).ok_or("PTK epoch")?;
    authorize(&peer, &mut sta, true, 7)?;
    let data = check(radio.add_queue(&peer, &sta, 0, Traffic::NonQos))?;
    let control = check(radio.add_queue(
        &peer,
        &sta,
        0,
        Traffic::ControlPort(Some(Tid::new(7).ok_or("tid")?)),
    ))?;
    for _ in 0..63 {
        check(enqueue(&mut radio, &peer, &sta, data, packet(0x800)))?;
    }
    let waiting = packet(0x800);
    let original = waiting.as_ptr();
    let rejected = enqueue(&mut radio, &peer, &sta, data, waiting)
        .err()
        .ok_or("data took the control credit")?;
    assert_eq!(rejected.packet.as_ptr(), original);
    assert_eq!(
        rejected.reason,
        Error::Queue(wireless_mac80211::tx_scheduler::Error::Full)
    );
    let reply = packet(0x888e);
    let reply_ptr = reply.as_ptr();
    check(radio.enqueue_control(
        &peer,
        &sta,
        control,
        reply,
        |skb| {
            Ethernet::from_wire(Span::linear(skb.as_ref()))
                .ok()
                .map(|f| f.header)
        },
        runtime::ControlOptions {
            no_encrypt: false,
            cookie: Some(nz(1)?),
            now_us: 6001,
        },
    ))?;
    let queue = next(&mut radio, Ac::Voice)?;
    let (skb, ticket) = check(radio.reserve(&peer, &sta, queue, |_| 31))?.into_parts();
    assert_eq!(skb.as_ptr(), reply_ptr);
    let publication = check(radio.prepare(&peer, &sta, ticket))?;
    assert_eq!(publication.protection(), Protection::Hardware(epoch));
    check(radio.arm_batch(&[publication], |p| *p, |_| Ok((&peer, &sta))))?;
    check(radio.return_queue(queue, 6002))?;
    check(radio.complete(publication, Completion::Unmeasured, 6003))?;
    // Completing control restores the reserve. The first data completion
    // lets the original backpressured skb rejoin the ordinary queue.
    let queue = next(&mut radio, Ac::BestEffort)?;
    let (_skb, ticket) = check(radio.reserve(&peer, &sta, queue, |_| 31))?.into_parts();
    let publication = check(radio.prepare(&peer, &sta, ticket))?;
    check(radio.arm_batch(&[publication], |p| *p, |_| Ok((&peer, &sta))))?;
    check(radio.return_queue(queue, 6004))?;
    check(radio.complete(publication, Completion::Unmeasured, 6005))?;
    check(enqueue(&mut radio, &peer, &sta, data, rejected.packet))
}

#[test]
fn rekey_and_port_revocation_between_mapping_and_doorbell_are_fenced() -> Test {
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let mut peer = check(radio.register(
        &sta,
        id,
        POLICY,
        KeyOwner::Software,
        [wireless_mac80211::runtime::tx::SequenceSource::Device; 16],
    ))?;
    associate(&mut sta, id, link, prep)?;
    let old_key = stage_key(&mut peer, 1)?;
    authorize(&peer, &mut sta, true, 7)?;
    let data = check(radio.add_queue(&peer, &sta, 0, Traffic::NonQos))?;
    let skb = packet(0x800);
    let ptr = skb.as_ptr();
    check(enqueue(&mut radio, &peer, &sta, data, skb))?;
    let q = next(&mut radio, Ac::BestEffort)?;
    let (skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 100))?.into_parts();
    let old = check(radio.prepare(&peer, &sta, reservation))?;
    assert!(matches!(old.protection(), Protection::Software(_)));
    let op = check(peer.keys_mut().reprogram_quiesced(old_key))?;
    check(peer.keys_mut().finish_install(op, Outcome::Accepted))?;
    assert_eq!(
        radio.prepare(&peer, &sta, reservation),
        Err(Error::Protection)
    );
    check(peer.select_key(Some(0)))?;
    assert_eq!(
        radio.validate(&peer, &sta, old),
        Err(Error::PublicationChanged)
    );
    let current = check(radio.prepare(&peer, &sta, reservation))?;
    assert_ne!(current.protection(), old.protection());
    assert!(
        radio
            .arm_batch(
                &[current, current],
                |publication| *publication,
                |_| Ok((&peer, &sta))
            )
            .is_err()
    );
    check(radio.validate(&peer, &sta, current))?;
    check(radio.return_queue(q, 6001))?;
    assert_eq!(radio.pending_us(), 100);
    // The physical producer has unmapped the private attempt. A live
    // policy change returns the original Ethernet owner to its FIFO.
    assert!(check(radio.cancel(reservation, skb, Cancel::Requeue, 6002))?.is_none());
    assert_eq!(radio.pending_us(), 0);
    let q = next(&mut radio, Ac::BestEffort)?;
    let (skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 100))?.into_parts();
    assert_eq!(skb.as_ptr(), ptr);
    assert!(radio.validate(&peer, &sta, current).is_err());
    let current = check(radio.prepare(&peer, &sta, reservation))?;
    assert_ne!(current, old);
    assert_eq!(radio.pending_us(), 100);
    authorize(&peer, &mut sta, false, 20)?;
    assert_eq!(
        radio.arm_batch(
            &[current],
            |publication| *publication,
            |_| Ok((&peer, &sta))
        ),
        Err(Error::Admission)
    );
    check(radio.synchronize(&peer, &sta, data, 21000))?;
    check(radio.return_queue(q, 21000))?;
    assert_eq!(radio.pending_us(), 100);
    let owner =
        check(radio.cancel(reservation, skb, Cancel::Return, 21001))?.ok_or("cancelled owner")?;
    assert_eq!(owner.packet().as_ptr(), ptr);
    assert_eq!(radio.pending_us(), 0);
    Ok(())
}

#[test]
fn definitely_unpublished_attempt_gets_new_receipt_and_keeps_aql() -> Test {
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Open)?;
    let peer: TestPeer = check(radio.register(
        &sta,
        id,
        PortPolicy {
            protected_data: false,
            ..POLICY
        },
        KeyOwner::Hardware,
        [wireless_mac80211::runtime::tx::SequenceSource::Device; 16],
    ))?;
    let Work::SetPort(ticket, true) = associate(&mut sta, id, link, prep)?.work else {
        return Err("port".into());
    };
    check(sta.port_result(ticket, true, 6))?;
    let data = check(radio.add_queue(&peer, &sta, 0, Traffic::NonQos))?;
    check(enqueue(&mut radio, &peer, &sta, data, packet(0x800)))?;
    let q = next(&mut radio, Ac::BestEffort)?;
    let (skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 91))?.into_parts();
    let publication = check(radio.prepare(&peer, &sta, reservation))?;
    check(radio.arm_batch(
        &[publication],
        |publication| *publication,
        |_| Ok((&peer, &sta)),
    ))?;
    assert_eq!(check(radio.rollback_unpublished(publication))?, reservation);
    assert_eq!(radio.pending_us(), 88);
    let retry = check(radio.prepare(&peer, &sta, reservation))?;
    assert_ne!(publication, retry);
    assert_eq!(radio.validate(&peer, &sta, publication), Err(Error::Stale));
    check(radio.arm_batch(&[retry], |publication| *publication, |_| Ok((&peer, &sta))))?;
    assert!(
        radio
            .complete(publication, Completion::Unmeasured, 7000)
            .is_err()
    );
    assert_eq!(radio.pending_us(), 88);
    check(radio.complete(retry, Completion::Unmeasured, 7001))?;
    check(radio.return_queue(q, 7002))?;
    assert_eq!(radio.pending_us(), 0);
    assert_eq!(skb[12..14], [8, 0]);
    Ok(())
}

#[test]
fn private_cancellation_retains_packet_and_reservation_across_rejected_join() -> Test {
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let mut peer = check(radio.register(
        &sta,
        id,
        POLICY,
        KeyOwner::Hardware,
        [runtime::SequenceSource::Device; 16],
    ))?;
    associate(&mut sta, id, link, prep)?;
    stage_key(&mut peer, 1)?;
    authorize(&peer, &mut sta, true, 7)?;
    let route = check(radio.add_queue(&peer, &sta, 0, Traffic::NonQos))?;
    let skb = packet(0x800);
    let ptr = skb.as_ptr();
    check(enqueue(&mut radio, &peer, &sta, route, skb))?;
    let q = next(&mut radio, Ac::BestEffort)?;
    let reserved = check(radio.reserve(&peer, &sta, q, |_| 63))?;
    let receipt = reserved.reservation();
    let publication = check(radio.prepare(&peer, &sta, receipt))?;
    check(radio.return_queue(q, 6001))?;
    check(radio.arm_batch(&[publication], |p| *p, |_| Ok((&peer, &sta))))?;
    let mut slot = Some(reserved);
    assert!(
        radio
            .cancel_reserved(&mut slot, Cancel::Return, 6002)
            .is_err()
    );
    assert_eq!(
        slot.as_ref().map(runtime::Reserved::reservation),
        Some(receipt)
    );
    assert_eq!(radio.pending_us(), 60);
    check(radio.rollback_unpublished(publication))?;
    let returned = check(radio.cancel_reserved(&mut slot, Cancel::Return, 6003))?
        .ok_or("missing original packet")?;
    assert!(slot.is_none());
    let (original, terminal) = returned.retire();
    assert_eq!(original.as_ptr(), ptr);
    assert_eq!(radio.pending_us(), 0);
    assert!(terminal.status().is_none());
    check(radio.close(&peer))?;
    check(radio.retire_queue(&peer, q))?;
    let _keys = check(radio.retire(&mut Some(peer)))?;
    Ok(())
}

#[test]
fn external_hardware_key_authority_has_no_second_key_table() -> Test {
    use wireless_mac80211::{
        runtime::tx::key::HardwareKeys,
        rx_security::{Keys, Scope},
    };
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let lifetime = sta.request(id).ok_or("request")?.peer_lifetime;
    let mut peer = check(radio.register_authority(
        &sta,
        id,
        POLICY,
        HardwareKeys::new(lifetime),
        [runtime::SequenceSource::Device; 16],
    ))?;
    associate(&mut sta, id, link, prep)?;
    let control = check(radio.add_queue(&peer, &sta, 0, Traffic::ControlPort(None)))?;
    let data = check(radio.add_queue(&peer, &sta, 0, Traffic::NonQos))?;
    let mut keys = Keys::new(Scope::Pairwise { peer: lifetime }, false);
    let send =
        |radio: &mut TestRadio, peer: &Peer<HardwareKeys>, station: &mlme::Station, route, skb| {
            radio.enqueue(
                peer,
                station,
                route,
                skb,
                |p| Ethernet::from_wire(Span::linear(p)).ok().map(|f| f.header),
                6000,
            )
        };
    let rejected = send(&mut radio, &peer, &sta, control, packet(0x888e))
        .err()
        .ok_or("unobserved hardware authority accepted control")?;
    check(peer.refresh_hardware_keys(&keys))?;
    check(send(&mut radio, &peer, &sta, control, rejected.packet))?;
    let queue = next(&mut radio, Ac::BestEffort)?;
    let mut slot = Some(check(radio.reserve(&peer, &sta, queue, |_| 32))?);
    check(radio.return_queue(queue, 6000))?;
    let _ = check(radio.cancel_reserved(&mut slot, Cancel::Return, 6000))?;

    let mut material = Some([0x42; 16]);
    let Install::Program(op) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut material, &mut None))?
    else {
        return Err("key program".into());
    };
    peer.revoke_hardware_keys();
    assert_eq!(peer.refresh_hardware_keys(&keys), Err(Error::Protection));
    check(keys.finish_install(op, Outcome::Accepted))?;
    check(peer.refresh_hardware_keys(&keys))?;
    let Work::SetPort(ticket, true) = check(peer.port(&mut sta, true, 10))?.work else {
        return Err("port".into());
    };
    check(sta.port_result(ticket, true, 11))?;
    check(send(&mut radio, &peer, &sta, data, packet(0x800)))?;
    let queue = next(&mut radio, Ac::BestEffort)?;
    let mut slot = Some(check(radio.reserve(&peer, &sta, queue, |_| 64))?);
    let reservation = slot.as_ref().ok_or("reservation")?.reservation();
    let old = check(radio.prepare(&peer, &sta, reservation))?;
    assert_eq!(
        old.protection(),
        Protection::Hardware(keys.epoch(0).ok_or("epoch")?)
    );
    peer.revoke_hardware_keys();
    assert_eq!(
        radio.prepare(&peer, &sta, reservation),
        Err(Error::Protection)
    );
    let reprogram = check(keys.reprogram_quiesced(op.identity()))?;
    assert_eq!(peer.refresh_hardware_keys(&keys), Err(Error::Protection));
    check(keys.finish_install(reprogram, Outcome::Accepted))?;
    check(peer.refresh_hardware_keys(&keys))?;
    let new = check(radio.prepare(&peer, &sta, reservation))?;
    assert_ne!(old.protection(), new.protection());
    assert_eq!(
        radio.validate(&peer, &sta, old),
        Err(Error::PublicationChanged)
    );
    check(radio.return_queue(queue, 6001))?;
    let _ = check(radio.cancel_reserved(&mut slot, Cancel::Return, 6002))?;
    check(radio.close(&peer))?;
    check(radio.retire_queue(&peer, data.queue()))?;
    check(radio.retire_queue(&peer, control.queue()))?;
    let _view = check(radio.retire(&mut Some(peer)))?;
    // The real table remains with the native authority, not the radio.
    assert_eq!(keys.live(0), Some(op.identity()));
    Ok(())
}

#[test]
fn exact_link_queues_classify_control_and_drain_partial_registration() -> Test {
    use wireless_mac80211::{
        runtime::tx::queues::{LINK_QUEUES, LinkQueues},
        tx_scheduler::{PriorityInput, Wmm},
    };
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let mut peer: TestPeer = check(radio.register(
        &sta,
        id,
        POLICY,
        KeyOwner::Hardware,
        [runtime::SequenceSource::Device; 16],
    ))?;
    associate(&mut sta, id, link, prep)?;
    let mut queues = check(LinkQueues::new(
        &peer,
        &sta,
        0,
        true,
        vec![None; LINK_QUEUES],
    ))?;
    assert!(!queues.ready());
    assert_eq!(queues.binding_route(), Err(Error::Admission));
    assert_eq!(
        queues.select(false, PriorityInput::Default, Wmm::default(), None),
        Err(Error::Admission)
    );
    check(queues.populate(&mut radio, &peer, &sta))?;
    check(queues.populate(&mut radio, &peer, &sta))?;
    assert!(queues.ready());
    let binding = check(queues.binding_route())?;
    assert_eq!(binding.source(), queues.source());
    assert!(queues.contains(binding));
    let voice = check(queues.select(false, PriorityInput::Dscp(46), Wmm::default(), None))?;
    assert_eq!(voice.traffic(), Traffic::Data(Tid::new(6).ok_or("tid")?));
    let control = check(queues.select(true, PriorityInput::Dscp(0), Wmm::default(), None))?;
    assert_eq!(
        control.traffic(),
        Traffic::ControlPort(Some(Tid::NETWORK_CONTROL))
    );
    let downgraded = check(queues.select(
        true,
        PriorityInput::Default,
        Wmm {
            admission_required: 0xc0,
            ..Wmm::default()
        },
        None,
    ))?;
    assert_eq!(downgraded.traffic(), Traffic::ControlPort(Tid::new(5)));
    assert!(queues.contains(control));
    check(enqueue(&mut radio, &peer, &sta, control, packet(0x888e)))?;
    check(queues.close(&mut radio))?;
    assert!(!queues.contains(control));
    assert_eq!(queues.binding_route(), Err(Error::Admission));
    assert!(queues.retire(&mut radio, &peer).is_err());
    let drained = check(queues.drain(&mut radio, &peer))?.ok_or("drained skb")?;
    assert_eq!(drained.retire().0[12..14], [0x88, 0x8e]);
    assert!(check(queues.drain(&mut radio, &peer))?.is_none());
    check(queues.retire(&mut radio, &peer))?;
    check(radio.close(&peer))?;
    let _keys = check(radio.retire(&mut Some(peer)))?;

    let (sta, id, _, _) = station(3, Security::Open)?;
    peer = check(radio.register(
        &sta,
        id,
        POLICY,
        KeyOwner::Hardware,
        [runtime::SequenceSource::Device; 16],
    ))?;
    // Exhaust the queue arena with unrelated original queues. A partially
    // populated new set must remain closable without reallocation.
    let mut fillers = Vec::new();
    for tid in 0..16 {
        let tid = Tid::new(tid).ok_or("tid")?;
        fillers.push(check(radio.add_queue(&peer, &sta, 0, Traffic::Data(tid)))?);
        fillers.push(check(radio.add_queue(
            &peer,
            &sta,
            0,
            Traffic::ControlPort(Some(tid)),
        ))?);
    }
    let mut partial = check(LinkQueues::new(&peer, &sta, 0, false, vec![None; 2]))?;
    let freed = fillers.pop().ok_or("filler")?;
    check(radio.close_queue(freed))?;
    check(radio.retire_queue(&peer, freed.queue()))?;
    assert!(partial.populate(&mut radio, &peer, &sta).is_err());
    assert!(!partial.ready());
    assert_eq!(partial.binding_route(), Err(Error::Admission));
    check(partial.close(&mut radio))?;
    check(partial.retire(&mut radio, &peer))?;
    check(radio.close(&peer))?;
    for route in fillers {
        check(radio.retire_queue(&peer, route.queue()))?;
    }
    let _keys = check(radio.retire(&mut Some(peer)))?;
    Ok(())
}

fn queued_independent_peer(
    radio: &mut TestRadio,
) -> Test<(mlme::Station, TestPeer, Route, *const u8)> {
    let (mut other_sta, other_id, other_link, other_prep) = station(3, Security::Controlled)?;
    let other: TestPeer = check(radio.register(
        &other_sta,
        other_id,
        POLICY,
        KeyOwner::Hardware,
        [runtime::SequenceSource::Device; 16],
    ))?;
    associate(&mut other_sta, other_id, other_link, other_prep)?;
    let other_route = check(radio.add_queue(&other, &other_sta, 0, Traffic::ControlPort(None)))?;
    let mut other_packet = packet(0x888e);
    other_packet[..6].copy_from_slice(&other_link.peer.bytes());
    other_packet[6..12].copy_from_slice(&other_link.local.bytes());
    let other_ptr = other_packet.as_ptr();
    check(enqueue(
        radio,
        &other,
        &other_sta,
        other_route,
        other_packet,
    ))?;
    Ok((other_sta, other, other_route, other_ptr))
}

#[test]
fn closing_peer_drains_only_software_packets_and_retains_armed_owner() -> Test {
    use wireless_mac80211::{
        runtime::tx::queues::LinkQueues,
        tx_scheduler::{PriorityInput, Wmm},
    };
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let peer: TestPeer = check(radio.register(
        &sta,
        id,
        POLICY,
        KeyOwner::Hardware,
        [runtime::SequenceSource::Device; 16],
    ))?;
    associate(&mut sta, id, link, prep)?;
    let mut queues = check(LinkQueues::new(&peer, &sta, 0, false, vec![None; 2]))?;
    check(queues.populate(&mut radio, &peer, &sta))?;
    let control = check(queues.select(true, PriorityInput::Default, Wmm::default(), None))?;
    let armed = packet(0x888e);
    let waiting = packet(0x888e);
    let queued_ptr = waiting.as_ptr();
    check(enqueue(&mut radio, &peer, &sta, control, armed))?;
    check(enqueue(&mut radio, &peer, &sta, control, waiting))?;
    // A netlink control frame shares the same scheduler queue, but even
    // without a status cookie it is not an Ethernet netdev transmission.
    let mut netlink = Vec::new();
    for cookie in [None, Some(nz(42)?)] {
        let skb = packet(0x888e);
        netlink.push((skb.as_ptr(), cookie));
        check(radio.enqueue_control(
            &peer,
            &sta,
            control,
            skb,
            |skb| {
                Ethernet::from_wire(Span::linear(skb.as_ref()))
                    .ok()
                    .map(|f| f.header)
            },
            runtime::ControlOptions {
                no_encrypt: true,
                cookie,
                now_us: 6000,
            },
        ))?;
    }

    let queue = next(&mut radio, Ac::BestEffort)?;
    let (physical_owner, reservation) =
        check(radio.reserve(&peer, &sta, queue, |_| 100))?.into_parts();
    let published = check(radio.prepare(&peer, &sta, reservation))?;
    check(radio.arm_batch(&[published], |p| *p, |_| Ok((&peer, &sta))))?;
    check(radio.return_queue(queue, 6001))?;
    let pending = radio.pending_us();
    assert!(pending != 0);

    let (other_sta, other, other_route, other_ptr) = queued_independent_peer(&mut radio)?;

    check(radio.close(&peer))?;
    check(queues.close(&mut radio))?;
    let drained = check(queues.drain(&mut radio, &peer))?.ok_or("software packet")?;
    let (drained, terminal) = drained.retire();
    assert_eq!(drained.as_ptr(), queued_ptr);
    assert_eq!(terminal.ethernet(), Some((control.erase(), false)));
    for (pointer, cookie) in netlink {
        let (skb, terminal) = check(queues.drain(&mut radio, &peer))?
            .ok_or("netlink owner")?
            .retire();
        assert_eq!(skb.as_ptr(), pointer);
        assert!(terminal.ethernet().is_none());
        assert_eq!(
            terminal.status(),
            cookie.map(|c| (control.erase(), c, false))
        );
    }
    assert!(check(queues.drain(&mut radio, &peer))?.is_none());
    assert_eq!(radio.pending_us(), pending);
    assert!(queues.retire(&mut radio, &peer).is_err());
    // Unrelated peer still schedules while the old DMA owner remains armed.
    let other_q = next(&mut radio, Ac::BestEffort)?;
    assert_eq!(other_q, other_route.queue());
    let mut other_reserved = Some(check(radio.reserve(&other, &other_sta, other_q, |_| 100))?);
    check(radio.return_queue(other_q, 6002))?;
    let returned = check(radio.cancel_reserved(&mut other_reserved, Cancel::Return, 6003))?
        .ok_or("other original packet")?;
    assert_eq!(returned.retire().0.as_ptr(), other_ptr);
    let terminal = check(radio.complete(published, Completion::Unmeasured, 6004))?;
    assert_eq!(terminal.ethernet(), Some((control.erase(), true)));
    drop(physical_owner);
    assert_eq!(radio.pending_us(), 0);
    check(queues.retire(&mut radio, &peer))?;
    let _keys = check(radio.retire(&mut Some(peer)))?;
    check(radio.close(&other))?;
    check(radio.retire_queue(&other, other_q))?;
    let _keys = check(radio.retire(&mut Some(other)))?;
    Ok(())
}

mod aggregation {
    use super::*;
    use wireless_ieee80211::{
        block_ack::{AddResponse, Encoding, Parameters, Policy as BaPolicy},
        sequence::Sequence,
    };
    use wireless_mac80211::{
        runtime::tx::ba::{BaDomain, Event, Work as BaWork},
        rx_ba::AggregationMode,
        tx_ba::{
            Capabilities, Effect as BaEffect, Owner, StartResult, StopMode, StopReason as BaStop,
            TxDisposition,
        },
        tx_scheduler::StopReason,
    };

    fn caps(owner: Owner) -> Test<Capabilities> {
        Ok(Capabilities {
            owner,
            mode: AggregationMode::He,
            max_subframes: NonZeroU16::new(64).ok_or("window")?,
            strict: true,
            amsdu: true,
            encoding: Encoding::Normal,
        })
    }

    fn opened() -> Test<(TestRadio, TestPeer, mlme::Station, Route)> {
        let mut radio = radio()?;
        let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
        let mut peer = check(radio.register(
            &sta,
            id,
            POLICY,
            KeyOwner::Hardware,
            [wireless_mac80211::runtime::tx::SequenceSource::Device; 16],
        ))?;
        associate(&mut sta, id, link, prep)?;
        stage_key(&mut peer, 0x31)?;
        authorize(&peer, &mut sta, true, 6)?;
        let data =
            check(radio.add_queue(&peer, &sta, 0, Traffic::Data(Tid::new(3).ok_or("tid")?)))?;
        Ok((radio, peer, sta, data))
    }

    #[test]
    fn deferred_addba_keeps_first_data_queued_and_leaves_eapol_runnable() -> Test {
        use runtime::ba::SequenceEvidence;

        let (mut radio, peer, sta, data) = opened()?;
        let control = check(radio.add_queue(
            &peer,
            &sta,
            0,
            Traffic::ControlPort(Some(Tid::NETWORK_CONTROL)),
        ))?;
        let domain = check(radio.register_ba(data, caps(Owner::Host)?))?;
        let BaWork::Native(BaEffect::FenceStart(id)) =
            check(radio.begin_ba(&peer, &sta, data, 0, 10))?
        else {
            return Err("start fence".into());
        };
        let first = SequenceEvidence::Device(Sequence::new(0));
        assert_eq!(
            check(radio.ba_event(domain, Event::StartFenced(id, first), 10))?,
            BaWork::Native(BaEffect::StartDriver(id, Sequence::new(0)))
        );
        assert_eq!(
            check(radio.ba_event(
                domain,
                Event::DriverStarted(id, StartResult::DelayRequest, first),
                10,
            ))?,
            BaWork::Native(BaEffect::None)
        );
        check(enqueue(&mut radio, &peer, &sta, data, packet(0x800)))?;
        check(enqueue(&mut radio, &peer, &sta, control, packet(0x888e)))?;
        assert!(next(&mut radio, Ac::BestEffort).is_err());
        assert_eq!(next(&mut radio, Ac::Voice)?, control.queue());
        check(radio.return_queue(control.queue(), 11000))?;

        // Closing the peer before the first request must never send a
        // DELBA or allow a late readiness notification to open the queue.
        assert_eq!(
            check(radio.ba_event(domain, Event::Stop(BaStop::Destroy), 12))?,
            BaWork::Native(BaEffect::FenceStop(id))
        );
        assert_eq!(
            check(radio.ba_event(domain, Event::StopFenced(id), 13))?,
            BaWork::Native(BaEffect::StopDriver(id, StopMode::Flush))
        );
        assert_eq!(
            check(radio.ba_event(domain, Event::DriverStopped(id, StopMode::Flush), 14))?,
            BaWork::Native(BaEffect::Closed)
        );
        assert!(radio.ba_event(domain, Event::DriverReady(id), 15).is_err());
        assert_eq!(radio.aggregation(data), Ok(TxDisposition::Closed));
        assert_eq!(radio.ba_pending_delba(domain), Ok(None));
        Ok(())
    }

    #[test]
    fn ba_gate_joins_selected_and_staged_owners_and_holds_late_control_queue() -> Test {
        let (mut radio, peer, sta, data) = opened()?;
        let domain = check(radio.register_ba(data, caps(Owner::Host)?))?;
        assert!(radio.register_ba(data, caps(Owner::Host)?).is_err());
        check(enqueue(&mut radio, &peer, &sta, data, packet(0x800)))?;
        let queue = next(&mut radio, Ac::BestEffort)?;
        let (skb, reservation) = check(radio.reserve(&peer, &sta, queue, |_| 100))?.into_parts();
        let publication = check(radio.prepare(&peer, &sta, reservation))?;
        assert_eq!(publication.aggregation(), TxDisposition::Legacy);
        let BaWork::Native(BaEffect::FenceStart(id)) =
            check(radio.begin_ba(&peer, &sta, data, 19, 10))?
        else {
            return Err("start fence".into());
        };
        assert!(radio.prepare(&peer, &sta, reservation).is_err());
        assert_eq!(radio.aggregation(data), Ok(TxDisposition::Held));
        assert!(
            radio
                .arm_batch(&[publication], |p| *p, |_| Ok((&peer, &sta)))
                .is_err()
        );
        assert!(
            radio
                .ba_event(
                    domain,
                    Event::StartFenced(id, runtime::ba::SequenceEvidence::Device(Sequence::new(0))),
                    10
                )
                .is_err()
        );
        check(radio.cancel(reservation, skb, Cancel::Requeue, 10001))?;
        assert!(
            radio
                .ba_event(
                    domain,
                    Event::StartFenced(id, runtime::ba::SequenceEvidence::Device(Sequence::new(0))),
                    10
                )
                .is_err()
        );
        check(radio.return_queue(queue, 10002))?;
        let control = check(radio.add_queue(
            &peer,
            &sta,
            0,
            Traffic::ControlPort(Some(Tid::new(3).ok_or("tid")?)),
        ))?;
        check(enqueue(&mut radio, &peer, &sta, control, packet(0x888e)))?;
        assert_eq!(radio.aggregation(control), Ok(TxDisposition::Held));
        assert!(next(&mut radio, Ac::BestEffort).is_err());
        assert_eq!(
            check(radio.ba_event(
                domain,
                Event::StartFenced(id, runtime::ba::SequenceEvidence::Device(Sequence::new(0))),
                11
            ))?,
            BaWork::Native(BaEffect::StartDriver(id, Sequence::new(0)))
        );
        let BaWork::Native(BaEffect::SendRequest(_, request)) = check(radio.ba_event(
            domain,
            Event::DriverStarted(
                id,
                StartResult::Ready,
                runtime::ba::SequenceEvidence::Device(Sequence::new(0)),
            ),
            12,
        ))?
        else {
            return Err("addba".into());
        };
        let response = AddResponse {
            encoding: Encoding::Normal,
            dialog_token: request.dialog_token(),
            status: 0,
            parameters: Parameters::new(Tid::new(3).ok_or("tid")?, BaPolicy::Immediate, true, 32)
                .ok_or("parameters")?,
            timeout_tu: 7,
            elements: &[],
        };
        let bytes = ba_frame(
            &sta,
            data.source(),
            wireless_ieee80211::block_ack::Action::AddResponse(response),
        )?;
        let frame = ba_admitted(&bytes)?;
        assert!(matches!(
            check(radio.ba_receive(&peer, &sta, data.source(), id, &frame, 13))?,
            BaWork::Native(BaEffect::EnableDriver(_, _))
        ));
        check(radio.stop(control, StopReason::Driver, true, 13000))?;
        assert_eq!(
            check(radio.ba_event(domain, Event::DriverEnabled(id, true), 14))?,
            BaWork::Native(BaEffect::Operational)
        );
        assert!(
            matches!(radio.aggregation(data), Ok(TxDisposition::Aggregate(current, _)) if current == id)
        );
        assert_eq!(radio.aggregation(control), radio.aggregation(data));
        stop_operational(&mut radio, &peer, &sta, (data, control), domain, id)
    }

    fn stop_operational(
        radio: &mut TestRadio,
        peer: &TestPeer,
        sta: &mlme::Station,
        routes: (Route, Route),
        domain: BaDomain,
        id: wireless_mac80211::tx_ba::SessionId,
    ) -> Test {
        let (data, control) = routes;
        let queue = next(radio, Ac::BestEffort)?;
        assert_eq!(queue, data.queue());
        let (skb, reservation) = check(radio.reserve(peer, sta, queue, |_| 100))?.into_parts();
        let publication = check(radio.prepare(peer, sta, reservation))?;
        assert!(
            matches!(publication.aggregation(), TxDisposition::Aggregate(current, _) if current == id)
        );
        check(radio.arm_batch(&[publication], |p| *p, |_| Ok((peer, sta))))?;
        check(radio.return_queue(queue, 14001))?;
        assert_eq!(
            check(radio.ba_event(domain, Event::Stop(BaStop::Local), 15))?,
            BaWork::Native(BaEffect::FenceStop(id))
        );
        assert!(radio.ba_event(domain, Event::StopFenced(id), 15).is_err());
        check(radio.complete(publication, Completion::Measured(100), 15001))?;
        drop(skb);
        assert_eq!(
            check(radio.ba_event(domain, Event::StopFenced(id), 16))?,
            BaWork::Native(BaEffect::StopDriver(id, StopMode::Continue))
        );
        let work = check(radio.ba_event(domain, Event::DriverStopped(id, StopMode::Continue), 17))?;
        assert!(matches!(work, BaWork::SendDelba(current, _) if current == id));
        assert_eq!(check(radio.ba_pending_delba(domain))?, Some(work));
        assert_eq!(radio.aggregation(data), Ok(TxDisposition::Held));
        assert!(radio.begin_ba(peer, sta, data, 19, 18).is_err());
        assert!(
            radio
                .stop(data, StopReason::Aggregation, false, 18000)
                .is_err()
        );
        assert_eq!(
            check(radio.ba_event(domain, Event::DelbaAccepted(id), 18))?,
            BaWork::Native(BaEffect::Resume(None))
        );
        assert_eq!(radio.aggregation(data), Ok(TxDisposition::Legacy));
        assert!(
            radio
                .ba_event(domain, Event::DelbaAccepted(id), 18)
                .is_err()
        );
        assert!(next(radio, Ac::BestEffort).is_err()); // independent driver stop
        check(radio.stop(control, StopReason::Driver, false, 18001))?;
        assert_eq!(next(radio, Ac::BestEffort)?, control.queue());
        check(radio.return_queue(control.queue(), 18002))?;
        Ok(())
    }

    #[test]
    fn paused_shared_peer_requires_terminal_ba_and_key_ownership() -> Test {
        let (mut radio, mut peer, sta, data) = opened()?;
        let domain = check(radio.register_ba(data, caps(Owner::Host)?))?;
        let BaWork::Native(BaEffect::FenceStart(id)) =
            check(radio.begin_ba(&peer, &sta, data, 19, 10))?
        else {
            return Err("start fence".into());
        };
        let pause = check(radio.pause_peer(&peer))?;
        assert!(radio.drained_peer(&peer, &sta, pause).is_err());
        assert_eq!(
            check(radio.ba_event(domain, Event::Stop(BaStop::Local), 11))?,
            BaWork::Native(BaEffect::FenceStop(id)),
        );
        assert_eq!(
            check(radio.ba_event(domain, Event::StopFenced(id), 12))?,
            BaWork::Native(BaEffect::Resume(None)),
        );
        assert!(radio.begin_ba(&peer, &sta, data, 19, 13).is_err());
        assert!(radio.add_queue(&peer, &sta, 0, Traffic::NonQos).is_err());
        let mut proposed = Some([0x42; 16]);
        let Install::Program(operation) =
            check(
                peer.keys_mut()
                    .stage(1, Algorithm::Ccmp128, None, &mut proposed, &mut None),
            )?
        else {
            return Err("key programming".into());
        };
        assert_eq!(
            radio.drained_peer(&peer, &sta, pause).err(),
            Some(Error::Protection)
        );
        check(peer.keys_mut().finish_install(operation, Outcome::Accepted))?;
        // A scope-wide key operation invalidates prior TX epochs, even for
        // another index. The original owner must explicitly refresh it.
        assert_eq!(
            radio.drained_peer(&peer, &sta, pause).err(),
            Some(Error::Protection)
        );
        check(peer.select_key(Some(0)))?;
        assert_eq!(
            check(radio.drained_peer(&peer, &sta, pause))?.lifetime(),
            peer.lifetime()
        );
        assert!(enqueue(&mut radio, &peer, &sta, data, packet(0x800)).is_err());
        check(radio.resume_peer(&peer, pause, 14000))?;
        check(enqueue(&mut radio, &peer, &sta, data, packet(0x800)))?;
        assert!(radio.drained_peer(&peer, &sta, pause).is_err());
        Ok(())
    }

    #[test]
    fn drain_witness_requires_original_connected_mlme() -> Test {
        let (mut radio, peer, mut sta, _) = opened()?;
        let pause = check(radio.pause_peer(&peer))?;
        let (foreign, _, _, _) = station(2, Security::Controlled)?;
        assert_eq!(
            radio.drained_peer(&peer, &foreign, pause).err(),
            Some(Error::Stale)
        );
        let proof = check(radio.drained_peer(&peer, &sta, pause))?;
        let request = sta.request(peer.connection()).ok_or("connection")?;
        assert!(
            !proof.matches_mld(wireless_mac80211::link_reconfiguration::Mld {
                device: nz(71)?,
                interface: sta.interface(),
                peer: peer.lifetime(),
                local: request.target.local(),
                remote: request.target.peer(),
            })
        );
        // The MLME retains its current connection during teardown, but
        // it must no longer authorize a new physical policy transaction.
        check(sta.down(15))?;
        assert_eq!(sta.current(), Some(peer.connection()));
        assert_eq!(
            radio.drained_peer(&peer, &sta, pause).err(),
            Some(Error::Stale)
        );
        Ok(())
    }

    #[test]
    fn firmware_ba_survives_queue_retirement_and_fences_peer_destruction() -> Test {
        let (mut radio, peer, sta, data) = opened()?;
        let control = check(radio.add_queue(
            &peer,
            &sta,
            0,
            Traffic::ControlPort(Some(Tid::new(3).ok_or("tid")?)),
        ))?;
        let domain = check(radio.register_ba(data, caps(Owner::Firmware)?))?;
        assert_eq!(radio.aggregation(control), Ok(TxDisposition::Firmware));
        assert!(radio.begin_ba(&peer, &sta, data, 19, 10).is_err());
        check(enqueue(&mut radio, &peer, &sta, control, packet(0x888e)))?;
        let queue = next(&mut radio, Ac::BestEffort)?;
        let (skb, reservation) = check(radio.reserve(&peer, &sta, queue, |_| 100))?.into_parts();
        let publication = check(radio.prepare(&peer, &sta, reservation))?;
        assert_eq!(publication.aggregation(), TxDisposition::Firmware);
        check(radio.arm_batch(&[publication], |p| *p, |_| Ok((&peer, &sta))))?;
        check(radio.return_queue(queue, 10001))?;
        check(radio.close(&peer))?;
        check(radio.retire_queue(&peer, data.queue()))?;
        assert_eq!(
            check(radio.ba_domains(&peer))?.collect::<Vec<_>>(),
            [domain]
        );
        let BaWork::Native(BaEffect::FenceStop(id)) =
            check(radio.ba_event(domain, Event::Stop(BaStop::Destroy), 11))?
        else {
            return Err("destroy fence".into());
        };
        assert!(radio.ba_event(domain, Event::StopFenced(id), 11).is_err());
        check(radio.complete(publication, Completion::Unmeasured, 11001))?;
        drop(skb);
        assert_eq!(
            check(radio.ba_event(domain, Event::StopFenced(id), 12))?,
            BaWork::Native(BaEffect::Closed)
        );
        check(radio.retire_queue(&peer, control.queue()))?;
        let mut owner = Some(peer);
        let _keys = check(radio.retire(&mut owner))?;
        assert!(owner.is_none());
        Ok(())
    }
}

#[test]
fn rx_policy_revalidates_exact_mlme_port_and_negotiated_protocol() -> Test {
    use wireless_mac80211::rx_data::{Cleartext, Error as RxError};
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let mut peer = check(radio.register(
        &sta,
        id,
        PortPolicy {
            ethertype: 0x88b5,
            ..POLICY
        },
        KeyOwner::Hardware,
        [wireless_mac80211::runtime::tx::SequenceSource::Device; 16],
    ))?;
    let source = RxLink {
        connection: id,
        id: 0,
        lifetime: link.lifetime,
    };
    assert_eq!(peer.receive_policy(&sta, source), Err(Error::Admission));
    associate(&mut sta, id, link, prep)?;
    let (port, cleartext) = check(peer.receive_policy(&sta, source))?;
    assert_eq!(port.check(0x88b5), Ok(()));
    assert_eq!(port.check(0x888e), Err(RxError::ClosedPort));
    assert_eq!(cleartext, Cleartext::ControlPortOnly);
    stage_key(&mut peer, 0x31)?;
    authorize(&peer, &mut sta, true, 6)?;
    let (port, cleartext) = check(peer.receive_policy(&sta, source))?;
    assert_eq!(check(cleartext.admit(true, port))?.check(0x800), Ok(()));
    assert_eq!(
        check(cleartext.admit(false, port))?.check(0x800),
        Err(RxError::ClosedPort)
    );
    assert_eq!(check(cleartext.admit(false, port))?.check(0x88b5), Ok(()));
    authorize(&peer, &mut sta, false, 8)?;
    assert!(!check(peer.receive_policy(&sta, source))?.0.authorized);
    assert_eq!(
        peer.receive_policy(
            &sta,
            RxLink {
                lifetime: nz(999)?,
                ..source
            }
        ),
        Err(Error::Stale)
    );
    Ok(())
}

#[path = "runtime/mlo_ba.rs"]
mod mlo_ba;

mod mixed_role {
    use super::*;
    use wireless_mac80211::{
        ap::{
            AccessCategories, Aid, BeaconOwner, GroupOwner,
            buffer::{Limits as PsLimits, OwnerSlot as PsOwner, PacketSlot as PsPacket, Pool},
            lifecycle::{AccessPoint, Configuration, LinkId, Outcome as ApOutcome, Role},
            power_save::{MaxService, PowerSaveOwner, Station, StationPolicy},
        },
        runtime::tx::{
            GroupSource, SequenceSource, Source,
            ap::{Link as ApLink, Spec},
            group,
        },
        rx_security::{Keys, Scope},
    };
    type Ap = AccessPoint<
        u32,
        u32,
        [Option<NonZeroU64>; 2],
        Vec<Option<wireless_mac80211::ap::lifecycle::ApLink<u32, u32>>>,
    >;
    type Ps = Pool<Skb, [PsOwner; 2], Vec<PsPacket<Skb>>>;
    type LiveLink<'a> = ApLink<
        'a,
        Keys<[u8; 16]>,
        u32,
        u32,
        [Option<NonZeroU64>; 2],
        Vec<Option<wireless_mac80211::ap::lifecycle::ApLink<u32, u32>>>,
    >;
    struct Fixture {
        ap: Ap,
        peer: runtime::ap::Peer<Keys<[u8; 16]>>,
        ps: Station,
        port: wireless_mac80211::ap::port::Port,
        identity: wireless_mac80211::ap::lifecycle::LinkIdentity,
        _pool: Ps,
    }

    impl Fixture {
        fn new(radio: &mut TestRadio, policy: PortPolicy) -> Test<Self> {
            let mut ap = check(AccessPoint::new(
                nz(17)?,
                Role::Ap,
                [None; 2],
                vec![None, None],
            ))?;
            let aid = check(ap.add_link(LinkId::LEGACY))?;
            let link = check(ap.link_mut(aid))?;
            let start = check(link.start(Configuration {
                channel: 36,
                template: 1,
                dtim_period: core::num::NonZeroU8::MIN,
                beacon_owner: BeaconOwner::Host,
                group_owner: GroupOwner::Firmware,
            }))?;
            check(link.publish(start))?;
            check(link.complete(start, ApOutcome::Applied))?;
            let association = check(ap.associate(check(Aid::new(1))?))?;
            let mut pool = check(Pool::<Skb, _, _>::new(
                nz(19)?,
                PsLimits {
                    normal: 16,
                    filtered: 8,
                },
                [PsOwner::default(), PsOwner::default()],
                (0..24).map(|_| PsPacket::default()).collect::<Vec<_>>(),
            ))?;
            let ps = check(Station::new(
                &mut pool,
                association,
                StationPolicy {
                    sleep: PowerSaveOwner::Firmware,
                    service: PowerSaveOwner::Firmware,
                    tim: PowerSaveOwner::Firmware,
                },
                check(AccessCategories::new(15))?,
                MaxService::Two,
            ))?;
            let lifetime = nz(999)?;
            let ap_peer = check(radio.register_ap(
                &ap,
                Spec {
                    association,
                    lifetime,
                    address: [2, 0, 0, 0, 0, 2],
                    policy,
                    sequences: [SequenceSource::Device; 16],
                },
                Keys::<[u8; 16]>::new(Scope::Pairwise { peer: lifetime }, false),
            ))?;
            let mut port = check(wireless_mac80211::ap::port::Port::new(
                association,
                lifetime,
                policy,
            ))?;
            check(port.authorize(association, true, ap_peer.keys(), ap_peer.selected_key()))?;
            Ok(Self {
                ap,
                peer: ap_peer,
                ps,
                port,
                identity: aid,
                _pool: pool,
            })
        }

        const fn link(&self) -> LiveLink<'_> {
            ApLink {
                ap: &self.ap,
                peer: &self.peer,
                power_save: &self.ps,
                port: &self.port,
                identity: self.identity,
            }
        }
    }

    fn finish_shared<L: Copy + Into<Source>>(
        radio: &mut TestRadio,
        q: QueueId,
        route: Route<Source>,
        publication: runtime::Publication<L>,
        i: u64,
    ) -> Test {
        check(radio.return_queue(q, 6001 + i))?;
        let terminal =
            check(radio.complete(publication.erase(), Completion::Unmeasured, 6100 + i))?;
        assert_eq!(terminal.ethernet(), Some((route, true)));
        assert!(terminal.status().is_none());
        assert!(
            radio
                .complete(publication, Completion::Unmeasured, 6100 + i)
                .is_err()
        );
        assert_eq!(radio.pending_us(), 0);
        Ok(())
    }

    fn enqueue_group_fixture(
        radio: &mut TestRadio,
        link: &group::Link<'_, Keys<[u8; 16]>, u32, u32>,
    ) -> Test<*const u8> {
        let mut packet = packet(0x800);
        packet[..6].fill(0xff);
        let ptr = packet.as_ptr();
        check(radio.enqueue_group(
            link,
            packet,
            |p| Ethernet::from_wire(Span::linear(p)).ok().map(|f| f.header),
            6000,
        ))?;
        Ok(ptr)
    }

    fn open_station(
        radio: &mut TestRadio,
        policy: PortPolicy,
    ) -> Test<(mlme::Station, TestPeer, Route)> {
        let (mut sta, id, sta_link, prep) = station(1, Security::Open)?;
        let peer = check(radio.register(
            &sta,
            id,
            policy,
            KeyOwner::Hardware,
            [SequenceSource::Device; 16],
        ))?;
        let Work::SetPort(ticket, true) = associate(&mut sta, id, sta_link, prep)?.work else {
            return Err("port".into());
        };
        check(sta.port_result(ticket, true, 6))?;
        let route = check(radio.add_queue(&peer, &sta, 0, Traffic::NonQos))?;
        Ok((sta, peer, route))
    }

    #[test]
    fn station_ap_unicast_and_group_share_original_radio_and_completion_receipts() -> Test {
        let mut radio = radio()?;
        let policy = PortPolicy {
            protected_data: false,
            ..POLICY
        };
        let (sta, peer, sr) = open_station(&mut radio, policy)?;
        let fixture = Fixture::new(&mut radio, policy)?;
        let al = fixture.link();
        let ar = check(radio.add_ap_queue(&al, Traffic::NonQos))?;
        let native = check(fixture.ap.link(fixture.identity))?;
        let source = GroupSource {
            link: fixture.identity,
            peer: nz(1001)?,
            key_link: nz(1002)?,
        };
        let mut group = check(radio.register_group(native, source, policy.ethertype, false))?;
        check(radio.populate_group(&mut group))?;
        let gr = group.route().ok_or("group route")?;
        let keys = Keys::<[u8; 16]>::new(
            Scope::Group {
                peer: source.peer,
                link: source.key_link,
            },
            false,
        );
        let gl = group::Link {
            group: &group,
            ap: native,
            keys: &keys,
            selected: None,
        };
        let gp_ptr = enqueue_group_fixture(&mut radio, &gl)?;
        let sp = packet(0x800);
        let ap_packet = packet(0x800);
        let sp_ptr = sp.as_ptr();
        let ap_ptr = ap_packet.as_ptr();
        check(enqueue(&mut radio, &peer, &sta, sr, sp))?;
        check(radio.enqueue_ap(
            &al,
            ar,
            ap_packet,
            |p| Ethernet::from_wire(Span::linear(p)).ok().map(|f| f.header),
            [2, 0, 0, 0, 0, 1],
            6000,
        ))?;
        let mut station_seen = false;
        let mut ap_seen = false;
        let mut group_seen = false;
        for i in 0..3 {
            let q = next(&mut radio, Ac::BestEffort)?;
            let route = check(radio.selected_route(q))?;
            match route.source() {
                Source::Station(_) => {
                    assert!(!station_seen);
                    station_seen = true;
                    assert_eq!(route, sr.erase());
                    let (p, r) = check(radio.reserve(&peer, &sta, q, |_| 100))?.into_parts();
                    assert_eq!(p.as_ptr(), sp_ptr);
                    assert!(r.erase().ap().is_err());
                    let publication =
                        check(radio.prepare(&peer, &sta, check(r.erase().station())?))?;
                    check(radio.arm_batch(&[publication], |p| *p, |_| Ok((&peer, &sta))))?;
                    finish_shared(&mut radio, q, route, publication, i)?;
                }
                Source::Ap(_) => {
                    assert!(!ap_seen);
                    ap_seen = true;
                    assert_eq!(route, ar.erase());
                    let (p, r) = check(radio.reserve_ap(&al, q, |_| 100))?.into_parts();
                    assert_eq!(p.as_ptr(), ap_ptr);
                    assert!(r.erase().station().is_err());
                    let publication = check(radio.prepare_ap(&al, check(r.erase().ap())?))?;
                    check(radio.arm_ap_batch(&[publication], |p| p, |_| Ok(fixture.link())))?;
                    finish_shared(&mut radio, q, route, publication, i)?;
                }
                Source::Group(_) => {
                    assert!(!group_seen);
                    group_seen = true;
                    assert_eq!(route, gr.erase());
                    let (p, r) = check(radio.reserve_group(&gl, q, |_| 100))?.into_parts();
                    assert_eq!(p.as_ptr(), gp_ptr);
                    assert!(r.erase().station().is_err());
                    assert!(r.erase().ap().is_err());
                    let publication = check(radio.prepare_group(&gl, check(r.erase().group())?))?;
                    check(radio.arm_group(&gl, &publication))?;
                    finish_shared(&mut radio, q, route, publication, i)?;
                }
            }
        }
        assert!(station_seen && ap_seen && group_seen);
        check(radio.close_group(&mut group))?;
        check(radio.retire_group(&mut group))?;
        Ok(())
    }
}

type KeyTableIdentity = (
    wireless_mac80211::rx_security::Scope,
    *const wireless_mac80211::rx_security::Keys<[u8; 16]>,
);

fn check_original_key_tables(
    tables: &wireless_mac80211::rx_security::KeyTables<'_, [u8; 16]>,
    pair: KeyTableIdentity,
    group: KeyTableIdentity,
    lifetime: NonZeroU64,
) -> Test {
    assert_eq!(core::ptr::from_ref(check(tables.get(pair.0))?), pair.1);
    assert_eq!(core::ptr::from_ref(check(tables.get(group.0))?), group.1);
    assert!(
        tables
            .get(wireless_mac80211::rx_security::Scope::Group {
                peer: lifetime,
                link: nz(999)?
            })
            .is_err()
    );
    Ok(())
}

#[test]
fn station_boxed_pairwise_and_receive_group_keys_remain_distinct_through_terminal() -> Test {
    use wireless_mac80211::{
        runtime::tx::key::KeyStorage,
        rx_security::{KeyTables, Keys, Scope},
    };
    let mut radio = radio()?;
    let (mut sta, id, link, prep) = station(1, Security::Controlled)?;
    let lifetime = sta.request(id).ok_or("request")?.peer_lifetime;
    let pair_scope = Scope::Pairwise { peer: lifetime };
    let group_scope = Scope::Group {
        peer: lifetime,
        link: link.lifetime,
    };
    let pairwise = Box::new(Keys::new(pair_scope, false));
    let pair_pointer = core::ptr::from_ref(pairwise.as_ref());
    let mut group = Box::new(Keys::new(group_scope, true));
    let group_pointer = core::ptr::from_ref(group.as_ref());
    let mut peer = check(radio.register_authority(
        &sta,
        id,
        POLICY,
        KeyStorage::new(pairwise),
        [runtime::SequenceSource::Device; 16],
    ))?;
    associate(&mut sta, id, link, prep)?;
    let data = check(radio.add_queue(&peer, &sta, 0, Traffic::NonQos))?;

    let mut material = Some([0x17u8; 16]);
    let Install::Program(gtk) =
        check(group.stage(1, Algorithm::Ccmp128, None, &mut material, &mut None))?
    else {
        return Err("GTK install".into());
    };
    check(group.finish_install(gtk, Outcome::Accepted))?;
    assert!(group.receive_only());
    assert_eq!(peer.select_key(Some(1)), Err(Error::Protection));
    assert_eq!(peer.port(&mut sta, true, 6000), Err(Error::Protection));

    let mut material = Some([0x42u8; 16]);
    let Install::Program(ptk) =
        check(
            peer.keys_mut()
                .stage(1, Algorithm::Ccmp128, None, &mut material, &mut None),
        )?
    else {
        return Err("PTK install".into());
    };
    check(peer.keys_mut().finish_install(ptk, Outcome::Accepted))?;
    let pair_epoch = peer.keys().epoch(1).ok_or("PTK epoch")?;
    let group_epoch = group.epoch(1).ok_or("GTK epoch")?;
    assert_ne!(pair_epoch, group_epoch);
    let tables = KeyTables {
        pairwise: Some(&mut **peer.keys_mut()),
        group: Some(&mut *group),
    };
    check_original_key_tables(
        &tables,
        (pair_scope, pair_pointer),
        (group_scope, group_pointer),
        lifetime,
    )?;

    check(peer.select_key(Some(1)))?;
    let Work::SetPort(ticket, true) = check(peer.port(&mut sta, true, 6001))?.work else {
        return Err("port request".into());
    };
    check(sta.port_result(ticket, true, 6002))?;
    let packet = packet(0x0800);
    let address = packet.as_ptr();
    check(radio.enqueue(
        &peer,
        &sta,
        data,
        packet,
        |skb| {
            Ethernet::from_wire(Span::linear(skb.as_ref()))
                .ok()
                .map(|f| f.header)
        },
        6003,
    ))?;
    let q = next(&mut radio, Ac::BestEffort)?;
    let (original, reservation) = check(radio.reserve(&peer, &sta, q, |_| 64))?.into_parts();
    assert_eq!(original.as_ptr(), address);
    let publication = check(radio.prepare(&peer, &sta, reservation))?;
    assert_eq!(publication.protection(), Protection::Hardware(pair_epoch));
    check(radio.arm_batch(&[publication], |p| *p, |_| Ok((&peer, &sta))))?;
    check(radio.return_queue(q, 6004))?;
    check(radio.close(&peer))?;
    assert!(radio.retire_queue(&peer, q).is_err());
    let terminal = check(radio.complete(publication, Completion::Unmeasured, 6005))?;
    assert_eq!(terminal.ethernet(), Some((data.erase(), true)));
    check(radio.retire_queue(&peer, q))?;
    let pairwise = check(radio.retire(&mut Some(peer)))?.into_storage();
    assert_eq!(core::ptr::from_ref(pairwise.as_ref()), pair_pointer);
    assert_eq!(pairwise.epoch(1), Some(pair_epoch));
    assert_eq!(core::ptr::from_ref(group.as_ref()), group_pointer);
    assert_eq!(group.epoch(1), Some(group_epoch));
    assert_eq!(radio.pending_us(), 0);
    Ok(())
}
