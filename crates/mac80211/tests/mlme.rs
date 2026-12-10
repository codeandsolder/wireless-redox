// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ieee80211::{
    channel::{Band, Channel},
    frame::Frame,
    management::Header,
};
use wireless_mac80211::{
    mlme::{
        policy::{self, Algorithm},
        topology::{self, Address, Association, LINK_COUNT, Link, Scratch, Target},
        wire::{self, AssocRequest, AssocResponse, Auth, DisconnectKind},
        *,
    },
    pmf::Admitted,
};

type Test = Result<(), String>;
fn check<T, E: core::fmt::Debug>(request_or_retirement: Result<T, E>) -> Result<T, String> {
    request_or_retirement.map_err(|effect| format!("{effect:?}"))
}
fn some<T>(request_or_retirement: Option<T>) -> Result<T, String> {
    request_or_retirement.ok_or_else(|| "missing value".into())
}
fn address(last: u8) -> Result<Address, String> {
    some(Address::new([2, 0, 0, 0, 0, last]))
}
fn nz(n: u64) -> Result<NonZeroU64, String> {
    some(NonZeroU64::new(n))
}
fn link(n: u8, peer: u8) -> Result<Link, String> {
    Ok(Link {
        lifetime: nz(u64::from(n))?,
        local: address(n)?,
        peer: address(peer)?,
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
    })
}
fn request(
    n: u8,
    peer: u8,
    auth: AuthOwner,
    kind: RequestKind,
    security: Security,
) -> Result<Request, String> {
    Ok(Request {
        target: check(Target::single(link(n, peer)?))?,
        peer_lifetime: nz(u64::from(n) + 100)?,
        ssid: some(Ssid::new(b"network\0"))?,
        authentication: auth,
        kind,
        security,
    })
}
fn station(ack: bool, firmware: bool) -> Result<Station, String> {
    let ms = some(NonZeroU32::new(1000))?;
    let mut sta = Station::new(
        nz(1)?,
        Timing {
            reports_ack: ack,
            firmware_sme: firmware,
            driver_ms: ms,
            external_ms: ms,
            firmware_ms: ms,
        },
    );
    check(sta.up())?;
    Ok(sta)
}
const fn source(id: ConnectionId, link_owner: Link, index: u8) -> RxLink {
    RxLink {
        connection: id,
        lifetime: link_owner.lifetime,
        id: index,
    }
}
fn receive(
    sta: &mut Station,
    rx: RxLink,
    local: Address,
    peer: Address,
    subtype: u8,
    body: &[u8],
    now: u64,
) -> Result<Effect, String> {
    let mut bytes = vec![0; 24 + body.len()];
    bytes[0] = subtype << 4;
    bytes[4..10].copy_from_slice(&local.bytes());
    bytes[10..16].copy_from_slice(&peer.bytes());
    bytes[16..22].copy_from_slice(&peer.bytes());
    bytes[24..].copy_from_slice(body);
    let frame = check(Frame::parse(&bytes))?;
    let admitted = Admitted {
        header: check(Header::parse(frame))?,
        wire_header: &bytes[..24],
        body: &bytes[24..],
        proof: None,
    };
    check(sta.receive(
        rx,
        &admitted,
        &mut Scratch {
            multi_link: &mut [0; 2048],
            profile: &mut [0; 1024],
        },
        now,
    ))
}
fn ticket(effect: Effect, expected: fn(Ticket) -> Work) -> Result<Ticket, String> {
    let t = match effect.work {
        Work::Prepare(t)
        | Work::SendAuthentication(t)
        | Work::MarkAuthenticated(t)
        | Work::PrepareAssociation(t)
        | Work::FirmwareConnect(t)
        | Work::Recover(t) => t,
        other => return Err(format!("wrong work: {other:?}")),
    };
    assert_eq!(effect.work, expected(t));
    Ok(t)
}
fn drain(effect: Effect, cause: Cause) -> Result<(Ticket, Retirement), String> {
    if let Work::Drain(t, request_or_retirement) = effect.work {
        assert_eq!(request_or_retirement.cause, cause);
        Ok((t, request_or_retirement))
    } else {
        Err(format!("expected drain: {effect:?}"))
    }
}
fn assoc_ticket(effect: Effect, previous: Option<Address>) -> Result<Ticket, String> {
    if let Work::SendAssociation(t, port_ticket) = effect.work {
        assert_eq!(port_ticket, previous);
        Ok(t)
    } else {
        Err(format!("expected association: {effect:?}"))
    }
}
fn install(effect: Effect) -> Result<(Ticket, Association), String> {
    if let Work::InstallAssociation(t, first) = effect.work {
        Ok((t, first))
    } else {
        Err(format!("expected install: {effect:?}"))
    }
}
fn port(effect: Effect, open: bool) -> Result<Ticket, String> {
    if let Work::SetPort(t, o) = effect.work {
        assert_eq!(o, open);
        Ok(t)
    } else {
        Err(format!("expected port: {effect:?}"))
    }
}
const AUTH_OK: &[u8] = &[0, 0, 2, 0, 0, 0];
const ASSOC_OK: &[u8] = &[1, 0, 0, 0, 7, 0xc0];

fn connect(sta: &mut Station, request: Request) -> Result<(ConnectionId, Link, Ticket), String> {
    let link_owner = some(request.target.link(0))?;
    let (id, effect) = check(sta.start(request, 0))?;
    let prep = ticket(effect, Work::Prepare)?;
    assert_eq!(sta.driver_work(prep), Ok(Work::Prepare(prep)));
    let auth = ticket(
        check(sta.prepared(prep, true, 1))?,
        Work::SendAuthentication,
    )?;
    assert_eq!(sta.driver_work(auth), Err(Error::Stale));
    assert_eq!(sta.driver_work(prep), Err(Error::Stale));
    let mark = ticket(
        receive(
            sta,
            source(id, link_owner, 0),
            link_owner.local,
            link_owner.peer,
            11,
            AUTH_OK,
            2,
        )?,
        Work::MarkAuthenticated,
    )?;
    assert!(sta.tx_status(auth, true, 3).is_err());
    assert_eq!(sta.driver_work(mark), Ok(Work::MarkAuthenticated(mark)));
    let assoc = assoc_ticket(check(sta.authenticated(mark, true, 3))?, None)?;
    assert_eq!(sta.driver_work(mark), Err(Error::Stale));
    let (t, first) = install(receive(
        sta,
        source(id, link_owner, 0),
        link_owner.local,
        link_owner.peer,
        1,
        ASSOC_OK,
        4,
    )?)?;
    assert_eq!(sta.driver_work(t), Ok(Work::InstallAssociation(t, first)));
    assert_eq!(first.links, 1);
    assert_eq!(first.aid.map(core::num::NonZeroU16::get), Some(7));
    assert!(sta.tx_status(assoc, true, 5).is_err());
    Ok((id, link_owner, t))
}

#[test]
fn open_connection_needs_install_and_port_ack() -> Test {
    let mut sta = station(true, false)?;
    assert!(!sta.connected());
    let (id, link_owner, install) = connect(
        &mut sta,
        request(1, 2, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
    )?;
    let rx = source(id, link_owner, 0);
    assert!(!sta.connected());
    assert_eq!(sta.admission(rx), Admission::Closed);
    let effect = check(sta.installed(install, true, 6))?;
    assert!(
        matches!(effect.notice,Some(Notice::Associated(install_ticket,_)) if install_ticket==id)
    );
    assert!(sta.connected());
    let port_ticket = port(effect, true)?;
    assert_eq!(sta.admission(rx), Admission::ControlPort);
    assert!(sta.installed(install, true, 7).is_err());
    assert_eq!(
        check(sta.port_result(port_ticket, true, 8))?.notice,
        Some(Notice::Port(id, true))
    );
    assert_eq!(sta.admission(rx), Admission::Data);
    assert_eq!(
        sta.admission(RxLink {
            lifetime: nz(99)?,
            ..rx
        }),
        Admission::Closed
    );
    let (drain_or_deadline, request_or_retirement) = drain(
        check(sta.disconnect(id, DisconnectKind::Disassociation, 8, false, 9))?,
        Cause::Local(DisconnectKind::Disassociation, 8),
    )?;
    assert!(request_or_retirement.connected && !request_or_retirement.transmit);
    assert!(!sta.connected());
    assert_eq!(sta.current(), Some(id));
    assert_eq!(sta.admission(rx), Admission::Closed);
    assert!(sta.port_result(port_ticket, true, 10).is_err());
    assert_eq!(
        check(sta.drained(drain_or_deadline, 11))?.notice,
        Some(Notice::Disconnected(id, request_or_retirement))
    );
    assert_eq!(sta.current(), None);
    assert!(!sta.connected());
    Ok(())
}

#[test]
fn retry_ack_timeout_wrap_and_drain_recovery() -> Test {
    let mut sta = station(true, false)?;
    let (id, effect) = check(sta.start(
        request(1, 2, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
        u64::MAX - 10,
    ))?;
    let prep = ticket(effect, Work::Prepare)?;
    let first = ticket(
        check(sta.prepared(prep, true, u64::MAX - 5))?,
        Work::SendAuthentication,
    )?;
    assert_eq!(sta.deadline(), Some((first, 494)));
    assert_eq!(
        check(sta.tx_status(first, true, u64::MAX - 1))?,
        Effect::NONE
    );
    assert_eq!(sta.deadline(), Some((first, 98)));
    assert_eq!(check(sta.expire(first, 97))?, Effect::NONE);
    let second = ticket(check(sta.expire(first, 98))?, Work::SendAuthentication)?;
    assert_ne!(first, second);
    assert_eq!(check(sta.expire(first, 1000))?, Effect::NONE);
    assert_eq!(sta.tx_status(first, false, 99), Err(Error::Stale));
    let third = ticket(
        check(sta.tx_status(second, false, 99))?,
        Work::SendAuthentication,
    )?;
    let (drain_or_deadline, request_or_retirement) =
        drain(check(sta.tx_status(third, false, 100))?, Cause::Timeout)?;
    assert!(!request_or_retirement.connected);
    assert_eq!(sta.current(), Some(id));
    assert_eq!(check(sta.expire(drain_or_deadline, 1099))?, Effect::NONE);
    assert_eq!(
        ticket(check(sta.expire(drain_or_deadline, 1100))?, Work::Recover)?,
        drain_or_deadline
    );
    assert_eq!(check(sta.expire(drain_or_deadline, 9999))?, Effect::NONE);
    assert!(
        sta.start(
            request(3, 4, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
            9999
        )
        .is_err()
    );
    check(sta.down(9999))?;
    assert_eq!(sta.up(), Err(Error::Busy));
    check(sta.drained(drain_or_deadline, 10000))?;
    check(sta.up())?;
    let (new, _) = check(sta.start(
        request(3, 4, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
        10001,
    ))?;
    assert_ne!(new, id);
    assert_eq!(sta.drained(drain_or_deadline, 10002), Err(Error::Stale));
    Ok(())
}

#[test]
fn standalone_auth_and_association_comeback() -> Test {
    let mut sta = station(true, false)?;
    let request_or_retirement = request(
        1,
        2,
        AuthOwner::Open,
        RequestKind::Authenticate,
        Security::Open,
    )?;
    let link_owner = some(request_or_retirement.target.link(0))?;
    let target = request_or_retirement.target;
    let (id, effect) = check(sta.start(request_or_retirement, 0))?;
    let first = ticket(
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 1))?,
        Work::SendAuthentication,
    )?;
    let rx = source(id, link_owner, 0);
    assert_eq!(
        receive(
            &mut sta,
            rx,
            link_owner.local,
            link_owner.peer,
            11,
            &[0, 0, 1, 0, 0, 0],
            2
        )?,
        Effect::NONE
    );
    assert!(receive(&mut sta, rx, link_owner.local, address(3)?, 11, AUTH_OK, 2).is_err());
    assert!(
        receive(
            &mut sta,
            rx,
            link_owner.local,
            link_owner.peer,
            11,
            &[0, 0],
            2
        )
        .is_err()
    );
    assert_eq!(sta.deadline(), Some((first, 501)));
    let mark = ticket(
        receive(
            &mut sta,
            rx,
            link_owner.local,
            link_owner.peer,
            11,
            AUTH_OK,
            2,
        )?,
        Work::MarkAuthenticated,
    )?;
    assert_eq!(
        check(sta.authenticated(mark, true, 3))?.notice,
        Some(Notice::Authenticated(id))
    );
    assert_eq!(
        sta.deadline()
            .map(|(_, drain_or_deadline)| drain_or_deadline),
        Some(5003)
    );
    let wrong = check(Target::single(link(4, 2)?))?;
    assert_eq!(
        sta.associate(id, &wrong, Security::Controlled, None, 4),
        Err(Error::Request)
    );
    let prep = ticket(
        check(sta.associate(id, &target, Security::Controlled, None, 4))?,
        Work::PrepareAssociation,
    )?;
    let first = assoc_ticket(check(sta.association_prepared(prep, true, 5))?, None)?;
    let body = [1, 0, 30, 0, 0, 0, 56, 5, 3, 255, 255, 255, 255];
    let effect = receive(&mut sta, rx, link_owner.local, link_owner.peer, 1, &body, 6)?;
    assert_eq!(effect.notice, Some(Notice::Comeback(id, u32::MAX)));
    let drain_or_deadline = 4_398_046_517;
    assert_eq!(sta.deadline(), Some((first, drain_or_deadline)));
    assert!(sta.tx_status(first, false, 7).is_err());
    assert_eq!(
        check(sta.expire(first, drain_or_deadline - 1))?,
        Effect::NONE
    );
    let second = assoc_ticket(check(sta.expire(first, drain_or_deadline))?, None)?;
    assert_ne!(first, second);
    let (install, _) = install(receive(
        &mut sta,
        rx,
        link_owner.local,
        link_owner.peer,
        1,
        ASSOC_OK,
        drain_or_deadline + 1,
    )?)?;
    assert_eq!(
        check(sta.installed(install, true, drain_or_deadline + 2))?.work,
        Work::None
    );
    exercise_port_revocation(&mut sta, rx, link_owner, drain_or_deadline)
}

fn exercise_port_revocation(
    sta: &mut Station,
    rx: RxLink,
    link_owner: Link,
    drain_or_deadline: u64,
) -> Test {
    let id = rx.connection;
    let port_ticket = port(check(sta.port(id, true, drain_or_deadline + 3))?, true)?;
    assert_eq!(
        check(sta.pending_port_admission(port_ticket))?,
        Admission::Data
    );
    assert_eq!(
        check(sta.port(id, false, drain_or_deadline + 4))?,
        Effect::NONE
    );
    assert_eq!(sta.admission(rx), Admission::ControlPort);
    assert_eq!(
        check(sta.pending_port_admission(port_ticket))?,
        Admission::ControlPort
    );
    let close = port(
        check(sta.port_result(port_ticket, true, drain_or_deadline + 5))?,
        false,
    )?;
    assert_eq!(
        check(sta.pending_port_admission(close))?,
        Admission::ControlPort
    );
    assert!(sta.pending_port_admission(port_ticket).is_err());
    assert_eq!(sta.admission(rx), Admission::ControlPort);
    assert!(
        sta.port_result(port_ticket, true, drain_or_deadline + 6)
            .is_err()
    );
    assert_eq!(
        check(sta.port_result(close, true, drain_or_deadline + 7))?.notice,
        Some(Notice::Port(id, false))
    );
    let open = port(check(sta.port(id, true, drain_or_deadline + 8))?, true)?;
    check(sta.port_result(open, true, drain_or_deadline + 9))?;
    assert_eq!(sta.admission(rx), Admission::Data);
    let (drain_or_deadline, request_or_retirement) = drain(
        receive(
            sta,
            rx,
            link_owner.local,
            link_owner.peer,
            12,
            &[4, 0],
            drain_or_deadline + 10,
        )?,
        Cause::Peer(DisconnectKind::Deauthentication, 4),
    )?;
    assert!(request_or_retirement.connected && !request_or_retirement.transmit);
    check(sta.drained(drain_or_deadline, 0))?;
    Ok(())
}

#[test]
fn external_authentication_requires_verification() -> Test {
    let mut sta = station(false, false)?;
    let request_or_retirement = request(
        1,
        2,
        AuthOwner::External(Algorithm::SAE),
        RequestKind::Connect,
        Security::Controlled,
    )?;
    let link_owner = some(request_or_retirement.target.link(0))?;
    let (id, effect) = check(sta.start(request_or_retirement, 0))?;
    let Work::ExternalAuthentication(exchange, Algorithm::SAE) =
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 1))?.work
    else {
        return Err("external auth missing".into());
    };
    let auth = Auth {
        algorithm: Algorithm::SAE,
        transaction: 1,
        status: 0,
        data: &[1, 2, 3],
    };
    let Work::SendExternalAuthentication(exchange_ticket, first) =
        check(sta.external_transmit(exchange, auth))?.work
    else {
        return Err("external tx missing".into());
    };
    let Work::SendExternalAuthentication(_, second) =
        check(sta.external_transmit(exchange, auth))?.work
    else {
        return Err("external retry missing".into());
    };
    assert_eq!(exchange_ticket, exchange);
    assert_ne!(first, second);
    assert!(sta.external_result(first, Ok(()), 2).is_err());
    assert_eq!(
        sta.external_transmit(
            exchange,
            Auth {
                algorithm: Algorithm::OPEN,
                ..auth
            }
        ),
        Err(Error::Request)
    );
    assert_eq!(
        receive(
            &mut sta,
            source(id, link_owner, 0),
            link_owner.local,
            link_owner.peer,
            11,
            &[3, 0, 2, 0, 0, 0],
            3
        )?
        .work,
        Work::ExternalFrame(exchange)
    );
    assert_eq!(sta.admission(source(id, link_owner, 0)), Admission::Closed);
    let mark = ticket(
        check(sta.external_result(exchange, Ok(()), 4))?,
        Work::MarkAuthenticated,
    )?;
    assert!(sta.external_result(exchange, Ok(()), 5).is_err());
    assoc_ticket(check(sta.authenticated(mark, true, 6))?, None)?;
    Ok(())
}

const fn firmware_association() -> Association {
    let mut status = [None; LINK_COUNT];
    status[0] = Some(0);
    Association {
        capability: 0,
        aid: None,
        links: 1,
        dormant: 0,
        status,
    }
}

#[test]
fn firmware_capability_roam_and_candidate_cancellation() -> Test {
    let mut unsupported = station(false, false)?;
    let request_or_retirement = request(
        1,
        2,
        AuthOwner::Firmware,
        RequestKind::Connect,
        Security::Open,
    )?;
    assert_eq!(
        unsupported.start(request_or_retirement.clone(), 0),
        Err(Error::Request)
    );
    let mut sta = station(false, true)?;
    let link_owner = some(request_or_retirement.target.link(0))?;
    let (id, effect) = check(sta.start(request_or_retirement, 0))?;
    let fw = ticket(
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 1))?,
        Work::FirmwareConnect,
    )?;
    assert_eq!(
        receive(
            &mut sta,
            source(id, link_owner, 0),
            link_owner.local,
            link_owner.peer,
            11,
            AUTH_OK,
            2
        )?,
        Effect::NONE
    );
    let (install_ticket, _) = install(check(sta.firmware_result(
        fw,
        Ok(firmware_association()),
        3,
    ))?)?;
    let port_ticket = port(check(sta.installed(install_ticket, true, 4))?, true)?;
    check(sta.port_result(port_ticket, true, 5))?;
    let new = request(
        3,
        4,
        AuthOwner::Firmware,
        RequestKind::Connect,
        Security::Open,
    )?;
    let (candidate, effect) =
        check(sta.firmware_roam(id, link_owner.peer, new, firmware_association(), 6))?;
    let (drain_or_deadline, retirement) = drain(effect, Cause::Roam)?;
    assert!(retirement.connected && !retirement.transmit);
    assert_eq!(sta.admission(source(id, link_owner, 0)), Admission::Closed);
    check(sta.remove(7))?;
    let (d2, r2) = drain(check(sta.drained(drain_or_deadline, 8))?, Cause::Removed)?;
    assert_eq!(d2.connection(), candidate);
    assert!(!r2.connected && r2.transmit);
    assert_eq!(sta.current(), Some(candidate));
    assert!(
        sta.firmware_result(fw, Ok(firmware_association()), 9)
            .is_err()
    );
    check(sta.drained(d2, 10))?;
    assert_eq!(sta.current(), None);
    assert_eq!(sta.up(), Err(Error::Down));
    Ok(())
}

#[test]
fn host_roam_waits_for_drain() -> Test {
    let mut sta = station(false, false)?;
    let (id, link_owner, install_ticket) = connect(
        &mut sta,
        request(1, 2, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
    )?;
    let port_ticket = port(check(sta.installed(install_ticket, true, 5))?, true)?;
    check(sta.port_result(port_ticket, true, 6))?;
    let new = request(
        3,
        4,
        AuthOwner::Open,
        RequestKind::Connect,
        Security::Controlled,
    )?;
    let l2 = some(new.target.link(0))?;
    let (next, effect) = check(sta.roam(id, link_owner.peer, new, 7))?;
    let (drain_or_deadline, request_or_retirement) = drain(effect, Cause::Roam)?;
    assert!(!request_or_retirement.transmit);
    assert_eq!(sta.admission(source(next, l2, 0)), Admission::Closed);
    let effect = check(sta.drained(drain_or_deadline, 8))?;
    assert_eq!(
        effect.notice,
        Some(Notice::Disconnected(id, request_or_retirement))
    );
    let first = ticket(
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 9))?,
        Work::SendAuthentication,
    )?;
    let mark_ticket = ticket(
        receive(
            &mut sta,
            source(next, l2, 0),
            l2.local,
            l2.peer,
            11,
            AUTH_OK,
            10,
        )?,
        Work::MarkAuthenticated,
    )?;
    assert!(sta.tx_status(first, true, 11).is_err());
    assoc_ticket(
        check(sta.authenticated(mark_ticket, true, 11))?,
        Some(link_owner.peer),
    )?;
    Ok(())
}

#[test]
fn wire_layout_and_all_aids() -> Test {
    let target = check(Target::single(link(1, 2)?))?;
    let mut out = [0xa5; 80];
    let auth = Auth {
        algorithm: Algorithm::OPEN,
        transaction: 1,
        status: 0,
        data: &[],
    };
    let frame = check(wire::auth_frame(&target, auth, &mut out))?;
    assert_eq!(frame.len(), 30);
    assert_eq!(frame[0], 0xb0);
    assert_eq!(&frame[4..10], &target.peer().bytes());
    assert_eq!(check(Auth::parse(&frame[24..]))?, auth);
    let assoc = AssocRequest {
        capability: 0x1234,
        listen_interval: 5,
        previous_ap: Some(address(7)?.bytes()),
        ies: &[0, 3, 1, 2, 3],
    };
    let frame = check(wire::association_frame(&target, assoc, &mut out))?;
    assert_eq!(frame[0], 0x20);
    assert_eq!(
        &frame[24..],
        &[0x34, 0x12, 5, 0, 2, 0, 0, 0, 0, 7, 0, 3, 1, 2, 3]
    );
    let frame = check(wire::disconnect_frame(
        &target,
        DisconnectKind::Disassociation,
        0x1234,
        &mut out,
    ))?;
    assert_eq!(frame[0], 0xa0);
    assert_eq!(&frame[24..], &[0x34, 0x12]);
    assert!(wire::auth_frame(&target, auth, &mut [0; 29]).is_err());
    for aid in 0..=u16::MAX {
        let [lo, hi] = aid.to_le_bytes();
        let body = [0, 0, 0, 0, lo, hi];
        let first = check(AssocResponse::parse(&body))?
            .aid
            .map(core::num::NonZeroU16::get);
        let value = aid & 0x7ff;
        assert_eq!(
            first,
            if (1..=2007).contains(&value) {
                Some(value)
            } else {
                None
            }
        );
    }
    assert!(AssocResponse::parse(&[0, 0, 0, 0, 1, 0, 56, 4, 3, 0, 0, 0]).is_err());
    assert!(Auth::parse(&[8, 0, 1, 0, 0, 0, 3, 0, 1, 2]).is_err());
    Ok(())
}

fn multi() -> Result<Target, String> {
    let mut links = [None; LINK_COUNT];
    links[0] = Some(link(1, 2)?);
    links[3] = Some(link(3, 4)?);
    check(Target::multi(address(10)?, address(11)?, 0, &links))
}
fn response(mle: &[u8], map: &[u8]) -> Vec<u8> {
    let mut bytes = ASSOC_OK.to_vec();
    bytes.extend_from_slice(mle);
    bytes.extend_from_slice(map);
    bytes
}
fn negotiated(target: &Target, body: &[u8]) -> Result<Association, wire::Error> {
    topology::association(
        AssocResponse::parse(body)?,
        target,
        &mut Scratch {
            multi_link: &mut [0; 2048],
            profile: &mut [0; 1024],
        },
    )
}
#[test]
fn mlo_profiles_t2lm_and_nested_fragments() -> Test {
    let target = multi()?;
    // Basic common info includes link ID and BSS change count.
    let mle = [
        255, 22, 107, 0x30, 0, 9, 2, 0, 0, 0, 0, 11, 0, 1, 0, 8, 0x13, 8, 2, 1, 0, 0, 0, 0,
    ];
    let first = check(negotiated(&target, &response(&mle, &[])))?;
    assert_eq!(first.links, 9);
    assert_eq!(first.status[3], Some(0));
    let mut reject = mle;
    reject[22] = 17;
    let first = check(negotiated(&target, &response(&reject, &[])))?;
    assert_eq!(first.links, 1);
    assert_eq!(first.status[3], Some(17));
    let map = [255, 11, 109, 0x22, 255, 1, 1, 1, 1, 1, 1, 1, 1];
    let first = check(negotiated(&target, &response(&mle, &map)))?;
    assert_eq!(first.dormant, 8);
    let mut bad = map;
    bad[12] = 8;
    assert!(negotiated(&target, &response(&mle, &bad)).is_err());
    assert!(negotiated(&target, ASSOC_OK).is_err());
    let mut bad = mle;
    bad[11] = 99;
    assert!(negotiated(&target, &response(&bad, &[])).is_err());
    assert!(negotiated(&target, &response(&mle, &mle)).is_err());
    // Nested profile with 247 bytes of valid IE data crosses both fragment layers.
    let mut profile = mle[16..].to_vec();
    profile.extend_from_slice(&[221, 245]);
    profile.extend_from_slice(&[0; 245]);
    assert_eq!(profile.len(), 255);
    let mut nested = mle[3..14].to_vec();
    nested.extend_from_slice(&[0, 255]);
    nested.extend_from_slice(&profile);
    nested.extend_from_slice(&[254, 2, 0, 0]);
    let mut wire = vec![255, 255, 107];
    wire.extend_from_slice(&nested[..254]);
    wire.extend_from_slice(&[
        242,
        u8::try_from(nested.len() - 254).map_err(|effect| format!("{effect:?}"))?,
    ]);
    wire.extend_from_slice(&nested[254..]);
    assert_eq!(check(negotiated(&target, &response(&wire, &[])))?.links, 9);
    wire.pop();
    assert!(negotiated(&target, &response(&wire, &[])).is_err());
    let mut out = [0; 64];
    let auth = Auth {
        algorithm: Algorithm::OPEN,
        transaction: 1,
        status: 0,
        data: &[],
    };
    let frame = check(wire::auth_frame(&target, auth, &mut out))?;
    assert_eq!(&frame[30..], &[255, 10, 107, 0, 0, 7, 2, 0, 0, 0, 0, 10]);
    Ok(())
}

#[test]
fn firmware_roam_is_single_notification() -> Test {
    let mut sta = station(false, true)?;
    let req = request(
        1,
        2,
        AuthOwner::Firmware,
        RequestKind::Connect,
        Security::Controlled,
    )?;
    let original = some(req.target.link(0))?;
    let (old, effect) = check(sta.start(req, 0))?;
    let fw = ticket(
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 1))?,
        Work::FirmwareConnect,
    )?;
    let (installation, _) = install(check(sta.firmware_result(
        fw,
        Ok(firmware_association()),
        2,
    ))?)?;
    assert!(
        matches!(check(sta.installed(installation,true,3))?.notice,Some(Notice::Associated(id,_)) if id==old)
    );
    let next = request(
        3,
        4,
        AuthOwner::Firmware,
        RequestKind::Connect,
        Security::Controlled,
    )?;
    let link_owner = some(next.target.link(0))?;
    let (new, effect) =
        check(sta.firmware_roam(old, original.peer, next, firmware_association(), 4))?;
    let (draining, _) = drain(effect, Cause::Roam)?;
    let effect = check(sta.drained(draining, 5))?;
    assert_eq!(effect.notice, None);
    let (installation, association) = install(effect)?;
    assert_eq!(
        check(sta.installed(installation, true, 6))?.notice,
        Some(Notice::Roamed(old, new, association))
    );
    assert_eq!(sta.admission(source(old, original, 0)), Admission::Closed);
    assert_eq!(
        sta.admission(source(new, link_owner, 0)),
        Admission::ControlPort
    );
    assert!(
        sta.firmware_disconnected(old, DisconnectKind::Deauthentication, 4, 7)
            .is_err()
    );
    let (draining, retirement) = drain(
        check(sta.firmware_disconnected(new, DisconnectKind::Deauthentication, 4, 8))?,
        Cause::Peer(DisconnectKind::Deauthentication, 4),
    )?;
    assert!(retirement.connected);
    assert_eq!(
        check(sta.drained(draining, 9))?.notice,
        Some(Notice::Disconnected(new, retirement))
    );
    Ok(())
}

#[test]
fn standalone_mlo_extends_exact_primary_and_gates_dormant_links() -> Test {
    let mut sta = station(false, false)?;
    let target = multi()?;
    let primary = some(target.link(0))?;
    let secondary = some(target.link(3))?;
    let mut primary_only = [None; LINK_COUNT];
    primary_only[0] = Some(primary);
    let auth_target = check(Target::multi(
        target.local(),
        target.peer(),
        0,
        &primary_only,
    ))?;
    let mut req = request(
        1,
        2,
        AuthOwner::Open,
        RequestKind::Authenticate,
        Security::Controlled,
    )?;
    req.target = auth_target;
    let (id, effect) = check(sta.start(req, 0))?;
    ticket(
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 1))?,
        Work::SendAuthentication,
    )?;
    let mark = ticket(
        receive(
            &mut sta,
            source(id, primary, 0),
            target.local(),
            target.peer(),
            11,
            AUTH_OK,
            2,
        )?,
        Work::MarkAuthenticated,
    )?;
    check(sta.authenticated(mark, true, 3))?;
    let prepare = ticket(
        check(sta.associate(id, &target, Security::Controlled, None, 4))?,
        Work::PrepareAssociation,
    )?;
    assoc_ticket(check(sta.association_prepared(prepare, true, 5))?, None)?;
    let mle = [
        255, 22, 107, 0x30, 0, 9, 2, 0, 0, 0, 0, 11, 0, 1, 0, 8, 0x13, 8, 2, 1, 0, 0, 0, 0,
    ];
    let map = [255, 11, 109, 0x22, 255, 1, 1, 1, 1, 1, 1, 1, 1];
    let body = response(&mle, &map);
    assert!(
        receive(
            &mut sta,
            source(id, secondary, 3),
            target.local(),
            target.peer(),
            1,
            &body,
            6
        )
        .is_err()
    );
    let (installation, association) = install(receive(
        &mut sta,
        source(id, primary, 0),
        target.local(),
        target.peer(),
        1,
        &body,
        7,
    )?)?;
    assert_eq!(association.links, 9);
    assert_eq!(association.dormant, 8);
    assert_eq!(sta.association(id), None);
    check(sta.installed(installation, true, 8))?;
    assert_eq!(sta.association(id), Some(&association));
    let opening = port(check(sta.port(id, true, 9))?, true)?;
    check(sta.port_result(opening, true, 10))?;
    assert_eq!(sta.admission(source(id, primary, 0)), Admission::Data);
    assert_eq!(sta.admission(source(id, secondary, 3)), Admission::Closed);
    check_secondary_management(&mut sta, id, primary, secondary)?;
    assert_eq!(sta.association(id), Some(&association));
    check(sta.remove(13))?;
    assert_eq!(sta.association(id), None);
    Ok(())
}

fn check_secondary_management(
    sta: &mut Station,
    id: ConnectionId,
    primary: Link,
    secondary: Link,
) -> Test {
    // Dormant data link is still part of the associated management
    // topology. Public/action/beacon ingress retains its exact link.
    assert_eq!(
        receive(
            sta,
            source(id, secondary, 3),
            secondary.local,
            secondary.peer,
            13,
            &[4, 0],
            11
        )?,
        Effect::NONE
    );
    let mut beacon = [0; 36];
    beacon[0] = 0x80;
    beacon[4..10].fill(255);
    beacon[10..16].copy_from_slice(&secondary.peer.bytes());
    beacon[16..22].copy_from_slice(&secondary.peer.bytes());
    let parsed = check(Frame::parse(&beacon))?;
    let admitted = Admitted {
        header: check(Header::parse(parsed))?,
        wire_header: parsed.header(),
        body: parsed.body(),
        proof: None,
    };
    let mut scratch = Scratch {
        multi_link: &mut [],
        profile: &mut [],
    };
    assert_eq!(
        check(sta.receive(source(id, secondary, 3), &admitted, &mut scratch, 12))?,
        Effect::NONE
    );
    assert!(
        sta.receive(source(id, primary, 0), &admitted, &mut scratch, 12)
            .is_err()
    );
    assert!(sta.connected());
    Ok(())
}

#[test]
fn partial_initialization_and_rejected_auth_drain_exact_owners() -> Test {
    let mut sta = station(false, false)?;
    let (id, effect) = check(sta.start(
        request(1, 2, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
        0,
    ))?;
    let preparation = ticket(effect, Work::Prepare)?;
    let (draining, retirement) = drain(check(sta.prepared(preparation, false, 1))?, Cause::Driver)?;
    assert!(!retirement.transmit && !retirement.connected);
    assert!(sta.prepared(preparation, true, 2).is_err());
    assert_eq!(sta.current(), Some(id));
    check(sta.drained(draining, 3))?;
    let req = request(3, 4, AuthOwner::Open, RequestKind::Connect, Security::Open)?;
    let link_owner = some(req.target.link(0))?;
    let (id, effect) = check(sta.start(req, 4))?;
    ticket(
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 5))?,
        Work::SendAuthentication,
    )?;
    let (draining, retirement) = drain(
        receive(
            &mut sta,
            source(id, link_owner, 0),
            link_owner.local,
            link_owner.peer,
            11,
            &[0, 0, 2, 0, 13, 0],
            6,
        )?,
        Cause::Rejected(13),
    )?;
    assert!(!retirement.connected);
    assert_eq!(sta.admission(source(id, link_owner, 0)), Admission::Closed);
    check(sta.drained(draining, 7))?;
    Ok(())
}

fn split_start(sta: &mut Station, req: Request) -> Result<(ConnectionId, Ticket), String> {
    let AuthOwner::External(algorithm) = req.authentication else {
        return Err("not external".into());
    };
    let (id, effect) = check(sta.start(req, 0))?;
    let Work::SplitAuthentication(exchange, selected) =
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 1))?.work
    else {
        return Err("missing split exchange".into());
    };
    assert_eq!(selected, algorithm);
    assert_eq!(sta.split_exchange(id), Some(exchange));
    Ok((id, exchange))
}

fn split_send(
    sta: &mut Station,
    exchange: Ticket,
    algorithm: Algorithm,
    transaction: u16,
    data: &[u8],
    now: u64,
) -> Result<Ticket, String> {
    let Work::SendExternalAuthentication(owner, tx) = check(sta.split_transmit(
        exchange,
        Auth {
            algorithm,
            transaction,
            status: 0,
            data,
        },
        &[],
        now,
    ))?
    .work
    else {
        return Err("missing split TX".into());
    };
    assert_eq!(owner, exchange);
    check(sta.split_tx_arm(exchange, tx))?;
    Ok(tx)
}

fn sae_challenge(
    sta: &mut Station,
    target: &Target,
    exchange: Ticket,
    rx: RxLink,
    link: Link,
) -> Test {
    let commit = split_send(sta, exchange, Algorithm::SAE, 1, &[1, 2], 2)?;
    assert_eq!(
        sta.associate_verified(exchange, target, Security::Controlled, None, 2),
        Err(Error::Phase)
    );
    assert_eq!(sta.external_result(exchange, Ok(()), 2), Err(Error::Phase));
    // Anti-clogging challenge is forwarded and requires a fresh commit.
    assert_eq!(
        receive(
            sta,
            rx,
            link.local,
            link.peer,
            11,
            &[3, 0, 1, 0, 76, 0, 9],
            3
        )?
        .work,
        Work::ExternalFrame(exchange)
    );
    assert_eq!(
        sta.split_transmit(
            exchange,
            Auth {
                algorithm: Algorithm::SAE,
                transaction: 2,
                status: 0,
                data: &[4]
            },
            &[],
            3
        ),
        Err(Error::Request)
    );
    let retry = split_send(sta, exchange, Algorithm::SAE, 1, &[9, 1, 2], 4)?;
    assert_ne!(commit, retry);
    assert_eq!(sta.split_tx_status(commit, true, 4), Err(Error::Stale));
    // Hash-to-element/PK commit status is continuation, not a denial.
    assert_eq!(
        receive(sta, rx, link.local, link.peer, 11, &[3, 0, 1, 0, 126, 0], 5)?.work,
        Work::ExternalFrame(exchange)
    );
    Ok(())
}

#[test]
fn split_sae_both_confirm_orders_and_failed_ack() -> Test {
    for peer_first in [false, true] {
        let mut sta = station(true, false)?;
        let req = request(
            1,
            2,
            AuthOwner::External(Algorithm::SAE),
            RequestKind::Authenticate,
            Security::Controlled,
        )?;
        let target = req.target;
        let link = some(target.link(0))?;
        let (id, exchange) = split_start(&mut sta, req)?;
        let rx = source(id, link, 0);
        sae_challenge(&mut sta, &target, exchange, rx, link)?;
        let confirm_frame = [3, 0, 2, 0, 0, 0, 5];
        if peer_first {
            assert_eq!(
                receive(&mut sta, rx, link.local, link.peer, 11, &confirm_frame, 6)?.work,
                Work::ExternalFrame(exchange)
            );
        }
        let confirm = split_send(&mut sta, exchange, Algorithm::SAE, 2, &[4, 5], 7)?;
        if !peer_first {
            // Peer response before local TX status is not evidence that
            // our confirm was actually transmitted.
            assert_eq!(
                receive(&mut sta, rx, link.local, link.peer, 11, &confirm_frame, 8)?.work,
                Work::ExternalFrame(exchange)
            );
        }
        assert_eq!(
            sta.associate_verified(exchange, &target, Security::Controlled, None, 8),
            Err(Error::Phase)
        );
        let Work::RetrySplitAuthentication(owner, previous, retried) =
            check(sta.split_tx_status(confirm, false, 9))?.work
        else {
            return Err("missing exact retry".into());
        };
        assert_eq!(owner, exchange);
        assert_eq!(previous, confirm);
        assert_ne!(retried, confirm);
        assert_eq!(sta.split_tx_arm(exchange, confirm), Err(Error::Stale));
        assert_eq!(sta.split_tx_status(retried, true, 10), Err(Error::Phase));
        check(sta.split_tx_arm(exchange, retried))?;
        assert_eq!(sta.split_tx_status(confirm, true, 10), Err(Error::Stale));
        assert_eq!(check(sta.split_tx_status(retried, true, 11))?, Effect::NONE);
        assert_eq!(sta.admission(rx), Admission::Closed);
        assert_eq!(
            sta.associate_verified(exchange, &target, Security::Open, None, 12),
            Err(Error::Request)
        );
        let wrong = check(Target::single(superfluous_link()?))?;
        assert_eq!(
            sta.associate_verified(exchange, &wrong, Security::Controlled, None, 12),
            Err(Error::Request)
        );
        let mark = ticket(
            check(sta.associate_verified(exchange, &target, Security::Controlled, None, 12))?,
            Work::MarkAuthenticated,
        )?;
        assert_eq!(sta.split_exchange(id), None);
        assert_eq!(sta.admission(rx), Admission::Closed);
        assert!(sta.authenticated(retried, true, 12).is_err());
        let prep = ticket(
            check(sta.authenticated(mark, true, 13))?,
            Work::PrepareAssociation,
        )?;
        assert_eq!(sta.admission(rx), Admission::Closed);
        assoc_ticket(check(sta.association_prepared(prep, true, 14))?, None)?;
    }
    Ok(())
}

fn superfluous_link() -> Result<Link, String> {
    link(4, 2)
}

#[test]
fn split_qualified_protocol_variants() -> Test {
    for algorithm in [
        Algorithm::FT,
        Algorithm::from_wire(4),
        Algorithm::from_wire(5),
        Algorithm::from_wire(6),
        Algorithm::from_wire(128),
        Algorithm::EPPKE,
        Algorithm::IEEE8021X,
    ] {
        let mut sta = station(true, false)?;
        let req = request(
            1,
            2,
            AuthOwner::External(algorithm),
            RequestKind::Authenticate,
            Security::Controlled,
        )?;
        let target = req.target;
        let link = some(target.link(0))?;
        let (id, exchange) = split_start(&mut sta, req)?;
        let rx = source(id, link, 0);
        let data = if algorithm == Algorithm::IEEE8021X {
            &[1, 0, 7][..]
        } else {
            &[7][..]
        };
        let tx = split_send(&mut sta, exchange, algorithm, 1, data, 2)?;
        let mut body = [0; 32];
        let first = Auth {
            algorithm,
            transaction: 2,
            status: 0,
            data,
        };
        let payload = check(first.write(&mut body))?;
        assert_eq!(
            receive(&mut sta, rx, link.local, link.peer, 11, payload, 3)?.work,
            Work::ExternalFrame(exchange)
        );
        assert!(sta.split_tx_status(tx, false, 4).is_err());
        if matches!(algorithm, Algorithm::EPPKE | Algorithm::IEEE8021X) {
            assert_eq!(
                sta.associate_verified(exchange, &target, Security::Controlled, None, 4),
                Err(Error::Phase)
            );
            let final_tx = split_send(&mut sta, exchange, algorithm, 3, data, 5)?;
            if algorithm == Algorithm::IEEE8021X {
                let payload = check(
                    Auth {
                        transaction: 4,
                        status: 153,
                        data: &[0, 0],
                        ..first
                    }
                    .write(&mut body),
                )?;
                assert_eq!(
                    receive(&mut sta, rx, link.local, link.peer, 11, payload, 6)?.work,
                    Work::ExternalFrame(exchange)
                );
            } else {
                check(sta.split_tx_status(final_tx, true, 6))?;
            }
        }
        let mark = ticket(
            check(sta.associate_verified(exchange, &target, Security::Controlled, None, 7))?,
            Work::MarkAuthenticated,
        )?;
        let (drained, _) = drain(check(sta.authenticated(mark, false, 8))?, Cause::Driver)?;
        check(sta.drained(drained, 9))?;
        assert_eq!(sta.current(), None);
    }
    Ok(())
}

#[test]
fn split_mlo_primary_preserved() -> Test {
    let mut sta = station(false, false)?;
    let target = multi()?;
    let primary = some(target.link(target.primary()))?;
    let mut links = [None; LINK_COUNT];
    links[usize::from(target.primary())] = Some(primary);
    let auth_target = check(Target::multi(
        target.local(),
        target.peer(),
        target.primary(),
        &links,
    ))?;
    let mut req = request(
        1,
        2,
        AuthOwner::External(Algorithm::EPPKE),
        RequestKind::Authenticate,
        Security::Controlled,
    )?;
    req.target = auth_target;
    let (id, exchange) = split_start(&mut sta, req)?;
    let auth = Auth {
        algorithm: Algorithm::EPPKE,
        transaction: 1,
        status: 0,
        data: &[],
    };
    assert_eq!(
        sta.split_transmit(exchange, auth, &[], 2),
        Err(Error::Request)
    );
    let mle = [255, 10, 107, 0, 0, 7, 2, 0, 0, 0, 0, 10];
    let Work::SendExternalAuthentication(_, first) =
        check(sta.split_transmit(exchange, auth, &mle, 2))?.work
    else {
        return Err("missing initial TX".into());
    };
    check(sta.split_tx_arm(exchange, first))?;
    let rx = source(id, primary, target.primary());
    assert_eq!(
        receive(
            &mut sta,
            rx,
            target.local(),
            target.peer(),
            11,
            &[9, 0, 2, 0, 0, 0],
            3
        )?
        .work,
        Work::ExternalFrame(exchange)
    );
    let Work::SendExternalAuthentication(_, tx) = check(sta.split_transmit(
        exchange,
        Auth {
            transaction: 3,
            ..auth
        },
        &mle,
        4,
    ))?
    .work
    else {
        return Err("missing final TX".into());
    };
    check(sta.split_tx_arm(exchange, tx))?;
    check(sta.split_tx_status(tx, true, 5))?;
    let mark = ticket(
        check(sta.associate_verified(exchange, &target, Security::Controlled, None, 6))?,
        Work::MarkAuthenticated,
    )?;
    let prep = ticket(
        check(sta.authenticated(mark, true, 7))?,
        Work::PrepareAssociation,
    )?;
    assert_eq!(
        sta.request(id).ok_or("request")?.target.mask(),
        target.mask()
    );
    assert!(matches!(
        check(sta.association_prepared(prep, false, 8))?.work,
        Work::Drain(_, _)
    ));

    Ok(())
}

#[test]
fn split_exact_retry_expiry() -> Test {
    let mut sta = station(true, false)?;
    let req = request(
        1,
        2,
        AuthOwner::External(Algorithm::SAE),
        RequestKind::Authenticate,
        Security::Controlled,
    )?;
    let (_, exchange) = split_start(&mut sta, req)?;
    let first = split_send(&mut sta, exchange, Algorithm::SAE, 1, &[1], 2)?;
    assert_eq!(sta.deadline(), Some((first, 502)));
    let Work::RetrySplitAuthentication(_, previous, second) = check(sta.expire(first, 502))?.work
    else {
        return Err("missing retry".into());
    };
    assert_eq!(previous, first);
    assert_eq!(sta.split_tx_arm(exchange, first), Err(Error::Stale));
    check(sta.split_tx_arm(exchange, second))?;
    assert_eq!(check(sta.expire(first, 1002))?, Effect::NONE);
    let Work::RetrySplitAuthentication(_, previous, third) = check(sta.expire(second, 1002))?.work
    else {
        return Err("missing retry".into());
    };
    assert_eq!(previous, second);
    check(sta.split_tx_arm(exchange, third))?;
    drain(check(sta.expire(third, 1502))?, Cause::Timeout)?;
    Ok(())
}

#[test]
fn repeated_open_authentication_reuses_connection() -> Test {
    let mut sta = station(true, false)?;
    let req = request(
        1,
        2,
        AuthOwner::Open,
        RequestKind::Authenticate,
        Security::Open,
    )?;
    let (id, effect) = check(sta.start(req, 0))?;
    let first = ticket(
        check(sta.prepared(ticket(effect, Work::Prepare)?, true, 1))?,
        Work::SendAuthentication,
    )?;
    let repeated = ticket(
        check(sta.repeat_open_authentication(id, 1))?,
        Work::SendAuthentication,
    )?;
    assert_ne!(first, repeated);
    assert_eq!(sta.current(), Some(id));
    assert_eq!(sta.deadline(), Some((repeated, 501)));
    Ok(())
}

#[test]
fn management_transmissions_have_independent_wire_headers_and_mle() -> Test {
    let target = multi()?;
    let mut out = [0xa5; 96];
    let auth = Auth {
        algorithm: Algorithm::SAE,
        transaction: 1,
        status: 76,
        data: &[0x13, 0, 0xab, 0xcd],
    };
    let expected_header = [
        0xb0, 0, 0, 0, 2, 0, 0, 0, 0, 11, 2, 0, 0, 0, 0, 10, 2, 0, 0, 0, 0, 11, 0, 0,
    ];
    let mle = [255, 10, 107, 0, 0, 7, 2, 0, 0, 0, 0, 10];
    let body = [3, 0, 1, 0, 76, 0, 0x13, 0, 0xab, 0xcd];
    let frame = check(wire::auth_frame(&target, auth, &mut out))?;
    assert_eq!(frame, [expected_header.as_slice(), &body, &mle].concat());
    assert!(out[46..].iter().all(|byte| *byte == 0xa5));
    // Supplying the MLE explicitly must not append a second copy.
    let frame = check(wire::auth_frame_parts(&target, auth, &mle, &mut out))?;
    assert_eq!(frame, [expected_header.as_slice(), &body, &mle].concat());
    let mut short = [0xa5; 45];
    assert_eq!(
        wire::auth_frame(&target, auth, &mut short),
        Err(wire::Error::Capacity)
    );
    assert_eq!(short, [0xa5; 45]);

    for (kind, subtype) in [
        (DisconnectKind::Deauthentication, 0xc0),
        (DisconnectKind::Disassociation, 0xa0),
    ] {
        let mut expected = expected_header;
        expected[0] = subtype;
        let frame = check(wire::disconnect_frame(&target, kind, 0xfedc, &mut out))?;
        assert_eq!(frame, [expected.as_slice(), &[0xdc, 0xfe]].concat());
    }
    // A length-prefixed EAPOL frame may carry additional IEs, but a truncated
    // encapsulation cannot be sent or admitted.
    let eapol = [8, 0, 3, 0, 0, 0, 3, 0, 0x12, 0x34, 0x56];
    let parsed = check(Auth::parse(&eapol))?;
    assert_eq!(parsed.algorithm, Algorithm::IEEE8021X);
    assert_eq!(parsed.transaction, 3);
    assert_eq!(check(parsed.encapsulated())?, 3);
    for length in 0..eapol.len() {
        assert!(Auth::parse(&eapol[..length]).is_err());
    }
    Ok(())
}

#[test]
fn open_shared_and_eapol_authentication_contracts() {
    use policy::{
        Authentication::{Accepted, Continue, Ignore, Rejected},
        authentication,
    };
    // Independently specified successful, failed, and unrelated wire responses.
    assert_eq!(
        authentication(Algorithm::OPEN, 2, Algorithm::SAE, 2, 0, 0),
        Ignore
    );
    for (algorithm, expected, transaction, status, encap, verdict) in [
        (Algorithm::OPEN, 2, 2, 0, 0, Accepted),
        (Algorithm::OPEN, 2, 1, 0, 0, Ignore),
        (Algorithm::OPEN, 2, 2, 13, 0, Rejected(13)),
        (Algorithm::SHARED, 2, 2, 0, 0, Continue),
        (Algorithm::SHARED, 4, 4, 0, 0, Accepted),
        (Algorithm::IEEE8021X, 2, 2, 0, 3, Continue),
        (Algorithm::IEEE8021X, 4, 4, 153, 0, Accepted),
        (Algorithm::IEEE8021X, 4, 4, 13, 0, Rejected(13)),
    ] {
        assert_eq!(
            authentication(algorithm, expected, algorithm, transaction, status, encap),
            verdict
        );
    }
}

#[test]
fn sae_commit_challenge_and_confirmation_have_distinct_outcomes() {
    use policy::{
        Authentication::{Accepted, Continue, Ignore, Rejected},
        authentication,
    };
    let sae = Algorithm::SAE;
    for (expected, transaction, status, verdict) in [
        (1, 1, 0, Continue),
        (1, 1, 76, Continue),
        (1, 1, 126, Continue),
        (1, 1, 127, Continue),
        (2, 1, 0, Ignore),
        (2, 3, 0, Ignore),
        (2, 2, 126, Rejected(126)),
        (2, 2, 0, Accepted),
    ] {
        assert_eq!(
            authentication(sae, expected, sae, transaction, status, 0),
            verdict
        );
    }
}

#[test]
fn authentication_request_wire_transactions_preserve_userspace_fields() {
    use policy::{AuthFields, authentication_fields};
    for (algorithm, input, status, transaction, output_status, expected) in [
        (Algorithm::OPEN, 17, 76, 1, 0, 2),
        (Algorithm::FT, 17, 76, 1, 0, 2),
        (Algorithm::SAE, 1, 76, 1, 76, 1),
        (Algorithm::SAE, 2, 0, 2, 0, 2),
        (Algorithm::EPPKE, 3, 13, 3, 13, 2),
        (Algorithm::IEEE8021X, 3, 153, 3, 153, 4),
        (Algorithm::IEEE8021X, u16::MAX, 0, u16::MAX, 0, 0),
    ] {
        assert_eq!(
            authentication_fields(algorithm, input, status),
            AuthFields {
                transaction,
                status: output_status,
                expected
            }
        );
    }
}

#[test]
fn deadline_delay_uses_wrapping_monotonic_time() {
    use wireless_mac80211::mlme::policy::remaining_ms;

    assert_eq!(remaining_ms(40, 100), 60);
    assert_eq!(remaining_ms(100, 100), 0);
    assert_eq!(remaining_ms(101, 100), 0);
    assert_eq!(remaining_ms(u64::MAX - 4, 5), 10);
    assert_eq!(remaining_ms(2, u64::MAX - 4), 0);
}

#[test]
fn live_notice_admission_tracks_original_phase_and_peer() -> Test {
    let mut sta = station(true, false)?;
    let (id, link, install) = connect(
        &mut sta,
        request(1, 2, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
    )?;
    assert!(!sta.accepts_notice(Notice::Port(id, true)));
    let effect = check(sta.installed(install, true, 6))?;
    let associated = some(effect.notice)?;
    assert!(sta.accepts_notice(associated));
    assert!(!sta.accepts_notice(Notice::Port(id, true)));
    let ticket = port(effect, true)?;
    let opened = some(check(sta.port_result(ticket, true, 8))?.notice)?;
    assert!(sta.accepts_notice(opened));
    assert!(!sta.accepts_notice(Notice::Port(id, false)));
    let (ticket, _) = drain(
        check(sta.disconnect(id, DisconnectKind::Disassociation, 8, false, 9))?,
        Cause::Local(DisconnectKind::Disassociation, 8),
    )?;
    assert!(!sta.accepts_notice(associated));
    assert!(!sta.accepts_notice(opened));
    check(sta.drained(ticket, 10))?;
    assert!(!sta.accepts_notice(associated));
    let (new, _, _) = connect(
        &mut sta,
        request(3, 4, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
    )?;
    assert_ne!(new, id);
    assert_eq!(sta.admission(source(id, link, 0)), Admission::Closed);
    assert!(!sta.accepts_notice(associated));
    Ok(())
}

#[test]
fn administrative_drain_supersedes_unexecuted_work_without_losing_notices() -> Test {
    let mut sta = station(true, false)?;
    let (first, initial) = check(sta.start(
        request(1, 2, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
        0,
    ))?;
    let prepare = ticket(initial, Work::Prepare)?;
    let mut pending = Some(initial);
    let admin = check(sta.down(1))?;
    let (draining, original) = drain(admin, Cause::Down)?;
    assert!(!original.transmit && !original.connected);
    assert_eq!(
        check(sta.take_effect(&mut pending, Some(&admin)))?,
        Some(admin)
    );
    assert!(pending.is_none());
    assert!(sta.prepared(prepare, true, 2).is_err());
    let recovery = check(sta.expire(draining, 1001))?;
    assert_eq!(check(sta.retirement(draining))?, original);
    assert_eq!(
        check(sta.take_effect(&mut pending, Some(&admin)))?,
        Some(recovery)
    );
    let completed = check(sta.drained(draining, 1002))?;
    assert_eq!(
        completed.notice,
        Some(Notice::Disconnected(first, original))
    );
    check(sta.up())?;

    let (second, initial2) = check(sta.start(
        request(3, 4, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
        1003,
    ))?;
    assert_ne!(first, second);
    let auth = check(sta.prepared(ticket(initial2, Work::Prepare)?, true, 1004))?;
    assert!(matches!(auth.work, Work::SendAuthentication(_)));
    let admin2 = check(sta.down(1005))?;
    let (draining2, original2) = drain(admin2, Cause::Down)?;
    pending = Some(auth);
    // The old administrative ticket cannot consume the new work.
    assert!(sta.take_effect(&mut pending, Some(&admin)).is_err());
    assert_eq!(pending, Some(auth));
    // A real retained notice from the old attempt still has precedence.
    pending = Some(completed);
    assert_eq!(
        check(sta.take_effect(&mut pending, Some(&admin2)))?,
        Some(completed)
    );
    // A foreign, work-only receipt is not silently discarded.
    pending = Some(initial);
    assert_eq!(
        sta.take_effect(&mut pending, Some(&admin2)),
        Err(Error::Stale)
    );
    assert_eq!(pending, Some(initial));
    // The unexecuted authentication TX is superseded, but the actual
    // exposed peer still requires the exact physical drain.
    pending = Some(auth);
    assert_eq!(
        check(sta.take_effect(&mut pending, Some(&admin2)))?,
        Some(admin2)
    );
    assert!(pending.is_none());
    assert_eq!(sta.up(), Err(Error::Busy));
    assert_eq!(
        check(sta.drained(draining2, 1006))?.notice,
        Some(Notice::Disconnected(second, original2))
    );
    check(sta.up())?;
    Ok(())
}

#[test]
fn rf_loss_closes_idle_association_and_supersedes_terminal_transmit_without_new_ticket() -> Test {
    let mut sta = station(true, false)?;
    let (id, link, install) = connect(
        &mut sta,
        request(1, 2, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
    )?;
    let opening = port(check(sta.installed(install, true, 6))?, true)?;
    check(sta.port_result(opening, true, 7))?;
    assert_eq!(sta.admission(source(id, link, 0)), Admission::Data);
    assert!(sta.deadline().is_none());
    let effect = check(sta.rf_lost(id, 50))?;
    let (ticket, retirement) = drain(effect, Cause::Regulatory)?;
    assert!(retirement.connected);
    assert!(!retirement.transmit);
    assert_eq!(sta.admission(source(id, link, 0)), Admission::Closed);
    assert_eq!(check(sta.rf_lost(id, 51))?, Effect::NONE);
    assert_eq!(
        check(sta.drained(ticket, 52))?.notice,
        Some(Notice::Disconnected(id, retirement))
    );

    let (next, _, install) = connect(
        &mut sta,
        request(3, 4, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
    )?;
    let opening = port(check(sta.installed(install, true, 6))?, true)?;
    check(sta.port_result(opening, true, 7))?;
    assert_eq!(sta.rf_lost(id, 8), Err(Error::Stale));
    let cause = Cause::Local(DisconnectKind::Deauthentication, 3);
    let old = check(sta.disconnect(next, DisconnectKind::Deauthentication, 3, true, 9))?;
    let (ticket, retirement) = drain(old, cause)?;
    assert!(retirement.transmit);
    let deadline = sta.deadline();
    let changed = check(sta.rf_lost(next, 10))?;
    let (same, retirement) = drain(changed, cause)?;
    assert_eq!(same, ticket);
    assert_eq!(sta.deadline(), deadline);
    assert!(!retirement.transmit);
    let mut pending = Some(old);
    assert_eq!(
        check(sta.take_effect(&mut pending, Some(&old)))?,
        Some(changed)
    );
    assert!(pending.is_none());
    assert_eq!(check(sta.rf_lost(next, 11))?, Effect::NONE);
    assert_eq!(
        check(sta.drained(ticket, 12))?.notice,
        Some(Notice::Disconnected(next, retirement))
    );
    Ok(())
}

#[test]
fn rf_loss_during_prepare_retains_exact_unexposed_drain() -> Test {
    let mut sta = station(true, false)?;
    let (id, initial) = check(sta.start(
        request(1, 2, AuthOwner::Open, RequestKind::Connect, Security::Open)?,
        0,
    ))?;
    let prepare = ticket(initial, Work::Prepare)?;
    let effect = check(sta.rf_lost(id, 1))?;
    let (retire, original) = drain(effect, Cause::Regulatory)?;
    assert!(!original.connected && !original.transmit);
    let mut pending = Some(initial);
    assert_eq!(
        check(sta.take_effect(&mut pending, Some(&effect)))?,
        Some(effect)
    );
    assert!(pending.is_none());
    assert!(sta.prepared(prepare, true, 2).is_err());
    let (_, deadline) = some(sta.deadline())?;
    let recovery = check(sta.expire(retire, deadline))?;
    assert_eq!(
        check(sta.take_effect(&mut pending, Some(&effect)))?,
        Some(recovery)
    );
    assert_eq!(
        check(sta.drained(retire, deadline + 1))?.notice,
        Some(Notice::Disconnected(id, original))
    );
    Ok(())
}
