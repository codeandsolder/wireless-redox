// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::{
    dispatch::{
        Error, Socket,
        replies::{
            ConnectStatus, ConnectedLink, Connection, ConnectionOutcome, Destination, Encoding,
            Event, ExternalAuth, Fils, FrameEvent, Mlme, MlmeFrame,
        },
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, Link, Profile, Radio, Wiphy,
        capability::{Common, Role},
    },
    nl80211::{Attributes, Multicast, uapi as u},
};
use wireless_mac80211::pmf::{Error as PmfError, Notice, NoticeGate, Unprotected};

type Test<T = ()> = Result<T, String>;
const NS: NonZeroU64 = NonZeroU64::MIN;
const PEER: [u8; 6] = [2, 1, 2, 3, 4, 5];
const ADDRESS: [u8; 6] = [2, 6, 7, 8, 9, 10];
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn interface() -> Test<Mlme> {
    let profile = Profile {
        radios: &[Radio {
            id: NS,
            common: Common {
                roles: Role::Station.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: true,
            },
            frequencies: &[FrequencyRange {
                low: 2_400_000,
                high: 2_500_000,
            }],
            combinations: &[],
        }],
        software_roles: 0,
        combinations: &[],
    };
    let mut authority = check(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [None::<Interface>; 1],
        [None::<Link>; 1],
    ))?;
    let mut registry = authority.registry();
    let wiphy = check(registry.reserve_wiphy(NS, profile))?;
    check(registry.publish_wiphy(wiphy))?;
    Ok(Mlme {
        wiphy,
        ifindex: NonZeroU32::MIN,
        namespace: NS,
    })
}
fn frame(subtype: u8, body: usize) -> Vec<u8> {
    let mut frame = vec![0; 24 + body];
    frame[0] = subtype << 4;
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&PEER);
    frame[16..22].copy_from_slice(&PEER);
    frame
}
fn multicast(event: Event) {
    assert_eq!(
        event.destination,
        Destination::Multicast(NS, Multicast::Mlme)
    );
}
fn attr(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) -> Test {
    bytes.extend(check(u16::try_from(value.len() + 4))?.to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    Ok(())
}
fn header(mlme: Mlme, command: u8) -> Test<Vec<u8>> {
    let mut bytes = vec![command, 1, 0, 0];
    attr(
        &mut bytes,
        u::NL80211_ATTR_WIPHY,
        &mlme.wiphy.index().to_ne_bytes(),
    )?;
    attr(
        &mut bytes,
        u::NL80211_ATTR_IFINDEX,
        &mlme.ifindex.get().to_ne_bytes(),
    )?;
    Ok(bytes)
}
// Compare complete independent wire fixtures without constraining the
// relative order of distinct netlink attributes.
fn fields(mut bytes: &[u8]) -> Test<Vec<(u16, &[u8])>> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let header = bytes.get(..4).ok_or("short attribute")?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let kind = u16::from_ne_bytes([header[2], header[3]]);
        let payload = bytes.get(4..length).ok_or("bad attribute length")?;
        let padded = length.next_multiple_of(4);
        let padding = bytes.get(length..padded).ok_or("short padding")?;
        assert!(padding.iter().all(|&b| b == 0));
        result.push((kind, payload));
        bytes = bytes.get(padded..).ok_or("short attribute")?;
    }
    result.sort_unstable();
    Ok(result)
}
fn assert_message(actual: &[u8], expected: &[u8]) -> Test {
    assert_eq!(actual.get(..4), expected.get(..4));
    assert_eq!(
        fields(actual.get(4..).ok_or("header")?)?,
        fields(expected.get(4..).ok_or("header")?)?
    );
    Ok(())
}
#[test]
fn exact_unprotected_event_commands_alignment_and_no_partial_publication() -> Test {
    let mlme = interface()?;
    for (subtype, reason, body, command) in [
        (
            12,
            Unprotected::Disconnect,
            2,
            u::NL80211_CMD_UNPROT_DEAUTHENTICATE,
        ),
        (
            10,
            Unprotected::Disconnect,
            3,
            u::NL80211_CMD_UNPROT_DISASSOCIATE,
        ),
        (8, Unprotected::Beacon, 13, u::NL80211_CMD_UNPROT_BEACON),
    ] {
        let bytes = frame(subtype, body);
        let notice =
            Notice::from_rejection(&bytes, PmfError::Unprotected(reason)).ok_or("notice")?;
        let mut expected = header(mlme, command)?;
        attr(&mut expected, u::NL80211_ATTR_FRAME, &bytes)?;
        let size = expected.len();
        for length in 0..size {
            let mut gate = NoticeGate::new();
            let mut output = vec![0xaa; size + 1];
            assert_eq!(
                mlme.unprotected(
                    &mut gate,
                    notice,
                    0,
                    Encoding::new(&mut output[..length], 0, false)
                ),
                Err(Error::MESSAGE_SIZE)
            );
            // No message header is committed on a failed encoding. Scratch
            // inside the supplied extent may be modified; no bytes escape it.
            assert_eq!(&output[..4], &[0xaa; 4]);
            assert!(output[length..].iter().all(|b| *b == 0xaa));
        }
        let mut output = vec![0xaa; size + 1];
        let event = check(mlme.unprotected(
            &mut NoticeGate::new(),
            notice,
            0,
            Encoding::new(&mut output, 0, false),
        ))?
        .ok_or("throttled")?;
        multicast(event);
        assert_eq!(event.length, size);
        assert_message(&output[..size], &expected)?;
        assert_eq!(output[size], 0xaa);
    }
    Ok(())
}

#[test]
fn beacon_attempt_throttling_and_reset_limit_notification_rate() -> Test {
    let mlme = interface()?;
    let bytes = frame(8, 12);
    let beacon = Notice::from_rejection(&bytes, PmfError::Unprotected(Unprotected::Beacon))
        .ok_or("beacon")?;
    let mut gate = NoticeGate::new();
    let mut output = [0xaa; 128];
    assert_eq!(
        mlme.unprotected(&mut gate, beacon, 0, Encoding::new(&mut [], 0, false)),
        Err(Error::MESSAGE_SIZE)
    );
    assert_eq!(
        check(mlme.unprotected(
            &mut gate,
            beacon,
            9_999,
            Encoding::new(&mut output, 0, false)
        ))?,
        None
    );
    assert_eq!(output, [0xaa; 128]);
    multicast(
        check(mlme.unprotected(
            &mut gate,
            beacon,
            10_000,
            Encoding::new(&mut output, 0, false),
        ))?
        .ok_or("throttled after full interval")?,
    );
    gate.reset();
    multicast(
        check(mlme.unprotected(
            &mut gate,
            beacon,
            10_000,
            Encoding::new(&mut output, 0, false),
        ))?
        .ok_or("throttled after reset")?,
    );
    Ok(())
}

#[test]
fn association_report_and_timeout_fields_are_exact() -> Test {
    let mlme = interface()?;
    let mut output = [0xaa; 256];
    let bytes = frame(1, 6);
    let mut expected = header(mlme, u::NL80211_CMD_ASSOCIATE)?;
    attr(&mut expected, u::NL80211_ATTR_FRAME, &bytes)?;
    attr(&mut expected, u::NL80211_ATTR_REQ_IE, &[])?;
    let mut wme = Vec::new();
    attr(&mut wme, u::NL80211_STA_WME_UAPSD_QUEUES, &[0])?;
    attr(&mut expected, u::NL80211_ATTR_STA_WME, &wme)?;
    let event = check(mlme.frame(
        FrameEvent::Association {
            frame: &bytes,
            request_ies: Some(&[]),
            uapsd_queues: Some(0),
        },
        Encoding::new(&mut output, 0, false),
    ))?;
    multicast(event);
    assert_message(&output[..event.length], &expected)?;
    let mut expected = header(mlme, u::NL80211_CMD_ASSOCIATE)?;
    attr(&mut expected, u::NL80211_ATTR_TIMED_OUT, &[])?;
    attr(&mut expected, u::NL80211_ATTR_MAC, &PEER)?;
    let event = check(mlme.timeout(
        MlmeFrame::Association,
        PEER,
        Encoding::new(&mut output, 0, false),
    ))?;
    multicast(event);
    assert_message(&output[..event.length], &expected)?;
    assert_eq!(
        mlme.timeout(
            MlmeFrame::Deauthentication,
            PEER,
            Encoding::new(&mut output, 0, false)
        ),
        Err(Error::INVALID)
    );
    Ok(())
}

#[test]
fn invalid_mlo_and_external_destinations_fail_before_encoding() -> Test {
    let mlme = interface()?;
    let mut output = [0xaa; 512];
    let link = ConnectedLink {
        id: 2,
        address: Some(ADDRESS),
        bssid: Some(PEER),
        status: 0,
    };
    let result = Connection {
        peer: Some(PEER),
        outcome: ConnectionOutcome::Roam,
        request_ies: None,
        response_ies: None,
        links: &[],
        fils: Fils::default(),
    };
    // The corresponding valid input must be accepted, otherwise an
    // unrelated validation error could satisfy all negative cases.
    let mut valid = [0xaa; 512];
    multicast(check(mlme.connection(
        Connection {
            links: &[link],
            ..result
        },
        Encoding::new(&mut valid, 0, false),
    ))?);
    for invalid in [
        Connection {
            peer: None,
            ..result
        },
        Connection {
            links: &[link, link],
            ..result
        },
        Connection {
            links: &[ConnectedLink { id: 15, ..link }],
            ..result
        },
        Connection {
            links: &[ConnectedLink { status: 17, ..link }],
            ..result
        },
    ] {
        assert_eq!(
            mlme.connection(invalid, Encoding::new(&mut output, 0, false)),
            Err(Error::INVALID)
        );
        assert_eq!(output, [0xaa; 512]);
    }
    let socket = Socket {
        namespace: NS,
        incarnation: NS,
        port: NonZeroU32::MIN,
    };
    let request = ExternalAuth {
        socket,
        action: 0,
        bssid: PEER,
        mld_addr: Some(ADDRESS),
        ssid: b"net",
        akm: 0x000f_ac08,
    };
    let event = check(mlme.external_auth(request, Encoding::new(&mut valid, 0, false)))?;
    assert_eq!(event.destination, Destination::Unicast(socket));
    let foreign = Socket {
        namespace: NonZeroU64::new(2).ok_or("namespace")?,
        ..socket
    };
    for invalid in [
        ExternalAuth {
            socket: foreign,
            ..request
        },
        ExternalAuth {
            action: 2,
            ..request
        },
    ] {
        assert_eq!(
            mlme.external_auth(invalid, Encoding::new(&mut output, 0, false)),
            Err(Error::INVALID)
        );
        assert_eq!(output, [0xaa; 512]);
    }
    assert_eq!(
        mlme.authorized(PEER, Some(&[0; 256]), Encoding::new(&mut output, 0, false)),
        Err(Error::INVALID)
    );
    Ok(())
}

#[test]
fn fils_failed_connect_never_exports_keys_and_debug_redacts_scratch() -> Test {
    let mlme = interface()?;
    let mut output = [0xaa; 512];
    let key = [231, 232, 233, 234, 235, 236];
    let pmkid = [238; 16];
    let fils = Fils {
        erp_next_seq_num: Some(7),
        kek: Some(&key),
        pmk: Some(&key),
        pmkid: Some(&pmkid),
    };
    // Equal public metadata and different material must have identical
    // diagnostic output, independently of how bytes might be formatted.
    let other_key = [11, 12, 13, 14, 15, 16];
    let other_pmkid = [17; 16];
    let other_fils = Fils {
        kek: Some(&other_key),
        pmk: Some(&other_key),
        pmkid: Some(&other_pmkid),
        ..fils
    };
    assert_eq!(format!("{fils:?}"), format!("{other_fils:?}"));
    let result = Connection {
        peer: Some(PEER),
        outcome: ConnectionOutcome::Connect {
            status: ConnectStatus::Status(17),
            assoc_encrypted: true,
        },
        request_ies: None,
        response_ies: None,
        links: &[],
        fils,
    };
    let event = check(mlme.connection(result, Encoding::new(&mut output, 0, false)))?;
    let mut expected = header(mlme, u::NL80211_CMD_CONNECT)?;
    attr(&mut expected, u::NL80211_ATTR_MAC, &PEER)?;
    attr(
        &mut expected,
        u::NL80211_ATTR_STATUS_CODE,
        &17u16.to_ne_bytes(),
    )?;
    attr(
        &mut expected,
        u::NL80211_ATTR_FILS_ERP_NEXT_SEQ_NUM,
        &7u16.to_ne_bytes(),
    )?;
    attr(&mut expected, u::NL80211_ATTR_ASSOC_ENCRYPTED, &[])?;
    assert_message(&output[..event.length], &expected)?;
    let result = Connection {
        outcome: ConnectionOutcome::Roam,
        ..result
    };
    let event = check(mlme.connection(result, Encoding::new(&mut output, 0, false)))?;
    let attrs = fields(&output[4..event.length])?;
    for (kind, expected) in [
        (u::NL80211_ATTR_FILS_KEK, key.as_slice()),
        (u::NL80211_ATTR_PMK, key.as_slice()),
        (u::NL80211_ATTR_PMKID, pmkid.as_slice()),
    ] {
        assert_eq!(
            attrs
                .iter()
                .filter(|(k, _)| *k == kind)
                .map(|(_, v)| *v)
                .collect::<Vec<_>>(),
            [expected]
        );
    }
    let mut other_output = [0xaa; 512];
    let other_event = check(mlme.connection(
        Connection {
            fils: other_fils,
            ..result
        },
        Encoding::new(&mut other_output, 0, false),
    ))?;
    assert_eq!(event.length, other_event.length);
    assert_ne!(output[..event.length], other_output[..other_event.length]);
    assert_eq!(
        format!("{:?}", Encoding::new(&mut output, 0, false)),
        format!("{:?}", Encoding::new(&mut other_output, 0, false))
    );
    assert_eq!(
        format!("{:?}", Attributes::new(&mut output)),
        format!("{:?}", Attributes::new(&mut other_output))
    );
    Ok(())
}

#[test]
fn association_comeback_preserves_wire_time_units_and_peer() -> Test {
    let mlme = interface()?;
    let interval = 0x1234_5678u32;
    let mut output = [0xaa; 256];
    let mut expected = header(mlme, u::NL80211_CMD_ASSOC_COMEBACK)?;
    attr(&mut expected, u::NL80211_ATTR_MAC, &PEER)?;
    attr(
        &mut expected,
        u::NL80211_ATTR_TIMEOUT,
        &interval.to_ne_bytes(),
    )?;
    let event = check(mlme.comeback(PEER, interval, Encoding::new(&mut output, 0, false)))?;
    multicast(event);
    assert_message(&output[..event.length], &expected)
}

fn terminal_station() -> Test<wireless_mac80211::mlme::Station> {
    use wireless_mac80211::mlme::{self, Timing};
    let ms = NonZeroU32::new(1000).ok_or("timeout")?;
    let mut native = mlme::Station::new(
        NS,
        Timing {
            reports_ack: true,
            firmware_sme: false,
            driver_ms: ms,
            external_ms: ms,
            firmware_ms: ms,
        },
    );
    check(native.up())?;
    Ok(native)
}

fn terminal_request(
    kind: wireless_mac80211::mlme::RequestKind,
) -> Test<wireless_mac80211::mlme::Request> {
    use wireless_ieee80211::channel::{Band, Channel};
    use wireless_mac80211::mlme::{
        self, AuthOwner, Request, Security,
        topology::{Address, Link, Target},
    };
    Ok(Request {
        target: check(Target::single(Link {
            lifetime: NS,
            local: Address::new(ADDRESS).ok_or("local")?,
            peer: Address::new(PEER).ok_or("peer")?,
            channel: Channel {
                band: Band::Ghz5,
                number: 36,
            },
        }))?,
        peer_lifetime: NS,
        ssid: mlme::Ssid::new(b"network").ok_or("ssid")?,
        authentication: AuthOwner::Open,
        kind,
        security: Security::Open,
    })
}

#[test]
fn private_prepare_failure_reports_original_attempt_without_transmitting() -> Test {
    use wireless_cfg80211::runtime::connection::PrivateTerminal;
    use wireless_mac80211::mlme::{self, RequestKind, Work};
    let mlme = interface()?;
    let mut native = terminal_station()?;
    for (kind, timeout) in [
        (RequestKind::Authenticate, false),
        (RequestKind::Connect, false),
        (RequestKind::Connect, true),
    ] {
        let request = terminal_request(kind)?;
        let (_, prepare) = check(native.start(request.clone(), 0))?;
        let Work::Prepare(ticket) = prepare.work else {
            return Err("prepare".into());
        };
        assert_eq!(PrivateTerminal::capture(&native, ticket), Err(Error::STALE));
        let failed = if timeout {
            check(native.expire(ticket, 1000))?
        } else {
            check(native.prepared(ticket, false, 1))?
        };
        let Work::Drain(drain, retirement) = failed.work else {
            return Err("drain".into());
        };
        assert!(!retirement.transmit && !retirement.connected);
        assert!(native.prepared(ticket, true, 2).is_err());
        let terminal = check(PrivateTerminal::capture(&native, drain))?;
        // A late drain deadline cannot resurrect the rejected preparation.
        let recovery = check(native.expire(drain, 3000))?;
        assert_eq!(recovery.work, Work::Recover(drain));
        assert_eq!(check(PrivateTerminal::capture(&native, drain))?, terminal);
        let done = check(native.drained(drain, 3001))?;
        assert_eq!(done.work, Work::None);
        assert!(native.current().is_none());
        let notice = done.notice.ok_or("terminal notice")?;
        let wrong = mlme::Notice::Disconnected(
            ticket.connection(),
            mlme::Retirement {
                cause: mlme::Cause::Lost,
                ..retirement
            },
        );
        assert_eq!(
            terminal.encode(wrong, mlme, Encoding::new(&mut [0; 256], 0, false)),
            Err(Error::STALE)
        );
        assert!(native.drained(drain, 3002).is_err());
        let mut output = [0xaa; 256];
        let event = check(terminal.encode(notice, mlme, Encoding::new(&mut output, 0, false)))?;
        multicast(event);
        let expected = private_failure_message(mlme, kind, timeout)?;
        assert_message(&output[..event.length], &expected)?;
        exposed_prepare_requires_terminal_tx(&mut native, request)?;
    }
    Ok(())
}

fn private_failure_message(
    mlme: Mlme,
    kind: wireless_mac80211::mlme::RequestKind,
    timeout: bool,
) -> Test<Vec<u8>> {
    use wireless_mac80211::mlme::RequestKind;
    let mut expected = header(
        mlme,
        if kind == RequestKind::Authenticate {
            u::NL80211_CMD_AUTHENTICATE
        } else {
            u::NL80211_CMD_CONNECT
        },
    )?;
    attr(&mut expected, u::NL80211_ATTR_MAC, &PEER)?;
    if kind == RequestKind::Connect {
        attr(
            &mut expected,
            u::NL80211_ATTR_STATUS_CODE,
            &1u16.to_ne_bytes(),
        )?;
        if timeout {
            attr(&mut expected, u::NL80211_ATTR_TIMED_OUT, &[])?;
            attr(
                &mut expected,
                u::NL80211_ATTR_TIMEOUT_REASON,
                &0u32.to_ne_bytes(),
            )?;
        }
    } else {
        attr(&mut expected, u::NL80211_ATTR_TIMED_OUT, &[])?;
    }
    Ok(expected)
}

fn exposed_prepare_requires_terminal_tx(
    native: &mut wireless_mac80211::mlme::Station,
    request: wireless_mac80211::mlme::Request,
) -> Test {
    use wireless_cfg80211::runtime::connection::{PrivateTerminal, Terminal};
    use wireless_mac80211::mlme::{self, Work};
    // Once the peer was prepared and a terminal management TX is
    // required, even an expired drain cannot use the private encoder.
    let split = request.kind == mlme::RequestKind::Authenticate;
    let mut frame = [0; 26];
    check(mlme::wire::disconnect_frame(
        &request.target,
        mlme::wire::DisconnectKind::Deauthentication,
        3,
        &mut frame,
    ))?;
    let (id, started) = check(native.start(request, 4000))?;
    let Work::Prepare(ticket) = started.work else {
        return Err("prepare".into());
    };
    check(native.prepared(ticket, true, 4001))?;
    let exposed = check(native.disconnect(
        id,
        mlme::wire::DisconnectKind::Deauthentication,
        3,
        true,
        4002,
    ))?;
    let Work::Drain(drain, retirement) = exposed.work else {
        return Err("exposed drain".into());
    };
    assert!(retirement.transmit);
    assert_eq!(PrivateTerminal::capture(native, drain), Err(Error::STALE));
    assert_eq!(
        check(native.expire(drain, 5002))?.work,
        Work::Recover(drain)
    );
    assert_eq!(PrivateTerminal::capture(native, drain), Err(Error::STALE));
    let terminal = check(Terminal::capture(native, drain, false))?;
    let notice = check(native.drained(drain, 5003))?.notice.ok_or("notice")?;
    if split {
        let mlme = interface()?;
        let mut bytes = [0; 256];
        let event = check(terminal.encode(
            notice,
            mlme,
            Some((drain, &frame)),
            Encoding::new(&mut bytes, 0, false),
        ))?;
        multicast(event);
        let mut expected = header(mlme, u::NL80211_CMD_DEAUTHENTICATE)?;
        attr(&mut expected, u::NL80211_ATTR_FRAME, &frame)?;
        assert_message(&bytes[..event.length], &expected)?;
        for offset in [0, 4, 10, 16, 24] {
            let mut wrong = frame;
            wrong[offset] ^= 0x10;
            assert_eq!(
                terminal.encode(
                    notice,
                    mlme,
                    Some((drain, &wrong)),
                    Encoding::new(&mut bytes, 0, false),
                ),
                Err(Error::STALE)
            );
        }
        assert_eq!(
            terminal.encode(
                notice,
                mlme,
                Some((ticket, &frame)),
                Encoding::new(&mut bytes, 0, false),
            ),
            Err(Error::STALE)
        );
    }
    Ok(())
}

fn ap_frame(receiver: [u8; 6], subtype: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    bytes[0] = subtype << 4;
    bytes[4..10].copy_from_slice(&receiver);
    bytes[10..16].copy_from_slice(&PEER);
    bytes[16..22].copy_from_slice(&PEER);
    bytes.extend_from_slice(body);
    bytes
}

fn receive_from_ap(
    native: &mut wireless_mac80211::mlme::Station,
    source: wireless_mac80211::mlme::RxLink,
    frame: &[u8],
    now: u64,
) -> Test<wireless_mac80211::mlme::Work> {
    use wireless_ieee80211::{frame::Frame, management::Header};
    use wireless_mac80211::{mlme::topology::Scratch, pmf::Admitted};
    let admitted = Admitted {
        header: check(Header::parse(check(Frame::parse(frame))?))?,
        wire_header: &frame[..24],
        body: &frame[24..],
        proof: None,
    };
    let mut scratch = Scratch {
        multi_link: &mut [0; 2048],
        profile: &mut [0; 1024],
    };
    Ok(check(native.receive(source, &admitted, &mut scratch, now))?.work)
}

fn connected_split_station() -> Test<(
    wireless_mac80211::mlme::Station,
    wireless_mac80211::mlme::RxLink,
)> {
    use wireless_mac80211::mlme::{RequestKind, RxLink, Security, Work};
    let mut native = terminal_station()?;
    let request = terminal_request(RequestKind::Authenticate)?;
    let target = request.target;
    let (connection, effect) = check(native.start(request, 0))?;
    let source = RxLink {
        connection,
        lifetime: NS,
        id: 0,
    };
    let Work::Prepare(prep) = effect.work else {
        return Err("prepare".into());
    };
    check(native.prepared(prep, true, 1))?;
    let auth = ap_frame(ADDRESS, 11, &[0, 0, 2, 0, 0, 0]);
    let Work::MarkAuthenticated(mark) = receive_from_ap(&mut native, source, &auth, 2)? else {
        return Err("authenticate".into());
    };
    check(native.authenticated(mark, true, 3))?;
    let Work::PrepareAssociation(prepare) =
        check(native.associate(connection, &target, Security::Open, None, 4))?.work
    else {
        return Err("associate".into());
    };
    check(native.association_prepared(prepare, true, 5))?;
    let resp = ap_frame(ADDRESS, 1, &[1, 0, 0, 0, 7, 0xc0]);
    let Work::InstallAssociation(install, _) = receive_from_ap(&mut native, source, &resp, 6)?
    else {
        return Err("association response".into());
    };
    let Work::SetPort(port, true) = check(native.installed(install, true, 7))?.work else {
        return Err("open port".into());
    };
    check(native.port_result(port, true, 8))?;
    Ok((native, source))
}

#[test]
fn split_ap_disconnect_preserves_the_received_frame_after_the_peer_drains() -> Test {
    use wireless_cfg80211::runtime::connection::Terminal;
    use wireless_mac80211::mlme::Work;
    for (subtype, receiver, command) in [
        (12, ADDRESS, u::NL80211_CMD_DEAUTHENTICATE),
        (10, [0xff; 6], u::NL80211_CMD_DISASSOCIATE),
    ] {
        let mlme = interface()?;
        let (mut native, source) = connected_split_station()?;
        let frame = ap_frame(receiver, subtype, &[4, 0, 221, 2, 1, 2]);
        let Work::Drain(drain, retirement) = receive_from_ap(&mut native, source, &frame, 9)?
        else {
            return Err("peer disconnect".into());
        };
        assert!(retirement.connected && !retirement.transmit);
        let terminal = check(Terminal::capture(&native, drain, true))?;
        let notice = check(native.drained(drain, 10))?.notice.ok_or("notice")?;
        let mut bytes = [0; 256];
        let event = check(terminal.encode(
            notice,
            mlme,
            Some((drain, &frame)),
            Encoding::new(&mut bytes, 0, false),
        ))?;
        multicast(event);
        let mut expected = header(mlme, command)?;
        attr(&mut expected, u::NL80211_ATTR_FRAME, &frame)?;
        assert_message(&bytes[..event.length], &expected)?;
        let mut reversed = frame;
        reversed[4..10].copy_from_slice(&PEER);
        reversed[10..16].copy_from_slice(&ADDRESS);
        assert_eq!(
            terminal.encode(
                notice,
                mlme,
                Some((drain, &reversed)),
                Encoding::new(&mut bytes, 0, false),
            ),
            Err(Error::STALE)
        );
    }
    Ok(())
}
