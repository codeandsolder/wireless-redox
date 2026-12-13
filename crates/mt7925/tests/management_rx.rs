// SPDX-License-Identifier: GPL-2.0-only
//! Actual native registry revisions and shared MLME frame admission.
use core::{
    fmt::Debug,
    num::{NonZeroU32, NonZeroU64},
};
use wireless_ieee80211::{
    channel::{Band, Channel},
    frame::Frame,
    management::Header,
};
use wireless_mac80211::{
    mlme::{self, AuthOwner, Effect, RequestKind, Security, Work, topology},
    pmf::Admitted,
    rx_fragments::PacketNumber,
    rx_security::{BipAlgorithm, BipKeys, Install, Outcome as KeyOutcome, Proof, Scope, Traffic},
};
use wireless_mt7925::{
    mac_rx::{Aggregate, Metadata, Payload, Security as RxSecurity},
    management_rx::{Binding, Capture, Error, Source},
    rx_admission::Link,
    rx_normalize::{Context, Format},
    session::Epoch,
    station::{Operation, Outcome, Registry},
    status::Station,
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const PEER: NonZeroU64 = NonZeroU64::MIN.saturating_add(100);
const LIFETIME: NonZeroU64 = NonZeroU64::MIN.saturating_add(200);
const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];
const REMOTE: [u8; 6] = [2, 6, 7, 8, 9, 10];
const CHANNEL: Channel = Channel {
    band: Band::Ghz5,
    number: 36,
};
const FORMAT: Format = Format::Native { restored_iv: false };
type TestResult<T = ()> = Result<T, String>;

fn check<T, E: Debug>(result: Result<T, E>) -> TestResult<T> {
    result.map_err(|error| format!("{error:?}"))
}
fn active(registry: &mut Registry, station: Station) -> TestResult {
    let ticket = check(registry.begin(station, Operation::Install))?;
    check(registry.complete(ticket, Outcome::Accepted))?;
    check(registry.activate(station))
}
fn fixture() -> TestResult<(Registry, Station, Link, mlme::Station, mlme::Ticket)> {
    fixture_with(AuthOwner::Open, RequestKind::Connect)
}
fn fixture_with(
    authentication: AuthOwner,
    kind: RequestKind,
) -> TestResult<(Registry, Station, Link, mlme::Station, mlme::Ticket)> {
    let mut registry = Registry::new(EPOCH);
    let interface = check(registry.reserve_interface())?;
    active(&mut registry, interface)?;
    let physical = check(registry.reserve_peer(interface, PEER, 0, LIFETIME))?;
    active(&mut registry, physical)?;
    assert_ne!(physical.incarnation, LIFETIME);
    let link = Link {
        station: physical,
        peer: PEER,
        id: 0,
        lifetime: LIFETIME,
        revision: NonZeroU64::MIN,
        addresses: Context {
            local: LOCAL,
            peer: REMOTE,
            bssid: REMOTE,
        },
    };
    let mut native = mlme::Station::new(
        NonZeroU64::MIN,
        mlme::Timing {
            reports_ack: true,
            firmware_sme: false,
            driver_ms: NonZeroU32::MIN.saturating_add(999),
            external_ms: NonZeroU32::MIN.saturating_add(999),
            firmware_ms: NonZeroU32::MIN.saturating_add(999),
        },
    );
    check(native.up())?;
    let (_, effect) = check(native.start(
        mlme::Request {
            target: check(topology::Target::single(topology::Link {
                lifetime: LIFETIME,
                local: topology::Address::new(LOCAL).ok_or("local")?,
                peer: topology::Address::new(REMOTE).ok_or("remote")?,
                channel: CHANNEL,
            }))?,
            peer_lifetime: PEER,
            ssid: mlme::Ssid::new(b"network").ok_or("ssid")?,
            authentication,
            kind,
            security: Security::Controlled,
        },
        0,
    ))?;
    let Work::Prepare(ticket) = effect.work else {
        return Err("prepare".into());
    };
    Ok((registry, interface, link, native, ticket))
}
const fn metadata(link: Link) -> Metadata {
    Metadata {
        wire_bytes: 64,
        wlan: link.station.wlan,
        band_index: 0,
        channel: CHANNEL,
        address_type: 1,
        security: RxSecurity {
            cipher: 0,
            key: 0,
            decrypted: false,
            icv_error: false,
            tkip_mic_error: false,
            pn: None,
        },
        raw: [0; 8],
        header: None,
        timestamp: None,
        phy: None,
        channel_vector: None,
        aggregate: Aggregate::None,
        payload: Payload::Native {
            pad: None,
            ccmp_iv: false,
        },
        offset: 32,
        length: 32,
    }
}
fn frame(subtype: u8, group: bool, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    bytes[0] = subtype << 4;
    bytes[4..10].copy_from_slice(if group { &[255; 6] } else { &LOCAL });
    bytes[10..16].copy_from_slice(&REMOTE);
    bytes[16..22].copy_from_slice(&REMOTE);
    bytes.extend(body);
    bytes
}
fn admitted(bytes: &[u8], proof: Option<Proof>) -> TestResult<Admitted<'_>> {
    let parsed = check(Frame::parse(bytes))?;
    Ok(Admitted {
        header: check(Header::parse(parsed))?,
        wire_header: parsed.header(),
        body: parsed.body(),
        proof,
    })
}
fn receive(
    binding: Binding,
    capture: Capture,
    native: &mut mlme::Station,
    frame: &Admitted<'_>,
    now: u64,
) -> Result<Effect, Error> {
    binding.receive(
        capture,
        native,
        frame,
        &mut topology::Scratch {
            multi_link: &mut [0; 2048],
            profile: &mut [0; 1024],
        },
        now,
    )
}
fn capture(source: Source, link: Link, bytes: &[u8]) -> TestResult<Capture> {
    let header = check(Frame::parse(bytes))?.header();
    check(Capture::new(source, EPOCH, &metadata(link), FORMAT, header))
}

#[test]
fn authentication_routes_before_data_association_and_rejects_stale_sources() -> TestResult {
    let (mut registry, interface, link, mut native, prep) = fixture()?;
    let old = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(old, interface, &native))?;
    assert!(matches!(
        check(native.prepared(prep, true, 1))?.work,
        Work::SendAuthentication(_)
    ));
    let auth = frame(11, false, &[0, 0, 2, 0, 0, 0]);
    let original = capture(old, link, &auth)?;
    let mut wrong_channel = metadata(link);
    wrong_channel.channel.number = 40;
    let wrong = check(Capture::new(
        old,
        EPOCH,
        &wrong_channel,
        FORMAT,
        &auth[..24],
    ))?;
    let plain = admitted(&auth, None)?;
    assert_eq!(
        receive(binding, wrong, &mut native, &plain, 2),
        Err(Error::Channel)
    );
    let mut damaged = metadata(link);
    damaged.raw[3] |= 1 << 24;
    assert_eq!(
        Capture::new(old, EPOCH, &damaged, FORMAT, &auth[..24]),
        Err(Error::Hardware)
    );
    assert_eq!(
        Capture::new(old, EPOCH, &metadata(link), Format::Ethernet, &auth[..24]),
        Err(Error::Hardware)
    );
    let mut substituted = auth.clone();
    substituted[22] = 0x10;
    assert_eq!(
        receive(
            binding,
            original,
            &mut native,
            &admitted(&substituted, None)?,
            2
        ),
        Err(Error::Header)
    );

    let mut encrypted = auth.clone();
    encrypted[1] |= 0x40;
    assert_eq!(
        receive(
            binding,
            capture(old, link, &encrypted)?,
            &mut native,
            &admitted(&encrypted, None)?,
            2
        ),
        Err(Error::Protection)
    );

    // Reopen the same physical station with a new native activation and
    // RX revision. A late frame from the old admission cannot move MLME.
    check(registry.close(link.station))?;
    assert_eq!(old.check(&registry, link), Err(Error::Stale));
    check(registry.cancel_close(link.station))?;
    check(registry.activate(link.station))?;
    let reopened = Link {
        revision: link.revision.saturating_add(1),
        ..link
    };
    assert_eq!(old.check(&registry, reopened), Err(Error::Stale));
    assert_eq!(
        Source::new(
            &registry,
            Link {
                lifetime: LIFETIME.saturating_add(1),
                ..reopened
            }
        ),
        Err(Error::Stale)
    );
    let source = check(Source::new(&registry, reopened))?;
    let current = check(Binding::new(source, interface, &native))?;
    assert_eq!(
        receive(current, original, &mut native, &plain, 2),
        Err(Error::Stale)
    );
    assert!(matches!(
        check(receive(
            current,
            capture(source, reopened, &auth)?,
            &mut native,
            &plain,
            2
        ))?
        .work,
        Work::MarkAuthenticated(_)
    ));
    Ok(())
}

fn proof(scope: Scope) -> TestResult<Proof> {
    let mut keys = check(BipKeys::new_management(scope, true))?;
    let mut proposed = Some([0x42; 16]);
    let mut retired = None;
    let Install::Program(op) =
        check(keys.stage(4, BipAlgorithm::Cmac128, None, &mut proposed, &mut retired))?
    else {
        return Err("key program".into());
    };
    check(keys.finish_install(op, KeyOutcome::Accepted))?;
    let replay = check(keys.preflight(
        op.identity(),
        Traffic::Management,
        &[PacketNumber::new(1).ok_or("PN")?],
    ))?;
    // The test supplies trusted cryptographic admission at the same
    // boundary as the real PMF provider, not an RXD decrypted flag.
    check(keys.commit_authenticated(replay))
}

#[test]
fn group_management_replay_uses_shared_link_not_wcid_lifetime() -> TestResult {
    let (registry, interface, link, mut native, prep) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(source, interface, &native))?;
    check(native.prepared(prep, true, 1))?;
    let auth = frame(11, false, &[0, 0, 2, 0, 0, 0]);
    let Work::MarkAuthenticated(mark) = check(receive(
        binding,
        capture(source, link, &auth)?,
        &mut native,
        &admitted(&auth, None)?,
        2,
    ))?
    .work
    else {
        return Err("auth".into());
    };
    check(native.authenticated(mark, true, 3))?;
    let assoc = frame(1, false, &[1, 0, 0, 0, 7, 0xc0]);
    let Work::InstallAssociation(install, _) = check(receive(
        binding,
        capture(source, link, &assoc)?,
        &mut native,
        &admitted(&assoc, None)?,
        4,
    ))?
    .work
    else {
        return Err("association".into());
    };
    check(native.installed(install, true, 5))?;
    assert!(native.connected());
    let deauth = frame(12, true, &[3, 0]);
    let original = capture(source, link, &deauth)?;
    let wrong = proof(Scope::Group {
        peer: PEER,
        link: link.station.incarnation,
    })?;
    assert!(matches!(
        receive(
            binding,
            original,
            &mut native,
            &admitted(&deauth, Some(wrong))?,
            6
        ),
        Err(Error::Mlme(mlme::Error::Stale))
    ));
    assert!(native.connected());
    let right = proof(Scope::Group {
        peer: PEER,
        link: LIFETIME,
    })?;
    assert!(matches!(
        check(receive(
            binding,
            original,
            &mut native,
            &admitted(&deauth, Some(right))?,
            6
        ))?
        .work,
        Work::Drain(_, _)
    ));
    assert!(!native.connected());
    Ok(())
}

fn tx_frame(subtype: u8, body: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = vec![0; 24];
    check(mlme::wire::write_header(&mut bytes, subtype, LOCAL, REMOTE))?;
    bytes.extend(body);
    Ok(bytes)
}

#[test]
fn management_tx_slot_survives_timeout_and_qualified_terminal_retirement() -> TestResult {
    use wireless_mt7925::management_tx::{Error as TxError, Receipt, Slot, Terminal};
    let (registry, interface, link, mut native, prep) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(source, interface, &native))?;
    assert!(Receipt::new(binding, &native, prep).is_err());
    let Work::SendAuthentication(first) = check(native.prepared(prep, true, 1))?.work else {
        return Err("auth".into());
    };
    let receipt = check(Receipt::new(binding, &native, first))?;
    let frame = tx_frame(11, &[0, 0, 1, 0, 0, 0])?;
    let mut slot = Slot::default();
    let mut foreign = frame.clone();
    foreign[10] ^= 4;
    assert_eq!(
        slot.reserve(receipt, binding, &native, &foreign),
        Err(TxError::Frame)
    );
    let mut wrong = frame.clone();
    wrong[26] = 2;
    assert_eq!(
        slot.reserve(receipt, binding, &native, &wrong),
        Err(TxError::Frame)
    );
    check(slot.reserve(receipt, binding, &native, &frame))?;
    assert_eq!(
        slot.finish(receipt, Terminal::Physical { ack: Some(true) }),
        Err(TxError::Phase)
    );
    check(slot.arm(receipt, binding, &mut native))?;
    assert!(slot.arm(receipt, binding, &mut native).is_err());
    check(slot.rollback(receipt, &mut native))?;
    check(slot.arm(receipt, binding, &mut native))?;
    let (_, deadline) = native.deadline().ok_or("deadline")?;
    let Work::SendAuthentication(next) = check(native.expire(first, deadline))?.work else {
        return Err("retry".into());
    };
    let retry = check(Receipt::new(binding, &native, next))?;
    assert!(slot.validate(receipt, binding, &native).is_err());
    assert_eq!(
        slot.reserve(retry, binding, &native, &frame),
        Err(TxError::Busy)
    );
    // A real late ACK joins the old physical allocation, but cannot
    // acknowledge the new logical transmission.
    check(slot.finish(receipt, Terminal::Physical { ack: Some(true) }))?;
    assert!(native.tx_status(first, true, deadline).is_err());
    check(slot.reserve(retry, binding, &native, &frame))?;
    assert_eq!(
        slot.finish(receipt, Terminal::Physical { ack: Some(false) }),
        Err(TxError::Stale)
    );
    check(slot.arm(retry, binding, &mut native))?;
    check(slot.finish(retry, Terminal::Physical { ack: Some(true) }))?;
    check(native.tx_status(next, true, deadline))?;
    assert!(!slot.occupied());
    assert!(Receipt::new(binding, &native, next).is_err());
    Ok(())
}

#[test]
fn split_tx_rollback_restores_prepublication_state() -> TestResult {
    use wireless_mac80211::mlme::{policy::Algorithm, wire::Auth};
    use wireless_mt7925::management_tx::{Receipt, Slot, Terminal};
    let (registry, interface, link, mut native, prep) = fixture_with(
        AuthOwner::External(Algorithm::SAE),
        RequestKind::Authenticate,
    )?;
    let binding = check(Binding::new(
        check(Source::new(&registry, link))?,
        interface,
        &native,
    ))?;
    let Work::SplitAuthentication(exchange, _) = check(native.prepared(prep, true, 1))?.work else {
        return Err("exchange".into());
    };
    let auth = Auth {
        algorithm: Algorithm::SAE,
        transaction: 1,
        status: 0,
        data: &[7, 9],
    };
    let Work::SendExternalAuthentication(_, tx) =
        check(native.split_transmit(exchange, auth, &[], 2))?.work
    else {
        return Err("tx".into());
    };
    let receipt = check(Receipt::new(binding, &native, tx))?;
    let bytes = tx_frame(11, &[3, 0, 1, 0, 0, 0, 7, 9])?;
    let mut slot = Slot::default();
    check(slot.reserve(receipt, binding, &native, &bytes))?;
    check(slot.arm(receipt, binding, &mut native))?;
    check(slot.rollback(receipt, &mut native))?;
    assert!(native.tx_status(tx, true, 3).is_err());
    check(slot.arm(receipt, binding, &mut native))?;
    check(slot.finish(receipt, Terminal::Physical { ack: Some(false) }))?;
    let Work::RetrySplitAuthentication(_, previous, next) =
        check(native.tx_status(tx, false, 4))?.work
    else {
        return Err("retry".into());
    };
    assert_eq!(previous, tx);
    let next = check(Receipt::new(binding, &native, next))?;
    check(slot.reserve(next, binding, &native, &bytes))?;
    check(slot.arm(next, binding, &mut native))?;
    check(slot.finish(next, Terminal::Physical { ack: Some(true) }))?;
    let wireless_mt7925::management_tx::Operation::Mlme { ticket, .. } = next.operation() else {
        return Err("MLME receipt".into());
    };
    check(native.tx_status(ticket, true, 5))?;
    assert!(Receipt::new(binding, &native, ticket).is_err());
    Ok(())
}

#[test]
fn association_tx_is_bound_to_the_actual_request_subtype_and_ies() -> TestResult {
    use wireless_mt7925::management_tx::{Receipt, Slot, Terminal};
    let (registry, interface, link, mut native, prep) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(source, interface, &native))?;
    check(native.prepared(prep, true, 1))?;
    let auth = frame(11, false, &[0, 0, 2, 0, 0, 0]);
    let Work::MarkAuthenticated(mark) = check(receive(
        binding,
        capture(source, link, &auth)?,
        &mut native,
        &admitted(&auth, None)?,
        2,
    ))?
    .work
    else {
        return Err("mark".into());
    };
    let Work::SendAssociation(ticket, None) = check(native.authenticated(mark, true, 3))?.work
    else {
        return Err("association".into());
    };
    let receipt = check(Receipt::new(binding, &native, ticket))?;
    assert!(
        receipt
            .check_frame(&tx_frame(2, &[1, 0, 1, 0, 2, 0, 0, 0, 0, 1])?)
            .is_err()
    );
    assert!(
        receipt
            .check_frame(&tx_frame(0, &[1, 0, 1, 0, 0, 3, 1])?)
            .is_err()
    );
    let bytes = tx_frame(0, &[1, 0, 1, 0, 0, 3, b'a', b'p', b'1'])?;
    let mut slot = Slot::default();
    check(slot.reserve(receipt, binding, &native, &bytes))?;
    check(slot.arm(receipt, binding, &mut native))?;
    check(slot.finish(receipt, Terminal::Physical { ack: Some(true) }))?;
    check(native.tx_status(ticket, true, 4))?;
    Ok(())
}

#[test]
fn fils_association_requires_a_protected_transport() -> TestResult {
    use wireless_mac80211::mlme::policy::Algorithm;
    use wireless_mt7925::management_tx::{Error, Receipt};

    for algorithm in 4..=6 {
        let (registry, interface, link, mut native, prepare) = fixture_with(
            AuthOwner::External(Algorithm::from_wire(algorithm)),
            RequestKind::Connect,
        )?;
        let Work::ExternalAuthentication(exchange, _) =
            check(native.prepared(prepare, true, 1))?.work
        else {
            return Err("external authentication".into());
        };
        let Work::MarkAuthenticated(mark) =
            check(native.external_result(exchange, Ok(()), 2))?.work
        else {
            return Err("mark authenticated".into());
        };
        let Work::SendAssociation(ticket, _) = check(native.authenticated(mark, true, 3))?.work
        else {
            return Err("association".into());
        };
        let binding = check(Binding::new(
            check(Source::new(&registry, link))?,
            interface,
            &native,
        ))?;
        assert_eq!(
            Receipt::new(binding, &native, ticket),
            Err(Error::Protection)
        );
    }
    Ok(())
}

use wireless_ieee80211::ranging::Parameters;
use wireless_mac80211::telemetry::{Clock, Scope as TelemetryScope};
use wireless_mt7925::{
    ftm::ingress,
    management_tx::{Error as TxError, Ftm, FtmRequest, Receipt, Slot, Terminal},
    session::CommandAdmission,
};

fn ftm_associated() -> TestResult<(mlme::Station, Binding, Slot, Receipt, Ftm)> {
    let (registry, interface, link, mut native, prep) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(source, interface, &native))?;
    let Work::SendAuthentication(auth_ticket) = check(native.prepared(prep, true, 1))?.work else {
        return Err("auth".into());
    };
    let auth_receipt = check(Receipt::new(binding, &native, auth_ticket))?;
    let auth_frame = tx_frame(11, &[0, 0, 1, 0, 0, 0])?;
    let mut slot = Slot::default();
    check(slot.reserve(auth_receipt, binding, &native, &auth_frame))?;
    check(slot.arm(auth_receipt, binding, &mut native))?;
    let auth = frame(11, false, &[0, 0, 2, 0, 0, 0]);
    let Work::MarkAuthenticated(mark) = check(receive(
        binding,
        capture(source, link, &auth)?,
        &mut native,
        &admitted(&auth, None)?,
        2,
    ))?
    .work
    else {
        return Err("mark".into());
    };
    check(native.authenticated(mark, true, 3))?;
    let assoc = frame(1, false, &[1, 0, 0, 0, 7, 0xc0]);
    let Work::InstallAssociation(install, _) = check(receive(
        binding,
        capture(source, link, &assoc)?,
        &mut native,
        &admitted(&assoc, None)?,
        4,
    ))?
    .work
    else {
        return Err("association".into());
    };
    check(native.installed(install, true, 5))?;

    let session = ingress::Session {
        epoch: EPOCH,
        scope: TelemetryScope {
            device: EPOCH.device,
            radio: NonZeroU64::MIN,
            interface: Some(binding.rx().connection.interface()),
            link: Some(LIFETIME),
            peer: Some(PEER),
        },
        channel_generation: NonZeroU64::MIN,
        serial: NonZeroU64::MIN,
        channel: CHANNEL,
        local: topology::Address::new(LOCAL).ok_or("local")?,
        peer: topology::Address::new(REMOTE).ok_or("peer")?,
        bssid: Some(REMOTE),
        clock: Clock {
            domain: NonZeroU64::MIN,
            hz: NonZeroU64::new(1_000_000_000).ok_or("clock")?,
        },
    };
    let mut gate = CommandAdmission::new(EPOCH);
    let command = check(gate.reserve_ftm(EPOCH, session.serial))?;
    let operation = FtmRequest::Start(Parameters::from_wire([
        0x00, 0xb0, 0xff, 0x02, 0x2d, 0x86, 0x24, 0, 0,
    ]));
    let request = Ftm {
        session,
        command,
        request: NonZeroU64::MIN,
        operation,
    };
    Ok((native, binding, slot, auth_receipt, request))
}

#[test]
fn ftm_requires_exact_associated_identity_and_request_bytes() -> TestResult {
    let (native, binding, mut slot, auth_receipt, request) = ftm_associated()?;
    let session = request.session;
    for altered in [
        ingress::Session {
            serial: session.serial.saturating_add(1),
            ..session
        },
        ingress::Session {
            channel_generation: session.channel_generation,
            channel: Channel {
                number: 40,
                ..CHANNEL
            },
            ..session
        },
        ingress::Session {
            scope: TelemetryScope {
                link: Some(LIFETIME.saturating_add(1)),
                ..session.scope
            },
            ..session
        },
        ingress::Session {
            scope: TelemetryScope {
                peer: Some(PEER.saturating_add(1)),
                ..session.scope
            },
            ..session
        },
        ingress::Session {
            bssid: Some(LOCAL),
            ..session
        },
    ] {
        assert_eq!(
            Receipt::ftm(
                binding,
                &native,
                Ftm {
                    session: altered,
                    ..request
                }
            ),
            Err(TxError::Stale)
        );
    }
    let receipt = check(Receipt::ftm(binding, &native, request))?;
    check(slot.finish(auth_receipt, Terminal::Physical { ack: Some(true) }))?;
    let mut body = [0; 14];
    let bytes = tx_frame(13, check(request.operation.write(&mut body))?)?;
    let mut wrong = bytes.clone();
    wrong[26] = 0;
    assert_eq!(
        slot.reserve(receipt, binding, &native, &wrong),
        Err(TxError::Frame)
    );
    let mut wrong = bytes.clone();
    wrong[28] ^= 1;
    assert_eq!(
        slot.reserve(receipt, binding, &native, &wrong),
        Err(TxError::Frame)
    );
    let mut wrong = bytes.clone();
    wrong.extend_from_slice(&[0, 0]);
    assert_eq!(
        slot.reserve(receipt, binding, &native, &wrong),
        Err(TxError::Frame)
    );
    let mut wrong = bytes.clone();
    wrong[1] |= 4;
    assert_eq!(
        slot.reserve(receipt, binding, &native, &wrong),
        Err(TxError::Frame)
    );
    check(slot.reserve(receipt, binding, &native, &bytes))?;
    Ok(())
}

#[test]
fn ftm_uses_original_management_slot_and_retains_exact_terminal() -> TestResult {
    let (mut native, binding, mut slot, auth_receipt, request) = ftm_associated()?;
    let receipt = check(Receipt::ftm(binding, &native, request))?;
    let mut body = [0; 14];
    let bytes = tx_frame(13, check(request.operation.write(&mut body))?)?;
    assert_eq!(
        slot.reserve(receipt, binding, &native, &bytes),
        Err(TxError::Busy)
    );
    check(slot.finish(auth_receipt, Terminal::Physical { ack: Some(true) }))?;
    check(slot.reserve(receipt, binding, &native, &bytes))?;
    assert_eq!(
        slot.finish(receipt, Terminal::Physical { ack: None }),
        Err(TxError::Phase)
    );
    check(slot.arm(receipt, binding, &mut native))?;
    check(slot.rollback(receipt, &mut native))?;
    check(slot.arm(receipt, binding, &mut native))?;
    assert_eq!(slot.take_ftm(receipt), Ok(None));
    let next = check(Receipt::ftm(
        binding,
        &native,
        Ftm {
            request: NonZeroU64::MIN.saturating_add(1),
            operation: FtmRequest::Stop,
            ..request
        },
    ))?;
    let stop = tx_frame(13, &[4, 32, 0])?;
    assert_eq!(
        slot.reserve(next, binding, &native, &stop),
        Err(TxError::Busy)
    );
    assert_eq!(slot.finish(next, Terminal::Fenced), Err(TxError::Stale));
    check(slot.finish(receipt, Terminal::Physical { ack: None }))?;
    assert_eq!(slot.take_ftm(next), Err(TxError::Stale));
    assert_eq!(
        slot.reserve(next, binding, &native, &stop),
        Err(TxError::Busy)
    );
    let terminal = check(slot.take_ftm(receipt))?.ok_or("completion")?;
    assert_eq!(terminal.receipt, receipt);
    assert_eq!(terminal.terminal, Terminal::Physical { ack: None });
    assert!(native.connected());
    assert_eq!(slot.take_ftm(receipt), Err(TxError::Stale));
    check(slot.reserve(next, binding, &native, &stop))?;
    check(slot.finish(next, Terminal::NeverVisible))?;
    assert_eq!(
        check(slot.take_ftm(next))?
            .ok_or("stop completion")?
            .terminal,
        Terminal::NeverVisible
    );
    assert!(!slot.occupied());
    let fenced = check(Receipt::ftm(
        binding,
        &native,
        Ftm {
            request: NonZeroU64::MIN.saturating_add(2),
            operation: FtmRequest::Continue,
            ..request
        },
    ))?;
    let continued = tx_frame(13, &[4, 32, 1])?;
    check(slot.reserve(fenced, binding, &native, &continued))?;
    check(slot.arm(fenced, binding, &mut native))?;
    assert_eq!(
        slot.finish(fenced, Terminal::NeverVisible),
        Err(TxError::Phase)
    );
    check(slot.finish(fenced, Terminal::Fenced))?;
    assert_eq!(
        check(slot.take_ftm(fenced))?.ok_or("fence")?.terminal,
        Terminal::Fenced
    );
    assert!(!slot.occupied());
    Ok(())
}
