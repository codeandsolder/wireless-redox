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
    rx_security::{
        BipAlgorithm, BipKeys, Install, KeyTables, Outcome as KeyOutcome, Proof, Scope, Traffic,
    },
};
use wireless_mt7925::{
    mac_rx::{Aggregate, Metadata, Payload, Security as RxSecurity},
    management_rx::{Binding, Capture, Error, IntegrityEpochs, Source},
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
        interface_wlan: interface.wlan,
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
        wireless_mt7925::management_tx::timing(
            NonZeroU32::MIN.saturating_add(999),
            NonZeroU32::MIN.saturating_add(999),
        ),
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
const EMPTY_KEYS: KeyTables<'static, [u8; 16]> = KeyTables {
    pairwise: None,
    group: None,
};

fn capture_rx<K>(
    source: Source,
    rx: &Metadata,
    bytes: &[u8],
    keys: &KeyTables<'_, K>,
) -> Result<Capture, Error> {
    let header = Frame::parse(bytes).map_err(|_| Error::Header)?.header();
    Capture::new(
        source,
        EPOCH,
        rx,
        FORMAT,
        header,
        keys,
        IntegrityEpochs::default(),
    )
}

fn capture(source: Source, link: Link, bytes: &[u8]) -> TestResult<Capture> {
    check(capture_rx(source, &metadata(link), bytes, &EMPTY_KEYS))
}

const fn parent_beacon_metadata(interface: Station, link: Link) -> Metadata {
    Metadata {
        wlan: interface.wlan,
        address_type: 3,
        ..metadata(link)
    }
}

#[test]
fn parent_beacon_retains_original_descriptor_and_live_peer() -> TestResult {
    let (mut registry, interface, link, mut native, prep) = fixture()?;
    let rx = parent_beacon_metadata(interface, link);
    let bytes = frame(8, true, &[0; 12]);
    let source = check(Source::interface_beacon(
        &registry,
        EPOCH,
        &rx,
        &bytes[..24],
        core::iter::once(link),
    ))?;
    assert_eq!(source, check(Source::new(&registry, link))?);
    let captured = check(capture_rx(source, &rx, &bytes, &EMPTY_KEYS))?;
    assert_eq!(captured.descriptor(), interface);
    assert_eq!(capture(source, link, &bytes)?.descriptor(), link.station);
    let binding = check(Binding::new(source, interface, &native))?;
    establish(binding, source, link, &mut native, prep)?;
    assert_eq!(
        check(receive(
            binding,
            captured,
            &mut native,
            &admitted(&bytes, None)?,
            6
        ))?,
        Effect::NONE
    );
    verify_protected_beacon(binding, source, link, &mut native, &rx)?;
    check(registry.close(link.station))?;
    assert_eq!(source.check(&registry, link), Err(Error::Stale));
    assert_eq!(
        Source::interface_beacon(&registry, EPOCH, &rx, &bytes[..24], core::iter::once(link)),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn interface_route_rejects_unowned_ambiguous_and_nonbeacon_frames() -> TestResult {
    let (mut registry, interface, link, _, _) = fixture()?;
    let other = check(registry.reserve_interface())?;
    active(&mut registry, other)?;
    let rx = parent_beacon_metadata(interface, link);
    let source = check(Source::new(&registry, link))?;
    let bytes = frame(8, true, &[0; 12]);
    let route = |rx: &Metadata, bytes: &[u8]| {
        Source::interface_beacon(&registry, EPOCH, rx, &bytes[..24], core::iter::once(link))
    };
    assert_eq!(
        Source::interface_beacon(
            &registry,
            EPOCH,
            &rx,
            &bytes[..24],
            [link, link].into_iter()
        ),
        Err(Error::Stale)
    );
    for wlan in [0xfff, other.wlan] {
        let foreign = Metadata { wlan, ..rx };
        assert_eq!(route(&foreign, &bytes), Err(Error::Stale));
        assert_eq!(
            capture_rx(source, &foreign, &bytes, &EMPTY_KEYS),
            Err(Error::Stale)
        );
    }
    let mut foreign = bytes.clone();
    foreign[10] ^= 4;
    foreign[16] ^= 4;
    assert_eq!(route(&rx, &foreign), Err(Error::Stale));
    assert_eq!(
        capture_rx(source, &rx, &foreign, &EMPTY_KEYS),
        Err(Error::Stale)
    );
    let wrong_class = Metadata {
        address_type: 1,
        ..rx
    };
    assert_eq!(route(&wrong_class, &bytes), Err(Error::Hardware));
    assert_eq!(
        capture_rx(source, &wrong_class, &bytes, &EMPTY_KEYS),
        Err(Error::Hardware)
    );
    let deauth = frame(12, true, &[3, 0]);
    assert_eq!(route(&rx, &deauth), Err(Error::Hardware));
    assert_eq!(
        capture_rx(source, &rx, &deauth, &EMPTY_KEYS),
        Err(Error::Hardware)
    );
    let mut protected = bytes;
    protected[1] |= 0x40;
    assert_eq!(route(&rx, &protected), Err(Error::Hardware));
    assert_eq!(
        capture_rx(source, &rx, &protected, &EMPTY_KEYS),
        Err(Error::Hardware)
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one original authentication and stale-source lifecycle"
)]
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
    let wrong = check(capture_rx(old, &wrong_channel, &auth, &EMPTY_KEYS))?;
    let plain = admitted(&auth, None)?;
    assert_eq!(
        receive(binding, wrong, &mut native, &plain, 2),
        Err(Error::Channel)
    );
    let mut damaged = metadata(link);
    damaged.raw[3] |= 1 << 24;
    assert_eq!(
        Capture::new(
            old,
            EPOCH,
            &damaged,
            FORMAT,
            &auth[..24],
            &EMPTY_KEYS,
            IntegrityEpochs::default()
        ),
        Err(Error::Hardware)
    );
    assert_eq!(
        Capture::new(
            old,
            EPOCH,
            &metadata(link),
            Format::Ethernet,
            &auth[..24],
            &EMPTY_KEYS,
            IntegrityEpochs::default(),
        ),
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

fn proof(scope: Scope) -> TestResult<(Proof, IntegrityEpochs)> {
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
    let proof = check(keys.commit_authenticated(replay))?;
    Ok((proof, check(IntegrityEpochs::capture(scope, &keys))?))
}

#[test]
fn group_management_replay_uses_shared_link_not_wcid_lifetime() -> TestResult {
    let (registry, interface, link, mut native, prep) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(source, interface, &native))?;
    establish(binding, source, link, &mut native, prep)?;
    verify_protected_beacon(binding, source, link, &mut native, &metadata(link))?;
    let deauth = frame(12, true, &[3, 0]);
    let (wrong, _) = proof(Scope::Group {
        peer: PEER,
        link: link.station.incarnation,
    })?;
    let (right, epochs) = proof(Scope::Group {
        peer: PEER,
        link: LIFETIME,
    })?;
    let original = check(Capture::new(
        source,
        EPOCH,
        &metadata(link),
        FORMAT,
        &deauth[..24],
        &EMPTY_KEYS,
        epochs,
    ))?;
    assert!(matches!(
        receive(
            binding,
            original,
            &mut native,
            &admitted(&deauth, Some(wrong))?,
            6
        ),
        Err(Error::Protection)
    ));
    assert!(native.connected());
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

fn establish(
    binding: Binding,
    source: Source,
    link: Link,
    native: &mut mlme::Station,
    prep: mlme::Ticket,
) -> TestResult {
    check(native.prepared(prep, true, 1))?;
    let auth = frame(11, false, &[0, 0, 2, 0, 0, 0]);
    let Work::MarkAuthenticated(mark) = check(receive(
        binding,
        capture(source, link, &auth)?,
        native,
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
        native,
        &admitted(&assoc, None)?,
        4,
    ))?
    .work
    else {
        return Err("association".into());
    };
    check(native.installed(install, true, 5))?;
    assert!(native.connected());
    Ok(())
}

#[test]
fn associated_actions_share_physical_slot_but_not_mlme_completion() -> TestResult {
    use wireless_mac80211::rx_security::{Algorithm, Keys};
    use wireless_mt7925::management_tx::{Error as TxError, Purpose, Slot};
    let (registry, interface, link, mut native, prep) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(source, interface, &native))?;
    let body = [3, 1, 7, 0, 0, 2, 4, 0, 0];
    let mut bytes = tx_frame(13, &body)?;
    let mut slot = Slot::default();
    assert_eq!(
        slot.reserve_action(binding, &native, None, &body, &bytes),
        Err(TxError::Stale)
    );
    establish(binding, source, link, &mut native, prep)?;
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let Install::Program(op) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut Some([1; 16]), &mut None))?
    else {
        return Err("install".into());
    };
    check(keys.finish_install(op, KeyOutcome::Accepted))?;
    let epoch = keys.epoch(0).ok_or("epoch")?;
    assert_eq!(
        slot.reserve_action(binding, &native, Some(epoch), &body, &bytes),
        Err(TxError::Frame)
    );
    bytes[1] |= 0x40;
    assert_eq!(
        slot.reserve_action(binding, &native, None, &body, &bytes),
        Err(TxError::Frame)
    );
    let mut wrong = bytes.clone();
    wrong[26] ^= 1;
    assert_eq!(
        slot.reserve_action(binding, &native, Some(epoch), &body, &wrong),
        Err(TxError::Frame)
    );
    let receipt = check(slot.reserve_action(binding, &native, Some(epoch), &body, &bytes))?;
    assert!(matches!(receipt.purpose(), Purpose::Action { key: Some(key), .. } if key == epoch));
    assert_eq!(slot.finish(receipt, true), Err(TxError::Phase));
    check(slot.arm(receipt, binding, &mut native))?;
    assert_eq!(
        slot.reserve_action(binding, &native, Some(epoch), &body, &bytes),
        Err(TxError::Busy)
    );
    check(slot.rollback(receipt, &mut native))?;
    check(slot.arm(receipt, binding, &mut native))?;
    check(slot.finish(receipt, true))?;
    assert!(native.connected());
    let replacement = check(slot.reserve_action(binding, &native, Some(epoch), &body, &bytes))?;
    assert_ne!(replacement, receipt);
    assert_eq!(slot.finish(receipt, true), Err(TxError::Stale));
    check(slot.finish(replacement, false))?;
    assert!(native.connected());
    Ok(())
}

fn verify_protected_beacon(
    binding: Binding,
    source: Source,
    link: Link,
    native: &mut mlme::Station,
    rx: &Metadata,
) -> TestResult {
    use wireless_mac80211::{bip, pmf};
    struct Tag;
    impl bip::Crypto<[u8; 16]> for Tag {
        type Error = ();
        fn tag(
            &mut self,
            _: BipAlgorithm,
            _: &[u8; 16],
            _: bip::Input<'_>,
        ) -> Result<[u8; 16], ()> {
            Ok([0; 16])
        }
    }
    let scope = Scope::Group {
        peer: link.peer,
        link: link.lifetime,
    };
    let mut keys = check(BipKeys::new_management(scope, true))?;
    let mut proposed = Some([0x42; 16]);
    let Install::Program(op) =
        check(keys.stage(6, BipAlgorithm::Cmac128, None, &mut proposed, &mut None))?
    else {
        return Err("install BIGTK".into());
    };
    check(keys.finish_install(op, KeyOutcome::Accepted))?;
    let mut body = vec![0; 12];
    body.extend([76, 16, 6, 0, 1, 0, 0, 0, 0, 0]);
    body.extend([0; 8]);
    let bytes = frame(8, true, &body);
    let captured = check(Capture::new(
        source,
        EPOCH,
        rx,
        FORMAT,
        &bytes[..24],
        &EMPTY_KEYS,
        check(IntegrityEpochs::capture(scope, &keys))?,
    ))?;
    let policy = pmf::Peer::Known {
        associated: true,
        pmf: true,
        pairwise_required: true,
        beacon_required: true,
        encrypted_association: false,
    };
    let admitted = check(captured.admit_integrity(&bytes, policy, CHANNEL, &mut keys, &mut Tag))?;
    assert_eq!(admitted.body, &[0; 12]);
    assert_eq!(
        admitted.proof.as_ref().ok_or("BIGTK proof")?.identity(),
        op.identity()
    );
    assert_eq!(
        check(receive(binding, captured, native, &admitted, 6))?,
        Effect::NONE
    );
    assert!(native.connected());
    assert!(
        captured
            .admit_integrity(&bytes, policy, CHANNEL, &mut keys, &mut Tag)
            .is_err()
    );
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
    use wireless_mt7925::management_tx::{Error as TxError, Receipt, Slot};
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
    assert_eq!(slot.finish(receipt, true), Err(TxError::Phase));
    check(slot.arm(receipt, binding, &mut native))?;
    assert!(slot.arm(receipt, binding, &mut native).is_err());
    check(slot.rollback(receipt, &mut native))?;
    check(slot.arm(receipt, binding, &mut native))?;
    let (_, deadline) = native.deadline().ok_or("deadline")?;
    let work = check(native.expire(first, deadline))?.work;
    let Work::SendAuthentication(next) = work else {
        return Err("retry".into());
    };
    assert!(!slot.blocks(work));
    let retry = check(Receipt::new(binding, &native, next))?;
    assert!(slot.validate(receipt, binding, &native).is_err());
    check(slot.reserve(retry, binding, &native, &frame))?;
    assert!(slot.blocks(work));
    check(slot.arm(retry, binding, &mut native))?;
    assert_eq!(
        slot.reserve(retry, binding, &native, &frame),
        Err(TxError::Busy)
    );
    // Both previous frames may still be held by the device at the last
    // retry. Return them out of order, with the original ACK arriving
    // even later than the final retry's completion.
    let (_, second) = native.deadline().ok_or("retry deadline")?;
    let work = check(native.expire(next, second))?.work;
    let Work::SendAuthentication(last) = work else {
        return Err("final retry".into());
    };
    assert!(!slot.blocks(work));
    let final_tx = check(Receipt::new(binding, &native, last))?;
    check(slot.reserve(final_tx, binding, &native, &frame))?;
    check(slot.arm(final_tx, binding, &mut native))?;
    assert!(slot.rollback(receipt, &mut native).is_err());
    check(slot.finish(retry, true))?;
    assert!(native.tx_status(next, true, second).is_err());
    assert_eq!(slot.finish(retry, false), Err(TxError::Stale));
    check(slot.finish(final_tx, true))?;
    check(native.tx_status(last, true, second))?;
    assert!(slot.occupied());
    check(slot.finish(receipt, true))?;
    assert!(native.tx_status(first, true, deadline).is_err());
    assert_eq!(slot.finish(receipt, false), Err(TxError::Stale));
    assert!(!slot.occupied());
    assert!(Receipt::new(binding, &native, last).is_err());
    Ok(())
}

#[test]
fn split_tx_rollback_restores_prepublication_state() -> TestResult {
    use wireless_mac80211::mlme::{policy::Algorithm, wire::Auth};
    use wireless_mt7925::management_tx::{Receipt, Slot};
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
    check(slot.finish(receipt, false))?;
    let Work::RetrySplitAuthentication(_, previous, next) =
        check(native.tx_status(tx, false, 4))?.work
    else {
        return Err("retry".into());
    };
    assert_eq!(previous, tx);
    let next = check(Receipt::new(binding, &native, next))?;
    check(slot.reserve(next, binding, &native, &bytes))?;
    check(slot.arm(next, binding, &mut native))?;
    check(slot.finish(next, true))?;
    let wireless_mt7925::management_tx::Purpose::Mlme(next_ticket, _) = next.purpose() else {
        return Err("MLME receipt".into());
    };
    check(native.tx_status(next_ticket, true, 5))?;
    assert!(Receipt::new(binding, &native, next_ticket).is_err());
    Ok(())
}

#[test]
fn association_tx_is_bound_to_the_actual_request_subtype_and_ies() -> TestResult {
    use wireless_mt7925::management_tx::{Receipt, Slot};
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
    check(slot.finish(receipt, true))?;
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

fn reject_wrong_management<K>(
    source: Source,
    rx: &Metadata,
    bytes: &[u8],
    peer: wireless_mac80211::pmf::Peer,
    tables: &mut KeyTables<'_, K>,
    identity: wireless_mac80211::rx_security::Identity,
) -> TestResult {
    let arrival = check(capture_rx(source, rx, bytes, tables))?;
    let mut wrong_channel = CHANNEL;
    wrong_channel.number = 40;
    assert!(matches!(
        arrival.admit_hardware(bytes, peer, wrong_channel, tables),
        Err(Error::Channel)
    ));
    let mut foreign = bytes.to_vec();
    foreign[10] ^= 4;
    assert!(matches!(
        arrival.admit_hardware(&foreign, peer, CHANNEL, tables),
        Err(Error::Header)
    ));
    assert_eq!(
        check(tables.get(Scope::Pairwise { peer: PEER }))?.floor(identity, Traffic::Management),
        Ok(PacketNumber::new(0))
    );
    // Invalid plaintext classes and truncated bodies do not consume PN.
    let mut invalid = frame(11, false, &[0; 6]);
    invalid[1] |= 0x40;
    let invalid_capture = check(capture_rx(source, rx, &invalid, tables))?;
    assert!(
        invalid_capture
            .admit_hardware(&invalid, peer, CHANNEL, tables)
            .is_err()
    );
    assert!(
        arrival
            .admit_hardware(&bytes[..25], peer, CHANNEL, tables)
            .is_err()
    );
    Ok(())
}

#[test]
fn decrypted_management_uses_arrival_epoch_and_independent_replay() -> TestResult {
    use wireless_mac80211::{
        pmf::Peer,
        rx_security::{Algorithm, Keys},
    };
    let (registry, _, link, _, _) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let peer = Peer::Known {
        associated: true,
        pmf: true,
        pairwise_required: true,
        beacon_required: false,
        encrypted_association: false,
    };
    for (cipher, algorithm) in [
        (4, Algorithm::Ccmp128),
        (9, Algorithm::Ccmp128),
        (10, Algorithm::Ccmp256),
        (11, Algorithm::Gcmp128),
        (12, Algorithm::Gcmp256),
    ] {
        let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
        let mut proposed = Some(vec![0x42; algorithm.key_bytes()]);
        let mut retired = None;
        let Install::Program(op) =
            check(keys.stage(0, algorithm, None, &mut proposed, &mut retired))?
        else {
            return Err("key program".into());
        };
        check(keys.finish_install(op, KeyOutcome::Accepted))?;
        let identity = op.identity();
        let data = check(keys.preflight(
            identity,
            Traffic::NonQos,
            &[PacketNumber::new(100).ok_or("PN")?],
        ))?;
        let _ = check(keys.commit_authenticated(data))?;
        let mut tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let mut bytes = frame(12, false, &[3, 0]);
        bytes[1] |= 0x40;
        let mut rx = metadata(link);
        rx.security = RxSecurity {
            cipher,
            decrypted: true,
            pn: Some([0, 0, 0, 0, 0, 9]),
            ..rx.security
        };
        let arrival = check(capture_rx(source, &rx, &bytes, &tables))?;
        reject_wrong_management(source, &rx, &bytes, peer, &mut tables, identity)?;
        let admitted = check(arrival.admit_hardware(&bytes, peer, CHANNEL, &mut tables))?;
        assert_eq!(admitted.body, &[3, 0]);
        assert_eq!(
            admitted.proof.ok_or("proof")?.traffic(),
            Traffic::Management
        );
        assert!(
            arrival
                .admit_hardware(&bytes, peer, CHANNEL, &mut tables)
                .is_err()
        );
        rx.security.pn = Some([0, 0, 0, 0, 0, 10]);
        let old = check(capture_rx(source, &rx, &bytes, &tables))?;
        let keys = check(tables.get_mut(Scope::Pairwise { peer: PEER }))?;
        let reprogram = check(keys.reprogram_quiesced(identity))?;
        check(keys.finish_install(reprogram, KeyOutcome::Accepted))?;
        assert!(
            old.admit_hardware(&bytes, peer, CHANNEL, &mut tables)
                .is_err()
        );
        assert_eq!(
            check(tables.get(Scope::Pairwise { peer: PEER }))?.floor(identity, Traffic::Management),
            Ok(PacketNumber::new(9))
        );
        let current = check(capture_rx(source, &rx, &bytes, &tables))?;
        check(current.admit_hardware(&bytes, peer, CHANNEL, &mut tables))?;
        assert_eq!(
            check(tables.get(Scope::Pairwise { peer: PEER }))?.floor(identity, Traffic::NonQos),
            Ok(PacketNumber::new(100))
        );
    }
    Ok(())
}

#[test]
fn decrypted_management_requires_descriptor_evidence() -> TestResult {
    use wireless_mac80211::{
        pmf::Peer,
        rx_security::{Algorithm, Keys},
    };
    let (registry, _, link, _, _) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let peer = Peer::Known {
        associated: true,
        pmf: true,
        pairwise_required: true,
        beacon_required: false,
        encrypted_association: false,
    };
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let mut proposed = Some([0x42; 16]);
    let mut retired = None;
    let Install::Program(op) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut proposed, &mut retired))?
    else {
        return Err("key program".into());
    };
    check(keys.finish_install(op, KeyOutcome::Accepted))?;
    let mut tables = KeyTables {
        pairwise: Some(&mut keys),
        group: None,
    };
    let mut bytes = frame(12, false, &[3, 0]);
    bytes[1] |= 0x40;
    let mut rx = metadata(link);
    rx.security = RxSecurity {
        cipher: 4,
        decrypted: true,
        ..rx.security
    };
    rx.security.pn = None;
    assert_eq!(
        capture_rx(source, &rx, &bytes, &tables),
        Err(Error::Protection)
    );
    rx.security.pn = Some([0, 0, 0, 0, 0, 11]);
    rx.security.icv_error = true;
    assert_eq!(
        capture_rx(source, &rx, &bytes, &tables),
        Err(Error::Hardware)
    );
    rx.security.icv_error = false;
    rx.security.decrypted = false;
    let raw = check(capture_rx(source, &rx, &bytes, &tables))?;
    assert!(
        raw.admit_hardware(&bytes, peer, CHANNEL, &mut tables)
            .is_err()
    );

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one original queued frame, rekey, and replay lifecycle"
)]
fn deferred_integrity_authentication_cannot_cross_key_reprogramming() -> TestResult {
    use wireless_mac80211::{bip, pmf};
    struct Tag {
        calls: usize,
        fail: bool,
    }
    impl bip::Crypto<[u8; 16]> for Tag {
        type Error = ();
        fn tag(
            &mut self,
            _: BipAlgorithm,
            _: &[u8; 16],
            _: bip::Input<'_>,
        ) -> Result<[u8; 16], ()> {
            self.calls += 1;
            if self.fail { Err(()) } else { Ok([0; 16]) }
        }
    }

    let (registry, _, link, _, _) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let scope = Scope::Group {
        peer: link.peer,
        link: link.lifetime,
    };
    let mut keys = check(BipKeys::new_management(scope, true))?;
    let policy = pmf::Peer::Known {
        associated: true,
        pmf: true,
        pairwise_required: true,
        beacon_required: false,
        encrypted_association: false,
    };
    let mut body = vec![3, 0, 76, 16, 4, 0, 1, 0, 0, 0, 0, 0];
    body.extend([0; 8]);
    let bytes = frame(12, true, &body);
    let mut rx = metadata(link);
    rx.security.decrypted = false;
    let capture = |keys: &BipKeys<[u8; 16]>| -> TestResult<Capture> {
        check(Capture::new(
            source,
            EPOCH,
            &rx,
            FORMAT,
            &bytes[..24],
            &EMPTY_KEYS,
            check(IntegrityEpochs::capture(scope, keys))?,
        ))
    };
    let before_install = capture(&keys)?;
    let mut key = Some([0x42; 16]);
    let Install::Program(op) =
        check(keys.stage(4, BipAlgorithm::Cmac128, None, &mut key, &mut None))?
    else {
        return Err("install".into());
    };
    check(keys.finish_install(op, KeyOutcome::Accepted))?;
    let original = capture(&keys)?;
    let mut crypto = Tag {
        calls: 0,
        fail: false,
    };
    let channel = rx.channel;
    assert_eq!(
        before_install
            .admit_integrity(&bytes, policy, channel, &mut keys, &mut crypto)
            .err(),
        Some(Error::Protection)
    );
    assert_eq!(crypto.calls, 0);

    let mut wrong = bytes.clone();
    wrong[22] ^= 0x10;
    assert_eq!(
        original
            .admit_integrity(&wrong, policy, channel, &mut keys, &mut crypto)
            .err(),
        Some(Error::Header)
    );
    assert_eq!(crypto.calls, 0);

    // Reprogramming the same material changes its arrival-time epoch.
    let reprogram = check(keys.reprogram_quiesced(op.identity()))?;
    check(keys.finish_install(reprogram, KeyOutcome::Accepted))?;
    assert_eq!(
        original
            .admit_integrity(&bytes, policy, channel, &mut keys, &mut crypto)
            .err(),
        Some(Error::Protection)
    );
    assert_eq!(crypto.calls, 0);
    let current = capture(&keys)?;
    crypto.fail = true;
    assert!(
        current
            .admit_integrity(&bytes, policy, channel, &mut keys, &mut crypto)
            .is_err()
    );
    assert_eq!(crypto.calls, 1);
    crypto.fail = false;
    let admitted = check(current.admit_integrity(&bytes, policy, channel, &mut keys, &mut crypto))?;
    assert_eq!(admitted.body, &[3, 0]);
    assert_eq!(admitted.proof.ok_or("BIP proof")?.identity(), op.identity());
    assert!(
        current
            .admit_integrity(&bytes, policy, channel, &mut keys, &mut crypto)
            .is_err()
    );
    assert_eq!(crypto.calls, 2);

    // Neither a valid header nor a previously live key permits an
    // unprotected group disconnect under the negotiated PMF policy.
    let clear = frame(12, true, &[3, 0]);
    let clear_capture = check(Capture::new(
        source,
        EPOCH,
        &rx,
        FORMAT,
        &clear[..24],
        &EMPTY_KEYS,
        check(IntegrityEpochs::capture(scope, &keys))?,
    ))?;
    assert!(
        clear_capture
            .admit_integrity(&clear, policy, channel, &mut keys, &mut crypto)
            .is_err()
    );
    assert_eq!(crypto.calls, 2);
    Ok(())
}

#[test]
fn management_protection_history_survives_removal_and_failed_rekey() -> TestResult {
    use wireless_mac80211::rx_security::{Algorithm, Keys};

    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let mut proposed = Some([0x42; 16]);
    let mut retired = None;
    let Install::Program(first) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut proposed, &mut retired))?
    else {
        return Err("first install".into());
    };
    assert!(!keys.has_programmed());
    check(keys.finish_install(first, KeyOutcome::Rejected))?;
    assert!(!keys.has_programmed());

    let retry = check(keys.reprogram_quiesced(first.identity()))?;
    check(keys.finish_install(retry, KeyOutcome::Accepted))?;
    assert!(keys.has_programmed());
    let removal = check(keys.begin_remove(retry.identity()))?;
    check(keys.finish_remove(removal, KeyOutcome::Accepted))?;
    assert!(keys.live(0).is_none());
    assert!(keys.has_programmed());

    let mut replacement = Some([0x43; 16]);
    let Install::Program(next) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut replacement, &mut retired))?
    else {
        return Err("replacement".into());
    };
    check(keys.finish_install(next, KeyOutcome::Rejected))?;
    assert!(keys.has_programmed());
    let retry = check(keys.reprogram_quiesced(next.identity()))?;
    check(keys.finish_install(retry, KeyOutcome::Unknown))?;
    assert!(keys.has_programmed());

    // A genuinely new association starts with a new table and no key
    // history, not with the old association's blocked/replayed state.
    let fresh = Keys::<[u8; 16]>::new(
        Scope::Pairwise {
            peer: PEER.saturating_add(1),
        },
        false,
    );
    assert!(!fresh.has_programmed());
    Ok(())
}

#[test]
fn terminal_management_joins_exact_original_packet_without_reopening_data() -> TestResult {
    use wireless_mac80211::{
        mlme::wire::DisconnectKind,
        rx_security::{Algorithm, Keys},
    };
    use wireless_mt7925::management_tx::{Error as TxError, Receipt, Slot};
    let (registry, interface, link, mut native, prep) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(source, interface, &native))?;
    establish(binding, source, link, &mut native, prep)?;
    let id = native.current().ok_or("connection")?;
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let Install::Program(op) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut Some([1; 16]), &mut None))?
    else {
        return Err("install".into());
    };
    check(keys.finish_install(op, KeyOutcome::Accepted))?;
    let epoch = keys.epoch(0).ok_or("epoch")?;
    // A prior associated action retains its physical slot even after
    // disconnection closes all ordinary data admission.
    let mut slot = Slot::default();
    let body = [3, 1, 7, 0, 0, 2, 4, 0, 0];
    let mut action = tx_frame(13, &body)?;
    action[1] |= 0x40;
    let previous = check(slot.reserve_action(binding, &native, Some(epoch), &body, &action))?;
    check(slot.arm(previous, binding, &mut native))?;
    let Effect {
        work: Work::Drain(ticket, retirement),
        ..
    } = check(native.disconnect(id, DisconnectKind::Disassociation, 0x1234, true, 6))?
    else {
        return Err("drain".into());
    };
    assert!(retirement.connected && retirement.transmit);
    assert_eq!(native.admission(binding.rx()), mlme::Admission::Closed);
    assert!(Receipt::termination(binding, &native, prep, Some(epoch)).is_err());
    let receipt = check(Receipt::termination(binding, &native, ticket, Some(epoch)))?;
    let ies = [221, 4, 0x12, 0x34, 0x56, 0x78];
    let mut frame = [0; 32];
    assert_eq!(check(Receipt::termination_extent(&ies))?, 32);
    assert_eq!(Receipt::termination_extent(&ies[..5]), Err(TxError::Frame));
    assert_eq!(
        receipt.write_termination(&ies[..5], &mut frame),
        Err(TxError::Frame)
    );
    check(receipt.write_termination(&ies, &mut frame))?;
    let mut expected = tx_frame(10, &[0x34, 0x12, 221, 4, 0x12, 0x34, 0x56, 0x78])?;
    expected[1] |= 0x40;
    assert_eq!(frame.as_slice(), expected);
    assert_eq!(
        slot.reserve_termination(receipt, binding, &native, &frame, &ies),
        Err(TxError::Busy)
    );
    check(slot.finish(previous, false))?;
    assert_eq!(slot.terminal_result(ticket), None);
    frame[24] ^= 1;
    assert_eq!(
        slot.reserve_termination(receipt, binding, &native, &frame, &ies),
        Err(TxError::Frame)
    );
    frame[24] ^= 1;
    frame[1] &= !0x40;
    assert_eq!(
        slot.reserve_termination(receipt, binding, &native, &frame, &ies),
        Err(TxError::Frame)
    );
    frame[1] |= 0x40;
    frame[31] ^= 1;
    assert_eq!(
        slot.reserve_termination(receipt, binding, &native, &frame, &ies),
        Err(TxError::Frame)
    );
    frame[31] ^= 1;
    check(slot.reserve_termination(receipt, binding, &native, &frame, &ies))?;
    assert_eq!(slot.finish(receipt, true), Err(TxError::Phase));
    check(slot.arm(receipt, binding, &mut native))?;
    check(slot.rollback(receipt, &mut native))?;
    check(slot.arm(receipt, binding, &mut native))?;
    assert_eq!(
        check(native.expire(ticket, 1006))?.work,
        Work::Recover(ticket)
    );
    assert_eq!(slot.terminal_result(ticket), None);
    assert!(Receipt::termination(binding, &native, ticket, Some(epoch)).is_err());
    check(slot.finish(receipt, false))?;
    assert_eq!(slot.terminal_result(ticket), Some(false));
    assert_eq!(
        slot.reserve_termination(receipt, binding, &native, &frame, &ies),
        Err(TxError::Stale)
    );
    assert_eq!(native.current(), Some(id));
    assert_eq!(native.admission(binding.rx()), mlme::Admission::Closed);
    // Only the independent physical peer fence can complete MLME.
    assert_eq!(
        check(native.drained(ticket, 1007))?.notice,
        Some(mlme::Notice::Disconnected(id, retirement))
    );
    Ok(())
}

#[test]
fn terminal_protection_uses_actual_pairwise_programming_history() -> TestResult {
    use wireless_mac80211::rx_security::{Algorithm, Keys};
    use wireless_mt7925::management_tx::{Error as TxError, Termination};

    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    assert_eq!(check(Termination::pairwise(true, PEER, &keys))?, None);
    assert_eq!(
        Termination::pairwise(true, PEER.saturating_add(1), &keys),
        Err(TxError::Protection)
    );
    let Install::Program(first) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut Some([1; 16]), &mut None))?
    else {
        return Err("first install".into());
    };
    assert_eq!(
        Termination::pairwise(true, PEER, &keys),
        Err(TxError::Protection)
    );
    check(keys.finish_install(first, KeyOutcome::Accepted))?;
    assert_eq!(
        check(Termination::pairwise(true, PEER, &keys))?,
        keys.epoch(0)
    );
    assert_eq!(check(Termination::pairwise(false, PEER, &keys))?, None);
    let Install::Program(second) =
        check(keys.stage(1, Algorithm::Ccmp128, None, &mut Some([2; 16]), &mut None))?
    else {
        return Err("second install".into());
    };
    check(keys.finish_install(second, KeyOutcome::Accepted))?;
    assert_eq!(
        Termination::pairwise(true, PEER, &keys),
        Err(TxError::Protection)
    );
    let removal = check(keys.begin_remove(second.identity()))?;
    check(keys.finish_remove(removal, KeyOutcome::Accepted))?;
    assert_eq!(
        check(Termination::pairwise(true, PEER, &keys))?,
        keys.epoch(0)
    );
    let removal = check(keys.begin_remove(first.identity()))?;
    assert_eq!(
        Termination::pairwise(true, PEER, &keys),
        Err(TxError::Protection)
    );
    check(keys.finish_remove(removal, KeyOutcome::Accepted))?;
    assert_eq!(
        Termination::pairwise(true, PEER, &keys),
        Err(TxError::Protection)
    );
    Ok(())
}

#[test]
fn twt_uses_same_management_slot_without_pairwise_protection() -> TestResult {
    use wireless_mac80211::rx_security::{Algorithm, Keys};
    use wireless_mt7925::management_tx::{ActionClass, Error as TxError, Purpose, Slot};
    let (registry, interface, link, mut native, prep) = fixture()?;
    let source = check(Source::new(&registry, link))?;
    let binding = check(Binding::new(source, interface, &native))?;
    establish(binding, source, link, &mut native, prep)?;
    let mut keys = Keys::new(Scope::Pairwise { peer: PEER }, false);
    let Install::Program(op) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut Some([1; 16]), &mut None))?
    else {
        return Err("install".into());
    };
    check(keys.finish_install(op, KeyOutcome::Accepted))?;
    let epoch = keys.epoch(0).ok_or("epoch")?;
    // Individual Demand, implicit, protected service period.
    let setup = [
        22, 6, 1, 216, 15, 0x10, 0xf5, 0xb6, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 12,
        0xa0, 0x91, 0,
    ];
    let teardown = [22, 7, 5];
    let ba = [3, 1, 7, 0, 0, 2, 4, 0, 0];
    assert_eq!(ActionClass::parse(&setup), Ok(ActionClass::TwtSetup));
    assert_eq!(ActionClass::parse(&teardown), Ok(ActionClass::TwtTeardown));
    assert_eq!(ActionClass::parse(&ba), Ok(ActionClass::BlockAck));
    assert!(ActionClass::BlockAck.requires_pairwise(true));
    assert!(!ActionClass::BlockAck.requires_pairwise(false));
    assert!(!ActionClass::TwtSetup.requires_pairwise(true));
    assert!(!ActionClass::TwtTeardown.requires_pairwise(true));
    for malformed in [&setup[..19], &[22, 7, 0x85], &[22, 8, 0], &[127, 0]] {
        assert_eq!(ActionClass::parse(malformed), Err(TxError::Frame));
    }
    let mut slot = Slot::default();
    let setup_frame = tx_frame(13, &setup)?;
    let mut encrypted = setup_frame.clone();
    encrypted[1] |= 0x40;
    assert_eq!(
        slot.reserve_action(binding, &native, Some(epoch), &setup, &encrypted),
        Err(TxError::Protection)
    );
    assert_eq!(
        slot.reserve_action(binding, &native, None, &setup, &encrypted),
        Err(TxError::Frame)
    );
    let receipt = check(slot.reserve_action(binding, &native, None, &setup, &setup_frame))?;
    assert!(matches!(
        receipt.purpose(),
        Purpose::Action {
            class: ActionClass::TwtSetup,
            key: None,
            ..
        }
    ));
    let teardown_frame = tx_frame(13, &teardown)?;
    assert_eq!(receipt.check_frame(&teardown_frame), Err(TxError::Frame));
    assert_eq!(
        slot.reserve_action(binding, &native, None, &teardown, &teardown_frame),
        Err(TxError::Busy)
    );
    assert_eq!(slot.finish(receipt, true), Err(TxError::Phase));
    check(slot.arm(receipt, binding, &mut native))?;
    check(slot.finish(receipt, true))?;
    let terminal = check(slot.reserve_action(binding, &native, None, &teardown, &teardown_frame))?;
    assert_ne!(receipt, terminal);
    assert_eq!(slot.finish(receipt, false), Err(TxError::Stale));
    check(slot.arm(terminal, binding, &mut native))?;
    check(slot.finish(terminal, false))?;
    assert!(native.connected());
    let mut ba_frame = tx_frame(13, &ba)?;
    ba_frame[1] |= 0x40;
    let robust = check(slot.reserve_action(binding, &native, Some(epoch), &ba, &ba_frame))?;
    assert!(
        matches!(robust.purpose(), Purpose::Action { class: ActionClass::BlockAck, key: Some(key), .. } if key == epoch)
    );
    check(slot.arm(robust, binding, &mut native))?;
    check(slot.finish(robust, true))?;
    assert!(native.connected());
    Ok(())
}

#[test]
fn wave7_stock_association_responses_use_the_acknowledged_peer_not_parent() -> TestResult {
    for raw in [
        include_bytes!("fixtures/wave7-2ghz-assoc-rxd.bin").as_slice(),
        include_bytes!("fixtures/wave7-6ghz-assoc-rxd.bin").as_slice(),
    ] {
        let metadata = check(wireless_mt7925::mac_rx::parse(core::iter::once(raw)))?;
        let frame = check(Frame::parse(raw.get(metadata.offset..).ok_or("offset")?))?;
        let header = check(Header::parse(frame))?;
        let (registry, interface, mut link, _, _) = fixture()?;
        link.addresses = Context {
            local: header.addresses.receiver,
            peer: header.addresses.transmitter,
            bssid: header.addresses.bssid.ok_or("BSSID")?,
        };
        let source = check(Source::new(&registry, link))?;
        assert_eq!(metadata.wlan, link.station.wlan);
        assert_eq!(metadata.address_type, 1);
        let capture = check(Capture::new(
            source,
            EPOCH,
            &metadata,
            FORMAT,
            frame.header(),
            &EMPTY_KEYS,
            IntegrityEpochs::default(),
        ))?;
        assert_eq!(capture.descriptor(), link.station);
        assert_eq!(capture.channel(), metadata.channel);
        assert!(!capture.authentication());
        assert!(
            Source::interface_beacon(
                &registry,
                EPOCH,
                &metadata,
                frame.header(),
                core::iter::once(link),
            )
            .is_err()
        );
        let parent = Metadata {
            wlan: interface.wlan,
            ..metadata
        };
        assert_eq!(
            Capture::new(
                source,
                EPOCH,
                &parent,
                FORMAT,
                frame.header(),
                &EMPTY_KEYS,
                IntegrityEpochs::default(),
            ),
            Err(Error::Hardware)
        );
    }
    Ok(())
}
