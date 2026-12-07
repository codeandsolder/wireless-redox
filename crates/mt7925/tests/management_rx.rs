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
            authentication: AuthOwner::Open,
            kind: RequestKind::Connect,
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
