// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    htt::{MloPeerMap, PeerMap},
    peer::WireEvent,
    peer::{Generations, LinkSlot, LinkSpec, MLD_BIT, MLD_COUNT, Mode, Registry, StationSlot},
    release_layout::WAVE7,
    rx_admission::{
        self, Admitted, Cleartext, Error, KeyTables, MichaelStatus, MichaelVerifier, Part, Policy,
        Route,
    },
    rx_compact::Metadata,
    rx_route::{Event, Origin},
    rx_wire::{ErrorSource, Exception, MetadataVersion, ReoDestination, WbmRelease},
    transport::BootIdentity,
    wmi_assoc::{Association, LinkFlags, MAX_BYTES, Mlo},
    wmi_peer::{Address, Event as PeerEvent},
};
use wireless_ieee80211::{frame::Frame, scatter::Span};
use wireless_mac80211::{
    rx_data::{AggregateFormat, Role},
    rx_fragments::{
        PacketNumber,
        raw::{Cipher, michael_mic},
    },
    rx_security::{Algorithm, Install, Keys, Outcome, Scope, Traffic},
};

const A: [u8; 6] = [2, 1, 2, 3, 4, 5];
const B: [u8; 6] = [2, 6, 7, 8, 9, 10];
const LOCAL: [u8; 6] = [2, 11, 12, 13, 14, 15];
const DA: [u8; 6] = [2, 21, 22, 23, 24, 25];
const MLD: [u8; 6] = [2, 31, 32, 33, 34, 35];
const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const BOOT2: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN.saturating_add(1),
    ..BOOT
};
const POLICY: Policy = Policy {
    role: Role::AccessPoint,
    local: LOCAL,
    four_address: false,
    direct_link_peer: false,
    port: wireless_mac80211::rx_data::Port {
        authorized: true,
        protocol: 0x888e,
    },
    cleartext: Cleartext::ControlPortOnly,
};
type TestResult = Result<(), String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn number(pn: u64) -> Result<PacketNumber, String> {
    PacketNumber::new(pn).ok_or_else(|| "PN".to_owned())
}
fn associate_fixture(
    registry: &mut Registry<'_>,
    link: wireless_ath12k::peer::LinkId,
    device: u8,
    address: [u8; 6],
    boot: BootIdentity,
) -> TestResult {
    let params = Association {
        nss: 1,
        new_assoc: true,
        mlo: Some(Mlo {
            address: MLD,
            flags: LinkFlags {
                association: device == 0,
                ..LinkFlags::default()
            },
            peer_id: None,
            ieee_link: u32::from(device),
            eml_cap: 0,
            partners: &[],
        }),
        ..Association::default()
    };
    let command = check(registry.prepare_associate(link, &params, &mut [0; MAX_BYTES]))?;
    check(registry.publication(command.ticket()))?.commit();
    if device == 0 {
        check(registry.map_mld(
            device,
            boot,
            MloPeerMap {
                firmware_id: 9,
                address: MLD,
            },
        ))?;
    }
    check(registry.receive(
        boot,
        WireEvent::Wmi(PeerEvent::Associated(Address {
            vdev: u32::from(device),
            peer: address,
        })),
    ))?;
    check(registry.activate(link))
}
fn with_registry(test: impl FnOnce(&mut Registry<'_>, Scope, Scope) -> TestResult) -> TestResult {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 2];
    let mut links = [LinkSlot::default(); 2];
    let mut ids = [None; 128];
    let mut mlds = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(BOOT);
    boots[1] = Some(BOOT2);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        64,
        &mut stations,
        &mut links,
        &mut ids,
        &mut mlds,
    ))?;
    let station = check(registry.create_station(MLD, Mode::FirmwareMld))?;
    let mut first = None;
    for (device, address, boot) in [(0, A, BOOT), (1, B, BOOT2)] {
        let spec = LinkSpec {
            device,
            pdev: 0,
            hardware_link: device,
            logical_link: device,
            ieee_link: device,
            vif: wireless_ath12k::transport::VifTarget {
                radio: wireless_ath12k::transport::Radio {
                    boot,
                    firmware_pdev: 0,
                },
                vdev: u32::from(device),
                incarnation: NonZeroU64::MIN,
            },
            address,
        };
        let link = check(registry.create_link(station, spec))?;
        let command = check(registry.prepare_create(
            link,
            wireless_ath12k::wmi_peer::Kind::Default,
            &mut [0; 36],
        ))?;
        check(registry.publication(command.ticket()))?.commit();
        check(registry.map_link(
            device,
            boot,
            PeerMap {
                vdev: device,
                peer: 12,
                address,
                hardware: None,
            },
        ))?;
        associate_fixture(&mut registry, link, device, address, boot)?;
        if device == 0 {
            first = Some(link);
        }
    }
    let pair = Scope::Pairwise {
        peer: station.generation(),
    };
    let group = Scope::Group {
        peer: station.generation(),
        link: first.ok_or("link")?.generation(),
    };
    test(&mut registry, pair, group)
}
fn install(keys: &mut Keys<[u8; 32]>, algorithm: Algorithm) -> TestResult {
    install_material(keys, algorithm, [0x59; 32])
}

fn install_material<const N: usize>(
    keys: &mut Keys<[u8; N]>,
    algorithm: Algorithm,
    material: [u8; N],
) -> TestResult {
    let mut material = Some(material);
    let mut retired = None;
    let Install::Program(operation) =
        check(keys.stage(0, algorithm, None, &mut material, &mut retired))?
    else {
        return Err("install".to_owned());
    };
    check(keys.finish_install(operation, Outcome::Accepted))
}
const fn origin(device: u8) -> Origin {
    Origin {
        device,
        boot: if device == 0 { BOOT } else { BOOT2 },
        link: Some(device),
        pdev: Some(0),
    }
}
fn header(device: u8, cipher: u8, aggregate: bool) -> [u8; 26] {
    let mut header = [0; 26];
    let fc = 0x0188u16 | (u16::from(cipher != 7) << 14);
    header[..2].copy_from_slice(&fc.to_le_bytes());
    header[4..10].copy_from_slice(&LOCAL);
    header[10..16].copy_from_slice(if device == 0 { &A } else { &B });
    header[16..22].copy_from_slice(&DA);
    header[22..24].copy_from_slice(&0x1230u16.to_le_bytes());
    header[24] = 7 | (u8::from(aggregate) << 7);
    header
}
fn descriptor(
    device: u8,
    cipher: u8,
    aggregate: bool,
    format: u8,
    length: usize,
    pn: u64,
    position: (bool, bool),
) -> Result<Metadata, String> {
    descriptor_status(device, cipher, aggregate, format, length, pn, (position, 0))
}
fn descriptor_status(
    device: u8,
    cipher: u8,
    aggregate: bool,
    format: u8,
    length: usize,
    pn: u64,
    terminal: ((bool, bool), u32),
) -> Result<Metadata, String> {
    let bytes = descriptor_bytes(device, cipher, aggregate, format, length, pn, terminal)?;
    check(Metadata::decode(&bytes, &bytes))
}
fn descriptor_bytes(
    device: u8,
    cipher: u8,
    aggregate: bool,
    format: u8,
    length: usize,
    pn: u64,
    terminal: ((bool, bool), u32),
) -> Result<[u8; 128], String> {
    let mut bytes = [0; 128];
    let ((first, last), status) = terminal;
    bytes[10..12].copy_from_slice(
        &((7u16 << 3) | (u16::from(first) << 12) | (u16::from(last) << 13) | (1 << 2))
            .to_le_bytes(),
    );
    bytes[16..20].copy_from_slice(&check(u32::try_from(length))?.to_le_bytes());
    bytes[20..24].copy_from_slice(&(u32::from(format) << 8).to_le_bytes());
    bytes[40..44].copy_from_slice(&status.to_le_bytes());
    bytes[47] = 128;
    bytes[52..60].copy_from_slice(&pn.to_le_bytes());
    bytes[68..72].copy_from_slice(&(u32::from(cipher) << 2).to_le_bytes());
    bytes[72..76]
        .copy_from_slice(&(u32::from(MLD_BIT | 9) | (u32::from(device) << 16)).to_le_bytes());
    bytes[82..84].copy_from_slice(&12u16.to_le_bytes());
    bytes[84..88].copy_from_slice(&((0x123u32 << 20) | 0x2df).to_le_bytes());
    let header = header(device, cipher, aggregate);
    bytes[96..120].copy_from_slice(&header[..24]);
    bytes[126..128].copy_from_slice(&header[24..]);
    Ok(bytes)
}
fn ethernet(device: u8, protocol: u16) -> Vec<u8> {
    let mut frame = DA.to_vec();
    frame.extend_from_slice(if device == 0 { &A } else { &B });
    frame.extend_from_slice(&protocol.to_be_bytes());
    frame.extend_from_slice(b"payload");
    frame
}
fn route(device: u8, metadata: Metadata, peer: u32) -> Result<Route, String> {
    let mut ring = [0; 32];
    ring[8..12].copy_from_slice(&((1u32 << 27) | (7 << 28)).to_le_bytes());
    ring[12..16].copy_from_slice(&peer.to_le_bytes());
    ring[16..20].copy_from_slice(
        &(u32::from(metadata.msdu.first()) | (u32::from(metadata.msdu.last()) << 1)).to_le_bytes(),
    );
    ring[28..32].copy_from_slice(&((u32::from(device) << 13) | 2).to_le_bytes());
    let event = Event::Reo(check(ReoDestination::parse(&ring))?);
    check(Route::from_events(
        origin(device),
        event,
        event,
        MetadataVersion::V0,
    ))
}
fn part<'a, K>(
    registry: &Registry<'_>,
    tables: &KeyTables<'_, K>,
    device: u8,
    metadata: Metadata,
    bytes: Span<'a>,
) -> Result<Part<'a>, String> {
    let binding = check(rx_admission::capture(
        registry,
        route(
            device,
            metadata,
            u32::from(MLD_BIT | 9) | (u32::from(device) << 16),
        )?,
        metadata,
        tables,
    ))?;
    Ok(Part {
        binding,
        metadata,
        bytes,
    })
}
struct Verify;
impl<K> MichaelVerifier<K> for Verify {
    fn verify_stripped(&mut self, _part: &Part<'_>, _key: &K) -> MichaelStatus {
        MichaelStatus::Unavailable
    }
}
#[test]
fn split_mpdu_commits_once_across_mlo_and_rejects_stale_epoch() -> TestResult {
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Gcmp256)?;
        let mut tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let first = ethernet(0, 0x0800);
        let last = ethernet(0, 0x888e);
        let a = part(
            registry,
            &tables,
            0,
            descriptor(0, 10, true, 2, first.len(), 5, (true, false))?,
            Span::linear(&first),
        )?;
        let b = part(
            registry,
            &tables,
            0,
            descriptor(0, 10, true, 2, last.len(), 5, (false, true))?,
            Span::linear(&last),
        )?;
        let bad = part(
            registry,
            &tables,
            0,
            descriptor(0, 10, true, 2, last.len(), 6, (false, true))?,
            Span::linear(&last),
        )?;
        let mut output = [None; 2];
        assert_eq!(
            rx_admission::admit(
                registry,
                &[a, bad],
                &mut tables,
                POLICY,
                &mut Verify,
                &mut output
            )
            .err(),
            Some(Error::ChangedBinding)
        );
        assert!(output.iter().all(Option::is_none));
        let admitted = check(rx_admission::admit(
            registry,
            &[a, b],
            &mut tables,
            POLICY,
            &mut Verify,
            &mut output,
        ))?;
        let Admitted::Protected(proof) = admitted else {
            return Err("no proof".to_owned());
        };
        assert_eq!(proof.range(), (number(5)?, number(5)?));
        assert_eq!(output.iter().flatten().count(), 2);
        output.fill(None);
        assert!(
            rx_admission::admit(
                registry,
                &[a, b],
                &mut tables,
                POLICY,
                &mut Verify,
                &mut output
            )
            .is_err()
        );
        assert!(output.iter().all(Option::is_none));
        verify_cross_link_replay(registry, &mut tables)?;
        Ok(())
    })
}
fn native_ap_subframe(destination: [u8; 6], protocol: u16) -> Vec<u8> {
    // Stock ath12k restores the stripped QoS field after pulling this
    // decapsulated three-address header. The compact prefix still has
    // the original MPDU's complete QoS header.
    let mut native = header(0, 6, false)[..24].to_vec();
    native[0] = 0x08;
    native[16..22].copy_from_slice(&destination);
    native.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0]);
    native.extend_from_slice(&protocol.to_be_bytes());
    native.extend_from_slice(b"payload");
    native
}

fn native_ap_descriptor(
    length: usize,
    position: (bool, bool),
    ordinal: u8,
    status: u32,
    format: u8,
    present: bool,
) -> Result<Metadata, String> {
    let mut bytes = descriptor_bytes(0, 6, true, format, length, 7, (position, status))?;
    bytes[20] = ordinal;
    // QCN9274-family compact MPDU-start INFO6 is at offset 92.
    bytes[95] = u8::from(present) << 6;
    check(Metadata::decode(&bytes, &bytes))
}

#[test]
fn omitted_mpdu_start_needs_complete_independent_subframe_evidence() -> TestResult {
    let mut first = descriptor_bytes(0, 6, true, 1, 39, 7, ((true, false), 0))?;
    first[8] = 12;
    first[95] = 1 << 6;
    let head = check(Metadata::decode(&first, &first))?;
    let mut last = descriptor_bytes(0, 6, true, 1, 51, 7, ((false, true), 0))?;
    last[8] = 12;
    last[20] = 1;
    last[48..].fill(0);
    let mut r = [0; 32];
    r[8] = 2;
    r[11] = 0x78;
    r[12..16].copy_from_slice(&u32::from(MLD_BIT | 9).to_le_bytes());
    r[16] = 1;
    r[28] = 2;
    let a = Event::Reo(check(ReoDestination::parse(&r))?);
    r[16] = 2;
    let b = Event::Reo(check(ReoDestination::parse(&r))?);
    let raw = check(Metadata::decode(&last, &last))?;
    let mut restored = raw;
    check(rx_admission::native_ap_continuation(
        (a, &head),
        (b, &mut restored),
        1,
        Some(&last),
    ))?;
    assert_eq!(restored.mpdu, head.mpdu);
    assert_eq!(restored.msdu, raw.msdu);
    assert_ne!(restored.msdu, head.msdu);
    // An independently populated, identical original needs no substitution.
    check(rx_admission::native_ap_continuation(
        (a, &head),
        (b, &mut restored),
        1,
        None,
    ))?;
    omitted_start_rejects_bad_continuations(a, b, &head, raw, &last, &r)?;
    Ok(())
}

fn omitted_start_rejects_bad_continuations(
    a: Event,
    b: Event,
    head: &Metadata,
    raw: Metadata,
    last: &[u8; 128],
    ring: &[u8; 32],
) -> TestResult {
    for (held, image) in [
        (0, Some(&last[..])),
        (2, Some(&last[..])),
        (1, None),
        (1, Some(&last[..127])),
    ] {
        let mut next = raw;
        assert!(
            rx_admission::native_ap_continuation((a, head), (b, &mut next), held, image).is_err()
        );
        assert_eq!(next, raw);
    }
    for index in 48..128 {
        let mut partial = *last;
        partial[index] = 1;
        let mut next = check(Metadata::decode(&partial, &partial))?;
        let original = next;
        assert_eq!(
            rx_admission::native_ap_continuation((a, head), (b, &mut next), 1, Some(&partial),),
            Err(Error::InvalidHeader)
        );
        assert_eq!(next, original);
    }
    for (index, bit) in [
        (2, 64),
        (8, 1),
        (10, 4),
        (10, 8),
        (11, 16),
        (11, 32),
        (11, 64),
        (12, 1),
        (20, 1),
        (21, 1),
        (24, 1),
        (32, 1),
        (36, 1),
        (43, 128),
        (45, 4),
    ] {
        let mut data = *last;
        data[index] ^= bit;
        let mut next = check(Metadata::decode(&data, &data))?;
        let original = next;
        assert!(
            rx_admission::native_ap_continuation((a, head), (b, &mut next), 1, Some(&data))
                .is_err(),
            "offset {index} bit {bit}"
        );
        assert_eq!(next, original);
    }
    for (index, bit) in [
        (8, 1),
        (9, 1),
        (11, 8),
        (11, 16),
        (12, 1),
        (16, 1),
        (16, 2),
        (16, 4),
        (28, 2),
        (29, 32),
    ] {
        let mut changed_ring = *ring;
        changed_ring[index] ^= bit;
        let changed = Event::Reo(check(ReoDestination::parse(&changed_ring))?);
        let mut next = raw;
        assert!(
            rx_admission::native_ap_continuation((a, head), (changed, &mut next), 1, Some(last))
                .is_err(),
            "ring offset {index} bit {bit}"
        );
        assert_eq!(next, raw);
    }
    Ok(())
}

#[test]
fn native_ap_collector_selection_is_not_header_admission() -> TestResult {
    with_registry(|registry, _, _| {
        let peer = u32::from(MLD_BIT | 9);
        let first = native_ap_descriptor(39, (true, false), 0, 0, 1, true)?;
        let first_route = route(0, first, peer)?;
        let resolved = check(rx_admission::native_ap_peer(registry, first_route, first))?;
        let mut bytes = descriptor_bytes(0, 6, true, 1, 51, 7, ((false, true), 0))?;
        bytes[8..10].copy_from_slice(&12_u16.to_le_bytes());
        bytes[20] = 1;
        bytes[48..].fill(0);
        let tail = check(Metadata::decode(&bytes, &bytes))?;
        let end = route(0, tail, peer)?;
        assert_eq!(
            rx_admission::native_ap_peer(registry, end, tail),
            Ok(resolved)
        );
        assert!(rx_admission::lookup(registry, end, tail).is_err());
        assert!(rx_admission::native_ap_peer(registry, first_route, tail).is_err());
        assert!(rx_admission::native_ap_peer(registry, route(0, tail, 4)?, tail).is_err());
        Ok(())
    })
}

#[test]
fn native_ap_amsdu_requires_contiguous_original_parts_and_pairwise_authorization() -> TestResult {
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install_material(&mut keys, Algorithm::Ccmp128, [0x59; 16])?;
        let tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let bytes = native_ap_subframe(DA, 0x0800);
        let first = native_ap_descriptor(bytes.len(), (true, false), 0, 0, 1, true)?;
        let last = native_ap_descriptor(bytes.len(), (false, true), 1, 0, 1, true)?;
        for (metadata, retained) in [(first, 0), (last, 1)] {
            let frame = part(registry, &tables, 0, metadata, Span::linear(&bytes))?;
            assert_eq!(
                check(
                    frame
                        .binding
                        .native_ap_amsdu(&metadata, POLICY.port, retained)
                )?
                .map(wireless_ieee80211::qos::Tid::get),
                Some(7)
            );
        }
        let closed = wireless_mac80211::rx_data::Port {
            authorized: false,
            ..POLICY.port
        };
        let frame = part(registry, &tables, 0, first, Span::linear(&bytes))?;
        assert_eq!(
            frame.binding.native_ap_amsdu(&first, closed, 0),
            Err(Error::InvalidProtection)
        );

        for (ordinal, status, format, present) in [
            (0, 0, 1, true),
            (2, 0, 1, true),
            (1, 1 << 22, 1, true),
            (1, 0, 0, true),
            (1, 0, 2, true),
            (1, 0, 1, false),
        ] {
            let metadata =
                native_ap_descriptor(bytes.len(), (false, true), ordinal, status, format, present)?;
            let frame = part(registry, &tables, 0, metadata, Span::linear(&bytes))?;
            assert_eq!(
                frame.binding.native_ap_amsdu(&metadata, POLICY.port, 1),
                Err(Error::InvalidBoundary)
            );
        }
        let plain = descriptor(0, 6, false, 1, bytes.len(), 7, (true, true))?;
        let frame = part(registry, &tables, 0, plain, Span::linear(&bytes))?;
        assert_eq!(
            frame.binding.native_ap_amsdu(&plain, POLICY.port, 0),
            Ok(None)
        );
        Ok(())
    })
}

#[test]
fn native_ap_amsdu_commits_one_replay_and_rejects_bad_subframes_atomically() -> TestResult {
    use wireless_mac80211::rx_data::DeliveryFrame;

    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install_material(&mut keys, Algorithm::Ccmp128, [0x59; 16])?;
        let mut tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let a = native_ap_subframe(DA, 0x0800);
        let b = native_ap_subframe(B, 0x86dd);
        let sentinel = native_ap_subframe([0xaa, 0xaa, 3, 0, 0, 0], 0x0800);
        let control = native_ap_subframe(B, 0x888e);
        let first = native_ap_descriptor(a.len(), (true, false), 0, 0, 1, true)?;
        let last = native_ap_descriptor(b.len(), (false, true), 1, 0, 1, true)?;
        let mut output = [None; 2];
        for (a, b) in [(&sentinel, &b), (&a, &control)] {
            let parts = [
                part(registry, &tables, 0, first, Span::linear(a))?,
                part(registry, &tables, 0, last, Span::linear(b))?,
            ];
            assert_eq!(
                rx_admission::admit(
                    registry,
                    &parts,
                    &mut tables,
                    POLICY,
                    &mut Verify,
                    &mut output
                )
                .err(),
                Some(Error::Normalize(
                    wireless_ath12k::rx_decap::Error::InvalidEthernet
                ))
            );
            assert_eq!(output, [None; 2]);
        }

        let parts = [
            part(registry, &tables, 0, first, Span::linear(&a))?,
            part(registry, &tables, 0, last, Span::linear(&b))?,
        ];
        let result = check(rx_admission::admit(
            registry,
            &parts,
            &mut tables,
            POLICY,
            &mut Verify,
            &mut output,
        ))?;
        let Admitted::Protected(proof) = result else {
            return Err("missing replay proof".to_owned());
        };
        assert_eq!(proof.range(), (number(7)?, number(7)?));
        for (received, (destination, protocol)) in
            output.into_iter().zip([(DA, 0x0800), (B, 0x86dd)])
        {
            let mut frames = check(
                received
                    .ok_or("missing subframe")?
                    .deliveries(AggregateFormat::Plain),
            )?;
            let Some(DeliveryFrame::Ethernet(frame)) = check(frames.next().transpose())? else {
                return Err("missing Ethernet subframe".to_owned());
            };
            assert_eq!(frame.header.destination, destination);
            assert_eq!(frame.header.source, A);
            assert_eq!(frame.header.protocol, protocol);
            assert!(frames.next().is_none());
        }
        output.fill(None);
        assert!(
            rx_admission::admit(
                registry,
                &parts,
                &mut tables,
                POLICY,
                &mut Verify,
                &mut output
            )
            .is_err()
        );
        assert_eq!(output, [None; 2]);
        Ok(())
    })
}

#[test]
fn hardware_split_assembly_is_bounded_and_transactional() -> TestResult {
    use core::num::{NonZeroU16, NonZeroU32};
    use rx_admission::{Assembly, AssemblyError, AssemblyLimits, AssemblyProgress};
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Gcmp256)?;
        let tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let bytes = ethernet(0, 0x0800);
        let len = check(u16::try_from(bytes.len()))?;
        let make = |pn, position| -> Result<Part<'_>, String> {
            part(
                registry,
                &tables,
                0,
                descriptor(0, 10, true, 2, bytes.len(), pn, position)?,
                Span::linear(&bytes),
            )
        };
        let a = make(5, (true, false))?;
        let b = make(5, (false, true))?;
        let wrong = make(6, (false, true))?;
        let middle = make(5, (false, false))?;
        let mut assembly = Assembly::new(AssemblyLimits {
            parts: NonZeroU16::new(2).ok_or("parts")?,
            bytes: NonZeroU32::new(u32::from(len) * 2).ok_or("bytes")?,
        });
        assert_eq!(
            assembly.push(&b.binding, b.metadata, len),
            Err(AssemblyError::Boundary)
        );
        assert_eq!(
            assembly.push(&a.binding, a.metadata, len - 1),
            Err(AssemblyError::Length)
        );
        assert_eq!(
            assembly.push(&a.binding, a.metadata, len),
            Ok(AssemblyProgress::Pending)
        );
        assert_eq!(
            assembly.push(&wrong.binding, wrong.metadata, len),
            Err(AssemblyError::Binding)
        );
        assert_eq!(assembly.parts(), 1);
        assert_eq!(
            assembly.push(&b.binding, b.metadata, len),
            Ok(AssemblyProgress::Ready)
        );
        assert_eq!(
            assembly.push(&b.binding, b.metadata, len),
            Err(AssemblyError::Complete)
        );
        assembly.clear();
        assert_eq!(
            assembly.push(&a.binding, a.metadata, len),
            Ok(AssemblyProgress::Pending)
        );
        assert_eq!(
            assembly.push(&middle.binding, middle.metadata, len),
            Ok(AssemblyProgress::Pending)
        );
        assert_eq!(
            assembly.push(&b.binding, b.metadata, len),
            Err(AssemblyError::Limit)
        );
        assert_eq!(assembly.parts(), 2);
        Ok(())
    })
}

fn verify_cross_link_replay(
    registry: &Registry<'_>,
    tables: &mut KeyTables<'_, [u8; 32]>,
) -> TestResult {
    let mut output = [None];
    let cross = ethernet(1, 0x0800);
    let p = part(
        registry,
        tables,
        1,
        descriptor(1, 10, false, 2, cross.len(), 5, (true, true))?,
        Span::linear(&cross),
    )?;
    assert_eq!(
        rx_admission::admit(registry, &[p], tables, POLICY, &mut Verify, &mut output).err(),
        Some(Error::Key(wireless_mac80211::rx_security::Error::Replay))
    );
    let p = part(
        registry,
        tables,
        1,
        descriptor(1, 10, false, 2, cross.len(), 7, (true, true))?,
        Span::linear(&cross),
    )?;
    let keys = tables.pairwise.as_deref_mut().ok_or("keys")?;
    let id = keys.live(0).ok_or("key")?;
    let operation = check(keys.reprogram_quiesced(id))?;
    check(keys.finish_install(operation, Outcome::Accepted))?;
    assert_eq!(
        rx_admission::admit(registry, &[p], tables, POLICY, &mut Verify, &mut output).err(),
        Some(Error::ChangedBinding)
    );
    Ok(())
}
#[test]
fn cleartext_control_port_and_raw_pn_validation() -> TestResult {
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Gcmp256)?;
        let mut tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        for protocol in [0x0800, 0x888e] {
            let bytes = ethernet(0, protocol);
            let p = part(
                registry,
                &tables,
                0,
                descriptor(0, 7, false, 2, bytes.len(), 0, (true, true))?,
                Span::linear(&bytes),
            )?;
            let mut output = [None];
            assert!(matches!(
                check(rx_admission::admit(
                    registry,
                    &[p],
                    &mut tables,
                    POLICY,
                    &mut Verify,
                    &mut output
                ))?,
                Admitted::Open
            ));
            let received = output[0].ok_or("output")?;
            assert_eq!(
                received.deliveries(AggregateFormat::Plain).is_ok(),
                protocol == 0x888e
            );
        }
        let mut raw = header(0, 10, false).to_vec();
        raw.extend_from_slice(&[9, 0, 0, 0x20, 0, 0, 0, 0]);
        raw.extend_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 8, 0]);
        raw.extend_from_slice(b"data");
        raw.resize(raw.len() + Cipher::Gcmp256.trailer(), 0);
        let mut output = [None];
        let bad = part(
            registry,
            &tables,
            0,
            descriptor(0, 10, false, 0, raw.len(), 8, (true, true))?,
            Span::linear(&raw),
        )?;
        assert_eq!(
            rx_admission::admit(
                registry,
                &[bad],
                &mut tables,
                POLICY,
                &mut Verify,
                &mut output
            )
            .err(),
            Some(Error::InvalidProtection)
        );
        let metadata = descriptor(0, 10, false, 0, raw.len(), 9, (true, true))?;
        let slices = [&raw[..27], &raw[27..]];
        let good = part(registry, &tables, 0, metadata, check(Span::new(&slices))?)?;
        check(rx_admission::admit(
            registry,
            &[good],
            &mut tables,
            POLICY,
            &mut Verify,
            &mut output,
        ))?;
        assert!(output[0].is_some());
        Ok(())
    })
}
#[test]
fn tkip_mic_failure_leaves_floor_unchanged() -> TestResult {
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Tkip)?;
        let mut tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let header = header(0, 4, false);
        let payload = [0xaa, 0xaa, 3, 0, 0, 0, 8, 0, 1, 2, 3];
        let mic = check(michael_mic(
            [0x59; 8],
            check(Frame::parse(&header))?,
            Span::linear(&payload),
        ))?;
        let mut raw = header.to_vec();
        raw.extend_from_slice(&[0, 0x20, 11, 0x20, 0, 0, 0, 0]);
        raw.extend_from_slice(&payload);
        raw.extend_from_slice(&mic);
        raw.resize(raw.len() + Cipher::TkipMichael.trailer(), 0);
        let metadata = descriptor(0, 4, false, 0, raw.len(), 11, (true, true))?;
        let mut bad = raw.clone();
        bad[34] ^= 1;
        let p = part(registry, &tables, 0, metadata, Span::linear(&bad))?;
        let mut output = [None];
        let failure = rx_admission::admit(
            registry,
            &[p],
            &mut tables,
            POLICY,
            &mut Verify,
            &mut output,
        );
        let Err(Error::MichaelFailure(report)) = failure else {
            return Err(format!("expected confirmed MIC failure: {failure:?}"));
        };
        assert_eq!(report.transmitter(), A);
        assert_eq!(report.identity().scope, scope);
        assert_eq!(report.identity().index, 0);
        assert_eq!(report.first(), number(11)?);
        assert!(output[0].is_none());
        let keys = tables.pairwise.as_deref().ok_or("keys")?;
        assert_eq!(
            check(keys.floor(
                keys.live(0).ok_or("key")?,
                Traffic::Qos(wireless_ieee80211::qos::Tid::new(7).ok_or("TID")?)
            ))?,
            None
        );
        let slices = [&raw[..36], &raw[36..47], &raw[47..]];
        let p = part(registry, &tables, 0, metadata, check(Span::new(&slices))?)?;
        let proof = check(rx_admission::admit(
            registry,
            &[p],
            &mut tables,
            POLICY,
            &mut Verify,
            &mut output,
        ))?;
        assert!(matches!(proof, Admitted::Protected(_)));
        Ok(())
    })
}

fn multicast_descriptor(
    device: u8,
    from_ds: bool,
    length: usize,
    pn: u64,
) -> Result<Metadata, String> {
    let mut bytes = [0; 128];
    let flag = if from_ds { 1 << 14 } else { 1 << 2 };
    bytes[10..12].copy_from_slice(&((7u16 << 3) | (3 << 12) | (1 << 9) | flag).to_le_bytes());
    bytes[16..20].copy_from_slice(&check(u32::try_from(length))?.to_le_bytes());
    bytes[20..24].copy_from_slice(&(2u32 << 8).to_le_bytes());
    bytes[47] = 128;
    bytes[52..60].copy_from_slice(&pn.to_le_bytes());
    bytes[68..72].copy_from_slice(&(10u32 << 2).to_le_bytes());
    bytes[82..84].copy_from_slice(&12u16.to_le_bytes());
    bytes[84..88].copy_from_slice(&((0x123u32 << 20) | 0x2df).to_le_bytes());
    let mut header = header(device, 10, false);
    let mut destination = DA;
    destination[0] |= 1;
    if from_ds {
        header[1] = 0x42;
        header[4..10].copy_from_slice(&destination);
        header[16..22].copy_from_slice(&MLD);
    } else {
        header[16..22].copy_from_slice(&destination);
    }
    bytes[96..120].copy_from_slice(&header[..24]);
    bytes[126..128].copy_from_slice(&header[24..26]);
    check(Metadata::decode(&bytes, &bytes))
}

#[test]
fn multicast_destination_routing_does_not_select_the_wrong_key_scope() -> TestResult {
    with_registry(|registry, pairwise, group| {
        let mut pair = Keys::new(pairwise, false);
        install(&mut pair, Algorithm::Gcmp256)?;
        let mut group_keys = Keys::new(group, true);
        install(&mut group_keys, Algorithm::Gcmp256)?;
        let mut tables = KeyTables {
            pairwise: Some(&mut pair),
            group: Some(&mut group_keys),
        };
        let mut bytes = ethernet(0, 0x0800);
        bytes[0] |= 1;
        let metadata = multicast_descriptor(0, false, bytes.len(), 6)?;
        // Ring metadata deliberately has the invalid peer sentinel; for
        // multicast DA the compact software peer ID is authoritative.
        let binding = check(rx_admission::capture(
            registry,
            route(0, metadata, 0x3fff)?,
            metadata,
            &tables,
        ))?;
        let p = Part {
            binding,
            metadata,
            bytes: Span::linear(&bytes),
        };
        let mut output = [None];
        let Admitted::Protected(proof) = check(rx_admission::admit(
            registry,
            &[p],
            &mut tables,
            POLICY,
            &mut Verify,
            &mut output,
        ))?
        else {
            return Err("expected pairwise proof".to_owned());
        };
        assert_eq!(proof.identity().scope, pairwise);
        // Same PN on a real group-receiver frame uses the independent
        // link GTK counter, not the already advanced pairwise domain.
        bytes[6..12].copy_from_slice(&MLD);
        let metadata = multicast_descriptor(0, true, bytes.len(), 6)?;
        let binding = check(rx_admission::capture(
            registry,
            route(0, metadata, 0x3fff)?,
            metadata,
            &tables,
        ))?;
        let p = Part {
            binding,
            metadata,
            bytes: Span::linear(&bytes),
        };
        let policy = Policy {
            role: Role::Station,
            ..POLICY
        };
        let mut group_output = [None];
        let Admitted::Protected(proof) = check(rx_admission::admit(
            registry,
            &[p],
            &mut tables,
            policy,
            &mut Verify,
            &mut group_output,
        ))?
        else {
            return Err("expected group proof".to_owned());
        };
        assert_eq!(proof.identity().scope, group);
        let metadata = multicast_descriptor(1, true, bytes.len(), 7)?;
        assert_eq!(
            rx_admission::capture(registry, route(1, metadata, 0x3fff)?, metadata, &tables),
            Err(Error::WrongScope)
        );
        Ok(())
    })
}

#[test]
fn rejected_aggregate_subframe_preserves_other_deliveries_and_replay_commit() -> TestResult {
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Gcmp256)?;
        let mut tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let good = ethernet(0, 0x0800);
        let mut forged = ethernet(0, 0x0800);
        forged[6..12].copy_from_slice(&B);
        let first = part(
            registry,
            &tables,
            0,
            descriptor(0, 10, true, 2, forged.len(), 5, (true, false))?,
            Span::linear(&forged),
        )?;
        let last = part(
            registry,
            &tables,
            0,
            descriptor(0, 10, true, 2, good.len(), 5, (false, true))?,
            Span::linear(&good),
        )?;
        let mut output = [None; 2];
        let admitted = check(rx_admission::admit(
            registry,
            &[first, last],
            &mut tables,
            POLICY,
            &mut Verify,
            &mut output,
        ))?;
        let Admitted::Protected(proof) = admitted else {
            return Err("missing proof".to_owned());
        };
        assert_eq!(proof.range(), (number(5)?, number(5)?));
        assert!(output[0].is_none());
        assert!(output[1].is_some());
        output.fill(None);
        assert!(
            rx_admission::admit(
                registry,
                &[first, last],
                &mut tables,
                POLICY,
                &mut Verify,
                &mut output
            )
            .is_err()
        );
        assert!(output.iter().all(Option::is_none));
        Ok(())
    })
}

fn wbm_event(source: ErrorSource, code: u8, flags: u32, internal: bool) -> Result<Event, String> {
    let mut bytes = [0; 32];
    bytes[4..8].copy_from_slice(&(u32::from(WAVE7.rx().release()) << 8).to_le_bytes());
    let reason = match source {
        ErrorSource::Reo => 2 | (u32::from(code) << 26),
        ErrorSource::Rxdma => 1 | (u32::from(code) << 19),
    };
    bytes[8..12].copy_from_slice(&(reason | (u32::from(internal) << 31)).to_le_bytes());
    bytes[12..16].copy_from_slice(&((1u32 << 27) | (7 << 28)).to_le_bytes());
    bytes[16..20].copy_from_slice(&12u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&flags.to_le_bytes());
    Ok(Event::Wbm(check(WbmRelease::parse(&bytes, WAVE7.rx()))?))
}

fn exception_route(source: ErrorSource, code: u8) -> Result<Route, String> {
    let event = wbm_event(source, code, 3, false)?;
    check(Route::from_events(
        origin(0),
        event,
        event,
        MetadataVersion::V0,
    ))
}

#[test]
fn every_wbm_exception_code_and_continuation_is_classified() -> TestResult {
    for source in [ErrorSource::Reo, ErrorSource::Rxdma] {
        for code in 0..32 {
            let expected = match (source, code) {
                (ErrorSource::Reo, 0) => Some(Exception::MissingQueue),
                (ErrorSource::Rxdma, 17) => Some(Exception::UnauthorizedWds),
                (ErrorSource::Rxdma, 3 | 4) => Some(Exception::Michael),
                _ => None,
            };
            for flags in [3, 5, 1 << 17 | 3] {
                for internal in [false, true] {
                    let event = wbm_event(source, code, flags, internal)?;
                    let route = Route::from_events(origin(0), event, event, MetadataVersion::V0);
                    if let Some(exception) = expected.filter(|_| flags == 3 && !internal) {
                        assert_eq!(check(route)?.exception(), Some(exception));
                    } else {
                        assert_eq!(route.err(), Some(Error::InvalidRoute));
                    }
                }
            }
        }
    }
    let first = wbm_event(ErrorSource::Rxdma, 3, 5, false)?;
    let last = wbm_event(ErrorSource::Rxdma, 4, 2, false)?;
    assert_eq!(
        Route::from_events(origin(0), first, last, MetadataVersion::V0).err(),
        Some(Error::InvalidRoute)
    );
    Ok(())
}

#[test]
fn unauthorized_wds_exception_delivers_only_actual_single_eapol() -> TestResult {
    with_registry(|registry, _, _| {
        let mut tables = KeyTables::<[u8; 32]> {
            pairwise: None,
            group: None,
        };
        let route = exception_route(ErrorSource::Rxdma, 17)?;
        for protocol in [0x888e, 0x0800, 0x86dd] {
            for aggregate in [false, true] {
                let frame = ethernet(0, protocol);
                let metadata = descriptor(0, 7, aggregate, 2, frame.len(), 0, (true, true))?;
                let binding = check(rx_admission::capture(registry, route, metadata, &tables))?;
                let part = Part {
                    binding,
                    metadata,
                    bytes: Span::linear(&frame),
                };
                let mut output = [None];
                let policy = Policy {
                    cleartext: Cleartext::Allowed,
                    ..POLICY
                };
                let result = rx_admission::admit(
                    registry,
                    &[part],
                    &mut tables,
                    policy,
                    &mut Verify,
                    &mut output,
                );
                if protocol == 0x888e && !aggregate {
                    assert!(matches!(result, Ok(Admitted::Open)));
                    assert!(output[0].is_some());
                } else {
                    assert!(result.is_err());
                    assert!(output[0].is_none());
                }
            }
        }
        // The missing-queue path is not a controlled-port-only exception.
        let frame = ethernet(0, 0x0800);
        let metadata = descriptor(0, 7, false, 2, frame.len(), 0, (true, true))?;
        let route = exception_route(ErrorSource::Reo, 0)?;
        let binding = check(rx_admission::capture(registry, route, metadata, &tables))?;
        let mut output = [None];
        check(rx_admission::admit(
            registry,
            &[Part {
                binding,
                metadata,
                bytes: Span::linear(&frame),
            }],
            &mut tables,
            Policy {
                cleartext: Cleartext::Allowed,
                ..POLICY
            },
            &mut Verify,
            &mut output,
        ))?;
        assert!(output[0].is_some());
        Ok(())
    })
}

struct HardwareMichael(MichaelStatus);
impl MichaelVerifier<[u8; 32]> for HardwareMichael {
    fn verify_stripped(&mut self, part: &Part<'_>, _: &[u8; 32]) -> MichaelStatus {
        assert_eq!(part.binding.exception(), Some(Exception::Michael));
        self.0
    }
}
#[test]
fn hardware_michael_is_notification_only_and_requires_qualified_evidence() -> TestResult {
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Tkip)?;
        let identity = keys.live(0).ok_or("key")?;
        let mut tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let frame = ethernet(0, 0x0800);
        let route = exception_route(ErrorSource::Rxdma, 4)?;
        let metadata = descriptor_status(0, 4, false, 2, frame.len(), 11, ((true, true), 1 << 28))?;
        let binding = check(rx_admission::capture(registry, route, metadata, &tables))?;
        let part = Part {
            binding,
            metadata,
            bytes: Span::linear(&frame),
        };
        let mut output = [None];
        let mut verifier = HardwareMichael(MichaelStatus::Mismatch);
        assert_eq!(
            rx_admission::admit(
                registry,
                &[part],
                &mut tables,
                POLICY,
                &mut verifier,
                &mut output
            )
            .err(),
            Some(Error::ExceptionPolicy)
        );
        assert!(output[0].is_none());
        for status in [MichaelStatus::Verified, MichaelStatus::Unavailable] {
            assert_eq!(
                rx_admission::report_hardware_michael(
                    registry,
                    &part,
                    &tables,
                    POLICY,
                    &mut HardwareMichael(status)
                ),
                Err(Error::MissingMic)
            );
        }
        let failure = check(rx_admission::report_hardware_michael(
            registry,
            &part,
            &tables,
            POLICY,
            &mut verifier,
        ))?;
        assert_eq!(failure.identity(), identity);
        assert_eq!(failure.transmitter(), A);
        assert_eq!(failure.first(), number(11)?);
        let traffic = Traffic::Qos(wireless_ieee80211::qos::Tid::new(7).ok_or("TID")?);
        let keys = tables.pairwise.as_deref_mut().ok_or("keys")?;
        assert_eq!(check(keys.floor(identity, traffic))?, None);
        let ticket = check(keys.preflight(identity, traffic, &[number(11)?]))?;
        let _proof = check(keys.commit_authenticated(ticket))?;
        assert_eq!(
            rx_admission::report_hardware_michael(registry, &part, &tables, POLICY, &mut verifier),
            Err(Error::Key(wireless_mac80211::rx_security::Error::Replay))
        );
        Ok(())
    })
}
#[test]
fn hardware_mic_flag_must_be_real_tkip_without_unrelated_errors() -> TestResult {
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Tkip)?;
        let tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let route = exception_route(ErrorSource::Rxdma, 3)?;
        for (cipher, aggregate, status) in [
            (7, false, 1 << 28),
            (6, false, 1 << 28),
            (4, true, 1 << 28),
            (4, false, 0),
            (4, false, (1 << 28) | (1 << 31)),
            (4, false, (1 << 28) | (1 << 15)),
        ] {
            let metadata =
                descriptor_status(0, cipher, aggregate, 2, 21, 11, ((true, true), status))?;
            assert!(rx_admission::capture(registry, route, metadata, &tables).is_err());
        }
        Ok(())
    })
}

#[test]
fn lookup_selects_shared_mlo_pairwise_and_per_link_group_key_scope() -> TestResult {
    with_registry(|registry, pair, group| {
        let bytes = ethernet(0, 0x0800);
        let mut keys = Keys::new(pair, false);
        install(&mut keys, Algorithm::Gcmp256)?;
        let tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let mut domains = [None; 2];
        for device in [0u8, 1] {
            let metadata = descriptor(device, 10, false, 2, bytes.len(), 5, (true, true))?;
            let route = route(
                device,
                metadata,
                u32::from(MLD_BIT | 9) | (u32::from(device) << 16),
            )?;
            let lookup = check(rx_admission::lookup(registry, route, metadata))?;
            assert_eq!(lookup.key_scope(), Some(pair));
            assert_eq!(lookup.peer().spec.device, device);
            let binding = check(rx_admission::capture(registry, route, metadata, &tables))?;
            assert_eq!(lookup.peer(), binding.peer());
            assert_eq!(lookup.block_ack_domain(), binding.block_ack_domain());
            assert_eq!(binding.sequence().get(), 0x123);
            domains[usize::from(device)] = binding.block_ack_domain();
        }
        assert_eq!(domains[0], domains[1]);
        assert!(domains[0].is_some());
        // The group address in the captured wireless header, rather than
        // a decapsulated Ethernet DA, selects the per-link replay table.
        let metadata = multicast_descriptor(0, true, bytes.len(), 5)?;
        let route = route(0, metadata, 12)?;
        let lookup = check(rx_admission::lookup(registry, route, metadata))?;
        assert_eq!(lookup.key_scope(), Some(group));
        assert_eq!(lookup.block_ack_domain(), None);

        let metadata = descriptor(0, 10, false, 2, bytes.len(), 6, (true, true))?;
        let checked_route = self::route(0, metadata, u32::from(MLD_BIT | 9))?;
        let checked = check(rx_admission::CheckedLookup::new(
            registry,
            checked_route,
            &metadata,
        ))?;
        assert!(checked.capture(registry, &tables).is_ok());
        check(registry.unmap_link(0, BOOT, 12))?;
        assert!(checked.capture(registry, &tables).is_err());
        Ok(())
    })
}

#[derive(Debug)]
struct OrderedPacket {
    binding: rx_admission::Binding,
    id: u8,
}

impl wireless_ath12k::rx_dispatch::Mpdu for OrderedPacket {
    fn binding(&self) -> &rx_admission::Binding {
        &self.binding
    }
}

fn agreement(tid: u8, amsdu: bool) -> Result<wireless_mac80211::rx_ba::Agreement, String> {
    use core::num::NonZeroU16;
    use wireless_ieee80211::{
        block_ack::{AddRequest, Encoding, Parameters},
        sequence::SequenceControl,
    };
    use wireless_mac80211::rx_ba::{self, AggregationMode, Capabilities, Decision};
    let request = AddRequest {
        encoding: Encoding::Normal,
        dialog_token: 7,
        parameters: Parameters::from_wire((8u16 << 6 | u16::from(tid) << 2 | 3).to_le_bytes()),
        timeout_tu: 200,
        start: SequenceControl::from_wire([0x30, 0x12]),
        elements: &[],
    };
    let caps = Capabilities {
        mode: Some(AggregationMode::MultiLink),
        max_window: NonZeroU16::new(8).ok_or("window")?,
        admit: true,
        delayed_policy: false,
        encoding: Encoding::Normal,
        receive_amsdu: amsdu,
    };
    let Decision::Install(agreement) = check(rx_ba::negotiate(request, caps, None))? else {
        return Err("not installed".into());
    };
    Ok(agreement)
}

#[test]
fn software_reorder_lane_rejects_stale_keys_and_shares_mlo_sequence_domain() -> TestResult {
    use core::num::NonZeroU32;
    use wireless_ath12k::rx_dispatch::{self, Software};
    use wireless_mac80211::reorder::{Discard, Event, Slot};
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Gcmp256)?;
        let mut tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let bytes = ethernet(0, 0x0800);
        let a = part(
            registry,
            &tables,
            0,
            descriptor(0, 10, false, 2, bytes.len(), 5, (true, true))?,
            Span::linear(&bytes),
        )?
        .binding;
        let b = part(
            registry,
            &tables,
            1,
            descriptor(1, 10, false, 2, bytes.len(), 6, (true, true))?,
            Span::linear(&bytes),
        )?
        .binding;
        let station = a.peer().station;
        let clock = NonZeroU32::new(1000).ok_or("clock")?;
        let slots = || (0..8).map(|_| Slot::empty()).collect::<Vec<_>>();
        let mut lane = check(Software::new(
            station,
            agreement(7, true)?,
            slots(),
            clock,
            0,
        ))?;
        let mut events = Vec::new();
        check(lane.receive(
            OrderedPacket { binding: a, id: 1 },
            registry,
            &tables,
            11,
            |event| events.push(event),
        ))?;
        check(lane.receive(
            OrderedPacket { binding: b, id: 2 },
            registry,
            &tables,
            12,
            |event| events.push(event),
        ))?;
        assert!(matches!(
            &events[..],
            [
                Event::Deliver {
                    packet: OrderedPacket { id: 1, .. },
                    ..
                },
                Event::Discard {
                    packet: OrderedPacket { id: 2, .. },
                    reason: Discard::OldSequence,
                    ..
                }
            ]
        ));
        let deadline = lane.inactivity_deadline();
        let key = a.key_epoch().ok_or("missing key")?;
        let table = tables.pairwise.as_deref_mut().ok_or("missing table")?;
        let operation = check(table.begin_remove(key.identity()))?;
        check(table.finish_remove(operation, Outcome::Accepted))?;
        let error = lane
            .receive(
                OrderedPacket { binding: a, id: 3 },
                registry,
                &tables,
                13,
                |event| events.push(event),
            )
            .err()
            .ok_or("stale key accepted")?;
        assert!(matches!(
            error.reason,
            rx_dispatch::Error::Admission(Error::Key(_))
        ));
        assert_eq!(error.owner.id, 3);
        assert_eq!(lane.inactivity_deadline(), deadline);
        assert_eq!(events.len(), 2);
        Ok(())
    })
}

#[test]
fn software_reorder_lane_rejects_unnegotiated_aggregate_and_null_data() -> TestResult {
    use core::num::NonZeroU32;
    use wireless_ath12k::rx_dispatch::{self, Software};
    use wireless_mac80211::reorder::Slot;
    with_registry(|registry, scope, _| {
        let mut keys = Keys::new(scope, false);
        install(&mut keys, Algorithm::Gcmp256)?;
        let tables = KeyTables {
            pairwise: Some(&mut keys),
            group: None,
        };
        let bytes = ethernet(0, 0x0800);
        let mut metadata = descriptor(0, 10, true, 2, bytes.len(), 5, (true, true))?;
        let route = route(0, metadata, u32::from(MLD_BIT | 9))?;
        let binding = check(rx_admission::capture(registry, route, metadata, &tables))?;
        let mut lane = check(Software::new(
            binding.peer().station,
            agreement(7, false)?,
            (0..8).map(|_| Slot::empty()).collect::<Vec<_>>(),
            NonZeroU32::new(1000).ok_or("clock")?,
            0,
        ))?;
        let mut wrong = check(Software::new(
            binding.peer().station,
            agreement(6, true)?,
            (0..8).map(|_| Slot::empty()).collect::<Vec<_>>(),
            NonZeroU32::new(1000).ok_or("clock")?,
            0,
        ))?;
        let err = wrong
            .receive(
                OrderedPacket { binding, id: 0 },
                registry,
                &tables,
                10,
                |_| {},
            )
            .err()
            .ok_or("wrong TID accepted")?;
        assert_eq!(err.reason, rx_dispatch::Error::WrongDomain);
        assert_eq!(err.owner.id, 0);
        let deadline = lane.inactivity_deadline();
        let err = lane
            .receive(
                OrderedPacket { binding, id: 0 },
                registry,
                &tables,
                10,
                |_| {},
            )
            .err()
            .ok_or("aggregate accepted")?;
        assert_eq!(err.reason, rx_dispatch::Error::Aggregation);
        assert_eq!(lane.inactivity_deadline(), deadline);
        metadata.mpdu.frame_control |= 1 << 6;
        assert_eq!(
            rx_admission::lookup(registry, route, metadata),
            Err(Error::InvalidHeader)
        );
        Ok(())
    })
}
