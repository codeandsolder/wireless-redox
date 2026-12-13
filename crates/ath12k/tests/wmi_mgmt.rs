// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    htt::PeerMap,
    peer::{Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, StationSlot},
    transport::{BootIdentity, Radio, VifTarget},
    wmi::{Header, MessageId, Tag},
    wmi_mgmt::{DiscoveryRoute, Error, ReceiveLink, Received},
};
use wireless_mac80211::{
    bip::{self, Binding, Crypto, Input},
    pmf::{self, Peer},
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, BipAlgorithm, BipKeys, Install, Keys, Outcome, Scope, Traffic},
};

const LOCAL: [u8; 6] = [2, 11, 12, 13, 14, 15];
const POLICY: Peer = Peer::Known {
    associated: true,
    pmf: true,
    pairwise_required: true,
    beacon_required: false,
    encrypted_association: false,
};
const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];
const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
type TestResult = Result<(), String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn tlv(message: &mut Vec<u8>, tag: Tag, value: &[u8]) -> TestResult {
    let length = u32::try_from(value.len()).map_err(|e| format!("{e:?}"))?;
    message.extend_from_slice(&(u32::from(tag.0) << 16 | length).to_le_bytes());
    message.extend_from_slice(value);
    Ok(())
}
fn header(length: usize, status: u32) -> Result<[u8; 68], String> {
    let mut fixed = [0; 68];
    let words = [
        36,
        40,
        6000,
        11,
        u32::try_from(length).map_err(|e| format!("{e:?}"))?,
        status,
        1,
        2,
        3,
        4,
        0xdead_beef,
        0xffff_ffd8,
        15,
        0x1234_5678,
        0x9abc_def0,
        7,
        5180,
    ];
    for (out, word) in fixed.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *out = word.to_le_bytes();
    }
    Ok(fixed)
}
fn message(frame: &[u8], length: usize, status: u32) -> Result<Vec<u8>, String> {
    let mut message = Header {
        id: MessageId::MGMT_RX,
        upper: 0,
    }
    .to_wire()
    .to_vec();
    tlv(&mut message, Tag::MGMT_RX_HEADER, &header(length, status)?)?;
    tlv(&mut message, Tag::ARRAY_BYTE, frame)?;
    Ok(message)
}
#[test]
fn management_event_bounds_frame_by_first_byte_array_and_preserves_wire_fields() -> TestResult {
    let mut frame = [0; 28];
    frame[0] = 0xc0;
    frame[26..].fill(0xff);
    let mut bytes = message(&frame, 26, 0)?;
    tlv(&mut bytes, Tag::ARRAY_BYTE, &[1, 2, 3, 4])?;
    let rx = check(Received::parse(&bytes))?;
    assert_eq!(rx.bytes(), &frame[..26]);
    let metadata = rx.metadata();
    assert_eq!(
        (
            metadata.channel,
            metadata.snr,
            metadata.rate,
            metadata.phy_mode
        ),
        (36, 40, 6000, 11)
    );
    assert_eq!(metadata.chain_rssi, [1, 2, 3, 4]);
    assert_eq!(metadata.rssi, -40);
    assert_eq!(metadata.tsf, 0x9abc_def0_1234_5678);
    assert_eq!((metadata.pdev, metadata.frequency), (7, 5180));
    let mut truncated = message(&frame, 29, 0)?;
    tlv(&mut truncated, Tag::ARRAY_BYTE, &[1, 2, 3, 4])?;
    assert_eq!(
        Received::parse(&truncated).err(),
        Some(Error::InvalidExtent)
    );
    let mut duplicate = message(&frame, 26, 0)?;
    tlv(&mut duplicate, Tag::MGMT_RX_HEADER, &header(26, 0)?)?;
    assert_eq!(
        Received::parse(&duplicate).err(),
        Some(Error::DuplicateHeader)
    );
    let mut short = Header {
        id: MessageId::MGMT_RX,
        upper: 0,
    }
    .to_wire()
    .to_vec();
    tlv(&mut short, Tag::MGMT_RX_HEADER, &[0; 64])?;
    tlv(&mut short, Tag::ARRAY_BYTE, &frame)?;
    assert_eq!(Received::parse(&short).err(), Some(Error::ShortHeader));
    assert_eq!(
        Received::parse(&message(&frame, 1, 0)?).err(),
        Some(Error::InvalidFrame)
    );
    let bytes = message(&frame, 26, 0x39)?;
    let status = check(Received::parse(&bytes))?.metadata().status;
    assert!(status.fatal() && status.michael_failed() && !status.clean());
    Ok(())
}

#[derive(Debug, Default)]
struct TestCrypto {
    calls: usize,
}
impl Crypto<[u8; 16]> for TestCrypto {
    type Error = ();
    fn tag(
        &mut self,
        algorithm: BipAlgorithm,
        key: &[u8; 16],
        input: Input<'_>,
    ) -> Result<[u8; 16], ()> {
        self.calls += 1;
        assert_eq!(algorithm, BipAlgorithm::Cmac128);
        assert_eq!(*key, [0x42; 16]);
        assert_eq!(input.aad[8..14], ADDRESS);
        Ok([0x5a; 16])
    }
}
fn install(
    keys: &mut BipKeys<[u8; 16]>,
) -> Result<wireless_mac80211::rx_security::Identity, String> {
    let mut proposed = Some([0x42; 16]);
    let mut retired = None;
    let Install::Program(op) =
        check(keys.stage(4, BipAlgorithm::Cmac128, None, &mut proposed, &mut retired))?
    else {
        return Err("stage".into());
    };
    check(keys.finish_install(op, Outcome::Accepted))?;
    Ok(op.identity())
}
fn registered_management_link(
    registry: &mut Registry<'_>,
) -> Result<(Binding, ReceiveLink), String> {
    let station = check(registry.create_station(ADDRESS, Mode::Single))?;
    let link = check(registry.create_link(
        station,
        LinkSpec {
            device: 0,
            pdev: 1,
            hardware_link: 3,
            logical_link: 0,
            ieee_link: 0,
            vif: wireless_ath12k::transport::VifTarget {
                radio: wireless_ath12k::transport::Radio {
                    boot: BOOT,
                    firmware_pdev: 7,
                },
                vdev: 2,
                incarnation: NonZeroU64::MIN,
            },
            address: ADDRESS,
        },
    ))?;
    let command = check(registry.prepare_create(
        link,
        wireless_ath12k::wmi_peer::Kind::Default,
        &mut [0; 36],
    ))?;
    check(registry.publication(command.ticket()))?.commit();
    check(registry.map_link(
        0,
        BOOT,
        PeerMap {
            vdev: 2,
            peer: 12,
            address: ADDRESS,
            hardware: None,
        },
    ))?;
    check(registry.activate(link))?;
    let scope = Scope::Group {
        peer: station.generation(),
        link: link.generation(),
    };
    let binding = Binding {
        scope,
        transmitter: ADDRESS,
        bssid: ADDRESS,
    };
    let route = ReceiveLink {
        boot: BOOT,
        device: 0,
        pdev: 1,
        firmware_pdev: 7,
        link,
        bssid: ADDRESS,
        local: LOCAL,
        cac_running: false,
    };
    Ok((binding, route))
}

fn reject_wrong_management_route(
    received: &Received<'_>,
    registry: &Registry<'_>,
    route: ReceiveLink,
    rx: &mut BipKeys<[u8; 16]>,
    crypto: &mut TestCrypto,
    frame: &[u8],
    length: usize,
) -> TestResult {
    for wrong in [
        ReceiveLink {
            boot: BootIdentity {
                generation: NonZeroU64::MIN.saturating_add(1),
                ..BOOT
            },
            ..route
        },
        ReceiveLink { device: 1, ..route },
        ReceiveLink { pdev: 0, ..route },
        ReceiveLink {
            firmware_pdev: 1,
            ..route
        },
    ] {
        assert_eq!(
            received
                .admit_clear(registry, wrong, POLICY, Some(&mut *rx), crypto)
                .err(),
            Some(Error::WrongRadio)
        );
    }
    assert_eq!(
        received
            .admit_clear(
                registry,
                ReceiveLink {
                    cac_running: true,
                    ..route
                },
                POLICY,
                Some(&mut *rx),
                crypto
            )
            .err(),
        Some(Error::Cac)
    );
    let bad = message(frame, length, 0x10)?;
    assert_eq!(
        check(Received::parse(&bad))?
            .admit_clear(registry, route, POLICY, Some(&mut *rx), crypto)
            .err(),
        Some(Error::ReceiveStatus)
    );
    assert_eq!(crypto.calls, 1);
    Ok(())
}

#[test]
fn bip_admission_is_bound_to_boot_radio_association_and_error_free_event() -> TestResult {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default()];
    let mut links = [LinkSlot::default()];
    let mut by_link = [None; 64];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(BOOT);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        64,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let (binding, route) = registered_management_link(&mut registry)?;
    let scope = binding.scope;
    let mut tx = check(BipKeys::new_management(scope, false))?;
    let tx_key = install(&mut tx)?;
    let mut rx = check(BipKeys::new_management(scope, true))?;
    let rx_key = install(&mut rx)?;
    let mut crypto = TestCrypto::default();
    let mut frame = [0; 64];
    frame[0] = 0xc0;
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&ADDRESS);
    frame[16..22].copy_from_slice(&ADDRESS);
    let length = check(bip::protect(
        &mut tx,
        binding,
        tx_key,
        &mut frame,
        26,
        &mut crypto,
    ))?;
    let bytes = message(&frame, length, 0)?;
    let received = check(Received::parse(&bytes))?;
    reject_wrong_management_route(
        &received,
        &registry,
        route,
        &mut rx,
        &mut crypto,
        &frame,
        length,
    )?;
    let admitted =
        check(received.admit_clear(&registry, route, POLICY, Some(&mut rx), &mut crypto))?;
    assert_eq!(admitted.wire_header, &frame[..24]);
    assert_eq!(admitted.body, &frame[24..26]);
    assert_eq!(admitted.proof.ok_or("proof")?.identity(), rx_key);
    assert_eq!(
        check(rx.floor(rx_key, Traffic::Management))?.map(PacketNumber::get),
        Some(1)
    );
    assert!(matches!(
        received.admit_clear(&registry, route, POLICY, Some(&mut rx), &mut crypto),
        Err(Error::Protection(pmf::Error::Bip(bip::Error::Key(_))))
    ));
    let clear_bytes = message(&frame, 26, 0)?;
    let clear = check(Received::parse(&clear_bytes))?;
    let rejection = clear
        .admit_clear(&registry, route, POLICY, Some(&mut rx), &mut crypto)
        .err()
        .ok_or("unprotected deauthentication admitted")?;
    let notice = clear.unprotected_notice(rejection).ok_or("notice")?;
    assert_eq!(notice.kind(), pmf::NoticeKind::Deauthentication);
    assert_eq!(notice.bytes(), &frame[..26]);
    assert!(clear.unprotected_notice(Error::WrongRadio).is_none());
    check(registry.begin_delete(route.link))?;
    assert!(matches!(
        received.admit_clear(&registry, route, POLICY, Some(&mut rx), &mut crypto),
        Err(Error::Peer(_))
    ));
    assert_eq!(crypto.calls, 2);
    Ok(())
}

#[test]
fn discovery_uses_live_radio_and_band_qualified_channel_not_peer_registry() -> TestResult {
    use wireless_ieee80211::{
        channel::{Band, Channel},
        discovery::{Kind, Ssid},
    };
    let radio = Radio {
        boot: BOOT,
        firmware_pdev: 7,
    };
    let route = DiscoveryRoute {
        target: VifTarget {
            radio,
            vdev: 2,
            incarnation: NonZeroU64::MIN,
        },
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
        local_addresses: &[LOCAL],
    };
    let mut frame = vec![0; 40];
    frame[0] = 0x80;
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&ADDRESS);
    frame[16..22].copy_from_slice(&ADDRESS);
    frame[32..34].copy_from_slice(&100u16.to_le_bytes());
    frame[36..].copy_from_slice(&[0, 2, b'a', b'p']);
    let bytes = message(&frame, frame.len(), 0)?;
    let rx = check(Received::parse(&bytes))?;
    let found = check(rx.discover(radio, route))?;
    assert_eq!(found.observation.kind, Kind::Beacon);
    assert_eq!(found.observation.ssid, Ssid::Named(b"ap"));
    assert_eq!(found.metadata.rssi, -40);
    assert_eq!(found.target, route.target);
    let stale = Radio {
        boot: BootIdentity {
            generation: NonZeroU64::MAX,
            ..BOOT
        },
        ..radio
    };
    assert_eq!(rx.discover(stale, route).err(), Some(Error::WrongRadio));
    assert_eq!(
        rx.discover(
            radio,
            DiscoveryRoute {
                channel: Channel {
                    band: Band::Ghz6,
                    number: 36
                },
                ..route
            }
        )
        .err(),
        Some(Error::WrongChannel)
    );
    frame[0] = 0x50;
    frame[4..10].copy_from_slice(&LOCAL);
    let bytes = message(&frame, frame.len(), 0)?;
    let rx = check(Received::parse(&bytes))?;
    assert_eq!(
        check(rx.discover(radio, route))?.observation.kind,
        Kind::ProbeResponse
    );
    assert_eq!(
        rx.discover(
            radio,
            DiscoveryRoute {
                local_addresses: &[],
                ..route
            }
        )
        .err(),
        Some(Error::WrongReceiver)
    );
    let bad = message(&frame, frame.len(), 1)?;
    assert_eq!(
        check(Received::parse(&bad))?.discover(radio, route).err(),
        Some(Error::ReceiveStatus)
    );
    // Firmware lacking the explicit MHz field must match the qualified
    // band's channel number; no frequency is guessed from a global table.
    let mut bytes = message(&frame, frame.len(), 0)?;
    bytes[8 + 64..8 + 68].fill(0);
    let rx = check(Received::parse(&bytes))?;
    assert_eq!(check(rx.discover(radio, route))?.channel, route.channel);
    assert_eq!(
        rx.discover(
            radio,
            DiscoveryRoute {
                channel: Channel {
                    band: Band::Ghz5,
                    number: 40
                },
                ..route
            }
        )
        .err(),
        Some(Error::WrongChannel)
    );
    Ok(())
}

#[test]
fn ap_unassociated_management_preserves_initial_frames_and_rejects_foreign_or_robust_traffic()
-> TestResult {
    use wireless_ath12k::wmi_mgmt::ApRoute;
    use wireless_ieee80211::channel::{Band, Channel};
    let radio = Radio {
        boot: BOOT,
        firmware_pdev: 7,
    };
    let route = ApRoute {
        target: VifTarget {
            radio,
            vdev: 3,
            incarnation: NonZeroU64::MIN,
        },
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
        bssid: LOCAL,
    };
    let mut frame = [0; 30];
    frame[0] = 0xb0;
    frame[4..10].copy_from_slice(&LOCAL);
    frame[10..16].copy_from_slice(&ADDRESS);
    frame[16..22].copy_from_slice(&LOCAL);
    let bytes = message(&frame, frame.len(), 0)?;
    let rx = check(Received::parse(&bytes))?;
    let admitted = check(route.unassociated(radio, rx.metadata(), rx.bytes()))?;
    assert_eq!(admitted.frame, frame);
    assert_eq!(admitted.target, route.target);
    let mut foreign = rx.metadata();
    foreign.frequency = 5200;
    assert_eq!(
        route.unassociated(radio, foreign, &frame).err(),
        Some(Error::WrongChannel)
    );
    assert_eq!(
        route
            .unassociated(
                Radio {
                    firmware_pdev: 8,
                    ..radio
                },
                rx.metadata(),
                &frame
            )
            .err(),
        Some(Error::WrongRadio)
    );
    frame[4..10].fill(0);
    assert_eq!(
        route.unassociated(radio, rx.metadata(), &frame).err(),
        Some(Error::WrongReceiver)
    );
    frame[4..10].copy_from_slice(&LOCAL);
    frame[1] = 0x40;
    assert!(route.unassociated(radio, rx.metadata(), &frame).is_err());
    frame[1] = 0;
    frame[0] = 0xd0;
    frame[24] = 8; // SA Query requires an associated peer.
    assert!(route.unassociated(radio, rx.metadata(), &frame).is_err());
    frame[0] = 0x40; // broadcast probe request
    frame[4..10].fill(255);
    frame[16..22].fill(255);
    assert!(
        route
            .unassociated(radio, rx.metadata(), &frame[..24])
            .is_ok()
    );
    Ok(())
}

fn with_management_registry(test: impl FnOnce(&mut Registry<'_>) -> TestResult) -> TestResult {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default()];
    let mut links = [LinkSlot::default()];
    let mut by_link = [None; 64];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(BOOT);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        64,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    test(&mut registry)
}

#[test]
fn ap_associated_management_requires_acknowledged_peer_and_exact_channel() -> TestResult {
    with_management_registry(check_associated_ap_management)
}

fn check_associated_ap_management(registry: &mut Registry<'_>) -> TestResult {
    use wireless_ath12k::{
        peer::WireEvent,
        wmi_assoc::{Association, MAX_BYTES},
        wmi_mgmt::ApRoute,
        wmi_peer::{Address, Event},
    };
    use wireless_ieee80211::channel::{Band, Channel};
    let (_, link) = registered_management_link(registry)?;
    let target = check(registry.target(link.link))?.vif;
    let route = ApRoute {
        target,
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
        bssid: LOCAL,
    };
    let mut frame = [0; 30];
    frame[0] = 0xb0;
    frame[4..10].copy_from_slice(&LOCAL);
    frame[10..16].copy_from_slice(&ADDRESS);
    frame[16..22].copy_from_slice(&LOCAL);
    let wire = message(&frame, frame.len(), 0)?;
    let received = check(Received::parse(&wire))?;
    let meta = received.metadata();
    let radio = target.radio;
    assert_eq!(
        route
            .associated(registry, link.link, radio, meta, &frame)
            .err(),
        Some(Error::WrongAssociation)
    );
    let parameters = Association {
        nss: 1,
        new_assoc: true,
        ..Association::default()
    };
    let prepared = check(registry.prepare_associate(link.link, &parameters, &mut [0; MAX_BYTES]))?;
    check(registry.publication(prepared.ticket()))?.commit();
    assert!(
        route
            .associated(registry, link.link, radio, meta, &frame)
            .is_err()
    );
    check(registry.receive(
        BOOT,
        WireEvent::Wmi(Event::Associated(Address {
            vdev: target.vdev,
            peer: ADDRESS,
        })),
    ))?;
    let mut crypto = TestCrypto::default();
    let admitted = check(
        check(route.associated(registry, link.link, radio, meta, &frame))?.admit_clear(
            POLICY,
            None,
            &mut crypto,
        ),
    )?;
    assert_eq!(admitted.admitted().body, &frame[24..]);
    assert_eq!(crypto.calls, 0);
    let mut wrong = meta;
    wrong.frequency = 5200;
    assert_eq!(
        route
            .associated(registry, link.link, radio, wrong, &frame)
            .err(),
        Some(Error::WrongChannel)
    );
    let stale = ApRoute {
        target: VifTarget {
            incarnation: NonZeroU64::MAX,
            ..target
        },
        ..route
    };
    assert!(
        stale
            .associated(registry, link.link, radio, meta, &frame)
            .is_err()
    );
    frame[0] = 0xc0; // clear deauthentication from an established PMF peer
    assert!(
        check(route.associated(registry, link.link, radio, meta, &frame))?
            .admit_clear(POLICY, None, &mut crypto)
            .is_err()
    );
    check_block_ack_admission(registry, route, link.link, meta, &parameters)?;
    check(registry.begin_delete(link.link))?;
    assert!(
        route
            .associated(registry, link.link, radio, meta, &frame)
            .is_err()
    );
    Ok(())
}

fn check_block_ack_admission(
    registry: &mut Registry<'_>,
    route: wireless_ath12k::wmi_mgmt::ApRoute,
    link: wireless_ath12k::peer::LinkId,
    meta: wireless_ath12k::wmi_mgmt::Metadata,
    parameters: &wireless_ath12k::wmi_assoc::Association<'_>,
) -> TestResult {
    use wireless_ath12k::{
        peer::WireEvent,
        wmi_assoc::{Association, MAX_BYTES},
        wmi_peer::{Address, Event},
    };
    // A BA request may only reach the native queue owner through admitted
    // unicast management on the live association revision.
    let mut ba = [0; 33];
    ba[4..10].copy_from_slice(&LOCAL);
    ba[10..16].copy_from_slice(&ADDRESS);
    ba[16..22].copy_from_slice(&LOCAL);
    ba[0] = 0xd0;
    ba[24..].copy_from_slice(&[3, 0, 7, 0x0e, 0x10, 0, 0, 0x50, 0]);
    let radio = route.target.radio;
    let target = route.target;
    let mut crypto = TestCrypto::default();
    let scope = Scope::Pairwise {
        peer: check(registry.live_link(link))?.station.generation(),
    };
    let keys = Keys::<[u8; 16]>::new(scope, false);
    let open = Peer::Known {
        associated: true,
        pmf: false,
        pairwise_required: false,
        beacon_required: false,
        encrypted_association: false,
    };
    assert!(
        check(route.associated(registry, link, radio, meta, &ba))?
            .admit_clear(POLICY, None, &mut crypto)
            .is_err()
    );
    let admitted = check(
        check(route.associated(registry, link, radio, meta, &ba))?.admit_clear(
            open,
            None,
            &mut crypto,
        ),
    )?;
    let action = check(check(admitted.block_ack())?.resolve(registry, link, &keys))?;
    let wireless_ieee80211::block_ack::Action::AddRequest(request) = action else {
        return Err("not ADDBA".into());
    };
    assert_eq!(request.dialog_token, 7);
    assert_eq!(request.parameters.tid().get(), 3);
    assert_eq!(request.start.sequence().get(), 5);
    let stale = check(
        check(
            check(route.associated(registry, link, radio, meta, &ba))?.admit_clear(
                open,
                None,
                &mut crypto,
            ),
        )?
        .block_ack(),
    )?;
    // An acknowledged reassociation can retain exactly the same peer map.
    let before = check(registry.live_link(link))?;
    let reassoc = Association {
        new_assoc: false,
        ..*parameters
    };
    let prepared = check(registry.prepare_associate(link, &reassoc, &mut [0; MAX_BYTES]))?;
    check(registry.publication(prepared.ticket()))?.commit();
    check(registry.receive(
        BOOT,
        WireEvent::Wmi(Event::Associated(Address {
            vdev: target.vdev,
            peer: ADDRESS,
        })),
    ))?;
    assert_eq!(check(registry.live_link(link))?, before);
    assert_eq!(
        stale.resolve(registry, link, &keys).err(),
        Some(Error::WrongAssociation)
    );
    ba[4..10].fill(0xff);
    let admitted = check(
        check(route.associated(registry, link, radio, meta, &ba))?.admit_clear(
            open,
            None,
            &mut crypto,
        ),
    )?;
    assert_eq!(admitted.block_ack().err(), Some(Error::InvalidFrame));
    Ok(())
}

impl pmf::Decrypt<[u8; 16]> for TestCrypto {
    type Error = ();

    fn authenticate<'a>(
        &mut self,
        input: pmf::EncryptedInput<'a>,
        key: &[u8; 16],
        _: &'a mut [u8],
    ) -> Result<&'a [u8], ()> {
        self.calls += 1;
        if input.algorithm != Algorithm::Ccmp128
            || *key != [0x42; 16]
            || input.link_addresses != [LOCAL, ADDRESS, LOCAL]
        {
            return Err(());
        }
        let body = input.frame.body();
        // This deterministic test backend accepts only this test tag.
        if body.get(body.len().saturating_sub(8)..) != Some(&[0x5a; 8]) {
            return Err(());
        }
        body.get(8..body.len().saturating_sub(8)).ok_or(())
    }
}

#[test]
fn protected_block_ack_admission_cannot_survive_key_epoch_replacement() -> TestResult {
    with_management_registry(|registry| {
        use wireless_ath12k::{
            peer::WireEvent,
            wmi_assoc::{Association, MAX_BYTES},
            wmi_mgmt::ApRoute,
            wmi_peer::{Address, Event},
        };
        use wireless_ieee80211::channel::{Band, Channel};
        let (_, link) = registered_management_link(registry)?;
        let target = check(registry.target(link.link))?.vif;
        let association = Association {
            nss: 1,
            new_assoc: true,
            ..Association::default()
        };
        let request =
            check(registry.prepare_associate(link.link, &association, &mut [0; MAX_BYTES]))?;
        check(registry.publication(request.ticket()))?.commit();
        check(registry.receive(
            BOOT,
            WireEvent::Wmi(Event::Associated(Address {
                vdev: target.vdev,
                peer: ADDRESS,
            })),
        ))?;
        let route = ApRoute {
            target,
            channel: Channel {
                band: Band::Ghz5,
                number: 36,
            },
            bssid: LOCAL,
        };
        let scope = Scope::Pairwise {
            peer: check(registry.live_link(link.link))?.station.generation(),
        };
        let mut keys = Keys::new(scope, false);
        let mut proposal = Some([0x42; 16]);
        let Install::Program(operation) =
            check(keys.stage(0, Algorithm::Ccmp128, None, &mut proposal, &mut None))?
        else {
            return Err("install".into());
        };
        check(keys.finish_install(operation, Outcome::Accepted))?;
        let mut frame = [0; 49];
        frame[0] = 0xd0;
        frame[1] = 0x40;
        frame[4..10].copy_from_slice(&LOCAL);
        frame[10..16].copy_from_slice(&ADDRESS);
        frame[16..22].copy_from_slice(&LOCAL);
        frame[24..32].copy_from_slice(&[1, 0, 0, 0x20, 0, 0, 0, 0]);
        frame[32..41].copy_from_slice(&[3, 0, 7, 0x0e, 0x10, 0, 0, 0x50, 0]);
        frame[41..].fill(0x5a);
        let wire = message(&frame, frame.len(), 0)?;
        let meta = check(Received::parse(&wire))?.metadata();
        let mut crypto = TestCrypto::default();
        let mut scratch = [0; 9];
        let routed = check(route.associated(registry, link.link, target.radio, meta, &frame))?;
        let admitted = check(routed.admit_encrypted(POLICY, &mut keys, &mut crypto, &mut scratch))?;
        let action = check(admitted.block_ack())?;
        // Replacement uses a different original programming epoch even when
        // both the station and firmware peer mapping remain unchanged.
        let remove = check(keys.begin_remove(operation.identity()))?;
        check(keys.finish_remove(remove, Outcome::Accepted))?;
        let mut proposal = Some([0x43; 16]);
        let Install::Program(replacement) =
            check(keys.stage(0, Algorithm::Ccmp128, None, &mut proposal, &mut None))?
        else {
            return Err("replace".into());
        };
        check(keys.finish_install(replacement, Outcome::Accepted))?;
        assert!(matches!(
            action.resolve(registry, link.link, &keys),
            Err(Error::Protection(_))
        ));
        assert_eq!(crypto.calls, 1);
        Ok(())
    })
}
