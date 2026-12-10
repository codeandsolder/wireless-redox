// SPDX-License-Identifier: GPL-2.0-only
//! Original observer stream validation, independent of firmware TLV decoding.
use wireless_ath12k::{
    ce_hw::Chip,
    ppdu_telemetry::{
        Profile,
        capture::{Capture, Error, MAX_BYTES},
    },
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn envelope(count: u64, losses: [u64; 4]) -> Vec<u8> {
    let mut bytes = b"WRPPDU1\0".to_vec();
    bytes.extend_from_slice(&count.to_le_bytes());
    for loss in losses {
        bytes.extend_from_slice(&loss.to_le_bytes());
    }
    bytes
}

fn append(bytes: &mut Vec<u8>, member: u32, time: u64, message: &[u8]) -> Test {
    bytes.extend_from_slice(&time.to_le_bytes());
    bytes.extend_from_slice(&member.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(message.len())?.to_le_bytes());
    bytes.extend_from_slice(message);
    Ok(())
}

// The first fragment has one unknown tag, plus original transport suffix.
const FIRST: &[u8] = &[
    0x1d, 0x05, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0, 0x77, 0x10,
    0, 0, 0xaa, 0xbb,
];
const SECOND: &[u8] = &[
    0x1d, 0x05, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0,
];

#[test]
fn original_physical_members_are_distinct_even_with_identical_wire_ids() -> Test {
    let mut bytes = envelope(2, [0; 4]);
    append(&mut bytes, 0, 100, FIRST)?;
    append(&mut bytes, 1, 100, SECOND)?;
    let capture = Capture::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    assert!(capture.stats().lossless());
    let records: Vec<_> = capture.iter().collect();
    let [first, second] = records.as_slice() else {
        return Err("wrong record count".into());
    };
    assert_eq!(first.chip, Chip::Ipq5332);
    assert_eq!(second.chip, Chip::Qcn6432);
    assert_eq!(first.bytes, FIRST);
    assert_eq!(second.bytes, SECOND);
    let first = first
        .report(Profile::Backports)
        .map_err(|error| format!("{error:?}"))?;
    let second = second
        .report(Profile::Backports)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(first.header().ppdu, second.header().ppdu);
    assert_eq!(first.trailing(), &[0xbb]);
    assert_eq!(first.iter().count(), 1);
    Ok(())
}

#[test]
fn no_partial_envelope_or_forged_source_is_accepted() -> Test {
    let mut bytes = envelope(2, [0; 4]);
    append(&mut bytes, 0, 100, FIRST)?;
    append(&mut bytes, 1, 101, SECOND)?;
    for cut in 0..bytes.len() {
        assert!(Capture::parse(&bytes[..cut]).is_err(), "accepted cut {cut}");
    }
    bytes.push(0);
    assert_eq!(Capture::parse(&bytes), Err(Error::Extent));
    let mut bytes = envelope(1, [0; 4]);
    append(&mut bytes, 2, 100, FIRST)?;
    assert_eq!(Capture::parse(&bytes), Err(Error::Member));
    let mut bytes = envelope(2, [0; 4]);
    append(&mut bytes, 0, 100, FIRST)?;
    append(&mut bytes, 1, 99, SECOND)?;
    assert_eq!(Capture::parse(&bytes), Err(Error::Clock));
    let mut bytes = envelope(1, [0; 4]);
    append(&mut bytes, 0, 100, &[0; 16])?;
    assert_eq!(Capture::parse(&bytes), Err(Error::Message));
    assert_eq!(
        Capture::parse(&vec![0; MAX_BYTES + 1]),
        Err(Error::Capacity)
    );
    Ok(())
}

#[test]
fn losses_and_firmware_decode_failure_remain_independent() -> Test {
    let mut bytes = envelope(1, [1, 2, 3, 1]);
    let mut malformed = FIRST.to_vec();
    if let Some(len) = malformed.get_mut(2) {
        *len = 99;
    }
    append(&mut bytes, 1, 10, &malformed)?;
    let capture = Capture::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    let stats = capture.stats();
    assert!(!stats.lossless());
    assert_eq!(stats.unknown_source, 1);
    assert_eq!(stats.rejected, 2);
    assert_eq!(stats.capacity_dropped, 3);
    assert_eq!(stats.binding_changed, 1);
    let record = capture.iter().next().ok_or("missing original report")?;
    assert_eq!(record.bytes, malformed);
    assert!(record.report(Profile::Backports).is_err());
    Ok(())
}

#[test]
fn raw_framing_preserves_unknown_and_undersized_records_for_qualification() -> Test {
    use wireless_ath12k::ppdu_telemetry::{Framing, Report, Tlv};

    // The known rate tag is too short. Its extent is nevertheless valid,
    // and the subsequent unknown record must still be observable.
    let bytes = [
        0x1d, 0x05, 0x0d, 0x00, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x40, 0, 0, 1,
        2, 3, 4, 0x77, 0x10, 0, 0, 0xaa, 0xbb, 0xcc,
    ];
    let framing = Framing::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    assert_eq!(framing.header.ppdu, 0x1234_5678);
    assert_eq!(framing.trailing, &[0xbb, 0xcc]);
    assert!(Report::parse(Profile::Backports, &bytes).is_err());
    let (rate, rest) = Tlv::parse_prefix(framing.payload).map_err(|error| format!("{error:?}"))?;
    assert_eq!((rate.tag(), rate.value), (2, &[1, 2, 3, 4][..]));
    let (unknown, rest) = Tlv::parse_prefix(rest).map_err(|error| format!("{error:?}"))?;
    assert_eq!((unknown.tag(), unknown.value), (0x77, &[0xaa][..]));
    assert_eq!(rest, []);
    assert!(Tlv::parse_prefix(&[2, 0x40, 0, 0, 1]).is_err());
    // A raw zero-length record is not an implicit lifetime boundary.
    let (zero, rest) =
        Tlv::parse_prefix(&[0x77, 0, 0, 0, 0xff]).map_err(|error| format!("{error:?}"))?;
    assert_eq!(zero.tag(), 0x77);
    assert_eq!(zero.value, []);
    assert_eq!(rest, &[0xff]);
    assert!(Framing::parse(&bytes[..28]).is_err());
    Ok(())
}

fn install_peer(
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    station: wireless_ath12k::peer::StationId,
    device: u8,
    route: wireless_ath12k::ppdu_telemetry::local::Route,
    peer_id: u16,
) -> Result<wireless_ath12k::peer::LinkId, Box<dyn std::error::Error>> {
    use core::num::NonZeroU64;
    use wireless_ath12k::{htt::PeerMap, peer::LinkSpec, transport::VifTarget, wmi_peer::Kind};
    let address = [2, 0, 0, 0, 0, device + 1];
    let spec = LinkSpec {
        device,
        pdev: route.local_pdev,
        hardware_link: route.hardware_link,
        logical_link: route.hardware_link,
        ieee_link: route.hardware_link,
        vif: VifTarget {
            radio: route.radio,
            vdev: 0,
            incarnation: NonZeroU64::MIN,
        },
        address,
    };
    let link = peers
        .create_link(station, spec)
        .map_err(|e| format!("{e:?}"))?;
    let ticket = peers
        .prepare_create(link, Kind::Default, &mut [0; 36])
        .map_err(|e| format!("{e:?}"))?
        .ticket();
    peers
        .publication(ticket)
        .map_err(|e| format!("{e:?}"))?
        .commit();
    peers
        .map_link(
            device,
            route.radio.boot,
            PeerMap {
                vdev: 0,
                address,
                peer: peer_id,
                hardware: Some(wireless_ath12k::htt::PeerHardware {
                    ast_hash: 7,
                    hardware_peer: 44,
                }),
            },
        )
        .map_err(|e| format!("{e:?}"))?;
    peers.activate(link).map_err(|e| format!("{e:?}"))?;
    Ok(link)
}

fn with_live_members(
    mld: bool,
    test: impl FnOnce(
        &mut wireless_ath12k::peer::Registry<'_>,
        [(
            wireless_ath12k::ppdu_telemetry::local::Route,
            wireless_ath12k::peer::LinkId,
        ); 2],
    ) -> Test,
) -> Test {
    use core::num::NonZeroU64;
    use wireless_ath12k::{
        peer::{self, Generations, LinkSlot, Mode, Registry, StationSlot},
        ppdu_telemetry::local::Route,
        transport::{BootIdentity, Radio},
    };
    let first = BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let second = BootIdentity {
        device: NonZeroU64::MIN.saturating_add(1),
        ..first
    };
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(first);
    boots[1] = Some(second);
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 2];
    let mut links = [LinkSlot::default(); 2];
    let mut by_link = vec![None; 32];
    let mut by_mld = vec![None; peer::MLD_COUNT];
    let mut peers = Registry::new(
        &mut generations,
        boots,
        16,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    )
    .map_err(|e| format!("{e:?}"))?;
    let route = Route {
        radio: Radio {
            boot: first,
            firmware_pdev: 42,
        },
        wire_pdev: 1,
        mac: 0,
        local_pdev: 0,
        hardware_link: 0,
    };
    let other = Route {
        radio: Radio {
            boot: second,
            firmware_pdev: 17,
        },
        hardware_link: 1,
        ..route
    };
    let a_station = peers
        .create_station(
            [2, 0, 0, 0, 0, 1],
            if mld { Mode::HostMld(0) } else { Mode::Single },
        )
        .map_err(|e| format!("{e:?}"))?;
    let b_station = if mld {
        a_station
    } else {
        peers
            .create_station([2, 0, 0, 0, 0, 2], Mode::Single)
            .map_err(|e| format!("{e:?}"))?
    };
    let peer = if mld { 3 } else { 5 };
    let a = install_peer(&mut peers, a_station, 0, route, peer)?;
    let b = install_peer(&mut peers, b_station, 1, other, peer)?;
    test(&mut peers, [(route, a), (other, b)])
}

#[test]
fn original_common_anchors_current_peer_mapping_without_attributing_replicated_ack() -> Test {
    use wireless_ath12k::{
        peer,
        ppdu_telemetry::{
            PeerTid, Report,
            local::{Error, LocalReport, Route},
        },
    };
    with_live_members(false, |peers, [(route, first), (other, _)]| {
        let raw = include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-data.bin");
        let report = Report::parse(Profile::Wave7Wbe, raw).map_err(|e| format!("{e:?}"))?;
        let local = LocalReport::new(route, report)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("common")?;
        assert_eq!(local.route(), route);
        assert_eq!(local.header(), report.header());
        let wire = PeerTid { peer: 5, tid: 0 };
        let observation = local
            .resolve(peers, wire)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("user")?;
        assert_eq!(observation.mapping.link, first);
        assert_eq!(observation.mapping.boot, route.radio.boot);
        assert_eq!(observation.mapping.spec.pdev, 0);
        assert_eq!(observation.header.pdev(), 1);
        assert_eq!(observation.common.ppdu, 0x2790);
        assert_eq!(observation.completion.map(|value| value.succeeded), Some(1));
        assert!(observation.rate.is_some());
        assert_eq!(observation.inline_ack, None);
        assert!(
            local
                .resolve(peers, PeerTid { tid: 1, ..wire })
                .map_err(|e| format!("{e:?}"))?
                .is_none()
        );
        assert_eq!(
            LocalReport::new(
                Route {
                    wire_pdev: 0,
                    ..route
                },
                report
            ),
            Err(Error::Route)
        );
        // Both physical members really emit the same ACK. Neither report has
        // a common anchor, even though peer 5 is live on both members.
        for (route, bytes) in [
            (
                route,
                include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-ack.bin").as_slice(),
            ),
            (
                other,
                include_bytes!("fixtures/wbe-ppdu-qcn6432-mlo-ack.bin").as_slice(),
            ),
        ] {
            let report = Report::parse(Profile::Wave7Wbe, bytes).map_err(|e| format!("{e:?}"))?;
            assert!(
                LocalReport::new(route, report)
                    .map_err(|e| format!("{e:?}"))?
                    .is_none()
            );
        }
        // A changed VDEV word must not be attributed to the currently live peer.
        let mut wrong_vdev = *raw;
        wrong_vdev[21] = 1;
        let report = Report::parse(Profile::Wave7Wbe, &wrong_vdev).map_err(|e| format!("{e:?}"))?;
        let wrong = LocalReport::new(route, report)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("common")?;
        assert_eq!(wrong.resolve(peers, wire), Err(Error::Identity));
        peers.begin_delete(first).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            local.resolve(peers, wire),
            Err(Error::Peer(peer::Error::WrongPhase))
        );
        Ok(())
    })
}

#[test]
fn mixed_capture_preserves_wbm_status_order_without_dma_addresses() -> Test {
    use wireless_ath12k::{ppdu_telemetry::capture::Entry, wbm::Source};

    let mut bytes = envelope(3, [0; 4]);
    bytes[..8].copy_from_slice(b"WRPPDU2\0");
    append(&mut bytes, 0, 100, FIRST)?;
    // Exact WBM descriptor layout without the two address words:
    // ring 131, TQM reason 0, valid details, PPDU 0x123456,
    // transmit count 2, timestamp 0x345, peer 5, TID 7.
    let mut status = Vec::new();
    for word in [
        131_u32,
        0,
        0x8212_3456,
        (0x345 << 13) | 0x300 | 0x2a,
        0,
        0,
        (7 << 16) | 5,
    ] {
        status.extend_from_slice(&word.to_le_bytes());
    }
    append(&mut bytes, 0x8000_0001, 101, &status)?;
    append(&mut bytes, 0, 101, SECOND)?;
    let capture = Capture::parse(&bytes).map_err(|e| format!("{e:?}"))?;
    let entries: Vec<_> = capture.entries().collect();
    let [Entry::Ppdu(first), Entry::Wbm(wbm), Entry::Ppdu(second)] = entries.as_slice() else {
        return Err("wrong mixed entry order".into());
    };
    assert_eq!(first.bytes, FIRST);
    assert_eq!(second.bytes, SECOND);
    assert_eq!(wbm.chip, Chip::Qcn6432);
    assert_eq!(wbm.ring, 131);
    assert_eq!(wbm.boottime_ns, 101);
    assert_eq!(wbm.source(), Some((Source::Tqm, 0)));
    let tqm = wbm.tqm().ok_or("TQM")?;
    assert_eq!(
        (tqm.ppdu, tqm.transmit_count, tqm.buffer_timestamp),
        (0x0012_3456, 2, 0x345)
    );
    assert_eq!((tqm.details_valid, tqm.peer, tqm.tid), (true, 5, 7));
    assert!(tqm.first_msdu && tqm.last_msdu);
    assert_eq!(capture.iter().count(), 2);
    // Version 1 receipts cannot contain a mixed-source discriminator.
    let mut old = bytes.clone();
    old[..8].copy_from_slice(b"WRPPDU1\0");
    assert_eq!(Capture::parse(&old), Err(Error::Member));
    let mut invalid = envelope(1, [0; 4]);
    invalid[..8].copy_from_slice(b"WRPPDU2\0");
    append(&mut invalid, 0x8000_0000, 100, &status[..27])?;
    assert_eq!(Capture::parse(&invalid), Err(Error::Extent));
    let mut invalid = envelope(1, [0; 4]);
    invalid[..8].copy_from_slice(b"WRPPDU2\0");
    status[..4].copy_from_slice(&127_u32.to_le_bytes());
    append(&mut invalid, 0x8000_0000, 100, &status)?;
    assert_eq!(Capture::parse(&invalid), Err(Error::Message));
    Ok(())
}

#[test]
fn original_wbm_mld_id_matches_link_on_an_independent_transmitting_radio() -> Test {
    use wireless_ath12k::{
        peer::MLD_BIT,
        ppdu_telemetry::{
            PeerTid, Report,
            capture::WbmRecord,
            local::{LocalReport, SelectedLink, TqmPeer},
        },
    };

    with_live_members(true, |peers, [(ipq, ipq_link), (qcn, qcn_link)]| {
        for (route, link, data, status) in [
            (
                ipq,
                ipq_link,
                include_bytes!("fixtures/wbe-wbm-ipq-data.bin").as_slice(),
                include_bytes!("fixtures/wbe-wbm-ipq-status.bin").as_slice(),
            ),
            (
                qcn,
                qcn_link,
                include_bytes!("fixtures/wbe-wbm-qcn-data.bin").as_slice(),
                include_bytes!("fixtures/wbe-wbm-qcn-status.bin").as_slice(),
            ),
        ] {
            let report = Report::parse(Profile::Wave7Wbe, data).map_err(|e| format!("{e:?}"))?;
            let local = LocalReport::new(route, report)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("common")?;
            let observation = local
                .resolve(peers, PeerTid { peer: 3, tid: 0 })
                .map_err(|e| format!("{e:?}"))?
                .ok_or("user")?;
            let status = WbmRecord {
                boottime_ns: 0,
                chip: Chip::Qcn6432,
                ring: 128,
                status: status[4..].try_into()?,
            }
            .tqm()
            .ok_or("TQM")?;
            assert_eq!(status.peer, MLD_BIT);
            assert_eq!(observation.mapping.peer.peer, 3);
            assert_eq!(observation.common.ppdu, status.ppdu);
            let candidate = observation
                .compare_tqm(peers, qcn.radio.boot, link, status)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("candidate")?;
            assert_eq!(candidate.ring_boot, qcn.radio.boot);
            assert_eq!(candidate.transmitter, link);
            assert_eq!(candidate.peer, TqmPeer::Mld(0));
            assert_eq!(candidate.selected, SelectedLink::Exact);
            let candidate = observation
                .compare_tqm(peers, qcn.radio.boot, qcn_link, status)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("same MLD candidate")?;
            assert_eq!(
                candidate.selected,
                if link == qcn_link {
                    SelectedLink::Exact
                } else {
                    SelectedLink::SameMld
                }
            );
            for invalid in [
                wireless_ath12k::wbm::TqmStatus {
                    peer: MLD_BIT | 1,
                    ..status
                },
                wireless_ath12k::wbm::TqmStatus { peer: 3, ..status },
                wireless_ath12k::wbm::TqmStatus { tid: 1, ..status },
                wireless_ath12k::wbm::TqmStatus {
                    ppdu: status.ppdu + 1,
                    ..status
                },
                wireless_ath12k::wbm::TqmStatus {
                    details_valid: false,
                    ..status
                },
            ] {
                assert!(
                    observation
                        .compare_tqm(peers, qcn.radio.boot, link, invalid)
                        .map_err(|e| format!("{e:?}"))?
                        .is_none()
                );
            }
        }
        Ok(())
    })
}

#[test]
fn hardware_peer_candidate_requires_original_link_and_current_association_revision() -> Test {
    use wireless_ath12k::{
        ppdu_telemetry::{
            PeerTid, Report,
            capture::WbmRecord,
            local::{Error, LocalReport, SelectedLink, TqmPeer},
        },
        wmi_assoc::{Association, MAX_BYTES},
    };
    with_live_members(false, |peers, [(route, link), (other, other_link)]| {
        let data = include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-data.bin");
        let report = Report::parse(Profile::Wave7Wbe, data).map_err(|e| format!("{e:?}"))?;
        let local = LocalReport::new(route, report)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("common")?;
        let observation = local
            .resolve(peers, PeerTid { peer: 5, tid: 0 })
            .map_err(|e| format!("{e:?}"))?
            .ok_or("user")?;
        let status = WbmRecord {
            boottime_ns: 0,
            chip: Chip::Qcn6432,
            ring: 128,
            status: include_bytes!("fixtures/wbe-wbm-ipq-status.bin")[4..].try_into()?,
        }
        .tqm()
        .ok_or("TQM")?;
        // Synthetic hardware-ID variant, distinct from the original MLD
        // fixture and the software peer selector of this test registry.
        let status = wireless_ath12k::wbm::TqmStatus {
            ppdu: observation.common.ppdu,
            peer: 44,
            ..status
        };
        let candidate = observation
            .compare_tqm(peers, other.radio.boot, link, status)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("hardware candidate")?;
        assert_eq!(candidate.peer, TqmPeer::Hardware(44));
        assert_eq!(candidate.selected, SelectedLink::Exact);
        assert!(
            observation
                .compare_tqm(peers, other.radio.boot, other_link, status)
                .map_err(|e| format!("{e:?}"))?
                .is_none()
        );
        assert!(
            observation
                .compare_tqm(
                    peers,
                    other.radio.boot,
                    link,
                    wireless_ath12k::wbm::TqmStatus { peer: 5, ..status }
                )
                .map_err(|e| format!("{e:?}"))?
                .is_none()
        );
        let ticket = peers
            .prepare_associate(
                link,
                &Association {
                    nss: 1,
                    ..Association::default()
                },
                &mut [0; MAX_BYTES],
            )
            .map_err(|e| format!("{e:?}"))?
            .ticket();
        peers.cancel(ticket).map_err(|e| format!("{e:?}"))?;
        // No firmware map changed, but the original inspected revision
        // cannot be reused after a control operation reservation.
        assert_eq!(
            observation.compare_tqm(peers, other.radio.boot, link, status),
            Err(Error::Identity)
        );
        Ok(())
    })
}

// Exact original WRPPDU3 record payloads, capture SHA256 above in qualification record.
// Original payload offset 124, host boottime 11033723736135 ns.
const ORIGINAL_QCN_REGISTER: [u8; 72] = [
    0xc7, 0xdf, 0x2e, 0xfd, 0x08, 0x0a, 0x00, 0x00, 0xc2, 0x4d, 0x01, 0x40, 0x0a, 0x00, 0x00, 0x00,
    0xc2, 0x4d, 0x01, 0x40, 0x01, 0x00, 0x00, 0x00, 0xae, 0xf1, 0x2e, 0xfd, 0x08, 0x0a, 0x00, 0x00,
    0x07, 0xf8, 0x2e, 0xfd, 0x08, 0x0a, 0x00, 0x00, 0x84, 0xf8, 0x2e, 0xfd, 0x08, 0x0a, 0x00, 0x00,
    0x95, 0x0a, 0x2f, 0xfd, 0x08, 0x0a, 0x00, 0x00, 0x53, 0x41, 0x47, 0x92, 0xa4, 0xfd, 0xb7, 0x02,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
// Original payload offset 1028, host boottime 11033724509552 ns.
const ORIGINAL_IPQ_REGISTER: [u8; 72] = [
    0x59, 0xcc, 0x3a, 0xfd, 0x08, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5f, 0xd2, 0x3a, 0xfd, 0x08, 0x0a, 0x00, 0x00,
    0xa6, 0xd4, 0x3a, 0xfd, 0x08, 0x0a, 0x00, 0x00, 0xf9, 0xd4, 0x3a, 0xfd, 0x08, 0x0a, 0x00, 0x00,
    0xa6, 0xdb, 0x3a, 0xfd, 0x08, 0x0a, 0x00, 0x00, 0x5f, 0x44, 0x47, 0x92, 0x55, 0x70, 0x8d, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
// Original payload offset 6432, host boottime 11034287113302 ns.
const ORIGINAL_OFFSET: [u8; 32] = [
    0x28, 0x01, 0xa0, 0x00, 0x66, 0x13, 0xf9, 0x8e, 0x02, 0x00, 0x00, 0x00, 0xb8, 0x55, 0xe0, 0xff,
    0xff, 0xff, 0xff, 0xff, 0x69, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn original_timing_records_keep_independent_member_and_register_brackets() -> Test {
    use wireless_ath12k::ppdu_telemetry::capture::{Entry, ReadBracket};
    let mut bytes = envelope(4, [0; 4]);
    bytes[..8].copy_from_slice(b"WRPPDU3\0");
    append(
        &mut bytes,
        0x4000_0001,
        11_033_723_736_135,
        &ORIGINAL_QCN_REGISTER,
    )?;
    append(&mut bytes, 0, 11_033_723_736_136, FIRST)?;
    append(
        &mut bytes,
        0x4000_0000,
        11_033_724_509_552,
        &ORIGINAL_IPQ_REGISTER,
    )?;
    append(&mut bytes, 0, 11_034_287_113_302, &ORIGINAL_OFFSET)?;
    let capture = Capture::parse(&bytes).map_err(|e| format!("{e:?}"))?;
    let entries: Vec<_> = capture.entries().collect();
    let [
        Entry::Register(qcn),
        Entry::Ppdu(ppdu),
        Entry::Register(ipq),
        Entry::Offset(offset),
    ] = entries.as_slice()
    else {
        return Err("wrong original record classes".into());
    };
    assert_eq!(qcn.chip, Chip::Qcn6432);
    assert_eq!(ipq.chip, Chip::Ipq5332);
    assert_eq!(qcn.tqm, 2_454_143_315);
    assert_eq!(ipq.tqm, 2_454_144_095);
    assert_eq!(qcn.resolution, 10);
    assert_eq!(ipq.resolution, 10);
    assert_eq!(qcn.selector_before, 0x4001_4dc2);
    assert_eq!(qcn.selector_after, 0x4001_4dc2);
    assert!(qcn.valid && ipq.valid);
    assert_eq!(
        qcn.tqm_bracket,
        ReadBracket {
            before_ns: 11_033_723_728_302,
            after_ns: 11_033_723_729_927
        }
    );
    assert_eq!(
        ipq.tqm_bracket,
        ReadBracket {
            before_ns: 11_033_724_506_719,
            after_ns: 11_033_724_507_302
        }
    );
    assert_eq!(qcn.mxi_words, [45_612_452, 0, 0]);
    assert_eq!(ipq.mxi_words, [9_269_333, 0, 0]);
    assert_eq!(offset.chip, Chip::Ipq5332);
    assert_eq!(offset.bytes, &ORIGINAL_OFFSET);
    assert_eq!(ppdu.bytes, FIRST);
    assert_eq!(capture.iter().count(), 1);
    Ok(())
}

#[test]
fn timing_envelope_rejects_bad_geometry_but_retains_failed_aperture() -> Test {
    use wireless_ath12k::ppdu_telemetry::capture::Entry;
    let mut bytes = envelope(1, [0; 4]);
    bytes[..8].copy_from_slice(b"WRPPDU3\0");
    let time = 11_033_723_736_135;
    append(&mut bytes, 0x4000_0001, time, &ORIGINAL_QCN_REGISTER)?;
    for cut in 0..bytes.len() {
        assert!(Capture::parse(&bytes[..cut]).is_err());
    }
    let mut invalid = bytes.clone();
    invalid[48 + 16 + 20..48 + 16 + 24].copy_from_slice(&2_u32.to_le_bytes());
    assert_eq!(Capture::parse(&invalid), Err(Error::Message));
    let mut invalid = bytes.clone();
    invalid[48 + 16 + 24..48 + 16 + 32].copy_from_slice(&(time + 1).to_le_bytes());
    assert_eq!(Capture::parse(&invalid), Err(Error::Clock));
    let mut invalid = bytes.clone();
    invalid[48 + 8..48 + 12].copy_from_slice(&0xc000_0001_u32.to_le_bytes());
    assert_eq!(Capture::parse(&invalid), Err(Error::Member));
    let mut invalid = bytes.clone();
    invalid[..8].copy_from_slice(b"WRPPDU2\0");
    assert_eq!(Capture::parse(&invalid), Err(Error::Member));

    let mut failed = ORIGINAL_QCN_REGISTER;
    failed[20..].fill(0);
    let mut bytes = envelope(1, [0; 4]);
    bytes[..8].copy_from_slice(b"WRPPDU3\0");
    append(&mut bytes, 0x4000_0001, time, &failed)?;
    let capture = Capture::parse(&bytes).map_err(|e| format!("{e:?}"))?;
    let Some(Entry::Register(failed)) = capture.entries().next() else {
        return Err("failed register observation lost".into());
    };
    assert!(!failed.valid);
    assert_eq!(failed.tqm, 0);
    assert_eq!(failed.resolution, 10);
    Ok(())
}

#[test]
fn archived_htt_clock_indications_retain_exact_short_extent() -> Test {
    use wireless_ath12k::ppdu_telemetry::capture::Entry;
    let mut bytes = envelope(1, [0; 4]);
    bytes[..8].copy_from_slice(b"WRPPDU2\0");
    append(&mut bytes, 0, 123, &ORIGINAL_OFFSET)?;
    let capture = Capture::parse(&bytes).map_err(|e| format!("{e:?}"))?;
    let Some(Entry::Offset(record)) = capture.entries().next() else {
        return Err("original offset absent".into());
    };
    assert_eq!(record.bytes, &ORIGINAL_OFFSET);
    assert_eq!(record.boottime_ns, 123);
    assert_eq!(capture.iter().count(), 0);
    bytes[..8].copy_from_slice(b"WRPPDU1\0");
    let capture = Capture::parse(&bytes).map_err(|e| format!("{e:?}"))?;
    let Some(Entry::Offset(record)) = capture.entries().next() else {
        return Err("original HTT-only offset absent".into());
    };
    assert_eq!(record.bytes, &ORIGINAL_OFFSET);
    Ok(())
}

#[test]
fn original_status_only_capture_retains_counter_evidence_without_transmitter() -> Test {
    use wireless_ath12k::{
        clock_telemetry::{CompletionRing, PacketField, PacketSource},
        ppdu_telemetry::capture::WbmRecord,
    };
    with_live_members(true, |_peers, [(ipq, _), (qcn, _)]| {
        let ring = CompletionRing::new(qcn.radio.boot, 128).map_err(|e| format!("{e:?}"))?;
        for (original, ppdu, buffer, tsf) in [
            (
                include_bytes!("fixtures/wbe-wbm-ipq-status.bin"),
                9_992,
                383_737,
                2_396_712_819,
            ),
            (
                include_bytes!("fixtures/wbe-wbm-qcn-status.bin"),
                2_107_166,
                378_925,
                2_391_785_231,
            ),
        ] {
            let raw: &[u8; 24] = original[4..].try_into()?;
            let record = WbmRecord {
                boottime_ns: 0,
                chip: Chip::Qcn6432,
                ring: 128,
                status: raw,
            };
            for (field, expected) in [
                (PacketField::TqmBufferTimestamp, buffer),
                (PacketField::TqmRateTsf, tsf),
            ] {
                let evidence = record
                    .timing_evidence(qcn.radio.boot, field)
                    .map_err(|e| format!("{e:?}"))?
                    .ok_or("timing field")?;
                assert_eq!(evidence.source(), PacketSource::Completion(ring));
                assert_eq!(evidence.ppdu(), ppdu);
                assert_eq!(evidence.raw(), expected);
                assert_eq!(evidence.field(), field);
                assert_ne!(ring.boot(), ipq.radio.boot);
            }
            // Hardware internal-error and details-invalid overlays cannot
            // produce diagnostic timing evidence despite retaining raw bits.
            for (byte, bit) in [(3, 0x80), (7, 0x80)] {
                let mut invalid = *raw;
                if byte == 3 {
                    invalid[byte] |= bit;
                } else {
                    invalid[byte] &= !bit;
                }
                let invalid = WbmRecord {
                    status: &invalid,
                    ..record
                };
                assert_eq!(
                    invalid.timing_evidence(qcn.radio.boot, PacketField::TqmBufferTimestamp),
                    Ok(None)
                );
            }
        }
        Ok(())
    })
}
