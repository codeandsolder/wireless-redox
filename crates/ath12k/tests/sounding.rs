// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    direct_buffer::{self as db, wire},
    sounding::{
        self, Completion, Cqi, Cv, Error, Exchange, Ingress, Parameters, Peer, Range, Request,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi::{Message, Services, Tag, Tlv},
    wmi_peer::Target,
};
use wireless_mac80211::{
    beamforming::Identity,
    telemetry::{Clock, Scope, Stamp},
};

const ONE: NonZeroU64 = NonZeroU64::MIN;
const TWO: NonZeroU64 = ONE.saturating_add(1);
const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: ONE,
        generation: ONE,
    },
    firmware_pdev: 1,
};
const VIF: VifTarget = VifTarget {
    radio: RADIO,
    vdev: 7,
    incarnation: ONE,
};
const CLOCK: Clock = Clock {
    domain: ONE,
    hz: NonZeroU64::MIN.saturating_add(999_999_999),
};
const A: [u8; 6] = [2, 3, 4, 5, 6, 7];
const B: [u8; 6] = [4, 5, 6, 7, 8, 9];
const PEERS: [Peer; 2] = [peer(A, ONE), peer(B, TWO)];
const CAP: wire::Capability = wire::Capability {
    pdev: 1,
    module: db::Module::Sounding,
    entries: 8,
    bytes: 2048,
    alignment: 64,
};
const fn peer(address: [u8; 6], id: NonZeroU64) -> Peer {
    Peer {
        target: Target { vif: VIF, address },
        identity: Identity {
            scope: Scope {
                device: ONE,
                radio: ONE,
                interface: Some(ONE),
                link: Some(ONE),
                peer: Some(id),
            },
            association: ONE,
            channel: ONE,
            capability: ONE,
            owner: ONE,
        },
    }
}
const fn at(ticks: u64) -> Stamp {
    Stamp {
        clock: CLOCK,
        ticks,
    }
}
const fn ingress(ticks: u64) -> Ingress {
    Ingress {
        vif: VIF,
        generation: ONE,
        at: at(ticks),
    }
}
const fn request(peers: &[Peer]) -> Request<'_> {
    Request {
        vif: VIF,
        generation: ONE,
        peers,
        parameters: Parameters {
            feedback: 2,
            grouping: 3,
            codebook: true,
            bandwidth: 4,
            triggered_cqi: true,
            repeats: 5,
        },
        started: at(100),
        timeout_ns: ONE.saturating_add(999),
    }
}
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn services() -> Result<Services, String> {
    // service 369 = bit 113 of extension bitmap beginning at 256.
    let bytes = [
        3, 0, 0, 0, 16, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0,
    ];
    let mut services = Services::default();
    check(services.service_available(check(Message::parse(&bytes))?))?;
    Ok(services)
}

const CONFIG: wire::Config = wire::Config {
    base: 0x1000,
    head: 0x2000,
    tail: 0x2004,
    entries: 8,
    bytes: 2048,
    responses: 6,
    timeout_ms: 20,
};

// Original 0x401b/0x2c1 response. Numeric tag and layout independently
// established by QSDK and all four original firmware serializers.
const RING_ACK: [u8; 20] = [
    0x1b, 0x40, 0, 0, 12, 0, 0xc1, 2, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0,
];

fn configured(radio: Radio, cap: wire::Capability) -> Result<wire::ConfiguredRing, String> {
    let (pending, _) = check(wire::PendingConfig::prepare(radio, cap, CONFIG))?;
    let mut pending = Some(pending);
    let mut event = RING_ACK;
    event[8..12].copy_from_slice(&cap.pdev.to_le_bytes());
    event[12..16].copy_from_slice(&(cap.module as u32).to_le_bytes());
    let reply = check(wire::ConfigReply::parse(check(Message::parse(&event))?))?;
    check(wire::PendingConfig::acknowledge(&mut pending, radio, reply))
}

#[test]
fn command_exact_wire_and_admission_is_atomic() -> Result<(), String> {
    let s = services()?;
    assert!(s.contains(369));
    let req = request(&PEERS);
    let ring = configured(RADIO, CAP)?;
    let mut dst = [0x55; 48];
    assert_eq!(
        req.encode(&Services::default(), &ring, &mut dst),
        Err(Error::Unsupported)
    );
    assert_eq!(dst, [0x55; 48]);
    assert_eq!(
        req.encode(
            &s,
            &configured(
                RADIO,
                wire::Capability {
                    module: db::Module::Cfr,
                    ..CAP
                }
            )?,
            &mut dst
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(req.encode(&s, &ring, &mut dst[..39]), Err(Error::Geometry));
    assert_eq!(dst, [0x55; 48]);
    for bandwidth in 5..=u8::MAX {
        let invalid = Request {
            parameters: Parameters {
                bandwidth,
                ..req.parameters
            },
            ..req
        };
        assert_eq!(invalid.encode(&s, &ring, &mut dst), Err(Error::Geometry));
    }
    assert_eq!(dst, [0x55; 48]);
    assert_eq!(req.encode(&s, &ring, &mut dst), Ok(40));
    assert_eq!(
        &dst[..40],
        &[
            0x23, 0xd0, 1, 0, 12, 0, 0x91, 4, 7, 0, 0, 0, 0x9e, 1, 0, 0, 5, 0, 0, 0, 16, 0, 19, 0,
            2, 3, 4, 5, 6, 7, 0, 0, 4, 5, 6, 7, 8, 9, 0, 0
        ]
    );
    assert_eq!(&dst[40..], &[0x55; 8]);
    let dup = [PEERS[0]; 2];
    let mut unchanged = [0xa5; 64];
    assert_eq!(
        request(&dup).encode(&s, &ring, &mut unchanged),
        Err(Error::Identity)
    );
    let mut changed = PEERS;
    changed[1].identity.channel = TWO;
    assert_eq!(
        request(&changed).encode(&s, &ring, &mut unchanged),
        Err(Error::Identity)
    );
    for n in [0, 6, u32::MAX] {
        let bad = Request {
            parameters: Parameters {
                repeats: n,
                ..req.parameters
            },
            ..req
        };
        assert_eq!(bad.encode(&s, &ring, &mut unchanged), Err(Error::Geometry));
    }
    assert_eq!(unchanged, [0xa5; 64]);
    Ok(())
}

const STATUS: [u8; 36] = [
    0x26, 0xd0, 1, 0, 12, 0, 0x92, 4, 7, 0, 0, 0, 0x34, 0x12, 0, 0, 2, 0, 0, 0, 12, 0, 16, 0, 0x78,
    0x56, 0x34, 0x12, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
];

#[test]
fn completion_exact_lengths_and_original_repeat_words() -> Result<(), String> {
    let ev = check(Completion::parse(check(Message::parse(&STATUS))?))?;
    assert_eq!((ev.vdev, ev.status, ev.uploaded), (7, 0x1234, 2));
    assert_eq!(ev.outcome(), sounding::SoundStatus::Unknown(0x1234));
    assert_eq!(
        ev.repeat_failures().collect::<Vec<_>>(),
        [0x1234_5678, 1, u32::MAX]
    );
    for n in 0..STATUS.len() {
        assert!(
            Message::parse(&STATUS[..n])
                .ok()
                .and_then(|m| Completion::parse(m).ok())
                .is_none()
        );
    }
    let mut wrong = STATUS;
    wrong[6] = 0x91;
    assert_eq!(
        Completion::parse(check(Message::parse(&wrong))?),
        Err(Error::Wire)
    );
    let mut too_many = STATUS.to_vec();
    too_many[20] = 24;
    too_many.extend_from_slice(&[0; 12]);
    assert_eq!(
        Completion::parse(check(Message::parse(&too_many))?),
        Err(Error::Wire)
    );
    Ok(())
}

const CV: [u8; 28] = [
    1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 3, 0, 0x04, 0, 2, 0, 0x08, 0, 2, 3, 4, 5, 6, 7, 0, 0, 0x44,
    0x33, 0x22, 0x11,
];
const CQI: [u8; 32] = [
    4, 0, 16, 0, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 5, 6, 7, 8, 9, 0, 0, 0x8d,
    0x01, 0, 0, // slots 0 and 2, selectors 1 and 3
];
const fn cv_meta() -> wire::Metadata<'static> {
    wire::Metadata {
        primary: None,
        cv: Some(Tlv {
            tag: Tag(0x490),
            value: &CV,
        }),
        cqi: None,
    }
}
const fn cqi_meta() -> wire::Metadata<'static> {
    wire::Metadata {
        primary: None,
        cv: None,
        cqi: Some(Tlv {
            tag: Tag(0x4b5),
            value: &CQI,
        }),
    }
}

#[test]
fn cv_exact_peer_and_ranges() -> Result<(), String> {
    let cv = check(Cv::parse(Tlv {
        tag: Tag(0x490),
        value: &CV,
    }))?;
    assert_eq!(cv.peer, A);
    assert_eq!(
        cv.average,
        Range {
            offset: 4,
            length: 3
        }
    );
    assert_eq!(
        cv.differential,
        Range {
            offset: 8,
            length: 2
        }
    );
    assert!(cv.is_valid());
    assert_eq!(cv.validity, 1);
    assert_eq!(cv.feedback, 0x1234_5678);
    assert_eq!(cv.feedback_parameters, 0x1122_3344);
    assert_eq!((cv.nc(), cv.nss(), cv.ddr_buffer_index()), (0, 1, 0));
    let data = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    assert_eq!(cv.payload(&data), Ok([&[4, 5, 6][..], &[8, 9][..]]));
    assert_eq!(cv.payload(&data[..9]), Err(Error::Geometry));
    assert_eq!(
        Cv {
            differential: Range {
                offset: 5,
                length: 2
            },
            ..cv
        }
        .payload(&data),
        Err(Error::Geometry)
    );
    for n in 0..CV.len() {
        assert_eq!(
            Cv::parse(Tlv {
                tag: Tag(0x490),
                value: &CV[..n]
            },),
            Err(Error::Wire)
        );
    }
    Ok(())
}

#[test]
fn cqi_preserves_sparse_offsets_and_rejects_bad_extents() -> Result<(), String> {
    let cqi = check(Cqi::parse(Tlv {
        tag: Tag(0x4b5),
        value: &CQI,
    }))?;
    let slots = cqi.slots().collect::<Vec<_>>();
    assert_eq!(
        slots,
        [
            sounding::CqiSlot {
                index: 0,
                nc: 1,
                peer: A,
                range: Range {
                    offset: 16,
                    length: 4
                }
            },
            sounding::CqiSlot {
                index: 2,
                nc: 3,
                peer: B,
                range: Range {
                    offset: 1040,
                    length: 4
                }
            }
        ]
    );
    assert_eq!(cqi.validate_payload(&[0; 1044]), Ok(()));
    assert_eq!(cqi.validate_payload(&[0; 1043]), Err(Error::Geometry));
    let mut overlapping = CQI;
    overlapping[0] = 1;
    overlapping[1] = 5; // length 1281 > separation 1024
    assert_eq!(
        Cqi::parse(Tlv {
            tag: Tag(0x4b5),
            value: &overlapping
        },),
        Err(Error::Geometry)
    );
    for n in 0..CQI.len() {
        assert_eq!(
            Cqi::parse(Tlv {
                tag: Tag(0x4b5),
                value: &CQI[..n]
            },),
            Err(Error::Wire)
        );
    }
    Ok(())
}

const fn released(cookie: u32) -> db::Released<()> {
    db::Released {
        buffer: db::Buffer {
            address: 0x1000,
            bytes: 2048,
            owner: (),
        },
        descriptor: wire::Descriptor {
            address: 0x1000,
            cookie,
            manager: 0,
        },
    }
}

#[test]
fn status_and_data_independent_and_retune_fences_observations() -> Result<(), String> {
    let data = [0; 2048];
    let event = check(Completion::parse(check(Message::parse(&STATUS))?))?;
    for status_first in [false, true] {
        let mut seen = [None; 2];
        let mut ex = check(Exchange::new(request(&PEERS), &mut seen))?;
        let original = ingress(101);
        if status_first {
            check(ex.status(original, event))?;
            assert_eq!(ex.evidence().1, 0);
        }
        let stale = Ingress {
            generation: TWO,
            ..original
        };
        assert_eq!(
            ex.observe(stale, &released(1), cv_meta(), &PEERS[..1], &data),
            Err(Error::Identity)
        );
        let mut peer = PEERS[0];
        peer.identity.association = TWO;
        assert_eq!(
            ex.observe(original, &released(1), cv_meta(), &[peer], &data),
            Err(Error::Identity)
        );
        assert_eq!(
            ex.observe(
                original,
                &released(1),
                cv_meta(),
                &PEERS[..1],
                &data[..2047]
            ),
            Err(Error::Geometry)
        );
        check(ex.observe(original, &released(1), cv_meta(), &PEERS[..1], &data))?;
        assert_eq!(
            ex.observe(original, &released(1), cv_meta(), &PEERS[..1], &data),
            Err(Error::Duplicate)
        );
        check(ex.observe(original, &released(2), cqi_meta(), &PEERS, &data))?;
        if !status_first {
            assert!(ex.evidence().0.is_none());
            check(ex.status(original, event))?;
        }
        let (status, count) = ex.evidence();
        let status = status.ok_or("missing status")?;
        assert_eq!((status.status, status.uploaded, count), (0x1234, 2, 2));
        assert_eq!(status.repeat_failures(), [0x1234_5678, 1, u32::MAX]);
        assert_eq!(ex.status(original, event), Err(Error::Duplicate));
        assert_eq!(
            ex.observe(ingress(1100), &released(3), cv_meta(), &PEERS[..1], &data),
            Err(Error::Expired)
        );
        ex.cancel();
        assert_eq!(
            ex.observe(original, &released(3), cv_meta(), &PEERS[..1], &data),
            Err(Error::Expired)
        );
    }
    Ok(())
}

fn append(dst: &mut Vec<u8>, tag: Tag, value: &[u8]) -> Result<(), String> {
    let len = check(u16::try_from(value.len()))?;
    dst.extend_from_slice(&len.to_le_bytes());
    dst.extend_from_slice(&tag.0.to_le_bytes());
    dst.extend_from_slice(value);
    Ok(())
}
fn release_packet(cv: bool, cqi: bool) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0x1c, 0x40, 0, 0];
    append(
        &mut bytes,
        Tag(0x2c2),
        &[1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0],
    )?;
    append(
        &mut bytes,
        Tag(18),
        &[8, 0, 0xc3, 2, 0, 0x10, 0, 0, 0, 0x10, 0, 0],
    )?;
    append(&mut bytes, Tag(18), &[])?;
    let mut cv_array = Vec::new();
    let mut cqi_array = Vec::new();
    if cv {
        append(&mut cv_array, Tag(0x490), &CV)?;
    }
    if cqi {
        append(&mut cqi_array, Tag(0x4b5), &CQI)?;
    }
    append(&mut bytes, Tag(18), &cv_array)?;
    append(&mut bytes, Tag(18), &cqi_array)?;
    append(&mut bytes, Tag(18), &[])?;
    Ok(bytes)
}

#[test]
fn shared_release_parser_preserves_cv_cqi_and_rejects_ambiguous_schema() -> Result<(), String> {
    for cv in [false, true] {
        let packet = release_packet(cv, !cv)?;
        let message = check(Message::parse(&packet))?;
        let release = check(wire::Release::parse(message))?;
        assert_eq!(
            (release.pdev, release.module, release.count()),
            (1, db::Module::Sounding, 1)
        );
        assert_eq!(
            release.descriptors().collect::<Vec<_>>(),
            [released(1).descriptor]
        );
        assert_eq!(
            release.metadata().collect::<Vec<_>>(),
            [if cv { cv_meta() } else { cqi_meta() }]
        );
        let mut wrong = packet;
        // Fixed + descriptor array + empty spectral array + CV array
        // header, or an additional empty CV array when CQI is present.
        let tag_offset = if cv { 50 } else { 54 };
        wrong[tag_offset..tag_offset + 2].copy_from_slice(&0x703_u16.to_le_bytes());
        assert!(wire::Release::parse(check(Message::parse(&wrong))?).is_err());
    }
    let packet = release_packet(true, true)?;
    assert!(wire::Release::parse(check(Message::parse(&packet))?).is_err());
    Ok(())
}

#[test]
fn invalid_feedback_does_not_consume_observation_or_expose_bytes() -> Result<(), String> {
    let invalid_cv = [0; 28];
    let invalid_cqi = [0; 32];
    let cv = check(Cv::parse(Tlv {
        tag: Tag(0x490),
        value: &invalid_cv,
    }))?;
    assert!(!cv.is_valid());
    assert_eq!(cv.payload(&[]), Err(Error::NoFeedback));
    let cqi = check(Cqi::parse(Tlv {
        tag: Tag(0x4b5),
        value: &invalid_cqi,
    }))?;
    assert_eq!(cqi.slots().count(), 0);
    let mut seen = [None; 1];
    let mut ex = check(Exchange::new(request(&PEERS), &mut seen))?;
    let mapping = released(1);
    let data = [0; 2048];
    for metadata in [
        wire::Metadata::default(),
        wire::Metadata {
            cv: Some(Tlv {
                tag: Tag(0x490),
                value: &invalid_cv,
            }),
            ..Default::default()
        },
        wire::Metadata {
            cqi: Some(Tlv {
                tag: Tag(0x4b5),
                value: &invalid_cqi,
            }),
            ..Default::default()
        },
    ] {
        assert_eq!(
            ex.observe(ingress(101), &mapping, metadata, &[], &data),
            Err(Error::NoFeedback)
        );
        assert_eq!(ex.evidence(), (None, 0));
    }
    check(ex.observe(ingress(101), &mapping, cv_meta(), &PEERS[..1], &data))?;
    assert_eq!(ex.evidence(), (None, 1));
    Ok(())
}

#[test]
fn export_retains_original_peer_and_sparse_raw_slices() -> Result<(), String> {
    let mut data = [0; 2048];
    data[4..7].copy_from_slice(&[11, 12, 13]);
    data[8..10].copy_from_slice(&[21, 22]);
    data[16..20].copy_from_slice(&[31, 32, 33, 34]);
    data[1040..1044].copy_from_slice(&[41, 42, 43, 44]);
    let mut seen = [None; 2];
    let mut ex = check(Exchange::new(request(&PEERS), &mut seen))?;
    let cv_mapping = released(1);
    let cqi_mapping = released(2);
    let original = &PEERS[..1];
    let cv = check(ex.observe(ingress(101), &cv_mapping, cv_meta(), original, &data))?;
    assert_eq!(cv.ingress, ingress(101));
    assert_eq!(cv.descriptor, cv_mapping.descriptor);
    let sounding::Feedback::Cv {
        peer,
        metadata,
        average,
        differential,
    } = cv.feedback
    else {
        return Err("wrong feedback kind".into());
    };
    assert!(core::ptr::eq(peer, &raw const original[0]));
    assert_eq!(metadata.peer, A);
    assert_eq!(average, [11, 12, 13]);
    assert_eq!(differential, [21, 22]);
    assert!(core::ptr::eq(average, &raw const data[4..7]));
    assert!(core::ptr::eq(differential, &raw const data[8..10]));

    // Reverse the peer inventory to ensure hardware slot placement is
    // determined by MAC identity, not caller order.
    let reversed = [PEERS[1], PEERS[0]];
    let cq = check(ex.observe(ingress(102), &cqi_mapping, cqi_meta(), &reversed, &data))?;
    assert_eq!(cq.ingress, ingress(102));
    assert_eq!(cq.descriptor, cqi_mapping.descriptor);
    let sounding::Feedback::Cqi { metadata, samples } = cq.feedback else {
        return Err("wrong feedback kind".into());
    };
    assert_eq!(metadata.flags, 0x18d);
    let first = samples[0].ok_or("missing first sample")?;
    let last = samples[2].ok_or("missing last sample")?;
    assert_eq!(samples[1], None);
    assert!(core::ptr::eq(first.peer, &raw const reversed[1]));
    assert!(core::ptr::eq(last.peer, &raw const reversed[0]));
    assert_eq!((first.slot.index, first.slot.nc), (0, 1));
    assert_eq!((last.slot.index, last.slot.nc), (2, 3));
    assert_eq!(first.average, [31, 32, 33, 34]);
    assert_eq!(last.average, [41, 42, 43, 44]);
    assert!(core::ptr::eq(first.average, &raw const data[16..20]));
    assert!(core::ptr::eq(last.average, &raw const data[1040..1044]));
    assert_eq!(ex.evidence(), (None, 2));
    Ok(())
}

#[test]
fn duplicate_cqi_peers_and_wrong_record_tags_are_rejected() {
    let mut duplicate = CQI;
    duplicate[20..28].copy_from_slice(&CQI[4..12]);
    assert_eq!(
        Cqi::parse(Tlv {
            tag: Tag(0x4b5),
            value: &duplicate
        }),
        Err(Error::Identity)
    );
    assert_eq!(
        Cqi::parse(Tlv {
            tag: Tag(0x490),
            value: &CQI
        }),
        Err(Error::Wire)
    );
    assert_eq!(
        Cv::parse(Tlv {
            tag: Tag(0x4b5),
            value: &CV
        }),
        Err(Error::Wire)
    );
}

#[test]
fn published_completion_outcomes_are_distinct_from_report_receipts() -> Result<(), String> {
    use sounding::SoundStatus as S;
    for (raw, expected) in [
        S::Ok,
        S::PeerCount,
        S::Grouping,
        S::RepeatCount,
        S::Bandwidth,
        S::Peer,
        S::Vdev,
        S::MuFeedback,
        S::DmaNotConfigured,
        S::CompleteFailure,
    ]
    .into_iter()
    .enumerate()
    {
        let mut bytes = STATUS;
        bytes[12..16].copy_from_slice(&check(u32::try_from(raw))?.to_le_bytes());
        let event = check(Completion::parse(check(Message::parse(&bytes))?))?;
        let mut seen = [None; 1];
        let mut ex = check(Exchange::new(request(&PEERS), &mut seen))?;
        check(ex.status(ingress(101), event))?;
        let (status, observed) = ex.evidence();
        let status = status.ok_or("missing status")?;
        assert_eq!(event.outcome(), expected);
        assert_eq!(status.outcome(), expected);
        assert_eq!(status.uploaded, 2);
        assert_eq!(status.repeat_failures(), [0x1234_5678, 1, u32::MAX]);
        assert_eq!(observed, 0);
    }
    Ok(())
}

#[test]
fn ring_acknowledgement_is_bound_to_the_actual_request_and_ingress() -> Result<(), String> {
    use wire::{ConfigAckError, ConfigReply, PendingConfig};
    let (pending, bytes) = check(PendingConfig::prepare(RADIO, CAP, CONFIG))?;
    assert_eq!(
        bytes,
        [
            0x34, 0x40, 0, 0, 0x30, 0, 0xc0, 2, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0,
            0, 0x20, 0, 0, 0, 0, 0, 0, 4, 0x20, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 8, 0, 0, 6, 0, 0,
            0, 20, 0, 0, 0,
        ]
    );
    let reply = check(ConfigReply::parse(check(Message::parse(&RING_ACK))?))?;
    let mut pending = Some(pending);
    let stale = Radio {
        boot: BootIdentity {
            generation: TWO,
            ..RADIO.boot
        },
        ..RADIO
    };
    for (ingress, event) in [
        (stale, reply),
        (RADIO, ConfigReply { pdev: 2, ..reply }),
        (
            RADIO,
            ConfigReply {
                module: db::Module::Spectral,
                ..reply
            },
        ),
    ] {
        assert!(matches!(
            PendingConfig::acknowledge(&mut pending, ingress, event),
            Err(ConfigAckError::Identity)
        ));
        assert!(pending.is_some());
    }
    let ring = check(PendingConfig::acknowledge(&mut pending, RADIO, reply))?;
    assert!(pending.is_none());
    assert_eq!(ring.radio(), RADIO);
    assert_eq!(ring.capability(), CAP);
    assert_eq!(ring.config(), CONFIG);
    assert!(matches!(
        PendingConfig::acknowledge(&mut pending, RADIO, reply),
        Err(ConfigAckError::Identity)
    ));
    let (failed, _) = check(PendingConfig::prepare(RADIO, CAP, CONFIG))?;
    let mut pending = Some(failed);
    let mut failed = RING_ACK;
    failed[16..20].copy_from_slice(&0x1234_u32.to_le_bytes());
    let failed = check(ConfigReply::parse(check(Message::parse(&failed))?))?;
    assert!(matches!(
        PendingConfig::acknowledge(&mut pending, RADIO, failed),
        Err(ConfigAckError::Firmware(0x1234))
    ));
    assert!(pending.is_none());
    let stale_ring = configured(stale, CAP)?;
    let mut output = [0x55; 48];
    assert_eq!(
        request(&PEERS).encode(&services()?, &stale_ring, &mut output),
        Err(Error::Unsupported)
    );
    assert_eq!(output, [0x55; 48]);
    Ok(())
}

#[test]
fn malformed_ring_reply_cannot_create_a_configuration_receipt() -> Result<(), String> {
    for n in 0..RING_ACK.len() {
        assert!(
            Message::parse(&RING_ACK[..n])
                .ok()
                .and_then(|m| wire::ConfigReply::parse(m).ok())
                .is_none()
        );
    }
    for i in [0, 6, 12] {
        let mut bad = RING_ACK;
        bad[i] ^= 0x80;
        assert_eq!(
            wire::ConfigReply::parse(check(Message::parse(&bad))?),
            Err(db::Error::Wire)
        );
    }
    let mut trailing = RING_ACK.to_vec();
    append(&mut trailing, Tag(18), &[])?;
    assert_eq!(
        wire::ConfigReply::parse(check(Message::parse(&trailing))?),
        Err(db::Error::Wire)
    );
    Ok(())
}
