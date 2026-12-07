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
// These two nested tags are deliberately synthetic: the stock outer
// attribute table does not qualify their numeric values.
const TAGS: wire::FeedbackTags = wire::FeedbackTags {
    cv: Tag(0x701),
    cqi: Tag(0x702),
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
            bandwidth: 5,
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

#[test]
fn command_exact_wire_and_admission_is_atomic() -> Result<(), String> {
    let s = services()?;
    assert!(s.contains(369));
    let req = request(&PEERS);
    let mut dst = [0x55; 48];
    assert_eq!(
        req.encode(&Services::default(), CAP, &mut dst),
        Err(Error::Unsupported)
    );
    assert_eq!(dst, [0x55; 48]);
    assert_eq!(
        req.encode(
            &s,
            wire::Capability {
                module: db::Module::Cfr,
                ..CAP
            },
            &mut dst
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(req.encode(&s, CAP, &mut dst[..39]), Err(Error::Geometry));
    assert_eq!(dst, [0x55; 48]);
    assert_eq!(req.encode(&s, CAP, &mut dst), Ok(40));
    assert_eq!(
        &dst[..40],
        &[
            0x23, 0xd0, 1, 0, 12, 0, 0x91, 4, 7, 0, 0, 0, 0xbe, 1, 0, 0, 5, 0, 0, 0, 16, 0, 19, 0,
            2, 3, 4, 5, 6, 7, 0, 0, 4, 5, 6, 7, 8, 9, 0, 0
        ]
    );
    assert_eq!(&dst[40..], &[0x55; 8]);
    let dup = [PEERS[0]; 2];
    let mut unchanged = [0xa5; 64];
    assert_eq!(
        request(&dup).encode(&s, CAP, &mut unchanged),
        Err(Error::Identity)
    );
    let mut changed = PEERS;
    changed[1].identity.channel = TWO;
    assert_eq!(
        request(&changed).encode(&s, CAP, &mut unchanged),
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
        assert_eq!(bad.encode(&s, CAP, &mut unchanged), Err(Error::Geometry));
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
    assert_eq!(
        ev.repeat_words().collect::<Vec<_>>(),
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
    2, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 3, 0, 0x04, 0, 2, 0, 0x08, 0, 2, 3, 4, 5, 6, 7, 0, 0, 0x44,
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
            tag: TAGS.cv,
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
            tag: TAGS.cqi,
            value: &CQI,
        }),
    }
}

#[test]
fn cv_exact_peer_and_ranges() -> Result<(), String> {
    let cv = check(Cv::parse(
        Tlv {
            tag: TAGS.cv,
            value: &CV,
        },
        TAGS.cv,
    ))?;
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
    assert_eq!(cv.parameters, 0x1234_5678);
    assert_eq!(cv.extension, 0x1122_3344);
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
            Cv::parse(
                Tlv {
                    tag: TAGS.cv,
                    value: &CV[..n]
                },
                TAGS.cv
            ),
            Err(Error::Wire)
        );
    }
    Ok(())
}

#[test]
fn cqi_preserves_sparse_offsets_and_rejects_bad_extents() -> Result<(), String> {
    let cqi = check(Cqi::parse(
        Tlv {
            tag: TAGS.cqi,
            value: &CQI,
        },
        TAGS.cqi,
    ))?;
    let slots = cqi.slots().collect::<Vec<_>>();
    assert_eq!(
        slots,
        [
            sounding::CqiSlot {
                index: 0,
                selector: 1,
                peer: A,
                range: Range {
                    offset: 16,
                    length: 4
                }
            },
            sounding::CqiSlot {
                index: 2,
                selector: 3,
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
        Cqi::parse(
            Tlv {
                tag: TAGS.cqi,
                value: &overlapping
            },
            TAGS.cqi
        ),
        Err(Error::Geometry)
    );
    for n in 0..CQI.len() {
        assert_eq!(
            Cqi::parse(
                Tlv {
                    tag: TAGS.cqi,
                    value: &CQI[..n]
                },
                TAGS.cqi
            ),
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
            ex.observe(stale, &released(1), cv_meta(), TAGS, &PEERS[..1], &data),
            Err(Error::Identity)
        );
        let mut peer = PEERS[0];
        peer.identity.association = TWO;
        assert_eq!(
            ex.observe(original, &released(1), cv_meta(), TAGS, &[peer], &data),
            Err(Error::Identity)
        );
        assert_eq!(
            ex.observe(
                original,
                &released(1),
                cv_meta(),
                TAGS,
                &PEERS[..1],
                &data[..2047]
            ),
            Err(Error::Geometry)
        );
        check(ex.observe(original, &released(1), cv_meta(), TAGS, &PEERS[..1], &data))?;
        assert_eq!(
            ex.observe(original, &released(1), cv_meta(), TAGS, &PEERS[..1], &data),
            Err(Error::Duplicate)
        );
        check(ex.observe(original, &released(2), cqi_meta(), TAGS, &PEERS, &data))?;
        if !status_first {
            assert!(ex.evidence().0.is_none());
            check(ex.status(original, event))?;
        }
        let (status, count) = ex.evidence();
        let status = status.ok_or("missing status")?;
        assert_eq!((status.status, status.uploaded, count), (0x1234, 2, 2));
        assert_eq!(status.repeats(), [0x1234_5678, 1, u32::MAX]);
        assert_eq!(ex.status(original, event), Err(Error::Duplicate));
        assert_eq!(
            ex.observe(
                ingress(1100),
                &released(3),
                cv_meta(),
                TAGS,
                &PEERS[..1],
                &data
            ),
            Err(Error::Expired)
        );
        ex.cancel();
        assert_eq!(
            ex.observe(original, &released(3), cv_meta(), TAGS, &PEERS[..1], &data),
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
        append(&mut cv_array, TAGS.cv, &CV)?;
    }
    if cqi {
        append(&mut cqi_array, TAGS.cqi, &CQI)?;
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
        assert!(wire::Release::parse(message, None).is_err());
        let release = check(wire::Release::parse(message, Some(TAGS)))?;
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
        let wrong = wire::FeedbackTags {
            cv: Tag(0x703),
            cqi: Tag(0x704),
        };
        assert!(wire::Release::parse(message, Some(wrong)).is_err());
    }
    let packet = release_packet(true, true)?;
    assert!(wire::Release::parse(check(Message::parse(&packet))?, Some(TAGS)).is_err());
    Ok(())
}
