// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ath12k::{
    ranging_az::{
        self, AuthStatus, Capture, Error, Expectation, Feedback, HeaderLocation, Lmr, PasnRequest,
        Pending, RequestKind,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi::Message,
};
use wireless_mac80211::{
    mlme::topology::Address,
    ranging::ExchangeId,
    telemetry::{Clock, Scope, Stamp},
};

const PREFIX: [u8; 23] = [
    0xff, 0x5e, 17, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x91,
    0x20, 0x34, 0xfe, 0x80, 0x7f, 0xcc, 0xdd,
];
const PEER: [u8; 6] = [2, 1, 2, 3, 4, 5];
const LOCAL: [u8; 6] = [4, 6, 7, 8, 9, 10];

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn id(n: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(n).ok_or_else(|| "zero identity".into())
}
fn address(bytes: [u8; 6]) -> Result<Address, String> {
    Address::new(bytes).ok_or_else(|| "invalid address".into())
}

fn expectation() -> Result<Expectation, String> {
    Ok(Expectation {
        id: ExchangeId {
            scope: Scope {
                device: id(1)?,
                radio: id(2)?,
                interface: Some(id(3)?),
                link: Some(id(4)?),
                peer: Some(id(5)?),
            },
            channel_generation: id(6)?,
            session: id(7)?,
            measurement: id(8)?,
        },
        vif: VifTarget {
            radio: Radio {
                boot: BootIdentity {
                    device: id(1)?,
                    generation: id(2)?,
                },
                firmware_pdev: 2,
            },
            vdev: 5,
            incarnation: id(3)?,
        },
        peer: address(PEER)?,
        local: address(LOCAL)?,
        dialog: NonZeroU8::new(17).ok_or("dialog")?,
        feedback: Feedback::Immediate,
        secure: true,
        started: Stamp {
            clock: Clock {
                domain: id(9)?,
                hz: id(1_000_000_000)?,
            },
            ticks: 100,
        },
        timeout_ns: id(1000)?,
    })
}

#[test]
fn report_prefix_retains_all_48_bits_and_unknown_fields() -> Result<(), String> {
    let report = check(Lmr::parse(&PREFIX))?;
    assert_eq!(
        report,
        Lmr {
            prefix: [0xff, 0x5e],
            dialog: 17,
            tod: 0xab89_6745_2301,
            toa: 0x5476_98ba_dcfe,
            errors: [0x91, 0x20],
            cfo: 0xfe34,
            tx_power: 0x80,
            target_rssi: 0x7f,
            tail: &[0xcc, 0xdd]
        }
    );
    for len in 0..21 {
        assert_eq!(Lmr::parse(&PREFIX[..len]), Err(Error::Geometry));
    }
    for flags in 0..=u8::MAX {
        let mut bytes = PREFIX;
        bytes[16] = flags;
        assert_eq!(check(Lmr::parse(&bytes))?.invalid(), flags & 0x40 != 0);
    }
    Ok(())
}

#[test]
fn invalid_immediate_feedback_cannot_consume_measurement() -> Result<(), String> {
    let expected = expectation()?;
    let mut pending = check(Pending::new(expected))?;
    let received = Stamp {
        ticks: 200,
        ..expected.started
    };
    let now = Stamp {
        ticks: 300,
        ..received
    };
    let capture = Capture {
        owner: expected,
        received,
        authenticated: true,
    };
    let report = check(Lmr::parse(&PREFIX))?;
    let mut invalid = PREFIX;
    invalid[16] |= 0x40;
    assert_eq!(
        pending.accept(expected, capture, now, check(Lmr::parse(&invalid))?),
        Err(Error::Invalid)
    );
    assert_eq!(
        pending.accept(
            expected,
            capture,
            now,
            Lmr {
                dialog: 18,
                ..report
            }
        ),
        Err(Error::Identity)
    );
    assert_eq!(
        pending.accept(
            expected,
            Capture {
                authenticated: false,
                ..capture
            },
            now,
            report
        ),
        Err(Error::Invalid)
    );
    let old = Expectation {
        id: ExchangeId {
            session: id(42)?,
            ..expected.id
        },
        ..expected
    };
    assert_eq!(
        pending.accept(
            expected,
            Capture {
                owner: old,
                ..capture
            },
            now,
            report
        ),
        Err(Error::Identity)
    );
    assert_eq!(
        pending.accept(old, capture, now, report),
        Err(Error::Identity)
    );
    assert_eq!(
        check(pending.accept(expected, capture, now, report))?.report,
        report
    );
    assert_eq!(
        pending.accept(expected, capture, now, report),
        Err(Error::Duplicate)
    );
    Ok(())
}

#[test]
fn delayed_feedback_requires_original_exchange_and_valid_lifetime() -> Result<(), String> {
    let expected = Expectation {
        feedback: Feedback::Delayed,
        secure: false,
        ..expectation()?
    };
    let current = Expectation {
        id: ExchangeId {
            measurement: id(50)?,
            ..expected.id
        },
        ..expected
    };
    let mut pending = check(Pending::new(expected))?;
    let received = Stamp {
        ticks: 200,
        ..expected.started
    };
    let now = Stamp {
        ticks: 300,
        ..received
    };
    let capture = Capture {
        owner: expected,
        received,
        authenticated: false,
    };
    let report = check(Lmr::parse(&PREFIX))?;
    assert_eq!(
        pending.accept(current, capture, now, report),
        Err(Error::Identity)
    );
    assert_eq!(
        pending.accept(
            expected,
            Capture {
                owner: current,
                ..capture
            },
            now,
            report
        ),
        Err(Error::Identity)
    );
    assert_eq!(
        pending.accept(expected, capture, Stamp { ticks: 1100, ..now }, report),
        Err(Error::Expired)
    );
    assert_eq!(
        pending.accept(expected, capture, Stamp { ticks: 199, ..now }, report),
        Err(Error::Time)
    );
    assert_eq!(
        pending.accept(
            expected,
            Capture {
                received: Stamp {
                    clock: Clock {
                        domain: id(90)?,
                        ..received.clock
                    },
                    ..received
                },
                ..capture
            },
            now,
            report
        ),
        Err(Error::Time)
    );
    pending.cancel();
    assert_eq!(
        pending.accept(expected, capture, now, report),
        Err(Error::Expired)
    );
    Ok(())
}

#[test]
fn packed_fac_selects_distinct_lanes_for_all_qualified_masks() -> Result<(), String> {
    for (location, base) in [(HeaderLocation::First, 4), (HeaderLocation::Second, 8)] {
        for mask in 1_u8..=255 {
            let count = mask.count_ones();
            let mut bytes = [0; 68];
            bytes[base] = 1;
            bytes[base + 2] = mask;
            for (offset, code) in [
                (0x2c, 11_i16),
                (0x2e, -12),
                (0x30, 21),
                (0x32, -22),
                (0x34, 31),
                (0x36, -32),
                (0x38, 41),
                (0x3a, -42),
            ] {
                bytes[base + offset..base + offset + 2].copy_from_slice(&code.to_le_bytes());
            }
            for (format, expected) in [
                (
                    0,
                    match count {
                        1 => &[11][..],
                        2 => &[11, -12],
                        3 => &[11, -12, 21],
                        4 => &[11, -12, 21, -22],
                        _ => &[],
                    },
                ),
                (
                    1,
                    match count {
                        1 => &[21][..],
                        2 => &[21, -22],
                        3 => &[31, -32, 41],
                        4 => &[31, -32, 41, -42],
                        _ => &[],
                    },
                ),
            ] {
                bytes[base + 0x12] = format;
                for ordinal in 0..=4 {
                    let result = ranging_az::fac(&bytes, location, ordinal);
                    if let Some(&raw) = expected.get(usize::from(ordinal)) {
                        let fac = check(result)?.ok_or("FAC missing")?;
                        assert_eq!(
                            (fac.mask, fac.ordinal, fac.format, fac.raw),
                            (mask, ordinal, format, raw)
                        );
                    } else {
                        assert_eq!(result, Err(Error::Chain));
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn fac_validity_and_nominal_scale_are_not_zero_fallbacks() -> Result<(), String> {
    let mut bytes = [0; 64];
    bytes[6] = 1;
    assert_eq!(ranging_az::fac(&bytes, HeaderLocation::First, 0), Ok(None));
    bytes[4] = 1;
    for (raw, expected) in [
        (0, Some(0)),
        (1, Some(-97)),
        (-1, Some(97)),
        (i16::MIN, None),
        (i16::MAX, Some(-3_199_902)),
        (-32767, Some(3_199_902)),
    ] {
        bytes[48..50].copy_from_slice(&raw.to_le_bytes());
        let fac = check(ranging_az::fac(&bytes, HeaderLocation::First, 0))?.ok_or("missing FAC")?;
        assert_eq!(fac.nominal_ps(), expected);
        if raw == i16::MIN {
            assert!(fac.evidence(0).bounds().is_err());
        }
        assert_eq!(
            ranging_az::fac(&bytes[..49], HeaderLocation::First, 0),
            Err(Error::Geometry)
        );
    }
    Ok(())
}

const CREATE: [u8; 40] = [
    4, 0x40, 1, 0, 4, 0, 0x1c, 4, 5, 0, 0, 0, 24, 0, 18, 0, 20, 0, 0x1d, 4, 2, 1, 2, 3, 4, 5, 0xaa,
    0xbb, 4, 6, 7, 8, 9, 10, 0xcc, 0xdd, 7, 0, 0, 0x80,
];
const DELETE: [u8; 32] = [
    5, 0x40, 1, 0, 4, 0, 0x20, 4, 5, 0, 0, 0, 16, 0, 18, 0, 12, 0, 0x21, 4, 2, 1, 2, 3, 4, 5, 0xaa,
    0xbb, 3, 0, 0, 0,
];

fn parse(bytes: &[u8]) -> Result<PasnRequest<'_>, Error> {
    PasnRequest::parse(Message::parse(bytes)?)
}

#[test]
fn pasn_request_direction_and_exact_nested_layout() -> Result<(), String> {
    let create = check(parse(&CREATE))?;
    assert_eq!((create.kind, create.vdev), (RequestKind::Create, 5));
    let entry = create.peers().next().ok_or("create entry")?;
    assert_eq!(
        (entry.peer, entry.local, entry.control),
        (address(PEER)?, Some(address(LOCAL)?), 0x8000_0007)
    );
    assert_eq!(
        (entry.peer_padding, entry.local_padding),
        ([0xaa, 0xbb], Some([0xcc, 0xdd]))
    );
    let delete = check(parse(&DELETE))?;
    assert_eq!((delete.kind, delete.vdev), (RequestKind::Delete, 5));
    let entry = delete.peers().next().ok_or("delete entry")?;
    assert_eq!(
        (entry.peer, entry.local, entry.control),
        (address(PEER)?, None, 3)
    );
    for bytes in [&CREATE[..], &DELETE[..]] {
        for len in 0..bytes.len() {
            assert!(parse(&bytes[..len]).is_err());
        }
    }
    let mut two = CREATE.to_vec();
    two[12] = 48;
    two.extend_from_slice(&CREATE[16..]);
    two[44] = 6;
    assert_eq!(check(parse(&two))?.peers().count(), 2);
    two[44] = 1;
    assert_eq!(parse(&two), Err(Error::Identity));
    let mut duplicate = CREATE.to_vec();
    duplicate.extend_from_slice(&CREATE[4..12]);
    assert_eq!(parse(&duplicate), Err(Error::Record));
    Ok(())
}

#[test]
fn host_pasn_commands_have_independent_directional_fixtures() -> Result<(), String> {
    let peer = address(PEER)?;
    let local = address(LOCAL)?;
    let records = [AuthStatus {
        peer,
        status: 0x1234_5678,
        local,
    }];
    let expected = [
        3, 0x40, 1, 0, 0, 0, 0x1e, 4, 24, 0, 18, 0, 20, 0, 0x1f, 4, 2, 1, 2, 3, 4, 5, 0, 0, 0x78,
        0x56, 0x34, 0x12, 4, 6, 7, 8, 9, 10, 0, 0,
    ];
    let mut out = [0xa5; 64];
    assert_eq!(
        check(ranging_az::auth_status(&records, &mut out))?,
        expected
    );
    assert_eq!(out[36..], [0xa5; 28]);
    out.fill(0xa5);
    assert_eq!(
        ranging_az::auth_status(&records, &mut out[..35]),
        Err(Error::Output)
    );
    assert_eq!(out, [0xa5; 64]);
    assert_eq!(ranging_az::auth_status(&[], &mut out), Err(Error::Geometry));
    assert_eq!(out, [0xa5; 64]);
    let deauth = ranging_az::deauth(peer);
    assert_eq!(
        deauth,
        [4, 0x40, 1, 0, 8, 0, 0x22, 4, 2, 1, 2, 3, 4, 5, 0, 0]
    );
    assert!(parse(&deauth).is_err());
    Ok(())
}

fn oem_request(dialect: ranging_az::oem::Dialect, count: u8) -> Vec<u8> {
    use ranging_az::oem::Dialect;
    // Exact inner inclusive-length header/head and array boundaries, not
    // the WMI value-length convention used by the outer byte array.
    let mut bytes = vec![
        16, 0, 0x20, 0, 3, 0, 0, 0, 0xcd, 0xab, 1, 0x80, 0x44, 0x33, 0x22, 0x11, 8, 0, 0x25, 0, 1,
        0x77, 0x88, 0x99, 4, 0, 16, 0, 28, 0, 0x26, 0, 0x3c, 0x14, 0, 0, 0x11, 0x22, 0x33, 0x44,
        0x5a, 0x14, 0, 0, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0xfe, 0xdc, 0xba, 0x98,
        8, 0, 0x27, 0, count, 0xaa, 0xbb, 0xcc, 4, 0, 16, 0,
    ];
    for index in 0..count {
        let length: u8 = match dialect {
            Dialect::Stock => 60,
            Dialect::Wbe14 => 64,
        };
        let mut peer = vec![0x5a; usize::from(length)];
        peer[..12].copy_from_slice(&[
            length, 0, 0x28, 0, 0x34, 0x12, 0xab, 0xcd, 0xef, 0xcd, 0xab, 0x89,
        ]);
        peer[12..28].copy_from_slice(&[
            2, 1, 2, 3, 4, index, 0xaa, 0xbb, 4, 6, 7, 8, 9, 10, 0xcc, 0xdd,
        ]);
        bytes.extend_from_slice(&peer);
    }
    bytes.extend_from_slice(&[4, 0, 17, 0, 4, 0, 17, 0]);
    bytes
}

#[test]
fn oem_dialects_preserve_nested_peer_geometry() -> Result<(), String> {
    use ranging_az::oem::{Dialect, Measurement};
    for (dialect, other, stride) in [
        (Dialect::Stock, Dialect::Wbe14, 60),
        (Dialect::Wbe14, Dialect::Stock, 64),
    ] {
        for count in 1..=10 {
            let bytes = oem_request(dialect, count);
            let request = check(Measurement::parse(dialect, &bytes))?;
            assert_eq!(request.header().request_id, 0xabcd);
            assert_eq!(request.header().request_word, 0x8001_abcd);
            assert_eq!(request.header().opaque, 0x1122_3344);
            assert!(request.header().sps());
            assert_eq!(request.header().measurement_head, 0x9988_7701);
            let channel = request.channel().ok_or("channel")?;
            assert_eq!(channel.primary_mhz(), 5180);
            assert_eq!(channel.center1_mhz(), 5210);
            assert_eq!(
                channel.peer_head(),
                [8, 0, 0x27, 0, count, 0xaa, 0xbb, 0xcc]
            );
            assert_eq!(channel.peers().len(), usize::from(count));
            for (index, peer) in (0..count).zip(channel.peers()) {
                assert_eq!(peer.bytes().len(), stride);
                assert_eq!(peer.destination(), [2, 1, 2, 3, 4, index, 0xaa, 0xbb]);
                assert_eq!(peer.bssid(), [4, 6, 7, 8, 9, 10, 0xcc, 0xdd]);
                assert_eq!(peer.control(), 0xcdab_1234);
                assert_eq!(peer.bytes()[56..], vec![0x5a; stride - 56]);
            }
            assert_eq!(request.bytes(), bytes);
            assert!(Measurement::parse(other, &bytes).is_err());
            let mut out = vec![0xa5; bytes.len() + 9];
            let encoded = check(request.encode(&mut out))?;
            assert_eq!(&encoded[..4], &[1, 0x70, 2, 0]);
            let length = u16::try_from(bytes.len())
                .map_err(|e| e.to_string())?
                .to_le_bytes();
            assert_eq!(encoded[4..8], [length[0], length[1], 17, 0]);
            assert_eq!(encoded[8..], bytes);
            assert_eq!(out[bytes.len() + 8], 0xa5);
            out.fill(0xa5);
            assert_eq!(
                request.encode(&mut out[..bytes.len() + 7]),
                Err(Error::Output)
            );
            assert!(out.iter().all(|byte| *byte == 0xa5));
        }
    }
    Ok(())
}

#[test]
fn oem_rejects_malformed_inner_lengths_and_count_boundaries() -> Result<(), String> {
    use ranging_az::oem::{Dialect, Measurement};
    let dialect = Dialect::Stock;
    let bytes = oem_request(dialect, 2);
    for length in 0..bytes.len() {
        assert!(
            Measurement::parse(dialect, &bytes[..length]).is_err(),
            "prefix {length}"
        );
    }
    for (offset, replacement) in [
        (0, 12),
        (4, 1),
        (16, 4),
        (20, 2),
        (24, 8),
        (26, 17),
        (28, 24),
        (56, 12),
        (60, 1),
        (60, 3),
        (60, 11),
        (64, 8),
        (66, 17),
        (68, 64),
    ] {
        let mut bad = bytes.clone();
        bad[offset] = replacement;
        assert!(
            Measurement::parse(dialect, &bad).is_err(),
            "offset {offset}"
        );
    }
    let too_many = oem_request(dialect, 11);
    assert_eq!(Measurement::parse(dialect, &too_many), Err(Error::Geometry));
    let empty = oem_request(dialect, 0);
    let request = check(Measurement::parse(dialect, &empty))?;
    assert_eq!(request.channel().ok_or("channel")?.peers().len(), 0);
    let mut out = [0xa5; 128];
    assert_eq!(request.encode(&mut out), Err(Error::Geometry));
    assert_eq!(out, [0xa5; 128]);
    let mut no_channel = bytes[..24].to_vec();
    no_channel[20] = 0;
    for markers in [false, true] {
        if markers {
            no_channel.extend_from_slice(&[4, 0, 16, 0, 4, 0, 17, 0]);
        }
        let request = check(Measurement::parse(dialect, &no_channel))?;
        assert_eq!(request.header().channels(), 0);
        assert!(request.channel().is_none());
        assert_eq!(request.encode(&mut out), Err(Error::Geometry));
    }
    Ok(())
}
