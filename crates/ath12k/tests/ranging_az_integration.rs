// SPDX-License-Identifier: GPL-2.0-only
//! Recovered OEM control/response ABI and independent fragment behavior.

use core::num::NonZeroU64;
use wireless_ath12k::{
    ranging_az::{
        Error,
        oem::{Control, ControlRequest},
        response::{Assembly, Body, Capture, Fragment, Response, Scope, Update},
    },
    transport::{BootIdentity, Radio},
    wmi::Message,
};
use wireless_mac80211::telemetry::{Clock, Stamp};

fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

const ONE: NonZeroU64 = NonZeroU64::MIN;
const TWO: NonZeroU64 = ONE.saturating_add(1);
const SCOPE: Scope = Scope {
    radio: Radio {
        boot: BootIdentity {
            device: ONE,
            generation: TWO,
        },
        firmware_pdev: 2,
    },
    request: ONE,
    report: TWO,
    collector: ONE,
    request_id: 0x1234,
    upper: 1,
    token: 23,
    started: Stamp {
        clock: Clock {
            domain: TWO,
            hz: ONE.saturating_add(999_999_999),
        },
        ticks: 100,
    },
    timeout_ns: ONE.saturating_add(999),
};

const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        ticks,
        ..SCOPE.started
    }
}

const fn capture(ticks: u64) -> Capture {
    Capture {
        scope: SCOPE,
        received: stamp(ticks),
    }
}

fn wire(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn parse(bytes: &[u8]) -> Result<Response<'_>, Error> {
    Response::parse(Message::parse(bytes)?)
}

fn report(
    request: u16,
    upper: u8,
    token: u8,
    index: u8,
    more: bool,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let n = u32::try_from(payload.len()).map_err(|_| "length")?;
    let fragment = u32::from(more) | (u32::from(index) << 1) | (n << 6) | (u32::from(token) << 18);
    let mut bytes = wire(&[
        0x27004 | (u32::from(upper) << 24),
        0x0011_0000 | (24 + n),
        0x0021_0018,
        4,
        0x0013_0000 | u32::from(request),
        fragment,
        0x1122_3344,
        0x5566_7788,
    ]);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

fn fragment(bytes: &[u8]) -> Result<Fragment<'_>, Error> {
    parse(bytes)?.fragment()
}

#[test]
fn capability_and_cancel_use_exact_four_image_grammar() -> Result<(), String> {
    let cap = ControlRequest {
        request_word: 0x0001_1234,
        opaque: 0x5566_7788,
        control: Control::Capability([0x0102_0304, 0x0506_0708]),
    };
    let cancel = ControlRequest {
        request_word: 0x0000_abcd,
        opaque: 0x5566_7788,
        control: Control::Cancel(0xaabb_1234),
    };
    // Golden vectors from the recovered host WMI envelope and the exact
    // firmware grammar table, not encoded by the production helper.
    let cap_bytes = [
        1, 0x70, 2, 0, 0x1c, 0, 0x11, 0, // WMI / ordinary byte-array
        0x10, 0, 0x20, 0, 1, 0, 0, 0, // inclusive header / subtype
        0x34, 0x12, 1, 0, 0x88, 0x77, 0x66, 0x55, 0x0c, 0, 0x22, 0, 4, 3, 2, 1, 8, 7, 6, 5,
    ];
    let cancel_bytes = [
        1, 0x70, 2, 0, 0x18, 0, 0x11, 0, 0x10, 0, 0x20, 0, 20, 0, 0, 0, 0xcd, 0xab, 0, 0, 0x88,
        0x77, 0x66, 0x55, 8, 0, 0x34, 0, 0x34, 0x12, 0xbb, 0xaa,
    ];
    for (request, expected) in [(cap, &cap_bytes[..]), (cancel, &cancel_bytes[..])] {
        let mut out = [0x5a; 40];
        assert_eq!(checked(request.encode(&mut out))?, expected);
        assert!(out[expected.len()..].iter().all(|b| *b == 0x5a));
        assert_eq!(checked(ControlRequest::parse(&expected[8..]))?, request);
        for n in 0..expected.len() {
            let mut short = [0x5a; 40];
            assert_eq!(request.encode(&mut short[..n]), Err(Error::Output));
            assert_eq!(short, [0x5a; 40]);
        }
        for n in 8..expected.len() {
            assert!(ControlRequest::parse(&expected[8..n]).is_err());
        }
        let mut trailing = expected[8..].to_vec();
        trailing.extend_from_slice(&[4, 0, 0x11, 0]);
        assert_eq!(ControlRequest::parse(&trailing), Err(Error::Geometry));
    }
    assert_eq!(cap.request_id(), 0x1234);
    assert_eq!(cap.control.canceled_request(), None);
    assert_eq!(cancel.request_id(), 0xabcd);
    assert_eq!(cancel.control.canceled_request(), Some(0x1234));
    Ok(())
}

#[test]
fn capability_response_retains_raw_words_and_client_route() -> Result<(), String> {
    // Stock PD2 d02f9034..d02f909c, d02f936c..d02f9388.
    // Unknown capability bits deliberately nonzero, including high words.
    let words = [
        0x0102_7004,
        0x0011_0048,
        0x0021_0018,
        2,
        0x0113_1234,
        0,
        0,
        0,
        0x0023_001c,
        0x0001_0001,
        3,
        0x1122_3344,
        0xa5a5_a5a5,
        0x8765_4321,
        u32::MAX,
        0x0024_0014,
        0x1f0a_0b03,
        1,
        0x0f07_01ff,
        31,
    ];
    let bytes = wire(&words);
    let response = checked(parse(&bytes))?;
    assert_eq!(response.original().header.upper, 1);
    assert_eq!(response.header().request_id(), 0x1234);
    assert_eq!(response.header().code(), 19);
    let Body::Capability(cap) = response.body() else {
        return Err("wrong capability kind".into());
    };
    assert_eq!(cap.base, words[9..15]);
    assert_eq!(cap.extension, words[16..20]);
    assert_eq!(response.fragment(), Err(Error::Message));
    for n in 0..bytes.len() {
        assert!(parse(&bytes[..n]).is_err());
    }
    for (offset, value) in [(8, 0x0021_0014_u32), (32, 0x0024_001c), (60, 0x0024_0010)] {
        let mut damaged = bytes.clone();
        damaged[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(parse(&damaged), Err(Error::Record));
    }
    // Preserve independent outer extension, but do not treat it as a
    // second measurement byte array.
    let mut extra = bytes.clone();
    extra.extend_from_slice(&wire(&[0x7777_0004, 0xdead_beef]));
    assert_eq!(checked(parse(&extra))?.original().tlvs.iter().count(), 2);
    extra.extend_from_slice(&wire(&[0x0011_0004, 0]));
    assert_eq!(parse(&extra), Err(Error::Record));
    Ok(())
}

#[test]
fn error_cancel_and_unknown_responses_remain_distinct() -> Result<(), String> {
    let error = wire(&[
        0x27004,
        0x0011_002c,
        0x0021_0018,
        5,
        0x012a_1234,
        0x1234_5678,
        0xff,
        u32::MAX,
        0x0029_0014,
        0x1422,
        0xaabb_ccdd,
        0x1234,
        0xdead_beef,
    ]);
    let e = checked(parse(&error))?;
    assert_eq!(e.header().code(), 0x2a);
    assert_eq!(e.header().context, [0xff, u32::MAX]);
    assert_eq!(
        e.body(),
        Body::Error([0x1422, 0xaabb_ccdd, 0x1234, 0xdead_beef])
    );
    assert_eq!(e.fragment(), Err(Error::Message));
    let cancel = wire(&[
        0x27004,
        0x0011_0024,
        0x0021_0018,
        21,
        0x0113_abcd,
        0,
        0,
        u32::MAX,
        0x0035_000c,
        0x1234,
        1,
    ]);
    let c = checked(parse(&cancel))?;
    assert_eq!(c.header().request_id(), 0xabcd);
    assert_eq!(
        c.body(),
        Body::Cancel {
            target: 0x1234,
            result: 1
        }
    );
    assert_eq!(c.fragment(), Err(Error::Message));
    for bytes in [&error, &cancel] {
        for n in 0..bytes.len() {
            assert!(parse(&bytes[..n]).is_err());
        }
        let mut wrong = bytes.clone();
        wrong[0] = 3;
        assert_eq!(parse(&wrong), Err(Error::Message));
        let mut extra = bytes.clone();
        extra[4] += 4;
        extra.extend_from_slice(&[4, 0, 0x11, 0]);
        assert_eq!(parse(&extra), Err(Error::Geometry));
    }
    let unknown = wire(&[
        0x27004,
        0x0011_001c,
        0x0021_0018,
        23,
        0x0013_1234,
        0,
        1,
        2,
        0x4433_2211,
    ]);
    assert_eq!(
        checked(parse(&unknown))?.body(),
        Body::Other(&[0x11, 0x22, 0x33, 0x44])
    );
    Ok(())
}

#[test]
fn fragment_fields_follow_serializer_and_do_not_assume_direct_report_metadata() -> Result<(), String>
{
    // Exact 5-byte fragment, token 23, index 7, more=1 from
    // d02faed4..d02faf18. The metadata value is independent of report().
    let mut raw = wire(&[
        0x0102_7004,
        0x0011_001d,
        0x0021_0018,
        4,
        0x0013_1234,
        0x005c_014f,
        0,
        0,
    ]);
    raw.extend_from_slice(&[1, 2, 3, 4, 5]);
    let frag = checked(fragment(&raw))?;
    assert_eq!(
        (frag.index(), frag.token(), frag.more(), frag.upper()),
        (7, 23, true, 1)
    );
    assert_eq!(frag.payload(), &[1, 2, 3, 4, 5]);
    for len in 0..raw.len() {
        assert!(parse(&raw[..len]).is_err());
    }
    let mut direct = raw.clone();
    direct[20..24].fill(0);
    assert_eq!(
        checked(parse(&direct))?.body(),
        Body::Measurement(&[1, 2, 3, 4, 5])
    );
    assert_eq!(fragment(&direct), Err(Error::Geometry));
    let impossible = report(0x1234, 1, 23, 31, true, &[1])?;
    assert_eq!(fragment(&impossible), Err(Error::Geometry));
    // Full 12-bit length, including non-word-aligned payload.
    let max = report(0x1234, 1, 23, 31, false, &vec![0xab; 4095])?;
    assert_eq!(checked(fragment(&max))?.payload().len(), 4095);
    Ok(())
}

fn permute(
    order: &mut [usize],
    depth: usize,
    f: &mut impl FnMut(&[usize]) -> Result<(), String>,
) -> Result<(), String> {
    if depth == order.len() {
        return f(order);
    }
    for i in depth..order.len() {
        order.swap(depth, i);
        permute(order, depth + 1, f)?;
        order.swap(depth, i);
    }
    Ok(())
}

#[test]
fn all_five_fragment_delivery_orders_with_empty_and_unequal_extents() -> Result<(), String> {
    let parts: [&[u8]; 5] = [b"abc", b"", b"defghijk", b"lm", b""];
    let packets = parts
        .iter()
        .enumerate()
        .map(|(i, part)| {
            report(
                0x1234,
                1,
                23,
                u8::try_from(i).map_err(|_| "index")?,
                i < 4,
                part,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut cases = 0;
    permute(&mut [0, 1, 2, 3, 4], 0, &mut |order| {
        let mut storage = [0x5a; 64];
        let mut a = checked(Assembly::new(SCOPE, &mut storage))?;
        for (n, &index) in order.iter().enumerate() {
            let f = checked(fragment(&packets[index]))?;
            let at = 110 + u64::try_from(n).map_err(|_| "time")?;
            assert_eq!(
                checked(a.accept(capture(at), stamp(at), f))?,
                if n == 4 {
                    Update::Complete
                } else {
                    Update::Pending
                },
            );
            // Idempotence before and after in-place reordering, preserving
            // the first actual capture timestamp.
            assert_eq!(
                checked(a.accept(capture(at + 1), stamp(at + 1), f))?,
                Update::Duplicate
            );
            assert_eq!(
                a.receipt(u8::try_from(index).map_err(|_| "index")?)
                    .ok_or("receipt")?
                    .received,
                stamp(at)
            );
            if n < 4 {
                assert_eq!(checked(a.take(SCOPE, stamp(at + 1)))?, None);
            }
        }
        for packet in &packets {
            assert_eq!(
                checked(a.accept(capture(125), stamp(125), checked(fragment(packet))?))?,
                Update::Duplicate
            );
        }
        assert_eq!(
            checked(a.take(SCOPE, stamp(130)))?,
            Some(&b"abcdefghijklm"[..])
        );
        assert_eq!(a.take(SCOPE, stamp(131)), Err(Error::Duplicate));
        assert_eq!(&storage[13..], &[0x5a; 51]);
        cases += 1;
        Ok(())
    })?;
    assert_eq!(cases, 120);
    Ok(())
}

#[test]
fn complete_32_fragment_bound_in_reverse_order() -> Result<(), String> {
    let mut storage = vec![0; 32 * 4095];
    let mut a = checked(Assembly::new(SCOPE, &mut storage))?;
    for index in (0_u8..32).rev() {
        let payload = vec![index; 4095];
        let bytes = report(0x1234, 1, 23, index, index != 31, &payload)?;
        assert_eq!(
            checked(a.accept(capture(200), stamp(201), checked(fragment(&bytes))?))?,
            if index == 0 {
                Update::Complete
            } else {
                Update::Pending
            },
        );
    }
    let result = checked(a.take(SCOPE, stamp(202)))?.ok_or("missing report")?;
    assert_eq!(result.len(), 32 * 4095);
    for (index, bytes) in (0_u8..32).zip(result.as_chunks::<4095>().0) {
        assert!(bytes.iter().all(|b| *b == index));
    }
    Ok(())
}

#[test]
fn original_owner_and_time_checked_without_consuming_good_fragments() -> Result<(), String> {
    let first = report(0x1234, 1, 23, 0, true, b"one")?;
    let final_packet = report(0x1234, 1, 23, 1, false, b"two")?;
    let f = checked(fragment(&first))?;
    let last = checked(fragment(&final_packet))?;
    let mut storage = [0; 6];
    let mut a = checked(Assembly::new(SCOPE, &mut storage))?;
    for scope in [
        Scope {
            request: TWO,
            ..SCOPE
        },
        Scope {
            report: ONE,
            ..SCOPE
        },
        Scope {
            collector: TWO,
            ..SCOPE
        },
        Scope {
            radio: Radio {
                firmware_pdev: 1,
                ..SCOPE.radio
            },
            ..SCOPE
        },
        Scope {
            radio: Radio {
                boot: BootIdentity {
                    generation: ONE,
                    ..SCOPE.radio.boot
                },
                ..SCOPE.radio
            },
            ..SCOPE
        },
    ] {
        assert_eq!(
            a.accept(
                Capture {
                    scope,
                    received: stamp(110)
                },
                stamp(111),
                f
            ),
            Err(Error::Identity)
        );
    }
    for (request, upper, token) in [(0x1235, 1, 23), (0x1234, 0, 23), (0x1234, 1, 24)] {
        let bytes = report(request, upper, token, 0, true, b"one")?;
        assert_eq!(
            a.accept(capture(110), stamp(111), checked(fragment(&bytes))?),
            Err(Error::Identity)
        );
    }
    assert_eq!(a.accept(capture(99), stamp(111), f), Err(Error::Time));
    assert_eq!(a.accept(capture(112), stamp(111), f), Err(Error::Time));
    let other_clock = Stamp {
        clock: Clock {
            domain: ONE,
            ..SCOPE.started.clock
        },
        ticks: 110,
    };
    assert_eq!(
        a.accept(
            Capture {
                received: other_clock,
                ..capture(110)
            },
            stamp(111),
            f
        ),
        Err(Error::Time)
    );
    assert!(a.receipt(0).is_none());
    assert_eq!(
        checked(a.accept(capture(110), stamp(111), f))?,
        Update::Pending
    );
    assert_eq!(
        checked(a.accept(capture(120), stamp(121), last))?,
        Update::Complete
    );
    assert_eq!(a.take(SCOPE, stamp(119)), Err(Error::Time));
    assert_eq!(
        a.take(
            Scope {
                request: TWO,
                ..SCOPE
            },
            stamp(122)
        ),
        Err(Error::Identity)
    );
    assert_eq!(checked(a.take(SCOPE, stamp(122)))?, Some(&b"onetwo"[..]));
    Ok(())
}

#[test]
fn contradictory_terminal_duplicate_and_loss_are_terminal() -> Result<(), String> {
    let first = report(0x1234, 1, 23, 0, true, b"a")?;
    let changed = report(0x1234, 1, 23, 0, true, b"x")?;
    let last = report(0x1234, 1, 23, 1, false, b"b")?;
    let later = report(0x1234, 1, 23, 2, true, b"c")?;
    let earlier_last = report(0x1234, 1, 23, 0, false, b"d")?;
    for (a0, a1) in [
        (&first, &changed),
        (&last, &later),
        (&later, &last),
        (&last, &earlier_last),
    ] {
        let mut storage = [0; 8];
        let mut a = checked(Assembly::new(SCOPE, &mut storage))?;
        assert_eq!(
            checked(a.accept(capture(110), stamp(111), checked(fragment(a0))?))?,
            Update::Pending
        );
        assert_eq!(
            a.accept(capture(112), stamp(113), checked(fragment(a1))?),
            Err(Error::Record)
        );
        assert_eq!(a.take(SCOPE, stamp(114)), Err(Error::Expired));
        assert_eq!(
            a.accept(capture(115), stamp(116), checked(fragment(&first))?),
            Err(Error::Expired)
        );
    }
    let mut storage = [0; 8];
    let mut a = checked(Assembly::new(SCOPE, &mut storage))?;
    assert_eq!(
        checked(a.accept(capture(110), stamp(111), checked(fragment(&first))?))?,
        Update::Pending
    );
    a.cancel();
    assert_eq!(a.take(SCOPE, stamp(112)), Err(Error::Expired));
    assert!(a.receipt(0).is_none());
    Ok(())
}

#[test]
fn expiry_and_bounded_output_preserve_admission_and_no_partial_result() -> Result<(), String> {
    let first = report(0x1234, 1, 23, 0, true, b"abc")?;
    let last = report(0x1234, 1, 23, 1, false, b"def")?;
    let mut short = [0x5a; 5];
    let mut a = checked(Assembly::new(SCOPE, &mut short))?;
    assert_eq!(
        checked(a.accept(capture(110), stamp(111), checked(fragment(&first))?))?,
        Update::Pending
    );
    assert_eq!(
        a.accept(capture(120), stamp(121), checked(fragment(&last))?),
        Err(Error::Output)
    );
    assert!(a.receipt(1).is_none());
    assert_eq!(checked(a.take(SCOPE, stamp(122)))?, None);
    assert_eq!(a.take(SCOPE, stamp(1100)), Err(Error::Expired));
    assert_eq!(&short, b"abcZZ");
    let mut storage = [0; 6];
    let mut a = checked(Assembly::new(SCOPE, &mut storage))?;
    checked(a.accept(capture(110), stamp(111), checked(fragment(&first))?))?;
    checked(a.accept(capture(120), stamp(121), checked(fragment(&last))?))?;
    assert_eq!(a.take(SCOPE, stamp(1100)), Err(Error::Expired));
    assert!(a.receipt(0).is_none());
    Ok(())
}
