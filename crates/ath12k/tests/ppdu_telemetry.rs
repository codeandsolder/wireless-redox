// SPDX-License-Identifier: GPL-2.0-only

use core::{fmt::Debug, num::NonZeroU64};
use wireless_ath12k::{
    ppdu_telemetry::{
        Assembly, DirectAccounting, End, Error, Key, PeerTid, Report, Ru, Slot, Status, Value,
    },
    transport::{BootIdentity, Radio},
};
use wireless_mac80211::{
    rate_quality::{Counts, Fraction},
    telemetry::Scope,
};

type Test<T = ()> = Result<T, String>;

fn checked<T, E: Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(value) => value,
        None => unreachable!(),
    }
}

const PPDU: u32 = 0x1234_5678;
const FIRST: PeerTid = PeerTid {
    peer: 0x2345,
    tid: 7,
};
const SECOND: PeerTid = PeerTid {
    peer: 0x3456,
    tid: 3,
};
const KEY: Key = Key {
    ingress: Radio {
        boot: BootIdentity {
            device: nz(1),
            generation: nz(2),
        },
        firmware_pdev: 2,
    },
    mac: 1,
    ppdu: PPDU,
    occurrence: nz(10),
};
const SCOPE: Scope = Scope {
    device: nz(11),
    radio: nz(12),
    interface: None,
    link: None,
    peer: None,
};
const POLICY: DirectAccounting = DirectAccounting {
    attempts: true,
    delivered_bytes: true,
};

fn resolve(user: PeerTid) -> Option<Scope> {
    let identity = match user.peer {
        0x2345 => 101,
        0x3456 => 102,
        0x4567 => 103,
        _ => return None,
    };
    Some(Scope {
        interface: Some(nz(19)),
        link: Some(nz(identity + 100)),
        peer: Some(nz(identity)),
        ..SCOPE
    })
}

// Wire fixtures assembled directly from the packed declarations in
// backports-7.2 dp_htt.h, not produced by another encoder implementation.
const COMMON: [u8; 40] = [
    0, 0x40, 2, 0xa0, // tag 0, length 36, reserved header nibble
    0x78, 0x56, 0x34, 0x12, // PPDU
    0xcd, 0xab, 0x91, 8, // schedule, ring, users (all eight supported)
    0x14, 0x26, 0x05, 0xde, // frame, queue, bandwidth, reserved
    0xa5, 0, 0, 0, // chain mask
    0x23, 1, 0, 0, // 291 us FES
    0xf0, 0xff, 0xff, 0xff, // scheduler evaluation
    0x10, 0, 0, 0, // scheduler end after wrap
    0x20, 0, 0, 0, // PPDU start
    0x34, 0x12, 0x40, 1, // PHY code, 320 MHz
];
const RATE: [u8; 32] = [
    2, 0xc0, 1, 0, // tag 2, length 28
    7, 0xee, 0x45, 0x23, // TID, reserved, peer
    0xd5, 0x0a, 0x11, 0x22, // position 5, group 0xad
    0x71, 0, 0x40, 0, // RU 64..113
    0x08, 0, 0x0a, 0, // reversed response range
    4, 0, 0, 0, // PPDU type 2, response type not valid
    0x5e, 0x37, 0x6d,
    0xf2, // flags: LTF 2, STBC, ER, TXBF 5, BW 7, NSS 4, MCS 13, preamble 6, GI 2, DCM, LDPC
    0xef, 0xbe, 0xad, 0xde, // raw response flags
];
const COMPLETION: [u8; 20] = [
    6, 0, 1, 0, // tag 6, length 16
    0, 7, 0x45, 0x23, // status OK, TID, peer
    0x26, 0, 0, 0, // 38 dB above noise
    10, 0, 7, 0, // 10 attempted MPDUs, 7 successful
    0x32, 0x0b, 0, 0x80, // long 2, short 3, AMPDU, response 5
];
const ACK: [u8; 24] = [
    9, 0x40, 1, 0, // tag 9, length 20
    0x78, 0x56, 0x34, 0x12, 0x45, 0x23, 0xee, 0xdd, 7, 0x18, 0,
    0x0e, // MPDU count 7, MSDU count 12, TID 7
    0x02, 0, 0xfe, 0x0f, // current and starting sequence
    0x20, 0x4e, 0, 0, // 20,000 successful bytes
];

fn frame(tlvs: &[&[u8]]) -> Test<Vec<u8>> {
    let len = checked(u16::try_from(
        tlvs.iter().map(|value| value.len()).sum::<usize>(),
    ))?;
    let mut bytes = vec![
        0x1d, 0xb9, 0, 0, // MAC 1, pdev 2, reserved
        0x78, 0x56, 0x34, 0x12, 0x12, 0x34, 0x56, 0x78, 0xef, 0xcd, 0xab, 0x90,
    ];
    bytes[2..4].copy_from_slice(&len.to_le_bytes());
    for tlv in tlvs {
        bytes.extend_from_slice(tlv);
    }
    Ok(bytes)
}

#[test]
fn exact_common_rate_completion_and_ack_fields() -> Test {
    let bytes = frame(&[&COMMON, &RATE, &COMPLETION, &ACK])?;
    let report = checked(Report::parse(&bytes))?;
    let header = report.header();
    assert_eq!(
        (
            header.mac(),
            header.pdev(),
            header.ppdu,
            header.timestamp_us,
            header.reserved
        ),
        (1, 2, PPDU, 0x7856_3412, 0x90ab_cdef)
    );
    assert_eq!(header.payload_bytes(), 116);
    let records = report.iter().collect::<Vec<_>>();
    let [common, rate, completion, ack] = records.as_slice() else {
        return Err("four records".into());
    };
    assert_eq!(common.tlv.header, 0xa002_4000);
    let Value::Common(value) = common.value else {
        return Err("common".into());
    };
    assert_eq!(
        (value.ppdu, value.schedule, value.ring, value.users),
        (PPDU, 0xabcd, 0x91, 8)
    );
    assert_eq!(
        (
            value.frame_type(),
            value.queue_type(),
            value.bandwidth_code()
        ),
        (0x14, 0x26, 5)
    );
    assert_eq!(
        (
            value.chains,
            value.fes_us,
            value.evaluation_us,
            value.schedule_end_us,
            value.start_us
        ),
        (0xa5, 291, 0xffff_fff0, 16, 32)
    );
    assert_eq!((value.phy_mode, value.bandwidth_mhz), (0x1234, 320));
    let Value::Rate(value) = rate.value else {
        return Err("rate".into());
    };
    assert_eq!(value.user, FIRST);
    assert_eq!(
        (value.position(), value.group(), value.ppdu_type()),
        (5, 0xad, 2)
    );
    assert_eq!(
        value.ru,
        Ru {
            start: 64,
            end: 113
        }
    );
    assert_eq!(value.ru.span(), Some(50));
    assert_eq!(value.response_ru.span(), None);
    assert!(!value.response_type_valid());
    assert_eq!(value.response_rate.0, 0xdead_beef);
    let flags = value.rate;
    assert_eq!(
        (
            flags.ltf(),
            flags.txbf(),
            flags.bandwidth(),
            flags.nss(),
            flags.mcs(),
            flags.preamble(),
            flags.gi()
        ),
        (2, 5, 7, 4, 13, 6, 2)
    );
    assert!(flags.stbc() && flags.extended_range() && flags.dcm() && flags.ldpc());
    let Value::Completion(value) = completion.value else {
        return Err("completion".into());
    };
    assert_eq!(
        (
            value.user,
            value.status,
            value.ack_rssi_above_noise,
            value.tried,
            value.succeeded
        ),
        (FIRST, Status::Ok, 38, 10, 7)
    );
    assert_eq!(
        (value.long_retry(), value.short_retry(), value.response()),
        (2, 3, 5)
    );
    assert!(value.ampdu());
    let Value::AckBa(value) = ack.value else {
        return Err("ack".into());
    };
    assert_eq!(
        (
            value.user,
            value.ppdu,
            value.mpdus,
            value.msdus,
            value.current_seq,
            value.start_seq,
            value.success_bytes
        ),
        (FIRST, PPDU, 7, 12, 2, 4094, 20_000)
    );
    Ok(())
}

#[test]
fn framing_rejects_all_truncations_and_keeps_unknown_or_extended_records() -> Test {
    let mut bytes = frame(&[&COMMON, &RATE, &COMPLETION, &ACK])?;
    for len in 0..bytes.len() {
        assert_eq!(Report::parse(&bytes[..len]), Err(Error::Truncated));
    }
    bytes[0] = 0x28;
    assert_eq!(Report::parse(&bytes), Err(Error::Message));
    for (record, tag) in [
        (&COMMON[..], 0),
        (&RATE[..], 2),
        (&COMPLETION[..], 6),
        (&ACK[..], 9),
    ] {
        let mut shorter = record[..record.len() - 1].to_vec();
        let size = checked(u32::try_from(shorter.len() - 4))?;
        shorter[..4].copy_from_slice(&(u32::from(tag) | (size << 12)).to_le_bytes());
        assert_eq!(
            Report::parse(&frame(&[&shorter])?),
            Err(Error::RecordLength(tag))
        );
    }
    let unknown = [0xff, 0x3f, 0, 0xa0, 0x11, 0x22, 0x33];
    let scheduler = [5, 0x10, 0, 0, 0xa5];
    let mut extended = RATE.to_vec();
    extended[1] = 0xd0;
    extended.push(0x99);
    let mut bytes = frame(&[&unknown, &scheduler, &extended, &COMMON])?;
    bytes.extend([0xff; 3]);
    let report = checked(Report::parse(&bytes))?;
    assert_eq!(report.trailing(), [0xff; 3]);
    let records = report.iter().collect::<Vec<_>>();
    assert_eq!(records.len(), 4);
    for (record, raw) in records[..3].iter().zip([
        unknown.as_slice(),
        scheduler.as_slice(),
        extended.as_slice(),
    ]) {
        assert_eq!(record.value, Value::Opaque);
        assert_eq!(record.tlv.value, &raw[4..]);
    }
    assert!(matches!(records[3].value, Value::Common(_)));
    assert_eq!(records[0].tlv.tag(), 4095);
    Ok(())
}

fn ingest(assembly: &mut Assembly<'_>, records: &[&[u8]]) -> Test {
    let bytes = frame(records)?;
    checked(assembly.ingest(KEY, checked(Report::parse(&bytes))?, resolve))
}

#[test]
fn correlation_accepts_reordering_and_idempotent_fragments_without_duplicate_accounting() -> Test {
    let mut users = [Slot::default(); 8];
    let mut scratch = users;
    let mut assembly = checked(Assembly::new(KEY, SCOPE, &mut users, &mut scratch))?;
    let mut second_rate = RATE;
    second_rate[4] = SECOND.tid;
    second_rate[6..8].copy_from_slice(&SECOND.peer.to_le_bytes());
    let mut second_completion = COMPLETION;
    second_completion[5] = SECOND.tid;
    second_completion[6..8].copy_from_slice(&SECOND.peer.to_le_bytes());
    second_completion[4] = 1; // filtered
    second_completion[12..16].copy_from_slice(&[0; 4]);
    ingest(&mut assembly, &[&ACK, &second_rate])?;
    ingest(&mut assembly, &[&COMPLETION, &COMMON, &second_completion])?;
    ingest(&mut assembly, &[&RATE, &ACK, &COMPLETION, &COMMON])?;
    ingest(&mut assembly, &[&[5, 0x10, 0, 0, 0xa5]])?;
    let snapshot = checked(assembly.seal(End::Complete))?;
    assert_eq!(snapshot.key, KEY);
    assert!(snapshot.opaque);
    assert_eq!(snapshot.common.ok_or("common")?.users, 8);
    assert_eq!(snapshot.users().count(), 2);
    let first = snapshot
        .users()
        .find(|user| user.wire == FIRST)
        .ok_or("first peer")?;
    assert_eq!(Some(first.scope), resolve(FIRST));
    assert!(first.rate.is_some() && first.completion.is_some() && first.ack_ba.is_some());
    let second = snapshot
        .users()
        .find(|user| user.wire == SECOND)
        .ok_or("second peer")?;
    assert!(second.rate.is_some() && second.completion.is_some() && second.ack_ba.is_none());
    assert_eq!(
        checked(snapshot.counts(FIRST, POLICY))?,
        Counts {
            success: Some(Fraction {
                count: 7,
                total: nz(10)
            }),
            delivered_bytes: Some(20_000),
            ..Counts::default()
        }
    );
    assert_eq!(checked(snapshot.counts(SECOND, POLICY))?, Counts::default());
    assert_eq!(
        checked(snapshot.counts(
            FIRST,
            DirectAccounting {
                attempts: false,
                delivered_bytes: false
            }
        ))?,
        Counts::default()
    );
    assert!(matches!(assembly.seal(End::Complete), Err(Error::Sealed)));
    let bytes = frame(&[&ACK])?;
    assert_eq!(
        assembly.ingest(KEY, checked(Report::parse(&bytes))?, resolve),
        Err(Error::Sealed)
    );
    Ok(())
}

#[test]
fn transactional_failures_leave_previous_peer_and_ppdu_evidence_intact() -> Test {
    let mut users = [Slot::default(); 1];
    let mut scratch = users;
    let mut assembly = checked(Assembly::new(KEY, SCOPE, &mut users, &mut scratch))?;
    ingest(&mut assembly, &[&RATE])?;
    let mut foreign_ack = ACK;
    foreign_ack[4] ^= 1;
    let bytes = frame(&[&COMMON, &COMPLETION, &foreign_ack])?;
    assert_eq!(
        assembly.ingest(KEY, checked(Report::parse(&bytes))?, resolve),
        Err(Error::ForeignAck)
    );
    let mut conflict = RATE;
    conflict[24] ^= 1;
    let bytes = frame(&[&COMPLETION, &conflict])?;
    assert_eq!(
        assembly.ingest(KEY, checked(Report::parse(&bytes))?, resolve),
        Err(Error::Conflict)
    );
    let mut second = RATE;
    second[4] = SECOND.tid;
    second[6..8].copy_from_slice(&SECOND.peer.to_le_bytes());
    let bytes = frame(&[&ACK, &second])?;
    assert_eq!(
        assembly.ingest(KEY, checked(Report::parse(&bytes))?, resolve),
        Err(Error::Capacity)
    );
    let bytes = frame(&[&COMPLETION])?;
    let report = checked(Report::parse(&bytes))?;
    let stale = Key {
        occurrence: nz(11),
        ..KEY
    };
    assert_eq!(
        assembly.ingest(stale, report, resolve),
        Err(Error::Identity)
    );
    let stale = Key {
        ingress: Radio {
            boot: BootIdentity {
                generation: nz(99),
                ..KEY.ingress.boot
            },
            ..KEY.ingress
        },
        ..KEY
    };
    assert_eq!(
        assembly.ingest(stale, report, resolve),
        Err(Error::Identity)
    );
    assert_eq!(
        assembly.ingest(KEY, report, |user| resolve(user).map(|scope| Scope {
            peer: Some(nz(999)),
            ..scope
        })),
        Err(Error::Identity)
    );
    let mut wrong_mac = bytes.clone();
    wrong_mac[1] ^= 1;
    assert_eq!(
        assembly.ingest(KEY, checked(Report::parse(&wrong_mac))?, resolve),
        Err(Error::Identity)
    );

    let snapshot = checked(assembly.seal(End::Expired))?;
    assert_eq!(snapshot.common, None);
    let user = snapshot.users().next().ok_or("original")?;
    assert!(user.rate.is_some());
    assert_eq!(user.completion, None);
    assert_eq!(user.ack_ba, None);
    assert_eq!(checked(snapshot.counts(FIRST, POLICY))?, Counts::default());
    Ok(())
}

#[test]
fn bounded_user_inventory_supports_all_eight_and_keeps_tids_distinct() -> Test {
    let mut users = [Slot::default(); 8];
    let mut scratch = users;
    let mut assembly = checked(Assembly::new(KEY, SCOPE, &mut users, &mut scratch))?;
    for peer in 1_u16..=8 {
        let mut rate = RATE;
        rate[6..8].copy_from_slice(&peer.to_le_bytes());
        let bytes = frame(&[&rate])?;
        checked(
            assembly.ingest(KEY, checked(Report::parse(&bytes))?, |wire| {
                Some(Scope {
                    interface: Some(nz(19)),
                    link: Some(nz(100 + u64::from(wire.peer))),
                    peer: Some(nz(u64::from(wire.peer))),
                    ..SCOPE
                })
            }),
        )?;
    }
    ingest(&mut assembly, &[&COMMON])?;
    assert_eq!(checked(assembly.seal(End::Complete))?.users().count(), 8);

    let mut assembly = checked(Assembly::new(
        Key {
            occurrence: nz(12),
            ..KEY
        },
        SCOPE,
        &mut users,
        &mut scratch,
    ))?;
    let mut second_tid = COMPLETION;
    second_tid[5] = 3;
    let bytes = frame(&[&RATE, &second_tid])?;
    checked(assembly.ingest(
        Key {
            occurrence: nz(12),
            ..KEY
        },
        checked(Report::parse(&bytes))?,
        resolve,
    ))?;
    let snapshot = checked(assembly.seal(End::Complete))?;
    assert_eq!(snapshot.users().count(), 2);
    assert_eq!(checked(snapshot.counts(FIRST, POLICY))?, Counts::default());
    assert_eq!(
        checked(snapshot.counts(PeerTid { tid: 3, ..FIRST }, POLICY))?.success,
        Some(Fraction {
            count: 7,
            total: nz(10)
        })
    );
    Ok(())
}

#[test]
fn malformed_attempts_are_never_converted_to_qualified_evidence() -> Test {
    let mut users = [Slot::default(); 2];
    let mut scratch = users;
    for (status, tried, succeeded, expected) in [
        (0, 1, 2, Err(Error::InvalidCounts)),
        (0, 0, 0, Ok(None)),
        (
            2,
            10,
            0,
            Ok(Some(Fraction {
                count: 0,
                total: nz(10),
            })),
        ),
        (4, 10, 0, Ok(None)),
        (255, 10, 0, Ok(None)),
    ] {
        let mut assembly = checked(Assembly::new(KEY, SCOPE, &mut users, &mut scratch))?;
        let mut bytes = COMPLETION;
        bytes[4] = status;
        bytes[12] = tried;
        bytes[14] = succeeded;
        ingest(&mut assembly, &[&bytes])?;
        let snapshot = checked(assembly.seal(End::Complete))?;
        assert_eq!(
            snapshot.counts(FIRST, POLICY).map(|counts| counts.success),
            expected
        );
    }
    Ok(())
}
