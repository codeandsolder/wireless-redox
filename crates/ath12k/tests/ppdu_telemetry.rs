// SPDX-License-Identifier: GPL-2.0-only

use core::{fmt::Debug, num::NonZeroU64};
use wireless_ath12k::{
    ppdu_telemetry::{
        Assembly, DirectAccounting, End, Error, Key, PeerTid, PhyChannel, Profile, Report, Ru,
        Slot, Status, UserKey, Value,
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
    profile: Profile::Backports,
    ingress: Radio {
        boot: BootIdentity {
            device: nz(1),
            generation: nz(2),
        },
        firmware_pdev: 42,
    },
    wire_pdev: 2,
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

const fn resolve(user: UserKey) -> Option<Scope> {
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
    let report = checked(Report::parse(Profile::Backports, &bytes))?;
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
    assert_eq!(
        (value.phy_mode, value.channel),
        (0x1234, PhyChannel::BandwidthMhz(320))
    );
    check_rate(rate.value)?;
    check_completion_and_ack(completion.value, ack.value)
}

fn check_rate(value: Value) -> Test {
    let Value::Rate(value) = value else {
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
    assert_eq!(value.response_type_valid(), Some(false));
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
    Ok(())
}

fn check_completion_and_ack(completion: Value, ack: Value) -> Test {
    let Value::Completion(value) = completion else {
        return Err("completion".into());
    };
    assert_eq!(
        (
            value.user,
            value.status,
            value.ack_rssi_raw,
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
    let Value::AckBa(value) = ack else {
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
        assert_eq!(
            Report::parse(Profile::Backports, &bytes[..len]),
            Err(Error::Truncated)
        );
    }
    bytes[0] = 0x28;
    assert_eq!(
        Report::parse(Profile::Backports, &bytes),
        Err(Error::Message)
    );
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
            Report::parse(Profile::Backports, &frame(&[&shorter])?),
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
    let report = checked(Report::parse(Profile::Backports, &bytes))?;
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
    checked(assembly.ingest(
        KEY,
        checked(Report::parse(Profile::Backports, &bytes))?,
        resolve,
    ))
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
        .find(|user| user.wire == FIRST.into())
        .ok_or("first peer")?;
    assert_eq!(Some(first.scope), resolve(FIRST.into()));
    assert!(first.rate.is_some() && first.completion.is_some() && first.ack_ba.is_some());
    let second = snapshot
        .users()
        .find(|user| user.wire == SECOND.into())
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
        assembly.ingest(
            KEY,
            checked(Report::parse(Profile::Backports, &bytes))?,
            resolve
        ),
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
        assembly.ingest(
            KEY,
            checked(Report::parse(Profile::Backports, &bytes))?,
            resolve
        ),
        Err(Error::ForeignAck)
    );
    let mut conflict = RATE;
    conflict[24] ^= 1;
    let bytes = frame(&[&COMPLETION, &conflict])?;
    assert_eq!(
        assembly.ingest(
            KEY,
            checked(Report::parse(Profile::Backports, &bytes))?,
            resolve
        ),
        Err(Error::Conflict)
    );
    let mut second = RATE;
    second[4] = SECOND.tid;
    second[6..8].copy_from_slice(&SECOND.peer.to_le_bytes());
    let bytes = frame(&[&ACK, &second])?;
    assert_eq!(
        assembly.ingest(
            KEY,
            checked(Report::parse(Profile::Backports, &bytes))?,
            resolve
        ),
        Err(Error::Capacity)
    );
    let bytes = frame(&[&COMPLETION])?;
    let report = checked(Report::parse(Profile::Backports, &bytes))?;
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
        assembly.ingest(
            KEY,
            checked(Report::parse(Profile::Backports, &wrong_mac))?,
            resolve
        ),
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
        checked(assembly.ingest(
            KEY,
            checked(Report::parse(Profile::Backports, &bytes))?,
            |wire| {
                Some(Scope {
                    interface: Some(nz(19)),
                    link: Some(nz(100 + u64::from(wire.peer))),
                    peer: Some(nz(u64::from(wire.peer))),
                    ..SCOPE
                })
            },
        ))?;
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
        checked(Report::parse(Profile::Backports, &bytes))?,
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

#[test]
fn stock_profile_retains_extended_records_and_marker_without_fabricating_fields() -> Test {
    // Stock monitor.ko consumes up to 80/68/36/92/24 bytes including
    // TLV headers. These are synthetic vectors, not captured producer data.
    let mut common = [0; 80];
    common[..40].copy_from_slice(&COMMON);
    common[1..3].copy_from_slice(&[0xc0, 4]);
    common[56..60].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    let mut peer = [0; 68];
    peer[..16].copy_from_slice(&[
        1, 0, 4, 0, 0x12, 0x19, 0x45, 0x23, 0, 0x40, 0, 0, 0x88, 0x01, 0x34, 0x12,
    ]);
    let mut rate = [0; 36];
    rate[..32].copy_from_slice(&RATE);
    rate[1..3].copy_from_slice(&[0, 2]);
    rate[9] |= 0x10;
    rate[32..].copy_from_slice(&[1, 2, 3, 4]);
    let mut completion = [0; 92];
    completion[..20].copy_from_slice(&COMPLETION);
    completion[1..3].copy_from_slice(&[0x80, 5]);
    completion[91] = 0xff;
    let scheduler = [5, 0x10, 0, 0, 0x99];
    let marker = [0xff, 0x0f, 0, 0x80, 0x12, 0x34];
    let bytes = frame(&[
        &common,
        &peer,
        &rate,
        &completion,
        &ACK,
        &scheduler,
        &marker,
    ])?;
    let report = checked(Report::parse(Profile::AcerStock, &bytes))?;
    assert_eq!(report.header().ppdu, PPDU);
    assert_eq!(report.profile().ppdu(report.header().ppdu), 0x34_5678);
    assert_eq!(report.marker_tail(), marker);
    let records = report.iter().collect::<Vec<_>>();
    let [common, peer, rate, completion, ack, scheduler] = records.as_slice() else {
        return Err("six typed records".into());
    };
    let Value::StockCommon(common) = common.value else {
        return Err("stock common".into());
    };
    assert_eq!(
        (common.schedule, common.users, common.fes_us),
        (0xabcd, 8, 291)
    );
    assert_eq!(common.start(), Some(0x0403_0201_0000_0020));
    let Value::StockUserCommon(peer) = peer.value else {
        return Err("stock peer".into());
    };
    assert_eq!(
        (peer.peer, peer.vdev, peer.frame_control),
        (FIRST.peer, 0x19, 0x0188)
    );
    assert!(peer.deferred_response());
    let Value::Rate(stock_rate) = rate.value else {
        return Err("stock rate".into());
    };
    assert_eq!(stock_rate.ru_encoding(), Some(1));
    assert_eq!(stock_rate.ru_range(), None);
    assert_eq!(stock_rate.response_type_valid(), None);
    assert_eq!(rate.tlv.value.len(), 32);
    assert!(matches!(completion.value, Value::Completion(_)));
    assert_eq!(completion.tlv.value[87], 0xff);
    let Value::StockAck(ack) = ack.value else {
        return Err("stock ack".into());
    };
    assert_eq!(
        (
            ack.first_word,
            ack.peer,
            ack.mpdus,
            ack.msdus,
            ack.sequence,
            ack.success_bytes
        ),
        (PPDU, FIRST.peer, 7, 12, 4094, 20_000)
    );
    assert_eq!(scheduler.value, Value::SchedulerStatus);
    let short = frame(&[&COMMON])?;
    let report = checked(Report::parse(Profile::AcerStock, &short))?;
    let Some(Value::StockCommon(short)) = report.iter().next().map(|record| record.value) else {
        return Err("stock short common".into());
    };
    assert_eq!(short.start(), None);
    assert_eq!(short.start_low, 32);
    assert_eq!(
        Report::parse(Profile::Backports, &bytes[..16 + 80]),
        Err(Error::Truncated)
    );
    Ok(())
}

#[test]
fn stock_correlation_keeps_peer_only_ack_and_deferred_metadata_separate() -> Test {
    let key = Key {
        profile: Profile::AcerStock,
        ppdu: 0x34_5678,
        ..KEY
    };
    let mut users = [Slot::default(); 2];
    let mut scratch = users;
    let mut assembly = checked(Assembly::new(key, SCOPE, &mut users, &mut scratch))?;
    let peer = [
        1, 0xc0, 0, 0, 0, 0x19, 0x45, 0x23, 0, 0x40, 0, 0, 0x88, 1, 0, 0,
    ];
    let bytes = frame(&[&peer, &ACK, &[5, 0x10, 0, 0, 1]])?;
    let report = checked(Report::parse(Profile::AcerStock, &bytes))?;
    checked(assembly.ingest(key, report, resolve))?;
    let bytes = frame(&[&RATE, &COMPLETION, &COMMON])?;
    assert_eq!(
        assembly.ingest(
            key,
            checked(Report::parse(Profile::Backports, &bytes))?,
            resolve
        ),
        Err(Error::Identity)
    );
    checked(assembly.ingest(
        key,
        checked(Report::parse(Profile::AcerStock, &bytes))?,
        resolve,
    ))?;
    let snapshot = checked(assembly.seal(End::Complete))?;
    assert!(snapshot.scheduler_seen);
    assert_eq!(snapshot.users().count(), 2);
    let metadata = snapshot
        .users()
        .find(|user| user.wire.tid.is_none())
        .ok_or("metadata")?;
    assert!(
        metadata
            .stock_common
            .is_some_and(wireless_ath12k::ppdu_telemetry::StockUserCommon::deferred_response)
    );
    assert!(metadata.stock_ack.is_some());
    let traffic = snapshot
        .users()
        .find(|user| user.wire == FIRST.into())
        .ok_or("traffic")?;
    assert!(traffic.rate.is_some() && traffic.completion.is_some());
    assert!(traffic.ack_ba.is_none() && traffic.stock_ack.is_none());
    assert_eq!(checked(snapshot.counts(FIRST, POLICY))?, Counts::default());
    Ok(())
}

// Verbatim original lab firmware messages, not manufactured by an encoder.
// The source capture and exact extraction offsets are documented in #259.
const WBE_IPQ_TIMEOUT: &[u8] = include_bytes!("fixtures/wbe-ppdu-ipq5332-timeout.bin");
const WBE_QCN_COMPLETE: &[u8] = include_bytes!("fixtures/wbe-ppdu-qcn6432-complete.bin");
const WBE_QCN_EXTRA: &[u8] = include_bytes!("fixtures/wbe-ppdu-qcn6432-tag20.bin");

#[test]
fn actual_wave7_wbe_reports_distinguish_frequency_and_preserve_extended_records() -> Test {
    for (bytes, ppdu, frequency, tid, status) in [
        (WBE_IPQ_TIMEOUT, 0x494, 2412, 20, Status::Timeout),
        (WBE_QCN_COMPLETE, 0x20_000d, 5975, 18, Status::Ok),
    ] {
        let report = checked(Report::parse(Profile::Wave7Wbe, bytes))?;
        assert_eq!(report.header().ppdu, ppdu);
        assert_eq!(Profile::Wave7Wbe.ppdu(0xf120_000d), 0xf120_000d);
        assert_eq!(report.header().pdev(), 1);
        assert_eq!(report.header().mac(), 0);
        assert_eq!(report.trailing(), []);
        let records = report.iter().collect::<Vec<_>>();
        let [user, rate, ack, completion, common, scheduler] = records.as_slice() else {
            return Err("wrong original record sequence".into());
        };
        let Value::WbeUserCommon(user) = user.value else {
            return Err("original user common absent".into());
        };
        assert_eq!(scheduler.value, Value::Opaque);
        assert_eq!(
            records
                .iter()
                .map(|record| (record.tlv.tag(), record.tlv.value.len()))
                .collect::<Vec<_>>(),
            [(1, 64), (2, 32), (9, 20), (6, 88), (0, 76), (5, 72)]
        );
        let Value::Rate(rate) = rate.value else {
            return Err("original rate absent".into());
        };
        let Value::AckBa(ack) = ack.value else {
            return Err("original ACK absent".into());
        };
        let Value::Completion(completion) = completion.value else {
            return Err("original completion absent".into());
        };
        let Value::Common(common) = common.value else {
            return Err("original common absent".into());
        };
        assert_eq!(common.ppdu, ppdu);
        assert_eq!(common.channel, PhyChannel::FrequencyMhz(frequency));
        assert_eq!(common.users, 1);
        assert_eq!(common.frame_type(), 15);
        assert_eq!(rate.profile, Profile::Wave7Wbe);
        assert_eq!(rate.user, PeerTid { peer: 2, tid });
        assert_eq!(rate.rate.0, 0xc003_0201);
        assert_eq!(rate.response_type_valid(), Some(false));
        assert_eq!(rate.ru_encoding(), Some(0));
        assert_eq!(rate.ru_range(), Some(Ru { start: 0, end: 0 }));
        assert_eq!(rate.extended_flags, Some(1));
        assert_eq!(user.user, rate.user);
        assert!(!user.delayed_ba());
        assert_eq!(user.delayed_data_ppdu(), None);
        assert_eq!(user.data_ppdu_raw, ppdu);
        let timing = common.timing.ok_or("original WBE timing absent")?;
        assert_eq!(
            timing.phy_tx_us,
            if status == Status::Ok { 508 } else { 514 }
        );
        assert!(u32::from(timing.phy_tx_us) < common.fes_us);
        assert_eq!(completion.user, rate.user);
        assert_eq!(completion.status, status);
        assert_eq!(completion.tried, 1);
        assert_eq!(completion.succeeded, u16::from(status == Status::Ok));
        assert_eq!(ack.user, rate.user);
        assert_eq!(ack.ppdu, ppdu);
        assert_eq!((ack.mpdus, ack.msdus), (1, 1));
        assert_eq!(
            ack.success_bytes,
            if status == Status::Ok { 357 } else { 0 }
        );
    }
    Ok(())
}

#[test]
fn actual_wbe_timeout_and_followup_are_observations_not_accounting_or_seals() -> Test {
    let report = checked(Report::parse(Profile::Wave7Wbe, WBE_IPQ_TIMEOUT))?;
    let key = Key {
        profile: Profile::Wave7Wbe,
        wire_pdev: 1,
        mac: 0,
        ppdu: report.header().ppdu,
        ..KEY
    };
    let mut users = [Slot::default(); 8];
    let mut scratch = [Slot::default(); 8];
    let mut assembly = checked(Assembly::new(key, SCOPE, &mut users, &mut scratch))?;
    checked(assembly.ingest(key, report, |_| resolve(FIRST.into())))?;
    let snapshot = checked(assembly.seal(End::Complete))?;
    assert_eq!(
        checked(snapshot.counts(PeerTid { peer: 2, tid: 20 }, POLICY))?,
        Counts::default()
    );

    let full = checked(Report::parse(Profile::Wave7Wbe, WBE_QCN_COMPLETE))?;
    let followup = checked(Report::parse(Profile::Wave7Wbe, WBE_QCN_EXTRA))?;
    assert_eq!(full.header().ppdu, followup.header().ppdu);
    assert_ne!(full.header().timestamp_us, followup.header().timestamp_us);
    let extra = followup.iter().collect::<Vec<_>>();
    let [extra] = extra.as_slice() else {
        return Err("expected original standalone tag 20".into());
    };
    assert_eq!(extra.tlv.tag(), 20);
    assert_eq!(extra.tlv.value.len(), 24);
    let Value::MloNotification(notification) = extra.value else {
        return Err("original MLO notification absent".into());
    };
    assert_eq!(notification.schedule().id, 0x11);
    assert_eq!(notification.schedule().ring, 0);
    assert_eq!(notification.reference_us, 0xaa45_9950);
    assert_eq!(notification.ppdu_us(), 540);
    assert_eq!(notification.nstr_station(), None);
    Ok(())
}

#[test]
fn actual_mlo_data_and_duplicate_ack_preserve_distinct_physical_sources() -> Test {
    use wireless_ath12k::ppdu_telemetry::wbe::Schedule;

    let full = checked(Report::parse(
        Profile::Wave7Wbe,
        include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-data.bin"),
    ))?;
    let ipq = checked(Report::parse(
        Profile::Wave7Wbe,
        include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-ack.bin"),
    ))?;
    let qcn = checked(Report::parse(
        Profile::Wave7Wbe,
        include_bytes!("fixtures/wbe-ppdu-qcn6432-mlo-ack.bin"),
    ))?;
    assert_eq!(full.header().ppdu, 0x2790);
    assert_eq!(ipq.header().ppdu, full.header().ppdu);
    assert_eq!(qcn.header().ppdu, full.header().ppdu);
    let records = full.iter().collect::<Vec<_>>();
    let [user, rate, completion, common, response, scheduler] = records.as_slice() else {
        return Err("wrong original data report shape".into());
    };
    let Value::WbeUserCommon(user) = user.value else {
        return Err("missing user common".into());
    };
    let Value::Rate(rate) = rate.value else {
        return Err("missing rate".into());
    };
    let Value::Completion(completion) = completion.value else {
        return Err("missing completion".into());
    };
    let Value::Common(common) = common.value else {
        return Err("missing common".into());
    };
    let Value::MloResponse(response) = response.value else {
        return Err("missing MLO response".into());
    };
    assert_eq!(user.user, PeerTid { peer: 5, tid: 0 });
    assert_eq!(user.user, completion.user);
    assert_eq!(user.user, rate.user);
    assert_eq!(user.frame_control, 0x4288);
    assert_eq!(user.scheduled_mpdus(), 1);
    assert!(!user.multicast());
    assert!(!user.delayed_ba());
    assert_eq!(user.delayed_data_ppdu(), None);
    assert_eq!(rate.extended_flags, Some(0x0001_0001));
    assert_eq!(completion.status, Status::Ok);
    assert_eq!((completion.tried, completion.succeeded), (1, 1));
    assert_eq!(common.channel, PhyChannel::FrequencyMhz(2412));
    assert_eq!(common.fes_us, 330);
    let timing = common.timing.ok_or("missing WBE airtime")?;
    assert_eq!(timing.phy_tx_us, 149);
    assert_eq!(timing.start(common.start_us), 0x5272_8b62);
    assert_eq!(response.ppdu_us(), 143);
    assert_eq!(response.response_us(), 40);
    assert_eq!(response.self_schedule(), 0x2790);
    assert_eq!(response.partner(), None);
    // Different scheduling namespaces: never turn numerical coincidence
    // into an identity mapping.
    assert_ne!(
        Schedule {
            id: response.self_schedule(),
            ring: common.ring,
        },
        Schedule {
            id: common.schedule,
            ring: common.ring,
        }
    );
    assert_eq!(scheduler.value, Value::Opaque);
    let acks = [ipq, qcn].map(|report| report.iter().collect::<Vec<_>>());
    let ([a], [b]) = (acks[0].as_slice(), acks[1].as_slice()) else {
        return Err("expected standalone ACK copies".into());
    };
    assert_eq!(a.tlv.value, b.tlv.value);
    let Value::AckBa(ack) = a.value else {
        return Err("missing ACK".into());
    };
    assert_eq!(ack.user, user.user);
    assert_eq!(ack.ppdu, full.header().ppdu);
    assert_eq!(ack.success_bytes, 594);
    assert_eq!(ack.mpdus, 1);
    assert_eq!(ack.start_seq, 45);
    assert_eq!(a.value, b.value);
    // Duplicate wire content is not two deliveries, and neither copy
    // grants retirement. Accounting remains disabled in this profile.
    Ok(())
}

#[test]
fn original_wbe_rates_project_into_the_shared_phy_namespace() -> Test {
    use wireless_mac80211::rate_quality::{Format, Index, Mode, Phy};

    for bytes in [WBE_IPQ_TIMEOUT, WBE_QCN_COMPLETE] {
        let report = checked(Report::parse(Profile::Wave7Wbe, bytes))?;
        let rate = report
            .iter()
            .find_map(|r| match r.value {
                Value::Rate(rate) => Some(rate),
                _ => None,
            })
            .ok_or("rate")?;
        let quality = checked(rate.quality_rate())?;
        assert_eq!(quality.phy, Phy::Ofdm);
        assert_eq!(
            quality.index,
            Index::Legacy(core::num::NonZeroU32::new(60).ok_or("rate")?)
        );
        assert_eq!(quality.width_mhz.map(core::num::NonZeroU32::get), Some(20));
        assert_eq!(quality.nss.map(core::num::NonZeroU32::get), Some(1));
        assert_eq!(quality.gi_ns, None);
        assert_eq!(quality.allocation, None);
        assert_eq!(quality.ldpc, None);
    }
    let report = checked(Report::parse(
        Profile::Wave7Wbe,
        include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-data.bin"),
    ))?;
    let rate = report
        .iter()
        .find_map(|r| match r.value {
            Value::Rate(rate) => Some(rate),
            _ => None,
        })
        .ok_or("rate")?;
    let quality = checked(rate.quality_rate())?;
    assert_eq!(quality.phy, Phy::Eht);
    assert_eq!(quality.index, Index::Mcs(6));
    assert_eq!(quality.format, Some(Format::EhtMu));
    assert_eq!(quality.mode, Some(Mode::Su));
    assert_eq!(quality.gi_ns.map(core::num::NonZeroU32::get), Some(800));
    assert_eq!(quality.width_mhz.map(core::num::NonZeroU32::get), Some(20));
    assert_eq!(quality.nss.map(core::num::NonZeroU32::get), Some(1));
    assert_eq!(quality.ldpc, Some(true));
    assert_eq!(quality.beamformed, Some(true));
    // The real producer has a nonzero raw puncture word even at 20 MHz.
    // Neither that word nor a zero RU range proves an actual allocation.
    assert_eq!(quality.allocation, None);

    let report = checked(Report::parse(
        Profile::Wave7Wbe,
        include_bytes!("fixtures/wbe-ppdu-qcn6432-eht160.bin"),
    ))?;
    let rate = report
        .iter()
        .find_map(|r| match r.value {
            Value::Rate(rate) => Some(rate),
            _ => None,
        })
        .ok_or("QCN EHT rate")?;
    let quality = checked(rate.quality_rate())?;
    assert_eq!(quality.phy, Phy::Eht);
    assert_eq!(quality.index, Index::Mcs(9));
    assert_eq!(quality.nss.map(core::num::NonZeroU32::get), Some(2));
    assert_eq!(quality.width_mhz.map(core::num::NonZeroU32::get), Some(160));
    assert_eq!(quality.gi_ns.map(core::num::NonZeroU32::get), Some(800));
    assert_eq!(rate.extended_flags, Some(0x0001_00ff));
    assert_eq!(quality.allocation, None);
    Ok(())
}

#[test]
fn wbe_rate_projection_respects_vendor_width_ru_and_gi_namespaces() -> Test {
    use wireless_ath12k::ppdu_telemetry::{RateFlags, wbe::RateError};
    use wireless_ieee80211::phy::Ru as PhyRu;
    use wireless_mac80211::rate_quality::{Allocation, Index, Mode};
    let report = checked(Report::parse(
        Profile::Wave7Wbe,
        include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-data.bin"),
    ))?;
    let rate = report
        .iter()
        .find_map(|r| match r.value {
            Value::Rate(rate) => Some(rate),
            _ => None,
        })
        .ok_or("rate")?;
    // Deliberately specify a vendor-indexed 3x996+484 MRU, not a Linux
    // nl80211 RU number. Width code 8 is 320 MHz in this vendor enum.
    let indexed = wireless_ath12k::ppdu_telemetry::UserRate {
        rate: RateFlags((rate.rate.0 & !0x0f00_0f00) | 0x0300_0800),
        info0: (rate.info0 & !0xf000) | 0x1000,
        info1: 4,
        ru: Ru { start: 14, end: 3 },
        ..rate
    };
    let quality = checked(indexed.quality_rate())?;
    assert_eq!(quality.mode, Some(Mode::Ofdma));
    assert_eq!(quality.width_mhz.map(core::num::NonZeroU32::get), Some(320));
    assert_eq!(quality.gi_ns.map(core::num::NonZeroU32::get), Some(3200));
    assert_eq!(
        quality.allocation,
        Some(Allocation::Ru(PhyRu::Three996Plus484))
    );
    let dynamic = wireless_ath12k::ppdu_telemetry::UserRate {
        rate: RateFlags((indexed.rate.0 & !0xf00) | 0x600),
        ..indexed
    };
    assert_eq!(checked(dynamic.quality_rate())?.width_mhz, None);
    let narrow = wireless_ath12k::ppdu_telemetry::UserRate {
        rate: RateFlags((indexed.rate.0 & !0xf00) | 0x500),
        ..indexed
    };
    assert_eq!(narrow.quality_rate(), Err(RateError::Allocation));
    let range = wireless_ath12k::ppdu_telemetry::UserRate {
        info0: indexed.info0 & !0xf000,
        ..indexed
    };
    assert_eq!(checked(range.quality_rate())?.allocation, None);
    let unknown_gi = wireless_ath12k::ppdu_telemetry::UserRate {
        rate: RateFlags((indexed.rate.0 & !0x0f00_0000) | 0x0100_0000),
        ..indexed
    };
    assert_eq!(checked(unknown_gi.quality_rate())?.gi_ns, None);
    assert_eq!(checked(unknown_gi.quality_rate())?.index, Index::Mcs(6));
    let foreign = wireless_ath12k::ppdu_telemetry::UserRate {
        profile: Profile::Backports,
        ..indexed
    };
    assert_eq!(foreign.quality_rate(), Err(RateError::Profile));
    Ok(())
}
