// SPDX-License-Identifier: GPL-2.0-only
//! Independent Connac3 wire fixtures and real original PID ownership.

use core::{
    fmt::Debug,
    num::{NonZeroU32, NonZeroU64},
};
use wireless_ieee80211::{channel::Band, qos::Tid, sequence::Sequence};
use wireless_mac80211::rate_quality::{Counts, Format, Fraction, Index, Mode, Phy, Traffic};
use wireless_mt7925::{
    mac_rx::Error,
    mac_txs::{Prefix, Reports, Status},
    session::Epoch,
    status::{ArrivalOrder, Completion, Observation, Outcome, Pool, ReportTiming, Slot, Station},
    tx_status_telemetry::{AckPolicy, Aggregate, Body, Common, Indicator, Mpdu, Packet},
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const OTHER_EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN.saturating_add(1),
};
const STATION: Station = Station {
    epoch: EPOCH,
    wlan: 18,
    incarnation: NonZeroU64::MIN,
};
const PACKET: [u32; 12] = [
    0x5669_c619,
    0xabc7_80fe,
    0x9012_fedc,
    0x075a_00ec,
    0xffff_fffe,
    0xe323_4567,
    0xff80_007f,
    0xffdd_8001,
    0x1234_5678,
    0x9abc_def0,
    0xfeed_beef,
    0xdead_cafe,
];
const AGGREGATE: [u32; 12] = [
    0x5680_0619,
    0x0000_0000,
    0x9012_fedc,
    0x075a_00ec,
    1,
    0xffff_ffff,
    0,
    0xa512_3456,
    0x1122_3344,
    0,
    0,
    0,
];

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn literal_wire_formats_and_all_scatter_boundaries() -> Result<(), String> {
    let mut wire = vec![0; 16];
    for record in [PACKET, AGGREGATE] {
        wire.extend(record.into_iter().flat_map(u32::to_le_bytes));
    }
    wire[..4].copy_from_slice(&0x0001_0070_u32.to_le_bytes());
    for split in 0..=wire.len() {
        let slices = [&wire[..split], &[][..], &wire[split..]];
        let mut reports = check(Reports::parse(slices.into_iter()))?;
        let packet = reports.next().ok_or("missing packet")?;
        assert_eq!(packet.raw, PACKET);
        assert_eq!((packet.wlan, packet.pid, packet.band), (18, 7, 1));
        let report = packet.telemetry().ok_or("missing format zero")?;
        assert_eq!(
            report.common(),
            Common {
                tid_code: 5,
                sequence: Sequence::new(0xabc),
                response_rate_code: 7,
                rx_vector_sequence: 0x80,
                power_code: 0xfe,
                beamforming_code: 2,
                delay_code: 0xfedc,
                fixed_rate: true,
                shared_antenna: true,
                source_code: 2,
                last_rate_code: 4,
                timestamp_code: 0xffff_fffe,
            }
        );
        assert_eq!(
            report.body(),
            Body::Packet(Packet {
                final_mpdu: true,
                qos: true,
                tx_count: 17,
                front_time_code: 0x123_4567,
                noise_codes: [0x7f, 0, 0x80, 0xff],
                rcpi_codes: [1, 128, 221, 255],
            })
        );
        assert_eq!(report.traffic(), Traffic::Qos(Tid::new(5).ok_or("TID")?));
        assert!(report.has(Indicator::Host));
        assert!(report.has(Indicator::Mcu));
        assert!(report.has(Indicator::Aggregate));
        assert!(report.has(Indicator::PowerSave));
        assert!(report.has(Indicator::BlockAckError));
        assert!(report.has(Indicator::BipError));
        assert!(report.has(Indicator::AckTimeout));
        assert!(!report.has(Indicator::RtsTimeout));
        assert!(!report.has(Indicator::QueueTimeout));
        assert!(!report.has(Indicator::TxopTimeout));
        let aggregate = reports.next().ok_or("missing aggregate")?;
        assert_eq!(aggregate.raw, AGGREGATE);
        let report = aggregate.telemetry().ok_or("missing format one")?;
        assert_eq!(
            report.body(),
            Body::Aggregate(Aggregate {
                tx: Mpdu {
                    count: 255,
                    bytes: 0xff_ffff
                },
                fail: Mpdu { count: 0, bytes: 0 },
                retry: Mpdu {
                    count: 165,
                    bytes: 0x12_3456
                },
            })
        );
        assert_eq!(report.traffic(), Traffic::Unknown);
        assert_eq!(report.common().timestamp_code, 1);
        assert_eq!(reports.next(), None);
    }
    assert_eq!(
        check(Reports::parse(wire.chunks(1)))?
            .map(|status| status.raw)
            .collect::<Vec<_>>(),
        [PACKET, AGGREGATE]
    );
    for len in 1..48 {
        assert_eq!(
            Reports::parse(wire[..64 + len].chunks(3)).err(),
            Some(Error::Truncated)
        );
    }
    Ok(())
}

#[test]
fn declared_extent_rejects_complete_prefix_suffix_and_other_transport_layouts() -> Result<(), String>
{
    // All candidate packets have coherent raw record contents; the
    // producer-declared geometry, not an accidental multiple of 48,
    // determines whether any report can be exposed.
    let mut wire = vec![0; 16];
    wire.extend(PACKET.into_iter().flat_map(u32::to_le_bytes));
    wire.extend(AGGREGATE.into_iter().flat_map(u32::to_le_bytes));
    for declared in [0_u16, 8, 15, 16, 48, 64, 80, 111, 113, 160, u16::MAX] {
        wire[..2].copy_from_slice(&declared.to_le_bytes());
        assert_eq!(Reports::parse(wire.chunks(7)).err(), Some(Error::Truncated));
    }
    wire[..4].copy_from_slice(&0x0001_0070_u32.to_le_bytes());
    assert_eq!(check(Reports::parse(wire.chunks(7)))?.count(), 2);
    assert_eq!(
        Reports::parse(wire[..64].chunks(7)).err(),
        Some(Error::Truncated)
    );
    // A compact skb-format frame is not a raw PCIe DMA report.
    let mut compact = vec![0; 8];
    compact.extend(PACKET[..8].iter().flat_map(|word| word.to_le_bytes()));
    compact[..2].copy_from_slice(&40_u16.to_le_bytes());
    assert_eq!(
        Reports::parse(compact.chunks(5)).err(),
        Some(Error::Truncated)
    );
    Ok(())
}

#[test]
fn every_status_indicator_is_independent_and_unsupported_formats_stay_raw() -> Result<(), String> {
    let indicators = [
        (14, Indicator::Mcu),
        (15, Indicator::Host),
        (16, Indicator::AckTimeout),
        (17, Indicator::RtsTimeout),
        (18, Indicator::QueueTimeout),
        (19, Indicator::BipError),
        (20, Indicator::TxopTimeout),
        (21, Indicator::PowerSave),
        (22, Indicator::BlockAckError),
        (25, Indicator::Aggregate),
    ];
    for (bit, _) in indicators {
        let mut raw = [0; 12];
        raw[0] = 1 << bit;
        let status = Status::decode(raw);
        let report = status.telemetry().ok_or("format zero")?;
        for (other, indicator) in indicators {
            assert_eq!(report.has(indicator), bit == other);
        }
        assert_eq!(report.traffic(), Traffic::NonQos);
        assert!(!status.host_report()); // PID zero: not an original owner.
    }
    for format in 0..=3 {
        let mut raw = AGGREGATE;
        raw[0] = (format << 23) | (1 << 15);
        let status = Status::decode(raw);
        assert_eq!(status.telemetry().is_some(), format <= 1);
        assert_eq!(status.host_report(), format <= 1);
    }
    Ok(())
}

fn pool() -> Result<Pool<[Slot<u32>; 1]>, String> {
    check(Pool::new(STATION, [Slot::vacant()]))
}

fn complete(raw: [u32; 12], report_first: bool) -> Result<Completion<u32>, String> {
    let mut pool = pool()?;
    let ticket = check(
        pool.reserve(
            wireless_mt7925::mac_txs::ReportFormat::decode(((raw[0] >> 23) & 3) as u8)
                .ok_or("unsupported fixture format")?,
        ),
    )?;
    let mut raw = raw;
    raw[0] |= 1 << 15;
    raw[2] = (raw[2] & 0xf000_ffff) | 0x0012_0000;
    raw[3] = (raw[3] & 0x00ff_ffff) | (u32::from(ticket.pid()) << 24);
    let status = Status::decode(raw);
    assert_eq!(pool.report(EPOCH, status, 1), Observation::Unknown);
    check(pool.publish(ticket))?;
    assert_eq!(pool.report(OTHER_EPOCH, status, 2), Observation::Unknown);
    if report_first {
        assert_eq!(pool.report(EPOCH, status, 3), Observation::Stored);
        assert_eq!(pool.report(EPOCH, status, 4), Observation::Duplicate);
        check(pool.retire(ticket, 123, 5))?.ok_or_else(|| "missing completion".into())
    } else {
        assert_eq!(check(pool.retire(ticket, 123, 3))?, None);
        let Observation::Complete(completion) = pool.report(EPOCH, status, 4) else {
            return Err("missing completion".into());
        };
        Ok(completion)
    }
}

#[test]
fn matched_packet_and_aggregate_counts_do_not_invent_denominators() -> Result<(), String> {
    for report_first in [true, false] {
        let mut raw = PACKET;
        raw[0] = 0x0400_0203; // HE SU MCS 3, TID 1, no error.
        raw[3] = 0;
        let completion = complete(raw, report_first)?;
        assert_eq!(*completion.owner(), 123);
        let matched = completion
            .receipt()
            .telemetry()
            .ok_or("missing matched packet")?;
        assert_eq!(matched.ticket(), completion.receipt().ticket());
        assert_eq!(matched.ticket().station(), STATION);
        assert_eq!(matched.packet_ack(AckPolicy::Required), Some(true));
        assert_eq!(matched.packet_ack(AckPolicy::Unqualified), None);
        assert_eq!(
            matched.packet_counts(AckPolicy::Required, 1472),
            Counts {
                packet_ack: Some(Fraction {
                    count: 1,
                    total: NonZeroU64::MIN
                }),
                delivered_bytes: Some(1472),
                ..Counts::default()
            }
        );
        assert_eq!(
            matched.packet_counts(AckPolicy::Unqualified, 1472),
            Counts::default()
        );

        for bit in [16, 17, 18, 19, 20, 22] {
            raw[0] = 0x0400_0203 | (1 << bit);
            let completion = complete(raw, report_first)?;
            let matched = completion
                .receipt()
                .telemetry()
                .ok_or("missing error report")?;
            let expected = if bit <= 18 { Some(false) } else { None };
            assert_eq!(matched.packet_ack(AckPolicy::Required), expected);
            assert_eq!(
                matched.packet_counts(AckPolicy::Required, 1472),
                Counts {
                    packet_ack: expected.map(|ack| Fraction {
                        count: u64::from(ack),
                        total: NonZeroU64::MIN,
                    }),
                    delivered_bytes: expected.map(|_| 0),
                    ..Counts::default()
                }
            );
        }
        let completion = complete(AGGREGATE, report_first)?;
        let matched = completion
            .receipt()
            .telemetry()
            .ok_or("missing aggregate report")?;
        assert_eq!(matched.packet_ack(AckPolicy::Required), None);
        assert_eq!(
            matched.packet_counts(AckPolicy::Required, u64::MAX),
            Counts::default()
        );
    }
    Ok(())
}

#[test]
fn late_stale_and_fenced_reports_never_create_measurement_receipts() -> Result<(), String> {
    let mut pool = pool()?;
    let ticket = check(pool.reserve(wireless_mt7925::mac_txs::ReportFormat::Packet))?;
    let mut raw = PACKET;
    raw[2] = 0x0012_0000;
    raw[3] = u32::from(ticket.pid()) << 24;
    let status = Status::decode(raw);
    check(pool.publish(ticket))?;
    let mut wrong = raw;
    wrong[2] = 0x0011_0000;
    assert_eq!(
        pool.report(EPOCH, Status::decode(wrong), 1),
        Observation::Unknown
    );
    for format in [2, 3] {
        wrong = raw;
        wrong[0] = (raw[0] & !(3 << 23)) | (format << 23);
        assert_eq!(
            pool.report(EPOCH, Status::decode(wrong), 1),
            Observation::Unknown
        );
    }
    assert_eq!(check(pool.retire(ticket, 7, 10))?, None);
    assert_eq!(pool.expire_one(259), None);
    let timeout = pool.expire_one(260).ok_or("timeout")?;
    assert_eq!(*timeout.owner(), 7);
    assert_eq!(timeout.receipt().telemetry(), None);
    assert_eq!(pool.report(EPOCH, status, 261), Observation::Late);
    assert_eq!(pool.report(EPOCH, status, 262), Observation::Unknown);
    let next = check(pool.reserve(wireless_mt7925::mac_txs::ReportFormat::Packet))?;
    assert_ne!(ticket, next);
    assert_eq!(ticket.pid(), next.pid());
    check(pool.publish(next))?;
    assert_eq!(check(pool.retire(next, 9, 263))?, None);
    pool.close();
    let canceled = check(pool.drain_one_after_fence())?.ok_or("canceled")?;
    assert_eq!(*canceled.owner(), 9);
    assert_eq!(canceled.receipt().telemetry(), None);
    check(pool.finish_after_fence())?;
    // A canceled receipt cannot acquire a report even after the same
    // wire PID has been released and reused.
    assert_eq!(canceled.receipt().ticket(), next);
    assert_eq!(canceled.receipt().telemetry(), None);
    Ok(())
}

fn rate_record(mode: u32, index: u32, streams: u32, width: u32, stbc: bool) -> [u32; 12] {
    let mut raw = [0; 12];
    raw[0] = (mode << 6) | index | ((streams - 1) << 10) | (width << 29);
    raw[3] = u32::from(stbc) << 7;
    raw
}

#[test]
fn normalized_rates_do_not_borrow_gi_ru_or_mu_geometry() -> Result<(), String> {
    for (wire, phy, format, mode) in [
        (2, Phy::Ht, Format::HtMixed, Some(Mode::Su)),
        (3, Phy::Ht, Format::HtGreenfield, Some(Mode::Su)),
        (4, Phy::Vht, Format::Vht, None),
        (8, Phy::He, Format::HeSu, Some(Mode::Su)),
        (9, Phy::He, Format::HeExtended, Some(Mode::Su)),
        (10, Phy::He, Format::HeTrigger, Some(Mode::Trigger)),
        (11, Phy::He, Format::HeMu, None),
        (13, Phy::Eht, Format::EhtMu, Some(Mode::Su)),
        (14, Phy::Eht, Format::EhtTrigger, Some(Mode::Trigger)),
        (15, Phy::Eht, Format::EhtMu, None),
    ] {
        let index = if phy == Phy::Ht { 15 } else { 7 };
        let completion = complete(rate_record(wire, index, 2, 1, false), false)?;
        let rate = check(
            completion
                .receipt()
                .telemetry()
                .ok_or("report")?
                .quality_rate(Band::Ghz5),
        )?;
        assert_eq!(
            (rate.phy, rate.format, rate.index, rate.mode),
            (phy, Some(format), Index::Mcs(7), mode)
        );
        assert_eq!(rate.nss, NonZeroU32::new(2));
        assert_eq!(rate.width_mhz, NonZeroU32::new(40));
        assert_eq!(
            (rate.gi_ns, rate.allocation, rate.ldpc, rate.beamformed),
            (None, None, None, None)
        );
        assert_eq!(rate.dcm, (phy == Phy::He).then_some(false));
        assert_eq!(rate.stbc, Some(false));
        assert!(rate.valid());
    }
    let completion = complete(rate_record(8, 0x13, 4, 2, true), true)?;
    let rate = check(
        completion
            .receipt()
            .telemetry()
            .ok_or("report")?
            .quality_rate(Band::Ghz6),
    )?;
    assert_eq!(
        (rate.index, rate.nss, rate.stbc, rate.dcm),
        (Index::Mcs(3), NonZeroU32::new(2), Some(true), Some(true))
    );
    for raw in [
        rate_record(5, 0, 1, 0, false),   // reserved PHY
        rate_record(8, 12, 1, 0, false),  // reserved HE MCS
        rate_record(4, 10, 1, 0, false),  // reserved VHT MCS
        rate_record(2, 15, 1, 0, false),  // inconsistent HT index/NSS
        rate_record(13, 13, 1, 7, false), // reserved bandwidth
    ] {
        let completion = complete(raw, true)?;
        let matched = completion.receipt().telemetry().ok_or("report")?;
        assert_eq!(matched.quality_rate(Band::Ghz5), Err(Error::Rate));
        assert_eq!(matched.packet_ack(AckPolicy::Required), Some(true));
    }
    Ok(())
}

#[test]
fn legacy_hardware_codes_are_exact_not_defaulted() -> Result<(), String> {
    for (wire, phy, known) in [
        (
            0,
            Phy::Dsss,
            &[
                (0, 10),
                (1, 20),
                (2, 55),
                (3, 110),
                (4, 10),
                (5, 20),
                (6, 55),
                (7, 110),
            ][..],
        ),
        (
            1,
            Phy::Ofdm,
            &[
                (11, 60),
                (15, 90),
                (10, 120),
                (14, 180),
                (9, 240),
                (13, 360),
                (8, 480),
                (12, 540),
            ][..],
        ),
    ] {
        for code in 0..64 {
            let completion = complete(rate_record(wire, code, 1, 0, false), false)?;
            let matched = completion.receipt().telemetry().ok_or("report")?;
            let expected = known
                .iter()
                .find(|(raw, _)| *raw == code)
                .map(|(_, kbps)| *kbps);
            let result = matched.quality_rate(Band::Ghz2);
            if let Some(bitrate) = expected {
                let rate = check(result)?;
                assert_eq!(rate.phy, phy);
                assert_eq!(
                    rate.index,
                    Index::Legacy(NonZeroU32::new(bitrate).ok_or("rate")?)
                );
                assert_eq!(
                    rate.format,
                    if phy == Phy::Ofdm {
                        None
                    } else if code & 4 == 0 {
                        Some(Format::LegacyLong)
                    } else {
                        Some(Format::LegacyShort)
                    }
                );
                assert_eq!(rate.gi_ns, None);
            } else {
                assert_eq!(result, Err(Error::Rate));
            }
            assert_eq!(matched.quality_rate(Band::Ghz6), Err(Error::Rate));
            if phy == Phy::Dsss {
                assert_eq!(matched.quality_rate(Band::Ghz5), Err(Error::Rate));
            }
        }
    }
    Ok(())
}

// Real MT7925 lab trace prefixes, November 22, 2026. The capture records
// words 0..4 only, so never synthesize an MPDU body or PID completion.
// Exact trace paths, SHA256 and original row numbers are in the qualification
// note. Expectations are literal wire observations, not an mt76 replay.
use wireless_mt7925::mac_rx::{Mode as M, Width as W};

type CapturedPrefix = ([u32; 5], M, u8, u8, W, u8, u16, u16, bool);

const CAPTURED_PREFIXES: [CapturedPrefix; 12] = [
    (
        [
            0x0000_804b,
            0x068b_0419,
            0x0001_000d,
            0x0300_004f,
            0x0008_b7a5,
        ],
        M::Ofdm,
        11,
        1,
        W::Mhz20,
        0,
        0x068,
        13,
        false,
    ),
    (
        [
            0x4000_87cb,
            0x0029_5f1c,
            0x0001_0016,
            0x0300_0009,
            0xbf67_b50b,
        ],
        M::EhtMu,
        11,
        2,
        W::Mhz80,
        0,
        0x002,
        22,
        false,
    ),
    (
        [
            0x0000_87c9,
            0x0489_121a,
            0x1001_001b,
            0x0300_0009,
            0xc017_dbb1,
        ],
        M::EhtMu,
        9,
        2,
        W::Mhz20,
        1,
        0x048,
        27,
        false,
    ),
    (
        [
            0x4000_8787,
            0x2bb9_0e1c,
            0x0001_0013,
            0x0300_0008,
            0xc201_31f8,
        ],
        M::EhtTrigger,
        7,
        2,
        W::Mhz80,
        0,
        0x2bb,
        19,
        false,
    ),
    (
        [
            0x0000_8000,
            0x0c40_0316,
            0x0001_008f,
            0x0300_004f,
            0x0003_3709,
        ],
        M::Cck,
        0,
        1,
        W::Mhz20,
        0,
        0x0c4,
        143,
        false,
    ),
    (
        [
            0x1c01_8000,
            0x0000_1316,
            0x1001_08c0,
            0x0300_004f,
            0x07ea_c148,
        ],
        M::Cck,
        0,
        1,
        W::Mhz20,
        1,
        0,
        2240,
        true,
    ),
    (
        [
            0x0000_804b,
            0x054b_0219,
            0x0001_0009,
            0x0300_004f,
            0x0008_d07d,
        ],
        M::Ofdm,
        11,
        1,
        W::Mhz20,
        0,
        0x054,
        9,
        false,
    ),
    (
        [
            0x4000_87cd,
            0x0029_391b,
            0x0001_0007,
            0x0300_0008,
            0x0019_cc22,
        ],
        M::EhtMu,
        13,
        2,
        W::Mhz80,
        0,
        0x002,
        7,
        false,
    ),
    (
        [
            0x0000_804b,
            0x0e8b_0419,
            0x0001_000e,
            0x0300_004f,
            0x0008_c9bf,
        ],
        M::Ofdm,
        11,
        1,
        W::Mhz20,
        0,
        0x0e8,
        14,
        false,
    ),
    (
        [
            0x4000_87cc,
            0x0029_3e1b,
            0x0001_0007,
            0x0300_0008,
            0x1e21_4a87,
        ],
        M::EhtMu,
        12,
        2,
        W::Mhz80,
        0,
        0x002,
        7,
        false,
    ),
    (
        [
            0x0000_87cb,
            0x04d9_441a,
            0x1001_0008,
            0x0300_0008,
            0x1ed2_a9aa,
        ],
        M::EhtMu,
        11,
        2,
        W::Mhz20,
        1,
        0x04d,
        8,
        false,
    ),
    (
        [
            0x4000_8787,
            0x3019_751c,
            0x0001_005d,
            0x0300_000a,
            0x20d3_5664,
        ],
        M::EhtTrigger,
        7,
        2,
        W::Mhz80,
        0,
        0x301,
        93,
        false,
    ),
];

#[test]
fn captured_prefixes_preserve_rate_identity_and_error_evidence() -> Result<(), String> {
    for (raw, mode, index, streams, width, band, seq, delay, ack_error) in CAPTURED_PREFIXES {
        let prefix = Prefix::decode(raw);
        assert_eq!(prefix.raw(), raw);
        assert_eq!(
            (prefix.wlan(), prefix.pid(), prefix.format(), prefix.band()),
            (1, 3, 0, band)
        );
        let rate = check(prefix.rate())?;
        assert_eq!(
            (rate.mode, rate.index, rate.streams, rate.width),
            (mode, index, streams, width)
        );
        assert!(prefix.has(Indicator::Host));
        assert_eq!(prefix.has(Indicator::AckTimeout), ack_error);
        let common = prefix.common();
        assert_eq!(common.sequence, Sequence::new(seq));
        assert_eq!(common.delay_code, delay);
        assert_eq!(common.timestamp_code, raw[4]);
    }
    Ok(())
}

#[test]
fn packet_ack_never_promotes_aggregate_or_ambiguous_status() -> Result<(), String> {
    let errors = [16, 17, 18, 19, 20, 22];
    for format in 0..=1 {
        for mask in 0..64 {
            let mut raw = PACKET;
            raw[0] = format << 23;
            // Keep the independent power-save and A-MPDU indications set.
            raw[0] |= (1 << 21) | (1 << 25);
            for (index, bit) in errors.into_iter().enumerate() {
                if mask & (1 << index) != 0 {
                    raw[0] |= 1 << bit;
                }
            }
            let completion = complete(raw, mask & 1 == 0)?;
            let Outcome::Reported { status, .. } = *completion.receipt().outcome() else {
                return Err("missing original report".into());
            };
            let expected = if format != 0 {
                None
            } else if mask & 7 != 0 {
                Some(false)
            } else if mask != 0 {
                None
            } else {
                Some(true)
            };
            assert_eq!(status.acknowledged(), expected);
            let matched = completion
                .receipt()
                .telemetry()
                .ok_or("missing matched report")?;
            assert_eq!(matched.packet_ack(AckPolicy::Required), expected);
            assert_eq!(matched.packet_ack(AckPolicy::Unqualified), None);
        }
    }
    Ok(())
}

#[test]
fn raw_identity_conflicts_cannot_retire_a_live_pid() -> Result<(), String> {
    let mut pool = pool()?;
    let ticket = check(pool.reserve(wireless_mt7925::mac_txs::ReportFormat::Packet))?;
    check(pool.publish(ticket))?;
    let mut raw = PACKET;
    raw[0] = 1 << 15;
    raw[2] = 0x0012_0000;
    raw[3] = u32::from(ticket.pid()) << 24;
    let valid = Status::decode(raw);
    for forged in [
        Status {
            wlan: valid.wlan + 1,
            ..valid
        },
        Status {
            pid: valid.pid + 1,
            ..valid
        },
        Status {
            band: valid.band + 1,
            ..valid
        },
        Status { format: 1, ..valid },
    ] {
        assert!(!forged.host_report());
        assert_eq!(forged.acknowledged(), None);
        assert_eq!(forged.telemetry(), None);
        assert_eq!(pool.report(EPOCH, forged, 1), Observation::Unknown);
    }
    assert_eq!(pool.report(EPOCH, valid, 2), Observation::Stored);
    let completion = check(pool.retire(ticket, 123, 3))?.ok_or("missing owner")?;
    assert_eq!(*completion.owner(), 123);
    assert_eq!(
        completion
            .receipt()
            .telemetry()
            .ok_or("missing telemetry")?
            .ticket(),
        ticket
    );
    Ok(())
}

#[test]
fn rcpi_reserved_and_unavailable_codes_are_not_power() {
    use wireless_mt7925::tx_status_telemetry::Rcpi;

    assert_eq!(Rcpi::decode(0), Rcpi::BelowRange);
    assert_eq!(Rcpi::decode(1), Rcpi::NominalHalfDbm(-219));
    assert_eq!(Rcpi::decode(112), Rcpi::NominalHalfDbm(-108));
    assert_eq!(Rcpi::decode(219), Rcpi::NominalHalfDbm(-1));
    assert_eq!(Rcpi::decode(220), Rcpi::AboveRange);
    for reserved in 221..=254 {
        assert_eq!(Rcpi::decode(reserved), Rcpi::Reserved(reserved));
    }
    assert_eq!(Rcpi::decode(255), Rcpi::Unavailable);
}

#[test]
fn host_join_timing_retains_first_observation_and_actual_arrival_order() -> Result<(), String> {
    for report_first in [true, false] {
        let completion = complete(PACKET, report_first)?;
        let (owner, receipt) = completion.into_parts();
        assert_eq!(owner, 123);
        let matched = receipt.telemetry().ok_or("missing original report")?;
        let expected = if report_first {
            ReportTiming {
                report_ms: 3,
                retirement_ms: 5,
                order: ArrivalOrder::StatusFirst,
            }
        } else {
            ReportTiming {
                report_ms: 4,
                retirement_ms: 3,
                order: ArrivalOrder::RetirementFirst,
            }
        };
        assert_eq!(matched.timing(), expected);
        assert_eq!(
            matched.timing().separation_ms(),
            Some(if report_first { 2 } else { 1 })
        );
        assert_eq!(matched.ticket(), receipt.ticket());
        // The raw device timestamp is unrelated to the host join timing.
        assert_eq!(matched.report().common().timestamp_code, PACKET[4]);
    }
    Ok(())
}

#[test]
fn host_clock_regression_does_not_discard_owner_or_invent_latency() -> Result<(), String> {
    for report_first in [true, false] {
        for later in [99, 100, 101] {
            let mut pool = pool()?;
            let ticket = check(pool.reserve(wireless_mt7925::mac_txs::ReportFormat::Packet))?;
            check(pool.publish(ticket))?;
            let mut raw = PACKET;
            raw[2] = u32::from(ticket.station().wlan) << 16;
            raw[3] = u32::from(ticket.pid()) << 24;
            let report = Status::decode(raw);
            let completion = if report_first {
                assert_eq!(pool.report(EPOCH, report, 100), Observation::Stored);
                // A duplicate with a later time and different contents
                // cannot replace the original accepted report.
                let mut duplicate = raw;
                duplicate[4] ^= u32::MAX;
                assert_eq!(
                    pool.report(EPOCH, Status::decode(duplicate), 999),
                    Observation::Duplicate
                );
                check(pool.retire(ticket, 17, later))?.ok_or("missing owner")?
            } else {
                assert_eq!(check(pool.retire(ticket, 17, 100))?, None);
                let Observation::Complete(completion) = pool.report(EPOCH, report, later) else {
                    return Err("missing owner".into());
                };
                completion
            };
            let (owner, receipt) = completion.into_parts();
            assert_eq!(owner, 17);
            assert_eq!(receipt.ticket(), ticket);
            let matched = receipt.telemetry().ok_or("missing report")?;
            assert_eq!(matched.report().status().raw, raw);
            assert_eq!(matched.timing().separation_ms(), later.checked_sub(100));
            assert_eq!(pool.available(), 1);
            assert_eq!(pool.report(EPOCH, report, 1000), Observation::Unknown);
        }
    }
    Ok(())
}

#[test]
fn firmware_only_reports_cannot_consume_live_or_quarantined_host_pids() -> Result<(), String> {
    for expected in [
        wireless_mt7925::mac_txs::ReportFormat::Packet,
        wireless_mt7925::mac_txs::ReportFormat::Aggregate,
    ] {
        let format = expected as u32;
        for retirement_first in [false, true] {
            let mut pool = pool()?;
            let ticket = check(pool.reserve(expected))?;
            check(pool.publish(ticket))?;
            let mut raw = PACKET;
            raw[0] = format << 23;
            raw[2] = 0x0012_0000;
            raw[3] = u32::from(ticket.pid()) << 24;
            if retirement_first {
                assert_eq!(check(pool.retire(ticket, 17, 1))?, None);
            }
            for route in [0, 1 << 14] {
                raw[0] = (format << 23) | route;
                let report = Status::decode(raw);
                assert!(report.telemetry().is_some());
                assert!(!report.host_report());
                assert_eq!(report.acknowledged(), None);
                assert_eq!(pool.report(EPOCH, report, 2), Observation::Unknown);
            }
            raw[0] |= 1 << 15;
            let report = Status::decode(raw);
            assert!(report.host_report());
            let completion = if retirement_first {
                let Observation::Complete(completion) = pool.report(EPOCH, report, 3) else {
                    return Err("missing original owner".into());
                };
                completion
            } else {
                assert_eq!(pool.report(EPOCH, report, 3), Observation::Stored);
                check(pool.retire(ticket, 17, 4))?.ok_or("missing original owner")?
            };
            assert_eq!(completion.receipt().ticket(), ticket);
            assert_eq!(*completion.owner(), 17);

            let ticket = check(pool.reserve(expected))?;
            check(pool.publish(ticket))?;
            assert_eq!(check(pool.retire(ticket, 18, 10))?, None);
            assert!(pool.expire_one(260).is_some());
            raw[3] = u32::from(ticket.pid()) << 24;
            raw[0] &= !(1 << 15);
            assert_eq!(
                pool.report(EPOCH, Status::decode(raw), 261),
                Observation::Unknown
            );
            assert!(pool.reserve(expected).is_err());
            raw[0] |= 1 << 15;
            assert_eq!(
                pool.report(EPOCH, Status::decode(raw), 262),
                Observation::Late
            );
            assert!(pool.reserve(expected).is_ok());
        }
    }
    Ok(())
}
