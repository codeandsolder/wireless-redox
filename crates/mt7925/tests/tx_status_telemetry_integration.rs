// SPDX-License-Identifier: GPL-2.0-only
//! Complete, pre-ownership physical TXS records from the stock MT7925.

use wireless_mt7925::{
    mac_rx::{Mode, Width},
    mac_txs::Status,
    tx_status_telemetry::{Body, Indicator, Rcpi},
};

const CAPTURE: &str = include_str!("fixtures/wyse-txs-20261210.txt");
const ONE_ACTIVE_LINK: &str = include_str!("fixtures/wyse-txs-one-active-link-20261210.txt");

#[derive(Clone, Copy)]
struct Observation {
    host_us: u64,
    raw: [u32; 12],
    phase: Phase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Association,
    SmallPing,
    LargePing,
}

fn observations(capture: &str) -> Result<Vec<Observation>, String> {
    let mut phase = Phase::Association;
    let mut reports = Vec::new();
    for line in capture.lines() {
        if line.starts_with("# run ") {
            phase = Phase::Association;
        } else if line == "# BEGIN_SMALL_PINGS" {
            phase = Phase::SmallPing;
        } else if line == "# BEGIN_LARGE_PINGS" {
            phase = Phase::LargePing;
        } else if !line.starts_with('#') {
            let mut fields = line.split_ascii_whitespace();
            let host_us = fields
                .next()
                .ok_or("missing timestamp")?
                .parse::<u64>()
                .map_err(|error| error.to_string())?;
            let words = fields
                .map(|field| u32::from_str_radix(field, 16))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            let raw = words.try_into().map_err(|_| "not a complete TXS record")?;
            reports.push(Observation {
                host_us,
                raw,
                phase,
            });
        }
    }
    Ok(reports)
}

#[test]
fn full_physical_reports_preserve_packet_fields_and_unknown_chains() -> Result<(), String> {
    let observations = observations(CAPTURE)?;
    assert_eq!(observations.len(), 54);
    let mut bands = [0; 2];
    let mut small_counts = [0; 4];
    let mut large_counts = [0; 4];
    for observation in &observations {
        let status = Status::decode(observation.raw);
        assert_eq!((status.wlan, status.pid, status.format), (1, 3, 0));
        assert!(status.host_report());
        let band = bands.get_mut(usize::from(status.band)).ok_or("band")?;
        *band += 1;
        let report = status.telemetry().ok_or("unsupported physical format")?;
        let Body::Packet(packet) = report.body() else {
            return Err("unexpected aggregate report".into());
        };
        assert!(packet.final_mpdu);
        assert_eq!(packet.noise_codes, [255; 4]);
        let rcpi = packet.rcpi();
        assert_eq!(rcpi[2..], [Rcpi::Unavailable; 2]);
        assert!(matches!(rcpi[0], Rcpi::NominalHalfDbm(_)));
        if status.band == 1 {
            assert_eq!(rcpi[1], Rcpi::Unavailable);
        }
        let counts = match observation.phase {
            Phase::Association => {
                assert_eq!(packet.tx_count, 1);
                continue;
            }
            Phase::SmallPing => &mut small_counts,
            Phase::LargePing => &mut large_counts,
        };
        *counts
            .get_mut(usize::from(packet.tx_count))
            .ok_or("count")? += 1;
    }
    assert_eq!(bands, [52, 2]);
    assert_eq!(small_counts, [0, 15, 0, 0]);
    assert_eq!(large_counts, [0, 5, 7, 3]);

    let first = Status::decode(observations[0].raw);
    let report = first.telemetry().ok_or("first record")?;
    let Body::Packet(packet) = report.body() else {
        return Err("first body".into());
    };
    assert_eq!(
        packet.rcpi(),
        [
            Rcpi::NominalHalfDbm(-122),
            Rcpi::NominalHalfDbm(-108),
            Rcpi::Unavailable,
            Rcpi::Unavailable,
        ]
    );
    assert_eq!(packet.front_time_code, 0x00d8_2a8e);
    assert_eq!(report.common().timestamp_code, 0x000a_93c2);
    assert_eq!(report.common().delay_code, 13);
    let rate = first.rate().map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        (rate.mode, rate.index, rate.streams, rate.width),
        (Mode::Ofdm, 11, 1, Width::Mhz20)
    );
    Ok(())
}

#[test]
fn physical_timestamp_discontinuity_is_not_elapsed_packet_latency() -> Result<(), String> {
    let observations = observations(CAPTURE)?;
    // The first authentication-to-association transition changes the
    // device timestamp by almost a full u32 while host time advances
    // less than 200 ms. The raw counters must remain separate domains.
    let before = Status::decode(observations[2].raw);
    let after = Status::decode(observations[3].raw);
    let before = before.telemetry().ok_or("before")?.common();
    let after = after.telemetry().ok_or("after")?.common();
    assert_eq!(observations[3].host_us - observations[2].host_us, 191_602);
    assert_eq!(
        after.timestamp_code.wrapping_sub(before.timestamp_code),
        4_174_943_370
    );
    Ok(())
}

/// Compare offsets within one independently selected traffic phase, never
/// across radio or association clock changes. The offset itself wraps at
/// the front-clock period, not the report timestamp period.
fn clock_spread(offsets: &[u32]) -> Result<i64, String> {
    let (&first, _) = offsets.split_first().ok_or("no clock evidence")?;
    let relative = |value: &u32| {
        i64::from(value.wrapping_sub(first).wrapping_add(1 << 29) & 0x3fff_ffff) - (1 << 29)
    };
    let min = offsets.iter().map(relative).min().ok_or("no minimum")?;
    let max = offsets.iter().map(relative).max().ok_or("no maximum")?;
    Ok(max - min)
}

#[test]
fn independent_stock_packet_clock_relation_matches_nominal_scale() -> Result<(), String> {
    for (capture, expected_count, expected_spread) in
        [(CAPTURE, 28, 57), (ONE_ACTIVE_LINK, 29, 107)]
    {
        let mut offsets = Vec::new();
        let mut previous = None;
        for observation in observations(capture)? {
            let status = Status::decode(observation.raw);
            if observation.phase == Phase::Association || status.band != 0 {
                continue;
            }
            let report = status.telemetry().ok_or("physical report")?;
            let relation = report
                .packet_clock_relation()
                .ok_or("packet clock relation")?;
            let common = report.common();
            assert_eq!(
                relation.nominal_delay_us(),
                u32::from(common.delay_code) * 32
            );
            // Independently observed monotonic host time bounds the stable
            // report clock; the front-clock/delay relation does not prove
            // either RF endpoint or continuity across association.
            if let Some((last_host, last_device)) = previous {
                let host_delta = observation.host_us - last_host;
                let device_delta = common.timestamp_code.wrapping_sub(last_device);
                assert!((i128::from(device_delta) - i128::from(host_delta)).abs() < 10_000);
            }
            previous = Some((observation.host_us, common.timestamp_code));
            offsets.push(relation.nominal_offset_code());
        }
        assert_eq!(offsets.len(), expected_count);
        assert_eq!(clock_spread(&offsets)?, expected_spread);
    }
    Ok(())
}

#[test]
fn one_active_mld_link_preserves_raw_noise_and_rate_evidence() -> Result<(), String> {
    let observations = observations(ONE_ACTIVE_LINK)?;
    assert_eq!(observations.len(), 38);
    let mut phases = [0; 3];
    let mut modes = [0; 2];
    let mut noise = Vec::new();
    let mut txop_errors = 0;
    for observation in &observations {
        let status = Status::decode(observation.raw);
        assert_eq!(
            (status.wlan, status.pid, status.format, status.band),
            (1, 3, 0, 0)
        );
        assert!(status.host_report());
        let report = status.telemetry().ok_or("unsupported report")?;
        let Body::Packet(packet) = report.body() else {
            return Err("unexpected aggregate report".into());
        };
        assert!(packet.final_mpdu);
        assert_eq!(packet.tx_count, 1);
        let rcpi = packet.rcpi();
        assert!(matches!(rcpi[0], Rcpi::NominalHalfDbm(_)));
        assert!(matches!(rcpi[1], Rcpi::NominalHalfDbm(_)));
        assert_eq!(rcpi[2..], [Rcpi::Unavailable; 2]);
        let rate = status.rate().map_err(|error| format!("{error:?}"))?;
        assert_eq!(rate.width, Width::Mhz20);
        match rate.mode {
            Mode::Cck => {
                modes[0] += 1;
                assert_eq!((rate.index, rate.streams), (0, 1));
                assert!(observation.phase == Phase::Association);
                noise.push(u32::from_le_bytes(packet.noise_codes));
            }
            Mode::EhtMu => {
                modes[1] += 1;
                assert_eq!((rate.index, rate.streams), (11, 2));
                assert_eq!(packet.noise_codes, [255; 4]);
            }
            _ => return Err(format!("unexpected physical mode {:?}", rate.mode)),
        }
        let phase = match observation.phase {
            Phase::Association => 0,
            Phase::SmallPing => 1,
            Phase::LargePing => 2,
        };
        phases[phase] += 1;
        if phase != 0 {
            assert_eq!(rate.mode, Mode::EhtMu);
            assert!(packet.qos);
            assert_eq!(report.common().tid_code, 0);
        }
        if report.has(Indicator::TxopTimeout) {
            assert_eq!(phase, 0);
            assert_eq!(status.acknowledged(), None);
            txop_errors += 1;
        } else {
            assert_eq!(status.acknowledged(), Some(true));
        }
    }
    assert_eq!(phases, [9, 14, 15]);
    assert_eq!(modes, [5, 33]);
    assert_eq!(noise, [0, 0x6970, 0x534e, 0x584d, 0x574e]);
    assert_eq!(txop_errors, 2);
    Ok(())
}

/// Replay the original captured RXD0 and report words; the other three
/// header words are intentionally opaque test bytes, not captured data.
fn replay_dma(header: u32, length: usize, offset: usize, raw: [u32; 12]) -> Result<Status, String> {
    use wireless_mt7925::mac_txs::Reports;
    assert_eq!(offset, 16);
    let mut wire = vec![0xa5; offset];
    wire[..4].copy_from_slice(&header.to_le_bytes());
    wire.extend(raw.into_iter().flat_map(u32::to_le_bytes));
    assert_eq!(wire.len(), length);
    let mut reports = Reports::parse(wire.chunks(7)).map_err(|error| format!("{error:?}"))?;
    let status = reports.next().ok_or("missing physical report")?;
    assert_eq!(status.raw, raw);
    assert_eq!(reports.next(), None);
    Ok(status)
}

fn replay_format_one_owner(status: Status) -> Result<(), String> {
    use core::num::NonZeroU64;
    use wireless_mac80211::rate_quality::{Counts, Traffic};
    use wireless_mt7925::{
        mac_txs::ReportFormat,
        session::Epoch,
        status::{Observation, Pool, Slot, Station},
        tx_status_telemetry::AckPolicy,
    };
    // These are hosted replay owners, not a claim about a native live
    // station epoch. The actual original request is verified separately.
    let epoch = Epoch {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let station = Station {
        epoch,
        wlan: status.wlan,
        incarnation: NonZeroU64::MIN,
    };
    let mut pool =
        Pool::new(station, [Slot::vacant()]).map_err(|(error, _)| format!("{error:?}"))?;
    let ticket = pool
        .reserve(ReportFormat::FormatOne)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(ticket.pid(), status.pid);
    pool.publish(ticket).map_err(|error| format!("{error:?}"))?;
    assert_eq!(pool.report(epoch, status, 100), Observation::Stored);
    let completion = pool
        .retire(ticket, (), 101)
        .map_err(|error| format!("{:?}", error.reason))?
        .ok_or("missing joined owner")?;
    let matched = completion
        .receipt()
        .telemetry()
        .ok_or("missing matched report")?;
    assert_eq!(matched.report().status().raw, status.raw);
    assert_eq!(matched.report().traffic(), Traffic::Unknown);
    assert_eq!(matched.packet_ack(AckPolicy::Required), None);
    assert_eq!(
        matched.packet_counts(AckPolicy::Required, 1442),
        Counts::default()
    );
    Ok(())
}

#[test]
fn physical_format_selector_is_not_an_aggregate_counter_contract() -> Result<(), String> {
    const CAPTURE: &str = include_str!("fixtures/wyse-txs-format-aba-20261210.txt");
    let mut formats = [[0; 2]; 3];
    let mut joined = [0; 3];
    let mut inconsistent_counts = 0;
    let mut packet_like_counts = [0; 3];
    let mut large_format_one = 0;
    let mut last_time = [0; 3];
    let mut clock_offsets = [Vec::new(), Vec::new(), Vec::new()];
    for line in CAPTURE.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        let [
            case,
            phase,
            host,
            header,
            length,
            offset,
            request,
            payload,
            words @ ..,
        ] = fields.as_slice()
        else {
            return Err("invalid physical row".into());
        };
        let index = match *case {
            "A0" => 0,
            "B1" => 1,
            "A1" => 2,
            _ => return Err("unknown trial case".into()),
        };
        let time = host.parse::<u64>().map_err(|error| error.to_string())?;
        assert!(time >= last_time[index]);
        last_time[index] = time;
        let raw = words
            .iter()
            .map(|word| u32::from_str_radix(word, 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
            .try_into()
            .map_err(|_| "not a complete original record")?;
        let status = replay_dma(
            u32::from_str_radix(header, 16).map_err(|error| error.to_string())?,
            length
                .parse()
                .map_err(|error: core::num::ParseIntError| error.to_string())?,
            offset
                .parse()
                .map_err(|error: core::num::ParseIntError| error.to_string())?,
            raw,
        )?;
        assert!(status.host_report());
        assert_eq!((status.wlan, status.pid, status.band), (2, 3, 0));
        *formats[index]
            .get_mut(usize::from(status.format))
            .ok_or("format")? += 1;
        if *request == "-" {
            assert_eq!(*payload, "-");
        } else {
            let txd5 = u32::from_str_radix(request, 16).map_err(|error| error.to_string())?;
            assert_eq!(txd5 & 0xff, u32::from(status.pid));
            assert_ne!(txd5 & 0x400, 0);
            assert_eq!((txd5 >> 8) & 1, u32::from(status.format));
            let size = payload.parse::<u32>().map_err(|error| error.to_string())?;
            if status.format == 1 && *phase == "large" {
                assert_eq!(size, 1442);
                large_format_one += 1;
            }
            joined[index] += 1;
        }
        let report = status.telemetry().ok_or("unsupported physical format")?;
        if status.format == 1 {
            assert_eq!(index, 1);
            let (inconsistent, count) = verify_format_one_record(status)?;
            inconsistent_counts += usize::from(inconsistent);
            *packet_like_counts.get_mut(count).ok_or("count")? += 1;
        } else {
            assert!(matches!(report.body(), Body::Packet(_)));
            if matches!(*phase, "small" | "large") {
                let relation = report
                    .packet_clock_relation()
                    .ok_or("packet clock relation")?;
                clock_offsets[index].push(relation.nominal_offset_code());
            }
        }
        assert_eq!(status.raw[8..], [0xdead_beef; 4]);
    }
    verify_aba_formats(
        formats,
        joined,
        inconsistent_counts,
        packet_like_counts,
        large_format_one,
    );
    verify_aba_clock_offsets(&clock_offsets)
}

fn verify_format_one_record(status: Status) -> Result<(bool, usize), String> {
    let report = status.telemetry().ok_or("unsupported physical format")?;
    let [_, _, _, _, _, five, six, seven, ..] = status.raw;
    assert_eq!(report.body(), Body::FormatOne([five, six, seven]));
    assert_eq!(status.acknowledged(), None);
    assert_eq!(report.packet_clock_relation(), None);
    // The putative aggregate counts would have more failures than TXs;
    // this is not a measured failure or byte count.
    let inconsistent = six >> 24 > five >> 24;
    // Packet-like layout is a diagnostic observation only.
    assert_eq!(five >> 30, 3);
    assert_eq!(seven >> 16, 0xffff);
    replay_format_one_owner(status)?;
    Ok((inconsistent, ((five >> 25) & 31) as usize))
}

fn verify_aba_formats(
    formats: [[usize; 2]; 3],
    joined: [usize; 3],
    inconsistent_counts: usize,
    packet_like_counts: [usize; 3],
    large_format_one: usize,
) {
    assert_eq!(formats, [[38, 0], [3, 34], [37, 0]]);
    assert_eq!(joined, [34, 33, 33]);
    assert_eq!(inconsistent_counts, 32);
    assert_eq!(packet_like_counts, [0, 33, 1]);
    assert_eq!(large_format_one, 15);
}

fn verify_aba_clock_offsets(clock_offsets: &[Vec<u32>; 3]) -> Result<(), String> {
    assert_eq!(clock_offsets[0].len(), 29);
    assert_eq!(clock_offsets[1], [] as [u32; 0]);
    assert_eq!(clock_offsets[2].len(), 29);
    assert_eq!(clock_spread(&clock_offsets[0])?, 98);
    assert_eq!(clock_spread(&clock_offsets[2])?, 107);
    Ok(())
}
