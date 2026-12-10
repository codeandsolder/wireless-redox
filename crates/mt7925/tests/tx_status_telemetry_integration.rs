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
