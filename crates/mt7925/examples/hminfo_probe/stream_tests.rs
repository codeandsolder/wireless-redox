// SPDX-License-Identifier: GPL-2.0-only
use super::*;

const RAW: &[u8] =
    include_bytes!("../../tests/fixtures/hminfo-stock-reply-stream-20261213/stream.bin");

#[test]
fn original_tx_and_complete_ingress_stream_match_across_three_sequence_wraps() -> Result<(), String>
{
    let rows = correlate(RAW, &PROBES.repeat(6))?;
    assert_eq!(rows.len(), 48);
    let mut seen = [false; 16];
    for row in &rows {
        seen[usize::from(row.sequence.get())] = true;
        let record = row
            .probe
            .decode_response(row.reply, row.sequence)
            .map_err(|e| format!("{e:?}"))?;
        for other in PROBES {
            if other != row.probe {
                assert!(other.decode_response(row.reply, row.sequence).is_err());
            }
        }
        if matches!(row.probe, Probe::Station(_)) {
            assert_eq!(record.station_label().map_err(|e| format!("{e:?}"))?, None);
        }
    }
    assert_eq!(
        rows.windows(2)
            .filter(|pair| pair[1].sequence.get() < pair[0].sequence.get())
            .count(),
        3
    );
    assert!(!seen[0] && seen[1..].iter().all(|&value| value));
    Ok(())
}

#[test]
fn original_capture_rejects_truncation_and_duplicate_ingress() -> Result<(), String> {
    let probes = PROBES.repeat(6);
    assert!(correlate(&RAW[..RAW.len() - 1], &probes).is_err());
    let mut bytes = RAW;
    let _ = record(&mut bytes)?;
    let begin = RAW.len() - bytes.len();
    let _ = record(&mut bytes)?;
    let end = RAW.len() - bytes.len();
    let mut duplicate = RAW.to_vec();
    duplicate.extend_from_slice(&RAW[begin..end]);
    assert!(correlate(&duplicate, &probes).is_err());
    Ok(())
}

#[test]
fn original_capture_rejects_earlier_reply_wrong_parser_and_selector() -> Result<(), String> {
    let mut bytes = RAW;
    let tx = record(&mut bytes)?;
    let ingress_offset = RAW.len() - bytes.len();
    let _ = record(&mut bytes)?;
    let parser_offset = RAW.len() - bytes.len();
    let probes = PROBES.repeat(6);
    let mut early = RAW.to_vec();
    early[ingress_offset + 4..ingress_offset + 12].copy_from_slice(&(tx.ticks - 1).to_le_bytes());
    assert!(correlate(&early, &probes).is_err());
    let mut bad_parser = RAW.to_vec();
    bad_parser[parser_offset + 28 + 379] ^= 1;
    assert!(correlate(&bad_parser, &probes).is_err());
    let mut wrong = probes;
    wrong[0] = Probe::Global;
    assert!(correlate(RAW, &wrong).is_err());
    Ok(())
}

#[test]
fn record_arrival_order_is_not_original_timestamp_order() -> Result<(), String> {
    let mut bytes = RAW;
    let _ = record(&mut bytes)?;
    let first = RAW.len() - bytes.len();
    let _ = record(&mut bytes)?;
    let second = RAW.len() - bytes.len();
    let mut interleaved = RAW[first..second].to_vec();
    interleaved.extend_from_slice(&RAW[..first]);
    interleaved.extend_from_slice(&RAW[second..]);
    let rows = correlate(&interleaved, &PROBES.repeat(6))?;
    assert_eq!(rows.len(), 48);
    Ok(())
}

#[test]
fn trial_accounting_rejects_loss_and_missing_restoration() {
    use std::fmt::Write as _;
    let mut run = String::new();
    for index in 0..QUERIES {
        let _ = writeln!(run, "QUERY {index} {}", index % 8);
    }
    run.push_str(
        "TRIAL_RC=0 RESTORATION_RC=0
",
    );
    let capture = "READY
kind=0 seen=48 emitted=48 bytes=18240 invalid=0 read_errors=0 output_errors=0
kind=1 seen=48 emitted=48 bytes=18240 invalid=0 read_errors=0 output_errors=0
kind=2 seen=48 emitted=48 bytes=18432 invalid=0 read_errors=0 output_errors=0
";
    assert!(check_logs(&run, capture).is_ok());
    assert!(check_logs(&run.replace("QUERY 2 2", "QUERY 2 3"), capture).is_err());
    assert!(
        check_logs(
            &run.replace("RESTORATION_RC=0", "RESTORATION_RC=1"),
            capture
        )
        .is_err()
    );
    assert!(check_logs(&run, &capture.replace("read_errors=0", "read_errors=1")).is_err());
}
