// SPDX-License-Identifier: GPL-2.0-only
use super::*;

const VALID: &str = "TRIAL example
TRACE_BOOT test-boot
TRACE_CLOCK local [mono] mono_raw
TRACE_STATS
/sys/kernel/tracing/instances/test/per_cpu/cpu0/stats
entries: 3
overrun: 0
commit overrun: 0
dropped events: 0
read events: 0
/sys/kernel/tracing/instances/test/per_cpu/cpu1/stats
entries: 6
overrun: 0
commit overrun: 0
dropped events: 0
read events: 0
TRACE_DATA
# entries-in-buffer/entries-written: 9/9   #P:2
napi/phy0-0-1 [000] b.... 1.000010: mt7925_lab_mcu_rx: eid=41 seq=0 option=6 ext_eid=0 length=56
napi/phy0-0-1 [000] b.... 1.000020: mt7925_lab_absence: bss=0 tag=0 len=8 absent=0 quota=0
worker-1 [001] ..... 1.000029: drv_hw_scan: phy0 vif:wlp2s0(2)
worker-1 [001] ..... 1.000030: mt7925_lab_scan_req: seq=129 bss=0
napi/phy0-0-1 [000] b.... 1.000040: mt7925_lab_mcu_rx: eid=14 seq=0 option=6 ext_eid=0 length=372
worker-2 [001] ..... 1.000050: mt7925_lab_scan_tlv: tag=0 length=12 scanning=1
worker-2 [001] ..... 1.000060: api_scan_completed: phy0 aborted:0
worker-2 [001] ..... 1.000061: mt7925_lab_scan_tlv: tag=1 length=8 scanning=0
worker-2 [001] ..... 1.000062: mt7925_lab_scan_tlv: tag=2 length=304 scanning=0
TRACE_END
TRACE_CLEANUP rc=0
";

#[test]
fn original_contexts_and_cross_worker_scan_correlation() -> Result<(), String> {
    let report = replay(VALID.as_bytes())?;
    assert_eq!((report.trials, report.trace_entries), (1, 9));
    assert_eq!(
        (report.present, report.paired, report.unfinished_scans),
        (1, 1, 0)
    );
    assert_eq!((report.max_cnm_pair_us, report.max_scan_tlv_us), (10, 10));
    Ok(())
}

#[test]
fn temporal_proximity_cannot_substitute_original_execution_context() {
    for invalid in [
        VALID.replace(
            "napi/phy0-0-1 [000] b.... 1.000020",
            "napi/phy0-1-2 [000] b.... 1.000020",
        ),
        VALID.replace(
            "worker-2 [001] ..... 1.000060",
            "worker-3 [001] ..... 1.000060",
        ),
        VALID.replace("scanning=1", "scanning=0"),
        VALID.replace("tag=0 length=12", "tag=0 length=8"),
        VALID.replace("tag=0 length=12", "tag=1 length=12"),
    ] {
        assert!(replay(invalid.as_bytes()).is_err());
    }
}

#[test]
fn full_capture_integrity_is_independent_of_selected_event_pairs() {
    for invalid in [
        VALID.replace("[mono]", "[local]"),
        VALID.replace("overrun: 0", "overrun: 1"),
        VALID.replace("read events: 0", "read events: 1"),
        VALID.replace("dropped events: 0\n", ""),
        VALID.replace("9/9", "9/10"),
        VALID.replace("1.000040: mt7925_lab_mcu_rx", "1.000005: mt7925_lab_mcu_rx"),
        VALID.replace("worker-1 [001]", "worker-1 [000]"),
        VALID.replace("TRACE_CLEANUP rc=0", "TRACE_CLEANUP rc=1"),
        VALID.replace("TRACE_END\n", ""),
        format!("{VALID}unframed data"),
    ] {
        assert!(replay(invalid.as_bytes()).is_err());
    }
}

#[test]
fn unfinished_scan_is_not_a_completed_correlation() -> Result<(), String> {
    let input = VALID
        .replace("entries: 3", "entries: 2")
        .replace("entries: 6", "entries: 3")
        .replace("9/9", "5/5")
        .replace(
            "worker-2 [001] ..... 1.000050: mt7925_lab_scan_tlv: tag=0 length=12 scanning=1\n",
            "",
        )
        .replace(
            "worker-2 [001] ..... 1.000060: api_scan_completed: phy0 aborted:0\n",
            "",
        )
        .replace("worker-2 [001] ..... 1.000061: mt7925_lab_scan_tlv: tag=1 length=8 scanning=0\n", "")
        .replace("worker-2 [001] ..... 1.000062: mt7925_lab_scan_tlv: tag=2 length=304 scanning=0\n", "")
        .replace(
            "napi/phy0-0-1 [000] b.... 1.000040: mt7925_lab_mcu_rx: eid=14 seq=0 option=6 ext_eid=0 length=372",
            "worker-1 [001] ..... 1.000040: tracing_mark_write: final",
        );
    let report = replay(input.as_bytes())?;
    assert_eq!(
        (report.paired, report.aborted, report.unfinished_scans),
        (0, 0, 1)
    );
    Ok(())
}

#[test]
fn callback_alone_cannot_complete_a_scan_with_missing_or_foreign_suffix() {
    for invalid in [
        VALID.replace("eid=14 seq=0 option=6", "eid=14 seq=0 option=2"),
        VALID.replace("eid=14 seq=0", "eid=14 seq=1"),
        VALID.replace("length=372", "length=364"),
        VALID.replace("tag=2 length=304", "tag=2 length=296"),
        VALID.replace("tag=2 length=304", "tag=3 length=304"),
        VALID.replace("tag=1 length=8 scanning=0", "tag=1 length=8 scanning=1"),
        VALID.replace(
            "worker-2 [001] ..... 1.000062",
            "worker-3 [001] ..... 1.000062",
        ),
        VALID.replace(
            "mt7925_lab_scan_tlv: tag=2 length=304 scanning=0",
            "tracing_mark_write: not a TLV",
        ),
    ] {
        assert!(replay(invalid.as_bytes()).is_err());
    }
}

#[test]
fn reconstructed_cnm_requires_original_unsolicited_header() {
    for invalid in [
        VALID.replace("eid=41 seq=0 option=6", "eid=41 seq=0 option=4"),
        VALID.replace("eid=41 seq=0", "eid=41 seq=1"),
        VALID.replace("ext_eid=0 length=56", "ext_eid=1 length=56"),
    ] {
        assert!(replay(invalid.as_bytes()).is_err());
    }
}

#[test]
fn next_request_may_start_while_previous_worker_finishes_suffix() -> Result<(), String> {
    let input = VALID
        .replace("entries: 3", "entries: 5")
        .replace("9/9", "11/11")
        .replace(
            "worker-2 [001] ..... 1.000061: mt7925_lab_scan_tlv:",
            "user-7 [000] ..... 1.000060: drv_hw_scan: phy0 vif:wlp2s0(2)\nuser-7 [000] ..... 1.000061: mt7925_lab_scan_req: seq=130 bss=0\nworker-2 [001] ..... 1.000061: mt7925_lab_scan_tlv:",
        );
    let report = replay(input.as_bytes())?;
    assert_eq!((report.paired, report.unfinished_scans), (1, 1));
    Ok(())
}

#[test]
fn conflicting_duplicate_logged_fields_are_rejected() {
    for invalid in [
        VALID.replace("eid=41 seq=0", "eid=41 seq=0 seq=1"),
        VALID.replace("tag=2 length=304", "tag=2 length=304 length=296"),
        VALID.replace("aborted:0", "aborted:0 aborted:1"),
    ] {
        assert!(replay(invalid.as_bytes()).is_err());
    }
}

#[test]
fn candidate_provenance_must_be_complete_and_match_trace_boot() -> Result<(), String> {
    let input = VALID.replace("TRACE_BOOT test-boot", concat!(
        "candidate mt76 sha256=05af6d762cf36e5109d9cff363ce764ae96b0703737d14022991ac64a0efbf60\n",
        "mt76 srcversion=24FD3CB8BD6EC4F8FF9B294 build_id=5ce11fcdfddf16225e46e501f563d010951a8c03\n",
        "QUOTA_CANDIDATE_PASS boot=test-boot\nTRACE_BOOT test-boot"
    ));
    assert_eq!(replay(input.as_bytes())?.paired, 1);
    for invalid in [
        input.replace("boot=test-boot", "boot=other"),
        input.replace("candidate mt76", "candidate other"),
        input.replace("sha256=05", "sha256=zz"),
        input.replace("QUOTA_CANDIDATE_PASS boot=test-boot\n", ""),
    ] {
        assert!(replay(invalid.as_bytes()).is_err());
    }
    Ok(())
}

#[test]
fn raw_quota_and_unknown_flag_are_not_filtered_or_interpreted() -> Result<(), String> {
    for (flag, quota, expected) in [(0, 255, (1, 0, 0)), (1, 7, (0, 1, 0)), (99, 2, (0, 0, 1))] {
        let input = VALID.replace(
            "bss=0 tag=0 len=8 absent=0 quota=0",
            &format!("bss=0 tag=0 len=8 absent={flag} quota={quota}"),
        );
        let report = replay(input.as_bytes())?;
        assert_eq!((report.present, report.absent, report.unknown), expected);
        assert_eq!(report.signatures.get(&(0, flag, quota)), Some(&1));
        assert_eq!((report.narrow, report.long, report.other), (0, 0, 0));
    }
    Ok(())
}

#[test]
fn independent_receive_contexts_may_complete_in_reverse_order() -> Result<(), String> {
    let input = VALID
        .replace("entries: 6", "entries: 8")
        .replace("9/9", "11/11")
        .replace(
            "napi/phy0-0-1 [000] b.... 1.000020: mt7925_lab_absence:",
            concat!(
                "napi/phy0-1-2 [001] b.... 1.000012: mt7925_lab_mcu_rx: eid=41 seq=0 option=6 ext_eid=0 length=56\n",
                "napi/phy0-1-2 [001] b.... 1.000014: mt7925_lab_absence: bss=1 tag=0 len=8 absent=1 quota=2\n",
                "napi/phy0-0-1 [000] b.... 1.000020: mt7925_lab_absence:",
            )
        );
    let report = replay(input.as_bytes())?;
    assert_eq!((report.present, report.absent), (1, 1));
    assert_eq!(report.signatures.get(&(1, 1, 2)), Some(&1));
    // Keep the entire envelope and both CPU row counts consistent;
    // only the two overlapping receipts now have the same task/CPU.
    let ambiguous = input
        .replace("entries: 3", "entries: 5")
        .replace("entries: 8", "entries: 6")
        .replace("napi/phy0-1-2 [001]", "napi/phy0-0-1 [000]");
    match replay(ambiguous.as_bytes()) {
        Err(error) => assert!(error.contains("unmatched or unexpected CNM header")),
        Ok(_) => return Err("accepted ambiguous same-context receipts".into()),
    }
    Ok(())
}

#[test]
fn motif_uses_original_receive_order_and_never_joins_later_scan() -> Result<(), String> {
    let event = |bss, flag, quota, receipt_us, handler_us| Observation {
        report: Report {
            bss,
            flag,
            quota,
            prefix: [0; 3],
            reserved: [0; 2],
        },
        receipt_us,
        handler_us,
    };
    let mut trial = Trial {
        // First two handlers complete out of raw receive order.
        observations: vec![
            event(1, 0, 0, 110, 115),
            event(0, 1, 2, 100, 120),
            event(1, 1, 2, 600_100, 600_110),
            event(0, 0, 0, 610_100, 610_110),
        ],
        scans: vec![ScanPair {
            mcu: 50,
            tlv: 103,
            api: 105,
        }],
        ..Trial::default()
    };
    let mut report = Counts::default();
    report.trial(&trial, 4)?;
    assert_eq!((report.narrow, report.narrow_unmatched), (1, 1));
    assert!(report.narrow_raw_delay.is_empty());
    trial.scans.insert(
        0,
        ScanPair {
            mcu: 20,
            tlv: 30,
            api: 40,
        },
    );
    let mut report = Counts::default();
    report.trial(&trial, 4)?;
    assert_eq!((report.narrow, report.narrow_unmatched), (1, 0));
    assert_eq!(report.narrow_raw_delay, [80]);
    // A tied raw receipt cannot be placed into a unique motif order.
    trial.observations[0].receipt_us = 100;
    let mut report = Counts::default();
    report.trial(&trial, 4)?;
    assert_eq!((report.narrow, report.present, report.absent), (0, 2, 2));
    Ok(())
}

#[test]
fn trace_phy_labels_corroborate_original_scan_and_raw_receipts() -> Result<(), String> {
    let input = VALID.replace("phy0", "phy17");
    let report = replay(input.as_bytes())?;
    assert_eq!(report.trace_phys.get("phy17"), Some(&1));
    for invalid in [
        input.replace("api_scan_completed: phy17", "api_scan_completed: phy3"),
        input.replace("drv_hw_scan: phy17", "drv_hw_scan: phy3"),
        input.replace(
            "napi/phy17-0-1 [000] b.... 1.000040",
            "napi/phy3-0-1 [000] b.... 1.000040",
        ),
        input.replace("napi/phy17-0-1", "ksoftirqd-1"),
        input.replace(
            "drv_hw_scan: phy17 vif:wlp2s0(2)",
            "tracing_mark_write: not driver entry",
        ),
        input.replace(
            "worker-1 [001] ..... 1.000030",
            "worker-8 [001] ..... 1.000030",
        ),
    ] {
        assert!(replay(invalid.as_bytes()).is_err());
    }
    Ok(())
}

#[test]
fn sleepable_scan_request_can_migrate_but_cannot_join_equal_cross_cpu_time() -> Result<(), String> {
    let input = VALID
        .replace("entries: 3", "entries: 4")
        .replace("entries: 6", "entries: 5")
        .replace(
            "worker-1 [001] ..... 1.000029",
            "worker-1 [000] ..... 1.000029",
        );
    let report = replay(input.as_bytes())?;
    assert_eq!(
        (
            report.paired,
            report.scan_request_migrations,
            report.max_driver_request_us
        ),
        (1, 1, 1)
    );
    let ambiguous = input.replace("1.000029: drv_hw_scan", "1.000030: drv_hw_scan");
    assert!(replay(ambiguous.as_bytes()).is_err());
    Ok(())
}
