// SPDX-License-Identifier: GPL-2.0-only
use super::*;

const BOOT1: &str = "BootIdentity { device: 42, generation: 1 }";
const BOOT2: &str = "BootIdentity { device: 73, generation: 2 }";

fn attempt(number: u16, submitted: u64, deadline: u64) -> String {
    format!(
        "CacheAttempt {{ number: {number}, submitted_ns: {submitted}, deadline_ns: {deadline} }}"
    )
}

fn status(number: u16, kind: &str, word: u32) -> String {
    format!(
        "Status {{ number: {number}, kind: {kind}, outcome: Success, execution_us: 4, timestamp: 4294967295, detail: Cache(CacheStatusDetail {{ execution: Success, word: {word} }}) }}"
    )
}

fn fields(slot: u16, unblock: bool) -> (String, String, u64) {
    if unblock {
        (
            attempt(slot + 10, 300, 500),
            status(slot + 10, "UnblockEntireCache", 2),
            320 + u64::from(slot),
        )
    } else {
        (
            attempt(slot, 100, 250),
            status(slot, "FlushCache", 1 << 18),
            120 + u64::from(slot),
        )
    }
}

fn observation(boot: &str, slot: u16, unblock: bool) -> String {
    let (a, s, observed) = fields(slot, unblock);
    format!("{STATUS}{boot} attempt=Some({a}) observed_ns={observed} status={s}")
}

fn restored(boot: &str, slot: u16, word: u32) -> String {
    let (a, s, _) = fields(slot, false);
    let (u, t, _) = fields(slot, true);
    format!(
        "CacheRestore {{ flush: CacheFlush {{ boot: {boot}, attempt: {a}, status: {s} }}, attempt: {u}, status: {t}, original: ReoCacheBlock {{ boot: {boot}, word: {word} }} }}"
    )
}

fn messages() -> Vec<String> {
    vec![
        format!("{BIND}{BOOT2} group=7 slot=1 complete=false"),
        format!("{BIND}{BOOT1} group=7 slot=0 complete=true"),
        SELECT.into(),
        PARK.into(),
        observation(BOOT1, 1, false),
        observation(BOOT2, 2, false),
        observation(BOOT1, 1, true),
        observation(BOOT2, 2, true),
        format!("{MEMBER}0 receipt={}", restored(BOOT1, 1, 3)),
        format!("{MEMBER}1 receipt={}", restored(BOOT2, 2, 0)),
        DONE.into(),
    ]
}

fn raw_capture(messages: &[String]) -> String {
    use std::fmt::Write as _;
    let mut output = String::new();
    for (i, message) in messages.iter().enumerate() {
        let priority = if message == PARK { 3 } else { 6 };
        // Include unrelated kernel log records; preserve their sequence.
        let seq = 2 * i + 100;
        let _ = writeln!(output, "6,{seq},{i},-;unrelated kernel message");
        let _ = writeln!(output, "{priority},{},{i},-;{PREFIX}{message}", seq + 1);
    }
    output
}

#[test]
fn accepts_both_original_lanes_independent_of_binding_order() -> Result<()> {
    let receipt = verify(&raw_capture(&messages()))?;
    assert_eq!(receipt.phase, Phase::Done);
    let pair = [
        receipt.members[0].ok_or("missing first")?,
        receipt.members[1].ok_or("missing second")?,
    ];
    assert_eq!(pair[0].commands[0].boot.device.get(), 42);
    assert_eq!(pair[1].commands[1].boot.generation.get(), 2);
    assert_eq!(pair[0].block, 3);
    assert_eq!(pair[1].block, 0);
    assert_eq!(pair[0].commands[0].status.word, 1 << 18);
    assert_eq!(pair[1].commands[1].status.number.get(), 12);
    Ok(())
}

#[test]
fn all_original_records_are_required_exactly_once() {
    let original = messages();
    for i in 0..original.len() {
        let mut missing = original.clone();
        missing.remove(i);
        assert!(
            verify(&raw_capture(&missing)).is_err(),
            "missing record {i}"
        );
        let mut duplicate = original.clone();
        duplicate.insert(i, original[i].clone());
        assert!(
            verify(&raw_capture(&duplicate)).is_err(),
            "duplicated record {i}"
        );
    }
}

#[test]
fn refuses_foreign_and_reordered_group_receipts() {
    for (index, old, new) in [
        (1, "group=7", "group=8"),
        (1, "slot=0", "slot=1"),
        (1, "complete=true", "complete=false"),
        (4, BOOT1, BOOT2),
        (5, "generation: 2", "generation: 3"),
        (8, "word: 3", "word: 16"),
        (8, "timestamp: 4294967295", "timestamp: 1"),
        (9, "number: 12", "number: 13"),
    ] {
        let mut trial = messages();
        trial[index] = trial[index].replace(old, new);
        assert!(
            verify(&raw_capture(&trial)).is_err(),
            "{index} {old} -> {new}"
        );
    }
    let mut reversed = messages();
    reversed[8] = format!("{MEMBER}0 receipt={}", restored(BOOT2, 2, 0));
    reversed[9] = format!("{MEMBER}1 receipt={}", restored(BOOT1, 1, 3));
    assert!(verify(&raw_capture(&reversed)).is_err());
    let mut early = messages();
    early.swap(5, 6);
    assert!(verify(&raw_capture(&early)).is_err());
}

#[test]
fn rejects_bad_hardware_status_and_attempt_correlation() {
    for (index, old, new) in [
        (4, "word: 262144", "word: 262145"),
        (4, "word: 262144", "word: 327680"),
        (6, "word: 2", "word: 3"),
        (6, "word: 2", "word: 0"),
        (4, "execution: Success", "execution: Failed"),
        (4, "outcome: Success", "outcome: Blocked"),
        (4, "number: 1, kind", "number: 2, kind"),
        (4, "observed_ns=121", "observed_ns=99"),
        (4, "observed_ns=121", "observed_ns=250"),
        (5, "deadline_ns: 250", "deadline_ns: 251"),
        (6, "submitted_ns: 300", "submitted_ns: 121"),
        (5, "observed_ns=122", "observed_ns=120"),
        (4, "execution_us: 4", "execution_us: 1024"),
    ] {
        let mut trial = messages();
        trial[index] = trial[index].replace(old, new);
        assert!(
            verify(&raw_capture(&trial)).is_err(),
            "{index} {old} -> {new}"
        );
    }
}

#[test]
fn rejects_log_gaps_wrong_module_and_terminal_fault_even_after_success() {
    let input = raw_capture(&messages());
    assert!(verify(&input.replace("6,104,", "6,999,")).is_err());
    assert!(verify(&input.replace(PREFIX, "wireless_ath12k_coldboot_native: ")).is_err());
    assert!(verify(&input.replace("6,109,4,-;", "6,109,4,c;")).is_err());
    assert!(verify(&input.replace("6,109,4,-;", "3,109,4,-;")).is_err());
    assert!(verify(&input.replace("6,109,4,-;", "4,109,4,-;")).is_err());
    assert!(verify(&input.replace("6,109,4,-;", "14,109,4,-;")).is_err());
    assert!(verify(&format!(" orphan\n{input}")).is_err());
    let mut premature = messages();
    premature.swap(7, 8);
    assert!(verify(&raw_capture(&premature)).is_err());
    let mut late = messages();
    late.push("Wave7 HTC fault: foreign terminal state".into());
    assert!(verify(&raw_capture(&late)).is_err());
    let mut incomplete = messages();
    let truncated = incomplete[8].len() / 2;
    incomplete[8].truncate(truncated);
    assert!(verify(&raw_capture(&incomplete)).is_err());
}

#[test]
fn retained_failure_evidence_invalidates_even_a_complete_success_receipt() {
    for failure in [
        "Wave7 retained paired REO result: member=0 result=Some(Failed { flush: None, reason: Deadline })",
        "Wave7 retained paired REO result: member=1 result=Some(Invalidated { reason: Foreign })",
        "Wave7 pre-OFF TQM control mismatch: member=1 actual=0x9 expected=0x1",
        "Wave7 pre-OFF peer endpoint: member=0 family=Rxdma ring=0 sample=Some(0)",
    ] {
        for position in [4, 10, 11] {
            let mut records = messages();
            records.insert(position, failure.into());
            let seq = 2 * position + 101;
            let input = raw_capture(&records).replace(
                &format!("6,{seq},{position},-;{PREFIX}{failure}"),
                &format!("4,{seq},{position},-;{PREFIX}{failure}"),
            );
            assert!(verify(&input).is_err(), "{position}: {failure}");
        }
    }
}

#[test]
fn linux_boot_identity_is_strict() {
    assert!(boot_id("ad820b1a-0c54-4fd9-965f-7d4295b7c502\n").is_ok());
    for id in [
        "",
        "00000000-0000-0000-0000-000000000000",
        "ad820b1a-0c54-4fd9-965f-7d4295b7c50x",
    ] {
        assert!(boot_id(id).is_err());
    }
}

#[test]
fn separate_member_record_fits_the_actual_kernel_ring_buffer() -> Result<()> {
    // All decimal fields at or near their largest legal values, with
    // both actual status kinds and raw successful cache details.
    let boot = format!(
        "BootIdentity {{ device: {}, generation: {} }}",
        u64::MAX,
        u64::MAX
    );
    let a = attempt(u16::MAX, u64::MAX - 2, u64::MAX - 1);
    let u = attempt(u16::MAX, u64::MAX - 1, u64::MAX);
    let flush = status(u16::MAX, "FlushCache", u32::MAX & !0x30001)
        .replace("execution_us: 4,", "execution_us: 1023,");
    let unblock = status(u16::MAX, "UnblockEntireCache", u32::MAX & !1)
        .replace("execution_us: 4,", "execution_us: 1023,");
    let body = format!(
        "0 receipt=CacheRestore {{ flush: CacheFlush {{ boot: {boot}, attempt: {a}, status: {flush} }}, attempt: {u}, status: {unblock}, original: ReoCacheBlock {{ boot: {boot}, word: 15 }} }}"
    );
    let (slot, restored) = wire::member(&body)?;
    assert_eq!(slot, 0);
    assert_eq!(restored.block, 15);
    let record = format!("{PREFIX}{MEMBER}{body}\n");
    assert!(record.len() < 1024, "record bytes: {}", record.len());
    let receipt = body.strip_prefix("0 receipt=").ok_or("test fixture")?;
    let failure = format!(
        "{PREFIX}Wave7 retained paired REO result: member=0 result=Some(Invalidated {{ restoration: {receipt}, reason: Access(-2147483648) }})\n"
    );
    assert!(
        failure.len() < 1024,
        "failure record bytes: {}",
        failure.len()
    );
    Ok(())
}

#[test]
fn envelope_requires_same_original_boot_and_complete_raw_stream() -> Result<()> {
    const ID: &str = "ad820b1a-0c54-4fd9-965f-7d4295b7c502";
    let raw = raw_capture(&messages());
    let complete = format!("boot-start={ID}\n{raw}boot-end={ID}\n");
    assert_eq!(envelope(&complete)?.0, ID);
    assert!(envelope(&format!("boot-start={ID}\n{raw}")).is_err());
    assert!(
        envelope(&format!(
            "boot-start={ID}\n{raw}boot-end=ad820b1a-0c54-4fd9-965f-7d4295b7c503\n"
        ))
        .is_err()
    );
    assert!(envelope(complete.trim_end()).is_err());
    assert!(envelope(&format!("{complete}unexpected\n")).is_err());
    Ok(())
}

#[derive(Debug)]
struct KernelReader(std::collections::VecDeque<io::Result<&'static [u8]>>);

impl io::Read for KernelReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let data = self
            .0
            .pop_front()
            .ok_or_else(|| io::Error::other("extra read"))??;
        if data.len() > buffer.len() {
            return Err(io::Error::other("buffer too small"));
        }
        buffer[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }
}

#[test]
fn snapshot_only_accepts_nonblocking_end_preserves_raw_records() -> Result<()> {
    use io::{Error, ErrorKind};
    let reader = KernelReader(
        [
            Err(ErrorKind::Interrupted.into()),
            Ok(b"6,8,7,-;message\n".as_slice()),
            Ok(b"4,9,8,-;another\n SUBSYSTEM=test\n".as_slice()),
            Err(ErrorKind::WouldBlock.into()),
        ]
        .into(),
    );
    let mut out = Vec::new();
    capture::records(reader, &mut out, 1000).map_err(|e| e.to_string())?;
    assert_eq!(out, b"6,8,7,-;message\n4,9,8,-;another\n SUBSYSTEM=test\n");
    for last in [
        Ok(b"".as_slice()),
        Err(ErrorKind::BrokenPipe.into()),
        Err(Error::from_raw_os_error(22)),
        Ok(b"incomplete".as_slice()),
    ] {
        let reader = KernelReader([Ok(b"6,8,7,-;message\n".as_slice()), last].into());
        let mut out = Vec::new();
        assert!(capture::records(reader, &mut out, 1000).is_err());
        assert_eq!(out, b"6,8,7,-;message\n");
    }
    let reader = KernelReader([Ok(b"6,8,7,-;message\n".as_slice())].into());
    assert!(capture::records(reader, Vec::new(), 4).is_err());
    Ok(())
}
