// SPDX-License-Identifier: GPL-2.0-only
//! Offline correlation of independent stock TX, ingress and parser receipts.

use std::{fs, path::Path};
use wireless_mt7925::{
    hminfo::{self, Probe, ProbeBand},
    mcu::{Sequence, UNIFIED_HEADER_LEN},
};

const PROBES: [Probe; 8] = [
    Probe::Control,
    Probe::Global,
    Probe::Station(ProbeBand::Zero),
    Probe::Station(ProbeBand::One),
    Probe::Station(ProbeBand::Two),
    Probe::Airtime,
    Probe::Interference,
    Probe::Throughput,
];
const QUERIES: usize = 6 * PROBES.len();

#[derive(Clone, Copy, Debug)]
struct Record<'a> {
    ticks: u64,
    kind: u32,
    sequence: u32,
    packet: &'a [u8],
}

fn record<'a>(input: &mut &'a [u8]) -> Result<Record<'a>, String> {
    let (header, bytes) = input.split_first_chunk::<28>().ok_or("truncated extent")?;
    let word = |offset: usize| {
        header[offset..offset + 4]
            .try_into()
            .map(u32::from_le_bytes)
            .map_err(|_| "invalid header word")
    };
    let extent = usize::try_from(word(0)?).map_err(|_| "invalid extent")?;
    let length = usize::try_from(word(20)?).map_err(|_| "invalid packet length")?;
    let ticks = u64::from_le_bytes(header[4..12].try_into().map_err(|_| "invalid time")?);
    let kind = word(12)?;
    let sequence = word(16)?;
    if extent.checked_sub(24) != Some(length)
        || !(1..=4095).contains(&length)
        || kind > 2
        || word(24)? != 0
    {
        return Err("invalid record header or extent".into());
    }
    let (packet, remaining) = bytes.split_at_checked(length).ok_or("truncated packet")?;
    *input = remaining;
    Ok(Record {
        ticks,
        kind,
        sequence,
        packet,
    })
}

#[derive(Debug)]
struct Exchange<'a> {
    probe: Probe,
    sequence: Sequence,
    fill_to_ingress_ns: u64,
    ingress_to_parser_ns: u64,
    reply: &'a [u8],
}

fn exchange([tx, ingress, parser]: [Record<'_>; 3], probe: Probe) -> Result<Exchange<'_>, String> {
    if [tx.kind, ingress.kind, parser.kind] != [2, 0, 1]
        || !(tx.ticks < ingress.ticks && ingress.ticks < parser.ticks)
        || ingress.sequence != 0
        || parser.sequence != tx.sequence
        || ingress.packet != parser.packet
    {
        return Err("not an original TX/ingress/parser triple".into());
    }
    let sequence = u8::try_from(tx.sequence)
        .ok()
        .and_then(Sequence::new)
        .ok_or("invalid original request sequence")?;
    let payload = probe.encode();
    let mut header = [0; UNIFIED_HEADER_LEN];
    hminfo::PROBE_COMMAND
        .encode_header(sequence, payload.len(), &mut header)
        .map_err(|error| format!("{error:?}"))?;
    let (actual_header, actual_payload) = tx
        .packet
        .split_first_chunk::<UNIFIED_HEADER_LEN>()
        .ok_or("short original TX")?;
    if actual_header != &header || actual_payload != payload {
        return Err("original TX does not match the fixed request".into());
    }
    probe
        .decode_response(ingress.packet, sequence)
        .map_err(|error| format!("{error:?}"))?;
    Ok(Exchange {
        probe,
        sequence,
        fill_to_ingress_ns: ingress.ticks - tx.ticks,
        ingress_to_parser_ns: parser.ticks - ingress.ticks,
        reply: ingress.packet,
    })
}

fn correlate<'a>(mut input: &'a [u8], probes: &[Probe]) -> Result<Vec<Exchange<'a>>, String> {
    // The collector can interleave records from different CPUs. The original
    // monotonic timestamps, not the ring-buffer read order, establish order.
    let mut records = Vec::new();
    while !input.is_empty() {
        if records.len() >= probes.len().saturating_mul(3) {
            return Err("extra capture record".into());
        }
        records.push(record(&mut input)?);
    }
    if records.len() != probes.len().saturating_mul(3) {
        return Err("missing capture record".into());
    }
    records.sort_unstable_by_key(|row| row.ticks);
    if records
        .windows(2)
        .any(|pair| pair[0].ticks == pair[1].ticks)
    {
        return Err("non-distinct capture timestamps".into());
    }
    let mut previous = None;
    let mut result = Vec::with_capacity(probes.len());
    for (triple, &probe) in records.as_chunks::<3>().0.iter().zip(probes) {
        let row = exchange(*triple, probe)?;
        if previous.is_some_and(|seq| row.sequence != Sequence::next(seq)) {
            return Err("nonconsecutive original sequence".into());
        }
        previous = Some(row.sequence);
        result.push(row);
    }
    Ok(result)
}

fn check_logs(run: &str, capture: &str) -> Result<(), String> {
    let mut commands = run.lines().filter(|line| line.starts_with("QUERY "));
    for index in 0..QUERIES {
        let expected = format!("QUERY {index} {}", index % PROBES.len());
        if commands.next() != Some(expected.as_str()) {
            return Err("missing or reordered trial command".into());
        }
    }
    if commands.next().is_some()
        || run
            .lines()
            .filter(|line| line.starts_with("TRIAL_RC="))
            .collect::<Vec<_>>()
            != ["TRIAL_RC=0 RESTORATION_RC=0"]
    {
        return Err("unexpected command or incomplete restoration".into());
    }
    let mut accounting = capture.lines().filter(|line| line.starts_with("kind="));
    for kind in 0..3 {
        let bytes = QUERIES * if kind == 2 { 384 } else { 380 };
        let expected = format!(
            "kind={kind} seen={QUERIES} emitted={QUERIES} bytes={bytes} invalid=0 read_errors=0 output_errors=0"
        );
        if accounting.next() != Some(expected.as_str()) {
            return Err("invalid capture accounting".into());
        }
    }
    if accounting.next().is_some() {
        return Err("extra capture accounting record".into());
    }
    Ok(())
}

fn statistics(label: &str, mut values: Vec<u64>) -> Result<(), String> {
    values.sort_unstable();
    let first = values.first().ok_or("empty latency sample")?;
    let last = values.last().ok_or("empty latency sample")?;
    let median_twice =
        u128::from(values[(values.len() - 1) / 2]) + u128::from(values[values.len() / 2]);
    println!(
        "latency_ns\t{label}\t{first}\t{}.{:01}\t{last}",
        median_twice / 2,
        (median_twice % 2) * 5
    );
    Ok(())
}

pub fn analyze(directory: &Path) -> Result<(), String> {
    let read = |name| fs::read(directory.join(name)).map_err(|error| error.to_string());
    let run = read("run.log")?;
    let capture = read("capture.log")?;
    check_logs(
        std::str::from_utf8(&run).map_err(|error| error.to_string())?,
        std::str::from_utf8(&capture).map_err(|error| error.to_string())?,
    )?;
    let bytes = read("stream.bin")?;
    let probes = PROBES.repeat(6);
    let rows = correlate(&bytes, &probes)?;
    let mut histogram = [0; 16];
    for row in &rows {
        histogram[usize::from(row.sequence.get())] += 1;
    }
    if histogram[1..].contains(&0) {
        return Err("incomplete wire sequence coverage".into());
    }
    let wraps = rows
        .windows(2)
        .filter(|pair| pair[1].sequence.get() < pair[0].sequence.get())
        .count();
    println!(
        "hminfo-stream-v1\tqueries\t{}\tsequence_decreases\t{wraps}",
        rows.len()
    );
    for (seq, count) in histogram.iter().enumerate().skip(1) {
        println!("sequence\t{seq}\t{count}");
    }
    statistics(
        "fill_to_ingress",
        rows.iter().map(|row| row.fill_to_ingress_ns).collect(),
    )?;
    statistics(
        "ingress_to_parser",
        rows.iter().map(|row| row.ingress_to_parser_ns).collect(),
    )?;
    println!("index\tprobe\tsequence\tfill_to_ingress_ns\tingress_to_parser_ns\treply_bytes");
    for (index, row) in rows.iter().enumerate() {
        println!(
            "{index}\t{:?}\t{}\t{}\t{}\t{}",
            row.probe,
            row.sequence.get(),
            row.fill_to_ingress_ns,
            row.ingress_to_parser_ns,
            row.reply.len()
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "stream_tests.rs"]
mod tests;
