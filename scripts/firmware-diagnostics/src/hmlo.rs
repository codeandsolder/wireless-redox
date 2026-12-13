// SPDX-License-Identifier: GPL-2.0-only
//! Offline fixed-layout HMLO observations. Neither scan-order predictions
//! nor equal forward/reverse views establish execution or metric ownership.

use crate::identity::{decimal, hex, invalid, read, sha256, text, verify_hash};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io::{self, Write},
    path::Path,
};

mod contract;
mod report;

const RAM_BASE: u32 = 0x0220_0000;
const RAM_SIZE: usize = 0x70000;
const RAM_SHA: &str = "83879f4f7ecc02ba1ffe3747f64126a56b51acfa9c3af25d966208db485d85b5";
const STA_BASE: u32 = 0x0223_3e98;
const STA_COUNT: u32 = 20;
const BSS_BASE: u32 = 0x0223_1008;
const BSS_COUNT: u32 = 5;
const STORE: u32 = 0x0224_9af8;
const METRIC_WORDS: &str = include_str!("../../reference/mt7925-hmlo-observer/metric_words.def");

fn metric_addresses() -> io::Result<BTreeSet<u32>> {
    let mut result = BTreeSet::new();
    for line in METRIC_WORDS.lines() {
        let address = hex(line
            .strip_prefix("HMLO_WORD(0x")
            .and_then(|line| line.strip_suffix(')'))
            .ok_or_else(|| invalid("invalid metric word declaration"))?)?;
        if address & 3 != 0
            || !(RAM_BASE..RAM_BASE + 0x70000).contains(&address)
            || !result.insert(address)
        {
            return Err(invalid("invalid or duplicate metric word"));
        }
    }
    if result.is_empty() {
        return Err(invalid("empty metric word inventory"));
    }
    Ok(result)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct View {
    stations: BTreeMap<u32, [u32; 4]>,
    bss: BTreeMap<u32, [u32; 5]>,
    words: BTreeMap<u32, u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Candidate {
    slot: u32,
    wlan: u32,
    bss: u32,
    raw_rf: u32,
    group_gate: u32,
    raw_rate_inputs: [u32; 2],
    collector_eligible: bool,
}

impl Candidate {
    const fn identity(self) -> [u32; 5] {
        [self.slot, self.wlan, self.bss, self.raw_rf, self.group_gate]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Metadata {
    slot: u32,
    wlan: u32,
    raw_rf: u32,
}

impl Metadata {
    const fn matches(self, candidate: Candidate) -> bool {
        self.slot == candidate.slot
            && self.wlan == candidate.wlan
            && self.raw_rf == candidate.raw_rf
    }
}

#[derive(Debug)]
struct Band {
    index: u32,
    candidates: Vec<Candidate>,
    formatter_first: Option<Candidate>,
    last_metadata: Option<Candidate>,
    last_eligible: Option<Candidate>,
    last_rate: Option<Candidate>,
    metadata: Metadata,
    stamp: u32,
    stamp_equals_collection: bool,
    metadata_matches: Option<bool>,
    first_eligible_disagree: Option<bool>,
    metadata_eligible_disagree: Option<bool>,
    raw_config: u32,
    raw_long_range: u32,
    rssi: [i8; 5],
    rx_rate: u32,
    previous_rx_rate: u32,
    tx_rate: u32,
    previous_tx_rate: u32,
    rate_comparison: [u32; 4],
    counter_delta: [u64; 6],
    counter_baseline: [u64; 6],
    raw_rate_config: u32,
    airtime: [u32; 2],
    formatter_airtime: [u32; 2],
    ratio: u32,
    formatter_tput: u32,
}

#[derive(Debug)]
struct Observation {
    mode: u32,
    generation: u32,
    rate_gate: u32,
    timer: u32,
    schedule_gate: u32,
    precondition_gate: u32,
    unresolved: Vec<(u32, u32)>,
    bands: Vec<Band>,
}

const fn rf_band(raw: u32) -> Option<usize> {
    match raw {
        2_407_000 => Some(0),
        5_000_000 | 5_002_500 => Some(1),
        5_950_000 => Some(2),
        _ => None,
    }
}

const fn eligible(mode: u32, band: usize, gate: u32) -> bool {
    gate != 0xff
        && matches!(
            (mode, band),
            (0 | 7 | 8, 0) | (1 | 6 | 7, 1) | (2 | 6 | 8, 2)
        )
}

type Candidates = [Vec<Candidate>; 3];
type Unresolved = Vec<(u32, u32)>;

impl View {
    fn validate(&self) -> io::Result<()> {
        if self.stations.keys().copied().ne(0..STA_COUNT)
            || self.bss.keys().copied().ne(0..BSS_COUNT)
            || self.words.keys().copied().ne(metric_addresses()?)
        {
            return Err(invalid("incomplete or incorrect fixed inventory"));
        }
        if self
            .bss
            .iter()
            .any(|(&index, row)| row[0] != BSS_BASE + 0x10c * index)
        {
            return Err(invalid("unknown BSS table geometry"));
        }
        Ok(())
    }

    fn field(&self, address: u32, width: u32) -> io::Result<u32> {
        let shift = address & 3;
        if !matches!(width, 1 | 2 | 4) || shift + width > 4 {
            return Err(invalid("unobserved field extent"));
        }
        let word = self
            .words
            .get(&(address & !3))
            .ok_or_else(|| invalid("unobserved metric word"))?;
        Ok((word >> (8 * shift)) & (u32::MAX >> (32 - 8 * width)))
    }

    fn byte(&self, address: u32) -> io::Result<u32> {
        self.field(address, 1)
    }

    fn word(&self, address: u32) -> io::Result<u32> {
        self.field(address, 4)
    }

    fn candidates(&self, mode: u32) -> (Candidates, Unresolved) {
        let mut candidates: Candidates = std::array::from_fn(|_| Vec::new());
        let mut unresolved = Vec::new();
        for (&slot, &[pointer, state, rate0, rate1]) in &self.stations {
            if state.to_le_bytes()[0] == 0 || pointer == 0 {
                continue;
            }
            let Some((&bss, &[_, _, own, rf, group])) =
                self.bss.iter().find(|(_, row)| row[0] == pointer)
            else {
                unresolved.push((slot, pointer));
                continue;
            };
            let Some(band) = rf_band(rf) else { continue };
            if own >> 16 == slot {
                continue;
            }
            let gate = (group >> 16) & 0xff;
            candidates[band].push(Candidate {
                slot,
                wlan: state >> 16,
                bss,
                raw_rf: rf,
                group_gate: gate,
                raw_rate_inputs: [rate0, rate1],
                collector_eligible: eligible(mode, band, gate),
            });
        }
        (candidates, unresolved)
    }

    fn counters(&self, offset: u32, band: u32) -> io::Result<[u64; 6]> {
        let start = STORE + offset + 0x30 * band;
        let mut result = [0; 6];
        for (index, out) in (0u32..).zip(&mut result) {
            let address = start + 8 * index;
            *out = u64::from(self.word(address)?) | (u64::from(self.word(address + 4)?) << 32);
        }
        Ok(result)
    }

    fn band(
        &self,
        i: u32,
        candidates: Vec<Candidate>,
        generation: u32,
        rate_gate: u32,
        resolved: bool,
    ) -> io::Result<Band> {
        let metadata = Metadata {
            slot: self.field(STORE + 0x22 + 2 * i, 2)?,
            wlan: self.field(STORE + 0x28 + 2 * i, 2)?,
            raw_rf: self.word(STORE + 0x9c + 4 * i)?,
        };
        let stamp = self.word(STORE + 0x30 + 4 * i)?;
        let first = if resolved {
            candidates.first().copied()
        } else {
            None
        };
        let last = if resolved {
            candidates.last().copied()
        } else {
            None
        };
        let last_eligible = if resolved {
            candidates
                .iter()
                .rfind(|row| row.collector_eligible)
                .copied()
        } else {
            None
        };
        let ratio = self.byte(0x0222_1c57 + i)?;
        let rx_rate = self.word(STORE + 0x54 + 4 * i)?;
        let airtime = [
            self.word(STORE + 0xc8 + 0x30 * i)?,
            self.word(STORE + 0xd0 + 0x30 * i)?,
        ];
        let mut rssi = [0; 5];
        for (offset, out) in [0xc, 0x12, 0x18, 0x1b, 0x1e].into_iter().zip(&mut rssi) {
            *out = i8::from_ne_bytes([self.byte(STORE + offset + i)?.to_le_bytes()[0]]);
        }
        let mut comparison = [0; 4];
        for (offset, out) in [0x6c, 0x78, 0x84, 0x90].into_iter().zip(&mut comparison) {
            *out = self.word(STORE + offset + 4 * i)?;
        }
        Ok(Band {
            index: i,
            candidates,
            formatter_first: first,
            last_metadata: last,
            last_eligible,
            last_rate: if rate_gate == 0 { None } else { last },
            metadata,
            stamp,
            stamp_equals_collection: stamp == generation,
            metadata_matches: last.map(|row| metadata.matches(row)),
            first_eligible_disagree: first.zip(last_eligible).map(|(a, b)| a != b),
            metadata_eligible_disagree: last.zip(last_eligible).map(|(a, b)| a != b),
            raw_config: self.byte(STORE + 3 + i)?,
            raw_long_range: self.byte(STORE + 9 + i)?,
            rssi,
            rx_rate,
            previous_rx_rate: self.word(STORE + 0x60 + 4 * i)?,
            tx_rate: self.word(STORE + 0x3c + 4 * i)?,
            previous_tx_rate: self.word(STORE + 0x48 + 4 * i)?,
            rate_comparison: comparison,
            counter_delta: self.counters(0xa8, i)?,
            counter_baseline: self.counters(0x138, i)?,
            raw_rate_config: self.byte(0x0222_de6c + i)?,
            airtime,
            formatter_airtime: airtime.map(|word| word >> 10),
            ratio,
            formatter_tput: ratio.wrapping_mul(rx_rate) / 100,
        })
    }

    fn describe(&self) -> io::Result<Observation> {
        self.validate()?;
        let mode = self.byte(0x0224_9ccd)?;
        let rate_gate = self.byte(0x0224_9cd1)?;
        let generation = self.word(0x0224_9cdc)?;
        let (candidates, unresolved) = self.candidates(mode);
        let bands = (0u32..)
            .zip(candidates)
            .map(|(i, rows)| self.band(i, rows, generation, rate_gate, unresolved.is_empty()))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Observation {
            mode,
            generation,
            rate_gate,
            timer: self.byte(0x0222_ff05)?,
            schedule_gate: self.byte(0x0222_de73)?,
            precondition_gate: self.byte(0x0222_de74)?,
            unresolved,
            bands,
        })
    }
}

fn words<const N: usize>(fields: &[&str]) -> io::Result<[u32; N]> {
    fields
        .iter()
        .map(|field| hex(field))
        .collect::<io::Result<Vec<_>>>()?
        .try_into()
        .map_err(|_| invalid("incorrect row extent"))
}

fn parse_view(lines: &[&str]) -> io::Result<View> {
    let mut view = View::default();
    for line in lines {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let unique = match fields.as_slice() {
            ["STA", index, rest @ ..] => view
                .stations
                .insert(decimal(index)?, words(rest)?)
                .is_none(),
            ["BSS", index, rest @ ..] => view.bss.insert(decimal(index)?, words(rest)?).is_none(),
            ["METRIC", address, value] => view.words.insert(hex(address)?, hex(value)?).is_none(),
            _ => return Err(invalid("unknown or malformed observation row")),
        };
        if !unique {
            return Err(invalid("duplicate observation row"));
        }
    }
    view.validate()?;
    Ok(view)
}

fn from_archive(bytes: &[u8]) -> io::Result<View> {
    if bytes.len() != RAM_SIZE {
        return Err(invalid("incorrect original RAM extent"));
    }
    verify_hash(bytes, RAM_SHA, "original RAM")?;
    let word = |address: u32| -> io::Result<u32> {
        if address & 3 != 0 {
            return Err(invalid("unaligned archived word"));
        }
        let offset = address
            .checked_sub(RAM_BASE)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or_else(|| invalid("unmapped archived word"))?;
        let word = bytes
            .get(offset..offset + 4)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
            .ok_or_else(|| invalid("unmapped archived word"))?;
        Ok(u32::from_le_bytes(word))
    };
    let mut view = View::default();
    for i in 0..STA_COUNT {
        let base = STA_BASE + 0x100 * i;
        view.stations.insert(
            i,
            [
                word(base + 0xc)?,
                word(base + 0x18)?,
                word(base + 0x98)?,
                word(base + 0x9c)?,
            ],
        );
    }
    for i in 0..BSS_COUNT {
        let base = BSS_BASE + 0x10c * i;
        view.bss.insert(
            i,
            [
                word(0x0221_2904 + 4 * i)?,
                word(base + 0x18)?,
                word(base + 0x20)?,
                word(base + 0xc4)?,
                word(base + 0x104)?,
            ],
        );
    }
    for address in metric_addresses()? {
        view.words.insert(address, word(address)?);
    }
    view.validate()?;
    Ok(view)
}

#[derive(Debug)]
struct Pair {
    before: u64,
    after: u64,
    inventory_equal: bool,
    rates_equal: bool,
    metrics_equal: bool,
    views: [Observation; 2],
}

impl Pair {
    const fn width(&self) -> u64 {
        self.after - self.before
    }
    const fn equal(&self) -> bool {
        self.inventory_equal && self.rates_equal && self.metrics_equal
    }
}

fn decimal64(value: &str) -> io::Result<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("invalid timestamp"));
    }
    value.parse().map_err(|_| invalid("timestamp out of range"))
}

fn paired(input: &str) -> io::Result<Pair> {
    let mut lines = input.lines();
    let header = lines
        .next()
        .ok_or_else(|| invalid("missing sample header"))?;
    let fields: Vec<_> = header.split_ascii_whitespace().collect();
    let ["SAMPLE", before, after, comparison @ ("equal" | "changed")] = fields.as_slice() else {
        return Err(invalid("invalid sample header"));
    };
    let before = decimal64(before)?;
    let after = decimal64(after)?;
    if before > after {
        return Err(invalid("backward sample bracket"));
    }
    let body: Vec<_> = lines.collect();
    let split = body
        .iter()
        .position(|&line| line == "SECOND")
        .ok_or_else(|| invalid("missing reverse view"))?;
    let first = parse_view(&body[..split])?;
    let reverse = parse_view(&body[split + 1..])?;
    if (*comparison == "equal") != (first == reverse) {
        return Err(invalid("sample comparison mismatch"));
    }
    Ok(Pair {
        before,
        after,
        inventory_equal: first.bss == reverse.bss
            && first
                .stations
                .iter()
                .map(|(i, row)| (i, &row[..2]))
                .eq(reverse.stations.iter().map(|(i, row)| (i, &row[..2]))),
        rates_equal: first
            .stations
            .iter()
            .map(|(i, row)| (i, &row[2..]))
            .eq(reverse.stations.iter().map(|(i, row)| (i, &row[2..]))),
        metrics_equal: first.words == reverse.words,
        views: [first.describe()?, reverse.describe()?],
    })
}

#[derive(Debug)]
struct Sample<'a> {
    phase: &'a str,
    index: u32,
    pair: Pair,
}

fn trial_samples(input: &str) -> io::Result<Vec<Sample<'_>>> {
    let mut samples: Vec<Sample<'_>> = Vec::new();
    let mut current = None;
    let mut body = Vec::new();
    let mut seen = BTreeSet::new();
    for line in input.lines() {
        if line.starts_with("PHASE ") {
            if current.is_some() {
                return Err(invalid("new phase before sample ended"));
            }
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let ["PHASE", phase, index] = fields.as_slice() else {
                return Err(invalid("invalid trial phase marker"));
            };
            let index = decimal(index)?;
            if index == 0 || !seen.insert((*phase, index)) {
                return Err(invalid("invalid or duplicate trial sample"));
            }
            current = Some((*phase, index));
            body.clear();
        } else if line == "END_SAMPLE" {
            let (phase, index) = current
                .take()
                .ok_or_else(|| invalid("end marker outside sample"))?;
            let pair = paired(&body.join("\n"))?;
            if samples
                .last()
                .is_some_and(|last| pair.before < last.pair.after)
            {
                return Err(invalid("backward or overlapping sample brackets"));
            }
            samples.push(Sample { phase, index, pair });
        } else if current.is_some() {
            body.push(line);
        }
    }
    if current.is_some() || samples.is_empty() {
        return Err(invalid("truncated or empty trial"));
    }
    Ok(samples)
}

pub fn run(args: &[OsString], mut out: impl Write) -> io::Result<()> {
    match args {
        [mode, path] if mode == "contract" => contract::run(Path::new(path), &mut out)?,
        [mode, path] if mode == "archive" => {
            let bytes = read(Path::new(path))?;
            writeln!(
                out,
                "hmlo-observation-v1\tsource\toriginal_archive\townership_qualified\tfalse"
            )?;
            report::view(&from_archive(&bytes)?.describe()?, &mut out)?;
        }
        [mode, path] if mode == "trial" => {
            let bytes = read(Path::new(path))?;
            let samples = trial_samples(text(&bytes)?)?;
            report::trial(&samples, &sha256(&bytes)?, &mut out)?;
        }
        [mode, paths @ ..] if mode == "samples" && !paths.is_empty() => {
            writeln!(
                out,
                "hmlo-observation-v1\tsource\tpaired_observation\townership_qualified\tfalse"
            )?;
            for path in paths {
                let bytes = read(Path::new(path))?;
                let pair = paired(text(&bytes)?)?;
                writeln!(
                    out,
                    "file\t{}",
                    crate::words::escape(&path.to_string_lossy())
                )?;
                report::pair(&pair, &mut out)?;
            }
        }
        _ => {
            return Err(invalid(
                "usage: wireless-fw-diagnostics hmlo contract CAPTURE_DIRECTORY | archive RAM | samples SAMPLE... | trial RUN_LOG",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
