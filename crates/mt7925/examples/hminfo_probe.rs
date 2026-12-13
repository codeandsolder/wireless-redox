// SPDX-License-Identifier: GPL-2.0-only
//! Offline diagnostic response inspection. No hardware access or transmission.
use std::{env, fs, path::Path};
use wireless_mt7925::{
    hminfo::{Probe, ProbeBand, Snapshot},
    mcu::Sequence,
};

#[path = "hminfo_probe/stream.rs"]
mod stream;

fn probe(name: &str) -> Option<Probe> {
    Some(match name {
        "control" => Probe::Control,
        "global" => Probe::Global,
        "airtime" => Probe::Airtime,
        "interference" => Probe::Interference,
        "throughput" => Probe::Throughput,
        "station-0" => Probe::Station(ProbeBand::Zero),
        "station-1" => Probe::Station(ProbeBand::One),
        "station-2" => Probe::Station(ProbeBand::Two),
        _ => return None,
    })
}

fn verify(name: &str, sequence: &str, capture: &Path) -> Result<(), String> {
    let probe = probe(name).ok_or("unknown selector")?;
    let sequence = Sequence::new(sequence.parse().map_err(|_| "invalid request sequence")?)
        .ok_or("invalid request sequence")?;
    let raw = fs::read(capture).map_err(|e| e.to_string())?;
    let (&length, packet) = raw
        .split_first_chunk::<4>()
        .ok_or("missing capture extent")?;
    if usize::try_from(u32::from_le_bytes(length)).ok() != Some(packet.len()) {
        return Err("expected exactly one length-prefixed raw MCU packet".into());
    }
    let record = probe
        .decode_response(packet, sequence)
        .map_err(|e| format!("{e:?}"))?;
    println!("sequence={} data_len={}", sequence.get(), record.data.len());
    if let Some(selector) = probe.selector() {
        match record.snapshot(selector).map_err(|e| format!("{e:?}"))? {
            Snapshot::Complete(lines) => {
                for line in lines {
                    println!("{:?}", line.map_err(|e| format!("{e:?}"))?);
                }
            }
            Snapshot::EmptyStation => println!("empty station diagnostic; no host peer inference"),
        }
    } else {
        println!("transport control matches physical reference");
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, directory] if mode == "stream" => stream::analyze(Path::new(directory)),
        [name, seq, capture] => verify(name, seq, Path::new(capture)),
        _ => Err(
            "usage: hminfo_probe SELECTOR ORIGINAL_REQUEST_SEQUENCE LENGTH_PREFIXED_CAPTURE | stream TRIAL_DIRECTORY".into(),
        ),
    }
}
