//! Inspect original TX-monitor captures and compare both unqualified extent conventions.

use std::{env, fs, path::Path};
use wireless_ath12k::tx_monitor::{
    Completion, Error as WireError, Record,
    status::{DIAGNOSTIC_SEED, Observation, Raw, Unit, capture::Stream},
};

#[derive(Debug, Default)]
struct Candidate {
    outside_mapping: usize,
    modified_beyond: usize,
    framing_errors: usize,
    length_errors: usize,
    known: usize,
    unknown: usize,
    packet_references: usize,
}

impl Candidate {
    fn observe(&mut self, raw: Raw<'_>, unit: Unit, lower_bound: usize) {
        let Ok(extent) = raw.extent(unit) else {
            self.outside_mapping += 1;
            return;
        };
        self.modified_beyond += usize::from(lower_bound > extent.bytes().len());
        for record in extent.records() {
            match record {
                Ok(Record::Other(_)) => self.unknown += 1,
                Ok(Record::Packet(_)) => self.packet_references += 1,
                Ok(_) => self.known += 1,
                Err(WireError::Length(_)) => self.length_errors += 1,
                Err(_) => self.framing_errors += 1,
            }
        }
    }
}

fn hex(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let compact: Vec<_> = bytes
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if !compact.iter().all(u8::is_ascii_hexdigit) {
        return Err("non-hexadecimal capture byte".into());
    }
    if !compact.len().is_multiple_of(2) {
        return Err("odd number of hexadecimal digits".into());
    }
    compact
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = core::str::from_utf8(pair).map_err(|error| error.to_string())?;
            u8::from_str_radix(pair, 16).map_err(|error| error.to_string())
        })
        .collect()
}

fn run(path: &Path, hexadecimal: bool) -> Result<(), String> {
    let input = fs::read(path).map_err(|error| error.to_string())?;
    let bytes = if hexadecimal { hex(&input)? } else { input };
    let mut candidates = [Candidate::default(), Candidate::default()];
    let mut raw_records = 0;
    let mut loss_records = 0;
    for record in Stream::new(&bytes) {
        let record = record.map_err(|error| format!("invalid capture: {error:?}"))?;
        match record.observation {
            Observation::Raw(raw) => {
                raw_records += 1;
                let lower = raw.modified_lower_bound(DIAGNOSTIC_SEED);
                let Completion::Buffer {
                    end_offset, reason, ..
                } = raw.descriptor().completion()
                else {
                    return Err("raw record without buffer descriptor".into());
                };
                println!(
                    "stamp={:?} window={:?} reason={reason:?} end_offset={end_offset} modified_lower_bound={lower} byte_candidate={:?} dword_candidate={:?}",
                    record.stamp,
                    raw.descriptor().window(),
                    raw.extent(Unit::Byte).map(|extent| extent.bytes().len()),
                    raw.extent(Unit::Dword).map(|extent| extent.bytes().len())
                );
                for (candidate, unit) in candidates.iter_mut().zip([Unit::Byte, Unit::Dword]) {
                    candidate.observe(raw, unit, lower);
                }
            }
            Observation::Loss(descriptor) => {
                loss_records += 1;
                println!(
                    "stamp={:?} loss={:?}",
                    record.stamp,
                    descriptor.completion()
                );
            }
            Observation::Framed(_) => return Err("capture contains non-raw observation".into()),
        }
    }
    println!("raw_records={raw_records} loss_records={loss_records}");
    for (candidate, unit) in candidates.iter().zip([Unit::Byte, Unit::Dword]) {
        println!("candidate={unit:?} {candidate:?}");
    }
    println!("Neither candidate is automatically selected. A seeded suffix is only a lower bound.");
    Ok(())
}

fn main() -> Result<(), String> {
    let mut arguments = env::args_os().skip(1);
    let flag = arguments
        .next()
        .ok_or("usage: tx_monitor_capture --hex|--binary PATH")?;
    let path = arguments.next().ok_or("missing capture path")?;
    if arguments.next().is_some() || (flag != "--hex" && flag != "--binary") {
        return Err("usage: tx_monitor_capture --hex|--binary PATH".into());
    }
    run(Path::new(&path), flag == "--hex")
}

#[cfg(test)]
mod tests {
    use super::hex;

    #[test]
    fn hex_readback_accepts_whitespace_but_not_partial_or_nonhex_records() -> Result<(), String> {
        assert_eq!(hex(b"01 2a\nFf 00\r\n")?, [1, 42, 255, 0]);
        for invalid in [b"0".as_slice(), b"+a", b"zz", b"0x01", b"01\xff"] {
            assert!(hex(invalid).is_err());
        }
        Ok(())
    }
}
