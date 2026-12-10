// SPDX-License-Identifier: GPL-2.0-only
//! Replay a sealed Wave7 native qualification kernel log. This validates
//! capture contents, not the external boot/module identity receipt.

use std::{collections::BTreeMap, fmt::Display, num::NonZeroU64, str::FromStr};
use wireless_ath12k::{
    calibration_cache::{
        Context,
        latency::{Report, TLV_BYTES},
    },
    ce_hw::Chip,
    diagnostic_catalog::{LoadedImage, Profile},
    transport::{BootIdentity, Radio},
};
use wireless_mac80211::telemetry::{Clock, Stamp};

const MARKER: &str = "WR_CAL1 ";
const HZ: NonZeroU64 = NonZeroU64::MIN.saturating_add(999_999_999);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    device: NonZeroU64,
    generation: NonZeroU64,
    pdev: u32,
    cookie: NonZeroU64,
}

impl Key {
    fn parse<'a>(fields: &mut impl Iterator<Item = &'a str>) -> Result<Self, String> {
        let key = Self {
            device: number(fields)?,
            generation: number(fields)?,
            pdev: number(fields)?,
            cookie: number(fields)?,
        };
        if !(1..=7).contains(&key.pdev) {
            return Err("invalid pdev mask index".into());
        }
        Ok(key)
    }
    const fn boot(self) -> BootIdentity {
        BootIdentity {
            device: self.device,
            generation: self.generation,
        }
    }
}

fn field<'a>(fields: &mut impl Iterator<Item = &'a str>) -> Result<&'a str, String> {
    fields.next().ok_or_else(|| "missing field".into())
}
fn number<'a, T: FromStr>(fields: &mut impl Iterator<Item = &'a str>) -> Result<T, String>
where
    T::Err: Display,
{
    field(fields)?
        .parse()
        .map_err(|error: T::Err| error.to_string())
}
fn hex(text: &str) -> Result<Vec<u8>, String> {
    let chunks = text.as_bytes().as_chunks::<2>();
    if !chunks.1.is_empty()
        || chunks
            .0
            .iter()
            .flatten()
            .any(|byte| !matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("noncanonical hexadecimal bytes".into());
    }
    chunks
        .0
        .iter()
        .map(|pair| {
            let word = std::str::from_utf8(pair).map_err(|error| error.to_string())?;
            u8::from_str_radix(word, 16).map_err(|error| error.to_string())
        })
        .collect()
}
fn digest<'a>(fields: &mut impl Iterator<Item = &'a str>) -> Result<[u8; 32], String> {
    hex(field(fields)?)?
        .try_into()
        .map_err(|_| "invalid digest length".into())
}

struct Capture {
    image: LoadedImage,
    profile: Profile,
    request_ns: u64,
    expiry_ns: u64,
    arrival_ns: Option<u64>,
    raw: Vec<u8>,
    ended: bool,
}

impl Capture {
    fn request<'a>(key: Key, fields: &mut impl Iterator<Item = &'a str>) -> Result<Self, String> {
        let chip = match field(fields)? {
            "ipq5332" => Chip::Ipq5332,
            "qcn6432" => Chip::Qcn6432,
            _ => return Err("unknown physical chip".into()),
        };
        let request_ns = number(fields)?;
        let expiry_ns = number(fields)?;
        if expiry_ns <= request_ns {
            return Err("invalid original deadline".into());
        }
        let image = LoadedImage {
            boot: key.boot(),
            chip,
            loadable_segments: number(fields)?,
            file_bytes: number(fields)?,
            metadata_digest: digest(fields)?,
            payload_digest: digest(fields)?,
        };
        let profile = Profile::from_loaded_image(key.boot(), chip, &image)
            .map_err(|error| format!("unqualified image: {error:?}"))?;
        Ok(Self {
            image,
            profile,
            request_ns,
            expiry_ns,
            arrival_ns: None,
            raw: Vec::with_capacity(TLV_BYTES),
            ended: false,
        })
    }

    fn observe<'a>(
        &mut self,
        kind: &str,
        fields: &mut impl Iterator<Item = &'a str>,
    ) -> Result<(), String> {
        if self.ended {
            return Err("record after capture end".into());
        }
        match kind {
            "report" => {
                let arrival = number(fields)?;
                let len: usize = number(fields)?;
                if self.arrival_ns.is_some()
                    || arrival < self.request_ns
                    || arrival >= self.expiry_ns
                    || len != TLV_BYTES
                {
                    return Err("invalid or duplicate terminal report".into());
                }
                self.arrival_ns = Some(arrival);
            }
            "raw" => {
                let offset: usize = number(fields)?;
                let bytes = hex(field(fields)?)?;
                if self.arrival_ns.is_none()
                    || offset != self.raw.len()
                    || bytes.is_empty()
                    || bytes.len() > 64
                    || self.raw.len() + bytes.len() > TLV_BYTES
                {
                    return Err("invalid original raw extent".into());
                }
                self.raw.extend(bytes);
            }
            "end" => {
                if self.arrival_ns.is_none() || self.raw.len() != TLV_BYTES {
                    return Err("incomplete original report".into());
                }
                self.ended = true;
            }
            _ => return Err(format!("unknown record kind: {kind}")),
        }
        Ok(())
    }

    fn report(&self, key: Key) -> Result<Report<'_>, String> {
        if !self.ended {
            return Err("missing capture end".into());
        }
        let context = Context {
            radio: Radio {
                boot: key.boot(),
                firmware_pdev: key.pdev,
            },
            chip: self.image.chip,
            phy: None,
            board: None,
            configuration: None,
            calibration: None,
            stamp: Stamp {
                clock: Clock {
                    domain: key.device,
                    hz: HZ,
                },
                ticks: self.arrival_ns.ok_or("missing arrival")?,
            },
        };
        Report::decode(self.profile, context, &self.raw).map_err(|error| format!("{error:?}"))
    }
}

fn replay(log: &str) -> Result<BTreeMap<Key, Capture>, String> {
    let mut captures = BTreeMap::<Key, Capture>::new();
    for (line_no, line) in log.lines().enumerate() {
        let Some((_, record)) = line.split_once(MARKER) else {
            continue;
        };
        let mut fields = record.split_ascii_whitespace();
        let kind = field(&mut fields)?;
        let key = Key::parse(&mut fields)?;
        if kind == "request" {
            if captures.keys().any(|old| old.device == key.device) {
                return Err("duplicate physical member request".into());
            }
            captures.insert(key, Capture::request(key, &mut fields)?);
        } else {
            captures
                .get_mut(&key)
                .ok_or_else(|| format!("unmatched record on line {}", line_no + 1))?
                .observe(kind, &mut fields)?;
        }
        if fields.next().is_some() {
            return Err(format!("extra field on line {}", line_no + 1));
        }
    }
    // A complete Wave7 qualification requires both original physical
    // members, not two responses from the same chip or one partial result.
    if captures.len() != 2
        || !captures
            .values()
            .any(|capture| capture.image.chip == Chip::Ipq5332)
        || !captures
            .values()
            .any(|capture| capture.image.chip == Chip::Qcn6432)
    {
        return Err("both distinct Wave7 members required".into());
    }
    for (key, capture) in &captures {
        capture.report(*key)?;
    }
    Ok(captures)
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [path] = args.as_slice() else {
        return Err("usage: calibration_native_capture SEALED_KERNEL_LOG".into());
    };
    let log = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    for (key, capture) in replay(&log)? {
        let report = capture.report(key)?;
        println!(
            "{:?} {:?} cookie={} request_ns={} arrival_ns={} raw_bytes={}",
            key,
            report.profile,
            key.cookie,
            capture.request_ns,
            report.context.stamp.ticks,
            report.raw().len()
        );
        for group in report.groups() {
            println!("  {:?}: {} emitted rows", group.kind, group.rows().len());
            for row in group.rows() {
                println!("    {row:?}");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    const IPQ: &[u8] = include_bytes!("../tests/support/calibration-wbe-ipq5332.bin");
    const QCN: &[u8] = include_bytes!("../tests/support/calibration-wbe-qcn6432.bin");

    fn emit(
        log: &mut String,
        dev: u32,
        chip: &str,
        len: u32,
        metadata: &str,
        payload: &str,
        frame: &[u8],
    ) -> std::fmt::Result {
        let raw = &frame[16..];
        writeln!(
            log,
            "[ 1.0] WR_CAL1 request {dev} 1 1 1 {chip} 100 3000000100 1 {len} {metadata} {payload}"
        )?;
        writeln!(log, "[ 1.1] WR_CAL1 report {dev} 1 1 1 200 {}", raw.len())?;
        for (index, chunk) in raw.chunks(64).enumerate() {
            write!(log, "[ 1.1] WR_CAL1 raw {dev} 1 1 1 {} ", index * 64)?;
            for byte in chunk {
                write!(log, "{byte:02x}")?;
            }
            writeln!(log)?;
        }
        writeln!(log, "[ 1.2] WR_CAL1 end {dev} 1 1 1")
    }

    fn original() -> Result<String, std::fmt::Error> {
        let mut log = String::new();
        emit(
            &mut log,
            1,
            "ipq5332",
            5_760_288,
            "e1b51d636d3bec8e4e78b4f2cf28739c0a7c07c60dff11a382a15520e5eaac23",
            "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
            IPQ,
        )?;
        emit(
            &mut log,
            2,
            "qcn6432",
            6_281_200,
            "33b224ad0821ca4b23581d080e800124fa335df5a814673cdf2adcc347a632f1",
            "5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1",
            QCN,
        )?;
        Ok(log)
    }

    #[test]
    fn replay_both_original_target_payloads_with_distinct_boots() -> Result<(), String> {
        // Original reference-driver TLVs, with synthetic native receipt
        // records solely to exercise the content parser.
        let log = original().map_err(|error| error.to_string())?;
        let captures = replay(&log)?;
        for (key, capture) in captures {
            let report = capture.report(key)?;
            let expected = match capture.image.chip {
                Chip::Ipq5332 => &IPQ[16..],
                Chip::Qcn6432 => &QCN[16..],
            };
            assert_eq!(report.raw(), expected);
            assert_eq!(
                report
                    .groups()
                    .map(|group| group.rows().len())
                    .collect::<Vec<_>>(),
                [0, 8, 0, 1]
            );
        }
        Ok(())
    }

    #[test]
    fn reject_missing_duplicate_late_or_misattributed_records() -> Result<(), String> {
        let log = original().map_err(|error| error.to_string())?;
        for (old, new) in [
            ("WR_CAL1 end 1 1 1 1", "WR_CAL1 end 2 1 1 1"),
            ("WR_CAL1 raw 1 1 1 1 64 ", "WR_CAL1 raw 1 1 1 1 0 "),
            ("WR_CAL1 raw 1 1 1 1 64 ", "WR_CAL1 raw 1 2 1 1 64 "),
            (
                "WR_CAL1 report 1 1 1 1 200 ",
                "WR_CAL1 report 1 1 1 1 3000000100 ",
            ),
            ("WR_CAL1 end 1 1 1 1", ""),
            (
                "e1b51d636d3bec8e4e78b4f2cf28739c0a7c07c60dff11a382a15520e5eaac23",
                "33b224ad0821ca4b23581d080e800124fa335df5a814673cdf2adcc347a632f1",
            ),
        ] {
            assert!(replay(&log.replacen(old, new, 1)).is_err(), "{old}");
        }
        // Arbitrarily interleaved records from two members retain independent
        // identity even though both opaque cookies and pdev values are equal.
        let mut first = Vec::new();
        let mut second = Vec::new();
        for line in log.lines() {
            if line
                .split_once(MARKER)
                .is_some_and(|(_, record)| record.split_ascii_whitespace().nth(1) == Some("1"))
            {
                first.push(line);
            } else {
                second.push(line);
            }
        }
        assert_eq!(first.len(), second.len());
        let interleaved = first
            .into_iter()
            .zip(second)
            .flat_map(|(a, b)| [a, b])
            .collect::<Vec<_>>()
            .join("\n");
        assert!(replay(&interleaved).is_ok());
        Ok(())
    }
}
