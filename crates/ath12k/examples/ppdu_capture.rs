//! Inspect original physical PPDU captures without inferring completion or rates.

use std::{collections::BTreeMap, fs::File, io::Read};

use wireless_ath12k::{
    ce_hw::Chip,
    ppdu_telemetry::{
        Framing, Profile, Tlv, Value,
        capture::{Capture, MAX_BYTES, Record},
    },
};

#[derive(Debug, Default)]
struct RouteSummary {
    reports: u64,
    raw_errors: u64,
    typed_errors: u64,
    trailing_bytes: u64,
    marker_bytes: u64,
    foreign_common: u64,
    foreign_ack: u64,
    inconsistent_completion: u64,
    shapes: BTreeMap<(u16, usize), u64>,
    // This is a histogram of original wire IDs, not PPDU occurrences.
    ids: BTreeMap<u32, u64>,
}

#[derive(Debug, Default)]
struct Audit {
    invalid_envelopes: u64,
    routes: BTreeMap<(u8, u8, u8), RouteSummary>,
}

const fn member(chip: Chip) -> u8 {
    match chip {
        Chip::Ipq5332 => 0,
        Chip::Qcn6432 => 1,
    }
}

impl Audit {
    fn observe(&mut self, record: Record<'_>, profile: Profile, details: bool) {
        let framing = match Framing::parse(record.bytes) {
            Ok(framing) => framing,
            Err(error) => {
                self.invalid_envelopes += 1;
                println!(
                    "invalid HTT envelope chip={:?} ns={} error={error:?}",
                    record.chip, record.boottime_ns
                );
                return;
            }
        };
        let header = framing.header;
        let route = self
            .routes
            .entry((member(record.chip), header.pdev(), header.mac()))
            .or_default();
        route.reports += 1;
        *route.ids.entry(header.ppdu).or_default() += 1;
        route.trailing_bytes += framing.trailing.len() as u64;
        if details {
            println!(
                "chip={:?} ns={} bytes={} header={header:?} trailing={}",
                record.chip,
                record.boottime_ns,
                record.bytes.len(),
                framing.trailing.len()
            );
        }

        // Raw inventory must survive any typed decode failure. Never scan
        // past an untrustworthy TLV extent to find a plausible next header.
        let mut tail = framing.payload;
        while !tail.is_empty() {
            match Tlv::parse_prefix(tail) {
                Ok((tlv, remaining)) => {
                    *route
                        .shapes
                        .entry((tlv.tag(), tlv.value.len()))
                        .or_default() += 1;
                    if details {
                        println!(
                            "  raw_tag={} bytes={} header={:#010x}",
                            tlv.tag(),
                            tlv.value.len(),
                            tlv.header
                        );
                    }
                    tail = remaining;
                    // Explicit Acer profile has a zero-length stream marker.
                    // It says nothing about PPDU lifetime or completion.
                    if profile == Profile::AcerStock && tlv.value.is_empty() {
                        break;
                    }
                }
                Err(error) => {
                    route.raw_errors += 1;
                    println!(
                        "  raw_error chip={:?} ppdu={:#010x} remaining={} error={error:?}",
                        record.chip,
                        header.ppdu,
                        tail.len()
                    );
                    break;
                }
            }
        }
        match record.report(profile) {
            Ok(report) => {
                route.marker_bytes += report.marker_tail().len() as u64;
                for record in report.iter() {
                    if details {
                        println!(
                            "  typed_tag={} bytes={} value={:?}",
                            record.tlv.tag(),
                            record.tlv.value.len(),
                            record.value
                        );
                    }
                    // Report structural observations only. A foreign ACK is
                    // evidence to investigate delayed association, not a seal.
                    match record.value {
                        Value::Common(value) if value.ppdu != header.ppdu => {
                            route.foreign_common += 1;
                        }
                        Value::AckBa(value) if value.ppdu != header.ppdu => route.foreign_ack += 1,
                        Value::Completion(value) if value.succeeded > value.tried => {
                            route.inconsistent_completion += 1;
                        }
                        _ => {}
                    }
                }
            }
            Err(error) => {
                route.typed_errors += 1;
                println!(
                    "  decode_error chip={:?} ppdu={:#010x} error={error:?}",
                    record.chip, header.ppdu
                );
            }
        }
    }

    fn print(&self) {
        println!("invalid_envelopes={}", self.invalid_envelopes);
        for (&(chip, pdev, mac), route) in &self.routes {
            let repeated_ids = route.ids.values().filter(|count| **count > 1).count();
            let repeated_reports: u64 = route.ids.values().map(|count| count - 1).sum();
            println!(
                "member={chip} pdev={pdev} mac={mac} reports={} distinct_wire_ids={} repeated_wire_ids={repeated_ids} reports_after_first_id={repeated_reports} raw_errors={} typed_errors={} trailing_bytes={} marker_bytes={} foreign_common={} foreign_ack={} inconsistent_completion={}",
                route.reports,
                route.ids.len(),
                route.raw_errors,
                route.typed_errors,
                route.trailing_bytes,
                route.marker_bytes,
                route.foreign_common,
                route.foreign_ack,
                route.inconsistent_completion
            );
            for (&(tag, len), &count) in &route.shapes {
                println!("  raw_tag={tag} bytes={len} count={count}");
            }
        }
    }

    fn failed(&self) -> bool {
        self.invalid_envelopes != 0
            || self
                .routes
                .values()
                .any(|route| route.raw_errors != 0 || route.typed_errors != 0)
    }
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [profile, path, tail @ ..] = args.as_slice() else {
        return Err(
            "usage: ppdu_capture backports|acer-stock|wave7-wbe CAPTURE [--details]".into(),
        );
    };
    let details = match tail {
        [] => false,
        [flag] if flag == "--details" => true,
        _ => return Err("expected optional --details".into()),
    };
    let profile = match profile.to_str() {
        Some("backports") => Profile::Backports,
        Some("acer-stock") => Profile::AcerStock,
        Some("wave7-wbe") => Profile::Wave7Wbe,
        _ => return Err("explicit firmware profile required".into()),
    };
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|error| error.to_string())?
        .take(u64::try_from(MAX_BYTES).map_err(|error| error.to_string())? + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    let capture = Capture::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    let stats = capture.stats();
    println!("{stats:?}");
    let mut audit = Audit::default();
    for record in capture.iter() {
        audit.observe(record, profile, details);
    }
    audit.print();
    if !stats.lossless() || stats.records == 0 || audit.failed() {
        return Err(format!("incomplete or undecodable capture: {stats:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_inventory_survives_typed_rejection_and_keeps_physical_routes_separate()
    -> Result<(), String> {
        // Original length-framed data, with undersized known rate record and
        // valid unknown tag. The same PPDU ID appears on independent chips.
        let bytes = [
            0x1d, 0x05, 0x0d, 0x00, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x40, 0, 0,
            1, 2, 3, 4, 0x77, 0x10, 0, 0, 0xaa, 0xbb, 0xcc,
        ];
        let record = Record {
            chip: Chip::Ipq5332,
            boottime_ns: 10,
            bytes: &bytes,
        };
        let mut audit = Audit::default();
        audit.observe(record, Profile::Backports, false);
        audit.observe(record, Profile::Backports, false);
        audit.observe(
            Record {
                chip: Chip::Qcn6432,
                ..record
            },
            Profile::Backports,
            false,
        );
        let first = audit.routes.get(&(0, 1, 1)).ok_or("missing first route")?;
        let second = audit.routes.get(&(1, 1, 1)).ok_or("missing second route")?;
        assert_eq!(first.reports, 2);
        assert_eq!(second.reports, 1);
        assert_eq!(first.ids.get(&0x1234_5678), Some(&2));
        assert_eq!(second.ids.get(&0x1234_5678), Some(&1));
        assert_eq!(first.shapes.get(&(0x77, 1)), Some(&2));
        assert_eq!(first.typed_errors, 2);
        assert_eq!(first.raw_errors, 0);
        assert_eq!(first.trailing_bytes, 4);
        assert!(audit.failed());
        Ok(())
    }

    #[test]
    fn stock_marker_preserves_suffix_and_does_not_invent_next_tlv() -> Result<(), String> {
        let bytes = [
            0x1d, 0x05, 0x07, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77, 0, 0, 0, 1, 2, 3,
        ];
        let mut audit = Audit::default();
        audit.observe(
            Record {
                chip: Chip::Ipq5332,
                boottime_ns: 1,
                bytes: &bytes,
            },
            Profile::AcerStock,
            false,
        );
        let route = audit.routes.get(&(0, 1, 1)).ok_or("missing route")?;
        assert_eq!(route.shapes.get(&(0x77, 0)), Some(&1));
        assert_eq!(route.marker_bytes, 7);
        assert_eq!(route.raw_errors, 0);
        assert!(!audit.failed());
        Ok(())
    }
}
