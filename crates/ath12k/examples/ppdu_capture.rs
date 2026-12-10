//! Inspect original physical PPDU captures without inferring completion or rates.

use std::{fs::File, io::Read};

use wireless_ath12k::ppdu_telemetry::{
    Profile,
    capture::{Capture, MAX_BYTES},
};

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [profile, path] = args.as_slice() else {
        return Err("usage: ppdu_capture backports|acer-stock CAPTURE".into());
    };
    let profile = match profile.to_str() {
        Some("backports") => Profile::Backports,
        Some("acer-stock") => Profile::AcerStock,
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
    let mut failures = 0_u64;
    for (index, record) in capture.iter().enumerate() {
        println!(
            "record={index} chip={:?} boottime_ns={} bytes={}",
            record.chip,
            record.boottime_ns,
            record.bytes.len()
        );
        match record.report(profile) {
            Ok(report) => {
                println!(
                    "  header={:?} marker_bytes={} trailing_bytes={}",
                    report.header(),
                    report.marker_tail().len(),
                    report.trailing().len()
                );
                for record in report.iter() {
                    println!(
                        "  tag={} bytes={} value={:?}",
                        record.tlv.tag(),
                        record.tlv.value.len(),
                        record.value
                    );
                }
            }
            Err(error) => {
                println!("  decode_error={error:?}");
                failures += 1;
            }
        }
    }
    if !stats.lossless() || stats.records == 0 || failures != 0 {
        return Err(format!(
            "incomplete or undecodable capture: {stats:?}, {failures} decode failures"
        ));
    }
    Ok(())
}
