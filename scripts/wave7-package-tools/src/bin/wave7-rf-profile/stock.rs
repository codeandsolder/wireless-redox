// SPDX-License-Identifier: GPL-2.0-only
//! Reproduce the original integrated 2.4 GHz firmware power program.
//! Accept only the reference inventory produced by wave7-stock-rf.sh.
use super::{MAX_REVIEW, Phy, RECORD_BYTES, Result, regular, validate_factory};

#[cfg(test)]
mod tests;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read},
    path::Path,
};

pub const SCHEMA: &str = "wave7-ipq5332-stock-v2";

// Firmware names come exclusively from the supported stock image layout.
// Never use a path supplied in a private observation as an input filename.
const FIRMWARE: [&str; 31] = [
    "board.bin",
    "caldata.bin",
    "iu_fw.b00",
    "iu_fw.b01",
    "iu_fw.b02",
    "iu_fw.mbn",
    "iu_fw.mdt",
    "q6_fw0.b00",
    "q6_fw0.b01",
    "q6_fw0.b02",
    "q6_fw0.b03",
    "q6_fw0.b04",
    "q6_fw0.b05",
    "q6_fw0.b06",
    "q6_fw0.b07",
    "q6_fw0.b08",
    "q6_fw0.b09",
    "q6_fw0.b11",
    "q6_fw0.mdt",
    "q6_fw1.b00",
    "q6_fw1.b01",
    "q6_fw1.b02",
    "q6_fw1.mbn",
    "q6_fw1.mdt",
    "q6_fw2.b00",
    "q6_fw2.b01",
    "q6_fw2.b02",
    "q6_fw2.mdt",
    "qdss_trace_config.bin",
    "qdss_trace_umacnoc.bin",
    "regdb.bin",
];
const DIRECTORY: &str = "lib/firmware/ath12k/IPQ5332/hw1.0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    stock_sha256: String,
    maximum_phy: Phy,
    controller_dbm: u8,
}

fn factory(line: &str) -> Result<[u8; 12]> {
    let text = line
        .strip_prefix("factory=")
        .ok_or("missing stock factory record")?;
    if text.len() != 24 || !text.is_ascii() {
        return Err("invalid factory record length".into());
    }
    let mut record = [0; 12];
    for (out, hex) in record.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *out = u8::from_str_radix(std::str::from_utf8(hex)?, 16)?;
    }
    validate_factory(&record)?;
    Ok(record)
}

fn verify(reference: &str, root: &Path) -> Result<[u8; 12]> {
    let mut lines = reference.lines();
    if lines.next() != Some(SCHEMA) {
        return Err("wrong Wave7 observation version".into());
    }
    let key = factory(lines.next().ok_or("missing stock identity")?)?;
    if lines.next() != Some("PL ETSI 2412 20MHz 20dBm")
        || lines.next() != Some("TPC 55 40 80 2 588")
    {
        return Err("unsupported Wave7 radio or controller settings".into());
    }
    let directory = root.join(DIRECTORY);
    // Alternate board containers and device-specific calibration files
    // take priority over the standalone files on both driver paths.
    for entry in directory.read_dir()? {
        let name = entry?.file_name();
        let name = name.to_str().ok_or("invalid firmware name")?;
        if name != "wave7-rf-v1.bin" && !FIRMWARE.contains(&name) {
            return Err("unobserved integrated radio firmware overlay".into());
        }
    }
    for name in FIRMWARE {
        let path = directory.join(name);
        let mut hash = Sha256::new();
        if !path.symlink_metadata()?.is_file() || io::copy(&mut regular(&path)?, &mut hash)? == 0 {
            return Err(format!("invalid stock firmware input {name}").into());
        }
        let expected = format!("{:x}  {name}", hash.finalize());
        if lines.next() != Some(&expected) {
            return Err(format!("stock firmware mismatch for {name}").into());
        }
    }
    if lines.next() != Some("complete") || lines.next().is_some() {
        return Err("incomplete or unexpected stock inventory".into());
    }
    Ok(key)
}

pub fn encode(original: &[u8], evidence: &Path, root: &Path) -> Result<[u8; RECORD_BYTES]> {
    let request: Request = serde_json::from_slice(original)?;
    let mut reference = String::new();
    let size = regular(evidence)?
        .take(MAX_REVIEW + 1)
        .read_to_string(&mut reference)?;
    if size as u64 > MAX_REVIEW
        || request.schema != SCHEMA
        || request.stock_sha256 != format!("{:x}", Sha256::digest(&reference))
        || !(1..=20).contains(&request.controller_dbm)
    {
        return Err("invalid stock power request or reference digest".into());
    }
    let key = verify(&reference, root)?;
    let mut bytes = [0; RECORD_BYTES];
    bytes[..16].copy_from_slice(b"W7RF\x02\0\x01\0PL\0\0W7\x01\0");
    bytes[5] = match request.maximum_phy {
        Phy::Ht => 1,
        Phy::He => 2,
    };
    bytes[16..28].copy_from_slice(&key);
    for (out, value) in bytes[28..44].as_chunks_mut::<4>().0.iter_mut().zip([
        i32::from(request.controller_dbm) * 100,
        2000,
        20 * 2, // mac80211 dBm to WMI PDEV half-dBm
        2,
    ]) {
        out.copy_from_slice(&value.to_le_bytes());
    }
    bytes[44..].copy_from_slice(&Sha256::digest(original));
    Ok(bytes)
}
