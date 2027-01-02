// SPDX-License-Identifier: GPL-2.0-only
//! Reproduce the original firmware power program for the qualified waveform.
//! Accept only the reference inventory produced by wave7-stock-rf.sh.
use super::{
    COMPANION_RECORD_BYTES, MAX_REVIEW, Phy, RECORD_BYTES, Result, regular, validate_factory,
};

#[cfg(test)]
mod tests;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Read},
    path::Path,
};

pub const SCHEMA: &str = "wave7-ipq5332-stock-v2";
pub const COMPANION_SCHEMA: &str = "wave7-qcn6432-stock-v3";
pub const COMPANION_WIDE_SCHEMA: &str = "wave7-qcn6432-stock-v4";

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
const COMPANION_DIRECTORY: &str = "lib/firmware/ath12k/QCN6432/hw1.0";
const COMPANION_FIRMWARE: [&str; 15] = [
    "board.bin",
    "caldata_1.bin",
    "fw_ini_cfg.bin",
    "iu_fw.b00",
    "iu_fw.b01",
    "iu_fw.b02",
    "iu_fw.mbn",
    "iu_fw.mdt",
    "q6_fw2.b00",
    "q6_fw2.b01",
    "q6_fw2.b02",
    "q6_fw2.mbn",
    "q6_fw2.mdt",
    "qdss_trace_config.bin",
    "regdb.bin",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    stock_sha256: String,
    maximum_phy: Phy,
    controller_dbm: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompanionRequest {
    schema: String,
    stock_sha256: String,
    maximum_phy: String,
    controller_dbm: u8,
    installation_environment: String,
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
    verify_firmware(&mut lines, &root.join(DIRECTORY), &FIRMWARE, "")?;
    verify_end(lines)?;
    Ok(key)
}

fn verify_firmware(
    lines: &mut std::str::Lines<'_>,
    directory: &Path,
    firmware: &[&str],
    qualifier: &str,
) -> Result<()> {
    // Alternate board containers and device-specific calibration files
    // take priority over the standalone files on both driver paths.
    for entry in directory.read_dir()? {
        let name = entry?.file_name();
        let name = name.to_str().ok_or("invalid firmware name")?;
        let is_profile = qualifier != "QCN6432/hw1.0/" && name == "wave7-rf-v1.bin";
        if !is_profile && !firmware.contains(&name) {
            return Err("unobserved radio firmware overlay".into());
        }
    }
    for name in firmware {
        let path = directory.join(name);
        let mut hash = Sha256::new();
        if !path.symlink_metadata()?.is_file() || io::copy(&mut regular(&path)?, &mut hash)? == 0 {
            return Err(format!("invalid stock firmware input {name}").into());
        }
        let expected = format!("{:x}  {qualifier}{name}", hash.finalize());
        if lines.next() != Some(&expected) {
            return Err(format!("stock firmware mismatch for {name}").into());
        }
    }
    Ok(())
}

fn verify_end(mut lines: std::str::Lines<'_>) -> Result<()> {
    if lines.next() != Some("complete") || lines.next().is_some() {
        return Err("incomplete or unexpected stock inventory".into());
    }
    Ok(())
}

fn reference(evidence: &Path, digest: &str) -> Result<String> {
    let mut reference = String::new();
    let size = regular(evidence)?
        .take(MAX_REVIEW + 1)
        .read_to_string(&mut reference)?;
    if size as u64 > MAX_REVIEW || digest != format!("{:x}", Sha256::digest(&reference)) {
        return Err("invalid stock reference digest".into());
    }
    Ok(reference)
}

pub fn encode(original: &[u8], evidence: &Path, root: &Path) -> Result<[u8; RECORD_BYTES]> {
    let request: Request = serde_json::from_slice(original)?;
    if request.schema != SCHEMA || !(1..=20).contains(&request.controller_dbm) {
        return Err("invalid stock power request".into());
    }
    let reference = reference(evidence, &request.stock_sha256)?;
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

pub fn encode_companion(
    original: &[u8],
    evidence: &Path,
    root: &Path,
) -> Result<[u8; COMPANION_RECORD_BYTES]> {
    let request: CompanionRequest = serde_json::from_slice(original)?;
    if request.installation_environment != "indoor" {
        return Err("companion requires an indoor installation".into());
    }
    let (header, waveform) = match (request.schema.as_str(), request.maximum_phy.as_str()) {
        (COMPANION_SCHEMA, "HE20") => (b"W7RF\x03\x02", "QCN6432 0x53 PL ETSI 5180 20MHz HE20"),
        (COMPANION_WIDE_SCHEMA, "HE80") => {
            (b"W7RF\x04\x03", "QCN6432 0x53 PL ETSI 5180 80MHz HE80")
        }
        _ => return Err("companion review and waveform do not match".into()),
    };
    let reference = reference(evidence, &request.stock_sha256)?;
    let mut lines = reference.lines();
    if lines.next() != Some(request.schema.as_str()) {
        return Err("wrong Wave7 observation version".into());
    }
    let key = factory(lines.next().ok_or("missing stock identity")?)?;
    if lines.next() != Some(waveform) {
        return Err("stock observation does not cover the fixed 5 GHz waveform".into());
    }
    let [reference_dbm, vdev_dbm, antenna_mbi] = numbers(lines.next(), "POWER ")?;
    let [
        domain,
        frequency,
        reg_half_dbm,
        limit_quarter_dbm,
        tx_chains,
        rates,
    ] = numbers(lines.next(), "TPC ")?;
    if lines.next() != Some("MASKS 3 3 NSS 2 2")
        || !(1..=23).contains(&reference_dbm)
        || !(i32::from(request.controller_dbm)..=reference_dbm).contains(&vdev_dbm)
        || request.controller_dbm == 0
        || antenna_mbi != 0
        || !(1..=i32::from(u16::MAX)).contains(&domain)
        || frequency != 5180
        || reg_half_dbm != reference_dbm * 2
        || limit_quarter_dbm != vdev_dbm * 4
        || tx_chains != 2
        || !(1..=4096).contains(&rates)
    {
        return Err("inconsistent companion scope, chains, antenna setting or stock power".into());
    }
    verify_firmware(
        &mut lines,
        &root.join(DIRECTORY),
        &FIRMWARE,
        "IPQ5332/hw1.0/",
    )?;
    verify_firmware(
        &mut lines,
        &root.join(COMPANION_DIRECTORY),
        &COMPANION_FIRMWARE,
        "QCN6432/hw1.0/",
    )?;
    verify_end(lines)?;
    let mut bytes = [0; COMPANION_RECORD_BYTES];
    bytes[..6].copy_from_slice(header);
    bytes[6..16].copy_from_slice(b"\x24\x01PL\x53\0W7\x01\x01");
    bytes[16..28].copy_from_slice(&key);
    // The pinned stock driver programs the mac80211 link request in half-dBm.
    // The independent firmware report above corroborates that active limit.
    for (out, value) in bytes[28..44].as_chunks_mut::<4>().0.iter_mut().zip([
        i32::from(request.controller_dbm) * 100,
        reference_dbm * 100,
        vdev_dbm * 2,
        antenna_mbi,
    ]) {
        out.copy_from_slice(&value.to_le_bytes());
    }
    bytes[44..76].copy_from_slice(&Sha256::digest(original));
    bytes[76..].copy_from_slice(&[3, 0, 0, 0, 3, 0, 0, 0]);
    Ok(bytes)
}

fn numbers<const N: usize>(line: Option<&str>, prefix: &str) -> Result<[i32; N]> {
    let mut fields = line
        .and_then(|line| line.strip_prefix(prefix))
        .ok_or("missing stock numeric record")?
        .split(' ');
    let mut values = [0; N];
    for value in &mut values {
        let field = fields.next().ok_or("incomplete stock numeric record")?;
        if !field.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("non-decimal stock numeric field".into());
        }
        *value = field.parse()?;
    }
    if fields.next().is_some() {
        return Err("unexpected stock numeric field".into());
    }
    Ok(values)
}
