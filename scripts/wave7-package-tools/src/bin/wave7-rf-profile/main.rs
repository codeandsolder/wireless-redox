// SPDX-License-Identifier: GPL-2.0-only
//! Package a reviewed IPQ5332 RF envelope for exactly one Wave7.
//! This does not derive power or gain from a regulatory limit or telemetry.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    env,
    error::Error,
    fs::File,
    io::{self, Read, Write},
    path::Path,
};
use tempfile::NamedTempFile;

#[cfg(test)]
mod tests;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const RECORD_BYTES: usize = 76;
const MAX_REVIEW: u64 = 16 * 1024;

#[derive(Deserialize)]
enum Phy {
    #[serde(rename = "HT20")]
    Ht,
    #[serde(rename = "HE20")]
    He,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    schema: String,
    reviewer: String,
    measurements_sha256: String,
    factory_record: [u8; 12],
    country: String,
    channel: u8,
    maximum_phy: Phy,
    conducted_mbm: i32,
    eirp_mbm: i32,
    antenna_gain_mbi: i32,
    eirp_gain_mb: i32,
    covers_all_transmit_states: bool,
}

impl Review {
    fn validate(&self, evidence: &str) -> Result<()> {
        if self.schema != "wave7-ipq5332-rf-v1"
            || self.reviewer.trim().is_empty()
            || !self.covers_all_transmit_states
            || self.measurements_sha256 != evidence
        {
            return Err("unreviewed or inconsistent RF evidence".into());
        }
        let (first, second) = self.factory_record.split_at(6);
        if first == second
            || [first, second]
                .iter()
                .any(|mac| mac[0].trailing_zeros() < 2 || mac.iter().all(|&b| b == 0))
        {
            return Err("expected two distinct factory unicast addresses".into());
        }
        if self.country.len() != 2
            || !self.country.as_bytes().iter().all(u8::is_ascii_uppercase)
            || !(1..=13).contains(&self.channel)
        {
            return Err("expected an uppercase alpha2 and integrated channel 1 through 13".into());
        }
        if !(1..=6350).contains(&self.conducted_mbm)
            || !(1..=6350).contains(&self.eirp_mbm)
            || !(0..=self.eirp_gain_mb).contains(&self.antenna_gain_mbi)
            || self.eirp_gain_mb >= self.eirp_mbm
        {
            return Err("power or gain outside the Wave7 encoding bounds".into());
        }
        Ok(())
    }

    fn encode(original: &[u8], evidence: &str) -> Result<[u8; RECORD_BYTES]> {
        let review: Self = serde_json::from_slice(original)?;
        review.validate(evidence)?;
        let mut bytes = [0; RECORD_BYTES];
        bytes[..5].copy_from_slice(b"W7RF\x01");
        bytes[5] = match review.maximum_phy {
            Phy::Ht => 1,
            Phy::He => 2,
        };
        bytes[6] = review.channel;
        bytes[8..10].copy_from_slice(review.country.as_bytes());
        bytes[12..16].copy_from_slice(b"W7\x01\0");
        bytes[16..28].copy_from_slice(&review.factory_record);
        for (out, value) in bytes[28..44].as_chunks_mut::<4>().0.iter_mut().zip([
            review.conducted_mbm,
            review.eirp_mbm,
            review.antenna_gain_mbi,
            review.eirp_gain_mb,
        ]) {
            out.copy_from_slice(&value.to_le_bytes());
        }
        bytes[44..].copy_from_slice(&Sha256::digest(original));
        Ok(bytes)
    }
}

fn regular(path: &Path) -> Result<File> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err("expected a regular file".into());
    }
    Ok(file)
}

fn package(review: &Path, measurements: &Path, output: &Path) -> Result<String> {
    let mut original = Vec::new();
    if regular(review)?
        .take(MAX_REVIEW + 1)
        .read_to_end(&mut original)? as u64
        > MAX_REVIEW
    {
        return Err("RF review exceeds 16 KiB".into());
    }
    let mut hash = Sha256::new();
    if io::copy(&mut regular(measurements)?, &mut hash)? == 0 {
        return Err("empty RF measurements".into());
    }
    let record = Review::encode(&original, &format!("{:x}", hash.finalize()))?;
    let mut temp = NamedTempFile::new_in(output.parent().ok_or("missing output directory")?)?;
    temp.write_all(&record)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(output)?;
    Ok(format!("{:x}", Sha256::digest(record)))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [review, measurements, output] = args.as_slice() else {
        return Err("usage: wave7-rf-profile REVIEW.json MEASUREMENTS OUTPUT_NEW".into());
    };
    let digest = package(review.as_ref(), measurements.as_ref(), output.as_ref())?;
    println!("{digest}");
    Ok(())
}
