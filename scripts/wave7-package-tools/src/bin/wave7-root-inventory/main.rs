// SPDX-License-Identifier: GPL-2.0-only
//! Compare actual `OpenWrt` roots and verify installed package payloads.
mod inventory;

use inventory::{Result, digest, inventory, root, verify_payload};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    env,
    fs::{File, OpenOptions},
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

fn write_report(path: &Path, report: &Value) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    serde_json::to_writer_pretty(&mut file, report)?;
    writeln!(file)?;
    Ok(())
}

fn compare(replayed: &Path, image: &Path, report: &Path) -> Result<bool> {
    let expected = inventory(replayed)?;
    let actual = inventory(image)?;
    let names: BTreeSet<_> = expected.keys().chain(actual.keys()).collect();
    let differences: Vec<_> = names
        .into_iter()
        .filter(|name| expected.get(*name) != actual.get(*name))
        .map(|name| json!({"path":name,"replayed":expected.get(name),"image":actual.get(name)}))
        .collect();
    let actual_digest = digest(&actual)?;
    write_report(
        report,
        &json!({
            "replayed_entries":expected.len(), "image_entries":actual.len(),
            "replayed_inventory_sha256":digest(&expected)?, "image_inventory_sha256":actual_digest,
            "differences":differences
        }),
    )?;
    if differences.is_empty() {
        println!(
            "Exact independently replayed image root: {} entries; inventory SHA256 {actual_digest}",
            actual.len()
        );
        Ok(true)
    } else {
        for item in differences {
            eprintln!(
                "image root differs from replay: {}",
                item["path"].as_str().unwrap_or_default()
            );
        }
        Ok(false)
    }
}

fn verify_report(image: &Path, report: &Path) -> Result<bool> {
    let prior: Value = serde_json::from_reader(File::open(report)?)?;
    let entries = inventory(image)?;
    let current = digest(&entries)?;
    if prior["differences"] != json!([])
        || prior["image_entries"] != json!(entries.len())
        || prior["replayed_entries"] != json!(entries.len())
        || prior["image_inventory_sha256"] != json!(current)
        || prior["replayed_inventory_sha256"] != json!(current)
    {
        return Err(
            io::Error::other("image root no longer matches the original replay receipt").into(),
        );
    }
    println!(
        "Image root still matches replay receipt: {} entries; SHA256 {current}",
        entries.len()
    );
    Ok(true)
}

fn payload(replayed: &Path, image: &Path, report: &Path) -> Result<bool> {
    let expected = inventory(replayed)?;
    verify_payload(&root(image)?, &expected)?;
    let hash = digest(&expected)?;
    let count = expected.len();
    let files: inventory::Inventory = expected
        .into_iter()
        .filter(|(_, entry)| !entry.directory())
        .collect();
    write_report(
        report,
        &json!({"entries": count, "inventory_sha256":hash,
        "payload_files":files.len(), "files":files, "differences":[]}),
    )?;
    println!(
        "Exact installed package payload: {} files/links",
        files.len()
    );
    Ok(true)
}

fn run() -> Result<bool> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag, image, report] if flag == "--verify-report" => verify_report(Path::new(image), Path::new(report)),
        [flag, replayed, image, report] if flag == "--verify-payload" => payload(Path::new(replayed), Path::new(image), Path::new(report)),
        [replayed, image, report] => compare(Path::new(replayed), Path::new(image), Path::new(report)),
        _ => Err(io::Error::other("usage: wave7-root-inventory [--verify-payload] REPLAYED_ROOT IMAGE_ROOT REPORT | --verify-report IMAGE_ROOT REPORT").into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
