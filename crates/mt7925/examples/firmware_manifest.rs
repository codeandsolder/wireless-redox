// SPDX-License-Identifier: GPL-2.0-only
//! Dry-run vendor firmware manifest validation using the native parser.
use std::{env, fs, path::PathBuf};
use wireless_mt7925::firmware::{Patch, Ram};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let ram_path = PathBuf::from(args.next().ok_or("RAM image path required")?);
    let patch_path = PathBuf::from(args.next().ok_or("patch image path required")?);
    if args.next().is_some() {
        return Err("expected exactly two uncompressed firmware image paths".into());
    }
    let ram_bytes = fs::read(ram_path)?;
    let patch_bytes = fs::read(patch_path)?;
    let ram = Ram::parse(&ram_bytes).map_err(|error| format!("{error:?}"))?;
    let patch = Patch::parse(&patch_bytes).map_err(|error| format!("{error:?}"))?;
    let mut download_bytes = 0;
    let mut host_bytes = 0;
    let mut regions = 0;
    for region in ram.regions() {
        regions += 1;
        if region.downloadable() {
            download_bytes += region.bytes.len();
        } else {
            host_bytes += region.bytes.len();
        }
    }
    println!(
        "RAM: {regions} regions, {download_bytes} download bytes, {host_bytes} host-only bytes, {} trailing metadata bytes",
        ram.trailing_metadata().len()
    );
    let patch_regions = patch.regions().count();
    let patch_download: usize = patch.regions().map(|region| region.bytes.len()).sum();
    println!("Patch: {patch_regions} sections, {patch_download} download bytes");
    Ok(())
}
