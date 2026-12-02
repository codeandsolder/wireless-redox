// SPDX-License-Identifier: GPL-2.0-only
//! Firmware download-mode stream for the pinned C reference.
use std::io::{self, Write};
use wireless_mt7925::firmware::{Patch, RamRegion};

fn patch_mode(metadata: u32) -> Result<u32, String> {
    let mut image = [0; 161];
    for (offset, value) in [
        (44, 1_u32),
        (96, 2),
        (100, 160),
        (104, 1),
        (112, 1),
        (116, metadata),
    ] {
        image[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    let patch = Patch::parse(&image).map_err(|error| format!("{error:?}"))?;
    patch
        .regions()
        .next()
        .map(|region| region.mode)
        .ok_or_else(|| "missing section".to_owned())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for features in 0..=u8::MAX {
        let region = RamRegion {
            address: 0,
            features,
            kind: 0,
            bytes: &[],
        };
        out.write_all(&region.mode().to_le_bytes())?;
    }
    for kind in 0..3 {
        for low in 0..=255 {
            out.write_all(&patch_mode((kind << 24) | low)?.to_le_bytes())?;
        }
    }
    out.write_all(&patch_mode(u32::MAX)?.to_le_bytes())?;
    out.flush()?;
    Ok(())
}
