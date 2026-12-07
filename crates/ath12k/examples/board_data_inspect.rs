//! Bounded offline inspection of original Wave 7 BDF/caldata pairs.
use std::{ffi::OsStr, fs::File, io::Read};

use wireless_ath12k::{
    board_data::{Image, MAX_BYTES, MergeRange, Profile},
    ce_hw::Chip,
};
use wireless_ieee80211::channel::Band;

fn read(path: &OsStr) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let limit = u64::try_from(MAX_BYTES).map_err(|error| error.to_string())? + 1;
    File::open(path)
        .map_err(|error| error.to_string())?
        .take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    Ok(bytes)
}

fn report(range: MergeRange<'_>) {
    println!(
        "{:?}: {:?} {:#x}+{:#x}",
        range.region,
        range.source,
        range.section.offset(),
        range.section.bytes().len()
    );
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [chip, board, tail @ ..] = args.as_slice() else {
        return Err("usage: board_data_inspect IPQ5332|QCN6432 BOARD [CALDATA]".into());
    };
    if tail.len() > 1 {
        return Err("expected at most one calibration file".into());
    }
    let chip = match chip.to_str() {
        Some("IPQ5332") => Chip::Ipq5332,
        Some("QCN6432") => Chip::Qcn6432,
        _ => return Err("unknown chip".into()),
    };
    let board = read(board)?;
    let cal = tail.first().map(|path| read(path)).transpose()?;
    let profile = Profile::new(
        chip,
        Image::parse(&board).map_err(|error| format!("{error:?}"))?,
        cal.as_deref()
            .map(Image::parse)
            .transpose()
            .map_err(|error| format!("{error:?}"))?,
    )
    .map_err(|error| format!("{error:?}"))?;
    println!("{profile:?}");
    if let Some(policy) = profile.merge_policy() {
        println!(
            "Static merge only; reference mismatch={}",
            policy.reference_mismatch()
        );
        report(policy.crystal());
        for band in [Band::Ghz2, Band::Ghz5, Band::Ghz6] {
            if let Some(ranges) = policy.band(band) {
                println!("{band:?}");
                for range in ranges {
                    report(range);
                }
            }
        }
    } else {
        println!("No static merge (absent or zero-version calibration)");
    }
    Ok(())
}
