// SPDX-License-Identifier: GPL-2.0-only
//! Bind prepared native `OpenWrt` package sources to a verified Git archive.
mod registry;
mod tree;
mod vendor;

use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn require<D: std::fmt::Display>(condition: bool, reason: impl FnOnce() -> D) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(reason().to_string()).into())
    }
}

fn hash_reader(reader: &mut impl Read) -> Result<String> {
    let mut hash = Sha256::new();
    io::copy(reader, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

fn file_hash(path: &Path) -> Result<String> {
    hash_reader(&mut File::open(path)?)
}

fn write_report(path: &Path, report: &impl serde::Serialize) -> Result<()> {
    let mut file = File::create(path)?;
    serde_json::to_writer_pretty(&mut file, report)?;
    writeln!(file)?;
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, archived, cache, report] if mode == "dfs-registry" => registry::verify(Path::new(archived),Path::new(cache),Path::new(report)),
        [mode, archived, cargo, report] if mode == "dfs-metadata" => vendor::verify_metadata(Path::new(archived),Path::new(cargo),Path::new(report)),
        [mode,pinned,archived,prepared,arch] if mode == "dfs" => vendor::verify_dfs(Path::new(pinned),Path::new(archived),Path::new(prepared),arch),
        [pinned,prepared,module,arch] => tree::verify(Path::new(pinned),Path::new(prepared),module,arch),
        _ => Err(io::Error::other("usage: wave7-source-inventory PINNED PREPARED MODULE ARCH | dfs PINNED ARCHIVED PREPARED ARCH | dfs-metadata ARCHIVED CARGO REPORT | dfs-registry ARCHIVED CACHE REPORT").into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Wave7 source inventory: {error}");
            ExitCode::FAILURE
        }
    }
}
