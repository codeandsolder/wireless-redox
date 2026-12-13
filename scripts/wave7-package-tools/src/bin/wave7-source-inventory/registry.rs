// SPDX-License-Identifier: GPL-2.0-only
use crate::{Result, file_hash, hash_reader, require, tree, vendor, write_report};
use flate2::read::GzDecoder;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

#[derive(Debug, PartialEq, Eq)]
enum Record {
    File { digest: String, executable: bool },
    Symlink(std::ffi::OsString),
}

type Identity = (String, String, String);

fn registry_packages(archived: &Path) -> Result<BTreeMap<Identity, String>> {
    let mut result = BTreeMap::new();
    for package in vendor::lock(archived)? {
        let Some(source) = package.source else {
            continue;
        };
        let checksum = package.checksum.unwrap_or_default();
        require(
            source.starts_with("registry+")
                && checksum.len() == 64
                && checksum
                    .bytes()
                    .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')),
            || "independent replay requires locked registry archives",
        )?;
        require(
            tree::identifier(&package.name, b"_-") && tree::identifier(&package.version, b".+-"),
            || "invalid registry package identity",
        )?;
        require(
            result
                .insert((package.name, package.version, checksum), source)
                .is_none(),
            || "ambiguous locked registry package",
        )?;
    }
    Ok(result)
}

fn find_archive(cache: &Path, basename: &str, digest: &str) -> Result<PathBuf> {
    for directory in vendor::crates(cache)? {
        let candidate = directory.join(format!("{basename}.crate"));
        if tree::regular_file(&candidate) && file_hash(&candidate)? == digest {
            return Ok(candidate);
        }
    }
    Err(io::Error::other(format!("missing exact locked registry archive: {basename}")).into())
}

fn archive_inventory(path: &Path, basename: &str) -> Result<BTreeMap<PathBuf, Record>> {
    let mut archive = tar::Archive::new(GzDecoder::new(File::open(path)?));
    let mut seen = BTreeSet::new();
    let mut original = BTreeMap::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        require(
            path.components()
                .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
                && path.starts_with(basename),
            || format!("unexpected registry archive path: {}", path.display()),
        )?;
        let relative = path.strip_prefix(basename)?.to_path_buf();
        require(seen.insert(relative.clone()), || {
            format!("duplicate registry archive path: {}", path.display())
        })?;
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        require(
            !relative.as_os_str().is_empty(),
            || "invalid registry archive root",
        )?;
        let record = if kind.is_file() {
            let executable = entry.header().mode()? & 0o111 != 0;
            Record::File {
                digest: hash_reader(&mut entry)?,
                executable,
            }
        } else if kind.is_symlink() {
            let link = entry
                .link_name()?
                .ok_or_else(|| io::Error::other("registry symlink target missing"))?;
            Record::Symlink(link.into_owned().into_os_string())
        } else {
            return Err(io::Error::other(format!(
                "unsupported registry archive inode: {}",
                path.display()
            ))
            .into());
        };
        original.insert(relative, record);
    }
    Ok(original)
}

fn retained_files(
    crate_dir: &Path,
    original: &BTreeMap<PathBuf, Record>,
    basename: &str,
) -> Result<BTreeSet<PathBuf>> {
    let mut retained = BTreeSet::new();
    for (relative, metadata) in tree::entries(crate_dir)? {
        if relative == Path::new(".cargo-checksum.json") || metadata.is_dir() {
            continue;
        }
        let path = crate_dir.join(&relative);
        let record = if metadata.is_file() {
            Record::File {
                digest: file_hash(&path)?,
                executable: metadata.mode() & 0o111 != 0,
            }
        } else if metadata.is_symlink() {
            Record::Symlink(fs::read_link(path)?.into_os_string())
        } else {
            return Err(io::Error::other(format!(
                "unsupported vendor inode: {}",
                relative.display()
            ))
            .into());
        };
        require(original.get(&relative) == Some(&record), || {
            format!(
                "vendor file differs from locked registry archive: {basename}/{}",
                relative.display()
            )
        })?;
        retained.insert(relative);
    }
    require(!retained.is_empty(), || {
        format!("empty registry vendor crate: {basename}")
    })?;
    Ok(retained)
}

pub(super) fn verify(archived: &Path, cache: &Path, report: &Path) -> Result<()> {
    let mut packages = registry_packages(archived)?;
    let mut results = Vec::new();
    let mut total_files = 0;
    for crate_dir in vendor::crates(&archived.join("vendor"))? {
        let (package, checksums) = vendor::crate_identity(&crate_dir)?;
        let key = (package.name, package.version, checksums.package);
        let source = packages.remove(&key).ok_or_else(|| {
            io::Error::other(format!(
                "unlocked or duplicate vendor crate: {}",
                crate_dir.display()
            ))
        })?;
        let (name, version, digest) = key;
        let basename = format!("{name}-{version}");
        let archive = find_archive(cache, &basename, &digest)?;
        let original = archive_inventory(&archive, &basename)?;
        let retained = retained_files(&crate_dir, &original, &basename)?;
        require(file_hash(&archive)? == digest, || {
            format!("registry archive changed during verification: {basename}")
        })?;
        total_files += retained.len();
        results.push(json!({"name":name,"version":version,"source":source,
            "archive_sha256":digest,"archive":archive,"retained_files":retained.len(),"archive_files":original.len(),
            "omitted_files":original.keys().filter(|path|!retained.contains(*path)).collect::<Vec<_>>()}));
    }
    require(
        packages.is_empty(),
        || "missing locked registry vendor crates",
    )?;
    write_report(report, &results)?;
    println!(
        "Locked registry archive payloads: {} crates, {total_files} exact retained files",
        results.len()
    );
    Ok(())
}
