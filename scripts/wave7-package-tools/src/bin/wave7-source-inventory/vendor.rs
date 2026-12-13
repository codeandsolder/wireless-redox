// SPDX-License-Identifier: GPL-2.0-only
use crate::{Result, file_hash, require, tree};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize)]
pub(super) struct Package {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
}

#[derive(Deserialize)]
struct Lockfile {
    package: Vec<Package>,
}

#[derive(Deserialize)]
struct Manifest {
    package: Package,
}

#[derive(Deserialize)]
pub(super) struct Checksums {
    pub package: String,
    pub files: BTreeMap<PathBuf, String>,
}

pub(super) fn lock(root: &Path) -> Result<Vec<Package>> {
    let value: Lockfile = toml::from_str(&fs::read_to_string(root.join("Cargo.lock"))?)?;
    Ok(value.package)
}

pub(super) fn crate_identity(crate_dir: &Path) -> Result<(Package, Checksums)> {
    require(tree::regular_directory(crate_dir), || {
        format!("invalid vendor crate: {}", crate_dir.display())
    })?;
    let manifest = crate_dir.join("Cargo.toml");
    let checksums = crate_dir.join(".cargo-checksum.json");
    require(
        tree::regular_file(&manifest) && tree::regular_file(&checksums),
        || {
            format!(
                "missing vendor crate manifest/checksums: {}",
                crate_dir.display()
            )
        },
    )?;
    let manifest: Manifest = toml::from_str(&fs::read_to_string(manifest)?)?;
    let checksums = serde_json::from_slice(&fs::read(checksums)?)?;
    Ok((manifest.package, checksums))
}

pub(super) fn crates(vendor: &Path) -> Result<Vec<PathBuf>> {
    let mut dirs = fs::read_dir(vendor)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    dirs.sort_unstable();
    Ok(dirs)
}

type Identity = (String, String, Option<String>);

fn counts(items: impl Iterator<Item = Identity>) -> BTreeMap<Identity, usize> {
    let mut result = BTreeMap::new();
    for item in items {
        *result.entry(item).or_default() += 1;
    }
    result
}

fn verify_vendor_files(crate_dir: &Path, checksums: &Checksums) -> Result<usize> {
    let entries = tree::entries(crate_dir)?;
    let files: BTreeSet<_> = entries
        .iter()
        .filter(|(name, metadata)| !metadata.is_dir() && *name != Path::new(".cargo-checksum.json"))
        .map(|(name, _)| name)
        .collect();
    require(files == checksums.files.keys().collect(), || {
        format!("vendored file inventory differs: {}", crate_dir.display())
    })?;
    let canonical = crate_dir.canonicalize()?;
    for (name, digest) in &checksums.files {
        let path = crate_dir.join(name);
        let mode = entries
            .get(name)
            .ok_or_else(|| std::io::Error::other("vendor checksum missing inode"))?;
        require(
            (mode.is_file() || mode.is_symlink())
                && path.is_file()
                && path.canonicalize()?.starts_with(&canonical)
                && file_hash(&path)? == *digest,
            || {
                format!(
                    "vendored file digest differs: {}/{}",
                    crate_dir.display(),
                    name.display()
                )
            },
        )?;
    }
    Ok(files.len())
}

fn verify_archive(pinned: &Path, archived: &Path) -> Result<usize> {
    let config_rel = Path::new(".cargo/config.toml");
    let config = archived.join(config_rel);
    let vendor = archived.join("vendor");
    require(
        tree::regular_directory(&archived.join(".cargo")) && tree::regular_file(&config),
        || "missing regular vendored cargo configuration",
    )?;
    require(
        tree::regular_directory(&vendor),
        || "missing regular vendor tree",
    )?;
    let count = tree::verify_tree(
        pinned,
        archived,
        |path, metadata| {
            Ok(if path == Path::new("vendor") {
                metadata.is_dir()
            } else if path == config_rel {
                metadata.is_file()
            } else if path == Path::new(".cargo") {
                metadata.is_dir()
                    && fs::read_dir(archived.join(path))?
                        .map(|entry| entry.map(|entry| entry.file_name()))
                        .collect::<std::io::Result<Vec<_>>>()?
                        == [std::ffi::OsString::from("config.toml")]
            } else {
                false
            })
        },
        Some(config_rel),
    )?;
    let settings: toml::Value = toml::from_str(&fs::read_to_string(config)?)?;
    require(
        settings
            .get("net")
            .and_then(|v| v.get("offline"))
            .and_then(toml::Value::as_bool)
            == Some(true)
            && settings
                .get("source")
                .and_then(|v| v.get("vendored-sources"))
                .and_then(|v| v.get("directory"))
                .and_then(toml::Value::as_str)
                == Some("vendor"),
        || "vendored cargo configuration does not select the local offline tree",
    )?;
    Ok(count)
}

pub(super) fn verify_dfs(
    pinned: &Path,
    archived: &Path,
    prepared: &Path,
    arch: &str,
) -> Result<()> {
    tree::validate_arch(arch)?;
    let count = verify_archive(pinned, archived)?;
    let expected = counts(
        lock(pinned)?
            .into_iter()
            .filter(|package| package.source.is_some())
            .map(|package| (package.name, package.version, package.checksum)),
    );
    let mut found = Vec::new();
    let mut verified_files = 0;
    for crate_dir in crates(&archived.join("vendor"))? {
        let (package, checksums) = crate_identity(&crate_dir)?;
        verified_files += verify_vendor_files(&crate_dir, &checksums)?;
        found.push((package.name, package.version, Some(checksums.package)));
    }
    let crate_count = found.len();
    require(
        counts(found.into_iter()) == expected,
        || "vendored crate identities differ from pinned Cargo.lock",
    )?;
    let prepared_count = tree::verify_tree(
        archived,
        prepared,
        |path, metadata| Ok(tree::packaging_output(path, metadata, arch, &["target"])),
        None,
    )?;
    println!(
        "Exact DFS vendor/prepared sources: {count} pinned paths, {crate_count} locked crates, {verified_files} vendor files, {prepared_count} prepared paths; generated outputs isolated"
    );
    Ok(())
}

#[derive(Deserialize)]
struct CargoMetadata {
    workspace_root: PathBuf,
    packages: Vec<ResolvedPackage>,
}

#[derive(Deserialize)]
struct ResolvedPackage {
    name: String,
    version: String,
    source: Option<String>,
    manifest_path: PathBuf,
}

pub(super) fn verify_metadata(archived: &Path, cargo: &Path, report: &Path) -> Result<()> {
    use serde_json::json;
    let archived = archived.canonicalize()?;
    let vendor = archived.join("vendor");
    let expected = counts(
        lock(&archived)?
            .into_iter()
            .map(|package| (package.name, package.version, package.source)),
    );
    let output = std::process::Command::new("timeout")
        .args(["--kill-after=5s", "60s"])
        .arg(cargo)
        .args(["metadata", "--locked", "--offline", "--format-version", "1"])
        .current_dir(&archived)
        .output()?;
    require(output.status.success(), || {
        format!(
            "locked offline DFS Cargo resolution failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    let metadata: CargoMetadata = serde_json::from_slice(&output.stdout)?;
    require(
        metadata.workspace_root.canonicalize()? == archived,
        || "Cargo selected a different DFS workspace",
    )?;
    let mut found = Vec::new();
    let mut packages = BTreeMap::new();
    for package in metadata.packages {
        let path = package.manifest_path.canonicalize()?;
        require(
            path.starts_with(&archived) && path.starts_with(&vendor) == package.source.is_some(),
            || format!("Cargo resolved an unadmitted manifest: {}", path.display()),
        )?;
        let relative = path.strip_prefix(&archived)?;
        let record = json!({"name":package.name, "version":package.version,"source":package.source,"manifest":relative});
        require(
            packages.insert(relative.to_path_buf(), record).is_none(),
            || "duplicate resolved Cargo manifest",
        )?;
        found.push((package.name, package.version, package.source));
    }
    require(
        counts(found.into_iter()) == expected,
        || "Cargo resolved package identities differ from the lock",
    )?;
    let packages: Vec<_> = packages.into_values().collect();
    crate::write_report(report, &packages)?;
    println!(
        "Locked offline Cargo resolution: {} exact workspace/vendor packages",
        packages.len()
    );
    Ok(())
}
