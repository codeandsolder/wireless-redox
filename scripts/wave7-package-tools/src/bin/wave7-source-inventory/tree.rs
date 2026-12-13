// SPDX-License-Identifier: GPL-2.0-only
use crate::{Result, file_hash, require};
use std::{
    collections::BTreeMap,
    fs::{self, Metadata},
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) fn entries(root: &Path) -> Result<BTreeMap<PathBuf, Metadata>> {
    let mut result = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for child in fs::read_dir(dir)? {
            let path = child?.path();
            let relative = path.strip_prefix(root)?.to_path_buf();
            let metadata = path.symlink_metadata()?;
            if metadata.is_dir() {
                pending.push(path);
            }
            result.insert(relative, metadata);
        }
    }
    Ok(result)
}

pub(super) fn regular_directory(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|metadata| metadata.is_dir())
}

pub(super) fn regular_file(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file())
}

fn compare_entry(
    pinned: &Path,
    prepared: &Path,
    name: &Path,
    original: &Metadata,
    extended: Option<&Path>,
) -> Result<()> {
    let path = prepared.join(name);
    let actual = path.symlink_metadata().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::other(format!("missing prepared source: {}", name.display()))
        } else {
            error
        }
    })?;
    require(original.file_type() == actual.file_type(), || {
        format!("prepared source inode kind differs: {}", name.display())
    })?;
    let old = pinned.join(name);
    if original.is_file() {
        require(original.mode() & 0o100 == actual.mode() & 0o100, || {
            format!("prepared source executable bit differs: {}", name.display())
        })?;
        if extended == Some(name) {
            let mut prefix = fs::read(old)?;
            if !prefix.is_empty() {
                prefix.push(b'\n');
            }
            require(fs::read(path)?.starts_with(&prefix), || {
                format!(
                    "vendored config did not retain original contents: {}",
                    name.display()
                )
            })?;
        } else {
            require(file_hash(&old)? == file_hash(&path)?, || {
                format!("prepared source bytes differ: {}", name.display())
            })?;
        }
    } else if original.is_symlink() {
        require(
            fs::read_link(old)?.as_os_str() == fs::read_link(path)?.as_os_str(),
            || format!("prepared source symlink differs: {}", name.display()),
        )?;
    } else {
        require(original.is_dir(), || {
            format!("unsupported pinned source inode: {}", name.display())
        })?;
    }
    Ok(())
}

pub(super) fn verify_tree(
    pinned: &Path,
    prepared: &Path,
    extra: impl Fn(&Path, &Metadata) -> Result<bool>,
    extended: Option<&Path>,
) -> Result<usize> {
    require(
        regular_directory(pinned) && regular_directory(prepared),
        || "regular pinned and prepared source roots required",
    )?;
    let expected = entries(pinned)?;
    for (name, original) in &expected {
        compare_entry(pinned, prepared, name, original, extended)?;
    }
    let mut pending = vec![prepared.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for child in fs::read_dir(dir)? {
            let path = child?.path();
            let relative = path.strip_prefix(prepared)?;
            let metadata = path.symlink_metadata()?;
            if expected.contains_key(relative) {
                if metadata.is_dir() {
                    pending.push(path);
                }
            } else {
                require(extra(relative, &metadata)?, || {
                    format!("unexpected prepared source entry: {}", relative.display())
                })?;
            }
        }
    }
    Ok(expected.len())
}

pub(super) fn identifier(value: &str, extra: &[u8]) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || extra.contains(&byte))
}

pub(super) fn validate_arch(arch: &str) -> Result<()> {
    require(identifier(arch, b"_+-"), || "invalid package architecture")
}

fn kbuild_output(mut name: &str, module: &str) -> bool {
    if let Some(inner) = name.strip_prefix('.').and_then(|s| s.strip_suffix(".cmd")) {
        name = inner;
    }
    matches!(
        name,
        "Module.symvers" | "modules.order" | ".module-common.o"
    ) || [".mod", ".mod.c", ".mod.o", ".ko"]
        .iter()
        .any(|suffix| name.strip_suffix(suffix) == Some(module))
        || name
            .strip_suffix(".o")
            .is_some_and(|stem| identifier(stem, b"_"))
        || name
            .strip_prefix("libwireless_")
            .and_then(|stem| stem.strip_suffix(".rmeta"))
            .is_some_and(|stem| identifier(stem, b"_"))
}

pub(super) fn packaging_output(
    path: &Path,
    metadata: &Metadata,
    arch: &str,
    additional: &[&str],
) -> bool {
    if path.parent() != Some(Path::new("")) {
        return false;
    }
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if metadata.is_dir() {
        return matches!(name, ".pkgdir" | "ipkg-install")
            || name == format!("apk-{arch}")
            || name == format!("ipkg-{arch}")
            || additional.contains(&name);
    }
    if !metadata.is_file() {
        return false;
    }
    if matches!(
        name,
        ".built"
            | ".built_check"
            | "version.date"
            | "Module.symvers.tmp"
            | ".dep_files"
            | ".autoremove"
    ) {
        return true;
    }
    name.strip_prefix(".prepared_")
        .or_else(|| name.strip_prefix(".configured_"))
        .is_some_and(|suffix| {
            let hash = suffix.strip_suffix("_check").unwrap_or(suffix);
            !hash.is_empty()
                && hash
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f' | b'_'))
        })
}

pub(super) fn verify(pinned: &Path, prepared: &Path, module: &str, arch: &str) -> Result<()> {
    require(
        module
            .strip_prefix("wireless_")
            .is_some_and(|suffix| identifier(suffix, b"_")),
        || "invalid module",
    )?;
    validate_arch(arch)?;
    let count = verify_tree(
        pinned,
        prepared,
        |path, metadata| {
            Ok(packaging_output(path, metadata, arch, &[])
                || (path.parent() == Some(Path::new("kernel/production/ath12k"))
                    && metadata.is_file()
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| kbuild_output(name, module))))
        },
        None,
    )?;
    println!("Exact prepared source inventory: {count} original paths; generated outputs isolated");
    Ok(())
}
