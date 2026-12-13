// SPDX-License-Identifier: GPL-2.0-only
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

pub(super) type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub(super) type Inventory = BTreeMap<String, Entry>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct Entry {
    mode: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hardlinks: Vec<String>,
}

impl Entry {
    pub(super) const fn directory(&self) -> bool {
        self.mode & 0o170_000 == 0o040_000
    }
}

pub(super) fn root(path: &Path) -> Result<PathBuf> {
    let path = path.canonicalize()?;
    if path == Path::new("/") || !path.is_dir() {
        return Err(io::Error::other(format!("invalid image root: {}", path.display())).into());
    }
    Ok(path)
}

fn name(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other(format!("non-UTF-8 image path: {}", path.display())).into())
}

fn file_hash(path: &Path) -> Result<String> {
    let mut hash = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hash)?;
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) fn inventory(path: &Path) -> Result<Inventory> {
    let root = root(path)?;
    let mut pending = vec![root.clone()];
    let mut entries = BTreeMap::new();
    let mut links = BTreeMap::<(u64, u64), Vec<String>>::new();
    while let Some(directory) = pending.pop() {
        for child in fs::read_dir(directory)? {
            let path = child?.path();
            let relative = name(path.strip_prefix(&root)?)?;
            let metadata = path.symlink_metadata()?;
            let kind = metadata.file_type();
            let mut entry = Entry {
                mode: metadata.mode(),
                target: None,
                sha256: None,
                bytes: None,
                hardlinks: Vec::new(),
            };
            if kind.is_dir() {
                pending.push(path);
            } else if kind.is_symlink() {
                entry.target = Some(name(&fs::read_link(path)?)?);
            } else if kind.is_file() {
                entry.sha256 = Some(file_hash(&path)?);
                entry.bytes = Some(metadata.len());
                if metadata.nlink() > 1 {
                    links
                        .entry((metadata.dev(), metadata.ino()))
                        .or_default()
                        .push(relative.clone());
                }
            } else {
                return Err(io::Error::other(format!("unexpected image inode: {relative}")).into());
            }
            entries.insert(relative, entry);
        }
    }
    for mut group in links.into_values().filter(|group| group.len() > 1) {
        group.sort_unstable();
        for path in &group {
            let entry = entries
                .get_mut(path)
                .ok_or_else(|| io::Error::other("missing hardlink entry"))?;
            entry.hardlinks.clone_from(&group);
        }
    }
    Ok(entries)
}

/// Canonical receipt encoding: sorted JSON keys, compact separators and ASCII
/// escape sequences, including UTF-16 surrogate pairs for non-BMP scalars.
pub(super) fn digest(entries: &Inventory) -> Result<String> {
    use std::fmt::Write as _;
    let json = serde_json::to_string(&serde_json::to_value(entries)?)?;
    let mut canonical = String::new();
    for character in json.chars() {
        if character.is_ascii() && character != '\u{7f}' {
            canonical.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                write!(canonical, "\\u{unit:04x}")?;
            }
        }
    }
    Ok(format!("{:x}", Sha256::digest(canonical.as_bytes())))
}

pub(super) fn verify_payload(root: &Path, entries: &Inventory) -> Result<()> {
    for (name, entry) in entries {
        let path = root.join(name);
        let info = path.symlink_metadata()?;
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing payload parent"))?;
        if parent.canonicalize()? != parent {
            return Err(
                io::Error::other(format!("redirected installed payload parent: {name}")).into(),
            );
        }
        if entry.directory() {
            if !info.is_dir() {
                return Err(io::Error::other(format!(
                    "installed payload directory differs: {name}"
                ))
                .into());
            }
            continue;
        }
        if entry.mode != info.mode() {
            return Err(io::Error::other(format!("installed payload mode differs: {name}")).into());
        }
        if let Some(target) = &entry.target {
            if fs::read_link(path)?.as_os_str() != std::ffi::OsStr::new(target) {
                return Err(
                    io::Error::other(format!("installed payload link differs: {name}")).into(),
                );
            }
        } else {
            if entry.sha256.as_deref() != Some(&file_hash(&path)?)
                || entry.bytes != Some(info.len())
            {
                return Err(
                    io::Error::other(format!("installed payload bytes differ: {name}")).into(),
                );
            }
            for link in &entry.hardlinks {
                let other = root.join(link).symlink_metadata()?;
                if (info.dev(), info.ino()) != (other.dev(), other.ino()) {
                    return Err(io::Error::other(format!(
                        "installed payload hardlink differs: {name}"
                    ))
                    .into());
                }
            }
        }
    }
    Ok(())
}
