// SPDX-License-Identifier: GPL-2.0-only
//! Prepared source admission against actual filesystem mutations.
use std::{
    fs, io,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn run(pinned: &Path, prepared: &Path) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_wave7-source-inventory"))
        .args([
            pinned.as_os_str(),
            prepared.as_os_str(),
            "wireless_ath12k_native".as_ref(),
            "aarch64".as_ref(),
        ])
        .output()?)
}

fn check(pinned: &Path, prepared: &Path) -> Result<()> {
    let output = run(pinned, prepared)?;
    if !output.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&output.stderr).into_owned()).into());
    }
    Ok(())
}

fn reject(pinned: &Path, prepared: &Path, reason: &str) -> Result<()> {
    let output = run(pinned, prepared)?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
    Ok(())
}

fn fixture(root: &Path) -> Result<()> {
    fs::create_dir_all(root.join("kernel/production/ath12k"))?;
    fs::create_dir(root.join("src"))?;
    fs::write(root.join("src/main.rs"), b"pinned source")?;
    fs::set_permissions(root.join("src/main.rs"), fs::Permissions::from_mode(0o644))?;
    symlink("main.rs", root.join("src/link"))?;
    Ok(())
}

#[test]
fn allows_only_explicit_generated_output_and_exact_pinned_source() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pinned = dir.path().join("pinned");
    let prepared = dir.path().join("prepared");
    fixture(&pinned)?;
    fixture(&prepared)?;
    fs::write(
        prepared.join("kernel/production/ath12k/wireless_ath12k_native.mod.c"),
        b"generated",
    )?;
    fs::write(
        prepared.join("kernel/production/ath12k/.driver.o.cmd"),
        b"generated",
    )?;
    fs::create_dir(prepared.join(".pkgdir"))?;
    check(&pinned, &prepared)?;
    fs::write(
        prepared.join("kernel/production/ath12k/extra.mod.c"),
        b"unexpected",
    )?;
    reject(&pinned, &prepared, "unexpected prepared source entry")?;
    fs::remove_file(prepared.join("kernel/production/ath12k/extra.mod.c"))?;
    fs::write(prepared.join("src/main.rs"), b"modified")?;
    reject(&pinned, &prepared, "prepared source bytes differ")?;
    fs::write(prepared.join("src/main.rs"), b"pinned source")?;
    fs::set_permissions(
        prepared.join("src/main.rs"),
        fs::Permissions::from_mode(0o755),
    )?;
    reject(&pinned, &prepared, "prepared source executable bit differs")?;
    fs::set_permissions(
        prepared.join("src/main.rs"),
        fs::Permissions::from_mode(0o644),
    )?;
    fs::remove_file(prepared.join("src/link"))?;
    symlink("./main.rs", prepared.join("src/link"))?;
    reject(&pinned, &prepared, "prepared source symlink differs")?;
    fs::remove_file(prepared.join("src/link"))?;
    symlink("main.rs", prepared.join("src/link"))?;
    check(&pinned, &prepared)
}
