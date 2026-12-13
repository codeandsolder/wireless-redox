// SPDX-License-Identifier: GPL-2.0-only
//! Exercise root and payload admission through the actual command line.
use serde_json::Value;
use std::{
    fs, io,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
    process::{Command, Output},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn run(args: &[&Path]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_wave7-root-inventory"))
        .args(args)
        .output()?)
}

fn success(output: &Output) -> Result<()> {
    if !output.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&output.stderr).into_owned()).into());
    }
    Ok(())
}

fn make_root(root: &Path) -> Result<()> {
    fs::create_dir_all(root.join("bin"))?;
    fs::write(root.join("bin/program"), b"original executable")?;
    fs::set_permissions(root.join("bin/program"), fs::Permissions::from_mode(0o755))?;
    fs::hard_link(root.join("bin/program"), root.join("bin/alias"))?;
    symlink("program", root.join("bin/link"))?;
    fs::write(root.join("bin/ż😀"), b"unicode")?;
    Ok(())
}

#[test]
fn exact_replay_and_late_mutations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let replayed = dir.path().join("replayed");
    let actual = dir.path().join("actual");
    let report = dir.path().join("report.json");
    make_root(&replayed)?;
    make_root(&actual)?;
    success(&run(&[&replayed, &actual, &report])?)?;
    let value: Value = serde_json::from_slice(&fs::read(&report)?)?;
    assert_eq!(value["image_entries"], 5);
    assert_eq!(
        value["image_inventory_sha256"],
        value["replayed_inventory_sha256"]
    );
    success(&run(&[Path::new("--verify-report"), &actual, &report])?)?;
    fs::write(actual.join("bin/program"), b"changed")?;
    assert!(
        !run(&[Path::new("--verify-report"), &actual, &report])?
            .status
            .success()
    );
    let difference = dir.path().join("difference.json");
    assert!(!run(&[&replayed, &actual, &difference])?.status.success());
    let diff: Value = serde_json::from_slice(&fs::read(difference)?)?;
    assert_eq!(diff["differences"][0]["path"], "bin/alias");
    assert_eq!(diff["differences"][1]["path"], "bin/program");
    Ok(())
}

#[test]
fn package_payload_retains_inode_and_link_identity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let replayed = dir.path().join("replayed");
    let actual = dir.path().join("actual");
    make_root(&replayed)?;
    make_root(&actual)?;
    fs::write(actual.join("bin/unrelated"), b"from another package")?;
    let verify = |label: &str| {
        run(&[
            Path::new("--verify-payload"),
            &replayed,
            &actual,
            &dir.path().join(label),
        ])
    };
    success(&verify("valid.json")?)?;
    fs::remove_file(actual.join("bin/alias"))?;
    fs::copy(actual.join("bin/program"), actual.join("bin/alias"))?;
    assert!(!verify("broken-hardlink.json")?.status.success());
    fs::remove_file(actual.join("bin/alias"))?;
    fs::hard_link(actual.join("bin/program"), actual.join("bin/alias"))?;
    fs::remove_file(actual.join("bin/link"))?;
    symlink("./program", actual.join("bin/link"))?;
    assert!(!verify("different-link.json")?.status.success());
    fs::remove_file(actual.join("bin/link"))?;
    symlink("program", actual.join("bin/link"))?;
    fs::set_permissions(
        actual.join("bin/program"),
        fs::Permissions::from_mode(0o644),
    )?;
    assert!(!verify("different-mode.json")?.status.success());
    fs::set_permissions(
        actual.join("bin/program"),
        fs::Permissions::from_mode(0o755),
    )?;
    fs::rename(actual.join("bin"), dir.path().join("elsewhere"))?;
    symlink(dir.path().join("elsewhere"), actual.join("bin"))?;
    assert!(!verify("redirected-directory.json")?.status.success());
    Ok(())
}
