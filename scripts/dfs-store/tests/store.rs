// SPDX-License-Identifier: GPL-2.0-only
use std::num::NonZeroU64;
use std::{
    fs, io,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use wireless_cfg80211::regulatory::{
    InstallationId,
    dfs_io::{MAX_FRAME, Operation, RadioKey, Request, Response, Status},
    journal_installation, new_installation_journal,
};
use wireless_dfs_store::Store;

static SERIAL: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> io::Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "wireless-dfs-test-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn journal(id: u8) -> io::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    new_installation_journal(
        InstallationId::new([id; 16]).ok_or(io::ErrorKind::InvalidData)?,
        &mut bytes,
    )
    .map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(bytes)
}
#[test]
fn durable_independent_journals_and_explicit_relocation() -> io::Result<()> {
    let root = Temp::new()?;
    let path = root.0.join("dfs");
    let a = RadioKey([1; 16]);
    let b = RadioKey([2; 16]);
    {
        let store = Store::open(&path)?;
        assert!(Store::open(&path).is_err());
        assert_eq!(
            store.load(a).err().map(|e| e.kind()),
            Some(io::ErrorKind::NotFound)
        );
        store.save(a, &journal(3)?)?;
        store.save(b, &journal(4)?)?;
        assert!(store.save(a, &journal(5)?).is_err());
    }
    let store = Store::open(&path)?;
    assert_eq!(store.load(a)?, journal(3)?);
    assert_eq!(store.load(b)?, journal(4)?);
    let new = store.install(a)?;
    assert_eq!(journal_installation(&store.load(a)?), Ok(new));
    assert_ne!(store.load(a)?, journal(3)?);
    assert_eq!(store.load(b)?, journal(4)?);
    Ok(())
}
#[test]
fn damaged_or_uncommitted_state_never_returns_positive_credit() -> io::Result<()> {
    let root = Temp::new()?;
    let path = root.0.join("dfs");
    let key = RadioKey([0xab; 16]);
    let store = Store::open(&path)?;
    store.save(key, &journal(3)?)?;
    let name = "ab".repeat(16);
    fs::write(path.join(format!(".{name}.new")), journal(4)?)?;
    assert_eq!(store.load(key)?, journal(3)?);
    fs::write(path.join(name), b"torn")?;
    assert_eq!(
        store.load(key).err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    assert!(store.save(key, b"invalid").is_err());
    store.save(key, &journal(5)?)?;
    assert_eq!(store.load(key)?, journal(5)?);
    Ok(())
}
#[test]
fn framed_roundtrip_acknowledges_actual_storage() -> io::Result<()> {
    let root = Temp::new()?;
    let store = Store::open(&root.0.join("dfs"))?;
    let key = RadioKey([1; 16]);
    let mut input = vec![0; MAX_FRAME];
    let mut output = vec![0; MAX_FRAME];
    let bytes = journal(3)?;
    for (serial, op, journal, status) in [
        (1, Operation::Load, &[][..], Status::Missing),
        (2, Operation::Save, bytes.as_slice(), Status::Ok),
        (3, Operation::Load, &[][..], Status::Ok),
        (4, Operation::Save, &b"bad"[..], Status::Invalid),
    ] {
        let id = NonZeroU64::new(serial).ok_or(io::ErrorKind::InvalidData)?;
        let len = Request {
            id,
            op,
            key,
            journal,
        }
        .encode(&mut input)
        .map_err(|_| io::ErrorKind::InvalidData)?;
        let len = store.handle(&input[..len], &mut output)?;
        let response = Response::decode(&output[..len]).map_err(|_| io::ErrorKind::InvalidData)?;
        assert_eq!((response.id, response.status), (id, status));
        if serial == 3 {
            assert_eq!(response.journal, bytes);
        } else {
            assert_eq!(response.journal, []);
        }
    }
    assert!(store.handle(b"truncated", &mut output).is_err());
    Ok(())
}

#[test]
fn existing_nested_provisioning_and_relative_cli_paths_keep_independent_journals() -> io::Result<()>
{
    use std::{os::unix::fs::DirBuilderExt, process::Command};

    let root = Temp::new()?;
    let parent = root.0.join("persistent");
    let path = parent.join("journal");
    // Simulate provisioning interrupted before any directory synchronization.
    fs::DirBuilder::new().mode(0o700).create(&parent)?;
    fs::DirBuilder::new().mode(0o700).create(&path)?;

    let key = RadioKey([0xa3; 16]);
    let other = RadioKey([0xb4; 16]);
    {
        let store = Store::open(&path)?;
        store.save(key, &journal(3)?)?;
    }
    // Exercise a different process opening the preexisting path relatively.
    let output = Command::new(env!("CARGO_BIN_EXE_wireless-dfs-store"))
        .current_dir(&parent)
        .args(["install", &"b4".repeat(16), "journal"])
        .output()?;
    assert!(output.status.success(), "{:?}", output.stderr);
    let store = Store::open(&path)?;
    assert_eq!(store.load(key)?, journal(3)?);
    assert!(journal_installation(&store.load(other)?).is_ok());
    Ok(())
}

#[test]
fn relative_cli_can_provision_a_new_directory() -> io::Result<()> {
    let root = Temp::new()?;
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_wireless-dfs-store"))
        .current_dir(&root.0)
        .args(["install", &"a3".repeat(16), "journal"])
        .output()?;
    assert!(output.status.success(), "{:?}", output.stderr);
    let store = Store::open(&root.0.join("journal"))?;
    assert!(journal_installation(&store.load(RadioKey([0xa3; 16]))?).is_ok());
    Ok(())
}
