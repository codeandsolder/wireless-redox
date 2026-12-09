// SPDX-License-Identifier: GPL-2.0-only
//! Durable, privileged DFS journal storage. The radio owner generates the state.

mod clock;

use std::fmt::Write as _;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use wireless_cfg80211::regulatory::{
    InstallationId,
    dfs_io::{MAX_FRAME, MAX_JOURNAL, Operation, RadioKey, Request, Response, Status},
    journal_installation, new_installation_journal,
};

/// A single writer to one persistent storage directory.
#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    directory: File,
    lock: File,
}

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}
fn filename(key: RadioKey) -> io::Result<String> {
    if key.0 == [0; 16] {
        return Err(invalid());
    }
    let mut name = String::with_capacity(32);
    for byte in key.0 {
        write!(name, "{byte:02x}").map_err(|_| invalid())?;
    }
    Ok(name)
}
fn owned_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != clock::uid() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(file)
}

/// Persist the directory entry chain on the backing filesystem even if
/// an earlier process created some directories and died before syncing them.
fn sync_directory_tree(root: &Path, directory: &File) -> io::Result<()> {
    let device = directory.metadata()?.dev();
    directory.sync_all()?;
    for parent in root.ancestors().skip(1) {
        if fs::metadata(parent)?.dev() != device {
            break;
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)?;
        directory.sync_all()?;
    }
    Ok(())
}

impl Drop for Store {
    fn drop(&mut self) {
        // Release ownership when this Store retires, rather than waiting
        // for every descriptor referencing the open file description to
        // close (a concurrently spawned child may briefly inherit it).
        let _ = self.lock.unlock();
    }
}

impl Store {
    /// Open a private persistent directory and hold its exclusive writer lock.
    /// The parent must already exist and be trusted. Synchronize directory
    /// provisioning before reporting successful startup, including directories
    /// left behind by a previously interrupted process.
    /// # Errors
    /// Untrusted directory, active writer, or filesystem error.
    pub fn open(root: &Path) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)?;
        let meta = directory.metadata()?;
        if !meta.is_dir() || meta.uid() != clock::uid() || meta.mode() & 0o077 != 0 {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        // The parent is trusted. Normalize relative paths only after
        // opening the original directory without following a final symlink.
        let root = root.canonicalize()?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(root.join(".lock"))?;
        lock.try_lock().map_err(io::Error::from)?;
        sync_directory_tree(&root, &directory)?;
        Ok(Self {
            root,
            directory,
            lock,
        })
    }

    /// Read and validate a committed journal; absence is distinct from corruption.
    /// # Errors
    /// Missing, damaged, untrusted or inaccessible file.
    pub fn load(&self, key: RadioKey) -> io::Result<Vec<u8>> {
        let file = owned_file(&self.root.join(filename(key)?))?;
        let mut data = Vec::new();
        file.take((MAX_JOURNAL + 1) as u64).read_to_end(&mut data)?;
        if data.len() > MAX_JOURNAL || journal_installation(&data).is_err() {
            return Err(invalid());
        }
        Ok(data)
    }

    fn replace(&self, key: RadioKey, bytes: &[u8]) -> io::Result<()> {
        let name = filename(key)?;
        let tmp = self.root.join(format!(".{name}.new"));
        // Exclusive writer lock prevents deletion of a live writer's staging file.
        match fs::remove_file(&tmp) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(tmp, self.root.join(name))?;
        self.directory.sync_all()
    }

    /// Commit only a valid journal of the same installation. Unknown history
    /// may be replaced by the radio owner's conservative recovery snapshot.
    /// # Errors
    /// Invalid or conflicting installation, or filesystem error.
    pub fn save(&self, key: RadioKey, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > MAX_JOURNAL {
            return Err(invalid());
        }
        let installation = journal_installation(bytes).map_err(|_| invalid())?;
        match self.load(key) {
            Ok(old) if journal_installation(&old).map_err(|_| invalid())? != installation => {
                return Err(invalid());
            }
            Ok(_) => (),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                ) => {}
            Err(e) => return Err(e),
        }
        self.replace(key, bytes)
    }

    /// Explicit new physical installation, only after the radio is drained.
    /// Never called automatically by daemon startup or software updates.
    /// # Errors
    /// Invalid key, random source or filesystem failure.
    pub fn install(&self, key: RadioKey) -> io::Result<InstallationId> {
        let mut id = [0; 16];
        File::open("/dev/urandom")?.read_exact(&mut id)?;
        let installation = InstallationId::new(id).ok_or_else(invalid)?;
        let mut journal = [0; 32];
        let len = new_installation_journal(installation, &mut journal).map_err(|_| invalid())?;
        self.replace(key, &journal[..len])?;
        Ok(installation)
    }

    /// Service one complete kernel request. A successful Save response is
    /// generated only after both file and directory have been synchronized.
    /// # Errors
    /// Malformed frame or inadequate output buffer.
    pub fn handle(&self, frame: &[u8], out: &mut [u8]) -> io::Result<usize> {
        let req = Request::decode(frame).map_err(|_| invalid())?;
        let result = match req.op {
            Operation::Load => self.load(req.key),
            Operation::Save => self.save(req.key, req.journal).map(|()| Vec::new()),
            Operation::Clock => Ok(Vec::new()),
        };
        let (status, journal) = match result {
            Ok(bytes) => (Status::Ok, bytes),
            Err(error) => {
                let status = match error.kind() {
                    io::ErrorKind::NotFound => Status::Missing,
                    io::ErrorKind::InvalidData => Status::Invalid,
                    _ => Status::Io,
                };
                (status, Vec::new())
            }
        };
        Response {
            id: req.id,
            status,
            clock: clock::sample(),
            journal: &journal,
        }
        .encode(out)
        .map_err(|_| invalid())
    }

    /// Serve one exclusive kernel connection until EOF or I/O error.
    /// # Errors
    /// Failed request read or complete response write.
    pub fn serve(&self, device: &mut File) -> io::Result<()> {
        let mut frame = vec![0; MAX_FRAME];
        let mut response = vec![0; MAX_FRAME];
        loop {
            let len = match device.read(&mut frame) {
                Ok(len) => len,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if len == 0 {
                return Ok(());
            }
            let len = self.handle(&frame[..len], &mut response)?;
            loop {
                match device.write(&response[..len]) {
                    Ok(written) if written == len => break,
                    Ok(_) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                    Err(error) => return Err(error),
                }
            }
        }
    }
}
