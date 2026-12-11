// SPDX-License-Identifier: GPL-2.0-only
//! Read-only Linux kmsg snapshot. The independent physical lease and
//! image admission must already be established by the campaign.

use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt as _,
};

use super::{Result, boot_id};

/// Bound the snapshot even if a continuously logging kernel never
/// reaches the end. The qualified Wave7 kernel's log buffer is 128 KiB.
pub const MAX_BYTES: usize = 32 * 1024 * 1024;
/// Linux `asm-generic/fcntl.h` on `AArch64` and the x86-64 Linux host.
const O_NONBLOCK: i32 = 0o4000;

/// Preserve the raw record stream. Only EAGAIN is a complete snapshot;
/// EOF, record loss (EPIPE), insufficient buffer and all other failures
/// must leave the capture without its final boot identity.
pub fn records(mut source: impl Read, mut output: impl Write, limit: usize) -> io::Result<()> {
    // The pinned Linux printk outbuf is PRINTK_MESSAGE_MAX = 2048.
    let mut buffer = [0; 4096];
    let mut remaining = limit;
    loop {
        match source.read(&mut buffer) {
            Ok(0) => return Err(io::Error::other("unexpected kmsg EOF")),
            Ok(count) => {
                if count > remaining {
                    return Err(io::Error::other("kmsg snapshot exceeds byte limit"));
                }
                let record = &buffer[..count];
                if record.last() != Some(&b'\n') {
                    return Err(io::Error::other("incomplete kmsg record"));
                }
                output.write_all(record)?;
                remaining -= count;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
}

pub fn snapshot(mut output: impl Write) -> Result<()> {
    const BOOT: &str = "/proc/sys/kernel/random/boot_id";
    // This program is Linux-specific; O_NONBLOCK is pinned for the
    // supported Wave7 (AArch64) and Asus (x86-64) architectures.
    if !cfg!(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    )) {
        return Err("unsupported Linux capture architecture".into());
    }
    let start = fs::read_to_string(BOOT).map_err(|e| format!("boot-start: {e}"))?;
    let start = boot_id(&start)?;
    let source = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open("/dev/kmsg")
        .map_err(|e| format!("open read-only /dev/kmsg: {e}"))?;
    writeln!(output, "boot-start={start}").map_err(|e| e.to_string())?;
    records(source, &mut output, MAX_BYTES).map_err(|e| format!("kmsg snapshot: {e}"))?;
    let end = fs::read_to_string(BOOT).map_err(|e| format!("boot-end: {e}"))?;
    let end = boot_id(&end)?;
    if start != end {
        return Err("Linux reboot during capture".into());
    }
    writeln!(output, "boot-end={end}").map_err(|e| e.to_string())?;
    output.flush().map_err(|e| e.to_string())
}
