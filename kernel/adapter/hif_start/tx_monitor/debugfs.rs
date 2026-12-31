// SPDX-License-Identifier: GPL-2.0-only
//! Explicit root-only process-context diagnostic, on the actual HIF boot.
//! The WLFW registration owns the files separately from the HIF Arc to
//! avoid a self-reference. No workqueue or ordinary data-path hook.

use super::{Config, Failure, Owner, Progress, htc};
use core::{
    fmt::{self, Write},
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
};
use kernel::{
    debugfs::{Dir, File, Reader, Writer},
    prelude::*,
    str::CString,
    uaccess::UserSliceReader,
};

struct Control<P: htc::Protocol> {
    hif: Owner<P>,
    group: crate::wlfw_group::Group,
    open: AtomicBool,
}

impl<P: htc::Protocol> Writer for Control<P> {
    fn write(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.hif.tx_monitor_read(0, &mut []) {
            Ok((snapshot, _)) => {
                let last = match snapshot.last {
                    None => "none",
                    Some(Progress::Priming(_)) => "priming",
                    Some(Progress::Bound) => "bound",
                    Some(Progress::Published(_)) => "published",
                    Some(Progress::RingBusy) => "ring_busy",
                    Some(Progress::Cancelled) => "cancelled",
                    Some(Progress::Capture(_)) => "capture",
                    Some(Progress::Stopped) => "stopped",
                };
                writeln!(
                    out,
                    "boot_device={} boot_generation={} records={} bytes={} stop_requested={} stopped={} last={last}",
                    snapshot.boot.device,
                    snapshot.boot.generation,
                    snapshot.records,
                    snapshot.bytes,
                    u8::from(snapshot.stop_requested),
                    u8::from(snapshot.stopped)
                )?;
                writeln!(out, "detail={:?}", snapshot.last)
            }

            Err(error) if error == ENODEV => writeln!(
                out,
                "state=idle boot_device={} boot_generation={}",
                self.hif.boot().device,
                self.hif.boot().generation
            ),
            Err(error) => writeln!(out, "error={error:?}"),
        }
    }
}

impl<P: htc::Protocol> Reader for Control<P> {
    fn read_from_slice(&self, reader: &mut UserSliceReader) -> Result {
        if !self.open.load(Ordering::Acquire) {
            return Err(ENODEV);
        }
        let mut bytes = [0; 128];
        let length = reader.len();
        reader.read_slice(bytes.get_mut(..length).ok_or(EINVAL)?)?;
        let command = core::str::from_utf8(&bytes[..length]).map_err(|_| EINVAL)?;
        let mut words = command.split_ascii_whitespace();
        match words.next() {
            Some("start") => {
                let mut next = || {
                    words
                        .next()
                        .ok_or(EINVAL)?
                        .parse::<u32>()
                        .map_err(|_| EINVAL)
                };
                let config = Config {
                    entries: [next()?, next()?],
                    records: next()?,
                };
                if words.next().is_some() {
                    return Err(EINVAL);
                }
                self.hif.begin_tx_monitor(&self.group, config)
            }
            Some(action @ ("step" | "stop")) if words.next().is_none() => self
                .hif
                .advance_tx_monitor(&self.group, action == "stop")
                .map(|_| ())
                .map_err(|error| {
                    kernel::pr_warn!(
                        "TX monitor diagnostic boot={:?}: {error:?}\n",
                        self.hif.boot()
                    );
                    match error {
                        Failure::Resource(error) => error,
                        _ => EIO,
                    }
                }),
            _ => Err(EINVAL),
        }
    }
}

struct Evidence<P: htc::Protocol>(Owner<P>);

impl<P: htc::Protocol> Writer for Evidence<P> {
    fn write(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Snapshot the completed prefix, which is immutable even while
        // new observations append. Read in small chunks under the HIF
        // mutex, never holding it over seq_file formatting or allocation.
        let Ok((snapshot, _)) = self.0.tx_monitor_read(0, &mut []) else {
            return Ok(());
        };
        let mut bytes = [0; 256];
        let mut offset = 0;
        while offset < snapshot.bytes {
            let count = bytes.len().min(snapshot.bytes - offset);
            let (_, copied) = self
                .0
                .tx_monitor_read(offset, &mut bytes[..count])
                .map_err(|_| fmt::Error)?;
            if copied != count {
                return Err(fmt::Error);
            }
            for row in bytes[..count].chunks(32) {
                for byte in row {
                    write!(out, "{byte:02x}")?;
                }
                out.write_char('\n')?;
            }
            offset += copied;
        }
        Ok(())
    }
}

/// File handles own their backing HIF references. The original WLFW
/// registration closes writes with admission and drops files before HIF
/// release, joining debugfs callbacks without holding the HIF mutex.
pub(crate) struct Files<P: htc::Protocol> {
    control: Pin<KBox<File<Control<P>>>>,
    _evidence: Pin<KBox<File<Evidence<P>>>>,
}

impl<P: htc::Protocol> Files<P> {
    #[inline(never)]
    pub(crate) fn new(hif: &Owner<P>, group: &crate::wlfw_group::Group) -> Result<Self> {
        if !hif.uses_group(group) {
            return Err(EINVAL);
        }
        let boot = hif.boot();
        let name = CString::try_from_fmt(fmt!(
            "wireless-redox-tx-monitor-{}-{}",
            boot.device,
            boot.generation
        ))?;
        let directory = Dir::new(&name);
        let control = KBox::pin_init(
            directory.read_write_file(
                kernel::c_str!("control"),
                Control {
                    hif: hif.clone(),
                    group: group.clone(),
                    open: AtomicBool::new(true),
                },
            ),
            GFP_KERNEL,
        )?;
        let evidence = KBox::pin_init(
            directory.read_only_file(kernel::c_str!("records_hex"), Evidence(hif.clone())),
            GFP_KERNEL,
        )?;
        Ok(Self {
            control,
            _evidence: evidence,
        })
    }

    pub(crate) fn close(&self) {
        self.control.open.store(false, Ordering::Release);
    }
}
