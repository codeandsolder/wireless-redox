// SPDX-License-Identifier: GPL-2.0-only
//! Read-only witnesses from the original accepted, ordered HTC delivery.
//! No extra receive cursor, capability inference, or synthetic completion.
//! WR_BOOT1 records form a contiguous sequence per original boot owner.

use super::{Event, streaming::CpuPacket};
use core::sync::atomic::{AtomicU64, Ordering};
use wireless_ath12k::{
    htc::{Endpoint, Service},
    transport::BootIdentity,
    wmi::{Message, MessageId, ServiceBitmap},
    wmi_startup,
};

#[derive(Clone, Copy)]
struct Witness {
    boot: BootIdentity,
    serial: u64,
}

impl Witness {
    fn next(boot: BootIdentity, serial: &AtomicU64) -> Option<Self> {
        // Only the ordered delivery worker writes this counter. Refuse
        // wrap rather than allowing a repeated evidence identity.
        match serial.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1)) {
            Ok(previous) => Some(Self {
                boot,
                serial: previous + 1,
            }),
            Err(_) => {
                kernel::pr_warn!(
                    "WR_BOOT1 error {} {} 0 serial-exhausted\n",
                    boot.device.get(),
                    boot.generation.get()
                );
                None
            }
        }
    }

    fn error(self) {
        kernel::pr_warn!(
            "WR_BOOT1 error {} {} {} invalid-accepted-event\n",
            self.boot.device.get(),
            self.boot.generation.get(),
            self.serial
        );
    }
}

/// Keep diagnostic formatting off the ordered delivery worker's stack.
#[inline(never)]
pub(super) fn observe(boot: BootIdentity, serial: &AtomicU64, event: Event, packet: &CpuPacket) {
    match event {
        Event::ReadyRetained => {
            if let Some(w) = Witness::next(boot, serial) {
                kernel::pr_info!(
                    "WR_BOOT1 ready {} {} {}\n",
                    boot.device.get(),
                    boot.generation.get(),
                    w.serial
                );
            }
        }
        Event::Connected { endpoint, service } => {
            if let Some(w) = Witness::next(boot, serial) {
                kernel::pr_info!(
                    "WR_BOOT1 connected {} {} {} {} {}\n",
                    boot.device.get(),
                    boot.generation.get(),
                    w.serial,
                    endpoint.get(),
                    service.0
                );
            }
        }
        Event::Service {
            endpoint,
            service: Service::WMI | Service::WMI_MAC1 | Service::WMI_MAC2,
            payload,
            ..
        } => {
            if let Some(bytes) = payload.bytes(packet.bytes()) {
                wmi(boot, serial, endpoint, bytes);
            }
        }
        _ => {}
    }
}

#[inline(never)]
fn wmi(boot: BootIdentity, serial: &AtomicU64, endpoint: Endpoint, bytes: &[u8]) {
    let Some(header) = bytes.first_chunk::<4>() else {
        return;
    };
    let header = wireless_ath12k::wmi::Header::from_wire(*header);
    if !wmi_startup::is_discovery(header.id) && header.id != MessageId::READY {
        return;
    }
    let Some(w) = Witness::next(boot, serial) else {
        return;
    };
    kernel::pr_info!(
        "WR_BOOT1 wmi {} {} {} {} {} {} {}\n",
        boot.device.get(),
        boot.generation.get(),
        w.serial,
        endpoint.get(),
        header.id.get(),
        header.upper,
        bytes.len()
    );

    let mut records = 0usize;
    if matches!(
        header.id,
        MessageId::SERVICE_READY | MessageId::SERVICE_AVAILABLE
    ) {
        let Ok(message) = Message::parse(bytes) else {
            w.error();
            return;
        };
        if message
            .visit_service_bitmaps(|bitmap| {
                log_bitmap(w, records, bitmap);
                records += 1;
            })
            .is_err()
        {
            w.error();
            return;
        }
    }
    // Seal even an event with zero bitmap records. Losing any complete
    // TLV or an entire earlier event is now detectable in a Ready capture.
    kernel::pr_info!(
        "WR_BOOT1 end {} {} {} {}\n",
        boot.device.get(),
        boot.generation.get(),
        w.serial,
        records
    );
}

#[inline(never)]
fn log_bitmap(w: Witness, record: usize, bitmap: ServiceBitmap<'_>) {
    let original = bitmap.original;
    // 64 bytes per line remains below the kernel printk record limit.
    // Preserve all original bytes, including uninterpreted prefixes/tails.
    for (index, bytes) in original.value.chunks(64).enumerate() {
        log_chunk(w, record, bitmap, index * 64, bytes);
    }
    if original.value.is_empty() {
        log_chunk(w, record, bitmap, 0, &[]);
    }
}

#[inline(never)]
fn log_chunk(w: Witness, record: usize, bitmap: ServiceBitmap<'_>, offset: usize, bytes: &[u8]) {
    kernel::pr_info!(
        "WR_BOOT1 bitmap {} {} {} {} {} {} {} {} bytes={:02x?}\n",
        w.boot.device.get(),
        w.boot.generation.get(),
        w.serial,
        record,
        bitmap.original.tag.0,
        bitmap.offset,
        bitmap.original.value.len(),
        offset,
        bytes
    );
}
