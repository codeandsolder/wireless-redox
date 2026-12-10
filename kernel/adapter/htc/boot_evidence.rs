// SPDX-License-Identifier: GPL-2.0-only
//! Read-only witnesses from the original accepted, ordered HTC delivery.
//! No extra receive cursor, capability inference, or synthetic completion.

use super::{Event, streaming::CpuPacket};
use wireless_ath12k::{
    htc::{Endpoint, Service},
    transport::BootIdentity,
    wmi::{Message, MessageId, ServiceBitmap},
    wmi_startup,
};

/// Keep diagnostic formatting off the ordered delivery worker's stack.
#[inline(never)]
pub(super) fn observe(boot: BootIdentity, event: Event, packet: &CpuPacket) {
    match event {
        Event::ReadyRetained => kernel::pr_info!("Wave7 HTC ready boot={:?}\n", boot),
        Event::Connected { endpoint, service } => kernel::pr_info!(
            "Wave7 HTC connected boot={:?} endpoint={} service={:#x}\n",
            boot,
            endpoint.get(),
            service.0,
        ),
        Event::Service {
            endpoint,
            service: Service::WMI | Service::WMI_MAC1 | Service::WMI_MAC2,
            payload,
            ..
        } => {
            if let Some(bytes) = payload.bytes(packet.bytes()) {
                wmi(boot, endpoint, bytes);
            }
        }
        _ => {}
    }
}

#[inline(never)]
fn wmi(boot: BootIdentity, endpoint: Endpoint, bytes: &[u8]) {
    let Some(header) = bytes.first_chunk::<4>() else {
        return;
    };
    let header = wireless_ath12k::wmi::Header::from_wire(*header);
    if !wmi_startup::is_discovery(header.id) && header.id != MessageId::READY {
        return;
    }
    kernel::pr_info!(
        "Wave7 WMI startup boot={:?} endpoint={} id={:#x} upper={:#x} len={}\n",
        boot,
        endpoint.get(),
        header.id.get(),
        header.upper,
        bytes.len(),
    );
    if !matches!(
        header.id,
        MessageId::SERVICE_READY | MessageId::SERVICE_AVAILABLE
    ) {
        return;
    }
    let Ok(message) = Message::parse(bytes) else {
        return;
    };
    let mut record = 0usize;
    let result = message.visit_service_bitmaps(|bitmap| {
        log_bitmap(boot, endpoint, header.id, record, bitmap);
        record += 1;
    });
    if let Err(reason) = result {
        // An accepted event must use the same decoder. Diagnostic failure
        // does not change the original transport or manufacture capability.
        kernel::pr_warn!(
            "Wave7 WMI bitmap witness boot={:?} error={:?}\n",
            boot,
            reason
        );
    }
}

#[inline(never)]
fn log_bitmap(
    boot: BootIdentity,
    endpoint: Endpoint,
    id: MessageId,
    record: usize,
    bitmap: ServiceBitmap<'_>,
) {
    let original = bitmap.original;
    // 64 bytes per line remains comfortably below the kernel printk
    // record limit including all identity fields. Preserve even unused
    // words/bytes from the original TLV, not just the normalized map.
    for (index, bytes) in original.value.chunks(64).enumerate() {
        kernel::pr_info!(
            "Wave7 WMI bitmap boot={:?} endpoint={} id={:#x} record={} tag={:#x} base={} len={} at={} bytes={:02x?}\n",
            boot,
            endpoint.get(),
            id.get(),
            record,
            original.tag.0,
            bitmap.offset,
            original.value.len(),
            index * 64,
            bytes,
        );
    }
    if original.value.is_empty() {
        kernel::pr_info!(
            "Wave7 WMI bitmap boot={:?} endpoint={} id={:#x} record={} tag={:#x} base={} len=0 at=0 bytes=[]\n",
            boot,
            endpoint.get(),
            id.get(),
            record,
            original.tag.0,
            bitmap.offset,
        );
    }
}
