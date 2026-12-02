// SPDX-License-Identifier: GPL-2.0-only
//! Linux Ethernet delivery from admitted native scatter frames.
//!
//! Stage the complete batch before exposing any skb to the network stack.
//! Each referenced fragment is bound to the exact original CPU-owned RX
//! span, not merely an equal byte sequence. No mutable skb access escapes
//! staging while the native receive owners remain borrowed.

use core::ptr::NonNull;
use kernel::{
    bindings::{net_device, sk_buff},
    prelude::*,
};
use wireless_ath12k::rx_msdu::Packet;
use wireless_ieee80211::msdu::Ethernet;

use super::{packets::RxPacket, tx_skb::Skb};

// Keep short protocol headers linear; the rest of the payload is shared.
const LINEAR_PAYLOAD: usize = 64;

unsafe extern "C" {
    fn wireless_redox_rx_skb_alloc(bytes: u32) -> *mut sk_buff;
    fn wireless_redox_rx_skb_append(skb: *mut sk_buff, data: *const u8, bytes: u32) -> c_int;
    fn wireless_redox_rx_skb_deliver(
        skb: *mut sk_buff,
        dev: *mut net_device,
        checksum_verified: bool,
    ) -> c_int;
}

pub struct Frame {
    skb: Skb,
    checksum_verified: bool,
}

impl Frame {
    /// Transfer the staged Ethernet frame to Linux receive processing.
    ///
    /// # Safety
    /// The caller is in a valid RX softirq context and retains a live,
    /// registered target netdev for this admitted interface. The device
    /// must remain valid for normal Linux receive processing.
    pub unsafe fn deliver(self, dev: NonNull<net_device>) -> c_int {
        // SAFETY: staging has ended, native RX owners were released, the
        // skb is uniquely owned and contains a complete Ethernet header.
        unsafe {
            wireless_redox_rx_skb_deliver(self.skb.into_raw(), dev.as_ptr(), self.checksum_verified)
        }
    }
}

/// Private receive staging. A caller may choose multiple Ethernet frames
/// from the original fully admitted packet, including A-MSDU subframes.
/// Frames cannot escape this object before all receive borrows end.
pub struct Stage<'a, 'packet> {
    packet: &'a Packet<'packet, RxPacket>,
    frames: KVec<Frame>,
}

impl Stage<'_, '_> {
    /// Stage an Ethernet result from the native admission/delivery path.
    /// The caller must pass the qualified checksum result for this frame.
    pub fn ethernet(&mut self, frame: Ethernet<'_>, checksum_verified: bool) -> Result {
        let payload = frame.payload;
        let mut page_backed = true;
        // Validate provenance even for the short copied linear prefix.
        // Reassembled skb storage has no page-pool reference to attach.
        for chunk in payload.chunks() {
            let fragment = self
                .packet
                .locate(chunk, RxPacket::bytes)
                .map_err(|_| EINVAL)?;
            page_backed &= matches!(fragment.owner, RxPacket::Page(_));
        }
        let linear = if page_backed {
            payload.len().min(LINEAR_PAYLOAD)
        } else {
            payload.len()
        };
        let header = frame.header.to_wire();
        let bytes = u32::try_from(header.len().checked_add(linear).ok_or(EOVERFLOW)?)
            .map_err(|_| EOVERFLOW)?;
        // SAFETY: fresh private, aligned skb or NULL, no publication.
        let raw = NonNull::new(unsafe { wireless_redox_rx_skb_alloc(bytes) }).ok_or(ENOMEM)?;
        // SAFETY: this fresh skb has unique metadata and no other owner.
        let skb = unsafe { Skb::from_raw(raw.as_ptr()) }?;
        Self::append(raw, &header)?;
        for chunk in payload.range(0, linear).map_err(|_| EINVAL)?.chunks() {
            Self::append(raw, chunk)?;
        }
        for chunk in payload.suffix(linear).map_err(|_| EINVAL)?.chunks() {
            let fragment = self
                .packet
                .locate(chunk, RxPacket::bytes)
                .map_err(|_| EINVAL)?;
            let RxPacket::Page(page) = fragment.owner else {
                return Err(EINVAL);
            };
            // SAFETY: the skb remains private until prepare returns; the
            // validated fragment belongs to this synchronized page owner.
            unsafe { page.attach(raw, fragment.offset, fragment.length) }?;
        }
        // Allocation failure drops the whole private skb and its refs.
        self.frames.push(
            Frame {
                skb,
                checksum_verified,
            },
            GFP_ATOMIC,
        )?;
        Ok(())
    }

    fn append(raw: NonNull<sk_buff>, chunk: &[u8]) -> Result {
        let bytes = u32::try_from(chunk.len()).map_err(|_| EOVERFLOW)?;
        // SAFETY: private skb with checked capacity in C; borrowed chunk
        // remains initialized and live for the duration of the copy.
        kernel::error::to_result(unsafe {
            wireless_redox_rx_skb_append(raw.as_ptr(), chunk.as_ptr(), bytes)
        })
    }
}

/// Consume the original packet only after its complete delivery batch has
/// been staged. The admission callback must finish replay/authentication
/// and resolve all Ethernet subframes before returning success. A failure
/// drops every staged skb; no partially delivered aggregate escapes.
pub fn prepare<'packet>(
    packet: Packet<'packet, RxPacket>,
    admit: impl for<'a> FnOnce(&'a Packet<'packet, RxPacket>, &mut Stage<'a, 'packet>) -> Result,
) -> Result<KVec<Frame>> {
    let frames = {
        let mut stage = Stage {
            packet: &packet,
            frames: KVec::new(),
        };
        admit(&packet, &mut stage)?;
        stage.frames
    };
    // All Rust borrows are over before Linux can mutate or clone the skbs.
    // Referenced pages now survive via the skb's page-pool refs alone.
    drop(packet);
    Ok(frames)
}
