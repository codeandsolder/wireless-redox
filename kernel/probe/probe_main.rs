// SPDX-License-Identifier: GPL-2.0-only
//! Diagnostic module for real target Kbuild and mixed-object linking.
//! It performs no device access or registration.

use kernel::prelude::*;
use wireless_ath12k::wmi::{Message, MessageId};
use wireless_cfg80211::nl80211::{ATTR_IFINDEX, Attributes};
use wireless_ieee80211::{frame::Frame, sequence::Sequence};
use wireless_mac80211::pmf::{self, Peer, Plan};

// Type-check the production-facing adapter against the target kernel API.
// The diagnostic has no device, so it must never invoke its hardware paths.
#[allow(dead_code, reason = "compile-only kernel adapter qualification")]
#[path = "../adapter/ce.rs"]
mod ce;

#[allow(
    dead_code,
    reason = "compile-only kernel streaming adapter qualification"
)]
#[path = "../adapter/streaming.rs"]
mod streaming;

#[allow(dead_code, reason = "compile-only shared IRQ-lock qualification")]
#[path = "../adapter/irq_lock.rs"]
mod irq_lock;

#[allow(dead_code, reason = "compile-only shared MMIO qualification")]
#[path = "../adapter/mmio_region.rs"]
mod mmio_region;

#[allow(dead_code, reason = "compile-only CE streaming geometry qualification")]
#[path = "../adapter/ce_streaming.rs"]
mod ce_streaming;

#[allow(dead_code, reason = "compile-only kernel IRQ adapter qualification")]
#[path = "../adapter/irq.rs"]
mod irq;

#[allow(dead_code, reason = "compile-only kernel refill work qualification")]
#[path = "../adapter/refill.rs"]
mod refill;

#[allow(dead_code, reason = "compile-only concrete CE service qualification")]
#[path = "../adapter/service.rs"]
mod service;

#[allow(dead_code, reason = "compile-only shared peer registry qualification")]
#[path = "../adapter/peer_group.rs"]
mod peer_group;

#[allow(dead_code, reason = "compile-only HTC service qualification")]
#[path = "../adapter/htc.rs"]
mod htc;

#[allow(
    dead_code,
    reason = "compile-only immutable SPT DMA mapping qualification"
)]
#[path = "../adapter/spt.rs"]
mod spt;

#[allow(dead_code, reason = "compile-only RX page-pool adapter qualification")]
#[path = "../adapter/page_pool.rs"]
mod page_pool;

#[allow(dead_code, reason = "compile-only runtime packet owner qualification")]
#[path = "../adapter/packets.rs"]
mod packets;

#[allow(
    dead_code,
    reason = "compile-only datapath completion worker qualification"
)]
#[path = "../adapter/completions.rs"]
mod completions;
#[allow(
    dead_code,
    reason = "compile-only concrete datapath runtime qualification"
)]
#[path = "../adapter/datapath.rs"]
mod datapath;
#[allow(dead_code, reason = "compile-only REO exception runtime qualification")]
#[path = "../adapter/exception.rs"]
mod exception;
#[allow(dead_code, reason = "compile-only grouped NAPI callback qualification")]
#[path = "../adapter/napi.rs"]
mod napi;
#[allow(
    dead_code,
    reason = "compile-only physical interrupt allocation qualification"
)]
#[path = "../adapter/platform_irq.rs"]
mod platform_irq;
#[allow(dead_code, reason = "compile-only native QRTR socket qualification")]
#[path = "../adapter/qrtr.rs"]
mod qrtr;
#[allow(
    dead_code,
    reason = "compile-only physical recovery composition qualification"
)]
#[path = "../adapter/recovery.rs"]
mod recovery;
#[allow(dead_code, reason = "compile-only UserPD reference qualification")]
#[path = "../adapter/remoteproc.rs"]
mod remoteproc;
#[allow(dead_code, reason = "compile-only skb RX ownership qualification")]
#[path = "../adapter/rx_skb.rs"]
mod rx_skb;
#[allow(dead_code, reason = "compile-only skb TX ownership qualification")]
#[path = "../adapter/tx_skb.rs"]
mod tx_skb;

module! {
    type: WirelessRedoxProbe,
    name: "wireless_redox_probe",
    authors: ["wireless-redox contributors"],
    description: "Native wireless Rust Kbuild integration probe",
    license: "GPL",
}

struct WirelessRedoxProbe;

unsafe extern "C" {
    fn wireless_redox_probe_layout() -> u64;
}

impl kernel::Module for WirelessRedoxProbe {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        // A complete probe request with an empty wildcard SSID IE.
        let management = [
            0x40, 0, 0, 0, 255, 255, 255, 255, 255, 255, 2, 1, 2, 3, 4, 5, 255, 255, 255, 255, 255,
            255, 0, 0, 0, 0,
        ];
        let frame = Frame::parse(&management).map_err(|_| EINVAL)?;
        if pmf::plan(frame, Peer::Unknown).map_err(|_| EINVAL)? != Plan::Clear
            || !Sequence::new(4095).precedes(Sequence::new(0))
        {
            return Err(EINVAL);
        }
        let bytes = [1, 0, 0, 0];
        let message = Message::parse(&bytes).map_err(|_| EINVAL)?;
        if message.header.id != MessageId::SERVICE_READY {
            return Err(EINVAL);
        }
        let mut attribute = [0; 8];
        Attributes::new(&mut attribute)
            .push(ATTR_IFINDEX, &1u32.to_ne_bytes())
            .map_err(|_| EINVAL)?;
        // SAFETY: the C helper is a pure sizeof computation, with no
        // arguments, lifetime dependencies, or externally owned pointers.
        let layout = unsafe { wireless_redox_probe_layout() };
        let tx_info = layout >> 32;
        let cb_bytes = layout & u64::from(u32::MAX);
        if tx_info > cb_bytes {
            return Err(EINVAL);
        }
        pr_info!(
            "wireless-redox Kbuild probe passed: skb cb {}, tx info {}\n",
            cb_bytes,
            tx_info
        );
        Ok(Self)
    }
}
