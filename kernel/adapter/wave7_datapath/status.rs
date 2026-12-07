// SPDX-License-Identifier: GPL-2.0-only
//! Retain the original control-port skb until terminal status publication.

use super::super::{genl, host_skb::HostSkb, tx_skb};
use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::{self, replies::Encoding},
    inventory::{ProfileSource, Registry},
    runtime::control_port,
};
use wireless_ieee80211::scatter::Span;
use wireless_mac80211::runtime::tx as mac;

/// One original joined scheduler terminal and skb. Non-control packets
/// are disposed of immediately; status packets survive notification failure.
#[must_use = "retain through terminal notification or definitive destination loss"]
pub(crate) struct Owner {
    retained: Option<(HostSkb, mac::Terminal)>,
    acked: bool,
}

#[derive(Debug)]
pub(crate) enum Notification {
    Sent,
    /// Multicast can partially succeed. Never repeat an attempted send.
    AttemptFailed(dispatch::Error),
}

impl Owner {
    pub(crate) fn new(packet: HostSkb, terminal: mac::Terminal, acked: bool) -> Option<Self> {
        terminal.status()?;
        Some(Self {
            retained: Some((packet, terminal)),
            acked,
        })
    }

    pub(crate) fn canceled(packet: mac::Packet<HostSkb>) -> Option<Self> {
        let (packet, terminal) = packet.retire();
        Self::new(packet, terminal, false)
    }

    /// Encode directly from the actual original CPU-owned frame.
    /// Pre-send failures retain the owner. After entering netlink multicast
    /// the send may have partially succeeded; consume the owner even when
    /// the transport reports an error, and return that error explicitly.
    pub(crate) fn publish<I: ProfileSource>(
        &mut self,
        registry: &Registry<'_, I>,
        binding: &control_port::Binding,
        publisher: genl::Publisher,
        namespace: &genl::Net,
        align64: bool,
    ) -> dispatch::Result<Notification> {
        let (packet, terminal) = self.retained.as_ref().ok_or(dispatch::Error::STALE)?;
        let bytes = tx_skb::linear_bytes(packet)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let report = binding
            .status(registry, terminal, Span::linear(bytes), self.acked)?
            .ok_or(dispatch::Error::STALE)?;
        if namespace.id() != report.namespace {
            return Err(dispatch::Error::STALE);
        }
        let capacity = bytes
            .len()
            .checked_add(128)
            .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let mut output =
            KVec::with_capacity(capacity, GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
        output
            .resize(capacity, 0, GFP_KERNEL)
            .map_err(|_| dispatch::Error::NO_MEMORY)?;
        let event = report.event(Encoding::new(&mut output, 0, align64))?;
        let sent = publisher.notify(Some(namespace), event, &output);
        self.retained = None;
        Ok(match sent {
            Ok(()) => Notification::Sent,
            Err(error) => Notification::AttemptFailed(error),
        })
    }
}
