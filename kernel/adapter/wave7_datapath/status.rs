// SPDX-License-Identifier: GPL-2.0-only
//! Shared bounded control-port credits with original Wave7 skb ownership.

use super::super::{genl, host_skb::HostSkb, tx_skb, wireless_core::Arena};
use core::num::NonZeroU64;
use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::{
        self,
        replies::{Encoding, Event},
    },
    inventory::{ProfileSource, Registry},
    runtime::control_port::{Cookies, status},
};
use wireless_ieee80211::scatter::Span;
use wireless_mac80211::runtime::tx as mac;

pub(crate) type Queue =
    status::Queue<tx_skb::Linear, genl::Net, Arena<status::Slot<tx_skb::Linear, genl::Net>>>;

pub(crate) fn allocate(count: usize, cookies: Cookies) -> Result<Queue> {
    Queue::new(cookies, Arena::allocate(count, || status::Slot::EMPTY)?)
        .map_err(|error| Error::from_errno(error.linux()))
}

/// Join the original terminal owner with its reserved status credit.
/// Failure returns all original ownership for recovery; no extra FIFO.
pub(crate) fn complete(
    queue: &mut Queue,
    packet: HostSkb,
    terminal: mac::Terminal,
    acked: bool,
) -> core::result::Result<Option<HostSkb>, (HostSkb, mac::Terminal, bool)> {
    if terminal.status().is_none() {
        return Ok(Some(packet));
    }
    let packet = match tx_skb::Linear::new(packet) {
        Ok(packet) => packet,
        Err(packet) => return Err((packet, terminal, acked)),
    };
    match queue.complete(status::Completed {
        packet,
        terminal,
        acked,
    }) {
        Ok(completed) => Ok(completed.map(|item| item.packet.into_packet())),
        Err(item) => Err((item.packet.into_packet(), item.terminal, item.acked)),
    }
}

/// Encode from the retained original skb. The frontend must send the
/// event outside its control lock, then finish the exact cookie once.
pub(crate) fn prepare<I: ProfileSource>(
    queue: &mut Queue,
    registry: &Registry<'_, I>,
    cookie: NonZeroU64,
    output: Encoding<'_>,
) -> dispatch::Result<Event> {
    queue.prepare(
        registry,
        cookie,
        |packet| Span::linear(packet.bytes()),
        output,
    )
}
