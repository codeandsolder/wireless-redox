// SPDX-License-Identifier: GPL-2.0-only
//! Shared bounded control-port credits with original Wave7 skb ownership.

use super::super::{genl, host_skb::HostSkb, netdev::TxStats, tx_skb, wireless_core::Arena};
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

/// Borrow the original netdev counters through the retained association.
/// Resolve the exact role-qualified route; never a replacement netdev
/// with a recycled ifindex or peer number. Lookup does not mutate state.
pub(crate) trait Accounting {
    fn stats(&self, route: mac::Route<mac::Source>) -> Option<&TxStats>;
}

/// Join the original terminal owner with its reserved status credit.
/// Failure returns all original ownership for recovery; no extra FIFO.
pub(crate) fn complete(
    queue: &mut Queue,
    accounting: &dyn Accounting,
    packet: HostSkb,
    terminal: mac::Terminal,
    acked: bool,
) -> core::result::Result<Option<HostSkb>, (HostSkb, mac::Terminal, bool)> {
    if let Some((route, published)) = terminal.ethernet() {
        let Some(stats) = accounting.stats(route) else {
            return Err((packet, terminal, acked));
        };
        // This is the last fallible step. Host Ethernet has no status
        // cookie, so transport retry cannot repeat this accounting.
        stats.record(packet.len(), published);
        return Ok(Some(packet));
    }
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

/// Retain a single original software packet and its joined terminal until
/// accounting/status ownership accepts it. Both scheduler cancellation and
/// ordered interface drain use this same transition, with no second FIFO.
pub(crate) struct SoftwareTerminal {
    packet: Option<mac::Packet<HostSkb>>,
    joined: Option<(HostSkb, mac::Terminal, bool)>,
}

impl SoftwareTerminal {
    pub(crate) const fn new() -> Self {
        Self {
            packet: None,
            joined: None,
        }
    }

    pub(crate) fn empty(&self) -> bool {
        self.packet.is_none() && self.joined.is_none()
    }

    /// Take one packet from its original queue only while the scratch is empty.
    pub(crate) fn take(
        &mut self,
        drain: impl FnOnce() -> core::result::Result<Option<mac::Packet<HostSkb>>, super::Failure>,
    ) -> core::result::Result<bool, super::Failure> {
        if !self.empty() {
            return Err(super::Failure::Ownership);
        }
        self.packet = drain()?;
        Ok(self.packet.is_some())
    }

    pub(crate) fn finish(
        &mut self,
        statuses: &mut Queue,
        accounting: &dyn Accounting,
    ) -> core::result::Result<Option<HostSkb>, super::Failure> {
        if self.joined.is_none() {
            if let Some(packet) = self.packet.as_ref() {
                statuses.awaiting(packet.route(), packet.status_cookie())?;
            }
            if let Some(packet) = self.packet.take() {
                let (skb, terminal) = packet.retire();
                self.joined = Some((skb, terminal, false));
            }
        }
        let Some((skb, terminal, acked)) = self.joined.take() else {
            return Ok(None);
        };
        match complete(statuses, accounting, skb, terminal, acked) {
            Ok(returned) => Ok(returned),
            Err(retained) => {
                self.joined = Some(retained);
                Err(super::Failure::Ownership)
            }
        }
    }
}
