// SPDX-License-Identifier: GPL-2.0-only
//! Original Linux skb admission to the shared station TX gate.
//!
//! The driver holds its owner lock, chooses the actual link and retains
//! the original packet on rejection. No separate adapter queue or payload.

use super::{host_skb::HostSkb, wireless_core::Arena};
use core::num::NonZeroU64;
use wireless_cfg80211::{
    dispatch::Result,
    inventory::ProfileSource,
    regulatory::PolicyProvider,
    runtime::{control_port, station},
};
use wireless_mac80211::runtime::tx::key::KeyAuthority;
use wireless_mac80211::{
    runtime::tx::{self as mac, Route},
    tx_scheduler::{OwnerSlot, PacketSlot, QueueId, QueueSlot},
};

pub(crate) type Gate<'a, 'i, 'r, I, R> = station::Gate<
    'a,
    'i,
    'r,
    I,
    R,
    HostSkb,
    Arena<OwnerSlot>,
    Arena<QueueSlot>,
    Arena<PacketSlot<mac::Packet<HostSkb>>>,
>;

/// Enqueue without modifying the original Linux skb on rejection.
pub(crate) fn enqueue<I: ProfileSource, R: PolicyProvider, K: KeyAuthority>(
    gate: &mut Gate<'_, '_, '_, I, R>,
    link: &station::TxLink<'_, K>,
    route: Route,
    packet: HostSkb,
) -> core::result::Result<(), station::Rejected<HostSkb>> {
    gate.enqueue(link, route, packet, HostSkb::header)
}

/// Transfer the one skb allocated from the qualified netlink request.
pub(crate) fn enqueue_control<I: ProfileSource, R: PolicyProvider, K: KeyAuthority>(
    gate: &mut Gate<'_, '_, '_, I, R>,
    link: &station::TxLink<'_, K>,
    request: &control_port::Transmit<'_>,
    packet: HostSkb,
    cookies: &mut control_port::Cookies,
) -> core::result::Result<Option<NonZeroU64>, station::Rejected<HostSkb>> {
    gate.enqueue_control(link, request, packet, HostSkb::header, cookies)
}

/// Retain the original packet and receipt before any DMA mapping. The
/// platform must cancel the slot even when preparation returns an error.
pub(crate) fn reserve<I: ProfileSource, R: PolicyProvider, K: KeyAuthority>(
    gate: &mut Gate<'_, '_, '_, I, R>,
    link: &station::TxLink<'_, K>,
    queue: QueueId,
    estimate: fn(&HostSkb) -> u32,
    slot: &mut Option<mac::Reserved<HostSkb>>,
) -> Result<station::Publication> {
    let reservation = gate.reserve(link, queue, estimate, slot)?;
    gate.prepare(link, reservation)
}
