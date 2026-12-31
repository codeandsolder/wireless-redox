// SPDX-License-Identifier: GPL-2.0-only
//! Per-association measurements sampled from the original native owners.

use core::cell::Cell;
use kernel::time::{BootTime, ClockSource};
use wireless_cfg80211::dispatch::replies::{ByteCount, Counters, StationInfo};

#[derive(Clone, Copy, Default)]
struct Traffic {
    packets: u32,
    bytes: u64,
}

impl Traffic {
    fn record(total: &Cell<Self>, bytes: u32) {
        let previous = total.get();
        total.set(Self {
            packets: previous.packets.saturating_add(1),
            bytes: previous.bytes.saturating_add(u64::from(bytes)),
        });
    }
}

/// CPU accounting retains the original association even after admission
/// closes, until its last scheduler receipt has joined.
#[derive(Default)]
pub(super) struct Measurements {
    pub(super) published: bool,
    association_ns: Option<u64>,
    latest_ns: Cell<Option<u64>>,
    tx: Cell<Traffic>,
    rx: Cell<Traffic>,
}

fn boottime_ns() -> Option<u64> {
    u64::try_from(BootTime::ktime_get()).ok()
}

fn elapsed(now: Option<u64>, then: Option<u64>, units: u64) -> Option<u32> {
    let elapsed = now?.checked_sub(then?)? / units;
    Some(u32::try_from(elapsed).unwrap_or(u32::MAX))
}

impl Measurements {
    pub(super) fn publish(&mut self) {
        self.association_ns = boottime_ns();
        self.published = true;
    }

    pub(super) fn receive(&self, bytes: u32) {
        Traffic::record(&self.rx, bytes);
        self.latest_ns.set(boottime_ns());
    }

    pub(super) fn transmit(&self, bytes: u32, acked: bool) {
        Traffic::record(&self.tx, bytes);
        if acked {
            self.latest_ns.set(boottime_ns());
        }
    }

    pub(super) fn info(&self, flags: (u32, u32)) -> StationInfo<'static> {
        let now = boottime_ns();
        let rx = self.rx.get();
        let tx = self.tx.get();
        StationInfo {
            inactive_ms: elapsed(now, self.latest_ns.get(), 1_000_000),
            connected_seconds: elapsed(now, self.association_ns, 1_000_000_000),
            assoc_at: self.association_ns,
            flags: Some(flags),
            counters: Counters {
                rx_bytes: Some(ByteCount::Wide(rx.bytes)),
                tx_bytes: Some(ByteCount::Wide(tx.bytes)),
                rx_packets: Some(rx.packets),
                tx_packets: Some(tx.packets),
                ..Counters::default()
            },
            ..StationInfo::default()
        }
    }
}
