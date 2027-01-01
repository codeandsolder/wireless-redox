// SPDX-License-Identifier: GPL-2.0-only
//! Per-association measurements sampled from the original native owners.

use super::super::wave7_datapath::status::TxOutcome;
use core::cell::Cell;
use kernel::time::{BootTime, ClockSource};
use wireless_ath12k::{rx_compact::RateSample, wbm::AckRate};
use wireless_cfg80211::dispatch::replies::{
    ByteCount, Counters, LinkRate, StationInfo, with_he_mcs_gi,
};

#[derive(Clone, Copy, Default)]
struct Traffic {
    packets: u32,
    bytes: u64,
}

impl Traffic {
    fn record(total: &Cell<Self>, packets: u32, bytes: u64) {
        let previous = total.get();
        total.set(Self {
            packets: previous.packets.saturating_add(packets),
            bytes: previous.bytes.saturating_add(bytes),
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
    tx_rate: Cell<Option<AckRate>>,
    rx_rate: Cell<RateSample>,
}

fn boottime_ns() -> Option<u64> {
    u64::try_from(BootTime::ktime_get()).ok()
}

fn elapsed(now: Option<u64>, then: Option<u64>, units: u64) -> Option<u32> {
    let elapsed = now?.checked_sub(then?)? / units;
    Some(u32::try_from(elapsed).unwrap_or(u32::MAX))
}

const fn rate(bitrate: u32) -> LinkRate<'static> {
    LinkRate {
        bitrate: Some(bitrate),
        fields: &[],
    }
}

fn with_rx_rate<R>(sample: RateSample, consume: impl FnOnce(Option<LinkRate<'_>>) -> R) -> R {
    if let Some((mcs, gi)) = sample.he20_mcs_gi() {
        return with_he_mcs_gi(mcs, gi, consume);
    }
    consume(sample.bitrate().map(rate))
}

fn with_tx_rate<R>(sample: Option<AckRate>, consume: impl FnOnce(Option<LinkRate<'_>>) -> R) -> R {
    match sample {
        Some(AckRate::Legacy(value)) => consume(Some(rate(u32::from(value.get())))),
        Some(AckRate::He20 { mcs, gi }) => with_he_mcs_gi(mcs, gi, consume),
        None => consume(None),
    }
}

impl Measurements {
    pub(super) fn publish(&mut self) {
        self.association_ns = boottime_ns();
        self.published = true;
    }

    pub(super) fn receive(&self, packets: u32, bytes: u64, rate: RateSample) {
        Traffic::record(&self.rx, packets, bytes);
        self.latest_ns.set(boottime_ns());
        self.rx_rate.set(rate);
    }

    pub(super) fn transmit(&self, bytes: u32, outcome: TxOutcome) {
        Traffic::record(&self.tx, 1, u64::from(bytes));
        if outcome.acked {
            self.latest_ns.set(boottime_ns());
            self.tx_rate.set(outcome.rate);
        }
    }

    pub(super) fn with_info<R>(
        &self,
        flags: (u32, u32),
        consume: impl FnOnce(StationInfo<'_>) -> R,
    ) -> R {
        let now = boottime_ns();
        let rx = self.rx.get();
        let tx = self.tx.get();
        with_rx_rate(self.rx_rate.get(), |rx_rate| {
            with_tx_rate(self.tx_rate.get(), |tx_rate| {
                consume(StationInfo {
                    inactive_ms: elapsed(now, self.latest_ns.get(), 1_000_000),
                    connected_seconds: elapsed(now, self.association_ns, 1_000_000_000),
                    assoc_at: self.association_ns,
                    flags: Some(flags),
                    tx_rate,
                    rx_rate,
                    counters: Counters {
                        rx_bytes: Some(ByteCount::Wide(rx.bytes)),
                        tx_bytes: Some(ByteCount::Wide(tx.bytes)),
                        rx_packets: Some(rx.packets),
                        tx_packets: Some(tx.packets),
                        ..Counters::default()
                    },
                    ..StationInfo::default()
                })
            })
        })
    }
}
