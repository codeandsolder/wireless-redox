// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mac80211::telemetry::Clock;
use wireless_mt7925::{
    mcu_rx::{self, Boundary, Origin, Sequencer},
    pci::RingKind,
    session::Epoch,
};

#[derive(Debug)]
pub struct Fixture(Sequencer);

impl Fixture {
    pub const fn new(epoch: Epoch) -> Self {
        Self(Sequencer::new(
            epoch,
            Clock {
                domain: epoch.device,
                hz: NonZeroU64::MIN.saturating_add(999),
            },
        ))
    }

    #[allow(
        dead_code,
        reason = "only boundary-aware transport tests sample admission"
    )]
    pub const fn boundary(&self) -> Boundary {
        self.0.boundary()
    }

    pub fn stamp(&mut self, ring: RingKind, ticks: u64) -> Result<Origin, mcu_rx::Error> {
        self.0.stamp(ring, ticks)
    }
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new(Epoch {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        })
    }
}
