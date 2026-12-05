// SPDX-License-Identifier: GPL-2.0-only
//! Offline direct clock-pair interpolation, never unqualified clock subtraction.

use std::collections::BTreeMap;
use wireless_mac80211::telemetry::{Clock, Stamp};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Duration {
    Exact(u64),
    Interpolated {
        ns: u64,
        sampling_uncertainty_ns: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Anchor {
    source: u64,
    target: u64,
    uncertainty: u64,
}

#[derive(Debug, Default)]
pub struct Alignment {
    pairs: BTreeMap<(Clock, Clock), Vec<Anchor>>,
    rejected: usize,
}

impl Alignment {
    pub fn observe(&mut self, first: Stamp, second: Stamp, uncertainty: u64) {
        if first.clock == second.clock {
            self.rejected += 1;
            return;
        }
        for (source, target) in [(first, second), (second, first)] {
            self.pairs
                .entry((source.clock, target.clock))
                .or_default()
                .push(Anchor {
                    source: source.ticks,
                    target: target.ticks,
                    uncertainty,
                });
        }
    }

    pub fn finish(&mut self) {
        self.pairs.retain(|_, anchors| {
            anchors.sort_unstable();
            // Same pair can be exported by both endpoints. Keep the most
            // conservative uncertainty, and reject contradictory samples.
            anchors.dedup_by(|later, earlier| {
                if later.source == earlier.source && later.target == earlier.target {
                    earlier.uncertainty = earlier.uncertainty.max(later.uncertainty);
                    true
                } else {
                    false
                }
            });
            let valid = anchors
                .windows(2)
                .all(|pair| pair[0].source < pair[1].source && pair[0].target < pair[1].target);
            if !valid {
                self.rejected += 1;
            }
            valid
        });
    }

    pub const fn rejected(&self) -> usize {
        self.rejected
    }

    fn mapped(&self, stamp: Stamp, clock: Clock) -> Option<(Stamp, u64)> {
        let anchors = self.pairs.get(&(stamp.clock, clock))?;
        let (ticks, uncertainty) = match anchors.binary_search_by_key(&stamp.ticks, |a| a.source) {
            Ok(index) => (anchors[index].target, anchors[index].uncertainty),
            Err(index) => {
                let left = anchors.get(index.checked_sub(1)?)?;
                let right = anchors.get(index)?;
                let width = right.source.checked_sub(left.source)?;
                let target_width = right.target.checked_sub(left.target)?;
                if width >= 1_u64 << 63 || target_width >= 1_u64 << 63 {
                    return None;
                }
                let offset = stamp.ticks.checked_sub(left.source)?;
                let delta = u64::try_from(
                    u128::from(offset) * u128::from(target_width) / u128::from(width),
                )
                .ok()?;
                (
                    left.target.checked_add(delta)?,
                    left.uncertainty.max(right.uncertainty),
                )
            }
        };
        // Include tick quantization. Nonlinear drift between anchors is not
        // bounded by this number, hence interpolated results remain separate.
        let quantum = 1_000_000_000_u64
            .div_ceil(clock.hz.get())
            .saturating_add(1_000_000_000_u64.div_ceil(stamp.clock.hz.get()));
        Some((Stamp { clock, ticks }, uncertainty.saturating_add(quantum)))
    }

    pub fn elapsed(&self, earlier: Stamp, later: Stamp) -> Option<Duration> {
        if earlier.clock == later.clock {
            return later.elapsed_ns(earlier).map(Duration::Exact);
        }
        let (mapped, sampling_uncertainty_ns) = self.mapped(later, earlier.clock)?;
        Some(Duration::Interpolated {
            ns: mapped.elapsed_ns(earlier)?,
            sampling_uncertainty_ns,
        })
    }
}
