// SPDX-License-Identifier: GPL-2.0-only
//! Firmware station cleanup and physical PLE queue observations.
//!
//! The qualified station-remove handler clears the active byte and WCID
//! after detaching the station's owners. ROM 0x00831892 tests the same
//! WCID bit in all four access-category queue-empty registers. Neither
//! observation proves that earlier RX/TXS publications reached the host.

use crate::firmware;
use crate::{board_policy::Digests, status::Station};

mod bss;
mod private;
mod scheduler;
pub use bss::BssObservation;
mod wtbl;
pub use wtbl::Wtbl;

const STATION_STRIDE: u32 = 0x100;

const ACTIVE: u32 = 0x18;
const MLD: u32 = 0xdc;
const QUEUES: [u32; 4] = [0x820c_0600, 0x820c_0700, 0x820c_0800, 0x820c_0900];

// The station update, removal and MLR command dispatch belong to the
// qualified layout. Check the tag and function independently.
const DISPATCH: [(u32, u32); 6] = [
    (0x0221_bf4c, 3),
    (0x0221_bf50, 0xe002_a836),
    (0x0221_9938, 0xe009_9612),
    (0x0221_99c0, 0xe009_9764),
    (0x0221_9954, 0x2d),
    (0x0221_9958, 0xe002_b256),
];

fn dispatch<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Observation, E> {
    for (address, expected) in DISPATCH {
        match read(address)? {
            u32::MAX => return Ok(Observation::Unavailable),
            word if word != expected => return Ok(Observation::LayoutMismatch),
            _ => {}
        }
    }
    Ok(Observation::Clean)
}

/// Exact firmware layout authority for station cleanup observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout {
    station_base: u32,
    bss_base: u32,
    private_base: u32,
    register_dispatch: u32,
    cnm_radio_roots: [u32; 2],
}

/// Observed retirement prerequisites, distinct from an event fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    /// Station, group or PLE queue ownership is still retained.
    Pending,
    /// Station and private owners are retired and all four PLE queues are empty.
    Clean,
    /// Live firmware dispatch table disagrees with the image.
    LayoutMismatch,
    /// Firmware recovery invalidates the original runtime owner.
    Recovery,
    /// Device returned an unavailable value for a non-queue register.
    Unavailable,
    /// WCID is outside the station table.
    InvalidStation,
}

const fn recovery_fault(fault: firmware::RecoveryFault) -> Observation {
    match fault {
        firmware::RecoveryFault::LayoutMismatch => Observation::LayoutMismatch,
        firmware::RecoveryFault::Unavailable => Observation::Unavailable,
        firmware::RecoveryFault::Active => Observation::Recovery,
    }
}

const fn timer_observation(timer: firmware::TimerDispatch) -> Observation {
    match timer {
        firmware::TimerDispatch::Idle => Observation::Clean,
        firmware::TimerDispatch::Active => Observation::Pending,
        firmware::TimerDispatch::LayoutMismatch => Observation::LayoutMismatch,
        firmware::TimerDispatch::Unavailable => Observation::Unavailable,
    }
}

/// Consecutive hardware cleanup observations for one retired incarnation.
///
/// The firmware ROM requires three empty PLE sweeps. This tracks complete
/// qualified observations, not merely the queue bits, and cannot carry
/// progress into another station incarnation or past a failed register read.
#[derive(Debug)]
pub struct PeerCleanup {
    layout: Layout,
    station: Station,
    consecutive: u8,
}

impl PeerCleanup {
    /// Start a new observation sequence for this exact station.
    #[must_use = "retain progress only for the original station incarnation"]
    pub const fn new(layout: Layout, station: Station) -> Self {
        Self {
            layout,
            station,
            consecutive: 0,
        }
    }

    /// Sample once. The caller spaces observations using its clock, without
    /// retaining the register lock across sleeps. Clean is not an RX/TXS fence.
    ///
    /// # Errors
    /// A physical register access failed; accumulated progress is discarded.
    pub fn observe<E>(
        &mut self,
        read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation, E> {
        match self.layout.observe(self.station, read) {
            Ok(Observation::Clean) => {
                self.consecutive = self.consecutive.saturating_add(1);
                Ok(if self.consecutive >= 3 {
                    Observation::Clean
                } else {
                    Observation::Pending
                })
            }
            other => {
                self.consecutive = 0;
                other
            }
        }
    }
}

impl Layout {
    /// Qualify this layout against the actual downloaded firmware images.
    #[must_use = "use only the admitted firmware layout"]
    pub fn qualify(digests: Digests) -> Option<Self> {
        (digests == Digests::WYSE).then_some(Self {
            station_base: 0x0223_3e98,
            bss_base: 0x0223_1008,
            private_base: 0x0223_269c,
            register_dispatch: 0x0221_bf94,
            cnm_radio_roots: [0x0225_e060, 0x0225_e338],
        })
    }

    /// Observe the exact original peer record after successful removal.
    /// The caller excludes new publication/reallocation of this station.
    /// Checks station-private owners and all four PLE queues, bracketed
    /// by qualified idle timer-dispatch observations and
    /// the station state, MLD index, and live firmware guards.
    /// All-ones queue masks are legitimate; separately verify live
    /// firmware command and tag dispatch guards before and after the observation.
    ///
    /// # Errors
    /// A physical register access failed.
    pub fn observe<E>(
        self,
        station: Station,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation, E> {
        if usize::from(station.wlan) >= crate::status::STATION_COUNT {
            return Ok(Observation::InvalidStation);
        }
        if let Some(fault) = firmware::observe_recovery(&mut read)? {
            return Ok(recovery_fault(fault));
        }
        let before = dispatch(&mut read)?;
        if before != Observation::Clean {
            return Ok(before);
        }
        let timer = timer_observation(firmware::observe_timer_dispatch(&mut read)?);
        if timer != Observation::Clean {
            return Ok(timer);
        }
        let base = self.station_base + u32::from(station.wlan) * STATION_STRIDE;
        let active = read(base + ACTIVE)?;
        let mld = read(base + MLD)?;
        let private = self.observe_private(station.wlan, base, &mut read)?;
        let bit = 1u32 << station.wlan;
        let mut empty = true;
        for address in QUEUES {
            empty &= read(address)? & bit != 0;
        }
        let mld_after = read(base + MLD)?;
        let active_after = read(base + ACTIVE)?;
        if [active, active_after, mld, mld_after].contains(&u32::MAX) {
            return Ok(Observation::Unavailable);
        }
        let after = dispatch(&mut read)?;
        if after != Observation::Clean {
            return Ok(after);
        }
        let timer = timer_observation(firmware::observe_timer_dispatch(&mut read)?);
        if let Some(fault) = firmware::observe_recovery(&mut read)? {
            return Ok(recovery_fault(fault));
        }
        if timer != Observation::Clean {
            return Ok(timer);
        }
        match private {
            Observation::Clean | Observation::Pending => {}
            fault => return Ok(fault),
        }
        // Byte +0x18 is active; halfword +0x1a is the firmware WCID.
        // A removed peer has WCID 0x00ff and no MLD index (+0xde).
        // The lower halfword of the MLD word is unrelated state.
        let clean = active == active_after
            && active & 0xffff_00ff == 0x00ff_0000
            && mld >> 16 == 0xffff
            && mld_after >> 16 == 0xffff
            && empty
            && private == Observation::Clean;
        Ok(if clean {
            Observation::Clean
        } else {
            Observation::Pending
        })
    }
}
