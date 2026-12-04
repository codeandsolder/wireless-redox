// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 per-BSS EDCA programming.
//!
//! The MCU command uses IEEE access-class indices (BE, BK, VI, VO),
//! not the LMAC queue indices used by TX descriptors.

use crate::{
    mcu::{Command, Operation},
    station,
};

/// Unified EDCA update command.
pub const COMMAND: Command = Command::Unified {
    id: 4,
    operation: Operation::Set,
};
/// Complete BSS header and four 12-byte access-class records.
pub const BYTES: usize = 52;

/// Host EDCA queue parameters, in the original contention-window units.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Params {
    /// Arbitration interframe space, in slots.
    pub aifs: u8,
    /// Minimum contention window; zero selects the firmware reference default.
    pub cw_min: u16,
    /// Maximum contention window; zero selects the firmware reference default.
    pub cw_max: u16,
    /// Transmission opportunity in units of 32 microseconds.
    pub txop: u16,
}

/// Full EDCA configuration. Named categories avoid confusing Linux AC
/// order, IEEE access-class indices and hardware LMAC queue indices.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Queues {
    /// Best effort (IEEE ACI 0).
    pub best_effort: Params,
    /// Background (IEEE ACI 1).
    pub background: Params,
    /// Video (IEEE ACI 2).
    pub video: Params,
    /// Voice (IEEE ACI 3).
    pub voice: Params,
}

/// Invalid EDCA target or effective contention-window geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// BSS index outside the firmware inventory.
    Target,
    /// Effective minimum window exceeds the maximum.
    Window,
}

// mt76 uses fls(), i.e. round a noncanonical window up to 2^n - 1.
// Zero is a sentinel, not a request for exponent zero.
fn exponent(window: u16, default: u8) -> Result<u8, Error> {
    if window == 0 {
        return Ok(default);
    }
    u8::try_from(window.bit_width()).map_err(|_| Error::Window)
}

impl Queues {
    /// Encode every access class in firmware ACI order. All four records
    /// are present even when only one host queue's parameters changed.
    ///
    /// The reference maps noncanonical windows to the next representable
    /// window and uses exponents 5/10 for zero min/max. A reversed
    /// effective window is rejected rather than sent to firmware.
    ///
    /// # Errors
    /// Invalid BSS or reversed effective contention window.
    pub fn encode(self, bss: u8) -> Result<[u8; BYTES], Error> {
        if bss >= station::BSS_COUNT {
            return Err(Error::Target);
        }
        let mut bytes = [0; BYTES];
        bytes[0] = bss;
        let queues = [self.best_effort, self.background, self.video, self.voice];
        for ((record, params), aci) in bytes[4..]
            .as_chunks_mut::<12>()
            .0
            .iter_mut()
            .zip(queues)
            .zip(0_u8..)
        {
            let min = exponent(params.cw_min, 5)?;
            let max = exponent(params.cw_max, 10)?;
            if min > max {
                return Err(Error::Window);
            }
            let [lo, hi] = params.txop.to_le_bytes();
            *record = [0, 0, 12, 0, aci, 0x0f, min, max, lo, hi, params.aifs, 0];
        }
        Ok(bytes)
    }
}
