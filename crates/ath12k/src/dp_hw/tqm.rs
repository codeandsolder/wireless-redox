// SPDX-License-Identifier: GPL-2.0-only
//! Powered TQM prefetch admission readback for the original Wave7 pair.
//!
//! The prefetch block is asserted through the live firmware command lane,
//! then read independently through the host UMAC mapping. The block and
//! the sampled drain predicate survive OFF. Neither is a fabric fence.

use super::{observation::Error, peer};
use crate::{
    ce_hw::Chip, firmware_boot::Off, qmi_session::Identity, srng_hw::Register,
    transport::BootIdentity,
};

const BASE: u32 = 0x00a3_c000;
const PREFETCH: [u32; 6] = [0x78, 0xf0, 0x168, 0x1e0, 0x548, 0x5d8];

/// The actual TQM control and drain readbacks, independent of the QMI result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    /// Control at the start of the sample.
    pub control: u32,
    /// Bitwise OR of the six prefetch status words.
    pub prefetch: u32,
    /// The four firmware-checked state-machine words.
    pub states: [u32; 4],
    /// Control rechecked after reading the prefetch and state words.
    pub control_after: u32,
}

impl Status {
    /// The exact block bit and both firmware drain predicates are observed.
    /// This does not establish that the descriptor or fabric queues are idle.
    #[must_use]
    pub const fn held_and_drained(self) -> bool {
        self.control == 9
            && self.control_after == 9
            && self.prefetch & 0x00ff_0000 == 0
            && self.states[0] == 0
            && self.states[1] == 0
            && self.states[2] == 0
            && self.states[3] == 0
    }
}

/// A complete sequential sample from one original powered radio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    boot: BootIdentity,
    chip: Chip,
    status: Status,
}

impl Observation {
    /// Read TQM control and the firmware-checked prefetch/state words.
    /// Read the control again after the other reads to catch a lost gate.
    ///
    /// # Errors
    /// Invalid or inaccessible register or original mapping failure.
    pub fn read<E>(
        boot: BootIdentity,
        chip: Chip,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        let mut word = |offset| peer::word(&mut read, BASE + offset);
        let control = word(0)?;
        let mut prefetch = 0;
        for (index, offset) in PREFETCH.into_iter().enumerate() {
            let shift = if index >= 4 && chip == Chip::Qcn6432 {
                4
            } else {
                0
            };
            prefetch |= word(offset + shift)?;
        }
        let mut states = [0; 4];
        for (offset, state) in (0x458..=0x464).step_by(4).zip(&mut states) {
            *state = word(offset)?;
        }
        let control_after = word(0)?;
        Ok(Self {
            boot,
            chip,
            status: Status {
                control,
                prefetch,
                states,
                control_after,
            },
        })
    }

    /// The original physical epoch of the sample.
    #[must_use]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// The actual sequential status, including both control reads.
    #[must_use]
    pub const fn status(&self) -> Status {
        self.status
    }
}

/// A mismatched or unheld original TQM gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairError {
    /// Wrong original device, chip or WLFW service incarnation.
    Foreign,
    /// The TQM prefetch block or drain predicate is not observed on both.
    NotHeld,
}

/// Pre-OFF admission state of the two original firmware service incarnations.
///
/// Retain through OFF and recheck using the original powered mappings.
/// It does not own any DMA allocations and cannot issue a retirement token.
#[derive(Debug)]
pub struct HeldPair {
    origins: [Identity; 2],
}

impl HeldPair {
    /// Establish the paired pre-OFF TQM hold from independent host samples.
    ///
    /// # Errors
    /// Foreign or duplicate physical device, wrong chip order, or a gate
    /// that has not been observed held and drained on both members.
    pub fn new(origins: [Identity; 2], samples: [Observation; 2]) -> Result<Self, PairError> {
        if origins[0].boot.device == origins[1].boot.device {
            return Err(PairError::Foreign);
        }
        let pair = Self { origins };
        pair.check(samples)?;
        Ok(pair)
    }

    /// Original service incarnations, used for OFF correlation.
    #[must_use]
    pub const fn origins(&self) -> [Identity; 2] {
        self.origins
    }

    fn check(&self, samples: [Observation; 2]) -> Result<(), PairError> {
        for ((origin, chip), sample) in self
            .origins
            .into_iter()
            .zip([Chip::Ipq5332, Chip::Qcn6432])
            .zip(samples)
        {
            if origin.boot != sample.boot || chip != sample.chip {
                return Err(PairError::Foreign);
            }
            if !sample.status.held_and_drained() {
                return Err(PairError::NotHeld);
            }
        }
        Ok(())
    }

    /// Recheck the retained powered gate after actual OFF acknowledgements.
    ///
    /// # Errors
    /// Foreign OFF acknowledgement, or lost hold on either original member.
    pub fn verify_after_off(
        &self,
        off: [Off; 2],
        samples: [Observation; 2],
    ) -> Result<(), PairError> {
        for ((origin, chip), ack) in self
            .origins
            .into_iter()
            .zip([Chip::Ipq5332, Chip::Qcn6432])
            .zip(off)
        {
            if ack.identity() != origin || ack.chip() != chip {
                return Err(PairError::Foreign);
            }
        }
        self.check(samples)
    }
}
