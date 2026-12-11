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
    #[must_use = "check both firmware drain predicates with the original gate held"]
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
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// The actual sequential status, including both control reads.
    #[must_use = "inspect the original bracketed status rather than just the requested value"]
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
    #[must_use = "correlate OFF with the original service incarnations"]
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

/// Raw TQM cache register sample from the firmware-exact flush experiment.
///
/// QSDK13 QCA5332 and QCN6432 generated HWIO headers define these fields.
/// A completion indication is not a cache or interconnect fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheStatus {
    /// Entire-cache request configuration.
    pub config: u32,
    /// Completion, busy, error and count fields.
    pub status: u32,
    /// Raw empty-count register (not proof that descriptors have drained).
    pub empty: u32,
}

impl CacheStatus {
    /// All decoded words fit the exact whole-cache register layout. In particular,
    /// a hardware error is never evidence of a fresh completion.
    #[must_use = "reject malformed whole-cache words and hardware errors"]
    pub const fn valid(self) -> bool {
        self.config & !3 == 0
            && self.status & !0x3fff_ffff == 0
            && self.status & 0x600 == 0
            && self.empty & !0x000f_ffff == 0
    }

    /// The DONE bit is high and BUSY is low.
    /// This can be true before any request has been submitted.
    #[must_use = "check DONE and BUSY without inferring a fresh command completion"]
    pub const fn done(self) -> bool {
        self.valid() && self.status & 0x801 == 1
    }

    /// The entire-cache selection remains visible in configuration.
    /// It does not imply the hardware accepted or completed a flush.
    #[must_use = "distinguish command selection from acceptance or completion"]
    pub const fn request_selected(self) -> bool {
        self.valid() && self.config & 2 != 0
    }

    /// Activity relative to the original ready sample.
    /// A permanently high DONE bit and unchanged count are insufficient.
    /// The empty count does not prove completion.
    #[must_use = "compare against the original ready sample to detect new diagnostic activity"]
    pub const fn activity_since(self, original: Self) -> bool {
        original.done()
            && original.config == 0
            && self.valid()
            && self.request_selected()
            && (!self.done() || (self.status ^ original.status) & 0x003f_f000 != 0)
    }

    /// The original configuration and ready state have returned.
    /// This is a restoration observation, not a flush result.
    #[must_use = "require the original ready state and configuration independently of cache activity"]
    pub const fn restored_to(self, original: Self) -> bool {
        original.done() && self.done() && self.config == original.config
    }
}

/// Read-only TQM cache observation tied to one original physical mapping.
///
/// An unstable configuration or status bracket cannot be used to classify
/// a transition. This type deliberately exposes no write or retirement API.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheObservation {
    boot: BootIdentity,
    chip: Chip,
    sample: CacheStatus,
    config_after: u32,
    status_after: u32,
}

impl CacheObservation {
    /// Sample the three cache words and recheck configuration
    /// and status to detect an inconsistent sequential observation.
    ///
    /// # Errors
    /// A register is inaccessible or the original MMIO read failed.
    pub fn read<E>(
        boot: BootIdentity,
        chip: Chip,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, Error<E>> {
        let mut word = |offset| peer::word(&mut read, BASE + offset);
        let sample = CacheStatus {
            config: word(0x2038)?,
            status: word(0x2044)?,
            empty: word(0x2030)?,
        };
        Ok(Self {
            boot,
            chip,
            sample,
            status_after: word(0x2044)?,
            config_after: word(0x2038)?,
        })
    }

    /// The original physical epoch of this observation.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// The original chip mapping.
    #[must_use = "select the original chip register and routing layout"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    /// The raw sample even if the closing bracket changed.
    #[must_use = "retain the original register readback including unexpected bits"]
    pub const fn raw(&self) -> CacheStatus {
        self.sample
    }

    /// Stable, valid configuration and status at both ends.
    #[must_use = "require matching valid configuration and status at both brackets"]
    pub const fn stable(&self) -> bool {
        self.sample.valid()
            && self.config_after == self.sample.config
            && self.status_after == self.sample.status
    }

    /// Compare only stable observations from the same original physical
    /// mapping. This is diagnostic activity, not a retirement witness.
    #[must_use = "compare against the original ready sample to detect new diagnostic activity"]
    pub fn activity_since(&self, original: &Self) -> bool {
        self.same_origin(original)
            && self.stable()
            && original.stable()
            && self.sample.activity_since(original.sample)
    }

    /// Verify restoration independently of activity.
    #[must_use = "require the original ready state and configuration independently of cache activity"]
    pub fn restored_to(&self, original: &Self) -> bool {
        self.same_origin(original)
            && self.stable()
            && original.stable()
            && self.sample.restored_to(original.sample)
    }

    fn same_origin(&self, original: &Self) -> bool {
        self.boot == original.boot && self.chip == original.chip
    }
}
