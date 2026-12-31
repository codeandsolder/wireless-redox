// SPDX-License-Identifier: GPL-2.0-only
//! Diagnostic reproduction of the firmware's WBM/REO general gates.
//!
//! WBE1.4 PD2 pre-reset stages 7/8 clear WBM mask 0x1d and REO bit 0.
//! PD1 uses the same masks. Hold original mappings and all earlier
//! producer gates; request readback alone is not DMA quiescence.

use super::{REO_BASE, WBM_BASE, device, observation::Error as ReadError, peer};
use crate::{srng_hw::Register, transport::BootIdentity};

/// Exact firmware general-enable operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    /// WBM link distribution and release functions.
    Wbm,
    /// REO global enable.
    Reo,
}

impl Gate {
    /// Original register.
    #[must_use = "access only the original gate register"]
    pub const fn register(self) -> Register {
        match self {
            Self::Wbm => device(WBM_BASE),
            Self::Reo => device(REO_BASE),
        }
    }

    /// Exact firmware clear mask, preserving every other bit.
    #[must_use = "preserve unrelated register bits"]
    pub const fn mask(self) -> u32 {
        match self {
            Self::Wbm => 0x1d,
            Self::Reo => 1,
        }
    }
}

/// Original physical member and both complete general-enable words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Physical epoch.
    pub boot: BootIdentity,
    /// WBM general enable.
    pub wbm: u32,
    /// REO general enable.
    pub reo: u32,
}

impl Sample {
    /// Read the two actual words without changing them.
    ///
    /// # Errors
    /// Original register is inaccessible or invalid.
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, ReadError<E>> {
        Ok(Self {
            boot,
            wbm: peer::word(&mut read, WBM_BASE)?,
            reo: peer::word(&mut read, REO_BASE)?,
        })
    }

    const fn word(self, gate: Gate) -> u32 {
        match gate {
            Gate::Wbm => self.wbm,
            Gate::Reo => self.reo,
        }
    }

    const fn clear(&mut self, gate: Gate) {
        match gate {
            Gate::Wbm => self.wbm &= !gate.mask(),
            Gate::Reo => self.reo &= !gate.mask(),
        }
    }
}

/// Original powered pair access. The caller serializes against reset.
pub trait Io {
    /// Access error, including uncertain writes.
    type Error;

    /// Read one original member.
    ///
    /// # Errors
    /// The original mapping or register is unavailable.
    fn sample(&mut self, member: usize) -> Result<Sample, Self::Error>;

    /// Compare the full original word, clear the typed mask, and read back.
    ///
    /// # Errors
    /// Access failure, changed word, or uncertain publication.
    fn clear(&mut self, member: usize, gate: Gate, expected: u32) -> Result<u32, Self::Error>;
}

/// Failure permanently faults the original one-shot cursor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Original mapping failure.
    Access(E),
    /// Original member, baseline, or gate changed.
    Changed,
    /// A clear did not produce the exact expected word.
    Readback,
    /// This cursor has faulted or has not completed.
    WrongState,
}

/// Retained diagnostic cursor; never reissues an uncertain write.
#[derive(Debug)]
pub struct Session {
    boots: [BootIdentity; 2],
    original: Option<[Sample; 2]>,
    expected: Option<[Sample; 2]>,
    faulted: bool,
    completed: bool,
}

impl Session {
    /// Construct against the original physical pair.
    #[must_use = "retain the original pair before gate writes"]
    pub const fn new(boots: [BootIdentity; 2]) -> Self {
        Self {
            boots,
            original: None,
            expected: None,
            faulted: false,
            completed: false,
        }
    }

    /// Exact original epochs.
    #[must_use = "validate the original pair epochs"]
    pub const fn boots(&self) -> [BootIdentity; 2] {
        self.boots
    }

    /// Retained original two-word samples.
    #[must_use = "retain the original samples for comparison"]
    pub const fn original(&self) -> Option<[Sample; 2]> {
        self.original
    }

    /// Expected held words, including partial-operation evidence.
    #[must_use = "verify the held words without rebasing"]
    pub const fn expected(&self) -> Option<[Sample; 2]> {
        self.expected
    }

    fn read<I: Io>(&self, io: &mut I) -> Result<[Sample; 2], Error<I::Error>> {
        let samples = [
            io.sample(0).map_err(Error::Access)?,
            io.sample(1).map_err(Error::Access)?,
        ];
        if samples.map(|sample| sample.boot) != self.boots
            || self.boots[0].device == self.boots[1].device
        {
            return Err(Error::Changed);
        }
        Ok(samples)
    }

    fn check<I: Io>(&self, io: &mut I) -> Result<(), Error<I::Error>> {
        if Some(self.read(io)?) != self.expected {
            return Err(Error::Changed);
        }
        Ok(())
    }

    fn close_inner<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.completed {
            return self.check(io);
        }
        let original = self.read(io)?;
        if original
            .iter()
            .any(|sample| sample.wbm != 0x7d || sample.reo & 1 == 0)
        {
            return Err(Error::Changed);
        }
        self.original = Some(original);
        self.expected = Some(original);
        // Both WBM members before either REO member. Check both complete
        // words before and after each original write, including the peer.
        for gate in [Gate::Wbm, Gate::Reo] {
            for member in 0..2 {
                self.check(io)?;
                let expected = self.expected.as_mut().ok_or(Error::WrongState)?;
                let before = expected[member].word(gate);
                expected[member].clear(gate);
                let actual = io.clear(member, gate, before).map_err(Error::Access)?;
                if actual != expected[member].word(gate) {
                    return Err(Error::Readback);
                }
                self.check(io)?;
            }
        }
        self.completed = true;
        Ok(())
    }

    /// Apply exact firmware masks once. No rollback reopens a producer.
    ///
    /// # Errors
    /// Wrong baseline, changed peer, or ambiguous access. Any failure
    /// retains the original epoch and permanently faults the cursor.
    pub fn close<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.faulted {
            return Err(Error::WrongState);
        }
        let result = self.close_inner(io);
        self.faulted = result.is_err();
        result
    }

    /// Verify both retained general gates without any writes.
    ///
    /// # Errors
    /// Incomplete, faulted or changed original state.
    pub fn verify<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.faulted || !self.completed {
            return Err(Error::WrongState);
        }
        let result = self.check(io);
        self.faulted = result.is_err();
        result
    }
}
