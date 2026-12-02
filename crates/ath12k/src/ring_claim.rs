// SPDX-License-Identifier: GPL-2.0-only
//! Exclusive per-boot DMA ring claims shared by UMAC and LMAC.

use crate::{
    srng_hw::{self, DmaRegion},
    transport::BootIdentity,
};

/// Failure to acquire exclusive initialized ring resources.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Requested boot differs from the original allocation owner.
    WrongBoot,
    /// Ring allocation or ownership is no longer available.
    Unavailable,
    /// Hardware ring parameter validation failed.
    Hardware(srng_hw::Error),
}

#[derive(Debug)]
pub(crate) struct Claims<const N: usize> {
    boot: BootIdentity,
    claimed: [bool; N],
}

impl<const N: usize> Claims<N> {
    pub(crate) const fn new(boot: BootIdentity) -> Self {
        Self {
            boot,
            claimed: [false; N],
        }
    }

    pub(crate) fn check(
        &self,
        boot: BootIdentity,
        index: usize,
        expected: DmaRegion,
        allocation: DmaRegion,
    ) -> Result<(), Error> {
        if self.boot != boot {
            return Err(Error::WrongBoot);
        }
        if self.claimed.get(index) != Some(&false) || allocation.address() != expected.address() {
            return Err(Error::Unavailable);
        }
        allocation.word_range(expected).map_err(Error::Hardware)?;
        Ok(())
    }

    pub(crate) fn claim(
        &mut self,
        boot: BootIdentity,
        index: usize,
        expected: DmaRegion,
        allocation: DmaRegion,
    ) -> Result<(), Error> {
        self.check(boot, index, expected, allocation)?;
        self.claimed[index] = true;
        Ok(())
    }

    pub(crate) fn complete(&self) -> bool {
        self.claimed.iter().all(|claimed| *claimed)
    }
}
