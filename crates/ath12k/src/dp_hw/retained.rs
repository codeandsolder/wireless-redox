// SPDX-License-Identifier: GPL-2.0-only
//! Common UMAC configuration retained across a same-boot paired reset.
//!
//! The initial writes and recovery expectations use the same settings.
//! Recovery is read-only: it does not create an alternate cookie namespace
//! or silently repair firmware's live routing configuration.

use super::{Initialized, reo_settings};
use crate::{
    htt::umac_recovery::{Setup, Stage, StagePermit},
    srng_hw::{Io, Register},
};

/// Failure to establish the original immutable host configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Foreign setup or recovery stage.
    Authority,
    /// Failed access to the original powered mapping.
    Access(E),
    /// Register was unavailable.
    Unavailable(Register),
    /// A required register field no longer matches the original setup.
    Mismatch {
        /// Actual hardware register.
        register: Register,
        /// Expected original value.
        expected: u32,
        /// Observed raw value.
        observed: u32,
        /// Architecturally relevant bits.
        mask: u32,
    },
}

/// A direct register value or a masked host-owned field. A direct write
/// does not preserve reserved bits, but readback only checks defined bits.
#[derive(Clone, Copy)]
pub(super) struct Setting {
    register: Register,
    value: u32,
    mask: u32,
    preserve: bool,
}

impl Setting {
    pub(super) const fn direct(register: Register, value: u32, mask: u32) -> Self {
        Self {
            register,
            value,
            mask,
            preserve: false,
        }
    }

    pub(super) const fn masked(register: Register, value: u32, mask: u32) -> Self {
        Self {
            register,
            value,
            mask,
            preserve: true,
        }
    }

    pub(super) fn program<I: Io>(self, io: &mut I) -> Result<(), I::Error> {
        let value = if self.preserve {
            (io.read32(self.register)? & !self.mask) | (self.value & self.mask)
        } else {
            self.value
        };
        io.write32(self.register, value)
    }

    fn verify<E>(self, read: &mut impl FnMut(Register) -> Result<u32, E>) -> Result<(), Error<E>> {
        let observed = read(self.register).map_err(Error::Access)?;
        if matches!(observed, u32::MAX | 0xdead_c0de) {
            return Err(Error::Unavailable(self.register));
        }
        if observed & self.mask != self.value & self.mask {
            return Err(Error::Mismatch {
                register: self.register,
                expected: self.value,
                observed,
                mask: self.mask,
            });
        }
        Ok(())
    }
}

impl Initialized {
    /// Read the original common UMAC settings before paired readmission.
    /// Both chip profiles share these exact host-programmed registers.
    /// This checks the cookie translation geometry and required release
    /// flags, aging and original host routes, not firmware-owned dynamic
    /// fields or the contents of the separate PPT/SPT inventories.
    ///
    /// # Errors
    /// Foreign stage/setup, unavailable register or mismatched setting.
    /// The caller retains the original powered mappings and fails the
    /// entire paired recovery on error.
    #[inline(never)]
    pub fn verify_recovered<E>(
        &self,
        permit: &StagePermit,
        setup: Setup,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<(), Error<E>> {
        if permit.stage() != Stage::PostResetComplete
            || (setup != permit.setup() && setup != permit.peer())
            || setup.boot() != self.plan.init.boot()
            || setup.route().chip() != self.plan.init.chip()
        {
            return Err(Error::Authority);
        }
        for setting in self.plan.cmem.settings() {
            setting.verify(&mut read)?;
        }
        for setting in reo_settings() {
            setting.verify(&mut read)?;
        }
        Ok(())
    }
}
