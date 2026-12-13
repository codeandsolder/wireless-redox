// SPDX-License-Identifier: GPL-2.0-only
//! QCN6432 local PPE controls, using the existing boot's fixed MMIO window.
//! A request and its hardware acknowledgment are not a fabric DMA fence.

use crate::srng_hw::{Register, Space};

const TCL_CONTROL: Register = Register {
    space: Space::Device,
    offset: 0xa4_4020,
};
const WBM_CONVERSION: Register = Register {
    space: Space::Device,
    offset: 0xa3_4094,
};
const HALT_REQUEST: u32 = 1 << 10;
const HALT_DONE: u32 = 1 << 18;
const SW6: u32 = 1 << 7;
const GLOBAL: u32 = 1 << 8;

/// Serialized access to the original fixed UMAC mapping.
pub trait Io {
    /// Platform access error.
    type Error;

    /// Read the original hardware register, rejecting inaccessible MMIO.
    /// # Errors
    /// The platform cannot obtain a valid hardware observation.
    fn read(&mut self, register: Register) -> Result<u32, Self::Error>;

    /// Write the original hardware register.
    /// # Errors
    /// The write may or may not have reached hardware.
    fn write(&mut self, register: Register, value: u32) -> Result<(), Self::Error>;
}

/// Failure of a local control operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// A platform access failed, possibly after publication.
    Io(E),
    /// Inconsistent original control state, or an unexpected control owner.
    State,
    /// The intended register field was not observed after writing it.
    Readback,
}

/// Local TCL stop evidence only. None of these states attests to
/// REO/EDMA exclusion, outstanding DMA or host callback drainage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Halt {
    /// This control owner has not attempted a halt.
    NotRequested,
    /// The request or its acknowledgment is not yet observed.
    Pending,
    /// Both request and acknowledgment are set in one hardware read.
    Acknowledged,
}

/// Scoped ownership of the original SW6 conversion bit and TCL halt.
/// Keep this record across an ambiguous operation; restore only after
/// the actual bilateral fence and disabled local rings.
#[derive(Debug)]
pub struct Control {
    original_sw6: bool,
    conversion_touched: bool,
    halt_requested: bool,
}

impl Control {
    /// Claim the original inactive control state before programming any
    /// PPE ring. Global cookie conversion belongs to ordinary UMAC and
    /// must already be enabled. An inherited halt is not ours to clear.
    /// # Errors
    /// Unexpected halt state, disabled global conversion or MMIO failure.
    pub fn claim<I: Io>(io: &mut I) -> Result<Self, Error<I::Error>> {
        let halt = io.read(TCL_CONTROL).map_err(Error::Io)?;
        let conversion = io.read(WBM_CONVERSION).map_err(Error::Io)?;
        if halt & (HALT_REQUEST | HALT_DONE) != 0 || conversion & GLOBAL == 0 {
            return Err(Error::State);
        }
        Ok(Self {
            original_sw6: conversion & SW6 != 0,
            conversion_touched: false,
            halt_requested: false,
        })
    }

    /// Set only the dedicated SW6 conversion bit before ring publication.
    /// The intent is retained before an ambiguous write.
    /// # Errors
    /// Unexpected state, access failure or missing readback.
    pub fn enable<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.conversion_touched || self.halt_requested {
            return Err(Error::State);
        }
        let old = io.read(WBM_CONVERSION).map_err(Error::Io)?;
        if old & GLOBAL == 0 || (old & SW6 != 0) != self.original_sw6 {
            return Err(Error::State);
        }
        self.conversion_touched = true;
        update(io, WBM_CONVERSION, old, SW6, true)?;
        Ok(())
    }

    /// Issue the actual TCL halt request. Repeating this operation is
    /// safe after an ambiguous error, without clearing the request first.
    /// # Errors
    /// MMIO failure, stale acknowledgment or request readback mismatch.
    pub fn request_halt<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        self.halt_requested = true;
        let old = io.read(TCL_CONTROL).map_err(Error::Io)?;
        // A request which has vanished while DONE remains high cannot
        // seed a new acknowledged request. Wait for the old DONE to
        // deassert; never clear another owner's acknowledgment.
        if old & (HALT_REQUEST | HALT_DONE) == HALT_DONE {
            return Err(Error::State);
        }
        update(io, TCL_CONTROL, old, HALT_REQUEST, true)
    }

    /// Observe the local request and acknowledgment together. A stale
    /// acknowledgment without a request cannot complete this operation.
    /// # Errors
    /// The original register cannot be read.
    pub fn observe_halt<I: Io>(&self, io: &mut I) -> Result<Halt, Error<I::Error>> {
        if !self.halt_requested {
            return Ok(Halt::NotRequested);
        }
        let value = io.read(TCL_CONTROL).map_err(Error::Io)?;
        Ok(
            if value & (HALT_REQUEST | HALT_DONE) == HALT_REQUEST | HALT_DONE {
                Halt::Acknowledged
            } else {
                Halt::Pending
            },
        )
    }

    /// Reestablish the original SW6 conversion field after same-boot
    /// reconstruction while the original acknowledged TCL halt is held.
    /// The pre-exposure undo value is not replaced by reset register state.
    ///
    /// # Errors
    /// Lost halt, missing original conversion ownership or uncertain access.
    pub fn recover_conversion<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if !self.conversion_touched || self.observe_halt(io)? != Halt::Acknowledged {
            return Err(Error::State);
        }
        let old = io.read(WBM_CONVERSION).map_err(Error::Io)?;
        if old & GLOBAL == 0 {
            return Err(Error::State);
        }
        update(io, WBM_CONVERSION, old, SW6, true)
    }

    /// Release only the original TCL halt after same-boot reconstruction
    /// and fresh refill. Both engines' steering remains externally closed.
    /// Unlike terminal restore, retain the original SW6 undo obligation.
    ///
    /// # Errors
    /// Missing original halt/conversion or ambiguous request release.
    pub fn resume<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if !self.conversion_touched || !self.halt_requested {
            return Err(Error::State);
        }
        let conversion = io.read(WBM_CONVERSION).map_err(Error::Io)?;
        let halt = io.read(TCL_CONTROL).map_err(Error::Io)?;
        if conversion & (GLOBAL | SW6) != GLOBAL | SW6
            || halt & (HALT_REQUEST | HALT_DONE) != HALT_REQUEST | HALT_DONE
        {
            return Err(Error::State);
        }
        update(io, TCL_CONTROL, halt, HALT_REQUEST, false)?;
        self.halt_requested = false;
        Ok(())
    }

    /// Restore only the fields this original control owner touched.
    /// The caller has already established the full bilateral fence,
    /// joined packet and callback ownership, and disabled all three rings.
    /// The current value of unrelated fields is preserved. A failure
    /// leaves the remaining restoration obligation intact for retry.
    /// # Errors
    /// Access or readback failure.
    pub fn restore<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.conversion_touched {
            let old = io.read(WBM_CONVERSION).map_err(Error::Io)?;
            update(io, WBM_CONVERSION, old, SW6, self.original_sw6)?;
            self.conversion_touched = false;
        }
        if self.halt_requested {
            let old = io.read(TCL_CONTROL).map_err(Error::Io)?;
            update(io, TCL_CONTROL, old, HALT_REQUEST, false)?;
            self.halt_requested = false;
        }
        Ok(())
    }
}

fn update<I: Io>(
    io: &mut I,
    register: Register,
    old: u32,
    mask: u32,
    set: bool,
) -> Result<(), Error<I::Error>> {
    let desired = if set { old | mask } else { old & !mask };
    if old != desired {
        io.write(register, desired).map_err(Error::Io)?;
    }
    let observed = io.read(register).map_err(Error::Io)?;
    if observed & mask != desired & mask {
        return Err(Error::Readback);
    }
    Ok(())
}
