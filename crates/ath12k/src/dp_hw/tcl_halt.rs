// SPDX-License-Identifier: GPL-2.0-only
//! Retained TCL common consumer halt on the original powered Wave7 chip.
//!
//! The exact WBE1.4 PD1 and PD2 firmware use different request masks.
//! Local SRNG stop and both producer joins precede this stage. The
//! aggregate TCL idle indication is not an interconnect drain witness.

use super::{TCL_BASE, device};
use crate::{
    ce_hw::Chip,
    srng_hw::{ReadError, Register, stop::Io},
    transport::BootIdentity,
};

const CONTROL: Register = device(TCL_BASE + 0x20);
const IDLE: u32 = 1 << 19;
const POLLS: usize = 1000;

/// Chip-specific common consumer stop contract from deployed firmware.
#[must_use = "use the exact chip-specific common consumer stop request"]
pub const fn request_mask(chip: Chip) -> u32 {
    match chip {
        Chip::Ipq5332 => 0x378,
        Chip::Qcn6432 => 0x778,
    }
}

/// A failed or uncertain aggregate halt retains the original owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Original register access failed or returned all ones.
    Read(ReadError<E>),
    /// Request publication failed or may be partial.
    Write(E),
    /// Boot identity changed.
    Foreign,
    /// Acknowledgement exists without its corresponding request.
    UnexpectedAck,
    /// No checked original control word was retained.
    NotPrepared,
    /// A previously retained request disappeared.
    RequestLost,
    /// Bounded wait did not establish every acknowledgement and idle.
    Timeout,
    /// The held state no longer has every acknowledgement and idle.
    Busy,
}

/// Retained aggregate halt state. No operation releases DMA storage.
#[derive(Debug)]
pub struct Session {
    boot: BootIdentity,
    chip: Chip,
    retained: u32,
    prepared: bool,
}

impl Session {
    /// Retain the original epoch, without issuing any request.
    #[must_use = "retain this original TCL halt session across every request and restoration"]
    pub const fn new(boot: BootIdentity, chip: Chip) -> Self {
        Self {
            boot,
            chip,
            retained: 0,
            prepared: false,
        }
    }

    /// Original mapping epoch.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Original chip-specific mask.
    #[must_use = "select the original chip register and routing layout"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    fn sample<I: Io>(&self, io: &mut I) -> Result<u32, Error<I::Error>> {
        if io.boot() != self.boot {
            return Err(Error::Foreign);
        }
        let word = io
            .read(CONTROL)
            .map_err(|error| Error::Read(ReadError::Access(error)))?;
        if word == u32::MAX {
            return Err(Error::Read(ReadError::Unavailable(CONTROL)));
        }
        if io.boot() != self.boot {
            return Err(Error::Foreign);
        }
        let mask = request_mask(self.chip);
        if ((word >> 8) & mask) & !word != 0 {
            return Err(Error::UnexpectedAck);
        }
        if word & self.retained != self.retained {
            return Err(Error::RequestLost);
        }
        Ok(word)
    }

    /// Check the original control word before either member writes.
    /// # Errors
    /// Foreign or unavailable observation, stale ACK or lost request.
    pub fn prepare<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        self.prepared = false;
        let word = self.sample(io)?;
        self.retained |= word & request_mask(self.chip);
        self.prepared = true;
        Ok(())
    }

    /// Publish this chip's request bits without clearing unrelated state.
    /// Both members should be preflighted before this stage.
    /// # Errors
    /// Missing preflight, lost request, read or write failure.
    pub fn request<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        if !self.prepared {
            return Err(Error::NotPrepared);
        }
        let word = self.sample(io)?;
        let mask = request_mask(self.chip);
        if word & mask != mask {
            io.write(CONTROL, word | mask).map_err(Error::Write)?;
        }
        // Only a verified readback makes the full request mandatory on retry.
        // On a partial/uncertain write the next prepare retains actual bits.
        let observed = self.sample(io)?;
        self.retained |= observed & mask;
        if observed & mask != mask {
            return Err(Error::RequestLost);
        }
        Ok(())
    }

    fn held<I: Io>(&self, io: &mut I) -> Result<bool, Error<I::Error>> {
        let mask = request_mask(self.chip);
        if !self.prepared || self.retained != mask {
            return Err(Error::NotPrepared);
        }
        let word = self.sample(io)?;
        Ok(word & ((mask << 8) | IDLE) == (mask << 8) | IDLE)
    }

    /// Wait for both the full per-chip acknowledgement and TCL idle.
    /// # Errors
    /// Missing request, lost state, unavailable observation or timeout.
    pub fn wait_held<I: Io>(&self, io: &mut I) -> Result<(), Error<I::Error>> {
        for poll in 0..POLLS {
            if self.held(io)? {
                return Ok(());
            }
            if poll + 1 != POLLS {
                io.wait(10);
            }
        }
        Err(Error::Timeout)
    }

    /// Recheck the retained state after peer operations without a write.
    /// # Errors
    /// Any lost request, acknowledgement or idle state.
    pub fn verify_held<I: Io>(&self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.held(io)? {
            Ok(())
        } else {
            Err(Error::Busy)
        }
    }
}
