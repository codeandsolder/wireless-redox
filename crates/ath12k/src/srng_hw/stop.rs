// SPDX-License-Identifier: GPL-2.0-only
//! Retained local SRNG stop for an original, already idle host ring.
//!
//! The caller joins every producer and serializes the original powered
//! epoch. Local disable/idle never authorizes DMA reclamation.

use super::{
    BASE_MSB, Direction, ENABLE, Geometry, MISC, Plan, ReadError, Register, Registers,
    WBM_IDLE_RING_ID,
};
use crate::transport::BootIdentity;

const IDLE: u32 = 1 << 7;
const POLLS: usize = 200;

/// Original powered register access and bounded delay shared by CE/SRNG.
pub trait Io {
    /// Platform register access failure.
    type Error;

    /// Epoch of the existing physical mapping.
    fn boot(&self) -> BootIdentity;

    /// # Errors
    /// The original register cannot be accessed.
    fn read(&mut self, register: Register) -> Result<u32, Self::Error>;

    /// # Errors
    /// Publication failed or may be partial.
    fn write(&mut self, register: Register, value: u32) -> Result<(), Self::Error>;

    /// Delay between polls, in microseconds.
    fn wait(&mut self, micros: u32);
}

/// Local stop is not established.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Original register access failed or returned all ones.
    Read(ReadError<E>),
    /// Disable write failed or may be partial.
    Write(E),
    /// Original boot changed.
    Foreign,
    /// Original configured geometry or writeback address changed.
    Geometry,
    /// The ring is not idle and empty.
    Busy,
    /// Original cursor changed after producer join.
    Cursor,
    /// No preflight retained the original cursor.
    NotPrepared,
    /// Enable remained set after the disable write.
    Enable,
    /// Bounded local idle poll expired.
    Timeout,
}

fn word<I: Io>(io: &mut I, register: Register) -> Result<u32, Error<I::Error>> {
    let value = io
        .read(register)
        .map_err(|error| Error::Read(ReadError::Access(error)))?;
    if value == u32::MAX {
        return Err(Error::Read(ReadError::Unavailable(register)));
    }
    Ok(value)
}

/// Original initialized ring geometry and its retained post-join cursor.
/// There is no operation to release an allocation or re-enable a ring.
#[derive(Debug)]
pub struct Ring {
    boot: BootIdentity,
    registers: Registers,
    direction: Direction,
    id: u8,
    geometry: Geometry,
    // Only the two original 40-bit address values are read back.
    // Keep their exact register words. Allocation extents and ownership
    // remain in the validated plan and the DMA owner.
    descriptors: (u32, u32),
    remote: (u32, u32),
    cursor: Option<u32>,
}

impl Ring {
    /// Derive the local stop from validated original ring parameters.
    /// # Errors
    /// The special idle-link ring is not a completion or ordinary source.
    pub const fn new(boot: BootIdentity, plan: Plan) -> Result<Self, super::Error> {
        if plan.parameters.ring_id == WBM_IDLE_RING_ID {
            return Err(super::Error::Field);
        }
        Ok(Self {
            boot,
            registers: plan.parameters.registers,
            direction: plan.parameters.direction,
            id: plan.parameters.ring_id,
            geometry: plan.parameters.geometry,
            descriptors: plan.ring.words(),
            remote: plan.remote.words(),
            cursor: None,
        })
    }

    fn sample<I: Io>(&self, io: &mut I) -> Result<(u32, u32), Error<I::Error>> {
        if io.boot() != self.boot {
            return Err(Error::Foreign);
        }
        let registers = self.registers;
        let geometry = self.geometry;
        let (low, high) = self.descriptors;
        let (remote_low, remote_high) = self.remote;
        let (id, mask, remote_offset) = match self.direction {
            Direction::Source => (geometry.stride_words(), 0xff, 0x1c),
            Direction::Destination => (
                (u32::from(self.id) << 8) | geometry.stride_words(),
                0xffff,
                0x14,
            ),
        };
        if word(io, registers.register(0))? != low
            || word(io, registers.register(BASE_MSB))? != high | (geometry.words() << 8)
            || word(io, registers.register(8))? & mask != id
            || word(io, registers.register(remote_offset))? != remote_low
            || word(io, registers.register(remote_offset + 4))? & 0xff != remote_high
        {
            return Err(Error::Geometry);
        }
        let misc = word(io, registers.register(MISC))?;
        let head = word(io, registers.doorbell(Direction::Source))?;
        let tail = word(io, registers.doorbell(Direction::Destination))?;
        if io.boot() != self.boot {
            return Err(Error::Foreign);
        }
        if head != tail || head >= geometry.words() || !head.is_multiple_of(geometry.stride_words())
        {
            return Err(Error::Busy);
        }
        if self.cursor.is_some_and(|cursor| cursor != head) {
            return Err(Error::Cursor);
        }
        Ok((misc, head))
    }

    /// Check the original geometry and idle state before any group write.
    /// Retain the cursor across retries; an unexpected change is not a
    /// new baseline.
    /// # Errors
    /// Rejects a busy, inaccessible, changed or foreign ring.
    pub fn prepare<I: Io>(&mut self, io: &mut I) -> Result<(), Error<I::Error>> {
        let (misc, cursor) = self.sample(io)?;
        if misc & IDLE == 0 {
            return Err(Error::Busy);
        }
        self.cursor = Some(cursor);
        Ok(())
    }

    /// Clear the local enable bit, then wait for the local idle bit.
    /// An already disabled/idle original ring needs no additional write.
    /// # Errors
    /// All failures preserve ownership, including partial disable.
    pub fn stop<I: Io>(&self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.cursor.is_none() {
            return Err(Error::NotPrepared);
        }
        let (misc, _) = self.sample(io)?;
        if misc & ENABLE != 0 {
            if misc & IDLE == 0 {
                return Err(Error::Busy);
            }
            io.write(self.registers.register(MISC), misc & !ENABLE)
                .map_err(Error::Write)?;
        }
        for poll in 0..POLLS {
            let (misc, _) = self.sample(io)?;
            if misc & ENABLE != 0 {
                return Err(Error::Enable);
            }
            if misc & IDLE != 0 {
                return Ok(());
            }
            if poll + 1 != POLLS {
                io.wait(2);
            }
        }
        Err(Error::Timeout)
    }

    /// Recheck the retained local stop after peer operations.
    /// # Errors
    /// Rejects a re-enabled, busy, changed, inaccessible or foreign ring.
    pub fn verify_held<I: Io>(&self, io: &mut I) -> Result<(), Error<I::Error>> {
        if self.cursor.is_none() {
            return Err(Error::NotPrepared);
        }
        let (misc, _) = self.sample(io)?;
        if misc & ENABLE != 0 {
            return Err(Error::Enable);
        }
        if misc & IDLE == 0 {
            return Err(Error::Busy);
        }
        Ok(())
    }
}
