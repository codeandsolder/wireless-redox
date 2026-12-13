// SPDX-License-Identifier: GPL-2.0-only
//! Same-boot UMAC SRNG reconstruction, not terminal DMA retirement.
//!
//! The original paired post-reset-start request and joined host owners
//! authorize the vendor HAL disable/idle/reinitialize sequence. No step
//! here authorizes freeing a coherent allocation or changing a boot ID.

use core::num::NonZeroU64;

use super::{Direction, ENABLE, Io, MISC, Plan, Register, Space, WBM_IDLE_RING_ID};
use crate::{
    htt::umac_recovery::{Stage, StagePermit},
    transport::BootIdentity,
};

const IDLE: u32 = 1 << 7;
const PREFETCH: u32 = 0x40;
/// Original `dp_reinit_rings` settling interval after all ring disables.
pub const SETTLE_NS: u64 = 2_000_000;

/// The original ring is disabled and its hardware idle status is asserted.
/// Unavailable MMIO sentinels must never count as idle.
#[must_use = "check actual hardware idle before reconciling published owners"]
pub const fn disabled_idle(misc: u32) -> bool {
    !matches!(misc, u32::MAX | 0xdead_c0de) && misc & (ENABLE | IDLE) == IDLE
}

/// Physical access on the original powered epoch and its monotonic clock.
pub trait RecoveryIo: Io {
    /// Identity of the retained register mapping.
    fn boot(&self) -> BootIdentity;
    /// Read the same monotonic clock as the paired recovery timer.
    ///
    /// # Errors
    /// The original clock cannot be sampled.
    fn now_ns(&mut self) -> Result<u64, Self::Error>;
}

/// Failure leaves all original allocations owned and forbids replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Invalid stage, boot, serial or original ring identity.
    Authority,
    /// Failed access, including uncertain writes.
    Access(E),
    /// Unavailable register readback.
    Unavailable(Register),
    /// Invalid clock or expired original stage deadline.
    Deadline,
    /// Disable did not take effect, or the hardware did not become idle.
    NotIdle,
    /// Retained software ownership or DMA geometry was inconsistent.
    Ownership,
    /// Restored configuration did not match the retained geometry.
    Readback,
    /// Previous uncertain operation; terminal retirement is required.
    Faulted,
}

/// Progress from the actual ring reset, without busy waiting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Wake no earlier than this monotonic deadline.
    WaitUntil(u64),
    /// Original ring was rebuilt and verified.
    Restored,
    /// This serial already restored the ring; do not reset cursors again.
    AlreadyRestored,
}

impl Progress {
    /// Whether this ring has finished reconstruction for this serial.
    #[must_use = "require reconstruction for the original ring serial before advancing"]
    pub const fn complete(self) -> bool {
        matches!(self, Self::Restored | Self::AlreadyRestored)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Running,
    Disabled {
        serial: NonZeroU64,
        prefetch: Option<u32>,
        since: u64,
    },
    Restored(NonZeroU64),
    Faulted,
}

/// Original ring configuration and in-progress reset. Keep it with the
/// actual owner of the ring and its software cursor, not a second DMA owner.
#[derive(Debug)]
pub struct Ring {
    boot: BootIdentity,
    plan: Plan,
    state: State,
}

impl Ring {
    /// Bind the original validated UMAC ring; CE and firmware-owned LMAC
    /// rings are deliberately not part of this UMAC operation.
    ///
    /// # Errors
    /// Rejects the non-device register aperture.
    pub fn new(boot: BootIdentity, plan: Plan) -> Result<Self, super::Error> {
        if plan.parameters.registers.space != Space::Device {
            return Err(super::Error::Register);
        }
        Ok(Self {
            boot,
            plan,
            state: State::Running,
        })
    }

    /// Exact retained configuration for this ring.
    #[must_use = "retain the exact original ring configuration for restoration"]
    pub const fn parameters(&self) -> &super::Parameters {
        &self.plan.parameters
    }

    fn clock<I: RecoveryIo>(
        &self,
        permit: &StagePermit,
        io: &mut I,
    ) -> Result<u64, Error<I::Error>> {
        if permit.setup().boot() != self.boot
            || io.boot() != self.boot
            || permit.stage() != Stage::PostResetStart
        {
            return Err(Error::Authority);
        }
        let now = io.now_ns().map_err(Error::Access)?;
        if now >= permit.deadline_ns() {
            return Err(Error::Deadline);
        }
        Ok(now)
    }

    fn read<I: RecoveryIo>(io: &mut I, register: Register) -> Result<u32, Error<I::Error>> {
        let value = io.read32(register).map_err(Error::Access)?;
        if matches!(value, u32::MAX | 0xdead_c0de) {
            return Err(Error::Unavailable(register));
        }
        Ok(value)
    }

    /// Clear the physical enable request and, for source rings, save and
    /// clear the original consumer prefetch timer. Returns the earliest
    /// permissible reconstruction time. The caller collects the maximum
    /// across all original rings and both radios before any rebuild.
    ///
    /// # Errors
    /// Requires the original paired post-reset-start permit and joined
    /// host producers. Failed operations permanently fault this ring.
    pub fn disable<I: RecoveryIo>(
        &mut self,
        permit: &StagePermit,
        io: &mut I,
    ) -> Result<u64, Error<I::Error>> {
        let result = self.disable_inner(permit, io);
        if result.is_err() {
            self.state = State::Faulted;
        }
        result
    }

    fn disable_inner<I: RecoveryIo>(
        &mut self,
        permit: &StagePermit,
        io: &mut I,
    ) -> Result<u64, Error<I::Error>> {
        if self.state == State::Faulted {
            return Err(Error::Faulted);
        }
        let now = self.clock(permit, io)?;
        let serial = permit.serial();
        match self.state {
            State::Running => {}
            State::Restored(previous) if serial > previous => {}
            State::Disabled {
                serial: previous,
                since,
                ..
            } if serial == previous => {
                if now < since {
                    return Err(Error::Deadline);
                }
                return since.checked_add(SETTLE_NS).ok_or(Error::Deadline);
            }
            State::Faulted => return Err(Error::Faulted),
            _ => return Err(Error::Authority),
        }
        let registers = self.plan.parameters.registers;
        let misc = Self::read(io, registers.register(MISC))?;
        let prefetch = if self.plan.parameters.direction == Direction::Source {
            Some(Self::read(io, registers.register(PREFETCH))?)
        } else {
            None
        };
        // Require enough remaining time for the mandated settling period
        // before any destructive operation.
        let write_time = self.clock(permit, io)?;
        if write_time < now
            || write_time
                .checked_add(SETTLE_NS)
                .is_none_or(|end| end >= permit.deadline_ns())
        {
            return Err(Error::Deadline);
        }
        self.state = State::Faulted;
        io.write32(registers.register(MISC), misc & !ENABLE)
            .map_err(Error::Access)?;
        if prefetch.is_some() {
            self.clock(permit, io)?;
            io.write32(registers.register(PREFETCH), 0)
                .map_err(Error::Access)?;
        }
        if Self::read(io, registers.register(MISC))? & ENABLE != 0
            || (prefetch.is_some() && Self::read(io, registers.register(PREFETCH))? != 0)
        {
            return Err(Error::NotIdle);
        }
        let since = self.clock(permit, io)?;
        let earliest = since.checked_add(SETTLE_NS).ok_or(Error::Deadline)?;
        if since < now || earliest >= permit.deadline_ns() {
            return Err(Error::Deadline);
        }
        self.state = State::Disabled {
            serial,
            prefetch,
            since,
        };
        Ok(earliest)
    }

    /// Rebuild the original ring after every original ring has been
    /// disabled and settled. The original host owner must reconcile its
    /// outstanding descriptor/cookie ownership before calling this.
    /// The two closures run only on the first successful attempt, before
    /// zeroing the ring and after verifying the enabled geometry.
    ///
    /// # Errors
    /// A failed or uncertain reset cannot be replayed. No DMA allocation
    /// may be freed on the strength of this local operation.
    #[inline(never)]
    pub fn restore<I: RecoveryIo>(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
        io: &mut I,
        before: impl FnOnce(&mut I) -> Result<(), Error<I::Error>>,
        after: impl FnOnce(&mut I) -> Result<(), Error<I::Error>>,
    ) -> Result<Progress, Error<I::Error>> {
        let result = self.restore_inner(permit, group_ready_ns, io, before, after);
        if result.is_err() {
            self.state = State::Faulted;
        }
        result
    }

    fn restore_inner<I: RecoveryIo>(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
        io: &mut I,
        before: impl FnOnce(&mut I) -> Result<(), Error<I::Error>>,
        after: impl FnOnce(&mut I) -> Result<(), Error<I::Error>>,
    ) -> Result<Progress, Error<I::Error>> {
        if self.state == State::Faulted {
            return Err(Error::Faulted);
        }
        let now = self.clock(permit, io)?;
        let serial = permit.serial();
        let (prefetch, since) = match self.state {
            State::Disabled {
                serial: current,
                prefetch,
                since,
            } if current == serial => (prefetch, since),
            State::Restored(current) if current == serial => return Ok(Progress::AlreadyRestored),
            State::Faulted => return Err(Error::Faulted),
            _ => return Err(Error::Authority),
        };
        let earliest = since.checked_add(SETTLE_NS).ok_or(Error::Deadline)?;
        let wake = earliest.max(group_ready_ns);
        if now < since || wake >= permit.deadline_ns() {
            return Err(Error::Deadline);
        }
        if now < wake {
            return Ok(Progress::WaitUntil(wake));
        }
        let registers = self.plan.parameters.registers;
        let misc = Self::read(io, registers.register(MISC))?;
        if !disabled_idle(misc)
            || (prefetch.is_some() && Self::read(io, registers.register(PREFETCH))? != 0)
        {
            return Err(Error::NotIdle);
        }
        self.state = State::Faulted;
        before(io)?;
        self.clock(permit, io)?;
        let misc = Self::read(io, registers.register(MISC))?;
        if !disabled_idle(misc)
            || (prefetch.is_some() && Self::read(io, registers.register(PREFETCH))? != 0)
        {
            return Err(Error::NotIdle);
        }
        // Vendor HAL restores this timer before enabling the source ring.
        if let Some(value) = prefetch {
            self.clock(permit, io)?;
            io.write32(registers.register(PREFETCH), value)
                .map_err(Error::Access)?;
        }
        self.plan.initialize(&mut Timed {
            io,
            boot: self.boot,
            deadline_ns: permit.deadline_ns(),
        })?;
        self.verify(io, prefetch)?;
        self.clock(permit, io)?;
        after(io)?;
        self.clock(permit, io)?;
        self.state = State::Restored(serial);
        Ok(Progress::Restored)
    }

    fn verify<I: RecoveryIo>(
        &self,
        io: &mut I,
        prefetch: Option<u32>,
    ) -> Result<(), Error<I::Error>> {
        let p = self.plan.parameters;
        let r = p.registers;
        let (low, high) = self.plan.ring.words();
        let id = match p.direction {
            Direction::Source => 0,
            Direction::Destination => u32::from(p.ring_id) << 8,
        };
        if Self::read(io, r.register(0))? != low
            || Self::read(io, r.register(super::BASE_MSB))? != high | (p.geometry.words() << 8)
            || Self::read(io, r.register(8))? & 0xffff != id | p.geometry.stride_words()
            || Self::read(io, r.register(MISC))? & ENABLE == 0
            || (Self::read(io, r.doorbell(Direction::Source))? != 0)
            || (Self::read(io, r.doorbell(Direction::Destination))? != 0)
        {
            return Err(Error::Readback);
        }
        {
            let offset = match p.direction {
                Direction::Source => 0x1c,
                Direction::Destination => 0x14,
            };
            let (low, high) = if p.ring_id == WBM_IDLE_RING_ID {
                (0, 0)
            } else {
                self.plan.remote.words()
            };
            if Self::read(io, r.register(offset))? != low
                || Self::read(io, r.register(offset + 4))? & 0xff != high
            {
                return Err(Error::Readback);
            }
        }
        if let Some(value) = prefetch
            && Self::read(io, r.register(PREFETCH))? != value
        {
            return Err(Error::Readback);
        }
        Ok(())
    }
}

// Preserve the common cold-start HAL sequence while bounding each write
// and bulk zero during runtime recovery. A deadline must not expire in
// a bulk operation and then permit a new doorbell or ring enable.
struct Timed<'a, I> {
    io: &'a mut I,
    boot: BootIdentity,
    deadline_ns: u64,
}

impl<I: RecoveryIo> Timed<'_, I> {
    fn check(&mut self) -> Result<(), Error<I::Error>> {
        if self.io.boot() != self.boot {
            return Err(Error::Authority);
        }
        if self.io.now_ns().map_err(Error::Access)? >= self.deadline_ns {
            return Err(Error::Deadline);
        }
        Ok(())
    }
}

impl<I: RecoveryIo> Io for Timed<'_, I> {
    type Error = Error<I::Error>;

    fn write32(&mut self, register: Register, value: u32) -> Result<(), Self::Error> {
        self.check()?;
        self.io.write32(register, value).map_err(Error::Access)
    }

    fn read32(&mut self, register: Register) -> Result<u32, Self::Error> {
        self.check()?;
        self.io.read32(register).map_err(Error::Access)
    }

    fn zero_dma(&mut self, region: super::DmaRegion) -> Result<(), Self::Error> {
        let mut offset = 0;
        while offset < region.bytes() {
            self.check()?;
            let bytes = (region.bytes() - offset).min(32768);
            let part = region.slice(offset, bytes).map_err(|_| Error::Ownership)?;
            self.io.zero_dma(part).map_err(Error::Access)?;
            offset += bytes;
        }
        Ok(())
    }

    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        self.check()?;
        self.io.publish_dma().map_err(Error::Access)
    }
}
