// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Register definitions and initialization order: mt792x_dma.c, mt792x_regs.h,
// mt7925/pci.c, mt7925/regs.h in the pinned mt76 reference.
//! WFDMA initialization, quiescence and interrupt/poll ownership.

use crate::{
    mmio::{self, Address, Registers},
    pci::{RINGS, RingMemory, WFDMA_BASE},
};

const fn reg(offset: u32) -> Address {
    Address::Bar(WFDMA_BASE + offset)
}

const RESET: Address = reg(0x100);
const MCU_STATUS: Address = reg(0x1f0);
const MCU_ENABLE: Address = reg(0x1f4);
const HOST_STATUS: Address = reg(0x200);
const HOST_ENABLE: Address = reg(0x204);
const GLOBAL: Address = reg(0x208);
const RESET_TX: Address = reg(0x20c);
const RESET_RX: Address = reg(0x280);
const RX_PRIORITY: Address = reg(0x298);
const EXT0: Address = reg(0x2b0);
const EXT1: Address = reg(0x2b4);
const DELAY: Address = reg(0x2f0);
const SCHEDULER: Address = Address::Physical(0x7c02_6004);
const REINIT: Address = Address::Physical(0x5400_0120);
const PCIE_MASK: Address = Address::Bar(0x1_0188);

const DMA_ENABLE: u32 = (1 << 0) | (1 << 2);
pub(crate) const DMA_BUSY: u32 = (1 << 1) | (1 << 3);
const CONFIG: u32 = (3 << 4)
    | (1 << 6)
    | (1 << 11)
    | (1 << 12)
    | (1 << 13)
    | (1 << 15)
    | (1 << 21)
    | (1 << 28)
    | (1 << 30);
const STOP_MASK: u32 = DMA_ENABLE | (1 << 15) | (1 << 21) | (1 << 27) | (1 << 28);
const RESET_MASK: u32 = (1 << 4) | (1 << 5);
const WAKE_RX: u32 = 1;
// MT_MCU_CMD_ERROR_MASK in the pinned mt792x_regs.h: firmware reload,
// DMA stop, reset done, recovery done, and normal-state notification.
// Even "done" means the old native descriptor epoch cannot be trusted.
const RECOVERY_STATUS: u32 = 0x3e;
const MCU_SOURCES: u32 = WAKE_RX | RECOVERY_STATUS;
const IRQ_MCU: u32 = 1 << 29;
const IRQ_TX: u32 = (0x7fff << 4) | (7 << 25);
const IRQ_RX_MCU: u32 = 1;
const IRQ_RX_DATA: u32 = 1 << 2;
const IRQ_ALL: u32 = IRQ_TX | IRQ_RX_MCU | IRQ_RX_DATA | IRQ_MCU;

/// Firmware and device-specific prefetch windows, including unused rings.
const PREFETCH: [(u32, u32); 10] = [
    (0x680, 0x0000_0004),
    (0x684, 0x0040_0004),
    (0x688, 0x0080_0004),
    (0x68c, 0x00c0_0004),
    (0x600, 0x0100_0010),
    (0x604, 0x0200_0010),
    (0x608, 0x0300_0010),
    (0x60c, 0x0400_0010),
    (0x63c, 0x0500_0004),
    (0x640, 0x0540_0004),
];

/// Sample a latched firmware recovery notification without acknowledging it.
/// The interrupt owner must retain the notification and close its epoch.
///
/// # Errors
/// A register access failed or the device returned all ones.
pub(crate) fn recovery_notification<B: mmio::Io>(
    registers: &mut Registers<B>,
) -> Result<Option<u32>, Error<B::Error>> {
    let status = read(registers, MCU_STATUS)?;
    Ok((status & RECOVERY_STATUS != 0).then_some(status))
}

/// WFDMA controller lifecycle, independent of firmware token ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Initial hardware state has not been established.
    Unknown,
    /// DMA disable requested; busy and enable bits still need confirmation.
    Stopping,
    /// Both engines are stopped and register configuration may proceed.
    Idle,
    /// Ring geometry is programmed but DMA has not started.
    Configured,
    /// DMA and interrupt admission are enabled.
    Running,
    /// Interrupt admission is closed, but DMA is not yet fenced.
    Quiescing,
    /// Retentive suspension requested; waiting for both engines to stop.
    Suspending,
    /// Engines stopped with the original ring geometry and cursors retained.
    Suspended,
    /// Hardware state is ambiguous and requires a stop/recovery transition.
    Faulted,
}

/// Interrupt group whose poll reservation owns its source mask.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Poll {
    /// All host TX completion sources.
    Tx,
    /// MCU receive ring.
    RxMcu,
    /// Data receive ring, including firmware wake-driven work.
    RxData,
}

impl Poll {
    /// All interrupt groups, in their fixed scheduling-array order.
    pub const ALL: [Self; 3] = [Self::Tx, Self::RxMcu, Self::RxData];

    /// Index in a three-element array ordered by interrupt group.
    #[must_use = "select the matching poll group"]
    pub const fn index(self) -> usize {
        match self {
            Self::Tx => 0,
            Self::RxMcu => 1,
            Self::RxData => 2,
        }
    }

    const fn mask(self) -> u32 {
        match self {
            Self::Tx => IRQ_TX,
            Self::RxMcu => IRQ_RX_MCU,
            Self::RxData => IRQ_RX_DATA,
        }
    }
}

/// A host poll reservation. Tickets never repeat across controller restarts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    /// Poll group owned by this reservation.
    pub poll: Poll,
    serial: u64,
}

/// Snapshot of an interrupt acknowledged under the controller lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interrupt {
    /// Enabled host interrupt bits acknowledged by this invocation.
    pub acknowledged: u32,
    /// Raw firmware software-interrupt status, or zero when absent.
    pub firmware_status: u32,
    /// Newly reserved TX, MCU RX, and data RX poll tickets in that order.
    pub schedule: [Option<Ticket>; 3],
}

/// Failure of WFDMA configuration, access, or poll ownership.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Operation is incompatible with the reported lifecycle state.
    State(State),
    /// Checked register transaction failed.
    Register(mmio::Error<E>),
    /// Register returned the all-ones unavailable value.
    Unavailable,
    /// DMA is enabled or busy during an operation requiring idle hardware.
    UnexpectedDmaActive,
    /// Ring inventory is missing or duplicates a profile ring.
    RingProfile,
    /// Coherent descriptor extents overlap.
    RingOverlap,
    /// Register readback or cursor is outside the configured profile.
    RingIndex,
    /// Firmware reset or altered the suspended WFDMA configuration.
    RetentionLost,
    /// Firmware signaled a recovery transition; the old epoch must retire.
    FirmwareRecovery(u32),
    /// A receive ring has no posted descriptors at start.
    RxUnposted,
    /// Poll completion does not own the active reservation.
    WrongTicket,
    /// Monotonically increasing poll ticket counter has been exhausted.
    TicketExhausted,
}

/// Exclusive logical owner of WFDMA and its interrupt mask.
///
/// The adapter serializes all operations with the same register owner, stops
/// new submissions before stopping DMA, and synchronizes IRQ/NAPI before
/// releasing old mappings. Idle only means the WFDMA busy bits cleared; it
/// does not fence firmware tokens or other engines.
#[derive(Debug)]
pub struct Controller {
    state: State,
    serial: u64,
    pending: [Option<Ticket>; 3],
    wake_again: bool,
    rings: Option<[RingMemory; 5]>,
    retained: Option<Retained>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Retained {
    global: u32,
    cursors: [[u32; 2]; 5],
}

impl Controller {
    /// Create the controller before establishing hardware state.
    #[must_use = "retain one controller for the device lifetime"]
    pub const fn new() -> Self {
        Self {
            state: State::Unknown,
            serial: 0,
            pending: [None; 3],
            wake_again: false,
            rings: None,
            retained: None,
        }
    }

    /// Inspect the last confirmed WFDMA lifecycle state.
    #[must_use = "inspect the DMA lifecycle before handing over memory"]
    pub const fn state(&self) -> State {
        self.state
    }

    fn require<E>(&self, state: State) -> Result<(), Error<E>> {
        if self.state != state {
            return Err(Error::State(self.state));
        }
        Ok(())
    }

    fn execute<B: mmio::Io, T>(
        &mut self,
        registers: &mut Registers<B>,
        operation: impl FnOnce(&mut Self, &mut Registers<B>) -> Result<T, Error<B::Error>>,
    ) -> Result<T, Error<B::Error>> {
        let result = operation(self, registers);
        if matches!(
            result,
            Err(Error::Register(_)
                | Error::Unavailable
                | Error::UnexpectedDmaActive
                | Error::TicketExhausted
                | Error::RetentionLost
                | Error::FirmwareRecovery(_))
        ) {
            self.state = State::Faulted;
            // Keep the original error. A failed mask is also ambiguous.
            let _ = registers.write(HOST_ENABLE, 0);
            let _ = registers.write(PCIE_MASK, 0);
        }
        result
    }

    /// Close interrupt admission without claiming a DMA fence. In-flight
    /// command owners can be joined separately before stopping the engines.
    ///
    /// # Errors
    /// Controller is not running or interrupt masking fails.
    pub fn close_interrupts<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
    ) -> Result<(), Error<B::Error>> {
        self.require(State::Running)?;
        self.execute(registers, |owner, regs| {
            owner.pending = [None; 3];
            owner.wake_again = false;
            regs.write(HOST_ENABLE, 0).map_err(Error::Register)?;
            regs.write(PCIE_MASK, 0).map_err(Error::Register)?;
            owner.state = State::Quiescing;
            Ok(())
        })
    }

    /// Disable the engines without resetting ring geometry or pointers.
    /// The caller must have obtained HIF idle, closed submissions, masked
    /// IRQs and joined all descriptor workers. No mapping is freed.
    ///
    /// # Errors
    /// Interrupt admission is not quiescing or register access fails.
    pub fn begin_suspend<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
    ) -> Result<(), Error<B::Error>> {
        self.require(State::Quiescing)?;
        self.execute(registers, |owner, regs| {
            update(regs, GLOBAL, DMA_ENABLE, 0)?;
            owner.state = State::Suspending;
            Ok(())
        })
    }

    /// Check hardware stop and capture the exact retained ring indices.
    ///
    /// # Errors
    /// Wrong state, register access or inconsistent ring geometry.
    pub fn poll_suspended<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
    ) -> Result<bool, Error<B::Error>> {
        self.require(State::Suspending)?;
        self.execute(registers, |owner, regs| {
            let global = read(regs, GLOBAL)?;
            if global & (DMA_BUSY | DMA_ENABLE) != 0 {
                return Ok(false);
            }
            owner.retained = Some(owner.snapshot(regs, global)?);
            owner.state = State::Suspended;
            Ok(true)
        })
    }

    fn snapshot<B: mmio::Io>(
        &self,
        regs: &mut Registers<B>,
        global: u32,
    ) -> Result<Retained, Error<B::Error>> {
        let rings = self.rings.ok_or(Error::RingProfile)?;
        let mut cursors = [[0; 2]; 5];
        for (ring, cursor) in rings.into_iter().zip(&mut cursors) {
            let spec = ring.kind().spec();
            let r = spec.registers;
            if read(regs, Address::Bar(r.descriptor_base))? != ring.base()
                || usize::try_from(read(regs, Address::Bar(r.count))?).ok() != Some(spec.count)
            {
                return Err(Error::RetentionLost);
            }
            for (value, offset) in cursor.iter_mut().zip([r.cpu_index, r.dma_index]) {
                *value = read(regs, Address::Bar(offset))?;
                if usize::try_from(*value).map_or(true, |index| index >= spec.count) {
                    return Err(Error::RetentionLost);
                }
            }
        }
        Ok(Retained {
            global: global & (CONFIG | STOP_MASK),
            cursors,
        })
    }

    /// Resume the original descriptor owners after driver ownership returns.
    /// Verify the firmware retention flag, base/count and both cursors for
    /// every ring before enabling either engine. A lost configuration needs
    /// recovery, not an in-place index reset. Kick all poll groups to service
    /// retained completions even if no new interrupt arrives.
    ///
    /// # Errors
    /// Wrong state, lost retention, register access or exhausted tickets.
    pub fn resume_retained<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
    ) -> Result<[Ticket; 3], Error<B::Error>> {
        self.require(State::Suspended)?;
        self.execute(registers, |owner, regs| {
            if let Some(status) = recovery_notification(regs)? {
                return Err(Error::FirmwareRecovery(status));
            }
            let global = read(regs, GLOBAL)?;
            if read(regs, REINIT)? & 2 == 0
                || global & (DMA_ENABLE | DMA_BUSY) != 0
                || Some(owner.snapshot(regs, global)?) != owner.retained
            {
                return Err(Error::RetentionLost);
            }
            // Reserve RX masks before enabling hardware. TX completion
            // interrupts remain enabled independently of command reaping.
            let tickets = [
                owner.ticket(Poll::Tx)?,
                owner.reserve(Poll::RxMcu)?,
                owner.reserve(Poll::RxData)?,
            ];
            update(regs, MCU_ENABLE, MCU_SOURCES, MCU_SOURCES)?;
            update(regs, GLOBAL, DMA_ENABLE, DMA_ENABLE)?;
            regs.write(HOST_ENABLE, owner.enabled())
                .map_err(Error::Register)?;
            regs.write(PCIE_MASK, 0xff).map_err(Error::Register)?;
            owner.retained = None;
            owner.state = State::Running;
            Ok(tickets)
        })
    }

    /// Mask interrupts and request DMA stop. May also recover from a fault.
    ///
    /// # Errors
    /// Device register access failed.
    pub fn begin_stop<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
    ) -> Result<(), Error<B::Error>> {
        self.execute(registers, |owner, regs| {
            owner.pending = [None; 3];
            owner.rings = None;
            owner.retained = None;
            owner.wake_again = false;
            regs.write(HOST_ENABLE, 0).map_err(Error::Register)?;
            regs.write(PCIE_MASK, 0).map_err(Error::Register)?;
            update(regs, MCU_ENABLE, MCU_SOURCES, 0)?;
            update(regs, GLOBAL, STOP_MASK, 0)?;
            owner.state = State::Stopping;
            Ok(())
        })
    }

    /// Sample quiescence once. The adapter supplies the polling deadline and
    /// interval (reference: 100 ms maximum, 1 ms interval).
    ///
    /// # Errors
    /// Not stopping or register access failed.
    pub fn poll_stopped<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
    ) -> Result<bool, Error<B::Error>> {
        self.require(State::Stopping)?;
        self.execute(registers, |owner, regs| {
            if read(regs, GLOBAL)? & (DMA_BUSY | DMA_ENABLE) != 0 {
                return Ok(false);
            }
            update(regs, EXT0, 1 << 6, 0)?;
            update(regs, SCHEDULER, 1 << 28, 1 << 28)?;
            owner.state = State::Idle;
            Ok(true)
        })
    }

    /// Configure all five rings while DMA is stopped.
    ///
    /// The caller must first synchronize IRQ/NAPI, fence old DMA/firmware and
    /// initialize the coherent descriptors. Post RX owners after this call;
    /// no producer index is reset after posting.
    ///
    /// # Errors
    /// Wrong state, incorrect ring profile, overlapping allocations or I/O.
    pub fn configure<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        rings: [RingMemory; 5],
        force_reset: bool,
    ) -> Result<(), Error<B::Error>> {
        self.require(State::Idle)?;
        let rings = validate_rings(rings)?;
        self.execute(registers, |owner, regs| {
            require_idle(regs)?;
            if force_reset {
                update(regs, RESET, RESET_MASK, 0)?;
                update(regs, RESET, RESET_MASK, RESET_MASK)?;
            }
            require_idle(regs)?;
            for (offset, value) in PREFETCH {
                regs.write(reg(offset), value).map_err(Error::Register)?;
            }
            regs.write(RESET_TX, u32::MAX).map_err(Error::Register)?;
            regs.write(RESET_RX, u32::MAX).map_err(Error::Register)?;
            regs.write(DELAY, 0).map_err(Error::Register)?;
            for ring in rings {
                let spec = ring.kind().spec();
                let r = spec.registers;
                let count = u32::try_from(spec.count).map_err(|_| Error::RingIndex)?;
                for (offset, value) in [
                    (r.cpu_index, 0),
                    (r.dma_index, 0),
                    (r.count, count),
                    (r.descriptor_base, ring.base()),
                ] {
                    regs.write(Address::Bar(offset), value)
                        .map_err(Error::Register)?;
                }
            }
            update(regs, GLOBAL, CONFIG | DMA_ENABLE | (1 << 27), CONFIG)?;
            owner.rings = Some(rings);
            owner.state = State::Configured;
            Ok(())
        })
    }

    /// Enable DMA after the adapter posted RX buffers and installed pollers.
    ///
    /// The adapter owns coherent descriptor publication barriers and must
    /// prevent submissions until this operation succeeds.
    ///
    /// # Errors
    /// Wrong state, invalid ring cursors, absent RX buffers, or failed I/O.
    pub fn start<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
    ) -> Result<(), Error<B::Error>> {
        self.require(State::Configured)?;
        self.execute(registers, |owner, regs| {
            require_idle(regs)?;
            let rings = owner.rings.ok_or(Error::RingProfile)?;
            for ring in rings {
                let kind = ring.kind();
                let r = kind.spec().registers;
                if read(regs, Address::Bar(r.descriptor_base))? != ring.base()
                    || usize::try_from(read(regs, Address::Bar(r.count))?).ok()
                        != Some(kind.spec().count)
                {
                    return Err(Error::RingIndex);
                }
                let cpu = read(regs, Address::Bar(r.cpu_index))?;
                let dma = read(regs, Address::Bar(r.dma_index))?;
                if dma != 0
                    || (kind.is_tx() && cpu != 0)
                    || usize::try_from(cpu).map_or(true, |index| index > kind.capacity())
                {
                    return Err(Error::RingIndex);
                }
                if !kind.is_tx() && cpu == 0 {
                    return Err(Error::RxUnposted);
                }
            }
            // Clear stale enabled-source status before DMA can generate new work.
            regs.write(HOST_STATUS, IRQ_ALL).map_err(Error::Register)?;
            let sw = read(regs, MCU_STATUS)?;
            regs.write(MCU_STATUS, sw).map_err(Error::Register)?;
            update(regs, GLOBAL, DMA_ENABLE, DMA_ENABLE)?;
            update(regs, EXT1, 1 << 28, 1 << 28)?;
            update(regs, RX_PRIORITY, 0x0f00, 0x0f00)?;
            update(regs, REINIT, 1 << 1, 1 << 1)?;
            update(regs, MCU_ENABLE, MCU_SOURCES, MCU_SOURCES)?;
            regs.write(HOST_ENABLE, IRQ_ALL).map_err(Error::Register)?;
            regs.write(PCIE_MASK, 0xff).map_err(Error::Register)?;
            owner.state = State::Running;
            Ok(())
        })
    }

    fn enabled(&self) -> u32 {
        Poll::ALL.into_iter().fold(IRQ_ALL, |mask, poll| {
            if self.pending[poll.index()].is_some() {
                mask & !poll.mask()
            } else {
                mask
            }
        })
    }

    pub(crate) fn ticket<E>(&mut self, poll: Poll) -> Result<Ticket, Error<E>> {
        self.serial = self.serial.checked_add(1).ok_or(Error::TicketExhausted)?;
        Ok(Ticket {
            poll,
            serial: self.serial,
        })
    }

    fn reserve<E>(&mut self, poll: Poll) -> Result<Ticket, Error<E>> {
        let ticket = self.ticket(poll)?;
        self.pending[poll.index()] = Some(ticket);
        Ok(ticket)
    }

    /// Snapshot and acknowledge enabled interrupt sources; mask a whole poll
    /// group until its matching ticket completes.
    ///
    /// # Errors
    /// Not running, failed I/O or exhausted host ticket space.
    pub fn interrupt<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
    ) -> Result<Interrupt, Error<B::Error>> {
        self.require(State::Running)?;
        self.execute(registers, |owner, regs| {
            regs.write(HOST_ENABLE, 0).map_err(Error::Register)?;
            let acknowledged = read(regs, HOST_STATUS)? & owner.enabled();
            regs.write(HOST_STATUS, acknowledged)
                .map_err(Error::Register)?;
            let firmware_status = if acknowledged & IRQ_MCU != 0 {
                let status = read(regs, MCU_STATUS)?;
                regs.write(MCU_STATUS, status).map_err(Error::Register)?;
                status
            } else {
                0
            };
            if firmware_status & RECOVERY_STATUS != 0 {
                return Err(Error::FirmwareRecovery(firmware_status));
            }
            let mut work = acknowledged;
            if firmware_status & WAKE_RX != 0 {
                if owner.pending[Poll::RxData.index()].is_some() {
                    owner.wake_again = true;
                }
                work |= IRQ_RX_DATA;
            }
            let mut schedule = [None; 3];
            for poll in Poll::ALL {
                if work & poll.mask() != 0 && owner.pending[poll.index()].is_none() {
                    schedule[poll.index()] = Some(owner.reserve(poll)?);
                }
            }
            regs.write(HOST_ENABLE, owner.enabled())
                .map_err(Error::Register)?;
            Ok(Interrupt {
                acknowledged,
                firmware_status,
                schedule,
            })
        })
    }

    /// Retire the ticket only after the OS successfully completed its poll.
    /// A concurrent MCU wake returns a fresh RX ticket rather than losing it.
    ///
    /// # Errors
    /// Not running, stale ticket, failed I/O or exhausted ticket space.
    pub fn complete<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        ticket: Ticket,
    ) -> Result<Option<Ticket>, Error<B::Error>> {
        self.require(State::Running)?;
        if self.pending[ticket.poll.index()] != Some(ticket) {
            return Err(Error::WrongTicket);
        }
        self.execute(registers, |owner, regs| {
            if ticket.poll == Poll::RxData && owner.wake_again {
                owner.wake_again = false;
                return owner.reserve(ticket.poll).map(Some);
            }
            owner.pending[ticket.poll.index()] = None;
            regs.write(HOST_ENABLE, owner.enabled())
                .map_err(Error::Register)?;
            Ok(None)
        })
    }
}

impl Default for Controller {
    fn default() -> Self {
        Self::new()
    }
}

fn read<B: mmio::Io>(regs: &mut Registers<B>, address: Address) -> Result<u32, Error<B::Error>> {
    let value = regs.read(address).map_err(Error::Register)?;
    if value == u32::MAX {
        return Err(Error::Unavailable);
    }
    Ok(value)
}

fn update<B: mmio::Io>(
    regs: &mut Registers<B>,
    address: Address,
    mask: u32,
    value: u32,
) -> Result<(), Error<B::Error>> {
    let old = read(regs, address)?;
    regs.write(address, (old & !mask) | value)
        .map_err(Error::Register)
}

fn validate_rings<E>(mut rings: [RingMemory; 5]) -> Result<[RingMemory; 5], Error<E>> {
    rings.sort_unstable_by_key(|ring| RINGS.iter().position(|kind| *kind == ring.kind()));
    for (index, ring) in rings.iter().enumerate() {
        if ring.kind() != RINGS[index] {
            return Err(Error::RingProfile);
        }
        let start = u64::from(ring.base());
        let end =
            start + u64::try_from(ring.kind().spec().count * 16).map_err(|_| Error::RingIndex)?;
        for other in &rings[..index] {
            let other_start = u64::from(other.base());
            let other_end = other_start
                + u64::try_from(other.kind().spec().count * 16).map_err(|_| Error::RingIndex)?;
            if start < other_end && other_start < end {
                return Err(Error::RingOverlap);
            }
        }
    }
    Ok(rings)
}

fn require_idle<B: mmio::Io>(regs: &mut Registers<B>) -> Result<(), Error<B::Error>> {
    if read(regs, GLOBAL)? & (DMA_BUSY | DMA_ENABLE) != 0 {
        return Err(Error::UnexpectedDmaActive);
    }
    Ok(())
}
