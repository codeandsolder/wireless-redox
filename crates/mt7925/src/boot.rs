// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Reference: mt792x_core.c, mt792x_dma.c, mt792x_regs.h and mt7925/pci_mcu.c.
//! MT7925 `PCIe` ownership, subsystem reset and firmware-ready lifecycle.

use core::num::NonZeroU64;

use crate::{
    dma,
    firmware::{self, Patch, PatchOutcome, Ram},
    mcu::{Command, Destination, LegacyKind},
    mmio::{self, Address, Registers},
    session::Epoch,
    transport::{self, Link, SessionTransport},
};

const LPCTL: Address = Address::Physical(0x7c06_0010);
const MISC: Address = Address::Physical(0x7c06_00f0);
const RESET: Address = Address::Physical(0x7c00_0140);
const CHIP_ID: Address = Address::Physical(0x7001_0200);
const CHIP_REV: Address = Address::Physical(0x7001_0204);
const EMI: Address = Address::Physical(0x1801_1100);
const PCIE_PM: Address = Address::Bar(0x1_0194);
const REINIT: Address = Address::Physical(0x5400_0120);
const OWN_SYNC: u32 = 1 << 2;
const RESET_RELEASE: u32 = 1;
const INIT_DONE: u32 = 1 << 4;
const OWN_ATTEMPTS: u8 = 10;
const OWN_TIMEOUT_MS: u64 = 50;
const RESET_HOLD_MS: u64 = 50;
const RESET_TIMEOUT_MS: u64 = 500;
const DOWNLOAD_TIMEOUT_MS: u64 = 1000;
const READY_TIMEOUT_MS: u64 = 1500;

/// Sleepable platform timing. The clock must be monotonic and sleep must
/// not return before the requested interval has elapsed.
pub trait Time {
    fn now_ms(&self) -> u64;
    fn sleep_ms(&mut self, milliseconds: u64);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Cold,
    Reset,
    Downloading,
    Ready,
    FirmwareOwned,
    ResumePending,

    Faulted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    FirmwareOwnership,
    DriverOwnership,
    Reset,
    DownloadReady,
    FirmwareReady,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chip {
    pub id: u32,
    pub revision: u8,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    State(State),
    WrongEpoch,
    SessionNotIdle,
    DmaState(dma::State),
    Register(mmio::Error<E>),
    Unavailable,
    UnexpectedChip(u32),
    ReinitRequired,
    Timeout(Phase),
    ClockOverflow,
}

#[derive(Debug, Eq, PartialEq)]
pub enum DownloadError<R, T> {
    Boot(Error<R>),
    Restart(transport::Error<T>),
    Patch(firmware::LoadError<transport::Error<T>>),
    Ram(firmware::Failure<transport::Error<T>>),
}

/// Device-lifetime boot owner. The kernel adapter must exclude submissions
/// and synchronize DMA, IRQ/NAPI, firmware token owners and old RX queues
/// before invoking reset or relinquishing driver ownership.
#[derive(Debug)]
pub struct Boot {
    device: NonZeroU64,
    epoch: Option<Epoch>,
    state: State,
}

impl Boot {
    #[must_use = "retain a single boot owner per device"]
    pub const fn new(device: NonZeroU64) -> Self {
        Self {
            device,
            epoch: None,
            state: State::Cold,
        }
    }

    #[must_use = "check the boot stage before admitting ordinary MCU commands"]
    pub const fn state(&self) -> State {
        self.state
    }

    #[must_use = "tag all runtime RX and session owners with the same epoch"]
    pub const fn epoch(&self) -> Option<Epoch> {
        self.epoch
    }

    /// Probe/reset after the platform has fenced the preceding device epoch.
    /// A failed attempt consumes its epoch; retry with a newer generation.
    ///
    /// # Errors
    /// Unrelated or stale epoch, ownership failure, wrong chip, register I/O
    /// failure or reset timeout.
    pub fn reset_after_fence<B: mmio::Io, T: Time>(
        &mut self,
        registers: &mut Registers<B>,
        time: &mut T,
        epoch: Epoch,
        aspm: bool,
    ) -> Result<Chip, Error<B::Error>> {
        if epoch.device != self.device
            || self
                .epoch
                .is_some_and(|old| epoch.generation <= old.generation)
        {
            return Err(Error::WrongEpoch);
        }
        self.epoch = Some(epoch);
        self.state = State::Faulted;
        ownership(registers, time, false, aspm)?;
        ownership(registers, time, true, aspm)?;
        let id = read(registers, CHIP_ID)?;
        if id != 0x7925 {
            return Err(Error::UnexpectedChip(id));
        }
        let revision = read(registers, CHIP_REV)?.to_le_bytes()[0];
        update(registers, EMI, 1 << 1, 1 << 1)?;
        update(registers, RESET, RESET_RELEASE, 0)?;
        time.sleep_ms(RESET_HOLD_MS);
        update(registers, RESET, RESET_RELEASE, RESET_RELEASE)?;
        if !poll(
            registers,
            time,
            RESET,
            INIT_DONE,
            INIT_DONE,
            RESET_TIMEOUT_MS,
        )? {
            return Err(Error::Timeout(Phase::Reset));
        }
        self.state = State::Reset;
        Ok(Chip { id, revision })
    }

    /// Boot the validated vendor firmware after WFDMA is running and the
    /// matching MCU session is installed. Power-on and final ready must both
    /// be observed before this owner admits the normal runtime.
    ///
    /// # Errors
    /// Wrong device epoch or lifecycle, failed ownership or restart,
    /// firmware transfer failure, or a hardware-ready timeout.
    pub fn download<B: mmio::Io, T: Time, L: Link>(
        &mut self,
        registers: &mut Registers<B>,
        time: &mut T,
        dma: &dma::Controller,
        transport: &mut SessionTransport<'_, L>,
        images: (Patch<'_>, Ram<'_>),
        aspm: bool,
    ) -> Result<PatchOutcome, DownloadError<B::Error, L::Error>> {
        if self.state != State::Reset {
            return Err(DownloadError::Boot(Error::State(self.state)));
        }
        if self.epoch != Some(transport.epoch()) {
            return Err(DownloadError::Boot(Error::WrongEpoch));
        }
        if dma.state() != dma::State::Running {
            return Err(DownloadError::Boot(Error::DmaState(dma.state())));
        }
        if !transport.is_idle() {
            return Err(DownloadError::Boot(Error::SessionNotIdle));
        }
        self.state = State::Downloading;
        let result = download(registers, time, transport, images, aspm);
        self.state = if result.is_ok() {
            State::Ready
        } else {
            State::Faulted
        };
        if result.is_err() {
            transport.invalidate();
        }
        result
    }

    /// Hand off ownership after the adapter has stopped new MCU/data work
    /// and established the required quiescence. This does not free DMA.
    ///
    /// # Errors
    /// Wrong state or failed ownership negotiation.
    pub fn release_to_firmware<B: mmio::Io, T: Time>(
        &mut self,
        registers: &mut Registers<B>,
        time: &mut T,
    ) -> Result<(), Error<B::Error>> {
        if self.state != State::Ready {
            return Err(Error::State(self.state));
        }
        self.state = State::Faulted;
        ownership(registers, time, false, false)?;
        self.state = State::FirmwareOwned;
        Ok(())
    }

    /// Regain driver ownership. The adapter must check the WFDMA reinit
    /// flag and restore its runtime rings before completing resume admission.
    ///
    /// # Errors
    /// Wrong state or failed ownership negotiation.
    pub fn regain_from_firmware<B: mmio::Io, T: Time>(
        &mut self,
        registers: &mut Registers<B>,
        time: &mut T,
        aspm: bool,
    ) -> Result<(), Error<B::Error>> {
        if self.state != State::FirmwareOwned {
            return Err(Error::State(self.state));
        }
        self.state = State::Faulted;
        ownership(registers, time, true, aspm)?;
        self.state = State::ResumePending;
        Ok(())
    }
}

impl Boot {
    /// Complete runtime resume after the adapter checked and restored DMA.
    ///
    /// # Errors
    /// Wrong state, missing reinit flag, wrong DMA state or register failure.
    pub fn resume_after_dma<B: mmio::Io>(
        &mut self,
        registers: &mut Registers<B>,
        dma: &dma::Controller,
    ) -> Result<(), Error<B::Error>> {
        if self.state != State::ResumePending {
            return Err(Error::State(self.state));
        }
        if dma.state() != dma::State::Running {
            return Err(Error::DmaState(dma.state()));
        }
        match read(registers, REINIT) {
            Ok(value) if value & 2 != 0 => {
                self.state = State::Ready;
                Ok(())
            }
            Ok(_) => Err(Error::ReinitRequired),
            Err(error) => {
                self.state = State::Faulted;
                Err(error)
            }
        }
    }
}

fn download<B: mmio::Io, T: Time, L: Link>(
    registers: &mut Registers<B>,
    time: &mut T,
    transport: &mut SessionTransport<'_, L>,
    (patch, ram): (Patch<'_>, Ram<'_>),
    aspm: bool,
) -> Result<PatchOutcome, DownloadError<B::Error, L::Error>> {
    ownership(registers, time, false, aspm).map_err(DownloadError::Boot)?;
    ownership(registers, time, true, aspm).map_err(DownloadError::Boot)?;
    update(registers, PCIE_PM, 1 << 8, 1 << 8).map_err(DownloadError::Boot)?;
    transport
        .send(
            Command::Legacy {
                id: 4,
                kind: LegacyKind::Basic,
                destination: Destination::Network,
            },
            &[1, 0, 0, 0],
        )
        .map_err(DownloadError::Restart)?;
    if !poll(registers, time, MISC, 7, 1, DOWNLOAD_TIMEOUT_MS).map_err(DownloadError::Boot)? {
        return Err(DownloadError::Boot(Error::Timeout(Phase::DownloadReady)));
    }
    let outcome = firmware::load_patch(transport, patch).map_err(DownloadError::Patch)?;
    firmware::load_ram(transport, ram).map_err(DownloadError::Ram)?;
    if !poll(registers, time, MISC, 3, 3, READY_TIMEOUT_MS).map_err(DownloadError::Boot)? {
        return Err(DownloadError::Boot(Error::Timeout(Phase::FirmwareReady)));
    }
    Ok(outcome)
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

fn poll<B: mmio::Io, T: Time>(
    regs: &mut Registers<B>,
    time: &mut T,
    address: Address,
    mask: u32,
    expected: u32,
    timeout_ms: u64,
) -> Result<bool, Error<B::Error>> {
    let deadline = time
        .now_ms()
        .checked_add(timeout_ms)
        .ok_or(Error::ClockOverflow)?;
    loop {
        if time.now_ms() > deadline {
            return Ok(false);
        }
        if read(regs, address)? & mask == expected {
            return Ok(time.now_ms() <= deadline);
        }
        if time.now_ms() >= deadline {
            return Ok(false);
        }
        time.sleep_ms(1);
    }
}

fn ownership<B: mmio::Io, T: Time>(
    regs: &mut Registers<B>,
    time: &mut T,
    driver: bool,
    aspm: bool,
) -> Result<(), Error<B::Error>> {
    let (request, expected, phase) = if driver {
        (2, 0, Phase::DriverOwnership)
    } else {
        (1, OWN_SYNC, Phase::FirmwareOwnership)
    };
    for _ in 0..OWN_ATTEMPTS {
        regs.write(LPCTL, request).map_err(Error::Register)?;
        if driver && aspm {
            time.sleep_ms(2);
        }
        if poll(regs, time, LPCTL, OWN_SYNC, expected, OWN_TIMEOUT_MS)? {
            return Ok(());
        }
    }
    Err(Error::Timeout(phase))
}
