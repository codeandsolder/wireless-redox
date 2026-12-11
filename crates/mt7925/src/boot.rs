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
    /// Monotonic time in milliseconds, in the same domain as boot deadlines.
    fn now_ms(&self) -> u64;
    /// Sleep in process context for at least the requested milliseconds.
    fn sleep_ms(&mut self, milliseconds: u64);
}

/// Transaction-scoped access to the exclusive BAR and DMA controller.
///
/// A kernel implementation acquires its IRQ-safe lock for exactly this
/// closure and releases it before returning. The boot owner never sleeps,
/// waits for an MCU response, or invokes a transport inside a transaction.
/// The implementation must reject access after its epoch closes.
pub trait Control {
    /// Error from the hardware register backend.
    type BusError;
    /// Exclusive checked BAR backend.
    type Bus: mmio::Io<Error = Self::BusError>;

    /// Device generation to which this control port belongs.
    fn epoch(&self) -> Epoch;

    /// Perform one bounded, non-sleeping transaction.
    ///
    /// # Errors
    /// The epoch is closed or the supplied operation fails.
    fn transaction<R>(
        &mut self,
        operation: impl FnOnce(
            &mut Registers<Self::Bus>,
            &mut dma::Controller,
        ) -> Result<R, Error<Self::BusError>>,
    ) -> Result<R, Error<Self::BusError>>;

    /// Bracket a runtime hardware observation with the latched recovery
    /// status inside the same serialized register transaction. A completed
    /// firmware recovery may already have cleared its internal state words.
    /// Do not consume the interrupt: the IRQ owner must close the epoch.
    ///
    /// # Errors
    /// Closed or non-running epoch, recovery indication, or observation failure.
    fn observe_runtime<R>(
        &mut self,
        observe: impl FnOnce(&mut Registers<Self::Bus>) -> Result<R, Error<Self::BusError>>,
    ) -> Result<R, Error<Self::BusError>> {
        self.transaction(|registers, dma| {
            if dma.state() != dma::State::Running {
                return Err(Error::DmaState(dma.state()));
            }
            check_recovery(registers)?;
            let result = observe(registers);
            check_recovery(registers)?;
            result
        })
    }
}

/// Admission state of the device boot owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No device epoch has been admitted.
    Cold,
    /// Driver owns the reset subsystem; DMA and download can be prepared.
    Reset,
    /// Firmware startup is in progress; ordinary requests remain excluded.
    Downloading,
    /// Firmware-ready polling and admission checks have succeeded.
    Ready,
    /// Driver relinquished ownership to firmware.
    FirmwareOwned,
    /// Driver ownership regained, but DMA resume is not yet confirmed.
    ResumePending,

    /// An ambiguous or failed transition requires recovery.
    Faulted,
}

/// Hardware handshake whose polling budget may be exhausted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Wait for firmware to acknowledge ownership.
    FirmwareOwnership,
    /// Wait for driver ownership to be acknowledged.
    DriverOwnership,
    /// Wait for subsystem initialization after reset release.
    Reset,
    /// Wait for the ROM download-ready state.
    DownloadReady,
    /// Wait for N9 firmware readiness after RAM start.
    FirmwareReady,
    /// Wait for the station-table update engine to become idle.
    WtblIdle,
    /// Wait for the station admission-counter clear to finish.
    WtblUpdate,
}

/// Identification read from device registers before reset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chip {
    /// Hardware chip identifier, required to equal 0x7925.
    pub id: u32,
    /// Low byte of the hardware revision register.
    pub revision: u8,
}

/// Failure of a boot admission or register handshake.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Requested transition is not permitted from the reported state.
    State(State),
    /// Epoch belongs to another device or is not strictly newer.
    WrongEpoch,
    /// The control epoch has closed; no further register access is admitted.
    Closed,
    /// The MCU session already owns a request or requires recovery.
    SessionNotIdle,
    /// WFDMA has not reached the required running state.
    DmaState(dma::State),
    /// Failure while reading the latched DMA recovery status.
    Dma(dma::Error<E>),
    /// Checked register access or remap failed.
    Register(mmio::Error<E>),
    /// A register returned the all-ones unavailable value.
    Unavailable,
    /// Hardware chip ID differs from the MT7925 profile.
    UnexpectedChip(u32),
    /// Resume requires restoring the WFDMA reinitialization indication.
    ReinitRequired,
    /// The named handshake did not finish within its polling budget.
    Timeout(Phase),
    /// Station index lies outside the hardware table.
    InvalidStation,
    /// The absolute deadline cannot be represented.
    ClockOverflow,
}

fn check_recovery<B: mmio::Io>(registers: &mut Registers<B>) -> Result<(), Error<B::Error>> {
    if let Some(status) = dma::recovery_notification(registers).map_err(Error::Dma)? {
        return Err(Error::Dma(dma::Error::FirmwareRecovery(status)));
    }
    Ok(())
}

/// Failure while bringing the firmware from ROM to ready state.
#[derive(Debug, Eq, PartialEq)]
pub enum DownloadError<R, T> {
    /// Ownership, register access, or boot admission failed.
    Boot(Error<R>),
    /// The restart command could not be published.
    Restart(transport::Error<T>),
    /// Patch acquisition, transfer, finish, or cleanup failed.
    Patch(firmware::LoadError<transport::Error<T>>),
    /// RAM region download or firmware start failed.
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
    /// Clear admission counters for a quiesced station in this epoch.
    /// The caller serializes all WTBL operations; this is not a station fence.
    ///
    /// # Errors
    /// Device is not ready, index or epoch is invalid, or the update fails.
    pub fn clear_station_counters<C: Control, T: Time>(
        &self,
        control: &mut C,
        time: &mut T,
        station: crate::status::Station,
    ) -> Result<(), Error<C::BusError>> {
        const BUSY: u32 = 1 << 31;
        const CLEAR: u32 = 1 << 14;
        if self.state != State::Ready {
            return Err(Error::State(self.state));
        }
        if self.epoch != Some(station.epoch) || control.epoch() != station.epoch {
            return Err(Error::WrongEpoch);
        }
        if usize::from(station.wlan) >= crate::status::STATION_COUNT {
            return Err(Error::InvalidStation);
        }
        require_running(control)?;
        let address = Address::Physical(0x820d_4380);
        // The mt76 reference uses a 5000-microsecond polling budget.
        // Sleep between polls rather than holding an IRQ-safe lock.
        if !poll(control, time, address, BUSY, 0, 5)? {
            return Err(Error::Timeout(Phase::WtblIdle));
        }
        control.transaction(|regs, _| {
            let old = read_register(regs, address)?;
            if old & BUSY != 0 {
                return Err(Error::Timeout(Phase::WtblIdle));
            }
            regs.write(
                address,
                (old & !(0xfff | CLEAR)) | CLEAR | u32::from(station.wlan),
            )
            .map_err(Error::Register)
        })?;
        if !poll(control, time, address, BUSY, 0, 5)? {
            return Err(Error::Timeout(Phase::WtblUpdate));
        }
        Ok(())
    }

    /// Program the fixed legacy and HE management-rate entries consumed
    /// by Connac3 descriptors, using the native rate table inventory.
    /// No TX producer may run until the table has been initialized.
    /// # Errors
    /// Wrong epoch, firmware not ready, or checked register access failed.
    pub fn initialize_basic_rates<C: Control>(
        &self,
        control: &mut C,
    ) -> Result<(), Error<C::BusError>> {
        if self.state != State::Ready {
            return Err(Error::State(self.state));
        }
        if self.epoch != Some(control.epoch()) {
            return Err(Error::WrongEpoch);
        }
        require_running(control)?;
        control.transaction(|regs, _| {
            const CONTROL: Address = Address::Physical(0x820d_43b0);
            const DATA0: Address = Address::Physical(0x820d_43b8);
            const DATA1: Address = Address::Physical(0x820d_43bc);
            for (index, word) in crate::legacy::fixed_table() {
                regs.write(DATA0, word).map_err(Error::Register)?;
                regs.write(DATA1, 1 << 6).map_err(Error::Register)?;
                regs.write(CONTROL, (1 << 31) | (1 << 16) | u32::from(index))
                    .map_err(Error::Register)?;
            }
            // Flush posted writes through the same mapped register window.
            read_register(regs, CONTROL)?;
            Ok(())
        })
    }

    /// Create the cold boot owner for a unique device instance.
    #[must_use = "retain a single boot owner per device"]
    pub const fn new(device: NonZeroU64) -> Self {
        Self {
            device,
            epoch: None,
            state: State::Cold,
        }
    }

    /// Inspect the current boot admission state.
    #[must_use = "check the boot stage before admitting ordinary MCU commands"]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Return the latest admitted epoch, including a failed reset attempt.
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
    pub fn reset_after_fence<C: Control, T: Time>(
        &mut self,
        control: &mut C,
        time: &mut T,
        epoch: Epoch,
        aspm: bool,
    ) -> Result<Chip, Error<C::BusError>> {
        if epoch != control.epoch()
            || epoch.device != self.device
            || self
                .epoch
                .is_some_and(|old| epoch.generation <= old.generation)
        {
            return Err(Error::WrongEpoch);
        }
        self.epoch = Some(epoch);
        self.state = State::Faulted;
        ownership(control, time, false, aspm)?;
        ownership(control, time, true, aspm)?;
        let id = read(control, CHIP_ID)?;
        if id != 0x7925 {
            return Err(Error::UnexpectedChip(id));
        }
        let revision = read(control, CHIP_REV)?.to_le_bytes()[0];
        update(control, EMI, 1 << 1, 1 << 1)?;
        update(control, RESET, RESET_RELEASE, 0)?;
        time.sleep_ms(RESET_HOLD_MS);
        update(control, RESET, RESET_RELEASE, RESET_RELEASE)?;
        if !poll(control, time, RESET, INIT_DONE, INIT_DONE, RESET_TIMEOUT_MS)? {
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
    pub fn download<C: Control, T: Time, L: Link>(
        &mut self,
        control: &mut C,
        time: &mut T,
        transport: &mut SessionTransport<'_, L>,
        images: (Patch<'_>, Ram<'_>),
        aspm: bool,
    ) -> Result<PatchOutcome, DownloadError<C::BusError, L::Error>> {
        if self.state != State::Reset {
            return Err(DownloadError::Boot(Error::State(self.state)));
        }
        if self.epoch != Some(transport.epoch()) || self.epoch != Some(control.epoch()) {
            return Err(DownloadError::Boot(Error::WrongEpoch));
        }
        require_running(control).map_err(DownloadError::Boot)?;
        if !transport.is_idle() {
            return Err(DownloadError::Boot(Error::SessionNotIdle));
        }
        self.state = State::Downloading;
        let result = download(control, time, transport, images, aspm);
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
    pub fn release_to_firmware<C: Control, T: Time>(
        &mut self,
        control: &mut C,
        time: &mut T,
    ) -> Result<(), Error<C::BusError>> {
        if self.state != State::Ready {
            return Err(Error::State(self.state));
        }
        if self.epoch != Some(control.epoch()) {
            return Err(Error::WrongEpoch);
        }
        self.state = State::Faulted;
        ownership(control, time, false, false)?;
        self.state = State::FirmwareOwned;
        Ok(())
    }

    /// Regain driver ownership. The adapter must check the WFDMA reinit
    /// flag and restore its runtime rings before completing resume admission.
    ///
    /// # Errors
    /// Wrong state or failed ownership negotiation.
    pub fn regain_from_firmware<C: Control, T: Time>(
        &mut self,
        control: &mut C,
        time: &mut T,
        aspm: bool,
    ) -> Result<(), Error<C::BusError>> {
        if self.state != State::FirmwareOwned {
            return Err(Error::State(self.state));
        }
        if self.epoch != Some(control.epoch()) {
            return Err(Error::WrongEpoch);
        }
        self.state = State::Faulted;
        ownership(control, time, true, aspm)?;
        self.state = State::ResumePending;
        Ok(())
    }
}

impl Boot {
    /// Complete runtime resume after the adapter checked and restored DMA.
    ///
    /// # Errors
    /// Wrong state, missing reinit flag, wrong DMA state or register failure.
    pub fn resume_after_dma<C: Control>(
        &mut self,
        control: &mut C,
    ) -> Result<(), Error<C::BusError>> {
        if self.state != State::ResumePending {
            return Err(Error::State(self.state));
        }
        if self.epoch != Some(control.epoch()) {
            return Err(Error::WrongEpoch);
        }
        match control.transaction(|regs, dma| {
            if dma.state() != dma::State::Running {
                return Err(Error::DmaState(dma.state()));
            }
            read_register(regs, REINIT)
        }) {
            Ok(value) if value & 2 != 0 => {
                self.state = State::Ready;
                Ok(())
            }
            Ok(_) => Err(Error::ReinitRequired),
            Err(error @ Error::DmaState(_)) => Err(error),
            Err(error) => {
                self.state = State::Faulted;
                Err(error)
            }
        }
    }
}

fn download<C: Control, T: Time, L: Link>(
    control: &mut C,
    time: &mut T,
    transport: &mut SessionTransport<'_, L>,
    (patch, ram): (Patch<'_>, Ram<'_>),
    aspm: bool,
) -> Result<PatchOutcome, DownloadError<C::BusError, L::Error>> {
    ownership(control, time, false, aspm).map_err(DownloadError::Boot)?;
    ownership(control, time, true, aspm).map_err(DownloadError::Boot)?;
    update(control, PCIE_PM, 1 << 8, 1 << 8).map_err(DownloadError::Boot)?;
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
    if !poll(control, time, MISC, 7, 1, DOWNLOAD_TIMEOUT_MS).map_err(DownloadError::Boot)? {
        return Err(DownloadError::Boot(Error::Timeout(Phase::DownloadReady)));
    }
    let outcome = firmware::load_patch(transport, patch).map_err(DownloadError::Patch)?;
    firmware::load_ram(transport, ram).map_err(DownloadError::Ram)?;
    if !poll(control, time, MISC, 3, 3, READY_TIMEOUT_MS).map_err(DownloadError::Boot)? {
        return Err(DownloadError::Boot(Error::Timeout(Phase::FirmwareReady)));
    }
    require_running(control).map_err(DownloadError::Boot)?;
    Ok(outcome)
}

fn read_register<B: mmio::Io>(
    regs: &mut Registers<B>,
    address: Address,
) -> Result<u32, Error<B::Error>> {
    let value = regs.read(address).map_err(Error::Register)?;
    if value == u32::MAX {
        return Err(Error::Unavailable);
    }
    Ok(value)
}

fn read<C: Control>(control: &mut C, address: Address) -> Result<u32, Error<C::BusError>> {
    control.transaction(|regs, _| read_register(regs, address))
}

fn update<C: Control>(
    control: &mut C,
    address: Address,
    mask: u32,
    value: u32,
) -> Result<(), Error<C::BusError>> {
    control.transaction(|regs, _| {
        let old = read_register(regs, address)?;
        regs.write(address, (old & !mask) | value)
            .map_err(Error::Register)
    })
}

fn require_running<C: Control>(control: &mut C) -> Result<(), Error<C::BusError>> {
    control.transaction(|_, dma| {
        if dma.state() == dma::State::Running {
            Ok(())
        } else {
            Err(Error::DmaState(dma.state()))
        }
    })
}

fn poll<C: Control, T: Time>(
    control: &mut C,
    time: &mut T,
    address: Address,
    mask: u32,
    expected: u32,
    timeout_ms: u64,
) -> Result<bool, Error<C::BusError>> {
    let deadline = time
        .now_ms()
        .checked_add(timeout_ms)
        .ok_or(Error::ClockOverflow)?;
    loop {
        if time.now_ms() > deadline {
            return Ok(false);
        }
        if read(control, address)? & mask == expected {
            return Ok(time.now_ms() <= deadline);
        }
        if time.now_ms() >= deadline {
            return Ok(false);
        }
        time.sleep_ms(1);
    }
}

fn ownership<C: Control, T: Time>(
    control: &mut C,
    time: &mut T,
    driver: bool,
    aspm: bool,
) -> Result<(), Error<C::BusError>> {
    let (request, expected, phase) = if driver {
        (2, 0, Phase::DriverOwnership)
    } else {
        (1, OWN_SYNC, Phase::FirmwareOwnership)
    };
    for _ in 0..OWN_ATTEMPTS {
        control.transaction(|regs, _| regs.write(LPCTL, request).map_err(Error::Register))?;
        if driver && aspm {
            time.sleep_ms(2);
        }
        if poll(control, time, LPCTL, OWN_SYNC, expected, OWN_TIMEOUT_MS)? {
            return Ok(());
        }
    }
    Err(Error::Timeout(phase))
}
