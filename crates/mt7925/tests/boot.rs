// SPDX-License-Identifier: GPL-2.0-only
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    num::NonZeroU64,
    rc::Rc,
};
use wireless_mt7925::{
    boot::{Boot, Control, DownloadError, Error, Phase, State, Time},
    dma,
    firmware::{Patch, PatchOutcome, Ram},
    mmio::{Address, Io, Registers},
    pci::{RINGS, RingMemory},
    session::{Epoch, Event, Session},
    transport::{Link, Publication, Received, SessionTransport},
};

const DEVICE: NonZeroU64 = NonZeroU64::MIN;
const EPOCH: Epoch = Epoch {
    device: DEVICE,
    generation: NonZeroU64::MIN,
};
const LP: u32 = 0xe_0010;
const MISC: u32 = 0xe_00f0;
const RESET: u32 = 0xf_0140;
const L1: u32 = 0x15_5024;
const WTBL: u32 = 0x3_4380;

#[derive(Debug, Default)]
struct Clock(u64);
impl Time for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
    fn sleep_ms(&mut self, milliseconds: u64) {
        self.0 += milliseconds;
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
enum Fault {
    #[default]
    None,
    FirmwareOwn,
    DriverOwn,
    Reset,
    Unplug,
    WtblUpdate,
}

#[derive(Debug)]
struct Mock {
    words: BTreeMap<u32, u32>,
    writes: Vec<(u32, u32)>,
    misc: Rc<Cell<u32>>,
    chip: u32,
    fault: Fault,
    own_requests: usize,
}

impl Mock {
    fn new() -> Self {
        Self {
            words: BTreeMap::new(),
            writes: Vec::new(),
            misc: Rc::new(Cell::new(0)),
            chip: 0x7925,
            fault: Fault::None,
            own_requests: 0,
        }
    }

    fn key(&self, offset: u32) -> u32 {
        if (0x13_0000..0x14_0000).contains(&offset) {
            (self.words.get(&L1).copied().unwrap_or_default() & 0xffff_0000) | (offset - 0x13_0000)
        } else {
            offset
        }
    }

    fn get(&self, offset: u32) -> u32 {
        self.words.get(&offset).copied().unwrap_or_default()
    }
}

impl Io for Mock {
    type Error = u8;
    fn read32(&mut self, offset: u32) -> Result<u32, u8> {
        if self.fault == Fault::Unplug {
            return Ok(u32::MAX);
        }
        Ok(match self.key(offset) {
            MISC => self.misc.get(),
            0x7001_0200 => self.chip,
            0x7001_0204 => 0x1234,
            key => self.get(key),
        })
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), u8> {
        let key = self.key(offset);
        self.writes.push((key, value));
        if key == LP {
            self.own_requests += 1;
            let value = match value {
                1 if self.fault != Fault::FirmwareOwn => 4,
                2 if self.fault != Fault::DriverOwn => 0,
                _ => self.get(key),
            };
            self.words.insert(key, value);
        } else if key == RESET {
            self.words.insert(
                key,
                if value & 1 != 0 && self.fault != Fault::Reset {
                    value | 16
                } else {
                    value & !16
                },
            );
        } else if key == WTBL && self.fault == Fault::WtblUpdate {
            self.words.insert(key, value | (1 << 31));
        } else {
            self.words.insert(key, value);
        }
        Ok(())
    }
}

#[derive(Debug)]
struct ControlState {
    regs: Registers<Mock>,
    dma: dma::Controller,
    closed: bool,
}

#[derive(Debug)]
struct Port {
    epoch: Epoch,
    state: Rc<RefCell<ControlState>>,
}

impl Port {
    fn new(backend: Mock) -> Self {
        Self {
            epoch: EPOCH,
            state: Rc::new(RefCell::new(ControlState {
                regs: Registers::new(backend, 0x20_0000),
                dma: dma::Controller::new(),
                closed: false,
            })),
        }
    }

    fn start_dma(&self) -> Result<(), String> {
        let mut state = self.state.borrow_mut();
        state.dma = dma_running(&mut state.regs)?;
        Ok(())
    }

    fn into_backend(self) -> Result<Mock, String> {
        let state = Rc::try_unwrap(self.state).map_err(|_| "retained test control")?;
        Ok(state.into_inner().regs.into_backend())
    }
}

impl Control for Port {
    type BusError = u8;
    type Bus = Mock;

    fn epoch(&self) -> Epoch {
        self.epoch
    }

    fn transaction<R>(
        &mut self,
        operation: impl FnOnce(&mut Registers<Mock>, &mut dma::Controller) -> Result<R, Error<u8>>,
    ) -> Result<R, Error<u8>> {
        let mut state = self.state.borrow_mut();
        if state.closed {
            return Err(Error::Closed);
        }
        let ControlState { regs, dma, .. } = &mut *state;
        operation(regs, dma)
    }
}

#[derive(Debug)]
struct MockLink {
    epoch: Epoch,
    misc: Rc<Cell<u32>>,
    last: Option<(u8, u8, u8)>,
    commands: Vec<u8>,
    scatter: Vec<Vec<u8>>,
    flushes: usize,
    clock: u64,
    power_ready: bool,
    final_ready: bool,
    irq: Option<Rc<RefCell<ControlState>>>,
    close_on_start: bool,
}

impl MockLink {
    const fn new(epoch: Epoch, misc: Rc<Cell<u32>>) -> Self {
        Self {
            epoch,
            misc,
            last: None,
            commands: Vec::new(),
            scatter: Vec::new(),
            flushes: 0,
            clock: 0,
            power_ready: true,
            final_ready: true,
            irq: None,
            close_on_start: false,
        }
    }
}

impl Link for MockLink {
    type Error = u8;

    fn publish(
        &mut self,
        ring: wireless_mt7925::pci::RingKind,
        header: &[u8],
        payload: &[u8],
    ) -> Result<(), Publication<u8>> {
        use wireless_mt7925::pci::RingKind;
        if let Some(irq) = &self.irq {
            // An interrupt can take the same exclusive register/controller
            // owner while the boot caller is publishing a command.
            let mut state = irq
                .try_borrow_mut()
                .map_err(|_| Publication::Unpublished(2))?;
            if self.close_on_start && header.get(36) == Some(&2) {
                state.closed = true;
            }
        }
        if ring == RingKind::TxFirmware {
            assert_eq!(header, []);
            self.scatter.push(payload.to_vec());
            return Ok(());
        }
        assert_eq!(ring, RingKind::TxMcu);
        let id = header[36];
        self.commands.push(id);
        if id == 4 {
            assert_eq!(payload, [1, 0, 0, 0]);
            if self.power_ready {
                self.misc.set(1);
            }
            return Ok(());
        }
        if id == 2 && self.final_ready {
            self.misc.set(3);
        }
        let status = match id {
            0x10 if payload[0] == 1 => 2,
            0x10 => 3,
            _ => 0,
        };
        self.last = Some((id, header[39], status));
        Ok(())
    }

    fn now_ms(&self) -> u64 {
        self.clock
    }

    fn receive(&mut self, scratch: &mut [u8], deadline_ms: u64) -> Result<Option<Received>, u8> {
        if let Some(irq) = &self.irq {
            let mut state = irq.try_borrow_mut().map_err(|_| 2_u8)?;
            let ControlState { regs, dma, .. } = &mut *state;
            dma.interrupt(regs).map_err(|_| 3_u8)?;
        }
        let Some((id, seq, status)) = self.last.take() else {
            self.clock = deadline_ms;
            return Ok(None);
        };
        self.clock += 1;
        scratch[..44].fill(0);
        scratch[37] = seq;
        scratch[40] = status;
        Ok(Some(Received {
            epoch: self.epoch,
            len: if matches!(id, 7 | 0x10) { 41 } else { 44 },
        }))
    }

    fn event(&mut self, _: Event<'_>) -> Result<(), u8> {
        Err(1)
    }

    fn flush_firmware(&mut self, _: u64) -> Result<(), u8> {
        self.flushes += 1;
        Ok(())
    }
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn dma_running(regs: &mut Registers<Mock>) -> Result<dma::Controller, String> {
    let mut ctrl = dma::Controller::new();
    check(ctrl.begin_stop(regs))?;
    assert!(check(ctrl.poll_stopped(regs))?);
    let mut rings = [check(RingMemory::new(
        RINGS[0],
        0x1_0000,
        RINGS[0].spec().count * 16,
    ))?; 5];
    for (index, kind) in RINGS.into_iter().enumerate() {
        let base = (u64::try_from(index).map_err(|e| e.to_string())? + 1) * 0x1_0000;
        rings[index] = check(RingMemory::new(kind, base, kind.spec().count * 16))?;
    }
    check(ctrl.configure(regs, rings, false))?;
    for kind in RINGS.into_iter().filter(|kind| !kind.is_tx()) {
        check(regs.write(Address::Bar(kind.spec().registers.cpu_index), 8))?;
    }
    check(ctrl.start(regs))?;
    Ok(ctrl)
}

fn images() -> ([u8; 161], [u8; 77]) {
    let mut patch = [0; 161];
    for (offset, value) in [
        (44, 1_u32),
        (96, 2),
        (100, 160),
        (104, 1),
        (108, 0x90_0000),
        (112, 1),
    ] {
        patch[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    patch[160] = 0x55;
    let mut ram = [0; 77];
    ram[0] = 0x66;
    ram[17..21].copy_from_slice(&0x90_d000_u32.to_le_bytes());
    ram[21..25].copy_from_slice(&1_u32.to_le_bytes());
    ram[25] = 0x20;
    ram[43] = 1;
    (patch, ram)
}

#[test]
fn complete_boot_and_runtime_ownership() -> Result<(), String> {
    let backend = Mock::new();
    let misc = Rc::clone(&backend.misc);
    let mut port = Port::new(backend);
    let mut clock = Clock::default();
    let mut boot = Boot::new(DEVICE);
    let chip = check(boot.reset_after_fence(&mut port, &mut clock, EPOCH, true))?;
    assert_eq!(chip.id, 0x7925);
    assert_eq!(chip.revision, 0x34);
    assert_eq!(clock.0, 52);
    assert_eq!(boot.state(), State::Reset);
    port.start_dma()?;
    let (patch, ram) = images();
    let pair = (check(Patch::parse(&patch))?, check(Ram::parse(&ram))?);
    let mut session = Session::new(EPOCH);
    let mut link = MockLink::new(EPOCH, misc);
    let mut scratch = [0; 64];
    {
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            check(boot.download(&mut port, &mut clock, &mut transport, pair, true))?,
            PatchOutcome::Downloaded
        );
    }
    assert_eq!(boot.state(), State::Ready);
    assert_eq!(clock.0, 54);
    assert_eq!(link.commands, [4, 0x10, 5, 7, 0x10, 1, 2]);
    assert_eq!(link.scatter, [vec![0x55], vec![0x66]]);
    assert_eq!(link.flushes, 2);
    assert_eq!(boot.epoch(), Some(EPOCH));
    check(boot.release_to_firmware(&mut port, &mut clock))?;
    assert_eq!(boot.state(), State::FirmwareOwned);
    check(boot.regain_from_firmware(&mut port, &mut clock, true))?;
    assert_eq!(boot.state(), State::ResumePending);
    check(port.state.borrow_mut().regs.write(Address::Bar(0x2120), 0))?;
    assert_eq!(boot.resume_after_dma(&mut port), Err(Error::ReinitRequired));
    check(port.state.borrow_mut().regs.write(Address::Bar(0x2120), 2))?;
    check(boot.resume_after_dma(&mut port))?;
    assert_eq!(boot.state(), State::Ready);
    let backend = port.into_backend()?;
    assert_eq!(backend.get(0x1801_1100), 2);
    assert_eq!(backend.get(0x1_0194), 1 << 8);
    assert_eq!(backend.own_requests, 6);
    Ok(())
}

#[test]
fn ownership_reset_and_identity_failures_are_bounded() -> Result<(), String> {
    for case in 0..5 {
        let mut backend = Mock::new();
        let (expected, duration) = match case {
            0 => {
                backend.fault = Fault::FirmwareOwn;
                (Error::Timeout(Phase::FirmwareOwnership), 500)
            }
            1 => {
                backend.fault = Fault::DriverOwn;
                (Error::Timeout(Phase::DriverOwnership), 520)
            }
            2 => {
                backend.fault = Fault::Reset;
                (Error::Timeout(Phase::Reset), 552)
            }
            3 => {
                backend.chip = 0x7927;
                (Error::UnexpectedChip(0x7927), 2)
            }
            _ => {
                backend.fault = Fault::Unplug;
                (Error::Unavailable, 0)
            }
        };
        let mut port = Port::new(backend);
        let mut clock = Clock::default();
        let mut boot = Boot::new(DEVICE);
        assert_eq!(
            boot.reset_after_fence(&mut port, &mut clock, EPOCH, true),
            Err(expected)
        );
        assert_eq!(clock.0, duration);
        assert_eq!(boot.state(), State::Faulted);
        assert_eq!(
            boot.reset_after_fence(&mut port, &mut clock, EPOCH, true),
            Err(Error::WrongEpoch)
        );
        let backend = port.into_backend()?;
        if case <= 1 {
            assert_eq!(backend.own_requests, if case == 0 { 10 } else { 11 });
        }
    }
    Ok(())
}

#[test]
fn boot_admission_requires_matching_epoch_and_running_dma() -> Result<(), String> {
    let backend = Mock::new();
    let misc = Rc::clone(&backend.misc);
    let mut port = Port::new(backend);
    let mut clock = Clock::default();
    let mut boot = Boot::new(DEVICE);
    check(boot.reset_after_fence(&mut port, &mut clock, EPOCH, false))?;
    let (patch, ram) = images();
    let pair = (check(Patch::parse(&patch))?, check(Ram::parse(&ram))?);
    let other = Epoch {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..EPOCH
    };
    let mut session = Session::new(other);
    let mut link = MockLink::new(other, misc);
    let mut scratch = [0; 64];
    {
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            boot.download(&mut port, &mut clock, &mut transport, pair, false),
            Err(DownloadError::Boot(Error::WrongEpoch))
        );
    }
    session = Session::new(EPOCH);
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    assert_eq!(
        boot.download(&mut port, &mut clock, &mut transport, pair, false),
        Err(DownloadError::Boot(Error::DmaState(dma::State::Unknown)))
    );
    assert_eq!(boot.state(), State::Reset);
    assert_eq!(link.commands, [] as [u8; 0]);
    Ok(())
}

#[test]
fn download_ready_and_final_ready_timeouts_fault_session() -> Result<(), String> {
    for initial in [false, true] {
        let backend = Mock::new();
        let misc = Rc::clone(&backend.misc);
        let mut port = Port::new(backend);
        let mut clock = Clock::default();
        let mut boot = Boot::new(DEVICE);
        check(boot.reset_after_fence(&mut port, &mut clock, EPOCH, false))?;
        port.start_dma()?;
        let (patch, ram) = images();
        let pair = (check(Patch::parse(&patch))?, check(Ram::parse(&ram))?);
        let mut session = Session::new(EPOCH);
        let mut link = MockLink::new(EPOCH, misc);
        link.power_ready = initial;
        link.final_ready = false;
        let mut scratch = [0; 64];
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        let phase = if initial {
            Phase::FirmwareReady
        } else {
            Phase::DownloadReady
        };
        assert_eq!(
            boot.download(&mut port, &mut clock, &mut transport, pair, false),
            Err(DownloadError::Boot(Error::Timeout(phase)))
        );
        assert_eq!(clock.0, if initial { 1550 } else { 1050 });
        assert_eq!(boot.state(), State::Faulted);
        assert_eq!(
            transport.send(wireless_mt7925::mcu::Command::FirmwareScatter, &[1]),
            Err(wireless_mt7925::transport::Error::Session(
                wireless_mt7925::session::Error::RecoveryRequired
            ))
        );
        assert_eq!(link.commands.len(), if initial { 7 } else { 1 });
    }
    Ok(())
}

#[test]
fn irq_can_access_registers_during_download_and_closed_epoch_cannot_be_ready() -> Result<(), String>
{
    for close in [false, true] {
        let backend = Mock::new();
        let misc = Rc::clone(&backend.misc);
        let mut port = Port::new(backend);
        let mut clock = Clock::default();
        let mut boot = Boot::new(DEVICE);
        check(boot.reset_after_fence(&mut port, &mut clock, EPOCH, true))?;
        port.start_dma()?;
        let (patch, ram) = images();
        let pair = (check(Patch::parse(&patch))?, check(Ram::parse(&ram))?);
        let mut session = Session::new(EPOCH);
        let mut link = MockLink::new(EPOCH, misc);
        link.irq = Some(Rc::clone(&port.state));
        link.close_on_start = close;
        let mut scratch = [0; 64];
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        let result = boot.download(&mut port, &mut clock, &mut transport, pair, true);
        if close {
            assert_eq!(result, Err(DownloadError::Boot(Error::Closed)));
            assert_eq!(boot.state(), State::Faulted);
            assert!(!transport.is_idle());
        } else {
            assert_eq!(check(result)?, PatchOutcome::Downloaded);
            assert_eq!(boot.state(), State::Ready);
            assert!(transport.is_idle());
        }
    }
    Ok(())
}

#[derive(Debug)]
struct ConfigExchange {
    command: u8,
    request: Vec<u8>,
    event: u8,
    response: Vec<u8>,
}

#[derive(Debug)]
struct ConfigLink {
    exchanges: std::collections::VecDeque<ConfigExchange>,
    next: Option<(u8, ConfigExchange)>,
}

impl Link for ConfigLink {
    type Error = u8;

    fn publish(
        &mut self,
        ring: wireless_mt7925::pci::RingKind,
        header: &[u8],
        payload: &[u8],
    ) -> Result<(), Publication<u8>> {
        let exchange = self
            .exchanges
            .pop_front()
            .ok_or(Publication::Unpublished(1))?;
        assert_eq!(ring, wireless_mt7925::pci::RingKind::TxMcu);
        assert_eq!(header.len(), 48);
        assert_eq!(header[34], exchange.command);
        assert_eq!(payload, exchange.request);
        assert!(self.next.is_none());
        self.next = Some((header[39], exchange));
        Ok(())
    }

    fn now_ms(&self) -> u64 {
        0
    }

    fn receive(&mut self, scratch: &mut [u8], _: u64) -> Result<Option<Received>, u8> {
        let (seq, exchange) = self.next.take().ok_or(1_u8)?;
        let len = 44 + exchange.response.len();
        scratch[..44].fill(0);
        scratch[36] = exchange.event;
        scratch[37] = seq;
        scratch[44..len].copy_from_slice(&exchange.response);
        Ok(Some(Received { epoch: EPOCH, len }))
    }

    fn event(&mut self, _: Event<'_>) -> Result<(), u8> {
        Err(1)
    }
    fn flush_firmware(&mut self, _: u64) -> Result<(), u8> {
        Err(1)
    }
}

fn config_image() -> Vec<u8> {
    let mut image = vec![0x66];
    // One board-specific EHT record in a host-only region.
    let mut clc = [0; 32];
    clc[0] = 32;
    clc[4] = 2;
    clc[5] = 2;
    clc[6] = 1;
    clc[16] = 1;
    clc[20..22].copy_from_slice(b"PL");
    image.extend(clc);
    let mut regions = [0; 80];
    regions[16..20].copy_from_slice(&0x90_d000u32.to_le_bytes());
    regions[20] = 1;
    regions[24] = 0x20;
    regions[60] = 32;
    regions[64] = 0x40;
    regions[65] = 2;
    image.extend(regions);
    let mut trailer = [0; 36];
    trailer[2] = 2;
    image.extend(trailer);
    image
}

#[test]
fn runtime_configuration_is_epoch_bound_and_checks_result() -> Result<(), String> {
    use wireless_mt7925::{capability, clc::Country, device_config, eeprom};
    let backend = Mock::new();
    let misc = Rc::clone(&backend.misc);
    let mut port = Port::new(backend);
    let mut clock = Clock::default();
    let mut boot = Boot::new(DEVICE);
    let mut session = Session::new(EPOCH);
    let mut link = MockLink::new(EPOCH, misc);
    let mut scratch = [0; 128];
    let (patch, ram) = images();
    let ram = check(Ram::parse(&ram))?;
    {
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert!(matches!(
            device_config::Config::configure(&boot, &mut transport, ram),
            Err(device_config::Error::NotReady)
        ));
        check(boot.reset_after_fence(&mut port, &mut clock, EPOCH, false))?;
        port.start_dma()?;
        check(boot.download(
            &mut port,
            &mut clock,
            &mut transport,
            (check(Patch::parse(&patch))?, ram),
            false,
        ))?;
    }
    let image = config_image();
    let ram = check(Ram::parse(&image))?;
    for status in [0_u8, 9] {
        let caps = vec![1, 0, 0, 0, 8, 0, 15, 0, 1, 1, 1, 3, 2, 0, 1, 1, 1, 1, 3];
        let mut board = vec![0; 80];
        board[4] = 1;
        board[6] = 76;
        board[12..16].copy_from_slice(&0xa70u32.to_le_bytes());
        board[16] = 1;
        board[49] = 1;
        let mut link = ConfigLink {
            exchanges: [
                ConfigExchange {
                    command: 0x0e,
                    request: capability::REQUEST.to_vec(),
                    event: 0x43,
                    response: caps,
                },
                ConfigExchange {
                    command: 0x2d,
                    request: eeprom::read_request(0xa71).to_vec(),
                    event: 0x2d,
                    response: board,
                },
                ConfigExchange {
                    command: 0x2d,
                    request: eeprom::SELECT_REQUEST.to_vec(),
                    event: 1,
                    response: vec![0x2d, 0, 0, 0, status, 0, 0, 0],
                },
            ]
            .into(),
            next: None,
        };
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        let result = device_config::Config::configure(&boot, &mut transport, ram);
        if status == 0 {
            let config = check(result)?;
            assert_eq!(config.epoch(), EPOCH);
            assert_eq!(config.board.map(eeprom::Encapsulation::get), Some(1));
            assert!(
                config
                    .clc
                    .and_then(|c| c.eht)
                    .ok_or("EHT record")?
                    .blocks_eht(check(Country::new(*b"PL"))?)
            );
        } else {
            assert!(matches!(result, Err(device_config::Error::Status(9))));
        }
        assert!(transport.is_idle());
        assert!(link.exchanges.is_empty());
    }
    Ok(())
}

#[test]
fn station_counter_clear_is_epoch_bound_and_bounded() -> Result<(), String> {
    use wireless_mt7925::status::Station;
    let backend = Mock::new();
    let misc = Rc::clone(&backend.misc);
    let mut port = Port::new(backend);
    let mut clock = Clock::default();
    let mut boot = Boot::new(DEVICE);
    let station = Station {
        epoch: EPOCH,
        wlan: 13,
        incarnation: NonZeroU64::MIN,
    };
    assert_eq!(
        boot.clear_station_counters(&mut port, &mut clock, station),
        Err(Error::State(State::Cold))
    );
    check(boot.reset_after_fence(&mut port, &mut clock, EPOCH, true))?;
    port.start_dma()?;
    let (patch, ram) = images();
    let mut session = Session::new(EPOCH);
    let mut link = MockLink::new(EPOCH, misc);
    let mut scratch = [0; 64];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    check(boot.download(
        &mut port,
        &mut clock,
        &mut transport,
        (check(Patch::parse(&patch))?, check(Ram::parse(&ram))?),
        true,
    ))?;
    assert_eq!(
        boot.clear_station_counters(
            &mut port,
            &mut clock,
            Station {
                wlan: 20,
                ..station
            }
        ),
        Err(Error::InvalidStation)
    );
    assert_eq!(
        boot.clear_station_counters(
            &mut port,
            &mut clock,
            Station {
                epoch: Epoch {
                    generation: NonZeroU64::MIN.saturating_add(1),
                    ..EPOCH
                },
                ..station
            }
        ),
        Err(Error::WrongEpoch)
    );
    check(boot.clear_station_counters(&mut port, &mut clock, station))?;
    check(
        port.state
            .borrow_mut()
            .regs
            .write(Address::Bar(WTBL), 1 << 31),
    )?;
    let before = clock.0;
    assert_eq!(
        boot.clear_station_counters(&mut port, &mut clock, station),
        Err(Error::Timeout(Phase::WtblIdle))
    );
    assert_eq!(clock.0 - before, 5);
    check(port.state.borrow_mut().regs.write(Address::Bar(WTBL), 0))?;
    // The second mock can assert busy after the trigger write.
    let mut backend = port.into_backend()?;
    assert!(backend.writes.contains(&(WTBL, (1 << 14) | 0xd)));
    backend.fault = Fault::WtblUpdate;
    let mut port = Port::new(backend);
    port.start_dma()?;
    let before = clock.0;
    assert_eq!(
        boot.clear_station_counters(&mut port, &mut clock, station),
        Err(Error::Timeout(Phase::WtblUpdate))
    );
    assert_eq!(clock.0 - before, 5);
    Ok(())
}

mod regulatory_tests {
    use super::*;
    use wireless_ieee80211::channel::{Band, Channel};
    use wireless_mt7925::pci::RingKind;
    use wireless_mt7925::{
        capability,
        clc::{Country, Environment, Rule},
        control::{Bandwidth, ChannelContext},
        device_config::Config,
        eeprom,
        power::{self, Rates},
        regulatory::{
            self, Access, Client, HostChannel, Phy, Policy, Regulatory, Table, Usage, flags,
        },
    };

    const RULES: [Rule; 6] = [
        Rule {
            start_khz: 2_402_000,
            end_khz: 2_482_000,
            bandwidth_khz: 40_000,
            eirp: 0,
            flags: 2,
        },
        Rule {
            start_khz: 5_170_000,
            end_khz: 5_250_000,
            bandwidth_khz: 80_000,
            eirp: 0,
            flags: 1 << 11,
        },
        Rule {
            start_khz: 5_250_000,
            end_khz: 5_330_000,
            bandwidth_khz: 80_000,
            eirp: 0,
            flags: (1 << 11) | (1 << 4) | (1 << 7),
        },
        Rule {
            start_khz: 5_825_000,
            end_khz: 5_895_000,
            bandwidth_khz: 40_000,
            eirp: 0,
            flags: 0,
        },
        Rule {
            start_khz: 5_925_000,
            end_khz: 6_425_000,
            bandwidth_khz: 160_000,
            eirp: 0,
            flags: (1 << 3) | (1 << 23),
        },
        Rule {
            start_khz: 6_425_000,
            end_khz: 6_525_000,
            bandwidth_khz: 80_000,
            eirp: 0,
            flags: 0,
        },
    ];

    fn clc_record(out: &mut Vec<u8>, index: u8, body: &[u8]) -> Result<(), String> {
        let mut header = [0; 16];
        header[..4].copy_from_slice(
            &u32::try_from(body.len() + 16)
                .map_err(|error| error.to_string())?
                .to_le_bytes(),
        );
        header[4] = index;
        header[5] = 2;
        if index <= 1 {
            header[6] = 255;
            header[7] = 1;
            header[8] = 1;
        } else {
            header[6] = 1;
        }
        out.extend(header);
        out.extend(body);
        Ok(())
    }

    fn image() -> Result<Vec<u8>, String> {
        let mut data = vec![0; 32];
        data[0] = 1;
        data[4..8].copy_from_slice(&32u32.to_le_bytes());
        data[8..12].copy_from_slice(&3u32.to_le_bytes());
        data[16..24].copy_from_slice(b"PLAB\x01\x02\0\0");
        data[24..32].copy_from_slice(b"00CD\x01\x00\0\0");
        data.extend([1, 2, 3]);
        let mut clc = Vec::new();
        clc_record(&mut clc, 0, &data)?;
        clc_record(&mut clc, 1, &data)?;
        let mut signed = vec![0; 16 + 20 + 32 * RULES.len()];
        signed[..2].copy_from_slice(b"PL");
        signed[2] = 1;
        signed[4] = u8::try_from(RULES.len()).map_err(|error| error.to_string())?;
        signed[8] = 1;
        let mut world = signed.clone();
        world[..2].copy_from_slice(b"00");
        signed.extend(world);
        clc_record(&mut clc, 3, &signed)?;
        let mut image = vec![0x66];
        image.extend(&clc);
        let mut regions = [0; 80];
        regions[16..20].copy_from_slice(&0x90_d000u32.to_le_bytes());
        regions[20] = 1;
        regions[24] = 0x20;
        regions[60..64].copy_from_slice(
            &u32::try_from(clc.len())
                .map_err(|error| error.to_string())?
                .to_le_bytes(),
        );
        regions[64] = 0x40;
        regions[65] = 2;
        image.extend(regions);
        let mut trailer = [0; 36];
        trailer[2] = 2;
        image.extend(trailer);
        Ok(image)
    }

    fn configure(image: &[u8], encapsulation: u8) -> Result<Config<'_>, String> {
        let backend = Mock::new();
        let misc = Rc::clone(&backend.misc);
        let mut port = Port::new(backend);
        let mut clock = Clock::default();
        let mut boot = Boot::new(DEVICE);
        let mut session = Session::new(EPOCH);
        let mut scratch = [0; 256];
        let mut link = MockLink::new(EPOCH, misc);
        let (patch, ram) = images();
        check(boot.reset_after_fence(&mut port, &mut clock, EPOCH, false))?;
        port.start_dma()?;
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        check(boot.download(
            &mut port,
            &mut clock,
            &mut transport,
            (check(Patch::parse(&patch))?, check(Ram::parse(&ram))?),
            false,
        ))?;
        let mut caps = vec![
            3, 0, 0, 0, 8, 0, 17, 0, 1, 1, 1, 3, 2, 0, 1, 1, 1, 1, 3, 1, 1, 24, 0, 5, 0, 1, 0x20,
            0, 12, 0,
        ];
        caps.extend((1u64 << 5).to_le_bytes());
        let mut board = vec![0; 80];
        board[4] = 1;
        board[6] = 76;
        board[12..16].copy_from_slice(&0xa70u32.to_le_bytes());
        board[16] = 1;
        board[49] = encapsulation;
        let mut config = ConfigLink {
            exchanges: [
                ConfigExchange {
                    command: 0x0e,
                    request: capability::REQUEST.to_vec(),
                    event: 0x43,
                    response: caps,
                },
                ConfigExchange {
                    command: 0x2d,
                    request: eeprom::read_request(0xa71).to_vec(),
                    event: 0x2d,
                    response: board,
                },
                ConfigExchange {
                    command: 0x2d,
                    request: eeprom::SELECT_REQUEST.to_vec(),
                    event: 1,
                    response: vec![0x2d, 0, 0, 0, 0, 0, 0, 0],
                },
            ]
            .into(),
            next: None,
        };
        let mut transport = SessionTransport::new(&mut session, &mut config, &mut scratch);
        let result = check(Config::configure(
            &boot,
            &mut transport,
            check(Ram::parse(image))?,
        ))?;
        assert!(config.exchanges.is_empty());
        Ok(result)
    }

    #[derive(Debug, Default)]
    struct RegulatoryLink {
        sent: Vec<(u8, Vec<u8>)>,
        response: Vec<u8>,
        fail_at: Option<usize>,
    }

    impl Link for RegulatoryLink {
        type Error = u8;
        fn publish(
            &mut self,
            ring: RingKind,
            header: &[u8],
            payload: &[u8],
        ) -> Result<(), Publication<u8>> {
            assert_eq!(ring, RingKind::TxMcu);
            let cid = header[34];
            self.sent.push((cid, payload.to_vec()));
            self.response = vec![0; 44];
            self.response[37] = header[39];
            if cid == 0x2c && payload[4] == 6 {
                self.response[36] = 0x2c;
                let len = 24 + 32 * RULES.len();
                let mut body = vec![0; 4 + len];
                body[4] = 6;
                body[6..8].copy_from_slice(
                    &u16::try_from(len)
                        .map_err(|_| Publication::Unpublished(2))?
                        .to_le_bytes(),
                );
                body[8] = u8::try_from(RULES.len()).map_err(|_| Publication::Unpublished(2))?;
                body[12] = 2;
                for (bytes, rule) in body[28..].as_chunks_mut::<32>().0.iter_mut().zip(RULES) {
                    for (word, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip([
                        rule.start_khz / 1000,
                        rule.end_khz / 1000,
                        rule.bandwidth_khz / 1000,
                        rule.eirp,
                        rule.flags,
                    ]) {
                        *word = value.to_le_bytes();
                    }
                }
                self.response.extend(body);
            } else {
                self.response[36] = 1;
                self.response.extend([
                    cid,
                    0,
                    0,
                    0,
                    u8::from(self.fail_at == Some(self.sent.len())),
                    0,
                    0,
                    0,
                ]);
            }
            Ok(())
        }
        fn now_ms(&self) -> u64 {
            0
        }
        fn receive(&mut self, scratch: &mut [u8], _: u64) -> Result<Option<Received>, u8> {
            scratch[..self.response.len()].copy_from_slice(&self.response);
            Ok(Some(Received {
                epoch: EPOCH,
                len: self.response.len(),
            }))
        }
        fn event(&mut self, _: Event<'_>) -> Result<(), u8> {
            Err(1)
        }
        fn flush_firmware(&mut self, _: u64) -> Result<(), u8> {
            Err(1)
        }
    }

    const fn host(band: Band, number: u16, limit: i8) -> HostChannel<'static> {
        HostChannel {
            channel: Channel { band, number },
            flags: 0,
            access: Access::Initiate,
            limit,
            rates: None,
        }
    }

    const fn channel(band: Band, primary: u16, center: u16, width: Bandwidth) -> ChannelContext {
        ChannelContext {
            control: Channel {
                band,
                number: primary,
            },
            center: Channel {
                band,
                number: center,
            },
            second: None,
            width,
            streams: [2, 2],
        }
    }

    fn verify_power_commands(link: &RegulatoryLink) -> Result<(), String> {
        assert_eq!(link.sent[0].0, 0x2c);
        assert_eq!(link.sent[0].1[4], 6);
        assert_eq!(&link.sent[1].1[84..], &[1, 2, 3]);
        assert_eq!(&link.sent[2].1[84..], &[1, 2, 3]);
        let domain = &link.sent[3].1;
        assert_eq!(link.sent[3].0, 0x15);
        assert_eq!(
            &domain[..16],
            &[b'P', b'L', 0, 0, 0, 3, 3, 0, 2, 0, 128, 0, 3, 8, 4, 0]
        );
        // Center 42 includes ch40's per-rate cap, even though no primary
        // host inventory row has number 42.
        let record = link.sent[4..]
            .iter()
            .filter(|(_, body)| body[13] == 2)
            .flat_map(|(_, body)| body[52..].as_chunks::<{ power::RECORD_LEN }>().0.iter())
            .find(|row| row[0] == 42)
            .ok_or("missing center power")?;
        assert_eq!(record[5], 25);
        assert_eq!(record[20], 32);
        let missing = link.sent[4..]
            .iter()
            .filter(|(_, body)| body[13] == 2)
            .flat_map(|(_, body)| body[52..].as_chunks::<{ power::RECORD_LEN }>().0.iter())
            .find(|row| row[0] == 100)
            .ok_or("missing disabled SKU")?;
        assert!(
            missing[1..]
                .iter()
                .all(|&b| b == (-127_i8).to_le_bytes()[0])
        );
        for band in [1, 2, 3] {
            let last = link.sent[4..]
                .iter()
                .filter(|(_, body)| body[13] == band)
                .collect::<Vec<_>>();
            assert_eq!(last.iter().filter(|(_, body)| body[14] == 1).count(), 1);
            assert!(last.last().is_some_and(|(_, body)| body[14] == 1));
        }
        Ok(())
    }

    fn verify_channel_permissions(
        radio: &Regulatory,
        table: &Table,
    ) -> Result<regulatory::Permit, String> {
        let wide = channel(Band::Ghz5, 36, 50, Bandwidth::Mhz160);
        assert!(matches!(
            radio.permit(table, wide, Usage::Initiate, Phy::He),
            Err(regulatory::Error::Denied)
        ));
        let client = check(radio.permit(table, wide, Usage::Client(Client::Legacy), Phy::He))?;

        assert_eq!(client.limit(), Some(32));
        let eighty = channel(Band::Ghz5, 36, 42, Bandwidth::Mhz80);
        check(radio.permit(table, eighty, Usage::Initiate, Phy::He))?;
        assert!(
            radio
                .permit(
                    table,
                    channel(Band::Ghz5, 40, 46, Bandwidth::Mhz80),
                    Usage::Initiate,
                    Phy::He
                )
                .is_err()
        );
        let ht40 = channel(Band::Ghz2, 1, 3, Bandwidth::Mhz40);
        check(radio.permit(table, ht40, Usage::Initiate, Phy::Ofdm))?;
        assert!(
            radio
                .permit(
                    table,
                    channel(Band::Ghz2, 5, 3, Bandwidth::Mhz40),
                    Usage::Initiate,
                    Phy::Ofdm
                )
                .is_err()
        );
        assert!(
            radio
                .permit(
                    table,
                    channel(Band::Ghz2, 1, 1, Bandwidth::Mhz20),
                    Usage::Initiate,
                    Phy::Cck
                )
                .is_err()
        );
        let six = channel(Band::Ghz6, 1, 7, Bandwidth::Mhz80);
        check(radio.permit(table, six, Usage::Client(Client::Lpi), Phy::Eht))?;
        assert!(
            radio
                .permit(table, six, Usage::Client(Client::Afc), Phy::Eht)
                .is_err()
        );
        assert!(
            radio
                .permit(table, six, Usage::Client(Client::Legacy), Phy::Eht)
                .is_err()
        );
        assert!(
            radio
                .permit(
                    table,
                    channel(Band::Ghz6, 97, 97, Bandwidth::Mhz20),
                    Usage::Listen,
                    Phy::He
                )
                .is_err()
        );
        assert!(
            radio
                .permit(
                    table,
                    channel(Band::Ghz5, 169, 169, Bandwidth::Mhz20),
                    Usage::Listen,
                    Phy::He
                )
                .is_err()
        );
        Ok(client)
    }

    fn verify_tuning_plan(radio: &Regulatory, permit: regulatory::Permit) -> Result<(), String> {
        use wireless_mt7925::{
            control::{self, BasicBss, Bss, BssState, Connection, Plan, Selectors},
            station::{Operation, Registry},
        };
        let mut registry = Registry::new(EPOCH);
        let station = check(registry.reserve_interface())?;
        let ticket = check(registry.begin(station, Operation::Install))?;
        let target = check(registry.target(ticket))?;
        let selectors = Selectors {
            own_mac: 0,
            radio: Some(0),
            wmm: 0,
            firmware_link: 0,
        };
        let mac = [2, 1, 2, 3, 4, 5];
        let mut dev = [0; 16];
        let mut bytes = [0; 128];
        let device = check(control::device(target, selectors, mac, true, &mut dev))?;
        let mut bss = check(Bss::new(target, selectors, &mut bytes))?;
        check(bss.basic(
            &registry,
            BasicBss {
                connection: Connection::InfrastructureStation,
                state: BssState::Disconnected,
                broadcast: station,
                station,
                bssid: mac,
                beacon_interval: 100,
                dtim_period: 2,
                phy_mode: [3, 4],
                non_ht_phy: 1,
            },
        ))?;
        check(bss.channel(permit.channel()))?;
        let requests = [device, check(bss.finish())?];
        let plan = check(Plan::new(&registry, ticket, &requests))?;
        assert_eq!(
            plan.qualify_channel(radio, None),
            Err(regulatory::Error::Denied)
        );
        if radio.current(permit) {
            check(plan.qualify_channel(radio, Some(permit)))?;
        } else {
            assert_eq!(
                plan.qualify_channel(radio, Some(permit)),
                Err(regulatory::Error::Denied)
            );
        }
        Ok(())
    }

    #[test]
    fn complete_country_sku_and_channel_generation() -> Result<(), String> {
        let image = image()?;
        let config = configure(&image, 1)?;
        let mut channels = vec![
            host(Band::Ghz2, 1, 30),
            host(Band::Ghz2, 5, 20),
            host(Band::Ghz2, 9, 38),
            host(Band::Ghz6, 1, 18),
            host(Band::Ghz6, 5, 16),
            host(Band::Ghz6, 9, 20),
            host(Band::Ghz6, 13, 22),
            host(Band::Ghz6, 97, 32),
            host(Band::Ghz5, 169, 36),
        ];
        channels.extend([36, 40, 44, 48, 52, 56, 60, 64].map(|n| host(Band::Ghz5, n, 40)));
        let rates = Rates::uniform(25);
        let forty = channels
            .iter_mut()
            .find(|host| {
                host.channel
                    == Channel {
                        band: Band::Ghz5,
                        number: 40,
                    }
            })
            .ok_or("missing 40")?;
        forty.rates = Some(&rates);
        forty.limit = 32;
        // Ch 5 cannot be a lower-extension primary, but can be secondary.
        channels[1].flags = flags::NO_HT40_MINUS;
        let policy = Policy {
            country: check(Country::new(*b"PL"))?,
            environment: Environment::Indoor,
            world_fallback: false,
            unii: 0x1f,
            eht: true,
            channels: &channels,
        };
        let mut radio = Regulatory::new(EPOCH);
        let mut table = Table::new();
        let mut link = RegulatoryLink::default();
        let mut session = Session::new(EPOCH);
        let mut rx = [0; 1024];
        let mut tx = [0; 8192];
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
        let generation = check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
        assert_eq!(radio.state(), regulatory::State::Ready);
        let client = verify_channel_permissions(&radio, &table)?;
        assert_eq!(client.generation(), generation);
        verify_power_commands(&link)?;
        verify_tuning_plan(&radio, client)?;
        radio.close();
        verify_tuning_plan(&radio, client)?;
        assert!(!radio.current(client));
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
        let next = check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
        assert_ne!(generation, next);
        assert!(!radio.current(client));
        Ok(())
    }

    #[test]
    fn partial_policy_failure_and_invalid_preflight() -> Result<(), String> {
        let image = image()?;
        let config = configure(&image, 1)?;
        let channels = [host(Band::Ghz2, 1, 30)];
        let policy = Policy {
            country: check(Country::new(*b"PL"))?,
            environment: Environment::Indoor,
            world_fallback: false,
            unii: 0x1f,
            eht: true,
            channels: &channels,
        };
        let mut table = Table::new();
        let mut radio = Regulatory::new(EPOCH);
        let mut session = Session::new(EPOCH);
        let mut rx = [0; 1024];
        let mut tx = [0; 8192];
        let mut link = RegulatoryLink {
            fail_at: Some(6),
            ..Default::default()
        };
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
        let invalid = [channels[0], channels[0]];
        assert_eq!(
            radio.apply(
                config,
                Policy {
                    channels: &invalid,
                    ..policy
                },
                &mut table,
                &mut transport,
                &mut tx
            ),
            Err(regulatory::Failure::Policy(regulatory::Error::Geometry))
        );
        assert_eq!(radio.state(), regulatory::State::Closed);
        assert_eq!(
            radio.apply(config, policy, &mut table, &mut transport, &mut tx),
            Err(regulatory::Failure::Status(1))
        );
        assert_eq!(radio.state(), regulatory::State::Faulted);
        assert!(
            radio
                .permit(
                    &table,
                    channel(Band::Ghz2, 1, 1, Bandwidth::Mhz20),
                    Usage::Listen,
                    Phy::Ofdm
                )
                .is_err()
        );
        radio.close();
        assert_eq!(
            radio.apply(config, policy, &mut table, &mut transport, &mut tx),
            Err(regulatory::Failure::Policy(regulatory::Error::State))
        );
        assert_eq!(link.sent.len(), 6);
        Ok(())
    }
    #[test]
    fn fallback_requires_explicit_indoor_policy() -> Result<(), String> {
        let image = image()?;
        let config = configure(&image, 1)?;
        let channels = [host(Band::Ghz2, 1, 20), host(Band::Ghz6, 1, 20)];
        let mut policy = Policy {
            country: check(Country::new(*b"ZZ"))?,
            environment: Environment::Outdoor,
            world_fallback: true,
            unii: 0x1f,
            eht: true,
            channels: &channels,
        };
        let mut table = Table::new();
        let mut radio = Regulatory::new(EPOCH);
        let mut session = Session::new(EPOCH);
        let mut rx = [0; 1024];
        let mut tx = [0; 8192];
        let mut link = RegulatoryLink::default();
        for (environment, fallback) in [(Environment::Outdoor, true), (Environment::Indoor, false)]
        {
            policy.environment = environment;
            policy.world_fallback = fallback;
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
            assert_eq!(
                radio.apply(config, policy, &mut table, &mut transport, &mut tx),
                Err(regulatory::Failure::Policy(regulatory::Error::Clc(
                    wireless_mt7925::clc::Error::Country
                )))
            );
            assert_eq!(link.sent, [] as [(u8, Vec<u8>); 0]);
        }
        policy.world_fallback = true;
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
        check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
        for (_, bytes) in &link.sent[..3] {
            assert_eq!(&bytes[16..18], b"00");
        }
        assert_eq!(&link.sent[3].1[..2], b"00");
        assert!(
            radio
                .permit(
                    &table,
                    channel(Band::Ghz6, 1, 1, Bandwidth::Mhz20),
                    Usage::Listen,
                    Phy::He
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires an external vendor firmware image; response is simulated"]
    fn installed_firmware_country_transaction() -> Result<(), String> {
        let image = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin"
        ))
        .map_err(|error| error.to_string())?;
        let country = check(Country::new(*b"PL"))?;
        for board in [0, 1] {
            let config = configure(&image, board)?;
            let config = check(config.inventory().configuration(check(Ram::parse(&image))?))?;
            let clc = config.clc.ok_or("no CLC")?;
            let signed = check(clc.regulatory.ok_or("no signed table")?.entry(country))?;
            let channels = [host(Band::Ghz2, 1, 20)];
            let policy = Policy {
                country,
                environment: Environment::Indoor,
                world_fallback: false,
                unii: 0x1f,
                eht: true,
                channels: &channels,
            };
            let mut table = Table::new();
            let mut radio = Regulatory::new(EPOCH);
            let mut session = Session::new(EPOCH);
            let mut rx = [0; 1024];
            let mut tx = [0; 8192];
            let mut link = RegulatoryLink::default();
            let mut transport = SessionTransport::new(&mut session, &mut link, &mut rx);
            check(radio.apply(config, policy, &mut table, &mut transport, &mut tx))?;
            assert_eq!(&link.sent[0].1[88..], signed.data());
            let mut index = 1;
            for vendor in [clc.power, clc.extended].into_iter().flatten() {
                for rule in vendor.rules(country) {
                    assert_eq!(&link.sent[index].1[84..], rule.data());
                    index += 1;
                }
            }
            assert_eq!(index, 7);
            assert_eq!(link.sent[index].0, 0x15);
        }
        Ok(())
    }
}
