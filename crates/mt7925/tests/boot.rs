// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/mcu_rx.rs"]
mod mcu_rx;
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
    transport::{Link, Observation, Publication, Received, SessionTransport},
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
    ingress: mcu_rx::Fixture,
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
            ingress: mcu_rx::Fixture::new(epoch),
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
    ) -> Result<wireless_mt7925::mcu_rx::Boundary, Publication<u8>> {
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
            return Ok(self.ingress.boundary());
        }
        assert_eq!(ring, RingKind::TxMcu);
        let id = header[36];
        self.commands.push(id);
        if id == 4 {
            assert_eq!(payload, [1, 0, 0, 0]);
            if self.power_ready {
                self.misc.set(1);
            }
            return Ok(self.ingress.boundary());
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
        Ok(self.ingress.boundary())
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
            origin: self
                .ingress
                .stamp(wireless_mt7925::pci::RingKind::RxMcu, self.clock)
                .map_err(|_| 1_u8)?,
            len: if matches!(id, 7 | 0x10) { 41 } else { 44 },
        }))
    }

    fn event(&mut self, _: Observation<'_>) -> Result<(), u8> {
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
    assert_eq!(
        boot.initialize_basic_rates(&mut port),
        Err(Error::State(State::Reset))
    );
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
    check(boot.initialize_basic_rates(&mut port))?;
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
    let rates: Vec<_> = backend
        .writes
        .iter()
        .copied()
        .filter(|(addr, _)| matches!(*addr, 0x3_43b0 | 0x3_43b8 | 0x3_43bc))
        .collect();
    let expected: Vec<_> = [0, 1, 2, 3, 75, 79, 74, 78, 73, 77, 72, 76, 512]
        .into_iter()
        .zip(14..27)
        .flat_map(|(rate, index)| {
            [
                (0x3_43b8, rate),
                (0x3_43bc, 64),
                (0x3_43b0, 0x8001_0000 | index),
            ]
        })
        .collect();
    assert_eq!(rates, expected);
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
    ingress: mcu_rx::Fixture,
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
    ) -> Result<wireless_mt7925::mcu_rx::Boundary, Publication<u8>> {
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
        Ok(self.ingress.boundary())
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
        scratch[38] = 2;
        scratch[44..len].copy_from_slice(&exchange.response);
        Ok(Some(Received {
            origin: self
                .ingress
                .stamp(wireless_mt7925::pci::RingKind::RxMcu, 0)
                .map_err(|_| 1_u8)?,
            len,
        }))
    }

    fn event(&mut self, _: Observation<'_>) -> Result<(), u8> {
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
        board[4] = 2;
        board[6] = 76;
        board[12..16].copy_from_slice(&0xa70u32.to_le_bytes());
        board[16] = 1;
        board[49] = 1;
        let mut link = ConfigLink {
            ingress: mcu_rx::Fixture::default(),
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
                    event: 0x48,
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

#[path = "support/regulatory.rs"]
mod regulatory_tests;

#[test]
fn runtime_observation_rejects_latched_recovery_without_acknowledgement() -> Result<(), String> {
    const STATUS: Address = Address::Bar(0xd_41f0);
    for bit in 1..=5 {
        let mut port = Port::new(Mock::new());
        port.start_dma()?;
        // Simulate firmware recovery beginning before the host observation.
        port.transaction(|regs, _| regs.write(STATUS, 1 << bit).map_err(Error::Register))
            .map_err(|error| format!("{error:?}"))?;
        let mut observed = false;
        assert_eq!(
            port.observe_runtime(|_| {
                observed = true;
                Ok(())
            }),
            Err(Error::Dma(dma::Error::FirmwareRecovery(1 << bit)))
        );
        assert!(
            !observed,
            "an invalidated epoch must not begin an observation"
        );
        let value = port.transaction(|regs, _| regs.read(STATUS).map_err(Error::Register));
        assert_eq!(value, Ok(1 << bit));
    }
    let mut port = Port::new(Mock::new());
    port.start_dma()?;
    // The IRQ lock prevents the handler from acknowledging a recovery
    // notification raised while the firmware state is being sampled.
    assert_eq!(
        port.observe_runtime(|regs| {
            regs.write(STATUS, 0x20).map_err(Error::Register)?;
            Ok(42)
        }),
        Err(Error::Dma(dma::Error::FirmwareRecovery(0x20)))
    );
    assert_eq!(
        port.transaction(|regs, _| regs.read(STATUS).map_err(Error::Register)),
        Ok(0x20)
    );
    Ok(())
}

#[test]
fn runtime_observation_preserves_normal_wake_and_rejects_unavailable_status() -> Result<(), String>
{
    const STATUS: Address = Address::Bar(0xd_41f0);
    let mut port = Port::new(Mock::new());
    assert_eq!(
        port.observe_runtime(|_| Ok(42)),
        Err(Error::DmaState(dma::State::Unknown))
    );
    port.start_dma()?;
    port.transaction(|regs, _| regs.write(STATUS, 1).map_err(Error::Register))
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(port.observe_runtime(|_| Ok(42)), Ok(42));
    assert_eq!(
        port.observe_runtime(|_| Err::<(), _>(Error::Unavailable)),
        Err(Error::Unavailable)
    );
    assert_eq!(
        port.observe_runtime(|regs| {
            regs.write(STATUS, u32::MAX).map_err(Error::Register)?;
            Ok(42)
        }),
        Err(Error::Dma(dma::Error::Unavailable))
    );
    port.state.borrow_mut().closed = true;
    assert_eq!(port.observe_runtime(|_| Ok(42)), Err(Error::Closed));
    Ok(())
}
