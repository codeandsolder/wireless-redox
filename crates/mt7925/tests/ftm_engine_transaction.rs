// SPDX-License-Identifier: GPL-2.0-only
//! Transaction tests: live-like latch owner, changing sample prefixes and
//! observable abort/cleanup behavior. Arithmetic outputs use the original
//! RV32 search oracle (documented in 219-mt7925-engine.md).

use std::{
    collections::BTreeMap,
    num::{NonZeroU32, NonZeroU64},
};
use wireless_mt7925::session::Epoch;

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

use wireless_mt7925::ftm::engine::{
    Banks, Coefficient, CoefficientImage, CoefficientIo, CoefficientProgram, CoefficientSequence,
    CoefficientUpload, EngineFailure, EngineFault, EngineHistory, EngineInput, EngineIo,
    EngineOwner, EngineProgress, EngineTransaction, ReportInput, ReportIo, ReportProgress,
    ReportTransaction, RetirementError, SelectorReadback, measure,
};

const STATUS: u32 = 0x830a_5e88;
const CONTROL: u32 = 0x830a_5e60;
const SELECTOR: u32 = 0x830a_5e64;
const DATA: u32 = 0x830a_5e68;
const RESET: u32 = 0x830a_5bc4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BusFault {
    Lost,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CoefficientPort {
    Idle,
    Selected(u32),
    Set(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Retention {
    Unqualified,
    Qualified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ack {
    Clears,
    RemainsReady,
}

struct Device {
    registers: BTreeMap<u32, u32>,
    uploads: usize,
    coefficient: CoefficientPort,
    selected_sample: Option<u32>,
    stages: usize,
    samples: Vec<(usize, u32)>,
    busy: u32,
    waits: Vec<u32>,
    reset_pulses: usize,
    writes: usize,
    fail_write: Option<usize>,
    ignore_write: Option<usize>,
    lose_at_write: Option<usize>,
    epoch: Epoch,
    report: NonZeroU64,
    owned: bool,
    stuck: bool,
    empty_samples: bool,
    readback: SelectorReadback,
    resident: Option<CoefficientImage>,
    retention: Retention,
    selector_reads: usize,
    selector_fault_at: Option<usize>,
    write_log: Vec<(u32, u32)>,
    ack: Ack,
    retired: Vec<EngineOwner>,
}

impl Device {
    fn new() -> Self {
        Self {
            registers: BTreeMap::from([
                (STATUS, 1 << 27),
                (0x830a_5e6c, 1024),
                (0x830a_5e18, 64),
                (0x830a_5e9c, 8),
                (0x830a_3050, 0xc0),
                (0x830a_3054, 0xc0),
            ]),
            uploads: 0,
            coefficient: CoefficientPort::Idle,
            selected_sample: None,
            stages: 0,
            samples: Vec::new(),
            busy: 0,
            waits: Vec::new(),
            reset_pulses: 0,
            writes: 0,
            fail_write: None,
            ignore_write: None,
            lose_at_write: None,
            epoch: EPOCH,
            report: NonZeroU64::MIN,
            owned: true,
            stuck: false,
            empty_samples: false,
            readback: SelectorReadback::Live,
            resident: None,
            retention: Retention::Unqualified,
            selector_reads: 0,
            selector_fault_at: None,
            write_log: Vec::new(),
            ack: Ack::Clears,
            retired: Vec::new(),
        }
    }

    fn register(&self, address: u32) -> u32 {
        self.registers.get(&address).copied().unwrap_or_default()
    }

    fn idle(&self) {
        for addr in [0x8308_0004, 0x8308_0008, 0x8309_0004, 0x8309_0008] {
            assert_eq!(self.register(addr) & 0x2000_0002, 0);
        }
        assert_eq!(self.register(0x830a_3050), 0xc0);
        assert_eq!(self.register(0x830a_3054), 0xc0);
        assert_eq!(self.register(0x8308_0ca4) & 0x1_c000, 0);
        assert_eq!(self.register(0x8309_0ca4) & 0x1_c000, 0);
        assert_eq!(self.register(CONTROL) & 3, 0);
        assert_eq!(self.register(RESET) & (1 << 17), 0);
    }
}

impl EngineIo for Device {
    type Error = BusFault;

    fn verify_owner(&mut self) -> Result<EngineOwner, Self::Error> {
        if self.owned {
            Ok(EngineOwner {
                epoch: self.epoch,
                report: self.report,
            })
        } else {
            Err(BusFault::Lost)
        }
    }

    fn selector_readback(&self) -> SelectorReadback {
        self.readback
    }

    fn take_resident_coefficients(&mut self, banks: Banks) -> Option<CoefficientImage> {
        let image = self.resident.take();
        if banks.logical() == 0 && banks.physical() == 0 {
            image
        } else {
            None
        }
    }

    fn retain_coefficients(&mut self, banks: Banks, image: CoefficientImage) {
        if self.retention == Retention::Qualified && banks.logical() == 0 && banks.physical() == 0 {
            self.resident = Some(image);
        }
    }

    fn read(&mut self, address: u32) -> Result<u32, Self::Error> {
        self.verify_owner()?;
        if address == SELECTOR {
            self.selector_reads += 1;
            if self.selector_fault_at == Some(self.selector_reads) {
                return Ok(self.register(address) ^ 0x20);
            }
        }
        if address == STATUS {
            let available = self.register(STATUS) & (1 << 27);
            if self.busy != 0 {
                if !self.stuck {
                    self.busy -= 1;
                }
                return Ok(available | 1);
            }
            return Ok(available);
        }
        if address == DATA {
            let index = (self.register(SELECTOR) >> 5) & 0xfff;
            if self.selected_sample.take() != Some(index) {
                return Err(BusFault::Failed);
            }
            self.samples.push((self.stages, index));
            if self.empty_samples {
                return Ok(0);
            }
            // Four samples with mantissa eight, exponent zero give
            // exactly 16384 power. At stage one even candidate zero
            // changes delay, so an implementation may not reuse it.
            return Ok(if index.is_multiple_of(5) {
                match (self.stages, index) {
                    (1, 0) => 100,
                    (2, 0) => 99,
                    (2, 5) => 90,
                    _ => return Err(BusFault::Failed),
                }
            } else {
                8
            });
        }
        Ok(self.register(address))
    }

    fn write(&mut self, address: u32, value: u32) -> Result<(), Self::Error> {
        self.verify_owner()?;
        let previous = self.register(address);
        self.writes += 1;
        self.write_log.push((address, value));
        if self.ignore_write == Some(self.writes) {
            // A posted write can report success without changing
            // the actual gate. The next paired write must be barred.
            return Ok(());
        }
        // Stock firmware writes bit 4 for each new indexed command;
        // sampled readback has bit 4 clear. Model that distinction,
        // not an assumed edge-trigger on bit 0 during selection.
        if address == SELECTOR {
            match value & 0x1e {
                0x14 => {
                    self.coefficient = CoefficientPort::Selected(value & !0x11);
                }
                0x1a => {
                    self.selected_sample = Some((value >> 5) & 0xfff);
                }
                4 if self.coefficient != CoefficientPort::Idle => {
                    if value & 1 != 0 {
                        if self.coefficient != CoefficientPort::Selected(value & !1) {
                            return Err(BusFault::Failed);
                        }
                        self.coefficient = CoefficientPort::Set(value & !1);
                        self.busy = 1;
                    } else if self.busy == 0 && self.coefficient == CoefficientPort::Set(value) {
                        self.coefficient = CoefficientPort::Idle;
                        self.uploads += 1;
                    }
                }
                _ => {}
            }
        }
        if address == CONTROL && value & 2 != 0 && previous & 2 == 0 {
            // The physical engine now owns the candidate bank.
            assert!(self.uploads >= CoefficientUpload::COUNT);
            assert_eq!(self.coefficient, CoefficientPort::Idle);
            self.stages += 1;
            self.busy = 1;
        }
        if address == RESET && value & (1 << 17) != 0 {
            self.reset_pulses += 1;
            self.busy = 0;
        }
        self.registers.insert(
            address,
            if address == SELECTOR {
                value & !0x10
            } else {
                value
            },
        );
        // Physically observed forbidden state: active +4 while +8 is
        // clear stalls the TX timing counter. Check every transition,
        // including failures after a write and abort cleanup.
        for base in [0x8308_0000, 0x8309_0000] {
            assert!(self.register(base + 4) & 2 == 0 || self.register(base + 8) & 2 != 0);
        }
        // Model the important case where a reported write failure
        // nevertheless changed the device.
        if self.lose_at_write == Some(self.writes) {
            self.owned = false;
            return Err(BusFault::Lost);
        }
        if self.fail_write == Some(self.writes) {
            return Err(BusFault::Failed);
        }
        Ok(())
    }

    fn delay_us(&mut self, microseconds: u32) {
        self.waits.push(microseconds);
    }
}

impl CoefficientIo for Device {
    type Error = BusFault;

    fn selector(&mut self) -> Result<u32, EngineFault<BusFault>> {
        self.read(SELECTOR).map_err(EngineFault::Io)
    }

    fn write_selector(&mut self, value: u32) -> Result<(), EngineFault<BusFault>> {
        self.write(SELECTOR, value).map_err(EngineFault::Io)
    }

    fn busy(&mut self) -> Result<bool, EngineFault<BusFault>> {
        Ok(self.read(STATUS).map_err(EngineFault::Io)? & 0x1ff != 0)
    }

    fn delay(&mut self, microseconds: u32) {
        self.delay_us(microseconds);
    }
}

#[test]
fn coefficient_program_does_not_depend_on_report_specific_setup() -> Result<(), String> {
    let mut device = Device::new();
    let mut program = CoefficientProgram::new(0, 0).ok_or("geometry")?;
    let mut polls = 20_000;
    let image = loop {
        if let Some(image) = program
            .step(&mut device, &mut polls)
            .map_err(|error| format!("{error:?}"))?
        {
            break image;
        }
    };
    assert_eq!(image, CoefficientImage::Normal);
    assert_eq!(device.uploads, 1344);
    assert_eq!(device.write_log.len(), 4032);
    assert_eq!(
        device.write_log[..3],
        [
            (SELECTOR, 0x0800_0014),
            (SELECTOR, 0x0800_0005),
            (SELECTOR, 0x0800_0004),
        ]
    );
    assert!(
        device
            .write_log
            .iter()
            .all(|(address, _)| *address == SELECTOR)
    );
    assert_eq!(device.waits.len(), 4032);
    assert!(device.waits.iter().all(|&us| us == 2));
    assert_eq!(polls, 20_000 - 4032);
    assert_eq!(device.stages, 0);
    assert_eq!(device.reset_pulses, 0);
    assert_eq!(device.retired, []);
    assert_eq!(device.resident, None);
    device.idle();
    let writes = device.writes;
    assert_eq!(
        program.step(&mut device, &mut polls),
        Err(EngineFault::Terminated)
    );
    assert_eq!(device.writes, writes);
    Ok(())
}

#[test]
fn explicit_filter_command_sequence_uses_original_strobe_and_polls() -> Result<(), String> {
    let mut device = Device::new();
    let marker = CoefficientUpload::new(0, 0)
        .ok_or("geometry")?
        .nth(1120)
        .ok_or("filter")?;
    assert_eq!((marker.value, marker.index), (7952, 224));
    let mut sequence = CoefficientSequence::new(core::iter::once(marker));
    let mut polls = 20;
    while !sequence
        .step(&mut device, &mut polls)
        .map_err(|error| format!("{error:?}"))?
    {}
    assert_eq!(device.uploads, 1);
    assert_eq!(
        device.write_log,
        [
            (SELECTOR, 0x3e20_1c14),
            (SELECTOR, 0x3e20_1c05),
            (SELECTOR, 0x3e20_1c04),
        ]
    );
    assert_eq!(device.register(SELECTOR), 0x3e20_1c04);
    assert_eq!(polls, 17);
    assert_eq!(device.waits, [2, 2, 2]);
    assert_eq!(device.stages, 0);
    assert_eq!(device.retired, []);
    assert_eq!(device.resident, None);
    assert_eq!(
        sequence.step(&mut device, &mut polls),
        Err(EngineFault::Terminated)
    );
    device.idle();
    Ok(())
}

#[test]
fn invalid_coefficient_command_terminates_without_physical_access() {
    for coefficient in [
        Coefficient {
            value: 0x2000,
            index: 0,
        },
        Coefficient {
            value: 0,
            index: 0x1000,
        },
    ] {
        let mut device = Device::new();
        let mut sequence = CoefficientSequence::new(core::iter::once(coefficient));
        let mut polls = 20;
        assert_eq!(
            sequence.step(&mut device, &mut polls),
            Err(EngineFault::Input)
        );
        assert_eq!(device.selector_reads, 0);
        assert_eq!(device.writes, 0);
        assert_eq!(polls, 20);
        assert_eq!(
            sequence.step(&mut device, &mut polls),
            Err(EngineFault::Terminated)
        );
    }
}

#[test]
fn interrupted_coefficient_program_cannot_resume_or_certify_image() -> Result<(), String> {
    for fail_write in [None, Some(1), Some(2), Some(3000)] {
        let mut device = Device::new();
        device.fail_write = fail_write;
        device.stuck = fail_write.is_none();
        let mut polls = 10_000;
        let mut program = CoefficientProgram::new(0, 0).ok_or("geometry")?;
        let error = loop {
            match program.step(&mut device, &mut polls) {
                Ok(None) => {}
                Ok(Some(_)) => return Err("interrupted upload completed".into()),
                Err(error) => break error,
            }
        };
        assert_eq!(
            error,
            if fail_write.is_some() {
                EngineFault::Io(BusFault::Failed)
            } else {
                EngineFault::Timeout
            }
        );
        assert!(device.uploads < 1344);
        assert_eq!(device.retired, []);
        assert_eq!(device.resident, None);
        let writes = device.writes;
        assert_eq!(
            program.step(&mut device, &mut polls),
            Err(EngineFault::Terminated)
        );
        assert_eq!(device.writes, writes);
    }
    Ok(())
}

impl ReportIo for Device {
    fn acknowledge(&mut self, owner: EngineOwner) -> Result<(), Self::Error> {
        if self.verify_owner()? != owner {
            return Err(BusFault::Lost);
        }
        self.idle();
        self.retired.push(owner);
        if self.ack == Ack::RemainsReady {
            return Err(BusFault::Failed);
        }
        self.owned = false;
        Ok(())
    }
}

fn input() -> Result<EngineInput, String> {
    Ok(EngineInput {
        banks: Banks::new(0, 0).ok_or("banks")?,
        request: 2,
        mode: 0,
        width: 0,
        primary: 0,
        signal_class: 0,
        noise_signal: 6,
        groups: 1,
        chains: 2,
        paths: 2,
        gain_class: 1,
        retained_gain: 0,
        retained_flag: false,
    })
}

#[test]
fn owns_fresh_complete_stage_prefixes_and_releases_engine() -> Result<(), String> {
    let mut device = Device::new();
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    let result = measure(&mut device, input()?, &mut history, 20_000)
        .map_err(|error| format!("{error:?}"))?;
    // The independently lifted original search returns 90 after two
    // stages for this exact phase, power, gain and residual sequence.
    assert_eq!(
        (result.estimate.raw(), result.passes, result.stages),
        (90, 1, 2)
    );
    assert_eq!(device.uploads, 1344);
    assert_eq!(device.stages, 2);
    assert_eq!(
        device.samples,
        (0..5)
            .map(|i| (1, i))
            .chain((0..10).map(|i| (2, i)))
            .collect::<Vec<_>>()
    );
    assert_eq!(device.reset_pulses, 3);
    assert_eq!(history.residual(), Some(8));
    assert!(device.waits.contains(&1));
    device.idle();
    Ok(())
}

#[test]
fn retained_high_selector_strobe_does_not_prevent_new_measurement() -> Result<(), String> {
    let mut device = Device::new();
    device.registers.insert(SELECTOR, 0x8b);
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    let result = measure(&mut device, input()?, &mut history, 20_000)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!((result.estimate.raw(), device.uploads), (90, 1344));
    device.idle();
    Ok(())
}

#[test]
fn timeout_and_partial_write_failure_release_engine_if_owner_survives() -> Result<(), String> {
    for fail_write in [None, Some(1), Some(30), Some(3000)] {
        let mut device = Device::new();
        device.fail_write = fail_write;
        device.stuck = fail_write.is_none();
        let mut history = EngineHistory::from_residual(EPOCH, 0);
        let result = measure(&mut device, input()?, &mut history, 10_000);
        match fail_write {
            None => assert_eq!(
                result,
                Err(EngineFailure::Interrupted {
                    cause: EngineFault::Timeout,
                    cleanup: Ok(())
                })
            ),
            Some(_) => assert_eq!(
                result,
                Err(EngineFailure::Interrupted {
                    cause: EngineFault::Io(BusFault::Failed),
                    cleanup: Ok(())
                })
            ),
        }
        device.idle();
        assert_eq!(history.residual(), Some(0));
    }
    Ok(())
}

#[test]
fn unobserved_gate_transition_never_advances_to_unsafe_paired_write() -> Result<(), String> {
    let mut device = Device::new();
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    measure(&mut device, input()?, &mut history, 20_000).map_err(|error| format!("{error:?}"))?;
    let gate_writes: Vec<_> = device
        .write_log
        .iter()
        .enumerate()
        .filter(|(_, (address, _))| {
            matches!(
                *address,
                0x8308_0004 | 0x8308_0008 | 0x8309_0004 | 0x8309_0008
            )
        })
        .map(|(index, _)| index + 1)
        .collect();
    assert_eq!(gate_writes.len(), 10);
    for (index, ignored) in gate_writes.into_iter().enumerate() {
        let mut device = Device::new();
        device.ignore_write = Some(ignored);
        let mut history = EngineHistory::from_residual(EPOCH, 0);
        let result = measure(&mut device, input()?, &mut history, 20_000);
        // The selected bank is enabled twice; only these two writes
        // are idempotent and can be dropped without a physical change.
        if (4..6).contains(&index) {
            result.map_err(|error| format!("{error:?}"))?;
            device.idle();
        } else if index < 4 {
            assert_eq!(
                result,
                Err(EngineFailure::Interrupted {
                    cause: EngineFault::Unavailable,
                    cleanup: Ok(())
                })
            );
            device.idle();
        } else {
            assert_eq!(
                result,
                Err(EngineFailure::Cleanup(EngineFault::Unavailable))
            );
            assert_eq!(history.residual(), None);
        }
    }
    Ok(())
}

#[test]
fn ownership_loss_never_writes_cleanup_into_a_new_epoch() -> Result<(), String> {
    let mut device = Device::new();
    device.lose_at_write = Some(30);
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    assert_eq!(
        measure(&mut device, input()?, &mut history, 20_000),
        Err(EngineFailure::Interrupted {
            cause: EngineFault::Io(BusFault::Lost),
            cleanup: Err(EngineFault::Ownership(BusFault::Lost))
        })
    );
    assert_eq!(device.writes, 30);
    assert_eq!(history.residual(), None);
    assert_eq!(
        measure(&mut device, input()?, &mut history, 20_000),
        Err(EngineFailure::Rejected(EngineFault::Input))
    );
    assert_eq!(device.writes, 30);
    Ok(())
}

#[test]
fn rejects_stale_owner_before_touching_engine_and_discards_history() -> Result<(), String> {
    let mut device = Device::new();
    device.owned = false;
    let mut history = EngineHistory::from_residual(EPOCH, 123);
    assert_eq!(
        measure(&mut device, input()?, &mut history, 20_000),
        Err(EngineFailure::Rejected(EngineFault::Ownership(
            BusFault::Lost
        )))
    );
    assert_eq!(device.writes, 0);
    assert_eq!(history.residual(), None);
    Ok(())
}

#[test]
fn failed_final_cleanup_never_exposes_measurement_as_success() -> Result<(), String> {
    let mut device = Device::new();
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    measure(&mut device, input()?, &mut history, 20_000).map_err(|error| format!("{error:?}"))?;
    let final_write = device.writes;
    let mut device = Device::new();
    device.fail_write = Some(final_write);
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    assert_eq!(
        measure(&mut device, input()?, &mut history, 20_000),
        Err(EngineFailure::Cleanup(EngineFault::Io(BusFault::Failed)))
    );
    assert_eq!(history.residual(), None);
    Ok(())
}

#[test]
fn rejects_history_from_another_boot_even_with_a_valid_latch() -> Result<(), String> {
    let mut device = Device::new();
    device.epoch.generation = NonZeroU64::new(2).ok_or("generation")?;
    let mut history = EngineHistory::from_residual(EPOCH, 123);
    assert_eq!(
        measure(&mut device, input()?, &mut history, 20_000),
        Err(EngineFailure::Rejected(EngineFault::EpochChanged))
    );
    assert_eq!(device.writes, 0);
    assert_eq!(history.residual(), None);
    Ok(())
}

#[test]
fn suspended_batches_keep_exact_report_and_poll_progress() -> Result<(), String> {
    let mut device = Device::new();
    let owner = device
        .verify_owner()
        .map_err(|error| format!("{error:?}"))?;
    let history = EngineHistory::from_residual(EPOCH, 0);
    let mut tx =
        EngineTransaction::new(owner, input()?, history, 20_000).map_err(|_| "transaction")?;
    let mut batches = 0;
    let result = loop {
        let before = device.writes;
        let polls = device.waits.len();
        let progress = tx
            .advance(&mut device, NonZeroU32::MIN)
            .map_err(|error| format!("{error:?}"))?;
        assert!(device.writes - before <= 20);
        assert!(device.waits.len() - polls <= 1);
        batches += 1;
        if let EngineProgress::Complete(result) = progress {
            break result;
        }
        assert!(batches < 15_000);
    };
    assert_eq!(
        (result.estimate.raw(), result.passes, result.stages),
        (90, 1, 2)
    );
    assert_eq!(device.uploads, 1344);
    assert_eq!(tx.into_history().residual(), Some(8));
    device.idle();
    Ok(())
}

#[test]
fn different_report_in_same_boot_cannot_resume_or_clean_up_old_latch() -> Result<(), String> {
    let mut device = Device::new();
    let owner = device
        .verify_owner()
        .map_err(|error| format!("{error:?}"))?;
    let mut tx = EngineTransaction::new(
        owner,
        input()?,
        EngineHistory::from_residual(EPOCH, 0),
        20_000,
    )
    .map_err(|_| "transaction")?;
    assert_eq!(
        tx.advance(&mut device, NonZeroU32::new(32).ok_or("batch")?),
        Ok(EngineProgress::Pending)
    );
    let before = device.writes;
    device.report = NonZeroU64::new(2).ok_or("report")?;
    assert_eq!(
        tx.advance(&mut device, NonZeroU32::MIN),
        Err(EngineFailure::Interrupted {
            cause: EngineFault::ReportChanged,
            cleanup: Err(EngineFault::ReportChanged)
        })
    );
    assert_eq!(device.writes, before);
    assert_eq!(tx.into_history().residual(), None);
    Ok(())
}

#[test]
fn cancel_during_pending_busy_poll_releases_same_owner() -> Result<(), String> {
    let mut device = Device::new();
    let owner = device
        .verify_owner()
        .map_err(|error| format!("{error:?}"))?;
    let mut tx = EngineTransaction::new(
        owner,
        input()?,
        EngineHistory::from_residual(EPOCH, 0),
        20_000,
    )
    .map_err(|_| "transaction")?;
    device.stuck = true;
    for _ in 0..10 {
        assert_eq!(
            tx.advance(&mut device, NonZeroU32::MIN),
            Ok(EngineProgress::Pending)
        );
    }
    assert_eq!(device.uploads, 0);
    assert!(device.busy != 0);
    tx.cancel(&mut device)
        .map_err(|error| format!("{error:?}"))?;
    device.idle();
    assert_eq!(tx.into_history().residual(), Some(0));
    Ok(())
}

#[test]
fn empty_sample_bank_is_not_a_valid_zero_correction() -> Result<(), String> {
    let mut device = Device::new();
    device.empty_samples = true;
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    assert_eq!(
        measure(&mut device, input()?, &mut history, 20_000),
        Err(EngineFailure::Interrupted {
            cause: EngineFault::EmptySamples,
            cleanup: Ok(())
        })
    );
    assert_eq!(device.samples, (0..5).map(|i| (1, i)).collect::<Vec<_>>());
    device.idle();
    Ok(())
}

#[test]
fn verified_selector_shadow_preserves_physical_writes_and_samples() -> Result<(), String> {
    let run = |readback| {
        let mut device = Device::new();
        device.readback = readback;
        device.registers.insert(SELECTOR, 0x8b);
        let owner = device
            .verify_owner()
            .map_err(|error| format!("{error:?}"))?;
        let mut tx = EngineTransaction::new(
            owner,
            input()?,
            EngineHistory::from_residual(EPOCH, 0),
            20_000,
        )
        .map_err(|_| "transaction")?;
        let result = loop {
            match tx
                .advance(&mut device, NonZeroU32::new(32).ok_or("batch")?)
                .map_err(|error| format!("{error:?}"))?
            {
                EngineProgress::Pending => {}
                EngineProgress::Complete(result) => break result,
            }
        };
        device.idle();
        Ok::<_, String>((device, result, tx.into_history()))
    };
    let (live, expected, history) = run(SelectorReadback::Live)?;
    let mut reads = Vec::new();
    for mode in [
        SelectorReadback::Coefficient,
        SelectorReadback::Candidate,
        SelectorReadback::CommandBitCleared,
    ] {
        let (shadow, actual, actual_history) = run(mode)?;
        assert_eq!(actual, expected);
        assert_eq!(actual_history, history);
        assert_eq!(shadow.write_log, live.write_log);
        assert_eq!(shadow.samples, live.samples);
        assert_eq!(shadow.waits, live.waits);
        reads.push(shadow.selector_reads);
    }
    assert!(reads[0] * 2 < live.selector_reads);
    assert!(reads[1] < live.selector_reads);
    assert!(reads[2] <= reads[0]);
    assert!(reads[2] * 4 < live.selector_reads);
    Ok(())
}

#[test]
fn divergent_selector_readback_rejects_measurement_and_discards_history() -> Result<(), String> {
    let mut device = Device::new();
    device.readback = SelectorReadback::CommandBitCleared;
    device.selector_fault_at = Some(2);
    let owner = device
        .verify_owner()
        .map_err(|error| format!("{error:?}"))?;
    let mut tx = EngineTransaction::new(
        owner,
        input()?,
        EngineHistory::from_residual(EPOCH, 0),
        20_000,
    )
    .map_err(|_| "transaction")?;
    assert_eq!(
        tx.advance(&mut device, NonZeroU32::new(32).ok_or("batch")?),
        Err(EngineFailure::Interrupted {
            cause: EngineFault::SelectorChanged,
            cleanup: Ok(())
        })
    );
    assert_eq!(tx.into_history().residual(), None);
    assert_eq!(device.stages, 0);
    device.idle();
    Ok(())
}

#[test]
fn resident_image_only_omits_upload_when_it_matches_exact_geometry() -> Result<(), String> {
    let mut device = Device::new();
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    let initial = measure(&mut device, input()?, &mut history, 20_000)
        .map_err(|error| format!("{error:?}"))?;
    device.idle();
    let first_writes = device.write_log.len();
    // Model verified RAM retention while the remaining engine registers
    // are returned to idle and candidate data is freshly generated.
    device.resident = Some(CoefficientImage::Normal);
    device.stages = 0;
    device.samples.clear();
    let next = measure(&mut device, input()?, &mut history, 20_000)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(next, initial);
    assert_eq!(device.uploads, 1344);
    assert_eq!(device.samples.len(), 15);
    assert!(
        device.write_log[first_writes..]
            .iter()
            .all(|&(addr, value)| addr != SELECTOR || value & 0x1e != 0x14)
    );
    device.idle();

    let mut mismatch = Device::new();
    mismatch.resident = Some(CoefficientImage::Inverted);
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    let next = measure(&mut mismatch, input()?, &mut history, 20_000)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(next, initial);
    assert_eq!(mismatch.uploads, 1344);
    Ok(())
}

#[test]
fn coefficient_certificate_is_consumed_on_partial_upload_and_restored_only_on_success()
-> Result<(), String> {
    let mut device = Device::new();
    device.retention = Retention::Qualified;
    device.resident = Some(CoefficientImage::Inverted);
    let owner = device
        .verify_owner()
        .map_err(|error| format!("{error:?}"))?;
    let mut tx = EngineTransaction::new(
        owner,
        input()?,
        EngineHistory::from_residual(EPOCH, 0),
        20_000,
    )
    .map_err(|_| "transaction")?;
    assert_eq!(
        tx.advance(&mut device, NonZeroU32::new(32).ok_or("batch")?)
            .map_err(|error| format!("{error:?}"))?,
        EngineProgress::Pending
    );
    assert!(device.uploads > 0 && device.uploads < 1344);
    assert_eq!(device.resident, None);
    tx.cancel(&mut device)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(device.resident, None);
    device.idle();

    let mut fresh = Device::new();
    fresh.retention = Retention::Qualified;
    let mut history = EngineHistory::from_residual(EPOCH, 0);
    let expected = measure(&mut fresh, input()?, &mut history, 20_000)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(fresh.resident, Some(CoefficientImage::Normal));
    assert_eq!(fresh.uploads, 1344);
    fresh.stages = 0;
    fresh.samples.clear();
    let actual = measure(&mut fresh, input()?, &mut history, 20_000)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(expected, actual);
    assert_eq!(fresh.uploads, 1344);
    assert_eq!(fresh.resident, Some(CoefficientImage::Normal));
    fresh.stages = 0;
    fresh.samples.clear();
    fresh.fail_write = Some(fresh.writes + 1);
    assert!(measure(&mut fresh, input()?, &mut history, 20_000).is_err());
    assert_eq!(fresh.resident, None);
    Ok(())
}

fn parse_report_input(tmr: &[u8; 48], timing: &[u8; 67]) -> Result<ReportInput, String> {
    use wireless_mt7925::ftm::{PhyTimingInput, correction::TableAdjustment};

    let report = TimingReport::parse(Span::linear(tmr))
        .map_err(|e| format!("{e:?}"))?
        .input();
    let mut words = [0; 8];
    for (dst, bytes) in words.iter_mut().zip(timing[..32].as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*bytes);
    }
    let mut ancillary = [0; 3];
    for (dst, bytes) in ancillary.iter_mut().zip(timing[55..].as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*bytes);
    }
    Ok(ReportInput {
        report,
        phy: PhyTimingInput {
            words: words[..7].try_into().map_err(|_| "PHY")?,
            width_config: words[7],
        },
        physical: 0,
        ancillary,
        table: TableAdjustment::from_gate(timing[34], None).ok_or("table")?,
        bias: i32::from_le_bytes(timing[35..39].try_into().map_err(|_| "bias")?),
    })
}

fn captured_report_input() -> Result<ReportInput, String> {
    // Original first NZPjJa fresh report and independent raw PHY/ancillary
    // reads. The test device supplies a controlled two-stage power prefix
    // (original RV32 estimator output 90 rather than the live 1028).
    let records = &include_bytes!("ftm/native-burst.bin")[3..];
    let (len, rest) = records.split_first_chunk::<2>().ok_or("length")?;
    let rest = rest
        .get(usize::from(u16::from_le_bytes(*len))..)
        .ok_or("frame")?;
    let (tmr, rest) = rest.split_first_chunk::<48>().ok_or("TMR")?;
    let (timing, _) = rest.split_first_chunk::<67>().ok_or("timing")?;
    parse_report_input(tmr, timing)
}

#[test]
fn report_transaction_binds_correction_to_original_input_and_completed_owner() -> Result<(), String>
{
    let input = captured_report_input()?;
    let mut device = Device::new();
    let owner = device.verify_owner().map_err(|e| format!("{e:?}"))?;
    let mut tx =
        ReportTransaction::new(owner, input, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .map_err(|_| "report transaction")?;
    let complete = loop {
        match tx
            .advance(&mut device, NonZeroU32::new(32).ok_or("batch")?)
            .map_err(|e| format!("{e:?}"))?
        {
            ReportProgress::Pending => {}
            ReportProgress::Complete(result) => break result,
        }
    };
    assert_eq!(complete.owner, owner);
    assert_eq!(complete.input, input);
    assert_eq!(complete.measurement.estimate.raw(), 90);
    assert_eq!(complete.correction.pair.first, 3_298_870_772);
    assert_eq!(complete.correction.pair.second, 3_298_317_870);
    assert_eq!(complete.correction.next_bias, 0);
    assert_eq!(complete.image, CoefficientImage::Normal);
    assert_eq!(complete.residual, 8);
    assert_eq!(device.resident, None);
    let (retired, history) = tx
        .retire(&mut device)
        .map_err(|e| format!("{e:?}"))?
        .into_parts();
    assert_eq!(retired, complete);
    assert_eq!(history.residual(), Some(8));
    assert_eq!(device.retired, [owner]);
    device.idle();

    // Reject a mixed independent flag observation before the engine can
    // consume the retained coefficient certificate or touch the device.
    let mut mixed = input;
    mixed.ancillary[2] ^= 0x0300_0000;
    let history =
        ReportTransaction::new(owner, mixed, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .err()
            .ok_or("mixed PHY capture must not start a report")?;
    assert_eq!(history.residual(), Some(0));
    let foreign = EngineOwner {
        epoch: Epoch {
            generation: NonZeroU64::new(2).ok_or("new generation")?,
            ..EPOCH
        },
        ..owner
    };
    let history = ReportTransaction::new(foreign, mixed, history, 20_000)
        .err()
        .ok_or("mixed input and foreign residual must not start a report")?;
    assert_eq!(history.residual(), None);

    // Class 8 plus flag ten uses the separate preparation branch in
    // the original firmware even with an otherwise coherent ordinary PHY.
    // Neither that branch nor a nonzero bank may start this executor.
    let mut special = input;
    special.report.metadata = (special.report.metadata & !0x03c0) | (8 << 6);
    assert!(
        ReportTransaction::new(
            owner,
            special,
            EngineHistory::from_residual(EPOCH, 0),
            20_000
        )
        .is_err()
    );
    let mut other = input;
    other.report.metadata |= 0x4000;
    assert!(
        ReportTransaction::new(owner, other, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .is_err()
    );
    other = input;
    other.physical = 1;
    assert!(
        ReportTransaction::new(owner, other, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .is_err()
    );

    let mut wrong = input;
    wrong.phy.words[3] |= 1 << 22;
    assert!(
        ReportTransaction::new(owner, wrong, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .is_err()
    );
    let mut tx =
        ReportTransaction::new(owner, input, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .map_err(|_| "report transaction")?;
    let mut device = Device::new();
    assert_eq!(
        tx.advance(&mut device, NonZeroU32::MIN)
            .map_err(|e| format!("{e:?}"))?,
        ReportProgress::Pending
    );
    device.report = NonZeroU64::new(2).ok_or("second report")?;
    assert!(tx.advance(&mut device, NonZeroU32::MIN).is_err());
    assert_eq!(tx.into_history().residual(), None);
    Ok(())
}

#[test]
fn report_retirement_gates_history_and_coefficient_residency() -> Result<(), String> {
    let input = captured_report_input()?;
    for (ack, replace_owner) in [
        (Ack::Clears, false),
        (Ack::RemainsReady, false),
        (Ack::Clears, true),
    ] {
        let mut device = Device::new();
        device.retention = Retention::Qualified;
        device.ack = ack;
        let owner = device.verify_owner().map_err(|e| format!("{e:?}"))?;
        let mut tx =
            ReportTransaction::new(owner, input, EngineHistory::from_residual(EPOCH, 0), 20_000)
                .map_err(|_| "report transaction")?;
        assert!(matches!(
            tx.advance(&mut device, NonZeroU32::MAX)
                .map_err(|e| format!("{e:?}"))?,
            ReportProgress::Complete(_)
        ));
        assert_eq!(device.resident, None);
        if replace_owner {
            device.report = NonZeroU64::new(2).ok_or("report")?;
        }
        // A redundant advance after completion must not erase the receipt.
        assert!(matches!(
            tx.advance(&mut device, NonZeroU32::MIN),
            Err(EngineFailure::Rejected(EngineFault::Terminated))
        ));
        // A mistaken cancellation after final cleanup must not destroy
        // the only receipt that can acknowledge the original latch.
        let writes = device.writes;
        assert_eq!(tx.cancel(&mut device), Err(EngineFault::Terminated));
        assert_eq!(device.writes, writes);
        assert_eq!(device.retired, []);
        let result = tx.retire(&mut device);
        assert!(matches!(
            tx.retire(&mut device),
            Err(RetirementError::Incomplete)
        ));
        assert_eq!(tx.into_history().residual(), None);
        match (ack, replace_owner) {
            (Ack::Clears, false) => {
                let (_, history) = result.map_err(|e| format!("{e:?}"))?.into_parts();
                assert_eq!(history.residual(), Some(8));
                assert_eq!(device.resident, Some(CoefficientImage::Normal));
                assert_eq!(device.retired, [owner]);
            }
            (Ack::RemainsReady, false) => {
                assert!(matches!(
                    result,
                    Err(RetirementError::Acknowledge(BusFault::Failed))
                ));
                assert_eq!(device.resident, None);
                assert_eq!(device.retired, [owner]);
            }
            (_, true) => {
                assert!(matches!(
                    result,
                    Err(RetirementError::Acknowledge(BusFault::Lost))
                ));
                assert_eq!(device.resident, None);
                assert_eq!(device.retired, []);
            }
        }
    }

    let mut device = Device::new();
    let owner = device.verify_owner().map_err(|e| format!("{e:?}"))?;
    let mut tx =
        ReportTransaction::new(owner, input, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .map_err(|_| "report transaction")?;
    assert!(matches!(
        tx.retire(&mut device),
        Err(RetirementError::Incomplete)
    ));
    assert_eq!(device.retired, []);
    assert_eq!(
        tx.advance(&mut device, NonZeroU32::MIN)
            .map_err(|e| format!("{e:?}"))?,
        ReportProgress::Pending
    );
    assert!(matches!(
        tx.retire(&mut device),
        Err(RetirementError::Incomplete)
    ));
    tx.cancel(&mut device).map_err(|e| format!("{e:?}"))?;
    device.idle();
    assert_eq!(device.retired, []);
    assert_eq!(tx.into_history().residual(), None);

    let mut device = Device::new();
    device.retention = Retention::Qualified;
    let owner = device.verify_owner().map_err(|e| format!("{e:?}"))?;
    let mut tx =
        ReportTransaction::new(owner, input, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .map_err(|_| "report transaction")?;
    assert!(matches!(
        tx.advance(&mut device, NonZeroU32::MAX)
            .map_err(|e| format!("{e:?}"))?,
        ReportProgress::Complete(_)
    ));
    assert_eq!(tx.into_history().residual(), None);
    assert_eq!(device.resident, None);
    assert_eq!(device.retired, []);
    Ok(())
}

use core::num::NonZeroU8;
use wireless_ieee80211::{frame::Frame, ranging::Ftm, scatter::Span};
use wireless_mac80211::{
    mlme::topology::Address,
    ranging::{
        ExchangeId, Validity,
        peer::{Capture, CorrelationError, Expectation, PairClock},
    },
    telemetry::{Clock, Scope, Stamp},
};
use wireless_mt7925::{
    ftm::{
        TimingReport,
        admission::{BindingError, FeedbackError, FrameBinding},
    },
    mac_rx,
};

struct BindingFixture {
    rx: mac_rx::Metadata,
    frame: Ftm<'static>,
    feedback: Ftm<'static>,
    feedback_rx: mac_rx::Metadata,
    input: ReportInput,
    expected: Expectation,
}

fn binding_fixture() -> Result<BindingFixture, String> {
    // Original first two NZPjJa receive frames and raw timing report.
    let records = &include_bytes!("ftm/native-burst.bin")[3..];
    let (len, rest) = records.split_first_chunk::<2>().ok_or("length")?;
    let (raw, rest) = rest
        .split_at_checked(usize::from(u16::from_le_bytes(*len)))
        .ok_or("frame")?;
    let (tmr, rest) = rest.split_first_chunk::<48>().ok_or("TMR")?;
    let (timing, records) = rest.split_first_chunk::<67>().ok_or("timing input")?;
    let (len, rest) = records.split_first_chunk::<2>().ok_or("next length")?;
    let next = rest
        .get(..usize::from(u16::from_le_bytes(*len)))
        .ok_or("next frame")?;
    let rx = mac_rx::parse(raw.chunks(7)).map_err(|e| format!("{e:?}"))?;
    let next_rx = mac_rx::parse(next.chunks(7)).map_err(|e| format!("{e:?}"))?;
    let frame = Ftm::parse(Frame::parse(&raw[rx.offset..]).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("{e:?}"))?;
    let feedback = Ftm::parse(Frame::parse(&next[next_rx.offset..]).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("{e:?}"))?;
    let input = parse_report_input(tmr, timing)?;

    let one = NonZeroU64::MIN;
    let id = ExchangeId {
        scope: Scope {
            device: one,
            radio: one,
            interface: Some(one),
            link: Some(one),
            peer: Some(one),
        },
        channel_generation: one,
        session: one,
        measurement: one,
    };
    let clock = Clock {
        domain: one,
        hz: NonZeroU64::new(1_000_000_000).ok_or("clock")?,
    };
    let expected = Expectation {
        id,
        dialog: NonZeroU8::new(12).ok_or("dialog")?,
        local: Address::new(frame.header().addresses.receiver).ok_or("local")?,
        peer: Address::new(frame.header().addresses.transmitter).ok_or("peer")?,
        bssid: frame.header().addresses.bssid,
        started: Stamp {
            clock,
            ticks: 10_000_000,
        },
        timeout_ns: NonZeroU64::new(100_000_000).ok_or("timeout")?,
    };
    Ok(BindingFixture {
        rx,
        frame,
        feedback,
        feedback_rx: next_rx,
        input,
        expected,
    })
}

fn retire_fixture(
    owner: EngineOwner,
    input: ReportInput,
) -> Result<wireless_mt7925::ftm::engine::RetiredReport, String> {
    let mut device = Device::new();
    let mut tx =
        ReportTransaction::new(owner, input, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .map_err(|_| "report transaction")?;
    assert!(matches!(
        tx.advance(&mut device, NonZeroU32::MAX)
            .map_err(|e| format!("{e:?}"))?,
        ReportProgress::Complete(_)
    ));
    tx.retire(&mut device).map_err(|e| format!("{e:?}"))
}

#[test]
fn frame_binding_rejects_bad_descriptor_or_exchange_identity() -> Result<(), String> {
    let BindingFixture {
        rx,
        frame,
        input,
        expected,
        ..
    } = binding_fixture()?;
    let owner = Device::new().verify_owner().map_err(|e| format!("{e:?}"))?;
    let report = input.report;
    let mut wrong_rx = rx;
    wrong_rx.raw[3] ^= 1 << 24;
    assert!(matches!(
        FrameBinding::new(owner, expected, rx.channel, &wrong_rx, frame, report),
        Err(BindingError::Receive)
    ));
    let mut wrong_report = report;
    wrong_report.selector ^= 1;
    assert!(matches!(
        FrameBinding::new(owner, expected, rx.channel, &rx, frame, wrong_report),
        Err(BindingError::Identity)
    ));
    let wrong = Expectation {
        dialog: NonZeroU8::new(13).ok_or("dialog")?,
        ..expected
    };
    assert!(matches!(
        FrameBinding::new(owner, wrong, rx.channel, &rx, frame, report),
        Err(BindingError::Identity)
    ));
    let binding = FrameBinding::new(owner, expected, rx.channel, &rx, frame, report)
        .map_err(|e| format!("{e:?}"))?;
    let retired = retire_fixture(owner, input)?;
    let foreign = ExchangeId {
        session: NonZeroU64::new(2).ok_or("session")?,
        ..expected.id
    };
    assert!(matches!(
        binding.attribute(retired, foreign),
        Err(BindingError::Identity)
    ));
    // Same wrapping selector and peer do not permit substitution of raw input.
    let mut changed = input;
    changed.report.input_ticks += 1;
    let binding = FrameBinding::new(owner, expected, rx.channel, &rx, frame, report)
        .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(
        binding.attribute(retire_fixture(owner, changed)?, expected.id),
        Err(BindingError::Identity)
    ));
    Ok(())
}

#[test]
fn retired_report_is_attributed_once_to_original_frame_and_shared_feedback_owner()
-> Result<(), String> {
    let BindingFixture {
        rx,
        frame,
        feedback,
        feedback_rx,
        input,
        expected,
    } = binding_fixture()?;
    let owner = Device::new().verify_owner().map_err(|e| format!("{e:?}"))?;
    let binding = FrameBinding::new(owner, expected, rx.channel, &rx, frame, input.report)
        .map_err(|e| format!("{e:?}"))?;
    let retired = retire_fixture(owner, input)?;
    let attributed = binding
        .attribute(retired, expected.id)
        .map_err(|e| format!("{e:?}"))?;
    let (measurement, history, mut pending) = attributed.into_parts();
    assert_eq!(measurement.input, input);
    assert_eq!(history.residual(), Some(8));
    let received = Stamp {
        clock: expected.started.clock,
        ticks: 35_500_000,
    };
    let capture = Capture {
        id: expected.id,
        received,
        validity: [Validity::Unknown; 2],
        clock: PairClock::Unknown,
    };
    let foreign = ExchangeId {
        session: NonZeroU64::new(2).ok_or("session")?,
        ..expected.id
    };
    assert!(matches!(
        pending.accept(foreign, capture, received, &feedback_rx, feedback),
        Err(FeedbackError::Correlation(CorrelationError::Identity))
    ));
    pending
        .accept(expected.id, capture, received, &feedback_rx, feedback)
        .map_err(|e| format!("{e:?}"))?;
    let feedback = pending.report().ok_or("correlated report")?;
    assert_eq!(feedback.provenance(), (expected, capture));
    assert!(matches!(
        pending.accept(
            expected.id,
            capture,
            received,
            &feedback_rx,
            feedback.frame()
        ),
        Err(FeedbackError::Correlation(CorrelationError::Duplicate))
    ));
    Ok(())
}

fn terminal_fixture() -> Result<(BindingFixture, Stamp, Stamp), String> {
    let mut data = &include_bytes!("ftm/native-burst.bin")[..];
    while let Some((header, rest)) = data.split_first_chunk::<3>() {
        data = rest;
        let mut last = None;
        for _ in 0..header[1] {
            let (len, rest) = data.split_first_chunk::<2>().ok_or("length")?;
            let (raw, rest) = rest
                .split_at_checked(usize::from(u16::from_le_bytes(*len)))
                .ok_or("frame")?;
            let (tmr, rest) = rest.split_first_chunk::<48>().ok_or("TMR")?;
            let (timing, rest) = rest.split_first_chunk::<67>().ok_or("timing")?;
            data = rest;
            last = Some((raw, tmr, timing));
        }
        if header[2] == 0 {
            continue;
        }
        let (raw, tmr, timing) = last.ok_or("last measurement")?;
        let (times, rest) = data.split_first_chunk::<16>().ok_or("terminal times")?;
        let (len, rest) = rest.split_first_chunk::<2>().ok_or("terminal length")?;
        let next = rest
            .get(..usize::from(u16::from_le_bytes(*len)))
            .ok_or("terminal frame")?;
        let rx = mac_rx::parse(raw.chunks(7)).map_err(|e| format!("{e:?}"))?;
        let feedback_rx = mac_rx::parse(next.chunks(7)).map_err(|e| format!("{e:?}"))?;
        let frame = Ftm::parse(Frame::parse(&raw[rx.offset..]).map_err(|e| format!("{e:?}"))?)
            .map_err(|e| format!("{e:?}"))?;
        let feedback =
            Ftm::parse(Frame::parse(&next[feedback_rx.offset..]).map_err(|e| format!("{e:?}"))?)
                .map_err(|e| format!("{e:?}"))?;
        let input = parse_report_input(tmr, timing)?;
        let mut expected = binding_fixture()?.expected;
        expected.dialog = frame.dialog().ok_or("last dialog")?;
        expected.started.ticks = 2_721_166_145_277;
        let received = Stamp {
            clock: expected.started.clock,
            ticks: u64::from_le_bytes(times[..8].try_into().map_err(|_| "arrival")?),
        };
        let finished = Stamp {
            clock: expected.started.clock,
            ticks: u64::from_le_bytes(times[8..].try_into().map_err(|_| "end")?),
        };
        return Ok((
            BindingFixture {
                rx,
                frame,
                feedback,
                feedback_rx,
                input,
                expected,
            },
            received,
            finished,
        ));
    }
    Err("terminal capture absent".into())
}

#[test]
fn feedback_without_timing_report_can_arrive_before_preceding_engine_retires() -> Result<(), String>
{
    let (
        BindingFixture {
            rx,
            frame,
            feedback,
            feedback_rx,
            input,
            expected,
        },
        received,
        finished,
    ) = terminal_fixture()?;
    assert_eq!(frame.dialog().map(NonZeroU8::get), Some(23));
    assert_eq!(feedback.dialog(), None);
    assert_eq!(finished.elapsed_ns(received), Some(2_016));
    let mut device = Device::new();
    let owner = device.verify_owner().map_err(|e| format!("{e:?}"))?;
    let mut binding = FrameBinding::new(owner, expected, rx.channel, &rx, frame, input.report)
        .map_err(|e| format!("{e:?}"))?;
    let mut tx =
        ReportTransaction::new(owner, input, EngineHistory::from_residual(EPOCH, 0), 20_000)
            .map_err(|_| "report transaction")?;
    assert_eq!(
        tx.advance(&mut device, NonZeroU32::MIN)
            .map_err(|e| format!("{e:?}"))?,
        ReportProgress::Pending
    );
    let capture = Capture {
        id: expected.id,
        received,
        validity: [Validity::Unknown; 2],
        clock: PairClock::Unknown,
    };
    let mut bad = feedback_rx;
    bad.raw[3] |= 1 << 24;
    assert_eq!(
        binding.accept_feedback(expected.id, capture, received, &bad, feedback),
        Err(FeedbackError::Receive)
    );
    binding
        .accept_feedback(expected.id, capture, received, &feedback_rx, feedback)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        binding.accept_feedback(expected.id, capture, received, &feedback_rx, feedback),
        Err(FeedbackError::Correlation(CorrelationError::Duplicate))
    );
    assert!(matches!(
        tx.advance(&mut device, NonZeroU32::MAX)
            .map_err(|e| format!("{e:?}"))?,
        ReportProgress::Complete(_)
    ));
    let retired = tx.retire(&mut device).map_err(|e| format!("{e:?}"))?;
    let (measurement, _, mut retained) = binding
        .attribute(retired, expected.id)
        .map_err(|e| format!("{e:?}"))?
        .into_parts();
    assert_eq!(measurement.input, input);
    let report = retained.report().ok_or("early feedback lost")?;
    assert_eq!(report.provenance(), (expected, capture));
    assert_eq!(report.frame(), feedback);
    assert_eq!(
        retained.accept(expected.id, capture, finished, &feedback_rx, feedback),
        Err(FeedbackError::Correlation(CorrelationError::Duplicate))
    );
    Ok(())
}

struct SparseFrame {
    stamp: u64,
    rx: mac_rx::Metadata,
    frame: Ftm<'static>,
    timing: Option<(&'static [u8; 48], &'static [u8; 67])>,
}

fn sparse_frames(data: &mut &'static [u8]) -> Result<Vec<SparseFrame>, String> {
    let (count, mut rest) = data.split_first().ok_or("count")?;
    let mut frames = Vec::new();
    for _ in 0..*count {
        let (stamp, tail) = rest.split_first_chunk::<8>().ok_or("stamp")?;
        let (len, tail) = tail.split_first_chunk::<2>().ok_or("length")?;
        let (raw, tail) = tail
            .split_at_checked(usize::from(u16::from_le_bytes(*len)))
            .ok_or("frame")?;
        let (present, tail) = tail.split_first().ok_or("receipt presence")?;
        let timing = match present {
            0 => {
                rest = tail;
                None
            }
            1 => {
                let (tmr, tail) = tail.split_first_chunk::<48>().ok_or("TMR")?;
                let (timing, tail) = tail.split_first_chunk::<67>().ok_or("timing")?;
                rest = tail;
                Some((tmr, timing))
            }
            _ => return Err("invalid receipt presence".into()),
        };
        let rx = mac_rx::parse(raw.chunks(7)).map_err(|e| format!("{e:?}"))?;
        let frame = Ftm::parse(Frame::parse(&raw[rx.offset..]).map_err(|e| format!("{e:?}"))?)
            .map_err(|e| format!("{e:?}"))?;
        frames.push(SparseFrame {
            stamp: u64::from_le_bytes(*stamp),
            rx,
            frame,
            timing,
        });
    }
    *data = rest;
    Ok(frames)
}

fn sparse_pair(
    tmr: &[u8; 48],
    timing: &[u8; 67],
) -> Result<(ReportInput, wireless_mt7925::ftm::Pair), String> {
    use wireless_mt7925::ftm::{
        correction::{SecondLane, TimestampCorrection},
        fine::FineEstimate,
    };

    let input = parse_report_input(tmr, timing)?;
    let fine = FineEstimate::new(i16::from_le_bytes(
        timing[32..34].try_into().map_err(|_| "fine")?,
    ))
    .ok_or("fine domain")?;
    let corrected = TimestampCorrection::calculate(
        input.report,
        SecondLane::Ordinary(input.phy),
        fine,
        input.table,
        input.bias,
    )
    .ok_or("correction")?;
    assert_eq!(
        corrected.pair.first,
        u64::from_le_bytes(timing[39..47].try_into().map_err(|_| "first")?)
    );
    assert_eq!(
        corrected.pair.second,
        u64::from_le_bytes(timing[47..55].try_into().map_err(|_| "second")?)
    );
    assert_eq!(corrected.next_bias, input.bias);
    Ok((input, corrected.pair))
}

struct SparseCase {
    name: &'static str,
    frame_count: usize,
    delivered: &'static [usize],
    feedback: &'static [(usize, usize, i64)],
    ambiguous: &'static [(usize, &'static [usize])],
    duplicates: &'static [(usize, usize)],
}

const SPARSE_CASES: &[SparseCase] = &[
    SparseCase {
        name: "1gVOm9",
        frame_count: 32,
        delivered: &[
            0, 2, 4, 6, 8, 10, 12, 13, 15, 17, 19, 20, 22, 24, 26, 27, 29, 31,
        ],
        feedback: &[
            (0, 1, 1_763_184),
            (2, 3, 1_762_481),
            (4, 5, 1_765_488),
            (6, 7, 1_765_226),
            (8, 9, 1_765_374),
            (10, 11, 1_875_283),
            (13, 14, 2_273_731),
            (15, 16, 1_765_456),
            (17, 18, 1_764_850),
            (19, 20, 2_189_342),
            (20, 21, 1_764_036),
            (22, 23, 1_818_273),
            (24, 25, 1_765_026),
            (26, 27, 1_765_241),
            (27, 28, 1_846_801),
            (29, 30, 1_763_724),
        ],
        ambiguous: &[(12, &[11])],
        duplicates: &[(10, 12)],
    },
    SparseCase {
        name: "uOxFfo",
        frame_count: 20,
        delivered: &[
            0, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        ],
        feedback: &[
            (0, 1, 2_144_536),
            (2, 3, 1_762_756),
            (3, 4, 1_765_433),
            (5, 6, 2_208_137),
            (6, 7, 1_862_841),
            (7, 8, 1_761_838),
            (8, 9, 1_768_701),
            (9, 10, 1_766_058),
            (10, 11, 1_765_025),
            (11, 12, 2_188_711),
            (12, 13, 1_764_873),
            (13, 14, 1_764_334),
            (14, 15, 2_296_824),
            (15, 16, 1_767_933),
            (16, 17, 1_762_972),
            (17, 18, 1_762_098),
            (18, 19, 2_223_062),
        ],
        ambiguous: &[],
        duplicates: &[],
    },
    SparseCase {
        name: "cy5stl",
        frame_count: 31,
        delivered: &[
            0, 2, 4, 6, 7, 9, 11, 13, 15, 16, 17, 19, 21, 23, 25, 27, 28, 30,
        ],
        feedback: &[
            (0, 1, 2_187_978),
            (2, 3, 1_762_807),
            (4, 5, 1_763_524),
            (6, 7, 1_763_591),
            (7, 8, 1_856_916),
            (9, 10, 1_764_336),
            (11, 12, 1_764_267),
            (13, 14, 1_760_287),
            (15, 16, 1_761_313),
            (16, 17, 1_762_023),
            (17, 18, 1_764_251),
            (19, 20, 2_192_281),
            (21, 22, 1_762_223),
            (23, 24, 1_763_212),
            (25, 26, 1_763_652),
            (27, 28, 1_763_393),
            (28, 29, 1_762_627),
        ],
        ambiguous: &[],
        duplicates: &[],
    },
    SparseCase {
        name: "Pge0WS",
        frame_count: 31,
        delivered: &[
            0, 1, 2, 4, 5, 6, 7, 9, 11, 12, 13, 15, 16, 17, 18, 20, 21, 23, 25, 26, 28, 30,
        ],
        feedback: &[
            (0, 1, 1_764_565),
            (1, 2, 1_825_984),
            (2, 3, 1_763_511),
            (4, 5, 1_762_146),
            (5, 6, 1_762_587),
            (6, 7, 1_842_339),
            (7, 8, 1_763_871),
            (9, 10, 1_764_946),
            (11, 12, 1_763_081),
            (12, 13, 2_201_838),
            (13, 14, 1_848_874),
            (15, 16, 1_762_728),
            (16, 17, 1_761_664),
            (17, 18, 1_766_589),
            (18, 19, 1_760_877),
            (20, 21, 2_254_022),
            (21, 22, 1_764_081),
            (23, 24, 1_764_837),
            (25, 26, 1_765_005),
            (26, 27, 1_763_170),
            (28, 29, 1_764_804),
        ],
        ambiguous: &[],
        duplicates: &[],
    },
    SparseCase {
        name: "f1svtQ",
        frame_count: 20,
        delivered: &[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        ],
        feedback: &[
            (0, 1, 1_871_079),
            (1, 2, 2_188_220),
            (2, 3, 1_817_167),
            (3, 4, 1_762_667),
            (4, 5, 1_764_732),
            (5, 6, 1_761_938),
            (6, 7, 1_764_240),
            (7, 8, 2_320_758),
            (8, 9, 1_709_628),
            (9, 10, 1_762_594),
            (10, 11, 1_761_790),
            (11, 12, 1_763_900),
            (12, 13, 1_761_504),
            (13, 14, 1_761_684),
            (14, 15, 1_762_327),
            (15, 16, 1_764_219),
            (16, 17, 1_764_484),
            (17, 18, 1_763_876),
            (18, 19, 1_868_189),
        ],
        ambiguous: &[],
        duplicates: &[],
    },
];

const fn sparse_capture(expected: Expectation, frame: &SparseFrame) -> Capture {
    Capture {
        id: expected.id,
        received: Stamp {
            clock: expected.started.clock,
            ticks: frame.stamp,
        },
        validity: [Validity::Unknown; 2],
        clock: PairClock::Unknown,
    }
}

fn check_sparse_case(case: &SparseCase, frames: &[SparseFrame]) -> Result<(), String> {
    assert_eq!(frames.len(), case.frame_count, "{}", case.name);
    let mut delivered = Vec::new();
    let mut paired = 0;
    for (index, source) in frames.iter().enumerate() {
        let Some((tmr, timing)) = source.timing else {
            continue;
        };
        delivered.push(index);
        let (input, pair) = sparse_pair(tmr, timing)?;
        assert_eq!(
            input.report.rx_vector_candidate().map(NonZeroU8::get),
            Some(source.rx.rx_vector_sequence())
        );
        assert_eq!(
            input.report.address,
            source.frame.header().addresses.transmitter
        );
        let Some(dialog) = source.frame.dialog() else {
            assert_eq!(index + 1, frames.len());
            continue;
        };
        let mut expected = binding_fixture()?.expected;
        expected.dialog = dialog;
        expected.started.ticks = source.stamp;
        expected.id.measurement =
            NonZeroU64::new(u64::try_from(index).map_err(|_| "index")? + 1).ok_or("measurement")?;
        let owner = EngineOwner {
            epoch: EPOCH,
            report: expected.id.measurement,
        };
        let mut binding = FrameBinding::new(
            owner,
            expected,
            source.rx.channel,
            &source.rx,
            source.frame,
            input.report,
        )
        .map_err(|e| format!("{e:?}"))?;
        // A retransmission has its own RX identity. A receipt must not
        // be attributed to a different reception of the same dialog.
        if let Some(&(_, others)) = case.ambiguous.iter().find(|&&(i, _)| i == index) {
            assert!(source.frame.header().control.retry());
            for &other in others {
                let prior = &frames[other];
                assert_eq!(prior.frame.dialog(), Some(dialog));
                assert!(matches!(
                    FrameBinding::new(
                        owner,
                        expected,
                        source.rx.channel,
                        &prior.rx,
                        prior.frame,
                        input.report,
                    ),
                    Err(BindingError::Identity)
                ));
            }
            // The peer token alone cannot resolve which attempt produced
            // the turnaround. Keep the receipt unpaired.
            continue;
        }
        let &(_, next_index, residual) = case
            .feedback
            .iter()
            .find(|&&(i, _, _)| i == index)
            .ok_or("feedback index")?;
        let next = &frames[next_index];
        let capture = sparse_capture(expected, next);
        binding
            .accept_feedback(expected.id, capture, capture.received, &next.rx, next.frame)
            .map_err(|e| format!("{e:?}"))?;
        let feedback = next.frame.feedback().ok_or("feedback")?;
        let local = pair.reporting_ticks().map_err(|e| format!("{e:?}"))?;
        let local = i64::try_from(local.first - local.second).map_err(|_| "local")?;
        let remote =
            i64::try_from(feedback.toa.ticks() - feedback.tod.ticks()).map_err(|_| "remote")?;
        assert_eq!(remote - local, residual);
        for &(_, duplicate_index) in case.duplicates.iter().filter(|&&(i, _)| i == index) {
            let retry = &frames[duplicate_index];
            let duplicate = sparse_capture(expected, retry);
            assert_eq!(
                binding.accept_feedback(
                    expected.id,
                    duplicate,
                    duplicate.received,
                    &retry.rx,
                    retry.frame
                ),
                Err(FeedbackError::Correlation(CorrelationError::Duplicate))
            );
        }
        paired += 1;
    }
    assert_eq!(delivered, case.delivered, "{}", case.name);
    assert_eq!(paired, case.feedback.len(), "{}", case.name);
    Ok(())
}

#[test]
fn sparse_native_capture_preserves_report_identity_and_independent_feedback() -> Result<(), String>
{
    // All original fresh RX frames, including sparse and complete bursts,
    // missing receipts, retransmitted measurements, and terminal feedback.
    let mut data = &include_bytes!("ftm/native-sparse.bin")[..];
    for case in SPARSE_CASES {
        let frames = sparse_frames(&mut data)?;
        check_sparse_case(case, &frames).map_err(|error| format!("{}: {error}", case.name))?;
    }
    assert_eq!(data, []);
    Ok(())
}

// Exercise the physical route using the same independent sample producer
// as the arithmetic tests, but through the actual BAR remap abstraction.
mod physical_route {
    use super::*;
    use std::{cell::RefCell, rc::Rc};
    use wireless_mt7925::{
        board_policy::{Digests, Identity},
        ftm::{
            admission::Candidate,
            engine::RetiredReport,
            route::{Error, Owner, Profile, Snapshot, Transaction, WorkError},
        },
        mmio::{Io, Registers},
    };

    const ROUTE: u32 = 0x0002_1e1c;
    const READY: u32 = 0x0002_1460;
    const L1: u32 = 0x0015_5024;
    const L2: u32 = 0x120;
    const WINDOW: u32 = 0x0013_0000;
    const STATE: u32 = 0x0226_7e48;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Aperture {
        Page,
        Word,
    }

    struct Bus {
        device: Device,
        l1: u32,
        l2: u32,
        route: u32,
        ready: u32,
        acks: usize,
        route_writes: usize,
        ignore_ack: bool,
        fail_route: bool,
        fail_restore: bool,
        remap_writes: [usize; 2],
        physical_accesses: usize,
        aperture: Aperture,
        page_accesses: usize,
    }

    #[derive(Clone)]
    struct Access(Rc<RefCell<Bus>>);

    impl Io for Access {
        type Error = BusFault;

        fn read32(&mut self, offset: u32) -> Result<u32, BusFault> {
            let mut bus = self.0.borrow_mut();
            match offset {
                L1 => Ok(bus.l1),
                L2 => Ok(bus.l2),
                ROUTE => Ok(bus.route),
                READY => Ok(bus.ready),
                address if (0x21400..0x21c00).contains(&address) => {
                    bus.device.read(0x820e_5000 + address - 0x21400)
                }
                address if (WINDOW..WINDOW + 0x1_0000).contains(&address) => {
                    bus.physical_accesses += 1;
                    let displacement = address - WINDOW;
                    if displacement != 0 {
                        assert_eq!(bus.l2, 0x830a_0000);
                        bus.page_accesses += 1;
                    }
                    // Model a word-only aperture that ignores offsets,
                    // separately from the physically observed page mapping.
                    let target = bus.l2
                        + if bus.aperture == Aperture::Page {
                            displacement
                        } else {
                            0
                        };
                    bus.device.read(target)
                }
                _ => Err(BusFault::Failed),
            }
        }

        fn write32(&mut self, offset: u32, value: u32) -> Result<(), BusFault> {
            let mut bus = self.0.borrow_mut();
            match offset {
                L1 => {
                    bus.remap_writes[0] += 1;
                    bus.l1 = value;
                    if bus.fail_restore && value == 0x1234 {
                        return Err(BusFault::Failed);
                    }
                }
                L2 => {
                    bus.remap_writes[1] += 1;
                    bus.l2 = value;
                }
                ROUTE => {
                    bus.route_writes += 1;
                    bus.route = value;
                    if bus.fail_route {
                        return Err(BusFault::Failed);
                    }
                }
                READY => {
                    bus.device.idle();
                    if value & (1 << 28) == 0 {
                        // Arm/restore is not an acknowledgement; the W1C
                        // bit must remain clear and no report may be held.
                        assert_eq!(bus.ready & (1 << 28), 0);
                        bus.ready = value;
                    } else {
                        assert_eq!(bus.ready & 0xf000_0000, 0xf000_0000);
                        assert_eq!(value, bus.ready | (1 << 28));
                        bus.acks += 1;
                        if !bus.ignore_ack {
                            bus.ready &= !(1 << 28);
                        }
                    }
                }
                address if (0x21400..0x21c00).contains(&address) => {
                    bus.device.write(0x820e_5000 + address - 0x21400, value)?;
                }
                address if (WINDOW..WINDOW + 0x1_0000).contains(&address) => {
                    bus.physical_accesses += 1;
                    let displacement = address - WINDOW;
                    if displacement != 0 {
                        assert_eq!(bus.l2, 0x830a_0000);
                        assert_eq!(bus.aperture, Aperture::Page, "unqualified offset write");
                        bus.page_accesses += 1;
                    }
                    let target = bus.l2 + displacement;
                    bus.device.write(target, value)?;
                }
                _ => return Err(BusFault::Failed),
            }
            Ok(())
        }
    }

    fn check<T, E: std::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
        r.map_err(|e| format!("{e:?}"))
    }

    fn report() -> Result<TimingReport<'static>, String> {
        let data = &include_bytes!("ftm/native-burst.bin")[3..];
        let (len, data) = data.split_first_chunk::<2>().ok_or("length")?;
        let data = data
            .get(usize::from(u16::from_le_bytes(*len))..)
            .ok_or("frame")?;
        let (raw, _) = data.split_first_chunk::<48>().ok_or("TMR")?;
        check(TimingReport::parse(Span::linear(raw)))
    }

    struct Fixture {
        owner: Owner,
        registers: Registers<Access>,
        bus: Rc<RefCell<Bus>>,
    }

    impl Fixture {
        fn new() -> Result<Self, String> {
            let input = captured_report_input()?;
            let banks = Banks::new(0, 0).ok_or("banks")?;
            let mut device = Device::new();
            for (addr, word) in banks
                .timing_ports()
                .into_iter()
                .zip(input.phy.words.into_iter().chain([input.phy.width_config]))
            {
                device.registers.insert(addr, word);
            }
            for (addr, word) in banks.front_end_ports().into_iter().zip(input.ancillary) {
                device.registers.insert(addr, word);
            }
            device.registers.insert(STATE, 6);
            device
                .registers
                .insert(0x0225_dae4, u32::from_ne_bytes(input.bias.to_ne_bytes()));
            let bus = Rc::new(RefCell::new(Bus {
                device,
                l1: 0x1234,
                l2: 0x8765_4320,
                route: 0xd803,
                ready: 0xe000_0012,
                acks: 0,
                route_writes: 0,
                ignore_ack: false,
                fail_route: false,
                fail_restore: false,
                remap_writes: [0; 2],
                physical_accesses: 0,
                aperture: Aperture::Page,
                page_accesses: 0,
            }));
            Ok(Self {
                owner: Owner::new(
                    Profile::qualify(EPOCH, Identity::WYSE, Digests::WYSE).ok_or("profile")?,
                ),
                registers: Registers::new(Access(bus.clone()), 0x0020_0000),
                bus,
            })
        }

        fn idle_for_preload(&self, ready: u32) {
            let mut bus = self.bus.borrow_mut();
            bus.ready = ready;
            bus.device.registers.insert(STATE, 1);
            bus.device.registers.insert(STATE + 4, 255);
        }

        fn host_baseline(&self, cold: bool) -> Result<(), String> {
            let capture = host_control(cold, false)?;
            let mut bus = self.bus.borrow_mut();
            bus.route = capture[0];
            bus.ready = capture[1];
            bus.device.registers.insert(STATE, capture[4]);
            bus.device.registers.insert(STATE + 4, capture[5]);
            for (address, index) in HOST_CONTROLS {
                bus.device.registers.insert(address, capture[index]);
            }
            Ok(())
        }

        fn begin_host(&mut self) -> Result<(), String> {
            check(
                self.owner
                    .begin_host(&mut self.registers, EPOCH, NonZeroU64::MIN, || 100),
            )
        }

        fn matches_host_control(&self, cold: bool, armed: bool) -> Result<(), String> {
            let capture = host_control(cold, armed)?;
            let bus = self.bus.borrow();
            assert_eq!(bus.route, capture[0]);
            assert_eq!(bus.ready, capture[1]);
            assert_eq!((bus.l1, bus.l2), (0x1234, 0x8765_4320));
            for (address, index) in HOST_CONTROLS {
                let mask = if index == 10 { !0x0101_0000 } else { u32::MAX };
                assert_eq!(
                    bus.device.register(address) & mask,
                    capture[index] & mask,
                    "{address:x}"
                );
            }
            Ok(())
        }

        fn reserve(&mut self, width: u8, primary: u8) -> Result<(), String> {
            check(self.owner.reserve_preload(
                &mut self.registers,
                EPOCH,
                NonZeroU64::MIN,
                width,
                primary,
                NonZeroU32::new(30_000).ok_or("polls")?,
            ))
        }

        fn preload(&mut self, units: u32) -> Result<bool, String> {
            check(self.owner.preload(
                &mut self.registers,
                NonZeroU64::MIN,
                NonZeroU32::new(units).ok_or("units")?,
                |_| {},
            ))
        }

        fn finish_preload(&mut self) -> Result<(), String> {
            for _ in 0..1000 {
                if self.preload(32)? {
                    return Ok(());
                }
                let bus = self.bus.borrow();
                assert_eq!((bus.l1, bus.l2), (0x1234, 0x8765_4320));
                assert_eq!((bus.route, bus.acks, bus.route_writes), (0xd803, 0, 0));
            }
            Err("preload did not finish".into())
        }

        fn negotiated(&self) {
            let mut bus = self.bus.borrow_mut();
            bus.ready = 0xe000_0012;
            bus.device.registers.insert(STATE, 6);
            bus.device.registers.insert(STATE + 4, 0);
        }

        fn begin(&mut self) -> Result<(), String> {
            check(
                self.owner
                    .begin(&mut self.registers, EPOCH, NonZeroU64::MIN, || 100),
            )
        }

        fn observe(&mut self, now: u64) -> Result<Option<Snapshot>, String> {
            check(self.owner.observe(
                &mut self.registers,
                NonZeroU64::MIN,
                now,
                NonZeroU64::new(100).ok_or("budget")?,
            ))
        }

        fn hold(&mut self, now: u64) -> Result<Snapshot, String> {
            self.bus.borrow_mut().ready |= 1 << 28;
            self.observe(now)?
                .ok_or_else(|| "held report not observed".into())
        }

        fn candidate(at: u64) -> Result<Candidate, String> {
            let input = report()?.input();
            Ok(Candidate {
                vector: input.rx_vector_candidate().ok_or("vector")?.get(),
                selector: input.selector,
                frame_ns: at,
                report_ns: at,
                frames: 1,
                reports: 1,
            })
        }

        fn admit(
            &mut self,
            now: u64,
            snapshot: Snapshot,
            candidates: impl IntoIterator<Item = Candidate>,
        ) -> Result<Transaction, String> {
            check(self.owner.admit(
                NonZeroU64::MIN,
                now,
                snapshot,
                report()?,
                candidates,
                20_000,
            ))
        }

        fn service(&mut self, tx: &mut Transaction) -> Result<Option<RetiredReport>, String> {
            check(self.owner.service(
                &mut self.registers,
                NonZeroU64::MIN,
                tx,
                NonZeroU32::new(32).ok_or("batch")?,
                |_| {},
                || 120,
            ))
        }
    }

    const HOST_CONTROLS: [(u32, usize); 7] = [
        (0x830a_4448, 6),
        (0x8308_f114, 7),
        (0x8300_7254, 8),
        (0x8308_0018, 9),
        (0x820e_506c, 10),
        (0x820e_5600, 11),
        (0x820e_53e4, 12),
    ];

    fn host_control(cold: bool, armed: bool) -> Result<[u32; 37], String> {
        // Original sSQ7nZ / Cmwqd7 idle-control snapshots, not generated
        // from the implementation's write table.
        let index = usize::from(!cold) * 2 + usize::from(armed);
        let bytes = include_bytes!("ftm/host-arm.bin")
            .get(index * 168 + 16..index * 168 + 164)
            .ok_or("host snapshot")?;
        let mut words = [0; 37];
        for (word, raw) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*raw);
        }
        Ok(words)
    }

    #[test]
    fn host_arming_matches_independent_cold_and_warm_controls() -> Result<(), String> {
        for cold in [true, false] {
            let mut f = Fixture::new()?;
            f.host_baseline(cold)?;
            f.begin_host()?;
            f.matches_host_control(cold, true)?;
            assert!(f.observe(105)?.is_none());
            assert!(f.owner.active());
            assert_eq!(f.bus.borrow().acks, 0);
            check(f.owner.restore(&mut f.registers, NonZeroU64::MIN))?;
            f.matches_host_control(cold, false)?;
            assert!(!f.owner.active());
            assert_eq!(f.bus.borrow().acks, 0);
        }
        Ok(())
    }

    #[test]
    fn host_arming_rejects_foreign_or_unavailable_baseline_before_publication() -> Result<(), String>
    {
        for (address, value) in [
            (0x0226_4f88, 1),
            (STATE, 6),
            (STATE + 4, 0),
            (0x8300_7254, 0),
            (0x830a_5e88, 0),
            (0x0223_00a0, 0x100),
        ] {
            let mut f = Fixture::new()?;
            f.host_baseline(true)?;
            f.bus.borrow_mut().device.registers.insert(address, value);
            assert!(f.begin_host().is_err());
            assert!(!f.owner.active());
            let bus = f.bus.borrow();
            assert_eq!(
                (bus.route, bus.route_writes, bus.acks, bus.device.writes),
                (0xd803, 0, 0, 0)
            );
        }
        Ok(())
    }

    #[test]
    fn host_latch_uses_software_history_and_retains_physical_ownership() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.host_baseline(true)?;
        f.begin_host()?;
        // Host mode must not consume any stale firmware scratch from a
        // preceding exchange. These values change while the latch is held.
        {
            let mut bus = f.bus.borrow_mut();
            bus.device.registers.insert(0x0225_dab8, 0x0012_3400);
            bus.device.registers.insert(0x0225_dae4, 0xfeed_beef);
            bus.device.registers.insert(0x0225_db14, 0x7ffff);
        }
        let snapshot = f.hold(110)?;
        f.bus
            .borrow_mut()
            .device
            .registers
            .insert(0x0225_dab8, 0x0056_7800);
        assert_eq!(f.observe(111)?, Some(snapshot));
        let mut transaction = f.admit(111, snapshot, [Fixture::candidate(105)?])?;
        assert_eq!(f.bus.borrow().acks, 0);
        assert!(f.owner.restore(&mut f.registers, NonZeroU64::MIN).is_err());
        let mut retired = None;
        for _ in 0..1000 {
            if let Some(result) = f.service(&mut transaction)? {
                retired = Some(result);
                break;
            }
        }
        let result = retired.ok_or("no physically retired report")?;
        let (measurement, _) = result.into_parts();
        assert_eq!(measurement.input.bias, 0);
        assert_eq!(f.bus.borrow().acks, 1);
        assert!(f.owner.active());
        check(f.owner.restore(&mut f.registers, NonZeroU64::MIN))?;
        f.matches_host_control(true, false)?;
        Ok(())
    }

    #[test]
    fn unpaired_host_latch_and_lost_producer_never_acknowledge() -> Result<(), String> {
        for revoke in [false, true] {
            let mut f = Fixture::new()?;
            f.host_baseline(false)?;
            f.begin_host()?;
            let snapshot = f.hold(110)?;
            if revoke {
                let mut tx = f.admit(110, snapshot, [Fixture::candidate(105)?])?;
                f.bus.borrow_mut().device.registers.insert(0x0226_4f88, 1);
                assert!(f.service(&mut tx).is_err());
            } else {
                assert!(
                    f.owner
                        .discard(&mut f.registers, NonZeroU64::MIN, snapshot)
                        .is_err()
                );
            }
            assert!(f.owner.active() && f.owner.faulted());
            assert_eq!(f.bus.borrow().acks, 0);
        }
        Ok(())
    }

    #[test]
    fn ambiguous_host_arming_and_reverse_writes_retain_journal() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.host_baseline(true)?;
        f.bus.borrow_mut().device.ignore_write = Some(2);
        assert!(f.begin_host().is_err());
        assert!(f.owner.active() && f.owner.faulted());
        assert_eq!(f.bus.borrow().route, 0xd001);
        assert_eq!(f.bus.borrow().acks, 0);

        let mut f = Fixture::new()?;
        f.host_baseline(true)?;
        f.begin_host()?;
        let writes = f.bus.borrow().device.writes;
        f.bus.borrow_mut().device.ignore_write = Some(writes + 1);
        assert!(f.owner.restore(&mut f.registers, NonZeroU64::MIN).is_err());
        assert!(f.owner.active() && f.owner.faulted());
        assert_eq!(f.bus.borrow().route, 0xd001);
        assert_eq!(f.bus.borrow().acks, 0);
        Ok(())
    }

    #[test]
    fn original_idle_program_is_retained_until_exact_negotiated_route() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.idle_for_preload(0x2000_0000);
        f.reserve(0, 0)?;
        assert!(f.owner.active());
        assert_eq!(f.bus.borrow().device.writes, 0);
        assert!(f.begin().is_err(), "incomplete reservation activated");
        f.finish_preload()?;
        {
            let bus = f.bus.borrow();
            let expected: Vec<_> = include_bytes!("ftm/engine-coefficients.bin")
                .chunks_exact(4)
                .take(1344)
                .map(|w| {
                    (u32::from(u16::from_le_bytes([w[0], w[1]])) << 17)
                        | (u32::from(u16::from_le_bytes([w[2], w[3]])) << 5)
                        | 0x14
                })
                .collect();
            let mut marked = expected.clone();
            marked.push(expected[1120]);
            let actual: Vec<_> = bus
                .device
                .write_log
                .iter()
                .filter(|(addr, word)| *addr == SELECTOR && word & 0x1e == 0x14)
                .map(|(_, word)| word & !1)
                .collect();
            assert_eq!(actual, marked);
            assert_eq!(bus.device.uploads, 1345);
            assert_eq!(bus.device.writes, 4035);
            assert_eq!(bus.device.register(SELECTOR), 0x3e20_1c04);
            assert!(
                bus.device
                    .write_log
                    .iter()
                    .all(|(addr, _)| *addr == SELECTOR)
            );
            assert_eq!((bus.route, bus.acks, bus.route_writes), (0xd803, 0, 0));
        }
        f.negotiated();
        assert!(
            f.owner
                .begin(
                    &mut f.registers,
                    EPOCH,
                    NonZeroU64::new(2).ok_or("serial")?,
                    || 100
                )
                .is_err()
        );
        f.begin()?;
        let snapshot = f.hold(110)?;
        let mut transaction = f.admit(110, snapshot, [Fixture::candidate(105)?])?;
        for _ in 0..1000 {
            if f.service(&mut transaction)?.is_some() {
                break;
            }
        }
        {
            let bus = f.bus.borrow();
            assert_eq!(bus.acks, 1);
            assert_eq!(
                bus.device.uploads, 1345,
                "reloaded preinitialized coefficients"
            );
            assert_eq!((bus.l1, bus.l2), (0x1234, 0x8765_4320));
        }
        check(f.owner.restore(&mut f.registers, NonZeroU64::MIN))?;
        assert!(!f.owner.active());
        assert!(f.begin().is_err(), "retired reservation serial reused");
        Ok(())
    }

    #[test]
    fn cancellation_finishes_only_the_inflight_coefficient() -> Result<(), String> {
        for units in 0..=7 {
            let mut f = Fixture::new()?;
            f.idle_for_preload(0x4000_0000);
            f.reserve(0, 0)?;
            if units != 0 {
                assert!(!f.preload(units)?);
            }
            let selected = f
                .bus
                .borrow()
                .device
                .write_log
                .iter()
                .filter(|(addr, word)| *addr == SELECTOR && word & 0x1e == 0x14)
                .count();
            for _ in 0..20 {
                if check(f.owner.cancel_preload(
                    &mut f.registers,
                    NonZeroU64::MIN,
                    NonZeroU32::MIN,
                    |_| {},
                ))? {
                    break;
                }
                assert!(f.owner.active());
                assert!(f.preload(1).is_err(), "cancelled program resumed");
            }
            let bus = f.bus.borrow();
            assert!(!f.owner.active());
            assert!(!f.owner.faulted());
            assert_eq!(bus.device.uploads, selected);
            assert_eq!(bus.device.coefficient, CoefficientPort::Idle);
            assert_eq!(bus.device.writes, 3 * selected);
            assert_eq!((bus.route, bus.route_writes, bus.acks), (0xd803, 0, 0));
            assert_eq!((bus.l1, bus.l2), (0x1234, 0x8765_4320));
            drop(bus);
            assert!(f.reserve(0, 0).is_err(), "cancelled serial reused");
        }
        Ok(())
    }

    #[test]
    fn idle_authority_changes_retain_faulted_reservation_without_more_writes() -> Result<(), String>
    {
        for change in 0..5 {
            let mut f = Fixture::new()?;
            f.idle_for_preload(0x2000_0000);
            f.reserve(0, 0)?;
            assert!(!f.preload(1)?);
            let writes = f.bus.borrow().device.writes;
            {
                let mut bus = f.bus.borrow_mut();
                match change {
                    0 => bus.ready = 0x4000_0000,
                    1 => {
                        bus.device.registers.insert(STATE + 4, 0);
                    }
                    2 => {
                        bus.device.registers.insert(SELECTOR, 0x37e4);
                    }
                    3 => {
                        bus.device.registers.insert(0x830a_3050, 0xcc);
                    }
                    _ => {
                        bus.device.registers.insert(STATUS, 0);
                    }
                }
            }
            assert!(f.preload(1).is_err());
            assert!(f.owner.faulted() && f.owner.active());
            assert!(
                f.owner
                    .cancel_preload(&mut f.registers, NonZeroU64::MIN, NonZeroU32::MIN, |_| {})
                    .is_err()
            );
            let bus = f.bus.borrow();
            assert_eq!(bus.device.writes, writes);
            assert_eq!((bus.route, bus.acks, bus.route_writes), (0xd803, 0, 0));
            assert_eq!((bus.l1, bus.l2), (0x1234, 0x8765_4320));
        }
        Ok(())
    }

    #[test]
    fn alternate_producer_activity_blocks_preload_and_preserves_owned_commands()
    -> Result<(), String> {
        // Each recovered callback, band mode, filter mask and count is
        // independently sufficient to reject the otherwise idle PHY.
        for (address, value) in [
            (0x0226_4f88, 0xe009_e6d0),
            (0x0226_4f8c, 1),
            (0x0223_9d60, 1),
            (0x0223_9d6c, 1 << 16),
            (0x0225_d93c, 1),
            (0x0225_d95c, 1 << 16),
        ] {
            let mut f = Fixture::new()?;
            f.idle_for_preload(0x4000_0000);
            f.bus.borrow_mut().device.registers.insert(address, value);
            assert!(f.reserve(0, 0).is_err());
            assert!(!f.owner.active());
            assert_eq!(f.bus.borrow().device.writes, 0);
            f.bus.borrow_mut().device.registers.insert(address, 0);
            f.reserve(0, 0)?;
            assert!(!f.preload(1)?);
            let writes = f.bus.borrow().device.writes;
            f.bus.borrow_mut().device.registers.insert(address, value);
            assert!(f.preload(32).is_err());
            assert!(f.owner.active() && f.owner.faulted());
            let bus = f.bus.borrow();
            assert_eq!(bus.device.writes, writes);
            assert_eq!((bus.route, bus.route_writes, bus.acks), (0xd803, 0, 0));
        }
        Ok(())
    }

    #[test]
    fn alternate_producer_activation_after_preload_prevents_route_and_ack() -> Result<(), String> {
        for after_route in [false, true] {
            let mut f = Fixture::new()?;
            f.idle_for_preload(0x4000_0000);
            f.reserve(0, 0)?;
            f.finish_preload()?;
            f.negotiated();
            if after_route {
                f.begin()?;
                let snapshot = f.hold(110)?;
                let mut tx = f.admit(110, snapshot, [Fixture::candidate(105)?])?;
                f.bus
                    .borrow_mut()
                    .device
                    .registers
                    .insert(0x0226_4f88, 0xe009_e6d0);
                assert!(f.service(&mut tx).is_err());
            } else {
                f.bus
                    .borrow_mut()
                    .device
                    .registers
                    .insert(0x0226_4f88, 0xe009_e6d0);
                assert!(f.begin().is_err());
                assert_eq!(f.bus.borrow().route_writes, 0);
            }
            assert!(f.owner.active() && f.owner.faulted());
            let bus = f.bus.borrow();
            assert_eq!(bus.acks, 0);
            assert_eq!(bus.device.uploads, 1345);
        }
        Ok(())
    }

    #[test]
    fn marker_loss_at_negotiation_or_first_estimator_access_faults_original_owner()
    -> Result<(), String> {
        for when in 0..3 {
            let mut f = Fixture::new()?;
            f.idle_for_preload(0x4000_0000);
            f.reserve(0, 0)?;
            f.finish_preload()?;
            f.negotiated();
            if when == 0 {
                f.bus.borrow_mut().device.registers.insert(SELECTOR, 0x37e4);
                assert!(f.begin().is_err());
                assert_eq!(f.bus.borrow().route_writes, 0);
            } else {
                f.begin()?;
                let snapshot = f.hold(110)?;
                let mut transaction = f.admit(110, snapshot, [Fixture::candidate(105)?])?;
                if when == 2 {
                    // Finish initial preparation before mutating the marker.
                    assert!(
                        check(f.owner.service(
                            &mut f.registers,
                            NonZeroU64::MIN,
                            &mut transaction,
                            NonZeroU32::MIN,
                            |_| {},
                            || 120
                        ))?
                        .is_none()
                    );
                }
                f.bus.borrow_mut().device.registers.insert(SELECTOR, 0x37e4);
                let mut failed = false;
                for _ in 0..20 {
                    match f.service(&mut transaction) {
                        Err(_) => {
                            failed = true;
                            break;
                        }
                        Ok(None) => {}
                        Ok(Some(_)) => return Err("marker loss published a report".into()),
                    }
                }
                assert!(failed);
            }
            assert!(f.owner.faulted() && f.owner.active());
            let bus = f.bus.borrow();
            assert_eq!(bus.acks, 0);
            assert_eq!(bus.device.uploads, 1345);
            assert_eq!((bus.l1, bus.l2), (0x1234, 0x8765_4320));
        }
        Ok(())
    }

    #[test]
    fn preloaded_inverted_image_is_replaced_for_normal_report() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.idle_for_preload(0x4000_0000);
        f.reserve(1, 1)?;
        f.finish_preload()?;
        assert_eq!(f.bus.borrow().device.register(SELECTOR), 0x01e0_1c04);
        f.negotiated();
        f.begin()?;
        let snapshot = f.hold(110)?;
        let mut tx = f.admit(110, snapshot, [Fixture::candidate(105)?])?;
        for _ in 0..1000 {
            if f.service(&mut tx)?.is_some() {
                break;
            }
        }
        let bus = f.bus.borrow();
        assert_eq!(bus.acks, 1);
        assert_eq!(bus.device.uploads, 2689);
        let expected = include_bytes!("ftm/engine-coefficients.bin")
            .chunks_exact(4)
            .take(1344)
            .map(|w| {
                (u32::from(u16::from_le_bytes([w[0], w[1]])) << 17)
                    | (u32::from(u16::from_le_bytes([w[2], w[3]])) << 5)
                    | 0x14
            });
        let actual = bus
            .device
            .write_log
            .iter()
            .filter(|(addr, word)| *addr == SELECTOR && word & 0x1e == 0x14)
            .skip(1345)
            .map(|(_, word)| word & !1);
        assert!(actual.eq(expected));
        Ok(())
    }

    #[test]
    fn uncertain_idle_write_or_poll_keeps_reservation_for_recovery() -> Result<(), String> {
        for failure in 0..4 {
            let mut f = Fixture::new()?;
            f.idle_for_preload(0x2000_0000);
            let polls = if failure == 3 { 1 } else { 30_000 };
            check(f.owner.reserve_preload(
                &mut f.registers,
                EPOCH,
                NonZeroU64::MIN,
                0,
                0,
                NonZeroU32::new(polls).ok_or("polls")?,
            ))?;
            {
                let mut bus = f.bus.borrow_mut();
                match failure {
                    0 => bus.device.fail_write = Some(2),
                    1 => bus.device.ignore_write = Some(1),
                    2 => bus.fail_restore = true,
                    _ => bus.device.stuck = true,
                }
            }
            assert!(f.preload(32).is_err());
            assert!(f.owner.active() && f.owner.faulted());
            let writes = f.bus.borrow().device.writes;
            assert!(f.preload(32).is_err());
            assert!(
                f.owner
                    .cancel_preload(&mut f.registers, NonZeroU64::MIN, NonZeroU32::MIN, |_| {})
                    .is_err()
            );
            let bus = f.bus.borrow();
            assert_eq!(bus.device.writes, writes);
            assert_eq!((bus.route, bus.route_writes, bus.acks), (0xd803, 0, 0));
            if failure == 2 {
                assert!(f.registers.is_faulted());
            } else {
                assert_eq!((bus.l1, bus.l2), (0x1234, 0x8765_4320));
            }
        }
        Ok(())
    }

    type CaptureTable =
        wireless_mt7925::ftm::ingress::Table<Box<[wireless_mt7925::ftm::ingress::Slot]>>;

    fn capture_table() -> Result<(CaptureTable, Expectation), String> {
        use wireless_mt7925::ftm::ingress::{self, Slot, Table};
        let fixture = binding_fixture()?;
        let expected = fixture.expected;
        let scope = ingress::Session {
            epoch: EPOCH,
            scope: expected.id.scope,
            channel_generation: expected.id.channel_generation,
            serial: expected.id.session,
            channel: fixture.rx.channel,
            local: expected.local,
            peer: expected.peer,
            bssid: expected.bssid,
            clock: expected.started.clock,
        };
        let slots = vec![Slot::default(); ingress::SLOTS].into_boxed_slice();
        Ok((Table::new(scope, slots).ok_or("capture table")?, expected))
    }

    fn captured_pair(
        index: usize,
    ) -> Result<(mac_rx::Metadata, Frame<'static>, TimingReport<'static>), String> {
        let data = include_bytes!("ftm/native-burst.bin");
        if index >= usize::from(data[1]) {
            return Err("capture index".into());
        }
        let mut rest = &data[3..];
        for i in 0..=index {
            let (len, tail) = rest.split_first_chunk::<2>().ok_or("length")?;
            let (raw, tail) = tail
                .split_at_checked(usize::from(u16::from_le_bytes(*len)))
                .ok_or("RXD")?;
            let (tmr, tail) = tail.split_first_chunk::<48>().ok_or("TMR")?;
            let (_, tail) = tail.split_first_chunk::<67>().ok_or("PHY")?;
            if i == index {
                let rx = check(mac_rx::parse(raw.chunks(7)))?;
                let frame = check(Frame::parse(raw.get(rx.offset..).ok_or("frame")?))?;
                let report = check(TimingReport::parse(Span::linear(tmr)))?;
                return Ok((rx, frame, report));
            }
            rest = tail;
        }
        Err("capture absent".into())
    }

    // Exact original BPF collector bytes from fresh-boot JiNgDz:
    // first dialog 11, one raw TMR, dialogs 12..17 and terminal 0.
    fn host_record(index: usize) -> Result<&'static [u8], String> {
        let mut bytes = &include_bytes!("ftm/host-cold-rxd.bin")[..];
        for i in 0..=index {
            let (len, rest) = bytes.split_first_chunk::<4>().ok_or("record length")?;
            let (record, rest) = rest
                .split_at_checked(usize::try_from(u32::from_le_bytes(*len)).map_err(|_| "extent")?)
                .ok_or("record extent")?;
            let (_, payload) = record.split_first_chunk::<8>().ok_or("timestamp")?;
            if i == index {
                return Ok(payload);
            }
            bytes = rest;
        }
        Err("missing host record".into())
    }

    fn host_frame(index: usize) -> Result<(mac_rx::Metadata, Frame<'static>), String> {
        let raw = host_record(index)?;
        let rx = check(mac_rx::parse(raw.chunks(7)))?;
        let frame = check(Frame::parse(raw.get(rx.offset..).ok_or("payload")?))?;
        Ok((rx, frame))
    }

    struct FeedbackFixture {
        physical: Fixture,
        table: CaptureTable,
        transaction: Transaction,
        receipt: wireless_mt7925::ftm::ingress::Receipt,
        expected: Expectation,
    }

    impl FeedbackFixture {
        fn new() -> Result<Self, String> {
            use wireless_mt7925::ftm::ingress::Signal;
            let mut physical = Fixture::new()?;
            physical.host_baseline(true)?;
            physical.begin_host()?;
            let (mut table, expected) = capture_table()?;
            assert!(table.rearm(100));
            let (rx, frame) = host_frame(0)?;
            let report = check(TimingReport::parse(Span::linear(host_record(1)?)))?;
            assert_eq!(rx.rx_vector_sequence(), 84);
            assert_eq!(report.input().selector, 83);
            let stamp = |ticks| Stamp {
                clock: expected.started.clock,
                ticks,
            };
            assert_eq!(
                table.frame(EPOCH, expected.id, stamp(105), &rx, frame),
                Signal::Recorded
            );
            assert_eq!(
                table.report(EPOCH, expected.id.session, stamp(106), report),
                Signal::Wake
            );
            let snapshot = physical.hold(110)?;
            let (transaction, receipt) = check(physical.owner.admit_capture(
                expected.id.session,
                111,
                snapshot,
                &table,
                20_000,
            ))?;
            assert_eq!(receipt.frame().dialog().map(NonZeroU8::get), Some(11));
            Ok(Self {
                physical,
                table,
                transaction,
                receipt,
                expected,
            })
        }

        const fn stamp(&self, ticks: u64) -> Stamp {
            Stamp {
                clock: self.expected.started.clock,
                ticks,
            }
        }

        const fn id(&self, measurement: NonZeroU64) -> ExchangeId {
            ExchangeId {
                measurement,
                ..self.expected.id
            }
        }

        fn following(&mut self, ticks: u64) -> Result<(), String> {
            let (rx, frame) = host_frame(2)?;
            let id = self.id(NonZeroU64::MIN.saturating_add(1));
            let stamp = self.stamp(ticks);
            assert_eq!(
                self.table.frame(EPOCH, id, stamp, &rx, frame),
                wireless_mt7925::ftm::ingress::Signal::Wake
            );
            Ok(())
        }

        fn retire(&mut self) -> Result<RetiredReport, String> {
            for _ in 0..1000 {
                if let Some(retired) = self.physical.service(&mut self.transaction)? {
                    assert_eq!(self.physical.bus.borrow().acks, 1);
                    let cutoff =
                        check(self.physical.owner.ingress_cutoff(self.expected.id.session))?;
                    assert_eq!(cutoff, 120);
                    assert!(self.table.rearm(cutoff));
                    return Ok(retired);
                }
            }
            Err("not retired".into())
        }

        fn take(
            &mut self,
            ticks: u64,
        ) -> Result<
            Option<wireless_mt7925::ftm::ingress::CapturedFeedback>,
            wireless_mt7925::ftm::ingress::FeedbackError,
        > {
            let now = self.stamp(ticks);
            self.table
                .take_feedback(&self.receipt, now, self.expected.timeout_ns)
        }
    }

    #[test]
    fn host_feedback_survives_ack_and_independent_vector_slot_reuse() -> Result<(), String> {
        use wireless_mt7925::ftm::ingress::FeedbackError;
        let mut f = FeedbackFixture::new()?;
        assert_eq!(f.take(112), Ok(None));
        f.following(115)?;
        assert_eq!(f.physical.bus.borrow().acks, 0);
        let retired = f.retire()?;
        // RX vectors and dialogs are distinct namespaces. Reusing the
        // same slot number for an unrelated vector after ACK cannot erase
        // dialog 11's original frame or its already received follow-up.
        let (mut rx, frame) = host_frame(3)?;
        rx.raw[3] = (rx.raw[3] & !0xff) | 0x0b;
        let id = f.id(NonZeroU64::MIN.saturating_add(2));
        let stamp = f.stamp(121);
        let _ = f.table.frame(EPOCH, id, stamp, &rx, frame);
        let feedback = check(f.take(122))?.ok_or("feedback missing after ACK")?;
        assert_eq!(feedback.claim().token.get(), 11);
        assert_eq!(feedback.claim().tod.ticks(), 0);
        assert_eq!(feedback.claim().toa.ticks(), 139_758_328);
        assert_eq!(feedback.source().id.measurement.get(), 2);
        assert_eq!(feedback.source().stamp.ticks, 115);
        assert_eq!(feedback.source().dialog().map(NonZeroU8::get), Some(12));
        assert_eq!(f.take(123), Err(FeedbackError::Consumed));
        assert_eq!(feedback.original(), f.receipt.frame());
        let joined = check(
            f.receipt
                .attribute_feedback(retired, feedback, f.expected.id),
        )?;
        let (measurement, _, peer) = joined.into_parts();
        assert_eq!(measurement.input.report.selector, 83);
        assert_eq!(peer.claim().toa.ticks(), 139_758_328);
        Ok(())
    }

    #[test]
    fn host_feedback_arriving_after_ack_is_not_a_new_physical_report() -> Result<(), String> {
        use wireless_mt7925::ftm::ingress::{FeedbackError, Signal};
        let mut f = FeedbackFixture::new()?;
        let _retired = f.retire()?;
        assert_eq!(f.take(121), Ok(None));
        let (mut rx, frame) = host_frame(2)?;
        let id = f.id(NonZeroU64::MIN.saturating_add(1));
        let stamp = f.stamp(122);
        rx.raw[3] |= 1 << 24;
        assert_eq!(f.table.frame(EPOCH, id, stamp, &rx, frame), Signal::Ignored);
        assert_eq!(f.take(122), Ok(None));
        f.following(123)?;
        let future = f.stamp(122);
        assert_eq!(
            f.table
                .take_feedback(&f.receipt, future, f.expected.timeout_ns),
            Err(FeedbackError::Time)
        );
        let late = f.stamp(105 + f.expected.timeout_ns.get());
        assert_eq!(
            f.table
                .take_feedback(&f.receipt, late, f.expected.timeout_ns),
            Err(FeedbackError::Expired)
        );
        let evidence = check(f.take(124))?.ok_or("late feedback")?;
        assert_eq!(evidence.claim().token.get(), 11);
        assert_eq!(f.physical.bus.borrow().acks, 1);
        assert!(!f.table.retained(evidence.source().vector));
        Ok(())
    }

    #[test]
    fn host_feedback_callback_may_cross_ack_without_reopening_old_latch() -> Result<(), String> {
        use wireless_mt7925::ftm::ingress::Signal;
        let mut f = FeedbackFixture::new()?;
        let _retired = f.retire()?;
        f.following(115)?;
        let evidence = check(f.take(121))?.ok_or("delayed feedback")?;
        assert_eq!(evidence.source().stamp.ticks, 115);
        assert!(!f.table.retained(evidence.source().vector));
        let report = check(TimingReport::parse(Span::linear(host_record(1)?)))?;
        let stamp = f.stamp(116);
        assert_eq!(
            f.table.report(EPOCH, f.expected.id.session, stamp, report),
            Signal::Ignored
        );
        assert_eq!(f.physical.bus.borrow().acks, 1);
        Ok(())
    }

    #[test]
    fn host_feedback_rejects_reuse_duplicate_or_discontinued_session() -> Result<(), String> {
        use wireless_mt7925::ftm::ingress::FeedbackError;
        for mode in 0..3 {
            let mut f = FeedbackFixture::new()?;
            f.following(115)?;
            let _retired = f.retire()?;
            match mode {
                0 => f.following(122)?,
                1 => {
                    let (rx, frame) = host_frame(0)?;
                    let id = f.id(NonZeroU64::MAX);
                    let stamp = f.stamp(122);
                    let _ = f.table.frame(EPOCH, id, stamp, &rx, frame);
                }
                _ => f.table.discontinue(),
            }
            assert_eq!(
                f.take(123),
                Err(if mode == 2 {
                    FeedbackError::Discontinued
                } else {
                    FeedbackError::Ambiguous
                })
            );
        }
        Ok(())
    }

    #[test]
    fn original_capture_table_owns_both_arrival_orders_and_exact_retirement() -> Result<(), String>
    {
        use wireless_mt7925::ftm::ingress::Signal;
        for report_first in [true, false] {
            let mut f = Fixture::new()?;
            let (mut table, expected) = capture_table()?;
            let (rx, frame, report) = captured_pair(0)?;
            f.begin()?;
            assert!(table.rearm(check(f.owner.ingress_cutoff(expected.id.session))?));
            let stamp = |ticks| Stamp {
                clock: expected.started.clock,
                ticks,
            };
            let vector = NonZeroU8::new(rx.rx_vector_sequence()).ok_or("vector")?;
            if report_first {
                assert_eq!(
                    table.report(EPOCH, expected.id.session, stamp(108), report),
                    Signal::Recorded
                );
                assert_eq!(
                    table.frame(EPOCH, expected.id, stamp(109), &rx, frame),
                    Signal::Wake
                );
            } else {
                assert_eq!(
                    table.frame(EPOCH, expected.id, stamp(108), &rx, frame),
                    Signal::Recorded
                );
                assert_eq!(
                    table.report(EPOCH, expected.id.session, stamp(109), report),
                    Signal::Wake
                );
            }
            assert!(table.retained(vector));
            let snapshot = f.hold(110)?;
            let (mut transaction, capture) =
                check(
                    f.owner
                        .admit_capture(expected.id.session, 111, snapshot, &table, 20_000),
                )?;
            let original = capture.frame();
            assert_eq!(original.id, expected.id);
            assert_eq!(original.vector, vector);
            assert_eq!(Some(original.sequence), frame.sequence_control());
            assert_eq!(original.dialog(), Some(expected.dialog));
            assert_eq!(original.retry, frame.control().retry());
            let binding = check(capture.binding(expected.timeout_ns))?.ok_or("feedback binding")?;
            let receipt = loop {
                assert!(table.retained(vector));
                if let Some(receipt) = f.service(&mut transaction)? {
                    break receipt;
                }
            };
            let (measurement, history, _) =
                check(binding.attribute(receipt, expected.id))?.into_parts();
            assert_eq!(measurement.owner, snapshot.owner());
            assert_eq!(measurement.input.report, report.input());
            assert_eq!(history.residual(), Some(8));
            assert_eq!(f.bus.borrow().acks, 1);
            let cutoff = check(f.owner.ingress_cutoff(expected.id.session))?;
            assert_eq!(cutoff, 120);
            assert!(table.rearm(cutoff));
            assert!(!table.retained(vector));
            assert_eq!(
                table.report(EPOCH, expected.id.session, stamp(119), report),
                Signal::Ignored
            );
            assert_eq!(
                table.frame(EPOCH, expected.id, stamp(119), &rx, frame),
                Signal::Ignored
            );
            assert_eq!(
                table.frame(
                    EPOCH,
                    ExchangeId {
                        measurement: NonZeroU64::new(2).ok_or("measurement")?,
                        ..expected.id
                    },
                    stamp(121),
                    &rx,
                    frame,
                ),
                Signal::Recorded
            );
            assert_eq!(
                table.report(EPOCH, expected.id.session, stamp(122), report),
                Signal::Wake
            );
            assert!(table.retained(vector));
        }
        Ok(())
    }

    #[test]
    fn late_duplicate_and_competing_capture_invalidate_original_pair() -> Result<(), String> {
        use wireless_mt7925::ftm::ingress::Signal;
        let (rx, frame, report) = captured_pair(0)?;
        let (second_rx, second_frame, second_report) = captured_pair(1)?;
        assert_ne!(rx.rx_vector_sequence(), second_rx.rx_vector_sequence());
        for competing in [false, true] {
            let mut f = Fixture::new()?;
            f.begin()?;
            let (mut table, expected) = capture_table()?;
            assert!(table.rearm(check(f.owner.ingress_cutoff(expected.id.session))?));
            let stamp = |ticks| Stamp {
                clock: expected.started.clock,
                ticks,
            };
            let vector = NonZeroU8::new(rx.rx_vector_sequence()).ok_or("vector")?;
            assert_eq!(
                table.frame(EPOCH, expected.id, stamp(105), &rx, frame),
                Signal::Recorded
            );
            assert_eq!(
                table.report(EPOCH, expected.id.session, stamp(106), report),
                Signal::Wake
            );
            let snap = f.hold(110)?;
            let (mut transaction, _capture) =
                check(
                    f.owner
                        .admit_capture(expected.id.session, 111, snap, &table, 20_000),
                )?;
            assert!(table.retained(vector));
            if competing {
                let id = ExchangeId {
                    measurement: NonZeroU64::new(2).ok_or("measurement")?,
                    ..expected.id
                };
                assert_eq!(
                    table.frame(EPOCH, id, stamp(112), &second_rx, second_frame),
                    Signal::Wake
                );
                // The following frame supplies independent feedback;
                // it becomes a competing physical candidate only with
                // its own TMR.
                assert!(table.retained(vector));
                assert_eq!(
                    table.report(EPOCH, id.session, stamp(113), second_report),
                    Signal::Wake
                );
            } else {
                assert_eq!(
                    table.report(EPOCH, expected.id.session, stamp(112), report),
                    Signal::Wake
                );
            }
            assert!(!table.retained(vector));
            // No estimator operation should be dispatched for this
            // now ambiguous capture; retire the original pending owner.
            check(f.owner.cancel(
                &mut f.registers,
                expected.id.session,
                &mut transaction,
                |_| {},
            ))?;
            assert_eq!(f.bus.borrow().device.writes, 0);
            assert_eq!(f.bus.borrow().acks, 1);
            check(f.owner.restore(&mut f.registers, expected.id.session))?;
            assert_eq!(f.bus.borrow().route, 0xd803);
        }
        Ok(())
    }

    #[test]
    fn capture_rejects_foreign_epochs_clock_and_session_and_discontinuity() -> Result<(), String> {
        use wireless_mt7925::ftm::ingress::Signal;
        let mut f = Fixture::new()?;
        let (mut table, expected) = capture_table()?;
        let (rx, frame, report) = captured_pair(0)?;
        let stamp = Stamp {
            clock: expected.started.clock,
            ticks: 109,
        };
        let other = NonZeroU64::new(2).ok_or("other")?;
        f.begin()?;
        assert!(table.rearm(check(f.owner.ingress_cutoff(expected.id.session))?));
        let epoch = Epoch {
            generation: other,
            ..EPOCH
        };
        assert_eq!(
            table.frame(epoch, expected.id, stamp, &rx, frame),
            Signal::Ignored
        );
        assert_eq!(
            table.report(epoch, expected.id.session, stamp, report),
            Signal::Ignored
        );
        let id = ExchangeId {
            channel_generation: other,
            ..expected.id
        };
        assert_eq!(table.frame(EPOCH, id, stamp, &rx, frame), Signal::Ignored);
        let id = ExchangeId {
            session: other,
            ..expected.id
        };
        assert_eq!(table.frame(EPOCH, id, stamp, &rx, frame), Signal::Ignored);
        assert_eq!(table.report(EPOCH, other, stamp, report), Signal::Ignored);
        let foreign = Stamp {
            clock: Clock {
                domain: other,
                ..stamp.clock
            },
            ..stamp
        };
        assert_eq!(
            table.frame(EPOCH, expected.id, foreign, &rx, frame),
            Signal::Ignored
        );
        assert_eq!(
            table.report(EPOCH, expected.id.session, foreign, report),
            Signal::Ignored
        );
        assert_eq!(
            table.frame(EPOCH, expected.id, stamp, &rx, frame),
            Signal::Recorded
        );
        assert_eq!(
            table.report(EPOCH, expected.id.session, stamp, report),
            Signal::Wake
        );
        table.discontinue();
        let snapshot = f.hold(110)?;
        assert!(
            f.owner
                .admit_capture(expected.id.session, 111, snapshot, &table, 20_000)
                .is_err()
        );
        assert!(!table.rearm(120));
        assert_eq!(
            table.frame(EPOCH, expected.id, stamp, &rx, frame),
            Signal::Ignored
        );
        check(
            f.owner
                .discard(&mut f.registers, expected.id.session, snapshot),
        )?;
        assert_eq!(f.bus.borrow().device.writes, 0);
        Ok(())
    }

    #[test]
    fn exact_route_latch_estimate_ack_and_new_ingress_window() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.begin()?;
        assert_eq!(f.bus.borrow().route, 0xd001);
        assert_eq!(f.observe(101)?, None);
        let snap = f.hold(110)?;
        assert_eq!(f.observe(111)?, Some(snap));
        let valid = Fixture::candidate(109)?;
        assert!(f.admit(111, snap, [valid, valid]).is_err());
        assert!(f.admit(111, snap, [Fixture::candidate(99)?]).is_err());
        let mut tx = f.admit(111, snap, [valid])?;
        assert!(f.admit(111, snap, [valid]).is_err());
        let mut passes = 0;
        let receipt = loop {
            let (l1, l2) = (f.bus.borrow().l1, f.bus.borrow().l2);
            let progress = f.service(&mut tx)?;
            assert_eq!((f.bus.borrow().l1, f.bus.borrow().l2), (l1, l2));
            if let Some(receipt) = progress {
                break receipt;
            }
            passes += 1;
            assert_eq!(f.bus.borrow().acks, 0);
        };
        assert!(passes > 0);
        let (result, history) = receipt.into_parts();
        assert_eq!(result.owner, snap.owner());
        assert_eq!(result.correction.pair.first, 3_298_870_772);
        assert_eq!(result.correction.pair.second, 3_298_317_870);
        assert_eq!(history.residual(), Some(8));
        assert_eq!(f.bus.borrow().acks, 1);
        assert!(f.service(&mut tx).is_err());
        assert_eq!(f.bus.borrow().acks, 1);
        let bus = f.bus.borrow();
        // One scoped mapping of L1 per bounded pass, rather than one
        // select/restore pair per individual dynamic target access.
        assert!(bus.remap_writes[0] * 4 < bus.physical_accesses * 2);
        // The large coefficient/sample loops stay in the qualified PHY
        // page. Repeated owner checks and mixed bank targets still use
        // exact selectors; the original register values and result above
        // must agree regardless of how the target is addressed.
        assert!(bus.page_accesses >= 3 * bus.device.uploads);
        assert!(bus.remap_writes[1] < 4_000);
        println!(
            "physical report: {} dynamic accesses, {} page accesses, {} L1 writes, {} L2 writes, {} pending passes",
            bus.physical_accesses,
            bus.page_accesses,
            bus.remap_writes[0],
            bus.remap_writes[1],
            passes
        );
        drop(bus);
        // New physical latch, same wrapped RX selector: pre-ACK records
        // must not be joined to it.
        {
            let mut bus = f.bus.borrow_mut();
            let addr = Banks::new(0, 0).ok_or("bank")?.timing_ports()[4];
            let next = bus.device.register(addr) + 1;
            bus.device.registers.insert(addr, next);
        }
        let next = f.hold(130)?;
        assert_ne!(next.owner(), snap.owner());
        assert!(f.admit(131, next, [valid]).is_err());
        let mut tx = f.admit(131, next, [Fixture::candidate(129)?])?;
        check(
            f.owner
                .cancel(&mut f.registers, NonZeroU64::MIN, &mut tx, |_| {}),
        )?;
        assert_eq!(f.bus.borrow().acks, 2);
        // Preserve a concurrently changed unowned route field.
        f.bus.borrow_mut().route |= 0x0001_0000;
        check(f.owner.restore(&mut f.registers, NonZeroU64::MIN))?;
        assert_eq!(f.bus.borrow().route, 0x0001_d803);
        assert!(!f.owner.active());
        assert!(!f.owner.faulted());
        assert_eq!(
            (f.bus.borrow().l1, f.bus.borrow().l2),
            (0x1234, 0x8765_4320)
        );
        Ok(())
    }

    #[test]
    fn route_clock_cannot_regress_or_reuse_an_ingress_cutoff() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.begin()?;
        let snap = f.hold(110)?;
        assert_eq!(f.observe(115)?, Some(snap));
        assert!(f.admit(114, snap, [Fixture::candidate(109)?]).is_err());
        assert!(f.observe(114).is_err());
        assert!(f.owner.faulted());
        assert_eq!(f.bus.borrow().acks, 0);

        for (observed, admitted, retired) in [(100, 100, 100), (110, 115, 114)] {
            let mut f = Fixture::new()?;
            f.begin()?;
            let snap = f.hold(observed)?;
            let mut tx = f.admit(admitted, snap, [Fixture::candidate(observed)?])?;
            loop {
                match f.owner.service(
                    &mut f.registers,
                    NonZeroU64::MIN,
                    &mut tx,
                    NonZeroU32::new(32).ok_or("batch")?,
                    |_| {},
                    || retired,
                ) {
                    Ok(None) => (),
                    Err(WorkError::Route(Error::Identity)) => break,
                    other => return Err(format!("unexpected retirement: {other:?}")),
                }
            }
            // Physical ACK really occurred, but no new capture window or
            // result can be published with the invalid monotonic fence.
            assert_eq!(f.bus.borrow().acks, 1);
            assert!(f.owner.active());
            assert!(f.owner.faulted());
            assert!(f.owner.ingress_cutoff(NonZeroU64::MIN).is_err());
            assert!(f.owner.restore(&mut f.registers, NonZeroU64::MIN).is_err());
        }
        Ok(())
    }

    #[test]
    fn witnessed_selector_semantics_preserve_warm_report_and_reduce_reads() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.begin()?;
        let snap = f.hold(110)?;
        let mut tx = f.admit(111, snap, [Fixture::candidate(109)?])?;
        let cold = loop {
            if let Some(receipt) = f.service(&mut tx)? {
                break receipt;
            }
        };
        let (cold, _) = cold.into_parts();
        // Compare the warm physical route with the original live-read
        // algorithm on identical retained coefficients and sample data.
        let mut reference = Device::new();
        reference.uploads = 1344;
        reference.resident = Some(CoefficientImage::Normal);
        reference.retention = Retention::Qualified;
        let (before, writes, initial_selector) = {
            let mut bus = f.bus.borrow_mut();
            let addr = Banks::new(0, 0).ok_or("bank")?.timing_ports()[4];
            let next = bus.device.register(addr) + 1;
            bus.device.registers.insert(addr, next);
            bus.device.stages = 0;
            bus.device.samples.clear();
            (
                bus.device.selector_reads,
                bus.device.write_log.len(),
                bus.device.register(SELECTOR),
            )
        };
        reference.registers.insert(SELECTOR, initial_selector);
        let snap = f.hold(130)?;
        let mut tx = f.admit(131, snap, [Fixture::candidate(129)?])?;
        let warm = loop {
            if let Some(receipt) = check(f.owner.service(
                &mut f.registers,
                NonZeroU64::MIN,
                &mut tx,
                NonZeroU32::new(32).ok_or("batch")?,
                |_| {},
                || 140,
            ))? {
                break receipt;
            }
        };
        let (warm, history) = warm.into_parts();
        assert_eq!(cold.correction.pair.first, warm.correction.pair.first);
        assert_eq!(
            cold.correction.pair.second + 25,
            warm.correction.pair.second
        );
        assert_eq!(history.residual(), Some(8));
        let input = warm.input;
        reference.report = warm.owner.report;
        let mut original = check(ReportTransaction::new(
            warm.owner,
            input,
            EngineHistory::from_residual(EPOCH, 8),
            20_000,
        ))?;
        loop {
            if let ReportProgress::Complete(_) =
                check(original.advance(&mut reference, NonZeroU32::new(32).ok_or("batch")?))?
            {
                break;
            }
        }
        let (expected, _) = check(original.retire(&mut reference))?.into_parts();
        assert_eq!(warm, expected);
        let bus = f.bus.borrow();
        assert_eq!(bus.device.uploads, 1344);
        assert_eq!(bus.acks, 2);
        assert_eq!(bus.device.samples, reference.samples);
        let reads = bus.device.selector_reads - before;
        // The reference initializes other idle registers afresh, so
        // compare the actual indexed commands rather than unrelated
        // retained register bits.
        let commands = |log: &[(u32, u32)]| {
            log.iter()
                .filter_map(|&(address, word)| (address == SELECTOR).then_some(word))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            commands(&bus.device.write_log[writes..]),
            commands(&reference.write_log)
        );
        assert!(reads < reference.selector_reads);
        println!(
            "warm selector reads: live={} witnessed={reads}",
            reference.selector_reads
        );
        drop(bus);

        reject_divergent_selector(f)
    }

    fn reject_divergent_selector(mut f: Fixture) -> Result<(), String> {
        // A later physical readback that disagrees with a predicted
        // selector must invalidate the measurement before any ACK.
        {
            let mut bus = f.bus.borrow_mut();
            let addr = Banks::new(0, 0).ok_or("bank")?.timing_ports()[4];
            let next = bus.device.register(addr) + 1;
            bus.device.registers.insert(addr, next);
            bus.device.stages = 0;
            bus.device.samples.clear();
            bus.device.selector_fault_at = Some(bus.device.selector_reads + 2);
        }
        let snap = f.hold(150)?;
        let mut tx = f.admit(151, snap, [Fixture::candidate(149)?])?;
        let failure = loop {
            match f.owner.service(
                &mut f.registers,
                NonZeroU64::MIN,
                &mut tx,
                NonZeroU32::new(32).ok_or("batch")?,
                |_| {},
                || 160,
            ) {
                Ok(None) => {}
                Ok(Some(_)) => return Err("divergent selector was retired".into()),
                Err(error) => break error,
            }
        };
        assert_eq!(
            failure,
            WorkError::Engine(EngineFailure::Interrupted {
                cause: EngineFault::SelectorChanged,
                cleanup: Ok(()),
            })
        );
        assert_eq!(f.bus.borrow().acks, 2);
        check(
            f.owner
                .cancel(&mut f.registers, NonZeroU64::MIN, &mut tx, |_| {}),
        )?;
        assert_eq!(f.bus.borrow().acks, 3);
        check(f.owner.restore(&mut f.registers, NonZeroU64::MIN))?;
        assert_eq!(f.bus.borrow().route, 0xd803);
        Ok(())
    }

    #[test]
    fn word_only_aperture_cannot_execute_an_unqualified_page_write() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.bus.borrow_mut().aperture = Aperture::Word;
        f.begin()?;
        let snap = f.hold(110)?;
        let mut tx = f.admit(111, snap, [Fixture::candidate(109)?])?;
        let before = (f.bus.borrow().l1, f.bus.borrow().l2);
        assert!(matches!(
            f.owner.service(
                &mut f.registers,
                NonZeroU64::MIN,
                &mut tx,
                NonZeroU32::MIN,
                |_| {},
                || 120,
            ),
            Err(WorkError::Route(Error::Register(
                wireless_mt7925::mmio::Error::PageMismatch
            )))
        ));
        assert_eq!((f.bus.borrow().l1, f.bus.borrow().l2), before);
        assert_eq!(f.bus.borrow().page_accesses, 2);
        assert_eq!(f.bus.borrow().device.writes, 0);
        assert_eq!(f.bus.borrow().acks, 0);
        assert!(f.owner.active());
        // A read-only probe did not modify the engine. The original
        // transaction can be cancelled and restored using exact addresses.
        check(
            f.owner
                .cancel(&mut f.registers, NonZeroU64::MIN, &mut tx, |_| {}),
        )?;
        assert_eq!(f.bus.borrow().acks, 1);
        check(f.owner.restore(&mut f.registers, NonZeroU64::MIN))?;
        assert_eq!(f.bus.borrow().route, 0xd803);
        assert!(!f.owner.active());
        Ok(())
    }

    #[test]
    fn wrong_firmware_boot_and_unnegotiated_route_cannot_publish() -> Result<(), String> {
        let mut f = Fixture::new()?;
        let mut other = Digests::WYSE;
        other.ram[0] ^= 1;
        assert!(Profile::qualify(EPOCH, Identity::WYSE, other).is_none());
        let epoch = Epoch {
            generation: NonZeroU64::new(2).ok_or("epoch")?,
            ..EPOCH
        };
        assert_eq!(
            f.owner
                .begin(&mut f.registers, epoch, NonZeroU64::MIN, || 100),
            Err(Error::State)
        );
        f.bus.borrow_mut().device.registers.insert(STATE, 5);
        assert!(f.begin().is_err());
        assert_eq!(f.bus.borrow().route_writes, 0);
        assert!(!f.owner.active());
        Ok(())
    }

    #[test]
    fn ambiguous_publication_and_ack_are_not_retryable() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.bus.borrow_mut().fail_route = true;
        assert!(f.begin().is_err());
        assert!(f.owner.active());
        assert!(f.owner.faulted());
        assert_eq!(f.bus.borrow().route, 0xd001);
        assert_eq!(
            f.owner.restore(&mut f.registers, NonZeroU64::MIN),
            Err(Error::Recovery)
        );
        assert_eq!(f.bus.borrow().route_writes, 1);

        let mut f = Fixture::new()?;
        f.begin()?;
        let snap = f.hold(110)?;
        let mut tx = f.admit(111, snap, [Fixture::candidate(109)?])?;
        f.bus.borrow_mut().ignore_ack = true;
        assert_eq!(
            f.owner
                .cancel(&mut f.registers, NonZeroU64::MIN, &mut tx, |_| {}),
            Err(WorkError::Route(Error::Readback))
        );
        assert!(f.owner.active());
        assert!(f.owner.faulted());
        assert!(
            f.owner
                .cancel(&mut f.registers, NonZeroU64::MIN, &mut tx, |_| {})
                .is_err()
        );
        assert_eq!(f.bus.borrow().acks, 1);
        Ok(())
    }

    #[test]
    fn expired_unadmitted_latch_can_be_discarded_without_a_measurement() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.begin()?;
        let snap = f.hold(110)?;
        assert!(f.admit(211, snap, [Fixture::candidate(109)?]).is_err());
        assert_eq!(f.bus.borrow().acks, 0);
        check(f.owner.discard(&mut f.registers, NonZeroU64::MIN, snap))?;
        assert_eq!(f.bus.borrow().acks, 1);
        assert_eq!(f.bus.borrow().device.writes, 0);
        assert!(f.observe(212).is_err());
        check(f.owner.restore(&mut f.registers, NonZeroU64::MIN))?;
        assert_eq!(f.bus.borrow().route, 0xd803);
        assert!(!f.owner.active());
        Ok(())
    }

    #[test]
    fn completed_measurement_with_ambiguous_ack_never_escapes_service() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.begin()?;
        let snap = f.hold(110)?;
        let mut tx = f.admit(111, snap, [Fixture::candidate(109)?])?;
        f.bus.borrow_mut().ignore_ack = true;
        loop {
            match f.service(&mut tx) {
                Ok(None) => {}
                Err(_) => break,
                Ok(Some(_)) => return Err("unretired measurement escaped".into()),
            }
        }
        assert_eq!(f.bus.borrow().acks, 1);
        assert!(f.owner.faulted());
        assert!(f.service(&mut tx).is_err());
        assert_eq!(f.bus.borrow().acks, 1);
        Ok(())
    }

    #[test]
    fn failed_remap_restoration_closes_the_original_latch_without_ack() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.begin()?;
        let snap = f.hold(110)?;
        let mut tx = f.admit(111, snap, [Fixture::candidate(109)?])?;
        f.bus.borrow_mut().fail_restore = true;
        assert!(f.service(&mut tx).is_err());
        assert!(f.registers.is_faulted());
        assert!(f.owner.faulted());
        assert!(f.owner.active());
        assert_eq!(f.bus.borrow().acks, 0);
        assert!(f.service(&mut tx).is_err());
        assert!(f.owner.restore(&mut f.registers, NonZeroU64::MIN).is_err());
        Ok(())
    }

    #[test]
    fn changed_latch_never_executes_or_acknowledges_original_report() -> Result<(), String> {
        let mut f = Fixture::new()?;
        f.begin()?;
        let snap = f.hold(110)?;
        let mut tx = f.admit(111, snap, [Fixture::candidate(109)?])?;
        f.bus
            .borrow_mut()
            .device
            .registers
            .insert(0x0225_dab8, 1 << 16);
        assert!(f.service(&mut tx).is_err());
        assert!(f.owner.faulted());
        assert_eq!(f.bus.borrow().device.writes, 0);
        assert_eq!(f.bus.borrow().acks, 0);
        assert!(f.owner.restore(&mut f.registers, NonZeroU64::MIN).is_err());
        Ok(())
    }
}
