// SPDX-License-Identifier: GPL-2.0-only

use std::{collections::BTreeMap, num::NonZeroU64};
use wireless_ath12k::{
    ce_hw::{
        Chip,
        observation::{Directions, Error, Halt, Observation},
    },
    srng_hw::{Register, Space},
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

const FIXTURE: &str = include_str!("fixtures/wave7-ce-ring-capture.txt");

fn field(word: &str) -> Result<(&str, u32), String> {
    let (key, value) = word.split_once('=').ok_or("missing field")?;
    let value = u32::from_str_radix(value, 16).map_err(|error| error.to_string())?;
    Ok((key, value))
}

fn register_offset(name: &str) -> Result<u32, String> {
    match name {
        "source" => Ok(0x58),
        "destination" => Ok(0x10b8),
        "source_misc" => Ok(0x10),
        "destination_misc" => Ok(0x1010),
        "status_misc" => Ok(0x1068),
        "source_size" => Ok(4),
        "destination_size" => Ok(0x1004),
        "status_size" => Ok(0x105c),
        _ => Err(format!("unknown hardware field {name}")),
    }
}

fn capture(chip: Chip, after: bool) -> Result<BTreeMap<u32, u32>, String> {
    let (member, base) = match chip {
        Chip::Ipq5332 => ("member=c000000.wifi", 0),
        Chip::Qcn6432 => ("member=soc@0:wifi", 0x01b8_0000),
    };
    let phase = if after {
        "phase=after-off"
    } else {
        "phase=before-off"
    };
    let mut matched = false;
    let mut registers = BTreeMap::new();
    for line in FIXTURE.lines() {
        if line.starts_with("member=") {
            matched = line.starts_with(member) && line.contains(phase);
        } else if matched && line.starts_with("ce=") {
            let mut fields = line.split_whitespace();
            let index = fields
                .next()
                .and_then(|word| word.strip_prefix("ce="))
                .ok_or("missing engine")?
                .parse::<u32>()
                .map_err(|error| error.to_string())?;
            for word in fields {
                let (name, value) = field(word)?;
                let offset = base + index * 0x2000 + register_offset(name)?;
                if registers.insert(offset, value).is_some() {
                    return Err("duplicate register".into());
                }
            }
        }
    }
    if registers.len() != 12 * 8 {
        return Err("incomplete stock receipt".into());
    }
    Ok(registers)
}

fn observe(chip: Chip, registers: &BTreeMap<u32, u32>) -> Result<Observation, Error<String>> {
    let space = match chip {
        Chip::Ipq5332 => Space::CopyEngine,
        Chip::Qcn6432 => Space::Device,
    };
    Observation::read(BOOT, chip, |register| {
        if register.space != space {
            return Err("wrong register space".into());
        }
        registers
            .get(&register.offset)
            .copied()
            .ok_or_else(|| format!("unobserved register {register:?}"))
    })
}

#[test]
fn actual_wave7_capture_distinguishes_firmware_and_host_directions() -> Result<(), String> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let before = observe(chip, &capture(chip, false)?).map_err(|e| format!("{e:?}"))?;
        let after = observe(chip, &capture(chip, true)?).map_err(|e| format!("{e:?}"))?;
        assert_eq!(before.boot(), BOOT);
        assert_eq!(before.chip(), chip);
        assert_eq!(
            before.enabled(),
            Directions {
                source: 0x37f,
                destination: 0x37f,
            }
        );
        assert_eq!(before.unacknowledged(), before.enabled());
        assert_eq!(
            after.enabled(),
            Directions {
                source: 0x19,
                destination: 0x226,
            }
        );
        assert_eq!(after.unacknowledged(), after.enabled());
        assert_eq!(after.engines()[4].source.words(), 8192);
        for index in [6, 8] {
            let engine = after.engines()[index];
            assert_eq!(engine.source_halt(), Halt::Acknowledged);
            assert_eq!(engine.destination_halt(), Halt::Acknowledged);
            assert!(engine.source.configured());
            assert!(engine.destination.configured());
            assert!(!engine.status.enabled());
        }
        for index in [7, 10, 11] {
            let engine = after.engines()[index];
            assert!(!engine.source.configured());
            assert!(!engine.destination.configured());
            assert!(!engine.status.configured());
        }
    }
    Ok(())
}

#[test]
fn geometry_and_receive_status_are_independent_of_enable_and_ack() -> Result<(), String> {
    let chip = Chip::Ipq5332;
    let mut registers = capture(chip, true)?;
    // An otherwise unused engine has only a configured, disabled status
    // ring. An unacknowledged direction cannot disappear from the inventory
    // because one of its rings is disabled or absent.
    registers.insert(11 * 0x2000 + 0x105c, 0x4000);
    // A configured but disabled source direction with an ack lacking
    // its request is not a successful halt.
    registers.insert(0x10, 0x80);
    registers.insert(0x58, 8);
    // An outstanding request on a direction with no geometry must also
    // remain visible until its acknowledgement is observed.
    registers.insert(10 * 0x2000 + 0x58, 4);
    let observed = observe(chip, &registers).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        observed.enabled(),
        Directions {
            source: 0x18,
            destination: 0x226,
        }
    );
    assert_eq!(
        observed.unacknowledged(),
        Directions {
            source: 0x419,
            destination: 0xa26,
        }
    );
    assert_eq!(observed.engines()[0].source_halt(), Halt::UnexpectedAck);
    assert_eq!(observed.engines()[10].source_halt(), Halt::Requested);
    Ok(())
}

#[test]
fn unavailable_or_missing_word_invalidates_complete_inventory() -> Result<(), String> {
    let chip = Chip::Qcn6432;
    let mut registers = capture(chip, true)?;
    let offset = 0x01b8_0000 + 11 * 0x2000 + 0x1068;
    registers.insert(offset, u32::MAX);
    assert_eq!(
        observe(chip, &registers),
        Err(Error::Unavailable(Register {
            space: Space::Device,
            offset,
        }))
    );
    registers.remove(&offset);
    assert!(matches!(observe(chip, &registers), Err(Error::Access(_))));
    Ok(())
}

/// Replay the actual stock register inventory; acknowledgements are
/// modeled as hardware state transitions, not precomputed return values.
#[derive(Debug)]
struct HaltModel {
    chip: Chip,
    registers: BTreeMap<u32, u32>,
    writes: Vec<(Register, u32)>,
    pending: Vec<Register>,
    blocked: Option<u32>,
    lose_request: Option<u32>,
    restart_target: bool,
    erase_original: bool,
}

impl HaltModel {
    fn new(chip: Chip, after: bool) -> Result<Self, String> {
        Ok(Self {
            chip,
            registers: capture(chip, after)?,
            writes: Vec::new(),
            pending: Vec::new(),
            blocked: None,
            lose_request: None,
            restart_target: false,
            erase_original: false,
        })
    }

    const fn base(&self) -> u32 {
        match self.chip {
            Chip::Ipq5332 => 0,
            Chip::Qcn6432 => 0x01b8_0000,
        }
    }
}

impl wireless_ath12k::srng_hw::stop::Io for HaltModel {
    type Error = String;

    fn boot(&self) -> BootIdentity {
        BOOT
    }

    fn read(&mut self, register: Register) -> Result<u32, Self::Error> {
        let space = match self.chip {
            Chip::Ipq5332 => Space::CopyEngine,
            Chip::Qcn6432 => Space::Device,
        };
        if register.space != space {
            return Err("wrong register space".into());
        }
        self.registers
            .get(&register.offset)
            .copied()
            .ok_or_else(|| format!("unmapped register {register:?}"))
    }

    fn write(&mut self, register: Register, value: u32) -> Result<(), Self::Error> {
        let request = match (register.offset - self.base()) % 0x2000 {
            0x58 => 4,
            0x10b8 => 1,
            _ => return Err("unexpected register write".into()),
        };
        if value & request == 0 {
            return Err("halt was cleared instead of retained".into());
        }
        if !self.registers.contains_key(&register.offset) {
            return Err("unmapped register write".into());
        }
        self.writes.push((register, value));
        if self.lose_request == Some(register.offset) {
            self.registers.insert(register.offset, 0);
        } else {
            self.registers.insert(register.offset, value);
            self.pending.push(register);
        }
        if self.restart_target && self.writes.len() == 7 {
            // Simulate firmware resuming a previously disabled target
            // source on the final host halt.
            let offset = self.base() + 0x2010;
            self.registers.insert(offset, 0xc0);
        }
        if self.erase_original && self.writes.len() == 7 {
            let base = self.base();
            self.registers.insert(base + 0x58, 0);
            self.registers.insert(base + 0x10, 0x80);
            self.registers.insert(base + 4, 0);
        }
        Ok(())
    }

    fn wait(&mut self, micros: u32) {
        assert_eq!(micros, 1_000);
        let base = self.base();
        self.pending.retain(|register| {
            if self.blocked == Some(register.offset) {
                return true;
            }
            if let Some(value) = self.registers.get_mut(&register.offset) {
                let ack = if (register.offset - base) % 0x2000 == 0x58 {
                    8
                } else {
                    2
                };
                *value |= ack;
            }
            false
        });
    }
}

#[test]
fn powered_host_halt_retains_requests_and_covers_all_original_engines() -> Result<(), String> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let mut model = HaltModel::new(chip, true)?;
        let mut session = wireless_ath12k::ce_hw::halt::Session::new(BOOT, chip);
        // Preserve unrelated writable control bits.
        model.registers.insert(model.base() + 0x58, 0x11);
        model.registers.insert(model.base() + 0x30b8, 8);
        session
            .after_off(&mut model)
            .map_err(|error| format!("{error:?}"))?;
        let observed = observe(chip, &model.registers).map_err(|e| format!("{e:?}"))?;
        assert_eq!(observed.unacknowledged(), Directions::default());
        // A held CE halt is independent of the ring-enable bits.
        assert_eq!(
            observed.enabled(),
            Directions {
                source: 0x19,
                destination: 0x226,
            }
        );
        let actual: Vec<_> = model
            .writes
            .iter()
            .map(|(register, value)| (register.offset - model.base(), *value))
            .collect();
        assert_eq!(
            actual,
            [
                (0x58, 0x15),
                (0x30b8, 9),
                (0x50b8, 1),
                (0x6058, 4),
                (0x8058, 4),
                (0xb0b8, 1),
                (0x130b8, 1),
            ]
        );
        session
            .after_off(&mut model)
            .map_err(|error| format!("{error:?}"))?;
        let again = observe(chip, &model.registers).map_err(|e| format!("{e:?}"))?;
        assert_eq!(again, observed);
        assert_eq!(model.writes.len(), 7);
    }
    Ok(())
}

#[test]
fn active_firmware_and_inconsistent_ack_are_rejected_before_writes() -> Result<(), String> {
    use wireless_ath12k::ce_hw::halt::Error;
    let mut model = HaltModel::new(Chip::Ipq5332, false)?;
    let mut session = wireless_ath12k::ce_hw::halt::Session::new(BOOT, Chip::Ipq5332);
    assert!(matches!(
        session.after_off(&mut model),
        Err(Error::FirmwareActive(_))
    ));
    assert_eq!(model.writes, []);

    let mut model = HaltModel::new(Chip::Ipq5332, true)?;
    let mut session = wireless_ath12k::ce_hw::halt::Session::new(BOOT, Chip::Ipq5332);
    model.registers.insert(0x58, 8);
    assert!(matches!(
        session.after_off(&mut model),
        Err(Error::UnexpectedAck(_))
    ));
    assert_eq!(model.writes, []);
    Ok(())
}

#[test]
fn partial_timeout_keeps_original_requests_for_retry() -> Result<(), String> {
    use wireless_ath12k::ce_hw::halt::Error;
    let mut model = HaltModel::new(Chip::Ipq5332, true)?;
    let mut session = wireless_ath12k::ce_hw::halt::Session::new(BOOT, Chip::Ipq5332);
    model.blocked = Some(0x30b8);
    assert_eq!(
        session.after_off(&mut model),
        Err(Error::Timeout(Register {
            space: Space::CopyEngine,
            offset: 0x30b8,
        }))
    );
    assert_eq!(model.writes.len(), 2);
    assert_eq!(model.registers.get(&0x58), Some(&0xc));
    assert_eq!(model.registers.get(&0x30b8), Some(&1));

    model.blocked = None;
    session
        .after_off(&mut model)
        .map_err(|error| format!("{error:?}"))?;
    let observed = observe(model.chip, &model.registers).map_err(|e| format!("{e:?}"))?;
    assert_eq!(observed.unacknowledged(), Directions::default());
    // Reuse the outstanding request rather than rewriting or clearing it.
    assert_eq!(model.writes.len(), 7);
    Ok(())
}

#[test]
fn lost_request_and_restarted_firmware_cannot_report_success() -> Result<(), String> {
    use wireless_ath12k::ce_hw::halt::Error;
    let mut model = HaltModel::new(Chip::Ipq5332, true)?;
    let mut session = wireless_ath12k::ce_hw::halt::Session::new(BOOT, Chip::Ipq5332);
    model.lose_request = Some(0x58);
    assert!(matches!(
        session.after_off(&mut model),
        Err(Error::RequestLost(_))
    ));
    assert_eq!(model.writes.len(), 1);

    let mut model = HaltModel::new(Chip::Qcn6432, true)?;
    let mut session = wireless_ath12k::ce_hw::halt::Session::new(BOOT, Chip::Qcn6432);
    model.restart_target = true;
    assert!(matches!(
        session.after_off(&mut model),
        Err(Error::FirmwareActive(_))
    ));
    assert_eq!(model.writes.len(), 7);
    Ok(())
}

#[test]
fn original_direction_cannot_disappear_from_final_halt_check() -> Result<(), String> {
    use wireless_ath12k::ce_hw::halt::Error;
    let mut model = HaltModel::new(Chip::Ipq5332, true)?;
    let mut session = wireless_ath12k::ce_hw::halt::Session::new(BOOT, Chip::Ipq5332);
    model.erase_original = true;
    assert_eq!(
        session.after_off(&mut model),
        Err(Error::Incomplete(Directions {
            source: 1,
            destination: 0,
        }))
    );
    assert_eq!(model.writes.len(), 7);
    model.erase_original = false;
    assert_eq!(
        session.after_off(&mut model),
        Err(Error::Incomplete(Directions {
            source: 1,
            destination: 0
        }))
    );
    assert_eq!(model.writes.len(), 7);
    Ok(())
}

#[test]
fn peer_operation_cannot_silently_invalidate_an_earlier_ce_halt() -> Result<(), String> {
    use wireless_ath12k::ce_hw::halt::{Error, Session};
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let mut model = HaltModel::new(chip, true)?;
        let mut session = Session::new(BOOT, chip);
        session
            .after_off(&mut model)
            .map_err(|e| format!("{e:?}"))?;
        session
            .verify_held(&mut model)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(model.writes.len(), 7);

        let base = model.base();
        // Another group operation lost a previously held host request.
        // Erasing its geometry as well must not remove the required ACK.
        model.registers.insert(base + 0x58, 0);
        model.registers.insert(base + 0x10, 0x80);
        model.registers.insert(base + 4, 0);
        assert!(matches!(
            session.verify_held(&mut model),
            Err(Error::Incomplete(Directions {
                source: 1,
                destination: 0
            }))
        ));
        assert_eq!(model.writes.len(), 7);
    }
    Ok(())
}

#[test]
fn fresh_ce_session_cannot_claim_a_held_barrier() -> Result<(), String> {
    use wireless_ath12k::ce_hw::halt::{Error, Session};
    let mut model = HaltModel::new(Chip::Ipq5332, true)?;
    let mut session = Session::new(BOOT, Chip::Ipq5332);
    assert_eq!(session.verify_held(&mut model), Err(Error::NotPrepared));
    assert_eq!(
        model.writes,
        [] as [(wireless_ath12k::srng_hw::Register, u32); 0]
    );
    Ok(())
}
