// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use wireless_ath12k::{
    dp_hw::wbm::{
        ParserCache,
        parser::{self, Error, Progress, Session},
    },
    transport::BootIdentity,
};

const BOOTS: [BootIdentity; 2] = [
    BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    BootIdentity {
        device: NonZeroU64::MIN.saturating_add(1),
        generation: NonZeroU64::MIN,
    },
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Access {
    Read,
    Write,
}

#[derive(Debug)]
struct Hardware {
    boots: [BootIdentity; 2],
    registers: [(u32, u32); 2],
    writes: Vec<usize>,
    fail_sample: Option<usize>,
    uncertain_write: Option<(usize, bool)>,
}

impl Hardware {
    const fn new() -> Self {
        Self {
            boots: BOOTS,
            registers: [(4, 0x420); 2],
            writes: Vec::new(),
            fail_sample: None,
            uncertain_write: None,
        }
    }

    const fn finish(&mut self, member: usize) {
        self.registers[member] = (5, 0xc20);
    }
}

impl parser::Io for Hardware {
    type Error = Access;

    fn sample(&mut self, member: usize) -> Result<ParserCache, Access> {
        if self.fail_sample == Some(member) {
            return Err(Access::Read);
        }
        let (control, status) = self.registers[member];
        ParserCache::read(self.boots[member], |register| match register.offset {
            0xa3_4074 => Ok(control),
            0xa3_4078 => Ok(status),
            _ => Err(Access::Read),
        })
        .map_err(|_| Access::Read)
    }

    fn request(&mut self, member: usize) -> Result<(), Access> {
        if self.registers[member] != (4, 0x420) {
            return Err(Access::Write);
        }
        self.writes.push(member);
        if let Some((index, applied)) = self.uncertain_write
            && index == member
        {
            if applied {
                self.registers[member].0 = 5;
            }
            return Err(Access::Write);
        }
        self.registers[member].0 = 5;
        Ok(())
    }
}

#[test]
fn original_pair_baseline_before_any_write_and_exact_held_completion() -> Result<(), Error<Access>>
{
    let mut hardware = Hardware::new();
    let mut owner = Session::new(BOOTS);
    hardware.fail_sample = Some(1);
    assert_eq!(
        owner.advance(&mut hardware, 1, 100),
        Err(Error::Access(Access::Read))
    );
    assert_eq!(hardware.writes, [] as [usize; 0]);
    hardware.fail_sample = None;
    assert_eq!(owner.advance(&mut hardware, 2, 100)?, Progress::Waiting);
    assert_eq!(hardware.writes, [0]);
    assert_eq!(owner.advance(&mut hardware, 3, 100)?, Progress::Waiting);
    assert_eq!(hardware.writes, [0, 1]);
    hardware.finish(1);
    assert_eq!(owner.advance(&mut hardware, 4, 100)?, Progress::Waiting);
    hardware.finish(0);
    let Progress::Held(samples) = owner.advance(&mut hardware, 5, 100)? else {
        return Err(Error::Changed);
    };
    assert!(samples.iter().all(ParserCache::flush_complete));
    assert_eq!(owner.verify(&mut hardware)?, samples);
    assert_eq!(
        owner.advance(&mut hardware, 200, 300)?,
        Progress::Held(samples)
    );
    assert_eq!(hardware.writes, [0, 1]);
    hardware.registers[0] = (4, 0x420);
    assert_eq!(owner.verify(&mut hardware), Err(Error::Lost));
    hardware.finish(0);
    assert_eq!(owner.verify(&mut hardware), Err(Error::Lost));
    assert_eq!(hardware.writes, [0, 1]);
    Ok(())
}

#[test]
fn uncertain_write_advances_only_on_actual_readback_without_republication()
-> Result<(), Error<Access>> {
    for applied in [false, true] {
        let mut hardware = Hardware::new();
        let mut owner = Session::new(BOOTS);
        hardware.uncertain_write = Some((0, applied));
        assert_eq!(
            owner.advance(&mut hardware, 1, 100),
            Err(Error::Access(Access::Write))
        );
        assert_eq!(hardware.writes, [0]);
        hardware.uncertain_write = None;
        assert_eq!(owner.advance(&mut hardware, 2, 1000)?, Progress::Waiting);
        if applied {
            assert_eq!(hardware.writes, [0, 1]);
            hardware.finish(0);
            hardware.finish(1);
            assert!(matches!(
                owner.advance(&mut hardware, 3, 1000)?,
                Progress::Held(_)
            ));
        } else {
            assert_eq!(hardware.writes, [0]);
            assert_eq!(owner.advance(&mut hardware, 100, 1000), Err(Error::Timeout));
            assert_eq!(hardware.writes, [0]);
        }
    }
    Ok(())
}

#[test]
fn stale_completion_and_foreign_member_never_authorize_first_write() {
    let mut hardware = Hardware::new();
    let mut owner = Session::new(BOOTS);
    hardware.finish(1);
    assert_eq!(owner.advance(&mut hardware, 1, 100), Err(Error::Changed));
    assert_eq!(hardware.writes, [] as [usize; 0]);
    hardware.registers[1] = (4, 0x420);
    hardware.boots[1].generation = NonZeroU64::MIN.saturating_add(1);
    assert_eq!(owner.advance(&mut hardware, 2, 100), Err(Error::Foreign));
    assert_eq!(hardware.writes, [] as [usize; 0]);
}

#[test]
fn late_completion_does_not_extend_original_deadline() -> Result<(), Error<Access>> {
    let mut hardware = Hardware::new();
    let mut owner = Session::new(BOOTS);
    assert_eq!(owner.advance(&mut hardware, 1, 100)?, Progress::Waiting);
    assert_eq!(owner.advance(&mut hardware, 2, 500)?, Progress::Waiting);
    hardware.finish(0);
    hardware.finish(1);
    assert_eq!(owner.advance(&mut hardware, 100, 500), Err(Error::Timeout));
    assert_eq!(owner.verify(&mut hardware), Err(Error::Changed));
    assert_eq!(hardware.writes, [0, 1]);
    Ok(())
}

fn capture_pair(phase: &str) -> Result<[(u32, u32); 2], String> {
    let capture = include_str!("fixtures/wave7-wbm-parser-flush.txt");
    let mut result = [None; 2];
    for line in capture.lines().filter(|line| line.contains(phase)) {
        let member = usize::from(line.contains("member=soc@0:wifi"));
        let field = |key: &str| {
            let word = line
                .split_whitespace()
                .find_map(|field| field.strip_prefix(key))
                .ok_or_else(|| format!("missing {key}"))?;
            u32::from_str_radix(word, 16).map_err(|error| error.to_string())
        };
        if result[member]
            .replace((field("ctrl=")?, field("status=")?))
            .is_some()
        {
            return Err("duplicate member".into());
        }
    }
    let [Some(first), Some(second)] = result else {
        return Err("incomplete physical pair".into());
    };
    Ok([first, second])
}

#[test]
fn actual_mode20_parser_receipt_retains_completion_until_original_gate_loss() -> Result<(), String>
{
    let mut hardware = Hardware::new();
    hardware.registers = capture_pair("parser-flush-before ")?;
    let mut owner = Session::new(BOOTS);
    let advance = |owner: &mut Session, hardware: &mut Hardware, now| {
        owner
            .advance(hardware, now, 100)
            .map_err(|error| format!("{error:?}"))
    };
    assert_eq!(advance(&mut owner, &mut hardware, 1)?, Progress::Waiting);
    assert_eq!(advance(&mut owner, &mut hardware, 2)?, Progress::Waiting);
    assert_eq!(hardware.writes, [0, 1]);
    hardware.registers = capture_pair("parser-flush-result ")?;
    let Progress::Held(samples) = advance(&mut owner, &mut hardware, 3)? else {
        return Err("missing physical completion".into());
    };
    assert!(samples.iter().all(ParserCache::flush_complete));
    assert!(owner.held());
    hardware.registers = capture_pair("parser-flush-restore ")?;
    assert_eq!(owner.verify(&mut hardware), Err(Error::Lost));
    assert!(!owner.held());
    assert_eq!(hardware.writes, [0, 1]);
    Ok(())
}
