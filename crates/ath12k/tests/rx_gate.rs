// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use std::collections::BTreeMap;
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::rx_gate::{Error, Session, Stage},
    srng_hw::{ReadError, Register, Space, stop::Io},
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const LINK: u32 = 0x00a3_4020;
const RELEASE: u32 = 0x00a3_4014;
const REO: u32 = 0x00a3_8000;
const REO_MISC: u32 = 0x00a3_80a8;
const LINK_STATUS: u32 = 0x00a3_4050;
const RELEASE_STATUS: u32 = 0x00a3_4034;
const PD1_REO_STATUS: u32 = 0x00a3_a0a4;
const PD2_REO_STATUS: u32 = 0x00a3_a0ac;

struct Model {
    words: BTreeMap<u32, u32>,
    boot: BootIdentity,
    writes: Vec<(u32, u32)>,
    waits: Vec<u32>,
    clear_on_wait: Option<u32>,
    uncertain_write: Option<u32>,
    ignored_write: Option<u32>,
}

impl Model {
    fn captured(chip: Chip) -> Result<Self, &'static str> {
        let member = match chip {
            Chip::Ipq5332 => "member=c000000.wifi",
            Chip::Qcn6432 => "member=soc@0:wifi",
        };
        let mut words = BTreeMap::new();
        for line in include_str!("fixtures/wave7-rx-gate-capture.txt").lines() {
            if !line.starts_with(member) {
                continue;
            }
            let mut fields = line.split_whitespace().skip(1);
            let register = fields
                .next()
                .and_then(|field| field.strip_prefix("register="))
                .ok_or("missing register")?;
            let value = fields
                .next()
                .and_then(|field| field.strip_prefix("value="))
                .ok_or("missing value")?;
            let register = u32::from_str_radix(register, 16).map_err(|_| "invalid register")?;
            let value = u32::from_str_radix(value, 16).map_err(|_| "invalid value")?;
            if words.insert(register, value).is_some() {
                return Err("duplicate register");
            }
        }
        if words.len() != 31 {
            return Err("incomplete original receipt");
        }
        Ok(Self {
            words,
            boot: BOOT,
            writes: Vec::new(),
            waits: Vec::new(),
            clear_on_wait: None,
            uncertain_write: None,
            ignored_write: None,
        })
    }

    fn set(&mut self, offset: u32, value: u32) {
        assert!(self.words.insert(offset, value).is_some());
    }
}

impl Io for Model {
    type Error = &'static str;

    fn boot(&self) -> BootIdentity {
        self.boot
    }

    fn read(&mut self, register: Register) -> Result<u32, Self::Error> {
        assert_eq!(register.space, Space::Device);
        self.words.get(&register.offset).copied().ok_or("missing")
    }

    fn write(&mut self, register: Register, value: u32) -> Result<(), Self::Error> {
        assert_eq!(register.space, Space::Device);
        self.writes.push((register.offset, value));
        if self.ignored_write != Some(register.offset) {
            self.set(register.offset, value);
        }
        if self.uncertain_write == Some(register.offset) {
            Err("uncertain write")
        } else {
            Ok(())
        }
    }

    fn wait(&mut self, micros: u32) {
        self.waits.push(micros);
        if let Some(register) = self.clear_on_wait.take() {
            if register == REO_MISC {
                let misc = self.words[&register];
                self.set(register, misc | 0x80);
            } else {
                self.set(register, 0);
            }
        }
    }
}

fn stop_all(session: &mut Session, io: &mut Model) {
    assert_eq!(session.prepare(io), Ok(()));
    for stage in Stage::ALL {
        assert_eq!(session.stop(io, stage), Ok(()));
    }
    assert_eq!(session.verify_held(io), Ok(()));
}

#[test]
fn captured_firmware_rings_are_retained_instead_of_emptied_or_reset() -> Result<(), &'static str> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let mut io = Model::captured(chip)?;
        let mut session = Session::new(BOOT, chip);
        let mut expected = io.words.clone();
        assert_eq!(expected[&0x00a3_7098], 0x70);
        assert_eq!(expected[&0x00a3_709c], 0);
        stop_all(&mut session, &mut io);
        assert_eq!(
            io.writes,
            [
                (LINK, 3),
                (RELEASE, 0x1e),
                (REO, 0x007b_f10d),
                (REO_MISC, 0x83)
            ]
        );
        expected.extend(io.writes.iter().copied());
        assert_eq!(io.words, expected);
        assert_eq!(io.waits, [] as [u32; 0]);
        stop_all(&mut session, &mut io);
        assert_eq!(io.writes.len(), 4);
    }
    Ok(())
}

#[test]
fn cannot_skip_stages_or_continue_while_previous_gate_is_active() -> Result<(), &'static str> {
    let mut io = Model::captured(Chip::Ipq5332)?;
    let mut session = Session::new(BOOT, Chip::Ipq5332);
    assert_eq!(
        session.stop(&mut io, Stage::LinkSupply),
        Err(Error::Order(Stage::LinkSupply))
    );
    assert_eq!(session.prepare(&mut io), Ok(()));
    assert_eq!(
        session.stop(&mut io, Stage::ReleaseInput),
        Err(Error::Order(Stage::ReleaseInput))
    );
    assert_eq!(io.writes, [] as [(u32, u32); 0]);
    io.set(LINK_STATUS, 0x10);
    assert_eq!(
        session.stop(&mut io, Stage::LinkSupply),
        Err(Error::Timeout(Stage::LinkSupply))
    );
    assert_eq!(io.waits.len(), 999);
    assert!(io.waits.iter().all(|&delay| delay == 4));
    assert_eq!(
        session.stop(&mut io, Stage::ReleaseInput),
        Err(Error::Order(Stage::ReleaseInput))
    );
    io.clear_on_wait = Some(LINK_STATUS);
    assert_eq!(session.stop(&mut io, Stage::LinkSupply), Ok(()));
    assert_eq!(io.writes, [(LINK, 3)]);
    io.set(LINK_STATUS, 0x10);
    assert_eq!(
        session.stop(&mut io, Stage::ReleaseInput),
        Err(Error::Busy(Stage::LinkSupply))
    );
    assert_eq!(io.writes, [(LINK, 3)]);
    Ok(())
}

#[test]
fn each_chip_requires_its_own_receive_status_and_the_local_ring_idle() -> Result<(), &'static str> {
    for (chip, status, other) in [
        (Chip::Ipq5332, PD1_REO_STATUS, PD2_REO_STATUS),
        (Chip::Qcn6432, PD2_REO_STATUS, PD1_REO_STATUS),
    ] {
        let mut io = Model::captured(chip)?;
        let mut session = Session::new(BOOT, chip);
        assert_eq!(session.prepare(&mut io), Ok(()));
        assert_eq!(session.stop(&mut io, Stage::LinkSupply), Ok(()));
        io.set(RELEASE_STATUS, 0x20);
        io.clear_on_wait = Some(RELEASE_STATUS);
        assert_eq!(session.stop(&mut io, Stage::ReleaseInput), Ok(()));
        assert_eq!(io.waits, [50]);
        io.set(status, 4);
        io.set(other, 4);
        io.set(REO_MISC, 0x43);
        assert_eq!(
            session.stop(&mut io, Stage::ReoReceive),
            Err(Error::Timeout(Stage::ReoReceive))
        );
        assert_eq!(io.words[&REO_MISC], 3);
        assert_eq!(io.writes.last(), Some(&(REO_MISC, 3)));
        io.set(status, 0);
        assert_eq!(
            session.stop(&mut io, Stage::ReoReceive),
            Err(Error::Timeout(Stage::ReoReceive))
        );
        io.clear_on_wait = Some(REO_MISC);
        assert_eq!(session.stop(&mut io, Stage::ReoReceive), Ok(()));
        assert_eq!(io.writes.len(), 4);
        assert_eq!(session.verify_held(&mut io), Ok(()));
        assert_eq!(io.words[&other], 4);
    }
    Ok(())
}

#[test]
fn uncertain_write_and_retry_never_forget_original_geometry_or_held_gates()
-> Result<(), &'static str> {
    let mut io = Model::captured(Chip::Ipq5332)?;
    let mut session = Session::new(BOOT, Chip::Ipq5332);
    assert_eq!(session.prepare(&mut io), Ok(()));
    io.uncertain_write = Some(LINK);
    assert_eq!(
        session.stop(&mut io, Stage::LinkSupply),
        Err(Error::Write("uncertain write"))
    );
    assert_eq!(
        session.stop(&mut io, Stage::ReleaseInput),
        Err(Error::Order(Stage::ReleaseInput))
    );
    io.uncertain_write = None;
    assert_eq!(session.prepare(&mut io), Ok(()));
    assert_eq!(session.stop(&mut io, Stage::LinkSupply), Ok(()));
    assert_eq!(io.writes.len(), 1);
    io.ignored_write = Some(RELEASE);
    assert_eq!(
        session.stop(&mut io, Stage::ReleaseInput),
        Err(Error::Reenabled(Stage::ReleaseInput))
    );
    io.ignored_write = None;
    assert_eq!(session.stop(&mut io, Stage::ReleaseInput), Ok(()));
    io.set(0x00a3_8098, 0x4c67_d404);
    assert_eq!(
        session.prepare(&mut io),
        Err(Error::Geometry(Stage::ReoReceive))
    );
    io.set(0x00a3_8098, 0x4c67_d400);
    assert_eq!(session.prepare(&mut io), Ok(()));
    assert_eq!(session.stop(&mut io, Stage::ReoReceive), Ok(()));
    io.set(LINK, 0x13);
    assert_eq!(
        session.verify_held(&mut io),
        Err(Error::Reenabled(Stage::LinkSupply))
    );
    assert_eq!(
        session.prepare(&mut io),
        Err(Error::Reenabled(Stage::LinkSupply))
    );
    Ok(())
}

#[test]
fn invalid_preflight_never_writes_and_original_boot_is_mandatory() -> Result<(), &'static str> {
    let mut io = Model::captured(Chip::Qcn6432)?;
    let mut session = Session::new(BOOT, Chip::Qcn6432);
    io.set(0x00a3_7098, 0x71);
    assert_eq!(
        session.prepare(&mut io),
        Err(Error::Geometry(Stage::LinkSupply))
    );
    io.set(0x00a3_7098, 0x70);
    io.set(RELEASE_STATUS, u32::MAX);
    assert_eq!(
        session.prepare(&mut io),
        Err(Error::Read(ReadError::Unavailable(Register {
            space: Space::Device,
            offset: RELEASE_STATUS,
        })))
    );
    io.set(RELEASE_STATUS, 0);
    assert_eq!(session.prepare(&mut io), Ok(()));
    io.boot.generation = NonZeroU64::MIN.saturating_add(1);
    assert_eq!(
        session.stop(&mut io, Stage::LinkSupply),
        Err(Error::Foreign)
    );
    assert_eq!(io.writes, [] as [(u32, u32); 0]);
    Ok(())
}

#[test]
fn paired_stage_barrier_detects_lost_peer_state_before_following_stage() -> Result<(), &'static str>
{
    let mut first = Model::captured(Chip::Ipq5332)?;
    let mut second = Model::captured(Chip::Qcn6432)?;
    second.boot.device = NonZeroU64::MIN.saturating_add(1);
    let mut a = Session::new(first.boot, Chip::Ipq5332);
    let mut b = Session::new(second.boot, Chip::Qcn6432);
    assert_eq!(a.prepare(&mut first), Ok(()));
    assert_eq!(b.prepare(&mut second), Ok(()));
    assert_eq!(a.stop(&mut first, Stage::LinkSupply), Ok(()));
    assert_eq!(
        b.verify_through(&mut second, Stage::LinkSupply),
        Err(Error::Order(Stage::LinkSupply))
    );
    assert_eq!(b.stop(&mut second, Stage::LinkSupply), Ok(()));
    assert_eq!(b.verify_through(&mut second, Stage::LinkSupply), Ok(()));
    first.set(LINK_STATUS, 0x10);
    assert_eq!(
        a.verify_through(&mut first, Stage::LinkSupply),
        Err(Error::Busy(Stage::LinkSupply))
    );
    assert_eq!(first.writes, [(LINK, 3)]);
    assert_eq!(second.writes, [(LINK, 3)]);
    first.set(LINK_STATUS, 0);
    assert_eq!(a.verify_through(&mut first, Stage::LinkSupply), Ok(()));
    assert_eq!(b.verify_through(&mut second, Stage::LinkSupply), Ok(()));
    assert_eq!(a.stop(&mut first, Stage::ReleaseInput), Ok(()));
    assert_eq!(b.stop(&mut second, Stage::ReleaseInput), Ok(()));
    assert_eq!(a.verify_through(&mut first, Stage::ReleaseInput), Ok(()));
    assert_eq!(b.verify_through(&mut second, Stage::ReleaseInput), Ok(()));
    Ok(())
}
