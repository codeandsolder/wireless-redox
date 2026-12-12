// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::tcl_halt::{Error, Session},
    srng_hw::{ReadError, Register, Space, stop::Io},
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const CONTROL: Register = Register {
    space: Space::Device,
    offset: 0x00a4_4020,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteDisposition {
    Apply,
    Ignore,
    Uncertain,
}

struct Model {
    boot: BootIdentity,
    control: u32,
    writes: Vec<u32>,
    waits: usize,
    hardware_mask: u32,
    idle: bool,
    ack: bool,
    disposition: WriteDisposition,
}

impl Model {
    const fn new(hardware_mask: u32) -> Self {
        Self {
            boot: BOOT,
            control: 0x0800_0004,
            writes: Vec::new(),
            waits: 0,
            hardware_mask,
            idle: true,
            ack: true,
            disposition: WriteDisposition::Apply,
        }
    }
}

impl Io for Model {
    type Error = &'static str;

    fn boot(&self) -> BootIdentity {
        self.boot
    }

    fn read(&mut self, register: Register) -> Result<u32, Self::Error> {
        assert_eq!(register, CONTROL);
        Ok(self.control)
    }

    fn write(&mut self, register: Register, value: u32) -> Result<(), Self::Error> {
        assert_eq!(register, CONTROL);
        self.writes.push(value);
        if self.disposition != WriteDisposition::Ignore {
            self.control = (self.control & !self.hardware_mask) | (value & self.hardware_mask);
        }
        if self.disposition == WriteDisposition::Uncertain {
            Err("uncertain write")
        } else {
            Ok(())
        }
    }

    fn wait(&mut self, micros: u32) {
        assert_eq!(micros, 10);
        self.waits += 1;
        if self.ack {
            self.control |= (self.control & self.hardware_mask) << 8;
        }
        if self.idle {
            self.control |= 1 << 19;
        }
    }
}

#[test]
fn chip_specific_requests_preserve_unrelated_control_and_wait_for_hardware() {
    for (chip, mask) in [(Chip::Ipq5332, 0x378), (Chip::Qcn6432, 0x778)] {
        let mut io = Model::new(mask);
        let mut session = Session::new(BOOT, chip);
        assert_eq!(session.request(&mut io), Err(Error::NotPrepared));
        assert_eq!(session.prepare(&mut io), Ok(()));
        assert_eq!(io.writes, [] as [u32; 0]);
        assert_eq!(session.request(&mut io), Ok(()));
        assert_eq!(io.writes, [0x0800_0004 | mask]);
        assert_eq!(session.verify_held(&mut io), Err(Error::Busy));
        assert_eq!(session.wait_held(&mut io), Ok(()));
        assert_eq!(io.waits, 1);
        assert_eq!(session.verify_held(&mut io), Ok(()));
        assert_eq!(session.prepare(&mut io), Ok(()));
        assert_eq!(session.request(&mut io), Ok(()));
        assert_eq!(io.writes.len(), 1);
        assert_eq!(io.control, 0x0808_0004 | mask | (mask << 8));
    }
}

#[test]
fn idle_and_every_ack_are_independently_required() {
    for missing_idle in [true, false] {
        let mut io = Model::new(0x778);
        io.idle = !missing_idle;
        io.ack = missing_idle;
        let mut session = Session::new(BOOT, Chip::Qcn6432);
        assert_eq!(session.prepare(&mut io), Ok(()));
        assert_eq!(session.request(&mut io), Ok(()));
        assert_eq!(session.wait_held(&mut io), Err(Error::Timeout));
        assert_eq!(io.waits, 999);
        io.idle = true;
        io.ack = true;
        assert_eq!(session.wait_held(&mut io), Ok(()));
        assert_eq!(session.verify_held(&mut io), Ok(()));
        io.control &= !(1 << 18);
        assert_eq!(session.verify_held(&mut io), Err(Error::Busy));
        io.control |= 1 << 18;
        io.control &= !(1 << 10);
        assert_eq!(session.verify_held(&mut io), Err(Error::UnexpectedAck));
    }
}

#[test]
fn invalid_preflight_never_writes_and_retry_does_not_forget_requests() {
    let mut io = Model::new(0x378);
    let mut session = Session::new(BOOT, Chip::Ipq5332);
    io.control = 0x800;
    assert_eq!(session.prepare(&mut io), Err(Error::UnexpectedAck));
    assert_eq!(session.request(&mut io), Err(Error::NotPrepared));
    io.control = u32::MAX;
    assert_eq!(
        session.prepare(&mut io),
        Err(Error::Read(ReadError::Unavailable(CONTROL)))
    );
    io.control = 8;
    assert_eq!(session.prepare(&mut io), Ok(()));
    io.control = 0;
    assert_eq!(session.prepare(&mut io), Err(Error::RequestLost));
    assert_eq!(session.request(&mut io), Err(Error::NotPrepared));
    io.boot.generation = NonZeroU64::MIN.saturating_add(1);
    assert_eq!(session.prepare(&mut io), Err(Error::Foreign));
    assert_eq!(io.writes, [] as [u32; 0]);
}

#[test]
fn lost_or_uncertain_write_cannot_authorize_held_state() {
    let mut io = Model::new(0x778);
    let mut session = Session::new(BOOT, Chip::Qcn6432);
    assert_eq!(session.prepare(&mut io), Ok(()));
    io.disposition = WriteDisposition::Ignore;
    assert_eq!(session.request(&mut io), Err(Error::RequestLost));
    assert_eq!(session.verify_held(&mut io), Err(Error::NotPrepared));
    io.disposition = WriteDisposition::Uncertain;
    assert_eq!(
        session.request(&mut io),
        Err(Error::Write("uncertain write"))
    );
    assert_eq!(session.verify_held(&mut io), Err(Error::NotPrepared));
    io.disposition = WriteDisposition::Apply;
    assert_eq!(session.prepare(&mut io), Ok(()));
    assert_eq!(session.request(&mut io), Ok(()));
    assert_eq!(session.wait_held(&mut io), Ok(()));
    assert_eq!(io.writes.len(), 2);
}
