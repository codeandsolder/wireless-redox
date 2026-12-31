// SPDX-License-Identifier: GPL-2.0-only

use wireless_ath12k::{
    ppe_direct_switch::wlan_control::{Control, Error, Halt, Io},
    srng_hw::{Register, Space},
};

const CONVERSION: u32 = 0xa3_4094;
const TCL: u32 = 0xa4_4020;
const REQUEST: u32 = 0x400;
const DONE: u32 = 0x40000;
const GLOBAL: u32 = 0x100;
const SW6: u32 = 0x80;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Before,
    After,
    Lost,
}

struct Registers {
    conversion: u32,
    tcl: u32,
    writes: Vec<(u32, u32)>,
    fault: Option<(usize, Fault)>,
    access: usize,
}

impl Registers {
    const fn new(conversion: u32, tcl: u32) -> Self {
        Self {
            conversion,
            tcl,
            writes: Vec::new(),
            fault: None,
            access: 0,
        }
    }

    const fn inject(&mut self, step: usize, fault: Fault) {
        self.access = 0;
        self.fault = Some((step, fault));
    }

    fn next(&mut self) -> Option<Fault> {
        let step = self.access;
        self.access += 1;
        if self.fault.is_some_and(|(index, _)| index == step) {
            self.fault.take().map(|(_, fault)| fault)
        } else {
            None
        }
    }
}

impl Io for Registers {
    type Error = Fault;

    fn read(&mut self, register: Register) -> Result<u32, Fault> {
        assert_eq!(register.space, Space::Device);
        if let Some(fault) = self.next() {
            return Err(fault);
        }
        match register.offset {
            TCL => Ok(self.tcl),
            CONVERSION => Ok(self.conversion),
            _ => Err(Fault::Before),
        }
    }

    fn write(&mut self, register: Register, value: u32) -> Result<(), Fault> {
        assert_eq!(register.space, Space::Device);
        let fault = self.next();
        self.writes.push((register.offset, value));
        if fault == Some(Fault::Before) {
            return Err(Fault::Before);
        }
        if fault != Some(Fault::Lost) {
            match register.offset {
                // Acknowledgment is device-owned, not a writable request.
                TCL => self.tcl = (value & !DONE) | (self.tcl & DONE),
                CONVERSION => self.conversion = value,
                _ => return Err(Fault::Before),
            }
        }
        if fault == Some(Fault::After) {
            Err(Fault::After)
        } else {
            Ok(())
        }
    }
}

fn check<T>(result: Result<T, Error<Fault>>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn scopes_only_sw6_and_actual_tcl_request() -> Result<(), String> {
    for original in [0x100 | 0x56, 0x100 | 0xd6] {
        let mut io = Registers::new(original, 0x2003);
        let mut control = check(Control::claim(&mut io))?;
        assert_eq!(io.writes, []);
        assert_eq!(check(control.observe_halt(&mut io))?, Halt::NotRequested);
        check(control.enable(&mut io))?;
        assert_eq!(io.conversion, original | SW6);
        assert_eq!(io.tcl, 0x2003);
        assert_eq!(control.enable(&mut io), Err(Error::State));

        check(control.request_halt(&mut io))?;
        assert_eq!(io.tcl, 0x2403);
        assert_eq!(check(control.observe_halt(&mut io))?, Halt::Pending);
        io.tcl |= DONE;
        assert_eq!(check(control.observe_halt(&mut io))?, Halt::Acknowledged);
        // An external request loss cannot masquerade as an acknowledgment.
        io.tcl &= !REQUEST;
        assert_eq!(check(control.observe_halt(&mut io))?, Halt::Pending);
        assert_eq!(control.request_halt(&mut io), Err(Error::State));
        io.tcl &= !DONE;
        check(control.request_halt(&mut io))?;
        assert_eq!(check(control.observe_halt(&mut io))?, Halt::Pending);
        io.tcl |= DONE;
        assert_eq!(check(control.observe_halt(&mut io))?, Halt::Acknowledged);

        // Independent unrelated fields changed during the node lifetime.
        io.conversion |= 0x20;
        io.tcl |= 0x1000;
        check(control.restore(&mut io))?;
        assert_eq!(io.conversion, original | 0x20);
        assert_eq!(io.tcl, 0x3003 | DONE);
        assert_eq!(check(control.observe_halt(&mut io))?, Halt::NotRequested);
        // A subsequent owner cannot use a stale hardware acknowledgment.
        assert!(matches!(Control::claim(&mut io), Err(Error::State)));
        io.tcl &= !DONE;
        check(Control::claim(&mut io))?;
    }
    Ok(())
}

#[test]
fn rejects_inherited_halt_or_disabled_global_without_writes() {
    for (conversion, tcl) in [
        (0x7e, 0),
        (GLOBAL, REQUEST),
        (GLOBAL, DONE),
        (GLOBAL, REQUEST | DONE),
    ] {
        let mut io = Registers::new(conversion, tcl);
        assert!(matches!(Control::claim(&mut io), Err(Error::State)));
        assert_eq!(io.writes, []);
    }
}

#[test]
fn ambiguous_enable_and_halt_preserve_original_restoration() -> Result<(), String> {
    for step in 0..3 {
        for fault in [Fault::Before, Fault::After, Fault::Lost] {
            let mut io = Registers::new(0x15e, 0x13);
            let mut control = check(Control::claim(&mut io))?;
            io.inject(step, fault);
            assert!(control.enable(&mut io).is_err());
            // Shutdown remains possible even after a failed enable.
            io.inject(step, fault);
            assert!(control.request_halt(&mut io).is_err());
            // A post-write fault still leaves the real request set;
            // observation is based on both hardware bits, not return status.
            assert_ne!(check(control.observe_halt(&mut io))?, Halt::Acknowledged);
            check(control.request_halt(&mut io))?;
            assert_eq!(io.tcl & REQUEST, REQUEST);
            io.tcl |= DONE;
            assert_eq!(check(control.observe_halt(&mut io))?, Halt::Acknowledged);
            check(control.restore(&mut io))?;
            assert_eq!(io.conversion, 0x15e);
            assert_eq!(io.tcl & !DONE, 0x13);
        }
    }
    Ok(())
}

#[test]
fn partial_restore_retries_only_original_owned_bits() -> Result<(), String> {
    for step in 0..6 {
        for fault in [Fault::Before, Fault::After, Fault::Lost] {
            let mut io = Registers::new(0x17e, 0x5);
            let mut control = check(Control::claim(&mut io))?;
            check(control.enable(&mut io))?;
            check(control.request_halt(&mut io))?;
            io.tcl |= DONE;
            io.inject(step, fault);
            assert!(control.restore(&mut io).is_err());
            io.conversion |= 0x4000;
            io.tcl |= 0x800;
            check(control.restore(&mut io))?;
            assert_eq!(io.conversion, 0x417e);
            assert_eq!(io.tcl, DONE | 0x805);
            let count = io.writes.len();
            check(control.restore(&mut io))?;
            assert_eq!(io.writes.len(), count);
        }
    }
    Ok(())
}

#[test]
fn same_boot_recovery_preserves_conversion_undo_and_releases_only_original_halt()
-> Result<(), String> {
    let mut io = Registers::new(0x15e, 0x13);
    let mut control = check(Control::claim(&mut io))?;
    check(control.enable(&mut io))?;
    for _ in 0..2 {
        check(control.request_halt(&mut io))?;
        assert_eq!(control.recover_conversion(&mut io), Err(Error::State));
        io.tcl |= DONE;
        // Firmware reconstructed the ordinary conversion word.
        io.conversion = 0x415e;
        check(control.recover_conversion(&mut io))?;
        assert_eq!(io.conversion, 0x41de);
        check(control.resume(&mut io))?;
        assert_eq!(io.tcl, DONE | 0x13);
        assert_eq!(io.conversion, 0x41de);
        assert_eq!(control.resume(&mut io), Err(Error::State));
        io.tcl &= !DONE;
    }
    check(control.restore(&mut io))?;
    assert_eq!(io.conversion, 0x415e);
    assert_eq!(io.tcl, 0x13);
    Ok(())
}

#[test]
fn retained_restart_rejects_lost_halt_or_conversion() -> Result<(), String> {
    for mode in 0..3 {
        let mut io = Registers::new(0x15e, 0x13);
        let mut control = check(Control::claim(&mut io))?;
        check(control.enable(&mut io))?;
        check(control.request_halt(&mut io))?;
        io.tcl |= DONE;
        check(control.recover_conversion(&mut io))?;
        match mode {
            0 => io.tcl &= !REQUEST,
            1 => io.tcl &= !DONE,
            _ => io.conversion &= !SW6,
        }
        let count = io.writes.len();
        assert_eq!(control.resume(&mut io), Err(Error::State));
        assert_eq!(io.writes.len(), count);
        check(control.restore(&mut io))?;
        assert_eq!(io.conversion, 0x15e);
    }
    Ok(())
}
