// SPDX-License-Identifier: GPL-2.0-only
use std::collections::BTreeMap;
use wireless_mt7925::mmio::{self, Address, Error, Io, Mapping, MappingError, Registers};

const BAR: u64 = 0x20_0000;
const L1: u32 = 0x15_5024;
const L2: u32 = 0x120;
const WINDOW: u32 = 0x13_0000;
const OLD_L1: u32 = 0x0000_abcd;
const OLD_L2: u32 = 0x8765_4320;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Read(u32),
    Write(u32, u32),
}

#[derive(Debug)]
struct Mock {
    events: Vec<Event>,
    registers: BTreeMap<u32, u32>,
    fail_at: Option<usize>,
    wrong_read_at: Option<usize>,
}

impl Mock {
    fn new() -> Self {
        Self {
            events: Vec::new(),
            registers: BTreeMap::from([
                (L1, OLD_L1),
                (L2, OLD_L2),
                (WINDOW, 0x1234),
                (WINDOW + 0x44, 0xf0f0),
            ]),
            fail_at: None,
            wrong_read_at: None,
        }
    }

    fn record(&mut self, event: Event) -> Result<(), usize> {
        let index = self.events.len();
        self.events.push(event);
        if self.fail_at == Some(index) {
            Err(index)
        } else {
            Ok(())
        }
    }
}

impl Io for Mock {
    type Error = usize;

    fn read32(&mut self, offset: u32) -> Result<u32, usize> {
        let index = self.events.len();
        self.record(Event::Read(offset))?;
        let value = self.registers.get(&offset).copied().unwrap_or_default();
        Ok(if self.wrong_read_at == Some(index) {
            !value
        } else {
            value
        })
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), usize> {
        // Model ambiguous write failure: the device may have received it.
        self.registers.insert(offset, value);
        self.record(Event::Write(offset, value))
    }
}

#[test]
fn mappings_and_aperture_boundaries() {
    for (address, expected) in [
        (Address::Bar(0xd_4300), Mapping::Direct(0xd_4300)),
        (Address::Physical(0x7c02_4300), Mapping::Direct(0xd_4300)),
        (Address::Physical(0x820e_03fc), Mapping::Direct(0x2_03fc)),
        (
            Address::Physical(0x820e_0400),
            Mapping::Level2 {
                address: 0x820e_0400,
            },
        ),
        (Address::Physical(0x820e_1000), Mapping::Direct(0x2_0400)),
        (
            Address::Physical(0x1800_fffc),
            Mapping::Level1 {
                selector: 0x1800_0000,
                offset: 0x13_fffc,
            },
        ),
        (
            Address::Physical(0x18bf_fffc),
            Mapping::Level1 {
                selector: 0x18bf_0000,
                offset: 0x13_fffc,
            },
        ),
        (
            Address::Physical(0x18c0_0000),
            Mapping::Level2 {
                address: 0x18c0_0000,
            },
        ),
        (
            Address::Physical(0x77ff_fffc),
            Mapping::Level1 {
                selector: 0x77ff_0000,
                offset: 0x13_fffc,
            },
        ),
        (
            Address::Physical(0x7800_0000),
            Mapping::Level2 {
                address: 0x7800_0000,
            },
        ),
        (
            Address::Physical(0x7c3f_fffc),
            Mapping::Level1 {
                selector: 0x7c3f_0000,
                offset: 0x13_fffc,
            },
        ),
        (
            Address::Physical(0x7c40_0000),
            Mapping::Level2 {
                address: 0x7c40_0000,
            },
        ),
        (Address::Physical(0x7002_0044), Mapping::Direct(0x1f_0044)),
        (Address::Physical(0x7c50_0000), Mapping::Direct(0x6_0000)),
        (Address::Physical(0x7c69_fffc), Mapping::Direct(0x1f_fffc)),
    ] {
        assert_eq!(mmio::map(address, BAR), Ok(expected));
    }
    assert_eq!(
        mmio::map(Address::Physical(0x7c6a_0000), BAR),
        Err(MappingError::OutsideBar)
    );
    assert_eq!(
        mmio::map(Address::Bar(0x20_0000), BAR),
        Err(MappingError::OutsideBar)
    );
    assert_eq!(
        mmio::map(Address::Bar(0x1f_fffc), BAR - 1),
        Err(MappingError::OutsideBar)
    );
    assert_eq!(
        mmio::map(Address::Bar(1), BAR),
        Err(MappingError::Alignment)
    );
    assert_eq!(
        mmio::map(Address::Physical(0xffff_ffff), BAR),
        Err(MappingError::Alignment)
    );
    assert_eq!(
        mmio::map(Address::Physical(0x1800_0000), u64::from(L1)),
        Err(MappingError::OutsideBar)
    );
    for address in [
        Address::Bar(L1),
        Address::Bar(L2),
        Address::Bar(WINDOW),
        Address::Bar(WINDOW + 0xfffc),
        Address::Physical(0x830c_0120),
        Address::Physical(0x7c5d_0000),
    ] {
        assert_eq!(mmio::map(address, BAR), Err(MappingError::RemapOwned));
    }
}

#[test]
fn level1_update_is_one_scoped_transaction() -> Result<(), Error<usize>> {
    let mut regs = Registers::new(Mock::new(), BAR);
    assert_eq!(
        regs.update(Address::Physical(0x1800_0044), 0xff, 0x12)?,
        0xf012
    );
    assert!(!regs.is_faulted());
    let backend = regs.into_backend();
    assert_eq!(
        backend.events,
        [
            Event::Read(L1),
            Event::Write(L1, 0x1800_abcd),
            Event::Read(L1),
            Event::Read(WINDOW + 0x44),
            Event::Write(WINDOW + 0x44, 0xf012),
            Event::Write(L1, OLD_L1),
            Event::Read(L1),
        ]
    );
    assert_eq!(backend.registers.get(&L1), Some(&OLD_L1));
    assert_eq!(backend.registers.get(&L2), Some(&OLD_L2));
    Ok(())
}

#[test]
fn level2_restore_reads_the_correct_selector_and_preserves_zero() -> Result<(), Error<usize>> {
    let mut backend = Mock::new();
    backend.registers.insert(L1, 0);
    backend.registers.insert(L2, 0);
    let mut regs = Registers::new(backend, BAR);
    let address = Address::Physical(0x820e_0400);
    assert_eq!(regs.read(address)?, 0x1234);
    let backend = regs.into_backend();
    assert_eq!(
        backend.events,
        [
            Event::Read(L1),
            Event::Read(L2),
            Event::Write(L1, 0x1850_0000),
            Event::Read(L1),
            Event::Write(L2, 0x820e_0400),
            Event::Read(L2),
            Event::Read(WINDOW),
            Event::Write(L2, 0),
            Event::Read(L2),
            Event::Write(L1, 0),
            Event::Read(L1),
        ]
    );
    assert_eq!(backend.registers.get(&L1), Some(&0));
    assert_eq!(backend.registers.get(&L2), Some(&0));
    Ok(())
}

#[test]
fn every_level2_bus_failure_preserves_or_faults_mapping() {
    for fail_at in 0..11 {
        let mut backend = Mock::new();
        backend.fail_at = Some(fail_at);
        let mut regs = Registers::new(backend, BAR);
        assert!(regs.read(Address::Physical(0x820e_0400)).is_err());
        let faulted = regs.is_faulted();
        assert_eq!(faulted, fail_at >= 7);
        if faulted {
            assert_eq!(regs.read(Address::Bar(0x2000)), Err(Error::Faulted));
        }
        let backend = regs.into_backend();
        assert_eq!(backend.registers.get(&L1), Some(&OLD_L1));
        assert_eq!(backend.registers.get(&L2), Some(&OLD_L2));
    }
}

#[test]
fn remap_readback_failure_skips_target_and_restores() {
    for wrong_read_at in [3, 5] {
        let mut backend = Mock::new();
        backend.wrong_read_at = Some(wrong_read_at);
        let mut regs = Registers::new(backend, BAR);
        assert!(matches!(
            regs.read(Address::Physical(0x820e_0400)),
            Err(Error::SelectMismatch { .. })
        ));
        assert!(!regs.is_faulted());
        let backend = regs.into_backend();
        assert!(!backend.events.contains(&Event::Read(WINDOW)));
        assert_eq!(backend.registers.get(&L1), Some(&OLD_L1));
        assert_eq!(backend.registers.get(&L2), Some(&OLD_L2));
    }
    for wrong_read_at in [8, 10] {
        let mut backend = Mock::new();
        backend.wrong_read_at = Some(wrong_read_at);
        let mut regs = Registers::new(backend, BAR);
        assert!(matches!(
            regs.read(Address::Physical(0x820e_0400)),
            Err(Error::RestoreMismatch { .. })
        ));
        assert!(regs.is_faulted());
    }
}

#[test]
fn direct_access_does_not_change_remap() -> Result<(), Error<usize>> {
    let mut regs = Registers::new(Mock::new(), BAR);
    assert_eq!(
        regs.update(Address::Bar(0x2000), 0xff, 0x100),
        Err(Error::ValueOutsideMask)
    );
    regs.write(Address::Physical(0x5400_0000), 0xdead_beef)?;
    assert_eq!(regs.read(Address::Bar(0x2000))?, 0xdead_beef);
    assert_eq!(
        regs.into_backend().events,
        [Event::Write(0x2000, 0xdead_beef), Event::Read(0x2000)]
    );
    Ok(())
}

// Resolve the actual aperture through the currently selected address.
// Unlike the ordinary trace fixture this catches reads or writes routed
// through stale L1/L2 state, including between different mapping classes.
struct Mapped {
    inner: Mock,
    physical: BTreeMap<u32, u32>,
}

impl Mapped {
    fn new() -> Self {
        Self {
            inner: Mock::new(),
            physical: BTreeMap::new(),
        }
    }

    fn target(&self, offset: u32) -> Option<u32> {
        if !(WINDOW..WINDOW + 0x1_0000).contains(&offset) {
            return None;
        }
        let base = self.inner.registers[&L1] & 0xffff_0000;
        Some(if base == 0x1850_0000 && offset == WINDOW {
            self.inner.registers[&L2]
        } else {
            base + offset - WINDOW
        })
    }
}

impl Io for Mapped {
    type Error = usize;

    fn read32(&mut self, offset: u32) -> Result<u32, usize> {
        if let Some(target) = self.target(offset) {
            self.inner.record(Event::Read(offset))?;
            Ok(self.physical.get(&target).copied().unwrap_or_default())
        } else {
            self.inner.read32(offset)
        }
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), usize> {
        if let Some(target) = self.target(offset) {
            self.physical.insert(target, value);
            self.inner.record(Event::Write(offset, value))
        } else {
            self.inner.write32(offset, value)
        }
    }
}

const A: Address = Address::Physical(0x830a_5e50);
const B: Address = Address::Physical(0x830a_5e54);
const C: Address = Address::Physical(0x1800_0044);
const D: Address = Address::Physical(0x820e_5060);

fn mixed(regs: &mut Registers<Mapped>) -> Result<[u32; 4], Error<usize>> {
    regs.write(A, 0x1234)?;
    regs.write(B, 0x5678)?;
    regs.write(C, 0x9abc)?;
    regs.write(D, 0xdef0)?;
    regs.update(A, 0xff, 0xff)?;
    Ok([regs.read(A)?, regs.read(B)?, regs.read(C)?, regs.read(D)?])
}

#[test]
fn scoped_mappings_preserve_actual_targets_and_reduce_selector_traffic() -> Result<(), Error<usize>>
{
    let mut regular = Registers::new(Mapped::new(), BAR);
    let mut scoped = Registers::new(Mapped::new(), BAR);
    assert_eq!(mixed(&mut regular)?, [0x12ff, 0x5678, 0x9abc, 0xdef0]);
    assert_eq!(scoped.scoped(mixed)?, [0x12ff, 0x5678, 0x9abc, 0xdef0]);
    let regular = regular.into_backend();
    let scoped = scoped.into_backend();
    assert_eq!(scoped.physical, regular.physical);
    assert_eq!(scoped.inner.registers, regular.inner.registers);
    assert_eq!(scoped.inner.registers[&L1], OLD_L1);
    assert_eq!(scoped.inner.registers[&L2], OLD_L2);
    // Compare bus traffic for the same real mixed mapping workload.
    assert!(scoped.inner.events.len() < regular.inner.events.len() * 2 / 3);
    Ok(())
}

#[test]
fn scoped_bus_failures_restore_or_fault_without_losing_original_mapping() -> Result<(), Error<usize>>
{
    let mut complete = Registers::new(Mapped::new(), BAR);
    complete.scoped(mixed)?;
    let complete = complete.into_backend();
    let total = complete.inner.events.len();
    // Every injected access failure, including a possibly-applied
    // selector write, must restore the original or close register use.
    for index in 0..total {
        let mut bus = Mapped::new();
        bus.inner.fail_at = Some(index);
        let mut regs = Registers::new(bus, BAR);
        assert!(regs.scoped(mixed).is_err());
        let faulted = regs.is_faulted();
        if faulted {
            assert_eq!(regs.read(D), Err(Error::Faulted));
        }
        let bus = regs.into_backend();
        assert_eq!(bus.inner.registers[&L1], OLD_L1);
        assert_eq!(bus.inner.registers[&L2], OLD_L2);
    }
    Ok(())
}

#[test]
fn scoped_rejects_bad_nested_selection_and_restores_after_caught_failure()
-> Result<(), Error<usize>> {
    let mut bus = Mapped::new();
    // First L2 selector readback reports the wrong address.
    bus.inner.wrong_read_at = Some(5);
    let mut regs = Registers::new(bus, BAR);
    regs.scoped(|regs| {
        assert!(matches!(
            regs.write(A, 0x1234),
            Err(Error::SelectMismatch { .. })
        ));
        // A caught error cannot leave a valid cached selection.
        regs.write(A, 0x5678)?;
        assert_eq!(regs.read(A)?, 0x5678);
        assert_eq!(regs.scoped(|regs| regs.read(B)), Err(Error::ScopeActive));
        Ok::<_, Error<usize>>(())
    })?;
    let bus = regs.into_backend();
    assert_eq!(bus.physical.len(), 1);
    assert_eq!(bus.physical.get(&0x830a_5e50), Some(&0x5678));
    assert_eq!(bus.inner.registers[&L1], OLD_L1);
    assert_eq!(bus.inner.registers[&L2], OLD_L2);
    Ok(())
}
