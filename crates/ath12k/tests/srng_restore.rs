// SPDX-License-Identifier: GPL-2.0-only
use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
};
use std::{cell::Cell, collections::BTreeMap, rc::Rc};
use wireless_ath12k::{
    ce_hw::Chip,
    cookie::{ConversionPage, Directory},
    dp_idle,
    htc::Endpoint,
    htt::umac_recovery::{
        Acknowledgement, Observation, Pair, PairOps, PairProgress, Setup, Stage, StagePermit, Start,
    },
    rx_link::{self, Bank, State},
    rx_route::{Device, LINKS, Link},
    rx_wire::ReoDestination,
    srng::Geometry,
    srng_hw::{
        self, Direction, DmaRegion, Interrupt, Msi, Parameters, Plan, Register, Registers, Space,
        restore::{self, Progress, RecoveryIo, Ring},
    },
    transport::BootIdentity,
};

#[path = "support/umac_recovery.rs"]
mod recovery_fixture;
#[path = "support/routing.rs"]
mod routing_fixture;
#[allow(dead_code)]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

type Failure = restore::Error<&'static str>;
const A: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
fn boot_b() -> Result<BootIdentity, String> {
    Ok(BootIdentity {
        device: NonZeroU64::new(2).ok_or("device")?,
        ..A
    })
}
fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
struct Ops<F> {
    fw: recovery_fixture::Firmware,
    clock: Rc<Cell<u64>>,
    operation: F,
}
impl<F> PairOps for Ops<F>
where
    F: FnMut(&StagePermit) -> Result<bool, String>,
{
    type Error = String;

    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        Ok(self.clock.get())
    }
    fn observe(&mut self, setup: Setup) -> Result<Option<Observation>, Self::Error> {
        check(self.fw.observe(setup))
    }
    fn consume_initiation(&mut self, observation: Observation) -> Result<(), Self::Error> {
        check(self.fw.consume_initiation(observation))
    }
    fn publish_start(&mut self, start: Start) -> Result<bool, Self::Error> {
        check(self.fw.publish_start(start))
    }
    fn host_stage(&mut self, permit: &StagePermit) -> Result<bool, Self::Error> {
        (self.operation)(permit)
    }
    fn acknowledge(&mut self, acknowledgement: Acknowledgement) -> Result<(), Self::Error> {
        check(self.fw.acknowledge(acknowledgement))
    }
}

fn run_recoveries(
    clock: &Rc<Cell<u64>>,
    rounds: usize,
    operation: impl FnMut(&StagePermit) -> Result<bool, String>,
) -> Result<(), String> {
    let a = check(Setup::new(
        A,
        check(DmaRegion::new(0x1234_8000, 12))?,
        Chip::Ipq5332,
    ))?;
    let b = check(Setup::new(
        boot_b()?,
        check(DmaRegion::new(0x1234_9000, 12))?,
        Chip::Qcn6432,
    ))?;
    let mut pair = check(Pair::new(
        a,
        b,
        NonZeroU64::new(100_000_000).ok_or("timeout")?,
    ))?;
    let mut ops = Ops {
        fw: recovery_fixture::Firmware::new([a, b]),
        clock: clock.clone(),
        operation,
    };
    for _ in 0..rounds {
        ops.fw.request(0, 8);
        assert_eq!(check(pair.advance(&mut ops))?, PairProgress::Started);
        for stage in [
            Stage::PreReset,
            Stage::PostResetStart,
            Stage::PostResetComplete,
        ] {
            for index in 0..2 {
                ops.fw.words[index][8..12].fill(0);
                ops.fw.request(index, stage as u32);
            }
            assert_eq!(
                check(pair.advance(&mut ops))?,
                PairProgress::StageReady(stage)
            );
            assert_eq!(
                check(pair.advance(&mut ops))?,
                PairProgress::Acknowledged(stage)
            );
        }
        for words in &mut ops.fw.words {
            words[8..12].fill(0);
        }
        assert_eq!(check(pair.advance(&mut ops))?, PairProgress::Recovered);
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Event {
    Register(u32, u32),
    Zero(DmaRegion),
    Barrier,
    Entry(DmaRegion, [u8; 8]),
}
struct Hardware {
    boot: BootIdentity,
    clock: Rc<Cell<u64>>,
    registers: BTreeMap<u32, u32>,
    events: Vec<Event>,
    fail: Option<usize>,
    ignore_write: Option<u32>,
    zero_delay: u64,
}
impl Hardware {
    fn new(boot: BootIdentity, clock: &Rc<Cell<u64>>) -> Self {
        Self {
            boot,
            clock: clock.clone(),
            registers: BTreeMap::new(),
            events: Vec::new(),
            fail: None,
            ignore_write: None,
            zero_delay: 0,
        }
    }
    fn record(&mut self, event: Event) -> Result<(), &'static str> {
        let index = self.events.len();
        self.events.push(event);
        if self.fail == Some(index) {
            Err("injected I/O")
        } else {
            Ok(())
        }
    }
}
impl srng_hw::Io for Hardware {
    type Error = &'static str;
    fn write32(&mut self, r: Register, value: u32) -> Result<(), Self::Error> {
        self.record(Event::Register(r.offset, value))?;
        if self.ignore_write != Some(r.offset) {
            self.registers.insert(r.offset, value);
        }
        Ok(())
    }
    fn read32(&mut self, r: Register) -> Result<u32, Self::Error> {
        Ok(self.registers.get(&r.offset).copied().unwrap_or_default())
    }
    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), Self::Error> {
        self.record(Event::Zero(region))?;
        self.clock.set(
            self.clock
                .get()
                .checked_add(self.zero_delay)
                .ok_or("time")?,
        );
        Ok(())
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        self.record(Event::Barrier)
    }
}
impl RecoveryIo for Hardware {
    fn boot(&self) -> BootIdentity {
        self.boot
    }
    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        Ok(self.clock.get())
    }
}
impl dp_idle::Io for Hardware {
    fn write_entry(&mut self, region: DmaRegion, bytes: [u8; 8]) -> Result<(), Self::Error> {
        self.record(Event::Entry(region, bytes))
    }
}

fn plan(direction: Direction) -> Result<Plan, String> {
    check(Plan::new(Parameters {
        registers: check(Registers::new(Space::Device, 0x1000, 0x2000))?,
        direction,
        ring_id: 21,
        geometry: check(Geometry::new(128, 32))?,
        ring: check(DmaRegion::new(0x8000_0000, 4096))?,
        remote: check(DmaRegion::new(0x8000_2000, 4))?,
        interrupt: Interrupt {
            msi: Some(Msi {
                address: 0x1000_0000,
                data: 22,
            }),
            batch_entries: 4,
            timer_us: 256,
            low_entries: 0,
        },
    }))
}

#[test]
fn same_boot_source_and_destination_rebuild_original_config_once_per_serial() -> Result<(), String>
{
    for direction in [Direction::Source, Direction::Destination] {
        let clock = Rc::new(Cell::new(0));
        let plan = plan(direction)?;
        let mut ring = check(Ring::new(A, plan))?;
        let mut io = Hardware::new(A, &clock);
        run_recoveries(&clock, 2, |permit| {
            if permit.setup().boot() != A || permit.stage() != Stage::PostResetStart {
                return Ok(true);
            }
            io.events.clear();
            io.registers.insert(0x1010, 0xc0);
            io.registers.insert(0x1040, 5);
            let start = clock.get();
            let ready = check(ring.disable(permit, &mut io))?;
            assert_eq!(ready, start + restore::SETTLE_NS);
            assert_eq!(check(ring.disable(permit, &mut io))?, ready);
            let expected = if direction == Direction::Source {
                vec![Event::Register(0x1010, 0x80), Event::Register(0x1040, 0)]
            } else {
                vec![Event::Register(0x1010, 0x80)]
            };
            assert_eq!(io.events, expected);
            // Both members' latest disable controls the earliest rebuild.
            let group_ready = ready + 1_000_000;
            clock.set(ready);
            assert_eq!(
                check(ring.restore(
                    permit,
                    group_ready,
                    &mut io,
                    |_| Err(Failure::Ownership),
                    |_| Err(Failure::Ownership)
                ))?,
                Progress::WaitUntil(group_ready)
            );
            assert_eq!(io.events, expected);
            clock.set(group_ready);
            assert_eq!(
                check(ring.restore(permit, group_ready, &mut io, |_| Ok(()), |_| Ok(())))?,
                Progress::Restored
            );
            assert_eq!(io.registers.get(&0x1000), Some(&0x8000_0000));
            assert_eq!(io.registers.get(&0x1004), Some(&(1024 << 8)));
            assert_eq!(io.registers.get(&0x1040), Some(&5));
            let enable = io
                .events
                .iter()
                .position(|event| matches!(event,Event::Register(0x1010,v) if v & 0x40 != 0))
                .ok_or("enable")?;
            assert!(io.events[..enable].contains(&Event::Barrier));
            assert!(io.events[..enable].contains(&Event::Zero(plan.parameters().ring)));
            if direction == Direction::Source {
                assert!(io.events[..enable].contains(&Event::Register(0x1040, 5)));
            } else {
                assert!(
                    !io.events
                        .iter()
                        .any(|e| matches!(e, Event::Register(0x1040, _)))
                );
            }
            let count = io.events.len();
            assert_eq!(
                check(ring.restore(
                    permit,
                    group_ready,
                    &mut io,
                    |_| Err(Failure::Ownership),
                    |_| Err(Failure::Ownership)
                ))?,
                Progress::Restored
            );
            assert_eq!(io.events.len(), count);
            Ok(true)
        })?;
    }
    Ok(())
}

#[test]
fn failed_disable_busy_ring_and_uncertain_restore_never_replay() -> Result<(), String> {
    for fault in 0..7 {
        let clock = Rc::new(Cell::new(0));
        let mut ring = check(Ring::new(A, plan(Direction::Source)?))?;
        let mut io = Hardware::new(A, &clock);
        io.registers.insert(0x1010, 0xc0);
        io.registers.insert(0x1040, 7);
        run_recoveries(&clock, 1, |permit| {
            if permit.setup().boot() != A || permit.stage() != Stage::PostResetStart {
                return Ok(true);
            }
            match fault {
                0 => {
                    io.boot = boot_b()?;
                    assert_eq!(ring.disable(permit, &mut io), Err(Failure::Authority));
                    assert_eq!(io.events, []);
                }
                1 => {
                    io.registers.insert(0x1010, u32::MAX);
                    assert!(matches!(
                        ring.disable(permit, &mut io),
                        Err(Failure::Unavailable(_))
                    ));
                    assert_eq!(io.events, []);
                }
                2 => {
                    io.fail = Some(1);
                    assert_eq!(
                        ring.disable(permit, &mut io),
                        Err(Failure::Access("injected I/O"))
                    );
                }
                3..=6 => {
                    let ready = check(ring.disable(permit, &mut io))?;
                    clock.set(ready);
                    let count = io.events.len();
                    if fault == 3 {
                        io.registers.insert(0x1010, 0);
                    }
                    if fault == 4 {
                        io.ignore_write = Some(0x1000);
                    }
                    if fault == 5 {
                        io.fail = Some(count + 2);
                    }
                    if fault == 6 {
                        io.zero_delay = 100_000_000;
                    }
                    let result = ring.restore(permit, ready, &mut io, |_| Ok(()), |_| Ok(()));
                    match fault {
                        3 => {
                            assert_eq!(result, Err(Failure::NotIdle));
                            assert_eq!(io.events.len(), count);
                        }
                        4 => assert_eq!(result, Err(Failure::Readback)),
                        5 => assert_eq!(result, Err(Failure::Access("injected I/O"))),
                        6 => {
                            assert_eq!(result, Err(Failure::Deadline));
                            assert!(
                                !io.events.iter().any(
                                    |e| matches!(e,Event::Register(0x1010,v) if v & 0x40 != 0)
                                )
                            );
                        }
                        _ => return Err("fault".into()),
                    }
                    // Restore fixture clock before Pair consumes the test
                    // callback; the actual ring remains permanently faulted.
                    if fault == 6 {
                        clock.set(ready);
                    }
                }
                _ => return Err("fault".into()),
            }
            io.boot = A;
            io.fail = None;
            let count = io.events.len();
            assert_eq!(ring.disable(permit, &mut io), Err(Failure::Faulted));
            assert_eq!(io.events.len(), count);
            Ok(true)
        })?;
    }
    Ok(())
}

fn host_claim(
    idle: &mut dp_idle::Initialized<&mut [State]>,
    slot: u16,
) -> Result<rx_link::Claim, String> {
    let bank = check(Bank::new(0, 0x7000_0000, NonZeroU16::new(2).ok_or("bank")?))?;
    let pages = [check(ConversionPage::new(
        30,
        NonZeroU64::new(0x10000).ok_or("page")?,
        NonZeroU32::new(64).ok_or("stride")?,
    ))?];
    let directory = check(Directory::new(A, pages.as_slice()))?;
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(routing_fixture::group([Device { id: 0, directory }], links))?;
    let address = check(bank.address(slot, 1))?;
    let mut entry = [0; 32];
    entry[..8].copy_from_slice(&check(address.encode())?);
    entry[8..12].copy_from_slice(&(1u32 << 8).to_le_bytes());
    entry[28..32].copy_from_slice(&(1u32 | (5 << 13)).to_le_bytes());
    let arrival = check(group.reo_link(A, check(ReoDestination::parse(&entry))?))?;
    check(idle.pool_mut(0).ok_or("pool")?.claim(arrival))
}

#[test]
fn idle_reconstruction_preserves_host_claims_and_original_cookie_namespace() -> Result<(), String> {
    let clock = Rc::new(Cell::new(0));
    let hardware = wmi_fixture::hardware(wmi_fixture::profile_plan(
        A,
        Endpoint::new(1).ok_or("endpoint")?,
        Chip::Ipq5332,
        wireless_ath12k::wmi_init::MemoryProfile::Low256,
    )?)?;
    let mut states = [State::Vacant; 2];
    let mut idle = wmi_fixture::idle(&hardware, &mut states)?;
    let claim = host_claim(&mut idle, 0)?;
    let retained = idle.pool_mut(0).ok_or("pool")?.states()[0];
    assert!(matches!(retained, State::Host(_)));
    let params = *idle.parameters();
    let mut io = Hardware::new(A, &clock);
    run_recoveries(&clock, 2, |permit| {
        if permit.setup().boot() != A || permit.stage() != Stage::PostResetStart {
            return Ok(true);
        }
        io.events.clear();
        io.registers.insert(0xa34d4c, 0xc3);
        io.registers.insert(0xa34d7c, 3);
        let ready = check(idle.disable_for_recovery(permit, &mut io))?;
        clock.set(ready);
        assert_eq!(
            check(idle.restore_for_recovery(permit, ready, &mut io))?,
            Progress::Restored
        );
        assert_eq!(*idle.parameters(), params);
        assert_eq!(
            idle.pool_mut(0).ok_or("pool")?.states(),
            [retained, State::Device]
        );
        assert!(
            io.events
                .contains(&Event::Zero(check(DmaRegion::new(0x7000_0080, 128))?))
        );
        assert!(
            !io.events
                .contains(&Event::Zero(check(DmaRegion::new(0x7000_0000, 128))?))
        );
        let bank = check(Bank::new(0, 0x7000_0000, NonZeroU16::new(2).ok_or("bank")?))?;
        let entry = check(check(bank.address(1, 1))?.encode())?;
        let list: Vec<_> = io
            .events
            .iter()
            .filter(|e| matches!(e, Event::Entry(..)))
            .cloned()
            .collect();
        assert_eq!(list, [Event::Entry(check(params.ring.slice(0, 8))?, entry)]);
        assert_eq!(
            io.events[io.events.len() - 2..],
            [Event::Barrier, Event::Register(0xa370b8, 2)]
        );
        Ok(true)
    })?;
    // The original live claim remains usable and a later independent
    // claim obtains a different serial, rather than resetting the bank.
    assert_eq!(claim.address().address, 0x7000_0000);
    let next = host_claim(&mut idle, 1)?;
    assert_eq!(next.address().address, 0x7000_0080);
    assert_ne!(idle.pool_mut(0).ok_or("pool")?.states()[1], retained);
    Ok(())
}
