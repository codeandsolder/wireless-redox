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
    htt::umac_recovery::{Stage, StagePermit},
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
fn run_recoveries(
    clock: &Rc<Cell<u64>>,
    rounds: usize,
    operation: impl FnMut(&StagePermit) -> Result<bool, String>,
) -> Result<(), String> {
    recovery_fixture::run_recoveries([A, boot_b()?], clock, rounds, operation)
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
                Progress::AlreadyRestored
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
        let result =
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
                                assert!(!io.events.iter().any(
                                    |e| matches!(e,Event::Register(0x1010,v) if v & 0x40 != 0)
                                ));
                            }
                            _ => return Err("fault".into()),
                        }
                    }
                    _ => return Err("fault".into()),
                }
                io.boot = A;
                io.fail = None;
                let count = io.events.len();
                assert_eq!(ring.disable(permit, &mut io), Err(Failure::Faulted));
                assert_eq!(io.events.len(), count);
                // A physical failure must fail the pair, not ACK a stage.
                Err("ring fault".into())
            });
        assert!(result.is_err());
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
        io.registers.insert(0x00a3_4d4c, 0xc3);
        io.registers.insert(0x00a3_4d7c, 3);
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
            [Event::Barrier, Event::Register(0x00a3_70b8, 2)]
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

struct Words(Vec<u32>);
impl wireless_ath12k::ring_io::Words for Words {
    type Error = &'static str;
    fn words(&self) -> u32 {
        u32::try_from(self.0.len()).unwrap_or_default()
    }
    fn read_word(&mut self, index: u32) -> Result<u32, Self::Error> {
        self.0.get(index as usize).copied().ok_or("word")
    }
    fn write_word(&mut self, index: u32, value: u32) -> Result<(), Self::Error> {
        *self.0.get_mut(index as usize).ok_or("word")? = value;
        Ok(())
    }
}

struct ModelPointer {
    reset: Ring,
    hw: Hardware,
    remote: Rc<Cell<u32>>,
    host: Rc<Cell<u32>>,
}

struct ModelIo<'a> {
    hw: &'a mut Hardware,
    memory: &'a mut Words,
    remote: &'a Cell<u32>,
    host: &'a Cell<u32>,
    parameters: Parameters,
}
impl srng_hw::Io for ModelIo<'_> {
    type Error = &'static str;
    fn write32(&mut self, register: Register, value: u32) -> Result<(), Self::Error> {
        self.hw.write32(register, value)?;
        if register
            == self
                .parameters
                .registers
                .doorbell(self.parameters.direction)
        {
            self.host.set(value);
        }
        Ok(())
    }
    fn read32(&mut self, register: Register) -> Result<u32, Self::Error> {
        self.hw.read32(register)
    }
    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), Self::Error> {
        self.hw.zero_dma(region)?;
        if region == self.parameters.remote {
            self.remote.set(0);
        } else {
            let range = self
                .parameters
                .ring
                .word_range(region)
                .map_err(|_| "region")?;
            self.memory.0.get_mut(range).ok_or("word range")?.fill(0);
        }
        Ok(())
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        self.hw.publish_dma()
    }
}
impl RecoveryIo for ModelIo<'_> {
    fn boot(&self) -> BootIdentity {
        self.hw.boot()
    }
    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        self.hw.now_ns()
    }
}
impl wireless_ath12k::srng::RemoteIo for ModelPointer {
    fn read_remote(&mut self) -> u32 {
        self.remote.get()
    }
    fn acquire_remote(&mut self) {}
}
impl wireless_ath12k::srng::SourceIo for ModelPointer {
    fn publish_head(&mut self, value: u32) {
        self.host.set(value);
    }
}
impl wireless_ath12k::srng::DestinationIo for ModelPointer {
    fn publish_tail(&mut self, value: u32) {
        self.host.set(value);
    }
}
impl wireless_ath12k::ring_io::Reset<Words, ()> for ModelPointer {
    fn disable_for_recovery(
        &mut self,
        memory: &mut Words,
        permit: &StagePermit,
        (): &(),
    ) -> Result<u64, Failure> {
        let parameters = *self.reset.parameters();
        self.reset.disable(
            permit,
            &mut ModelIo {
                hw: &mut self.hw,
                memory,
                remote: &self.remote,
                host: &self.host,
                parameters,
            },
        )
    }
}

impl wireless_ath12k::ring_io::Restore<Words, ()> for ModelPointer {
    type Error = &'static str;

    fn restore_for_recovery(
        &mut self,
        memory: &mut Words,
        permit: &StagePermit,
        ready: u64,
        (): &(),
    ) -> Result<Progress, Failure> {
        let parameters = *self.reset.parameters();
        self.reset.restore(
            permit,
            ready,
            &mut ModelIo {
                hw: &mut self.hw,
                memory,
                remote: &self.remote,
                host: &self.host,
                parameters,
            },
            |_| Ok(()),
            |_| Ok(()),
        )
    }
}
fn model(
    direction: Direction,
    clock: &Rc<Cell<u64>>,
    remote: Rc<Cell<u32>>,
    host: Rc<Cell<u32>>,
) -> Result<(Geometry, Option<(Words, ModelPointer)>), String> {
    model_plan(plan(direction)?, clock, remote, host)
}

fn model_plan(
    plan: Plan,
    clock: &Rc<Cell<u64>>,
    remote: Rc<Cell<u32>>,
    host: Rc<Cell<u32>>,
) -> Result<(Geometry, Option<(Words, ModelPointer)>), String> {
    let geometry = plan.parameters().geometry;
    let mut hw = Hardware::new(A, clock);
    hw.registers.insert(0x1010, 0xc0);
    hw.registers.insert(0x1040, 5);
    Ok((
        geometry,
        Some((
            Words(vec![0xfeed_beef; geometry.words() as usize]),
            ModelPointer {
                reset: check(Ring::new(A, plan))?,
                hw,
                remote,
                host,
            },
        )),
    ))
}

#[test]
fn original_source_and_destination_cursors_rebase_after_physical_restore_only_once()
-> Result<(), String> {
    use wireless_ath12k::{ring_io, srng};
    let clock = Rc::new(Cell::new(0));
    let source_remote = Rc::new(Cell::new(0));
    let source_head = Rc::new(Cell::new(0));
    let destination_remote = Rc::new(Cell::new(0));
    let destination_tail = Rc::new(Cell::new(0));
    let (geometry, mut input) = model(
        Direction::Source,
        &clock,
        source_remote.clone(),
        source_head.clone(),
    )?;
    let mut source =
        srng::Source::new(geometry, check(ring_io::Source::new(geometry, &mut input))?);
    let (geometry, mut input) = model(
        Direction::Destination,
        &clock,
        destination_remote.clone(),
        destination_tail.clone(),
    )?;
    let mut destination = srng::Destination::new(
        geometry,
        check(ring_io::Destination::new(geometry, &mut input))?,
    );
    populate_source_and_destination(
        &mut source,
        &mut destination,
        &source_remote,
        &source_head,
        &destination_remote,
        &destination_tail,
    )?;
    run_recoveries(&clock, 1, |permit| {
        if permit.setup().boot() != A || permit.stage() != Stage::PostResetStart {
            return Ok(true);
        }
        let source_ready = check(source.disable_for_recovery(permit, &()))?;
        let destination_ready = check(destination.disable_for_recovery(permit, &()))?;
        let ready = source_ready.max(destination_ready);
        assert_eq!(
            check(source.restore_for_recovery(permit, ready, &()))?,
            Progress::WaitUntil(ready)
        );
        assert_eq!(source.outstanding(), 2);
        assert_eq!(source.staged(), 1);
        assert_eq!(destination.available(), 2);
        clock.set(ready);
        assert_eq!(
            check(source.restore_for_recovery(permit, ready, &()))?,
            Progress::Restored
        );
        assert_eq!(
            check(destination.restore_for_recovery(permit, ready, &()))?,
            Progress::Restored
        );
        assert_eq!(source.free(), source.geometry().capacity());
        assert_eq!(source.staged(), 0);
        assert_eq!(source.outstanding(), 0);
        assert_eq!(source_head.get(), 0);
        assert_eq!(source_remote.get(), 0);
        assert_eq!(destination.available(), 0);
        assert_eq!(destination.processed(), 0);
        assert_eq!(destination_tail.get(), 0);
        assert_eq!(destination_remote.get(), 0);
        assert!(check(source.stage(|io, slot| {
            assert_eq!(slot.index(), 0);
            io.write(slot, 0, &[3; 32])
        }))?);
        assert_eq!(source.publish(), 1);
        destination_remote.set(16);
        assert_eq!(check(destination.refresh())?, 2);
        assert!(check(destination.consume(|io, slot| {
            assert_eq!(slot.index(), 0);
            let mut record = [0; 32];
            io.read(slot, 0, &mut record)?;
            assert_eq!(record, [0; 32]);
            Ok::<_, ring_io::Error<&'static str>>(())
        }))?);
        assert_eq!(destination.release(), 1);
        assert_eq!(
            check(source.restore_for_recovery(permit, ready, &()))?,
            Progress::AlreadyRestored
        );
        assert_eq!(
            check(destination.restore_for_recovery(permit, ready, &()))?,
            Progress::AlreadyRestored
        );
        assert_eq!(source.outstanding(), 1);
        assert_eq!(destination.available(), 1);
        assert_eq!(source_head.get(), 8);
        assert_eq!(destination_tail.get(), 8);
        Ok(true)
    })?;
    Ok(())
}

fn populate_source_and_destination(
    source: &mut wireless_ath12k::srng::Source<
        wireless_ath12k::ring_io::Source<Words, ModelPointer>,
    >,
    destination: &mut wireless_ath12k::srng::Destination<
        wireless_ath12k::ring_io::Destination<Words, ModelPointer>,
    >,
    source_remote: &Cell<u32>,
    source_head: &Cell<u32>,
    destination_remote: &Cell<u32>,
    destination_tail: &Cell<u32>,
) -> Result<(), String> {
    for _ in 0..3 {
        assert!(check(source.stage(|io, slot| io.write(slot, 0, &[1; 32])))?);
    }
    assert_eq!(source.publish(), 3);
    assert_eq!(source_head.get(), 24);
    source_remote.set(8);
    assert_eq!(check(source.refresh())?, 1);
    assert_eq!(source.reclaim_consumed(), 1);
    assert!(check(source.stage(|io, slot| io.write(slot, 0, &[2; 32])))?);
    assert_eq!(source.staged(), 1);
    assert_eq!(source.outstanding(), 2);
    destination_remote.set(24);
    assert_eq!(check(destination.refresh())?, 3);
    assert!(check(destination.consume(|io, slot| io.read(
        slot,
        0,
        &mut [0; 32]
    )))?);
    assert_eq!(destination.release(), 1);
    assert_eq!(destination_tail.get(), 8);
    assert_eq!(destination.available(), 2);
    Ok(())
}

type ReoCommand = wireless_ath12k::reo::CommandRing<
    wireless_ath12k::ring_io::Source<Words, ModelPointer>,
    wireless_ath12k::reo::Ticket,
    Vec<Option<wireless_ath12k::reo::Pending<wireless_ath12k::reo::Ticket>>>,
>;
type ReoStatus =
    wireless_ath12k::dp_poll::Worker<wireless_ath12k::ring_io::Destination<Words, ModelPointer>>;

fn reo_model(
    clock: &Rc<Cell<u64>>,
    fault: bool,
) -> Result<(ReoCommand, ReoStatus, Rc<Cell<u32>>), String> {
    use wireless_ath12k::{dp_hw::Role, dp_poll, reo, reo_wire, ring_io, srng};
    let params = plan(Direction::Source)?.parameters();
    let command_geometry = check(Geometry::new(
        8,
        u32::try_from(reo_wire::COMMAND_BYTES).map_err(|e| e.to_string())?,
    ))?;
    let command_plan = check(Plan::new(Parameters {
        geometry: command_geometry,
        ring_id: 20,
        ..params
    }))?;
    let status_geometry = check(Geometry::new(
        8,
        u32::try_from(reo_wire::STATUS_BYTES).map_err(|e| e.to_string())?,
    ))?;
    let status_plan = check(Plan::new(Parameters {
        geometry: status_geometry,
        direction: Direction::Destination,
        ring_id: 21,
        ring: check(DmaRegion::new(0x9000_0000, 4096))?,
        remote: check(DmaRegion::new(0x9000_2000, 4))?,
        ..params
    }))?;
    let source_remote = Rc::new(Cell::new(0));
    let (geometry, mut input) = model_plan(
        command_plan,
        clock,
        source_remote.clone(),
        Rc::new(Cell::new(0)),
    )?;
    if fault {
        input.as_mut().ok_or("command memory")?.1.hw.ignore_write = Some(0x1000);
    }
    let source = srng::Source::new(geometry, check(ring_io::Source::new(geometry, &mut input))?);
    let pending = core::iter::repeat_with(|| None).take(8).collect::<Vec<_>>();
    let command = check(reo::CommandRing::new(A, &mut Some((source, pending))))?;
    let (geometry, mut input) = model_plan(
        status_plan,
        clock,
        Rc::new(Cell::new(0)),
        Rc::new(Cell::new(0)),
    )?;
    let destination = srng::Destination::new(
        geometry,
        check(ring_io::Destination::new(geometry, &mut input))?,
    );
    let status = check(dp_poll::Worker::new(
        A,
        Role::ReoStatus,
        &mut Some(destination),
    ))?;
    Ok((command, status, source_remote))
}

fn reo_queue(serial: u64) -> Result<wireless_ath12k::reo::Queue<()>, String> {
    use wireless_ath12k::reo::{Allocation, AllocationId, Peer, Queue, Tid};
    let allocation = check(Allocation::new(
        AllocationId {
            boot: A,
            serial: NonZeroU64::new(serial).ok_or("serial")?,
        },
        0x10000 + serial * 0x1000,
        1536,
        Peer::Link(2),
        Tid::new(3).ok_or("tid")?,
    ))?;
    Ok(Queue::new(allocation, ()))
}

#[test]
fn reo_recovery_preserves_original_tickets_until_both_rings_and_upper_owner_reconcile()
-> Result<(), String> {
    use wireless_ath12k::reo::{self, Kind, Replay};
    let clock = Rc::new(Cell::new(0));
    let (mut command, mut status, _) = reo_model(&clock, false)?;
    let mut deleting = reo_queue(1)?;
    let mut replay = reo_queue(2)?;
    check(deleting.detach(0, |_| Ok::<_, ()>(())))?;
    assert!(check(command.stage_queue(
        &mut deleting,
        0,
        |io, slot, bytes| io.write(slot, 0, bytes)
    ))?);
    let deletion = deleting.pending().ok_or("delete")?.0;
    assert_eq!(command.publish(), 1);
    let replay_ticket = check(command.stage_replay(
        &mut replay,
        Replay::Enable48,
        1_000_000,
        |io, slot, bytes| io.write(slot, 0, bytes),
    ))?;
    let status_old = check(reo::Status::parse(
        Kind::UpdateQueue.status_tag(),
        &[1, 0, 0, 0, 0, 0, 0, 0],
    ))?;
    run_recoveries(&clock, 1, |permit| {
        if permit.setup().boot() != A {
            return Ok(true);
        }
        match permit.stage() {
            Stage::PreReset => {}
            Stage::PostResetStart => {
                let ready = check(command.disable_for_recovery(&mut status, permit, &()))?;
                assert_eq!(
                    check(command.disable_for_recovery(&mut status, permit, &()))?,
                    ready
                );
                assert!(command.next_recovery_abort(permit).is_err());
                assert!(command.complete(A, status_old).is_err());
                assert_eq!(command.publish(), 0);
                assert!(
                    command
                        .stage(Kind::UpdateQueue, None, 0, |_, _, _| Ok::<_, ()>(()))
                        .is_err()
                );
                assert!(command.begin_cache_prepare(permit.deadline_ns()).is_err());
                let group_ready = ready + 1_000_000;
                clock.set(ready);
                assert_eq!(
                    check(command.restore_for_recovery(&mut status, permit, group_ready, &()))?,
                    Progress::WaitUntil(group_ready)
                );
                assert!(command.next_recovery_abort(permit).is_err());
                clock.set(group_ready);
                assert_eq!(
                    check(command.restore_for_recovery(&mut status, permit, group_ready, &()))?,
                    Progress::Restored
                );
                assert!(!check(command.recovery_reconciled(permit))?);
                reconcile_original_tickets(
                    &mut command,
                    permit,
                    &mut deleting,
                    &mut replay,
                    deletion,
                    replay_ticket,
                )?;
                assert!(check(command.recovery_reconciled(permit))?);
                assert_eq!(
                    check(command.restore_for_recovery(&mut status, permit, group_ready, &()))?,
                    Progress::AlreadyRestored
                );
                assert!(command.resume_after_recovery(permit).is_err());
                assert!(
                    command
                        .stage(Kind::UpdateQueue, None, 0, |_, _, _| Ok::<_, ()>(()))
                        .is_err()
                );
            }
            Stage::PostResetComplete => {
                check(command.resume_after_recovery(permit))?;
                check(command.resume_after_recovery(permit))?;
                // Only now can the original slot number be reused.
                let number =
                    check(
                        command.stage(Kind::UpdateQueue, None, 5_000_000, |io, slot, _| {
                            assert_eq!(slot.index(), 0);
                            io.write(slot, 0, &[0; 48])
                        }),
                    )?;
                assert_eq!(number.get(), 1);
                assert_eq!(command.publish(), 1);
            }
        }
        Ok(true)
    })?;
    assert_eq!(deleting.allocation().id().serial.get(), 1);
    assert_eq!(replay.allocation().id().serial.get(), 2);
    Ok(())
}

#[test]
fn partial_reo_ring_reconstruction_never_cancels_pending_owner() -> Result<(), String> {
    use wireless_ath12k::reo::{Kind, Replay};
    let clock = Rc::new(Cell::new(0));
    let (mut command, mut status, _) = reo_model(&clock, true)?;
    let mut queue = reo_queue(1)?;
    let ticket = check(command.stage_replay(
        &mut queue,
        Replay::Enable48,
        0,
        |io, slot, bytes| io.write(slot, 0, bytes),
    ))?;
    assert_eq!(command.publish(), 1);
    let result = run_recoveries(&clock, 1, |permit| {
        if permit.setup().boot() != A || permit.stage() != Stage::PostResetStart {
            return Ok(true);
        }
        let ready = check(command.disable_for_recovery(&mut status, permit, &()))?;
        clock.set(ready);
        assert_eq!(
            command.restore_for_recovery(&mut status, permit, ready, &()),
            Err(Failure::Readback)
        );
        assert!(command.published_owner(&ticket));
        assert_eq!(queue.pending().map(|(ticket, _)| ticket), Some(ticket));
        assert!(command.next_recovery_abort(permit).is_err());
        assert!(command.recovery_reconciled(permit).is_err());
        assert_eq!(
            command.restore_for_recovery(&mut status, permit, ready, &()),
            Err(Failure::Faulted)
        );
        assert!(
            command
                .stage(Kind::UpdateQueue, None, 0, |_, _, _| Ok::<_, ()>(()))
                .is_err()
        );
        Err("original ring failed".into())
    });
    assert!(result.is_err());
    Ok(())
}

fn reconcile_original_tickets(
    command: &mut ReoCommand,
    permit: &StagePermit,
    deleting: &mut wireless_ath12k::reo::Queue<()>,
    replay: &mut wireless_ath12k::reo::Queue<()>,
    deletion: wireless_ath12k::reo::Ticket,
    replay_ticket: wireless_ath12k::reo::Ticket,
) -> Result<(), String> {
    let first = check(command.next_recovery_abort(permit))?.ok_or("missing delete")?;
    assert_eq!(first.aborted().owner, deletion);
    assert!(first.aborted().published);
    assert!(command.published_owner(&deletion));
    assert!(replay.abort_for_recovery(permit, &first, 4).is_err());
    check(deleting.abort_for_recovery(permit, &first, 4))?;
    assert_eq!(
        deleting.state(),
        wireless_ath12k::reo::State::DeletePending { not_before_ms: 104 }
    );
    assert!(command.published_owner(&deletion));
    check(command.acknowledge_recovery_abort(permit, &first))?;
    assert!(command.acknowledge_recovery_abort(permit, &first).is_err());
    let second = check(command.next_recovery_abort(permit))?.ok_or("missing replay")?;
    assert_eq!(second.aborted().owner, replay_ticket);
    assert!(!second.aborted().published);
    check(replay.abort_for_recovery(permit, &second, 4))?;
    assert_eq!(replay.state(), wireless_ath12k::reo::State::ReplayFaulted);
    check(command.acknowledge_recovery_abort(permit, &second))?;
    Ok(())
}

fn test_ba_agreement() -> Result<wireless_mac80211::rx_ba::Agreement, String> {
    use wireless_ieee80211::{
        block_ack::{AddRequest, Encoding, Parameters},
        sequence::SequenceControl,
    };
    use wireless_mac80211::rx_ba::{self, AggregationMode, Capabilities, Decision};
    let request = AddRequest {
        encoding: Encoding::Normal,
        dialog_token: 7,
        parameters: Parameters::from_wire((256u16 << 6 | 3 << 2 | 3).to_le_bytes()),
        timeout_tu: 200,
        start: SequenceControl::from_wire((0xabc_u16 << 4).to_le_bytes()),
        elements: &[],
    };
    let Decision::Install(agreement) = rx_ba::negotiate(
        request,
        Capabilities {
            mode: Some(AggregationMode::He),
            max_window: NonZeroU16::new(256).ok_or("window")?,
            admit: true,
            delayed_policy: false,
            encoding: Encoding::Normal,
            receive_amsdu: true,
        },
        None,
    )
    .map_err(|_| "negotiation")?
    else {
        return Err("agreement not installed".into());
    };
    Ok(agreement)
}

#[test]
fn drained_ba_statistics_is_not_a_successful_sample() -> Result<(), String> {
    use wireless_ath12k::reo::{self, Kind, Outcome};
    let clock = Rc::new(Cell::new(0));
    let (mut command, mut status, remote) = reo_model(&clock, false)?;
    let mut queue = reo_queue(1)?;
    let agreement = test_ba_agreement()?;
    check(
        command.stage_block_ack(&mut queue, Some(agreement), 0, |io, slot, bytes| {
            io.write(slot, 0, bytes)
        }),
    )?;
    assert_eq!(command.publish(), 1);
    remote.set(12);
    assert_eq!(check(command.refresh())?, 1);
    let status_update = check(reo::Status::parse(
        Kind::UpdateQueue.status_tag(),
        &[1, 0, 0, 0, 0, 0, 0, 0],
    ))?;
    check(queue.apply_completion(&check(command.complete(A, status_update))?, 1))?;
    let old_agreement = queue.acknowledged_agreement();
    assert!(old_agreement.is_some());
    let ticket = check(
        command.stage_statistics(&mut queue, 2_000_000, |io, slot, bytes| {
            io.write(slot, 0, bytes)
        }),
    )?;
    assert_eq!(command.publish(), 1);
    run_recoveries(&clock, 1, |permit| {
        if permit.setup().boot() != A {
            return Ok(true);
        }
        match permit.stage() {
            Stage::PreReset => {}
            Stage::PostResetStart => {
                let ready = check(command.disable_for_recovery(&mut status, permit, &()))?;
                clock.set(ready);
                assert_eq!(
                    check(command.restore_for_recovery(&mut status, permit, ready, &()))?,
                    Progress::Restored
                );
                let receipt =
                    check(command.next_recovery_abort(permit))?.ok_or("missing sample")?;
                assert_eq!(receipt.aborted().owner, ticket);
                check(queue.abort_for_recovery(permit, &receipt, 4))?;
                assert_eq!(
                    check(queue.finish_statistics(ticket))?,
                    Some(Err(Outcome::Drained))
                );
                assert_eq!(queue.acknowledged_agreement(), old_agreement);
                check(command.acknowledge_recovery_abort(permit, &receipt))?;
                assert!(check(command.recovery_reconciled(permit))?);
            }
            Stage::PostResetComplete => check(command.resume_after_recovery(permit))?,
        }
        Ok(true)
    })
}

struct CoherentRefill {
    hw: Hardware,
    ring: wireless_ath12k::dp_lmac::Ring,
    descriptors: Vec<u32>,
    remote: u32,
    host: u32,
}

impl wireless_ath12k::dp_lmac::RefillRecoveryIo for CoherentRefill {
    type Error = &'static str;

    fn boot(&self) -> BootIdentity {
        self.hw.boot
    }

    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        Ok(self.hw.clock.get())
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), Self::Error> {
        srng_hw::Io::zero_dma(&mut self.hw, region)?;
        if region == self.ring.memory {
            self.descriptors.fill(0);
        } else if region == self.ring.remote {
            self.remote = 0;
        } else if region == self.ring.host {
            self.host = 0;
        } else {
            return Err("unowned extent");
        }
        Ok(())
    }

    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        srng_hw::Io::publish_dma(&mut self.hw)
    }

    fn read_pointer(&mut self, region: DmaRegion) -> Result<u32, Self::Error> {
        if region == self.ring.remote {
            Ok(self.remote)
        } else if region == self.ring.host {
            Ok(self.host)
        } else {
            Err("unowned pointer")
        }
    }
}

fn refill_model(
    clock: &Rc<Cell<u64>>,
) -> Result<(wireless_ath12k::dp_lmac::RefillReset, CoherentRefill), String> {
    use wireless_ath12k::dp_lmac::{Kind, Memory, Plan, RefillReset};
    let hardware = wmi_fixture::hardware(wmi_fixture::profile_plan(
        A,
        Endpoint::new(1).ok_or("endpoint")?,
        Chip::Ipq5332,
        wireless_ath12k::wmi_init::MemoryProfile::Low256,
    )?)?;
    let plan = check(Plan::new(
        &hardware,
        Memory {
            rings: [
                check(DmaRegion::new(0x1010_0000, 32768))?,
                check(DmaRegion::new(0x1012_0000, 65536))?,
                check(DmaRegion::new(0x1014_0000, 129_472))?,
            ],
            write_pointers: check(DmaRegion::new(0x1016_0000, 256))?,
        },
    ))?;
    let ring = plan.rings()[0];
    assert_eq!(ring.kind, Kind::Refill);
    assert!(RefillReset::new(A, plan.rings()[1]).is_none());
    assert!(RefillReset::new(A, plan.rings()[2]).is_none());
    Ok((
        RefillReset::new(A, ring).ok_or("refill")?,
        CoherentRefill {
            hw: Hardware::new(A, clock),
            ring,
            descriptors: vec![0xfeed_beef; (ring.memory.bytes() / 4) as usize],
            remote: 4,
            host: 8,
        },
    ))
}

#[test]
fn firmware_refill_reconstruction_preserves_the_original_coherent_extents() -> Result<(), String> {
    let clock = Rc::new(Cell::new(0));
    let (mut reset, mut io) = refill_model(&clock)?;
    run_recoveries(&clock, 2, |permit| {
        if permit.setup().boot() != A || permit.stage() != Stage::PostResetStart {
            return Ok(true);
        }
        let ready = clock.get() + restore::SETTLE_NS;
        io.hw.events.clear();
        // SAFETY: the test model has no concurrent DMA producers.
        assert_eq!(
            check(unsafe { reset.restore(permit, ready, &mut io) })?,
            Progress::WaitUntil(ready)
        );
        assert!(io.hw.events.is_empty());
        assert_ne!(io.host, 0);
        clock.set(ready);
        // SAFETY: the test model has no concurrent DMA producers.
        assert_eq!(
            check(unsafe { reset.restore(permit, ready, &mut io) })?,
            Progress::Restored
        );
        assert_eq!(
            io.hw.events,
            [
                Event::Zero(io.ring.memory),
                Event::Zero(io.ring.remote),
                Event::Zero(io.ring.host),
                Event::Barrier,
            ]
        );
        assert!(io.descriptors.iter().all(|word| *word == 0));
        assert_eq!((io.remote, io.host), (0, 0));
        io.descriptors[0] = 1234;
        io.host = 2;
        // SAFETY: the test model has no concurrent DMA producers.
        assert_eq!(
            check(unsafe { reset.restore(permit, ready, &mut io) })?,
            Progress::AlreadyRestored
        );
        assert_eq!((io.descriptors[0], io.host), (1234, 2));
        assert_eq!(io.hw.events.len(), 4);
        Ok(true)
    })
}

#[test]
fn uncertain_coherent_refill_reset_is_not_replayed() -> Result<(), String> {
    let clock = Rc::new(Cell::new(0));
    let (mut reset, mut io) = refill_model(&clock)?;
    run_recoveries(&clock, 1, |permit| {
        if permit.setup().boot() != A || permit.stage() != Stage::PostResetStart {
            return Ok(true);
        }
        let ready = clock.get() + restore::SETTLE_NS;
        clock.set(ready);
        io.hw.fail = Some(2);
        // SAFETY: the test model has no concurrent DMA producers.
        assert_eq!(
            unsafe { reset.restore(permit, ready, &mut io) },
            Err(Failure::Access("injected I/O"))
        );
        assert_ne!(io.host, 0);
        io.hw.fail = None;
        // SAFETY: the test model has no concurrent DMA producers.
        assert_eq!(
            unsafe { reset.restore(permit, ready, &mut io) },
            Err(Failure::Faulted)
        );
        assert_eq!(io.hw.events.len(), 3);
        Ok(true)
    })
}
