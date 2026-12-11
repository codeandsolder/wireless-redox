// SPDX-License-Identifier: GPL-2.0-only
//! Original ring geometry, initialization and exclusive binding behavior.

use core::num::NonZeroU64;
use std::{cell::RefCell, rc::Rc};
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw, dp_lmac, dp_service,
    htc::Endpoint,
    ring_claim, ring_io,
    srng::{DestinationIo, RemoteIo, SourceIo},
    srng_hw::{self, DmaRegion, Register},
    transport::BootIdentity,
    tx_monitor::Filter,
    tx_monitor_rings::{BindError, Error, Kind, Memory, Notification, Plan, Workers},
    wmi_init::MemoryProfile,
};

#[expect(
    dead_code,
    reason = "reuse original startup fixtures without unrelated PHY exercises"
)]
#[path = "support/wmi_init.rs"]
mod fixture;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const OTHER: BootIdentity = BootIdentity {
    generation: NonZeroU64::MAX,
    ..BOOT
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}
fn region(addr: u64, bytes: u32) -> Result<DmaRegion, String> {
    check(DmaRegion::new(addr, bytes))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InitOp {
    Zero(DmaRegion),
    Barrier,
}
#[derive(Default)]
struct InitIo {
    ops: Vec<InitOp>,
    fail: Option<usize>,
}
impl InitIo {
    fn step(&mut self, op: InitOp) -> Result<(), &'static str> {
        if self.fail == Some(self.ops.len()) {
            return Err("DMA init");
        }
        self.ops.push(op);
        Ok(())
    }
}
impl srng_hw::Io for InitIo {
    type Error = &'static str;
    fn write32(&mut self, _: Register, _: u32) -> Result<(), Self::Error> {
        Err("unexpected MMIO")
    }
    fn read32(&mut self, _: Register) -> Result<u32, Self::Error> {
        Err("unexpected MMIO")
    }
    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), Self::Error> {
        self.step(InitOp::Zero(region))
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        self.step(InitOp::Barrier)
    }
}

fn inventory(
    boot: BootIdentity,
    chip: Chip,
    profile: MemoryProfile,
    pdev: u16,
) -> Result<(dp_hw::Initialized, dp_lmac::Initialized), String> {
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let init = fixture::profile_plan_with_pdev(boot, endpoint, chip, profile, 3, pdev)?;
    let hw = fixture::hardware(init)?;
    let mut rings = [region(0x6000_0000, 1)?; dp_lmac::RING_COUNT];
    for (index, kind) in [
        dp_lmac::Kind::Refill,
        dp_lmac::Kind::MonitorBuffer,
        dp_lmac::Kind::MonitorDestination,
    ]
    .into_iter()
    .enumerate()
    {
        rings[index] = region(
            0x6000_0000 + (index as u64) * 0x10_0000,
            kind.entries(profile) * kind.entry_bytes(),
        )?;
    }
    let plan = check(dp_lmac::Plan::new(
        &hw,
        dp_lmac::Memory {
            rings,
            write_pointers: region(0x6100_0000, 512)?,
        },
    ))?;
    let lmac = check(plan.initialize(&mut InitIo::default()))?;
    Ok((hw, lmac))
}
fn memory() -> Result<Memory, String> {
    Ok(Memory {
        source: region(0x12_0000_0000, 256 * 16)?,
        destination: region(0x12_0010_0000, 512 * 16)?,
        pointers: region(0x12_0020_0000, 16)?,
    })
}
fn workers() -> Result<Workers, String> {
    let (hw, lmac) = inventory(BOOT, Chip::Qcn6432, MemoryProfile::Low256, 42)?;
    let plan = check(Plan::new(&hw, &lmac, memory()?, Notification::Poll, &[]))?;
    check(plan.initialize(&mut InitIo::default()))
}

#[test]
fn rejects_aliases_and_firmware_rounding_before_any_zero() -> Result<(), String> {
    let (hw, lmac) = inventory(BOOT, Chip::Qcn6432, MemoryProfile::Low256, 42)?;
    let m = memory()?;
    let build = |m, live: &[DmaRegion]| Plan::new(&hw, &lmac, m, Notification::Poll, live);
    for bad in [
        Memory {
            source: region(m.source.address(), 3 * 16)?,
            ..m
        },
        Memory {
            destination: region(m.destination.address(), 513 * 16)?,
            ..m
        },
        Memory {
            source: region(m.source.address(), 16)?,
            ..m
        },
        Memory {
            source: region(m.source.address(), 257)?,
            ..m
        },
        Memory {
            pointers: region(m.pointers.address(), 20)?,
            ..m
        },
    ] {
        assert_eq!(build(bad, &[]).err(), Some(Error::Geometry));
    }
    let oversized = Memory {
        source: region(m.source.address(), 16384 * 16)?,
        ..m
    };
    assert_eq!(
        build(oversized, &[]).err(),
        Some(Error::Wire(wireless_ath12k::htt::Error::InvalidRingSize))
    );
    let unaligned = Memory {
        source: region(m.source.address() + 4, m.source.bytes())?,
        ..m
    };
    assert_eq!(
        build(unaligned, &[]).err(),
        Some(Error::Hardware(srng_hw::Error::Address))
    );
    let unaligned = Memory {
        pointers: region(m.pointers.address() + 1, 16)?,
        ..m
    };
    assert_eq!(
        build(unaligned, &[]).err(),
        Some(Error::Hardware(srng_hw::Error::Address))
    );

    for bad in [
        Memory {
            destination: region(m.source.address(), m.destination.bytes())?,
            ..m
        },
        Memory {
            pointers: region(m.destination.address() + 16, 16)?,
            ..m
        },
        Memory {
            source: region(hw.regions()[0].address(), m.source.bytes())?,
            ..m
        },
        Memory {
            pointers: region(hw.read_pointers().address(), 16)?,
            ..m
        },
        Memory {
            pointers: region(lmac.write_pointers().address(), 16)?,
            ..m
        },
        Memory {
            source: region(lmac.rings()[0].memory.address(), m.source.bytes())?,
            ..m
        },
    ] {
        assert_eq!(
            build(bad, &[]).err(),
            Some(Error::Hardware(srng_hw::Error::Overlap))
        );
    }
    let live = [region(m.pointers.address() - 16, 32)?];
    assert_eq!(
        build(m, &live).err(),
        Some(Error::Hardware(srng_hw::Error::Overlap))
    );
    assert!(build(m, &[region(m.pointers.address() - 16, 16)?]).is_ok());
    Ok(())
}

#[test]
fn rejects_different_radio_inventory_and_interrupt_chip() -> Result<(), String> {
    let (hw, lmac) = inventory(BOOT, Chip::Qcn6432, MemoryProfile::Low256, 42)?;
    let (_, foreign) = inventory(OTHER, Chip::Qcn6432, MemoryProfile::Low256, 42)?;
    let (_, different_pdev) = inventory(BOOT, Chip::Qcn6432, MemoryProfile::Low256, 43)?;
    for wrong in [&foreign, &different_pdev] {
        assert_eq!(
            Plan::new(&hw, wrong, memory()?, Notification::Poll, &[]).err(),
            Some(Error::WrongInventory)
        );
    }
    let group = check(dp_service::Group::new(Chip::Ipq5332, 8))?;
    assert_eq!(
        Plan::new(&hw, &lmac, memory()?, Notification::Group(group), &[]).err(),
        Some(Error::Interrupt)
    );
    Ok(())
}

#[test]
fn complete_initialization_requires_every_exact_zero_and_one_barrier() -> Result<(), String> {
    let (hw, lmac) = inventory(BOOT, Chip::Ipq5332, MemoryProfile::Low256, 77)?;
    let m = memory()?;
    let make = || Plan::new(&hw, &lmac, m, Notification::Poll, &[]);
    let expected = [
        InitOp::Zero(m.source),
        InitOp::Zero(check(m.pointers.slice(4, 4))?),
        InitOp::Zero(check(m.pointers.slice(0, 4))?),
        InitOp::Zero(m.destination),
        InitOp::Zero(check(m.pointers.slice(8, 4))?),
        InitOp::Zero(check(m.pointers.slice(12, 4))?),
        InitOp::Barrier,
    ];
    for fail in 0..expected.len() {
        let mut io = InitIo {
            fail: Some(fail),
            ..InitIo::default()
        };
        assert_eq!(check(make())?.initialize(&mut io).err(), Some("DMA init"));
        assert_eq!(io.ops, expected[..fail]);
    }
    let mut io = InitIo::default();
    let workers = check(check(make())?.initialize(&mut io))?;
    assert_eq!(io.ops, expected);
    assert!(workers.ready().is_none());
    Ok(())
}

#[derive(Clone, Debug)]
struct Backend(Rc<RefCell<State>>);
#[derive(Debug)]
struct State {
    words: Vec<u32>,
    remote: u32,
    events: Vec<Access>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Access {
    ReadRemote,
    Acquire,
    Read(u32),
    Write(u32, u32),
    Head(u32),
    Tail(u32),
}
impl Backend {
    fn new(words: u32) -> Self {
        Self(Rc::new(RefCell::new(State {
            words: vec![0; words as usize],
            remote: 0,
            events: Vec::new(),
        })))
    }
    fn pair(&self) -> (Self, Self) {
        (self.clone(), self.clone())
    }
}
impl ring_io::Words for Backend {
    type Error = &'static str;
    fn words(&self) -> u32 {
        u32::try_from(self.0.borrow().words.len()).unwrap_or(u32::MAX)
    }
    fn read_word(&mut self, index: u32) -> Result<u32, Self::Error> {
        let mut state = self.0.borrow_mut();
        state.events.push(Access::Read(index));
        state.words.get(index as usize).copied().ok_or("range")
    }
    fn write_word(&mut self, index: u32, value: u32) -> Result<(), Self::Error> {
        let mut state = self.0.borrow_mut();
        *state.words.get_mut(index as usize).ok_or("range")? = value;
        state.events.push(Access::Write(index, value));
        Ok(())
    }
}
impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        let mut state = self.0.borrow_mut();
        state.events.push(Access::ReadRemote);
        state.remote
    }
    fn acquire_remote(&mut self) {
        self.0.borrow_mut().events.push(Access::Acquire);
    }
}
impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().events.push(Access::Head(words));
    }
}
impl DestinationIo for Backend {
    fn publish_tail(&mut self, words: u32) {
        self.0.borrow_mut().events.push(Access::Tail(words));
    }
}

#[test]
fn rejected_binding_preserves_both_owners_and_does_not_consume_claim() -> Result<(), String> {
    let mut workers = workers()?;
    let ring = workers.ring(Kind::Source);
    let allocation = ring.allocation();
    let backend = Backend::new(ring.geometry().words());
    let mut input = Some(backend.pair());
    assert_eq!(
        workers.bind_source(OTHER, allocation, &mut input).err(),
        Some(BindError::Inventory(Error::Claim(
            ring_claim::Error::WrongBoot
        )))
    );
    assert!(input.is_some());
    let reversed = wireless_ath12k::tx_monitor_rings::Allocation {
        remote: allocation.host,
        host: allocation.remote,
        ..allocation
    };
    assert_eq!(
        workers.bind_source(BOOT, reversed, &mut input).err(),
        Some(BindError::Inventory(Error::Allocation))
    );
    assert!(input.is_some());
    let mut short = Some(Backend::new(ring.geometry().words() - 1).pair());
    assert_eq!(
        workers.bind_source(BOOT, allocation, &mut short).err(),
        Some(BindError::Backend(ring_io::Error::Extent))
    );
    assert!(short.is_some());
    assert!(workers.ready().is_none());
    let _source = check(workers.bind_source(BOOT, allocation, &mut input))?;
    assert!(input.is_none());
    let mut duplicate = Some(backend.pair());
    assert_eq!(
        workers.bind_source(BOOT, allocation, &mut duplicate).err(),
        Some(BindError::Inventory(Error::Claim(
            ring_claim::Error::Unavailable
        )))
    );
    assert!(duplicate.is_some());
    assert!(workers.ready().is_none());
    Ok(())
}

fn words(bytes: [u8; 52]) -> [u32; 13] {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .enumerate()
        .fold([0; 13], |mut words, (i, b)| {
            words[i] = u32::from_le_bytes(*b);
            words
        })
}

fn check_wire(
    ready: &wireless_ath12k::tx_monitor_rings::Ready<'_>,
    hw: &dp_hw::Initialized,
    notification: Notification,
) -> Result<(), String> {
    let (msi_addr, msi_data, intr) = match notification {
        Notification::Poll => (0, 0, 0),
        Notification::Group(group) => {
            let (addr, data) = hw.msi(group.index()).map_or((0, 0), |msi| {
                (u32::try_from(msi.address).unwrap_or_default(), msi.data)
            });
            (addr, data, 4 | (32 << 16))
        }
    };
    assert_eq!(
        words(check(ready.setup(Kind::Source))?),
        [
            0x0109_010b,
            0,
            0x12,
            1024 | (4 << 16) | (1 << 25),
            0x0020_0000,
            0x12,
            0x0020_0004,
            0x12,
            0,
            0,
            0,
            0,
            0,
        ]
    );
    assert_eq!(
        words(check(ready.setup(Kind::Destination))?),
        [
            0x000a_010b,
            0x0010_0000,
            0x12,
            2048 | (4 << 16),
            0x0020_0008,
            0x12,
            0x0020_000c,
            0x12,
            msi_addr,
            0,
            msi_data,
            intr,
            0,
        ]
    );
    assert_eq!(
        words(check(ready.filter(Filter::Disabled))?),
        [0x000a_011b, 2048, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        words(check(ready.filter(Filter::PowerEvidence))?),
        [
            0x040a_011b,
            2048,
            0,
            1,
            0x0800_0038,
            0,
            0,
            0xff,
            0,
            0,
            0,
            0xffff,
            0
        ]
    );

    Ok(())
}

#[test]
fn original_cursor_publication_and_wire_setup_use_identical_geometry() -> Result<(), String> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        for notification in [
            Notification::Poll,
            Notification::Group(check(dp_service::Group::new(chip, 9))?),
        ] {
            let (hw, lmac) = inventory(BOOT, chip, MemoryProfile::Low256, 42)?;
            let m = memory()?;
            let mut workers = check(
                check(Plan::new(&hw, &lmac, m, notification, &[]))?
                    .initialize(&mut InitIo::default()),
            )?;
            let sr = workers.ring(Kind::Source);
            let dr = workers.ring(Kind::Destination);
            let source_io = Backend::new(sr.geometry().words());
            let destination_io = Backend::new(dr.geometry().words());
            let mut source =
                check(workers.bind_source(BOOT, sr.allocation(), &mut Some(source_io.pair())))?;
            assert!(workers.ready().is_none());
            let mut dst = check(workers.bind_destination(
                BOOT,
                dr.allocation(),
                &mut Some(destination_io.pair()),
            ))?;
            let ready = workers.ready().ok_or("complete original inventory")?;
            assert_eq!(ready.init(), hw.init());
            assert_eq!(ready.init().radio().pdev(), 42);
            assert_eq!(source.geometry(), sr.geometry());
            assert_eq!(dst.geometry(), dr.geometry());
            check_wire(&ready, &hw, notification)?;

            // The real shared cursor writes the original 16-byte source
            // descriptor and publishes its word offset, not a byte offset.
            assert!(check(source.stage(|io, slot| io.write(slot, 0, &[7; 16])))?);
            assert_eq!(source.publish(), 1);
            assert_eq!(&source_io.0.borrow().words[..4], &[0x0707_0707; 4]);
            assert_eq!(source_io.0.borrow().events.last(), Some(&Access::Head(4)));
            source_io.0.borrow_mut().remote = 4;
            check(source.refresh())?;
            assert_eq!(source.consumed(), 1);

            destination_io.0.borrow_mut().words[..4].copy_from_slice(&[
                0x1122_3344,
                0x5566_7788,
                0x99aa_bbcc,
                0xddee_ff00,
            ]);
            destination_io.0.borrow_mut().remote = 4;
            let mut snapshot = check(dst.snapshot())?;
            let mut output = [None];
            let batch = check(snapshot.batch(&mut output, |io, slot| {
                let mut bytes = [0; 16];
                io.read(slot, 0, &mut bytes)?;
                Ok::<_, ring_io::Error<&'static str>>((bytes, false))
            }))?;
            assert_eq!(batch.copied, 1);
            assert!(batch.fault.is_none());
            assert_eq!(
                output,
                [Some([
                    0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0xcc, 0xbb, 0xaa, 0x99, 0,
                    0xff, 0xee, 0xdd
                ])]
            );
            assert_eq!(
                destination_io.0.borrow().events,
                [
                    Access::ReadRemote,
                    Access::Acquire,
                    Access::Read(0),
                    Access::Read(1),
                    Access::Read(2),
                    Access::Read(3),
                    Access::Tail(4)
                ]
            );
        }
    }
    Ok(())
}
