// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::{self, Chip, Memory, Plan, Setup},
    ce_owner::Identity,
    ce_profile,
    srng_hw::{self, Direction, DmaRegion, Io, Msi, Register, Space},
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Write(Register, u32),
    Read(Register),
    Zero(DmaRegion),
    Barrier,
}

#[derive(Debug, Default)]
struct Backend(Vec<Event>);

impl Io for Backend {
    fn write32(&mut self, register: Register, value: u32) {
        self.0.push(Event::Write(register, value));
    }
    fn read32(&mut self, register: Register) -> u32 {
        self.0.push(Event::Read(register));
        0xdead_1234
    }
    fn zero_dma(&mut self, region: DmaRegion) {
        self.0.push(Event::Zero(region));
    }
    fn publish_dma(&mut self) {
        self.0.push(Event::Barrier);
    }
}

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

const fn write(space: Space, offset: u32, value: u32) -> Event {
    Event::Write(Register { space, offset }, value)
}

fn hybrid() -> Result<Setup, String> {
    Ok(Setup {
        chip: Chip::Qcn6432,
        identity: Identity {
            boot: BOOT,
            pipe: 1,
        },
        profile: ce_profile::HOST[1],
        memory: Memory {
            source: None,
            destination: Some(check(DmaRegion::new(0x1_0000_0000, 4096))?),
            status: Some(check(DmaRegion::new(0x1_0000_2000, 8192))?),
        },
        read_pointers: check(DmaRegion::new(0x1234_0000, 512))?,
        msi: Some(Msi {
            address: 0x1_2345_0000,
            data: 0xa5a5,
        }),
    })
}

#[test]
fn ipq5332_interruptless_tx_uses_remapped_ce_resource() -> Result<(), String> {
    let ring = check(DmaRegion::new(0x12_3456_7800, 32768))?;
    let read_pointers = check(DmaRegion::new(0x20_0000, 512))?;
    let setup = Setup {
        chip: Chip::Ipq5332,
        identity: Identity {
            boot: BOOT,
            pipe: 4,
        },
        profile: ce_profile::HOST[4],
        memory: Memory {
            source: Some(ring),
            ..Memory::default()
        },
        read_pointers,
        msi: None,
    };
    let mut io = Backend::default();
    let initialized = check(Plan::new(setup))?.initialize(&mut io);
    assert!(initialized.rx.is_none());
    let tx = initialized.tx.ok_or("tx")?;
    let params = tx.parameters();
    let space = Space::CopyEngine;
    let base = 0x8000;
    let remote = check(read_pointers.slice(68 * 4, 4))?;
    assert_eq!(params.geometry.entries(), 2048);
    assert_eq!(params.ring_id, 68);
    assert_eq!(
        params.registers.doorbell(Direction::Source),
        Register {
            space,
            offset: 0x8400
        }
    );
    assert_eq!(
        io.0,
        [
            Event::Zero(ring),
            write(space, base, 0x3456_7800),
            write(space, base + 4, 0x20_0012),
            write(space, base + 8, 4),
            write(space, base + 0x30, 0),
            write(space, base + 0x34, 0),
            write(space, base + 0x1c, 0x20_0110),
            write(space, base + 0x20, 0),
            write(space, 0x8400, 0),
            write(space, 0x8404, 0),
            Event::Zero(remote),
            Event::Barrier,
            write(space, base + 0x10, 0x42),
        ]
    );
    Ok(())
}

#[test]
fn qcn6432_rx_pair_programs_exact_msi_and_pointer_words() -> Result<(), String> {
    let setup = hybrid()?;
    let mut io = Backend::default();
    let initialized = check(Plan::new(setup))?.initialize(&mut io);
    assert!(initialized.tx.is_none());
    let rx = initialized.rx.ok_or("rx")?;
    let (destination, status) = rx.parameters();
    let space = Space::Device;
    let base = 0x01b8_3000;
    let dst_remote = check(setup.read_pointers.slice(82 * 4, 4))?;
    let status_remote = check(setup.read_pointers.slice(101 * 4, 4))?;
    assert_eq!(destination.remote, dst_remote);
    assert_eq!(status.remote, status_remote);
    assert_eq!(
        destination.registers.doorbell(Direction::Source),
        Register {
            space,
            offset: base + 0x400
        }
    );
    assert_eq!(
        status.registers.doorbell(Direction::Destination),
        Register {
            space,
            offset: base + 0x40c
        }
    );
    let control = Register {
        space,
        offset: base + 0xb0,
    };
    let status_base = base + 0x58;
    let dst_ring = setup.memory.destination.ok_or("dst")?;
    let status_ring = setup.memory.status.ok_or("status")?;
    let expected = [
        Event::Zero(dst_ring),
        write(space, base + 0x48, 0x2345_0000),
        write(space, base + 0x4c, 0x101),
        write(space, base + 0x50, 0xa5a5),
        write(space, base, 0),
        write(space, base + 4, 0x40001),
        write(space, base + 8, 2),
        write(space, base + 0x30, 0x0400_0000),
        write(space, base + 0x34, 1018),
        write(space, base + 0x1c, 0x1234_0148),
        write(space, base + 0x20, 0),
        write(space, base + 0x400, 0),
        write(space, base + 0x404, 0),
        Event::Zero(dst_remote),
        Event::Barrier,
        write(space, base + 0x10, 0x42),
        Event::Read(control),
        Event::Write(control, 0xdead_0800),
        Event::Zero(status_ring),
        write(space, status_base + 0x48, 0x2345_0000),
        write(space, status_base + 0x4c, 0x101),
        write(space, status_base + 0x50, 0xa5a5),
        write(space, status_base, 0x2000),
        write(space, status_base + 4, 0x80001),
        write(space, status_base + 8, 0x6504),
        write(space, status_base + 0x24, 0x0200_0004),
        write(space, status_base + 0x14, 0x1234_0194),
        write(space, status_base + 0x18, 0),
        write(space, base + 0x408, 0),
        write(space, base + 0x40c, 0),
        Event::Zero(status_remote),
        Event::Barrier,
        write(space, status_base + 0x10, 0x40),
    ];
    assert_eq!(io.0, expected);
    Ok(())
}

#[test]
fn pipe_plan_rejects_bad_geometry_or_alias_before_any_mmio() -> Result<(), String> {
    let setup = hybrid()?;
    assert_eq!(
        Plan::new(Setup { msi: None, ..setup }).err(),
        Some(ce_hw::Error::Interrupt)
    );
    assert_eq!(
        Plan::new(Setup {
            chip: Chip::Ipq5332,
            ..setup
        })
        .err(),
        Some(ce_hw::Error::Interrupt)
    );
    assert_eq!(
        Plan::new(Setup {
            memory: Memory {
                status: None,
                ..setup.memory
            },
            ..setup
        })
        .err(),
        Some(ce_hw::Error::Geometry)
    );
    assert_eq!(
        Plan::new(Setup {
            memory: Memory {
                status: setup.memory.destination,
                ..setup.memory
            },
            ..setup
        })
        .err(),
        Some(ce_hw::Error::Hardware(srng_hw::Error::Overlap))
    );
    assert_eq!(
        Plan::new(Setup {
            memory: Memory {
                destination: Some(setup.read_pointers),
                ..setup.memory
            },
            ..setup
        })
        .err(),
        Some(ce_hw::Error::Hardware(srng_hw::Error::Overlap))
    );
    let small = check(DmaRegion::new(0x1_0000_0000, 4095))?;
    assert_eq!(
        Plan::new(Setup {
            memory: Memory {
                destination: Some(small),
                ..setup.memory
            },
            ..setup
        })
        .err(),
        Some(ce_hw::Error::Hardware(srng_hw::Error::Extent))
    );
    assert_eq!(
        Plan::new(Setup {
            read_pointers: check(DmaRegion::new(0x1234_0000, 403))?,
            ..setup
        })
        .err(),
        Some(ce_hw::Error::Hardware(srng_hw::Error::Extent))
    );
    assert_eq!(
        Plan::new(Setup {
            msi: Some(Msi {
                address: 1 << 40,
                data: 0
            }),
            ..setup
        })
        .err(),
        Some(ce_hw::Error::Hardware(srng_hw::Error::Address))
    );
    assert_eq!(
        DmaRegion::new((1 << 40) - 3, 4),
        Err(srng_hw::Error::Address)
    );
    Ok(())
}

#[path = "support/ce_fixture.rs"]
mod ce_fixture;

#[test]
fn whole_device_plan_preflights_cross_pipe_aliases_and_seals_once() -> Result<(), String> {
    let mut setup = check(ce_fixture::device_setup(BOOT, Chip::Qcn6432))?;
    let original = setup.memory[3].source;
    setup.memory[3].source = setup.memory[0].source;
    assert_eq!(
        ce_hw::DevicePlan::new(&setup).err(),
        Some(ce_hw::Error::Hardware(srng_hw::Error::Overlap))
    );
    setup.memory[3].source = original;
    let mut output = core::array::from_fn(|_| None);
    let mut io = Backend::default();
    let mut device =
        check(check(ce_hw::DevicePlan::new(&setup))?.initialize(&mut io, &mut output))?;
    assert_eq!(
        device.confirm_hif_started().err(),
        Some(ce_hw::Error::Incomplete)
    );
    let mut taken = 0;
    for index in 0..ce_hw::PIPE_COUNT {
        let pipe = check(u8::try_from(index))?;
        let owner = check(device.take(pipe))?;
        assert_eq!(
            owner.is_some(),
            ce_profile::HOST[index].source_entries != 0
                || ce_profile::HOST[index].destination_entries != 0
        );
        taken += usize::from(owner.is_some());
        assert!(check(device.take(pipe))?.is_none());
    }
    assert_eq!(taken, 7);
    let ready = check(device.confirm_hif_started())?;
    assert_eq!(ready.chip(), Chip::Qcn6432);
    assert_eq!(
        device.confirm_hif_started().err(),
        Some(ce_hw::Error::Incomplete)
    );
    Ok(())
}
