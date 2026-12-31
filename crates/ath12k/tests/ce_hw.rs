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
    type Error = core::convert::Infallible;
    fn write32(&mut self, register: Register, value: u32) -> Result<(), Self::Error> {
        self.0.push(Event::Write(register, value));
        Ok(())
    }
    fn read32(&mut self, register: Register) -> Result<u32, Self::Error> {
        self.0.push(Event::Read(register));
        Ok(0xdead_1234)
    }
    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), Self::Error> {
        self.0.push(Event::Zero(region));
        Ok(())
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        self.0.push(Event::Barrier);
        Ok(())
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
    let initialized = check(check(Plan::new(setup))?.initialize(&mut io))?;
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
    let initialized = check(check(Plan::new(setup))?.initialize(&mut io))?;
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

#[derive(Debug)]
struct FaultIo {
    attempts: usize,
    fail_at: usize,
}

impl FaultIo {
    const fn attempt(&mut self) -> Result<(), usize> {
        let index = self.attempts;
        self.attempts += 1;
        if index == self.fail_at {
            Err(index)
        } else {
            Ok(())
        }
    }
}

impl Io for FaultIo {
    type Error = usize;

    fn write32(&mut self, _: Register, _: u32) -> Result<(), Self::Error> {
        self.attempt()
    }

    fn read32(&mut self, _: Register) -> Result<u32, Self::Error> {
        self.attempt().map(|()| 0)
    }

    fn zero_dma(&mut self, _: DmaRegion) -> Result<(), Self::Error> {
        self.attempt()
    }

    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        self.attempt()
    }
}

#[test]
fn partial_register_initialization_never_issues_receive_witness() -> Result<(), String> {
    let setup = hybrid()?;
    let mut baseline = FaultIo {
        attempts: 0,
        fail_at: usize::MAX,
    };
    let _ready = check(check(Plan::new(setup))?.initialize(&mut baseline))?;
    for fail_at in 0..baseline.attempts {
        let mut io = FaultIo {
            attempts: 0,
            fail_at,
        };
        let failure = check(Plan::new(setup))?
            .initialize(&mut io)
            .err()
            .ok_or("partial setup accepted")?;
        assert_eq!(io.attempts, fail_at + 1);
        assert!(matches!(failure, ce_hw::InitError::Io {
            identity,
            kind: ce_hw::Kind::Destination | ce_hw::Kind::Status,
            reason
        } if identity == setup.identity && reason == fail_at));
    }
    Ok(())
}

#[test]
fn failed_device_initialization_preserves_completed_pipe_witnesses() -> Result<(), String> {
    let setup = check(ce_fixture::device_setup(BOOT, Chip::Ipq5332))?;
    let pipe = Setup {
        chip: setup.chip,
        identity: Identity {
            boot: BOOT,
            pipe: 0,
        },
        profile: setup.profiles[0],
        memory: setup.memory[0],
        read_pointers: setup.read_pointers,
        msi: None,
    };
    let mut baseline = FaultIo {
        attempts: 0,
        fail_at: usize::MAX,
    };
    let _first = check(check(Plan::new(pipe))?.initialize(&mut baseline))?;
    let mut io = FaultIo {
        attempts: 0,
        fail_at: baseline.attempts,
    };
    let mut output = core::array::from_fn(|_| None);
    let error = check(ce_hw::DevicePlan::new(&setup))?
        .initialize(&mut io, &mut output)
        .err()
        .ok_or("partial device accepted")?;
    assert_eq!(
        error,
        ce_hw::InitError::Io {
            identity: Identity {
                boot: BOOT,
                pipe: 1
            },
            kind: ce_hw::Kind::Destination,
            reason: baseline.attempts,
        }
    );
    assert!(output[0].is_some());
    assert!(output[1..].iter().all(Option::is_none));
    // Reinitialization cannot overwrite retained witnesses; the platform
    // must stop/fence/recover the old epoch instead.
    assert_eq!(
        check(ce_hw::DevicePlan::new(&setup))?
            .initialize(&mut io, &mut output)
            .err(),
        Some(ce_hw::InitError::Plan(ce_hw::Error::OccupiedOutput))
    );
    assert_eq!(io.attempts, baseline.attempts + 1);
    Ok(())
}

#[test]
fn coherent_word_ranges_reject_partial_outside_and_unaligned_extents() -> Result<(), srng_hw::Error>
{
    let allocation = DmaRegion::new(0x12_0000_0000, 512)?;
    assert_eq!(allocation.word_range(allocation), Ok(0..128));
    for offset in (0..512).step_by(4) {
        let word = allocation.slice(offset, 4)?;
        let index = usize::try_from(offset / 4).map_err(|_| srng_hw::Error::Extent)?;
        assert_eq!(allocation.word_range(word), Ok(index..index + 1));
    }
    assert_eq!(
        allocation.word_range(DmaRegion::new(allocation.address() - 4, 8)?),
        Err(srng_hw::Error::Extent)
    );
    assert_eq!(
        allocation.word_range(DmaRegion::new(allocation.address() + 508, 8)?),
        Err(srng_hw::Error::Extent)
    );
    assert_eq!(
        allocation.word_range(allocation.slice(1, 4)?),
        Err(srng_hw::Error::Address)
    );
    assert_eq!(
        allocation.word_range(allocation.slice(0, 3)?),
        Err(srng_hw::Error::Address)
    );
    Ok(())
}

#[test]
fn wave7_allocation_geometry_matches_all_active_ring_strides()
-> Result<(), wireless_ath12k::ce_hw::Error> {
    use wireless_ath12k::{ce_hw::Kind, ce_profile::HOST};
    let mut total = 0;
    let mut count = 0;
    for (profile, expected) in HOST.into_iter().zip([
        [Some(256), None, None],
        [None, Some(4096), Some(8192)],
        [None, Some(1024), Some(2048)],
        [Some(512), None, None],
        [Some(32768), None, None],
        [None, Some(4096), Some(8192)],
        [None; 3],
        [None; 3],
        [None; 3],
        [None, Some(1024), Some(2048)],
        [None; 3],
        [None; 3],
    ]) {
        for (kind, expected) in [Kind::Source, Kind::Destination, Kind::Status]
            .into_iter()
            .zip(expected)
        {
            let bytes = kind.allocation_bytes(profile)?;
            assert_eq!(bytes, expected);
            if let Some(bytes) = bytes {
                total += bytes;
                count += 1;
            }
        }
    }
    assert_eq!(count, 11);
    assert_eq!(total, 64256);
    let mut rounded = HOST[0];
    rounded.source_entries = 17;
    assert_eq!(Kind::Source.allocation_bytes(rounded)?, Some(512));
    rounded.source_entries = u32::MAX;
    assert!(Kind::Source.allocation_bytes(rounded).is_err());
    Ok(())
}

#[test]
fn live_ce_locations_use_exact_host_ring_pointer_slots_and_mmio_addresses() -> Result<(), String> {
    use ce_hw::{Kind, RingLocation};
    // Original IPQ5332 CE0 source, CE1 destination/status and CE4
    // interruptless HTT source; hybrid uses the same offsets in its
    // device-addressed CE aperture. Each ring ID selects its own WRP.
    let cases = [
        (0, Kind::Source, 64, 0, 0x400),
        (1, Kind::Destination, 82, 0x3000, 0x3400),
        (1, Kind::Status, 101, 0x3058, 0x3408),
        (4, Kind::Source, 68, 0x8000, 0x8400),
        (9, Kind::Destination, 90, 0x1_3000, 0x1_3400),
        (9, Kind::Status, 109, 0x1_3058, 0x1_3408),
    ];
    for (chip, space, aperture) in [
        (Chip::Ipq5332, Space::CopyEngine, 0),
        (Chip::Qcn6432, Space::Device, 0x01b8_0000),
    ] {
        for (pipe, kind, ring_id, base, head) in cases {
            let location = check(RingLocation::new(chip, pipe, kind))?;
            assert_eq!(location.ring_id, ring_id);
            let mut observed = Vec::new();
            let readback = check(location.registers.readback(|register| {
                observed.push(register);
                let value = match register.offset - aperture {
                    offset if offset == base + 4 => 0x1234,
                    offset if offset == base + 0x10 => 0x40,
                    offset if offset == head => 8,
                    offset if offset == head + 4 => 4,
                    _ => return Err("unrelated register"),
                };
                Ok(value)
            }))?;
            assert_eq!(
                observed,
                [base + 4, base + 0x10, head, head + 4].map(|offset| Register {
                    space,
                    offset: aperture + offset
                })
            );
            assert_eq!(readback.head, 8);
            assert_eq!(readback.tail, 4);
            assert!(readback.enabled());
        }
        // Firmware-only or inactive directions must not be sampled.
        for (pipe, kind) in [
            (0, Kind::Destination),
            (0, Kind::Status),
            (1, Kind::Source),
            (4, Kind::Status),
            (6, Kind::Source),
            (6, Kind::Destination),
            (12, Kind::Source),
            (255, Kind::Status),
        ] {
            assert!(RingLocation::new(chip, pipe, kind).is_err());
        }
    }
    Ok(())
}
