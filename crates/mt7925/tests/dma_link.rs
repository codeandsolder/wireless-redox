// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/mcu_rx.rs"]
mod mcu_rx;
use std::{cell::RefCell, num::NonZeroU64, rc::Rc};
use wireless_mt7925::{
    descriptor::{Buffer, RawDescriptor},
    dma_link::{DmaLink, Error, Mapping, Owners, Platform},
    firmware::{self, Patch, PatchOutcome, Ram},
    pci::{RingKind, RingMemory},
    ring::{self, Io, Ring, Slot},
    session::{Epoch, Session},
    transport::{GuardedLink, Link, Observation, Publication, Received, SessionTransport},
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Fault {
    #[default]
    None,
    Descriptor(usize),
    Barrier,
    Doorbell,
}

#[derive(Debug, Default)]
struct Device {
    descriptors: Vec<(usize, RawDescriptor)>,
    producer: usize,
    consumer: u32,
    doorbells: usize,
    fault: Fault,
}

#[derive(Clone, Debug, Default)]
struct Backend(Rc<RefCell<Device>>);

impl Io for Backend {
    type Error = Fault;

    fn write_descriptor(&mut self, index: usize, desc: RawDescriptor) -> Result<(), Fault> {
        let mut dev = self.0.borrow_mut();
        if dev.fault == Fault::Descriptor(index) {
            return Err(dev.fault);
        }
        dev.descriptors.push((index, desc));
        Ok(())
    }

    fn publish_barrier(&mut self) -> Result<(), Fault> {
        if self.0.borrow().fault == Fault::Barrier {
            Err(Fault::Barrier)
        } else {
            Ok(())
        }
    }

    fn write_producer(&mut self, index: usize) -> Result<(), Fault> {
        let mut dev = self.0.borrow_mut();
        dev.producer = index;
        dev.doorbells += 1;
        if dev.fault == Fault::Doorbell {
            Err(Fault::Doorbell)
        } else {
            Ok(())
        }
    }

    fn read_consumer(&mut self) -> Result<u32, Fault> {
        Ok(self.0.borrow().consumer)
    }

    fn consume_barrier(&mut self) -> Result<(), Fault> {
        Ok(())
    }

    fn read_rx_descriptor(&mut self, _: usize) -> Result<RawDescriptor, Fault> {
        Err(Fault::None)
    }
}

#[derive(Debug)]
struct Mock {
    ingress: mcu_rx::Fixture,
    mcu: Backend,
    firmware: Backend,
    clock: u64,
    mapped: Vec<Vec<u8>>,
    reclaimed: Vec<usize>,
    fail_at: Option<usize>,
    wrong_length_at: Option<usize>,
    progress: bool,
    admit_during_map: bool,
    close_at_commit: bool,
    waits: Vec<(RingKind, u64)>,
}

impl Mock {
    const fn new(mcu: Backend, firmware: Backend) -> Self {
        Self {
            ingress: mcu_rx::Fixture::new(EPOCH),
            mcu,
            firmware,
            clock: 0,
            mapped: Vec::new(),
            reclaimed: Vec::new(),
            fail_at: None,
            wrong_length_at: None,
            progress: true,
            admit_during_map: false,
            close_at_commit: false,
            waits: Vec::new(),
        }
    }
}

impl Platform for Mock {
    type Error = usize;
    type Mapping = usize;

    fn map(&mut self, first: &[u8], second: &[u8]) -> Result<Mapping<usize>, usize> {
        let id = self.mapped.len();
        if self.fail_at == Some(id) {
            return Err(id);
        }
        let bytes = [first, second].concat();
        let address = u64::try_from(id).map_err(|_| id)? * 0x4000 + 0x100_0000;
        let length = if self.wrong_length_at == Some(id) {
            1
        } else {
            bytes.len()
        };
        let buffer = Buffer::new(address, length).map_err(|_| id)?;
        self.mapped.push(bytes);
        if self.admit_during_map {
            self.ingress
                .stamp(RingKind::RxMcu, self.clock)
                .map_err(|_| usize::MAX)?;
        }
        Ok(Mapping { buffer, owner: id })
    }

    fn reclaim(&mut self, owner: usize) {
        assert!(!self.reclaimed.contains(&owner));
        self.reclaimed.push(owner);
    }

    fn with_receive_boundary<R>(
        &mut self,
        publish: impl FnOnce() -> R,
    ) -> Result<(wireless_mt7925::mcu_rx::Boundary, R), usize> {
        if self.close_at_commit {
            return Err(42);
        }
        Ok((self.ingress.boundary(), publish()))
    }

    fn now_ms(&self) -> u64 {
        self.clock
    }

    fn wait_tx(&mut self, ring: RingKind, deadline: u64) -> Result<(), usize> {
        self.waits.push((ring, deadline));
        if self.progress {
            let backend = match ring {
                RingKind::TxMcu => &self.mcu,
                RingKind::TxFirmware => &self.firmware,
                _ => return Err(usize::MAX),
            };
            let mut dev = backend.0.borrow_mut();
            dev.consumer = u32::try_from(dev.producer).map_err(|_| usize::MAX)?;
            self.clock += 1;
        } else {
            self.clock = deadline;
        }
        Ok(())
    }

    fn receive(&mut self, scratch: &mut [u8], deadline: u64) -> Result<Option<Received>, usize> {
        let mut dev = self.mcu.0.borrow_mut();
        let index = usize::try_from(dev.consumer).map_err(|_| usize::MAX)?;
        if index == dev.producer {
            self.clock = deadline;
            return Ok(None);
        }
        let (_, desc) = dev
            .descriptors
            .iter()
            .rev()
            .find(|(slot, _)| *slot == index)
            .ok_or(usize::MAX)?;
        let address = desc.0[0];
        let mapping = usize::try_from((address - 0x100_0000) / 0x4000).map_err(|_| usize::MAX)?;
        let packet = self.mapped.get(mapping).ok_or(usize::MAX)?;
        let cid = packet[36];
        let seq = packet[39];
        let fw = self.firmware.0.borrow();
        assert_eq!(
            usize::try_from(fw.consumer).ok(),
            Some(fw.producer),
            "command overtook firmware scatter"
        );
        let status = match cid {
            0x10 if packet[64] == 1 => 2,
            0x10 => 3,
            _ => 0,
        };
        scratch[..44].fill(0);
        scratch[37] = seq;
        scratch[40] = status;
        dev.consumer = u32::try_from(dev.producer).map_err(|_| usize::MAX)?;
        self.clock += 1;
        Ok(Some(Received {
            origin: self
                .ingress
                .stamp(RingKind::RxMcu, self.clock)
                .map_err(|_| usize::MAX)?,
            len: if matches!(cid, 7 | 0x10) { 41 } else { 44 },
        }))
    }

    fn event(&mut self, _: Observation<'_>) -> Result<(), usize> {
        Ok(())
    }
}

type TestRing<'a> = Ring<Backend, &'a mut [Slot<Owners<usize>>]>;

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn slots(kind: RingKind) -> Vec<Slot<Owners<usize>>> {
    (0..kind.spec().count).map(|_| Slot::empty()).collect()
}

fn setup(
    kind: RingKind,
    storage: &mut [Slot<Owners<usize>>],
    backend: Backend,
) -> Result<TestRing<'_>, String> {
    let base = if kind == RingKind::TxMcu {
        0x1_0000
    } else {
        0x2_0000
    };
    let memory = check(RingMemory::new(kind, base, kind.spec().count * 16))?;
    check(Ring::new_after_reset(memory, storage, 0, backend))
}

#[test]
fn full_wire_extent_split_and_single_doorbell() -> Result<(), String> {
    let mcu_io = Backend::default();
    let fw_io = Backend::default();
    let mut mcu_slots = slots(RingKind::TxMcu);
    let mut fw_slots = slots(RingKind::TxFirmware);
    let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
    let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
    let mut platform = Mock::new(mcu_io.clone(), fw_io);
    let header = [0x12; 64];
    let payload: Vec<u8> = (0..65471_u32).map(|value| value.to_le_bytes()[0]).collect();
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        check(link.publish(RingKind::TxMcu, &header, &payload))?;
        check(link.publish(RingKind::TxFirmware, &[], &[0xaa; 4096]))?;
        assert_eq!(check(link.reap_completions())?, 0);
        check(link.flush_firmware(3000))?;
        assert_eq!(check(link.reap_completions())?, 0);
    }
    assert_eq!(mcu.published(), 3);
    assert_eq!(fw.published(), 0);
    assert_eq!(
        platform.mapped[..5].concat(),
        [header.as_slice(), payload.as_slice()].concat()
    );
    assert_eq!(
        platform.mapped.iter().map(Vec::len).collect::<Vec<_>>(),
        [16383, 16383, 16383, 16383, 3, 4096]
    );
    assert_eq!(platform.reclaimed, [5]);
    assert_eq!(platform.waits, [(RingKind::TxFirmware, 3000)]);
    let hw = mcu_io.0.borrow();
    assert_eq!(hw.doorbells, 1);
    assert_eq!(hw.producer, 3);
    assert_eq!(
        hw.descriptors[0].1.0,
        [0x100_0000, 0x3fff_3fff, 0x100_4000, 0]
    );
    assert_eq!(
        hw.descriptors[1].1.0,
        [0x100_8000, 0x3fff_3fff, 0x100_c000, 0]
    );
    assert_eq!(hw.descriptors[2].1.0, [0x101_0000, 0x4003_0000, 0, 0]);
    drop(hw);
    mcu_io.0.borrow_mut().consumer = 3;
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        assert_eq!(check(link.reap_completions())?, 3);
    }
    assert_eq!(platform.reclaimed, [5, 0, 1, 2, 3, 4]);
    Ok(())
}

#[test]
fn mapping_and_descriptor_failures_rollback_whole_unpublished_chain() -> Result<(), String> {
    for case in 0..5 {
        let mcu_io = Backend::default();
        let fw_io = Backend::default();
        let mut mcu_slots = slots(RingKind::TxMcu);
        let mut fw_slots = slots(RingKind::TxFirmware);
        let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
        let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
        let mut platform = Mock::new(mcu_io.clone(), fw_io);
        let expected = match case {
            0 => {
                platform.fail_at = Some(1);
                Error::Platform(1)
            }
            1 => {
                platform.fail_at = Some(4);
                Error::Platform(4)
            }
            2 => {
                platform.wrong_length_at = Some(2);
                Error::MappingLength
            }
            3 => {
                mcu_io.0.borrow_mut().fault = Fault::Descriptor(1);
                Error::Ring(ring::Error::Io(Fault::Descriptor(1)))
            }
            _ => {
                mcu_io.0.borrow_mut().fault = Fault::Barrier;
                Error::Ring(ring::Error::Io(Fault::Barrier))
            }
        };
        {
            let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
            assert_eq!(
                link.publish(RingKind::TxMcu, &[0; 64], &vec![0; 65471]),
                Err(Publication::Unpublished(expected))
            );
        }
        assert_eq!(mcu.queued(), 0);
        assert_eq!(mcu_io.0.borrow().doorbells, 0);
        platform.reclaimed.sort_unstable();
        assert_eq!(
            platform.reclaimed,
            (0..platform.mapped.len()).collect::<Vec<_>>()
        );
    }
    Ok(())
}

#[test]
fn ambiguous_doorbell_retains_mappings_until_reset_fence() -> Result<(), String> {
    let mcu_io = Backend::default();
    let fw_io = Backend::default();
    let mut mcu_slots = slots(RingKind::TxMcu);
    let mut fw_slots = slots(RingKind::TxFirmware);
    let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
    let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
    let mut platform = Mock::new(mcu_io, fw_io.clone());
    fw_io.0.borrow_mut().fault = Fault::Doorbell;
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        assert_eq!(
            link.publish(RingKind::TxFirmware, &[], &[1, 2]),
            Err(Publication::Ambiguous(Error::Ring(ring::Error::Io(
                Fault::Doorbell
            ))))
        );
    }
    assert!(fw.is_faulted());
    assert_eq!(fw.queued(), 1);
    assert_eq!(platform.reclaimed, [] as [usize; 0]);
    fw.begin_drain_after_fence();
    let owner = check(fw.drain_next())?.ok_or("lost mapping")?;
    owner.reclaim(&mut platform);
    assert_eq!(platform.reclaimed, [0]);
    Ok(())
}

#[test]
fn full_ring_waits_and_fence_timeout_preserves_owners() -> Result<(), String> {
    let mcu_io = Backend::default();
    let fw_io = Backend::default();
    let mut mcu_slots = slots(RingKind::TxMcu);
    let mut fw_slots = slots(RingKind::TxFirmware);
    let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
    let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
    let mut platform = Mock::new(mcu_io, fw_io);
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        for _ in 0..RingKind::TxFirmware.capacity() {
            check(link.publish(RingKind::TxFirmware, &[], &[1]))?;
        }
    }
    assert_eq!(fw.published(), 126);
    platform.progress = false;
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        assert_eq!(
            link.publish(RingKind::TxFirmware, &[], &[2]),
            Err(Publication::Unpublished(Error::Timeout))
        );
        assert_eq!(link.flush_firmware(4000), Err(Error::Timeout));
    }
    assert_eq!(fw.published(), 126);
    assert_eq!(platform.reclaimed, [] as [usize; 0]);
    platform.progress = true;
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        // The ring was full; the guarded attempt waits for old work to
        // drain before evaluating current admission, then declines publication.
        assert_eq!(
            link.publish_guarded(RingKind::TxFirmware, &[], &[3], |_| {
                Err(Error::Platform(42))
            }),
            Err(Publication::Unpublished(Error::Platform(42)))
        );
        check(link.publish(RingKind::TxFirmware, &[], &[4]))?;
        check(link.flush_firmware(8000))?;
    }
    assert_eq!(fw.queued(), 0);
    assert_eq!(platform.reclaimed, (0..128).collect::<Vec<_>>());
    assert_eq!(
        platform.waits,
        [
            (RingKind::TxFirmware, 3000),
            (RingKind::TxFirmware, 4000),
            (RingKind::TxFirmware, 7000),
            (RingKind::TxFirmware, 8000)
        ]
    );
    Ok(())
}

fn simulate_vendor_download(patch_bytes: &[u8], ram_bytes: &[u8]) -> Result<(), String> {
    let patch = check(Patch::parse(patch_bytes))?;
    let ram = check(Ram::parse(ram_bytes))?;
    let expected: Vec<u8> = patch
        .regions()
        .map(|region| region.bytes)
        .chain(
            ram.regions()
                .filter(|region| region.downloadable())
                .map(|region| region.bytes),
        )
        .flatten()
        .copied()
        .collect();
    let mcu_io = Backend::default();
    let fw_io = Backend::default();
    let mut mcu_slots = slots(RingKind::TxMcu);
    let mut fw_slots = slots(RingKind::TxFirmware);
    let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
    let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
    let mut platform = Mock::new(mcu_io, fw_io.clone());
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            check(firmware::load_patch(&mut transport, patch))?,
            PatchOutcome::Downloaded
        );
        check(firmware::load_ram(&mut transport, ram))?;
        check(link.reap_completions())?;
    }
    assert_eq!(mcu.queued(), 0);
    assert_eq!(fw.queued(), 0);
    let mapped_id = |desc: RawDescriptor| {
        usize::try_from((desc.0[0] - 0x100_0000) / 0x4000).map_err(|e| e.to_string())
    };
    let mut actual = Vec::new();
    for (_, descriptor) in &fw_io.0.borrow().descriptors {
        let bytes = &platform.mapped[mapped_id(*descriptor)?];
        assert!(!bytes.is_empty() && bytes.len() <= 4096);
        actual.extend_from_slice(bytes);
    }
    assert_eq!(actual, expected);
    let mut reclaimed = platform.reclaimed;
    reclaimed.sort_unstable();
    assert_eq!(reclaimed, (0..platform.mapped.len()).collect::<Vec<_>>());
    assert!(session.is_idle());
    Ok(())
}

#[test]
fn firmware_loader_uses_actual_ring_owners() -> Result<(), String> {
    let mut patch = vec![0; 160 + 4097];
    for (offset, value) in [
        (44, 1_u32),
        (96, 2),
        (100, 160),
        (104, 4097),
        (108, 0x90_0000),
        (112, 4097),
    ] {
        patch[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    patch[160..].fill(0x55);
    let mut ram = vec![0; 4097 + 7 + 80 + 36];
    ram[..4097].fill(0x66);
    ram[4097..4104].fill(0x77);
    let table = 4104;
    ram[table + 16..table + 20].copy_from_slice(&0x90_d000_u32.to_le_bytes());
    ram[table + 20..table + 24].copy_from_slice(&4097_u32.to_le_bytes());
    ram[table + 24] = 0x20;
    ram[table + 60..table + 64].copy_from_slice(&7_u32.to_le_bytes());
    ram[table + 64] = 0x40;
    ram[table + 82] = 2;
    simulate_vendor_download(&patch, &ram)
}

fn installed_image(name: &str) -> Result<Vec<u8>, String> {
    let file = std::path::Path::new(name)
        .file_name()
        .ok_or("missing filename")?;
    let fixture = std::path::Path::new("tests/fixtures/mt7925").join(file);
    match std::fs::read(&fixture) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::read(std::path::Path::new("/lib/firmware").join(name)).map_err(|error| {
                format!(
                    "{} or installed uncompressed image: {error}",
                    fixture.display()
                )
            })
        }
        Err(error) => Err(error.to_string()),
    }
}

#[test]
#[ignore = "requires uncompressed vendor firmware fixtures; simulation only"]
fn installed_vendor_firmware_download() -> Result<(), String> {
    let patch = installed_image(
        wireless_mt7925::pci::ROM_PATCH
            .to_str()
            .map_err(|e| e.to_string())?,
    )?;
    let ram = installed_image(
        wireless_mt7925::pci::RAM_FIRMWARE
            .to_str()
            .map_err(|e| e.to_string())?,
    )?;
    simulate_vendor_download(&patch, &ram)
}

type GuardedTransport<'a, 'b, 'c> =
    SessionTransport<'a, DmaLink<'b, Backend, Mock, &'c mut [Slot<Owners<usize>>]>>;

const GUARDED_COMMAND: wireless_mt7925::mcu::Command = wireless_mt7925::mcu::Command::Legacy {
    id: 1,
    kind: wireless_mt7925::mcu::LegacyKind::Basic,
    destination: wireless_mt7925::mcu::Destination::Network,
};

fn guarded_denials(transport: &mut GuardedTransport<'_, '_, '_>, mcu_io: &Backend) {
    use wireless_mt7925::{session::Reply, transport};
    // A revocation after staging but before visibility must not consume
    // the MCU session or expose a descriptor, even with multiple mappings.
    assert_eq!(
        transport.transact_guarded(GUARDED_COMMAND, Reply::Expected, &vec![0; 32000], |_| {
            assert_eq!(mcu_io.0.borrow().doorbells, 0);
            assert_eq!(mcu_io.0.borrow().descriptors.len(), 1);
            Err(Error::Platform(91))
        }),
        Err(transport::Error::Publication(Publication::Unpublished(
            Error::Platform(91)
        )))
    );
    assert!(transport.is_idle());
    assert_eq!(
        transport.transact_guarded(GUARDED_COMMAND, Reply::Expected, &[1], |_| Ok(())),
        Err(transport::Error::Publication(Publication::Unpublished(
            Error::GateSkipped
        )))
    );
    assert!(transport.is_idle());
    // A native policy revocation while obtaining the outer shared
    // admission lock must be checked at commit, not before waiting.
    let current = core::cell::Cell::new(true);
    assert_eq!(
        transport.transact_guarded(GUARDED_COMMAND, Reply::Expected, &[1], |doorbell| {
            doorbell.with_precondition(
                || {
                    if current.get() {
                        Ok(())
                    } else {
                        Err(Error::Platform(93))
                    }
                },
                |doorbell| {
                    current.set(false);
                    doorbell.commit();
                    Ok(())
                },
            )
        }),
        Err(transport::Error::Publication(Publication::Unpublished(
            Error::Platform(93)
        )))
    );
    assert!(transport.is_idle());
}

#[test]
fn guarded_commands_preserve_visibility_and_original_dma_ownership() -> Result<(), String> {
    use wireless_mt7925::{mcu::Response, session::Reply, transport};
    let mcu_io = Backend::default();
    let fw_io = Backend::default();
    let mut mcu_slots = slots(RingKind::TxMcu);
    let mut fw_slots = slots(RingKind::TxFirmware);
    let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
    let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
    let mut platform = Mock::new(mcu_io.clone(), fw_io);
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        guarded_denials(&mut transport, &mcu_io);
        // The real producer transition happens within the admission scope.
        // Firmware response consumption happens only after the scope exits.
        assert_eq!(
            check(transport.transact_guarded(
                GUARDED_COMMAND,
                Reply::Expected,
                &[2],
                |doorbell| {
                    assert_eq!(mcu_io.0.borrow().doorbells, 0);
                    doorbell.commit();
                    assert_eq!(mcu_io.0.borrow().doorbells, 1);
                    assert_eq!(mcu_io.0.borrow().consumer, 0);
                    doorbell.commit();
                    assert_eq!(mcu_io.0.borrow().doorbells, 1);
                    Ok(())
                }
            ))?,
            Response::Data(&[])
        );
        assert!(transport.is_idle());
        assert_eq!(mcu_io.0.borrow().consumer, 1);
        // A barrier failure is definitely unpublished despite attempted
        // commit. A later successful command must reuse the live session.
        mcu_io.0.borrow_mut().fault = Fault::Barrier;
        assert_eq!(
            transport.transact_guarded(GUARDED_COMMAND, Reply::Expected, &[3], |doorbell| {
                doorbell.commit();
                Ok(())
            }),
            Err(transport::Error::Publication(Publication::Unpublished(
                Error::Ring(ring::Error::Io(Fault::Barrier))
            )))
        );
        assert!(transport.is_idle());
        mcu_io.0.borrow_mut().fault = Fault::None;
        // An error returned *after* visibility must never be treated as
        // a rejected unpublished request or permit a second MCU command.
        assert_eq!(
            transport.transact_guarded(GUARDED_COMMAND, Reply::Expected, &[4], |doorbell| {
                doorbell.commit();
                Err(Error::Platform(92))
            }),
            Err(transport::Error::Publication(Publication::Ambiguous(
                Error::Platform(92)
            )))
        );
        assert!(!transport.is_idle());
        assert_eq!(
            transport.send(GUARDED_COMMAND, &[5]),
            Err(transport::Error::Session(
                wireless_mt7925::session::Error::RecoveryRequired
            ))
        );
    }
    assert_eq!(mcu_io.0.borrow().doorbells, 2);
    assert_eq!(mcu.queued(), 1);
    platform.reclaimed.sort_unstable();
    assert_eq!(
        platform.reclaimed,
        (0..platform.mapped.len() - 1).collect::<Vec<_>>()
    );
    mcu.begin_drain_after_fence();
    check(mcu.drain_next())?
        .ok_or("lost visible command")?
        .reclaim(&mut platform);
    assert_eq!(
        platform.reclaimed,
        (0..platform.mapped.len()).collect::<Vec<_>>()
    );

    Ok(())
}

#[test]
fn guarded_ambiguous_hardware_doorbell_retains_mappings() -> Result<(), String> {
    use wireless_mt7925::{session::Reply, transport};
    let mcu_io = Backend::default();
    let fw_io = Backend::default();
    let mut mcu_slots = slots(RingKind::TxMcu);
    let mut fw_slots = slots(RingKind::TxFirmware);
    mcu_io.0.borrow_mut().fault = Fault::Doorbell;
    let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
    let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
    let mut platform = Mock::new(mcu_io, fw_io);
    let mut scratch = [0; 64];
    let mut session = Session::new(EPOCH);
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
        assert_eq!(
            transport.transact_guarded(GUARDED_COMMAND, Reply::Expected, &[6], |doorbell| {
                doorbell.commit();
                Ok(())
            }),
            Err(transport::Error::Publication(Publication::Ambiguous(
                Error::Ring(ring::Error::Io(Fault::Doorbell))
            )))
        );
        assert!(!transport.is_idle());
    }
    assert_eq!(mcu.queued(), 1);
    assert_eq!(platform.reclaimed.len() + 1, platform.mapped.len());
    mcu.begin_drain_after_fence();
    check(mcu.drain_next())?
        .ok_or("lost ambiguous command")?
        .reclaim(&mut platform);
    assert_eq!(platform.reclaimed.len(), platform.mapped.len());
    Ok(())
}

#[test]
fn publication_boundary_includes_admissions_during_mapping() -> Result<(), String> {
    let mcu_io = Backend::default();
    let fw_io = Backend::default();
    let mut mcu_slots = slots(RingKind::TxMcu);
    let mut fw_slots = slots(RingKind::TxFirmware);
    let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
    let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
    let mut platform = Mock::new(mcu_io.clone(), fw_io);
    platform.admit_during_map = true;
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        let boundary =
            check(
                link.publish_guarded(RingKind::TxMcu, &[1; 64], &[2; 32], |doorbell| {
                    doorbell.commit();
                    Ok(())
                }),
            )?;
        assert_eq!(boundary.serial(), 1);
    }
    assert_eq!(mcu_io.0.borrow().doorbells, 1);
    Ok(())
}

#[test]
fn closed_receive_admission_rolls_back_staged_mappings_without_doorbell() -> Result<(), String> {
    let mcu_io = Backend::default();
    let fw_io = Backend::default();
    let mut mcu_slots = slots(RingKind::TxMcu);
    let mut fw_slots = slots(RingKind::TxFirmware);
    let mut mcu = setup(RingKind::TxMcu, &mut mcu_slots, mcu_io.clone())?;
    let mut fw = setup(RingKind::TxFirmware, &mut fw_slots, fw_io.clone())?;
    let mut platform = Mock::new(mcu_io.clone(), fw_io);
    platform.close_at_commit = true;
    {
        let mut link = check(DmaLink::new(&mut mcu, &mut fw, &mut platform))?;
        assert_eq!(
            link.publish(RingKind::TxMcu, &[1; 64], &[2; 32]),
            Err(Publication::Unpublished(Error::Platform(42)))
        );
    }
    assert_eq!(mcu.queued(), 0);
    assert_eq!(mcu_io.0.borrow().doorbells, 0);
    assert_eq!(platform.reclaimed, [0]);
    Ok(())
}
