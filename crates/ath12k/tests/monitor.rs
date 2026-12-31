// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use wireless_ath12k::{
    monitor::{
        self, Buffer, Completion, End, Error, Event, PollError, Pool, Record, RefillStop, Slot,
    },
    platform_lifecycle::{
        DevicesDrained, GroupDrained, Inventory, Ops, Quiesced, Recovery, Shutdown,
    },
    rx_wire::Window,
    srng::{Destination, DestinationIo, Geometry, RemoteIo, Slot as RingSlot, Source, SourceIo},
    transport::BootIdentity,
};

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

fn wire(id: u32, ppdu: u32, info: u32) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&id.to_le_bytes());
    bytes[8..12].copy_from_slice(&ppdu.to_le_bytes());
    bytes[12..].copy_from_slice(&info.to_le_bytes());
    bytes
}

type Writes = Rc<RefCell<Vec<(u32, [u8; 16])>>>;

#[derive(Clone, Debug, Default)]
struct Io {
    remote: Rc<Cell<u32>>,
    writes: Writes,
    heads: Rc<RefCell<Vec<u32>>>,
    tails: Rc<RefCell<Vec<u32>>>,
    records: Rc<RefCell<Vec<[u8; 16]>>>,
    fail: Rc<Cell<Option<u32>>>,
}
impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        self.remote.get()
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Io {
    fn publish_head(&mut self, offset: u32) {
        self.heads.borrow_mut().push(offset);
    }
}
impl DestinationIo for Io {
    fn publish_tail(&mut self, offset: u32) {
        self.tails.borrow_mut().push(offset);
    }
}
impl Io {
    fn write(&self, slot: RingSlot, bytes: [u8; 16]) -> Result<(), u32> {
        if self.fail.get() == Some(slot.index()) {
            return Err(slot.index());
        }
        self.writes.borrow_mut().push((slot.index(), bytes));
        Ok(())
    }
    fn read(&self, slot: RingSlot) -> Result<[u8; 16], u32> {
        if self.fail.get() == Some(slot.index()) {
            return Err(slot.index());
        }
        self.records
            .borrow()
            .get(slot.index() as usize)
            .copied()
            .ok_or_else(|| slot.index())
    }
}
#[derive(Debug)]
struct Page<'a> {
    id: u32,
    drops: &'a RefCell<Vec<u32>>,
}
impl Drop for Page<'_> {
    fn drop(&mut self) {
        self.drops.borrow_mut().push(self.id);
    }
}
fn page(id: u32, drops: &RefCell<Vec<u32>>) -> Result<Buffer<Page<'_>>, String> {
    Ok(Buffer {
        window: check(Window::new(0x10_0000 + u64::from(id) * 4096))?,
        owner: Page { id, drops },
    })
}
fn storage<T>(geometry: Geometry) -> Result<Vec<Slot<T>>, String> {
    Ok((0..check(monitor::slots(geometry))?)
        .map(|_| Slot::vacant())
        .collect())
}

#[test]
fn descriptor_fields_and_empty_cookie_are_independent() -> Result<(), String> {
    let address = check(Window::new(0x12_3456_7800))?;
    assert_eq!(
        check(monitor::source(address, 0x3_ffff))?,
        [
            0x00, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0xff, 0xff, 3, 0, 0, 0, 0, 0
        ]
    );
    assert_eq!(
        monitor::source(address, monitor::ID_COUNT),
        Err(Error::UnknownId(monitor::ID_COUNT))
    );
    assert_eq!(
        check(monitor::destination(wire(0xffff_ffff, 17, 0xffff_ffff)))?,
        Completion::Empty
    );
    assert_eq!(
        check(monitor::destination(wire(
            0xfffc_0003,
            0x1234_5678,
            0xba56_07ff
        )))?,
        Completion::Buffer(Record {
            id: 3,
            ppdu: 0x1234_5678,
            bytes: 2048,
            end: End::Ppdu,
            initiator: true,
            ring: 0xa5,
            loops: 0xb
        })
    );
    for (reason, end) in [
        (0, End::Full),
        (1, End::Flush),
        (2, End::Ppdu),
        (3, End::Truncated),
    ] {
        for offset in 0..=0x0fff_u16 {
            let decoded = monitor::destination(wire(1, 2, (reason << 16) | u32::from(offset)));
            if end.has_data() && offset >= 2048 {
                assert_eq!(decoded, Err(Error::Extent(offset)));
                continue;
            }
            let Completion::Buffer(record) = check(decoded)? else {
                return Err("buffer".into());
            };
            assert_eq!(record.end, end);
            assert_eq!(record.bytes, if end.has_data() { offset + 1 } else { 0 });
        }
    }
    Ok(())
}

#[derive(Default)]
struct Fence;
impl Ops for Fence {
    type Error = ();
    fn shutdown_group(
        &mut self,
        _: &wireless_ath12k::platform_lifecycle::Inventory,
        _: wireless_ath12k::platform_lifecycle::GroupShutdown,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn shutdown(&mut self, _: BootIdentity, _: Shutdown) -> Result<(), ()> {
        Ok(())
    }
    fn drain(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), ()> {
        Ok(())
    }
    fn join_producers(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn join_group_callbacks(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn drain_group(&mut self, _: &DevicesDrained<'_>) -> Result<(), ()> {
        Ok(())
    }
    fn release(&mut self, _: BootIdentity, _: &GroupDrained<'_>) -> Result<(), ()> {
        Ok(())
    }
}
fn fenced(boot: BootIdentity) -> Result<Recovery, String> {
    let mut recovery = Recovery::new(&check(Inventory::new(&[Some(boot), None, None]))?);
    while recovery.quiesced().is_none() {
        check(recovery.advance(&mut Fence))?;
    }
    Ok(recovery)
}

fn refill_prefix<'a>(
    pool: &mut Pool<Page<'a>, Vec<Slot<Page<'a>>>>,
    geometry: Geometry,
    drops: &'a RefCell<Vec<u32>>,
) -> (Source<Io>, Io, u32) {
    let io = Io::default();
    let mut src = Source::new(geometry, io.clone());
    let mut serial = 0;
    let mut alloc = || {
        serial += 1;
        page(serial, drops)
    };
    io.fail.set(Some(2));
    let report = pool.refill(&mut src, 9, &mut alloc, |io, slot, bytes| {
        io.write(slot, bytes)
    });
    assert_eq!(report.posted, 2);
    assert_eq!(report.stop, Some(RefillStop::Write(2)));
    assert_eq!(pool.live(), 2);
    assert_eq!(*drops.borrow(), [3]);
    assert_eq!(*io.heads.borrow(), [8]);
    io.remote.set(8);
    io.fail.set(None);
    assert_eq!(
        pool.refill(&mut src, 9, &mut alloc, |io, slot, bytes| io
            .write(slot, bytes))
            .posted,
        1
    );
    assert_eq!(pool.live(), 3);
    assert_eq!(pool.debt(), 0);
    // Consumption of all posted supply descriptors does not return owners.
    io.remote.set(12);
    assert_eq!(
        pool.refill(&mut src, 9, &mut alloc, |io, slot, bytes| io
            .write(slot, bytes))
            .posted,
        0
    );
    assert_eq!(*drops.borrow(), [3]);
    (src, io, serial)
}

#[test]
fn prefix_publication_and_terminal_owner_retirement() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let drops = RefCell::new(Vec::new());
    let mut pool = check(Pool::new(BOOT, geometry, storage(geometry)?))?;
    let (mut src, io, mut serial) = refill_prefix(&mut pool, geometry, &drops);
    let mut alloc = || {
        serial += 1;
        page(serial, &drops)
    };
    let dest = Io::default();
    *dest.records.borrow_mut() = vec![
        wire(0xffff_ffff, 0, 1 << 19),
        wire(1, 7, 0x0200_0000 | 128),
        wire(0, 7, (2 << 16) | 64),
    ];
    dest.remote.set(12);
    let mut destination_ring = Destination::new(geometry, dest.clone());
    let mut scratch = [const { None }; 2];
    let mut completed = Vec::new();
    let report = pool.poll(
        &mut destination_ring,
        1,
        2,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            if let Event::Buffer { record, buffer } = event {
                assert!(!dest.tails.borrow().is_empty());
                completed.push((record.id, buffer.owner.id));
            }
            Ok(())
        },
    );
    assert_eq!(
        (report.ppdus, report.descriptors, report.more),
        (0, 2, true)
    );
    assert_eq!(completed, [(1, 2)]);
    let report = pool.poll(
        &mut destination_ring,
        1,
        9,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            if let Event::Buffer { record, buffer } = event {
                completed.push((record.id, buffer.owner.id));
            }
            Ok(())
        },
    );
    assert_eq!(
        (report.ppdus, report.descriptors, report.more),
        (1, 1, false)
    );
    assert_eq!(completed, [(1, 2), (0, 1)]);
    assert_eq!(pool.live(), 1);
    // IDs rotate beyond the just-retired slots. A duplicate cannot claim
    // the replacement owner after the original supply ring wraps.
    assert_eq!(
        pool.refill(&mut src, 9, &mut alloc, |io, slot, bytes| io
            .write(slot, bytes))
            .posted,
        2
    );
    let ids: Vec<_> = io
        .writes
        .borrow()
        .iter()
        .map(|(_, bytes)| u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]))
        .collect();
    assert_eq!(ids, [0, 1, 2, 3, 4]);
    dest.records.borrow_mut().push(wire(0, 9, 2 << 16));
    dest.remote.set(0);
    let report = pool.poll(
        &mut destination_ring,
        1,
        9,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            drop(event);
            Ok(())
        },
    );
    assert_eq!(
        report.fault,
        Some(PollError::Descriptor {
            slot: 3,
            wire: wire(0, 9, 2 << 16),
            reason: Error::UnknownId(0)
        })
    );
    assert_eq!(report.descriptors, 0);
    assert_eq!(pool.live(), 3);
    verify_fenced_retirement(&mut pool, &drops)
}

fn verify_fenced_retirement<'a>(
    pool: &mut Pool<Page<'a>, Vec<Slot<Page<'a>>>>,
    drops: &RefCell<Vec<u32>>,
) -> Result<(), String> {
    let wrong = fenced(OTHER)?;
    assert_eq!(
        pool.drain(wrong.quiesced().ok_or("proof")?, drop),
        Err(Error::Inactive)
    );
    assert_eq!(pool.live(), 3);
    let fence = fenced(BOOT)?;
    check(pool.drain(fence.quiesced().ok_or("proof")?, drop))?;
    assert_eq!(pool.live(), 0);
    let mut retired = drops.borrow().clone();
    retired.sort_unstable();
    assert_eq!(retired, [1, 2, 3, 4, 5, 6]);
    check(pool.drain(fence.quiesced().ok_or("proof")?, drop))?;
    assert_eq!(drops.borrow().len(), retired.len());
    Ok(())
}

#[test]
fn read_fault_keeps_failed_record_and_accounts_prefix() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let drops = RefCell::new(Vec::new());
    let mut pool = check(Pool::new(BOOT, geometry, storage(geometry)?))?;
    let mut src = Source::new(geometry, Io::default());
    let mut serial = 0;
    let report = pool.refill(
        &mut src,
        3,
        || {
            serial += 1;
            page(serial, &drops)
        },
        |io, slot, bytes| io.write(slot, bytes),
    );
    assert_eq!(report.posted, 3);
    let io = Io::default();
    *io.records.borrow_mut() = vec![
        wire(0, 0, 1 << 16),
        wire(1, 1, 3 << 16),
        wire(2, 2, 2 << 16),
    ];
    io.remote.set(12);
    io.fail.set(Some(1));
    let mut ring = Destination::new(geometry, io.clone());
    let mut scratch = [const { None }; 3];
    let report = pool.poll(
        &mut ring,
        3,
        3,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            drop(event);
            Ok(())
        },
    );
    assert_eq!(
        (report.descriptors, report.ppdus, report.more),
        (1, 0, true)
    );
    assert_eq!(report.fault, Some(PollError::Read { slot: 1, reason: 1 }));
    assert_eq!(pool.live(), 2);
    assert_eq!(*io.tails.borrow(), [4]);
    io.fail.set(None);
    let report = pool.poll(
        &mut ring,
        1,
        3,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            drop(event);
            Ok(())
        },
    );
    assert_eq!(
        (report.descriptors, report.ppdus, report.more),
        (2, 1, false)
    );
    assert_eq!(report.fault, None);
    assert_eq!(pool.live(), 0);
    assert_eq!(*drops.borrow(), [1, 2, 3]);
    Ok(())
}

#[test]
fn malformed_descriptor_retains_exact_wire_and_unreturned_owner() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let drops = RefCell::new(Vec::new());
    let mut pool = check(Pool::new(BOOT, geometry, storage(geometry)?))?;
    let mut src = Source::new(geometry, Io::default());
    let mut serial = 0;
    let report = pool.refill(
        &mut src,
        3,
        || {
            serial += 1;
            page(serial, &drops)
        },
        |io, slot, bytes| io.write(slot, bytes),
    );
    assert_eq!(report.posted, 3);

    let io = Io::default();
    let mut invalid = wire(1, 0x1234_5678, 0xba56_0800);
    invalid[4..8].copy_from_slice(&0xfeed_beef_u32.to_le_bytes());
    *io.records.borrow_mut() = vec![wire(0, 0, 1 << 16), invalid, wire(2, 2, 2 << 16)];
    io.remote.set(12);
    let mut ring = Destination::new(geometry, io.clone());
    let mut scratch = [const { None }; 3];
    let report = pool.poll(
        &mut ring,
        3,
        3,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            drop(event);
            Ok(())
        },
    );
    assert_eq!(
        report.fault,
        Some(PollError::Descriptor {
            slot: 1,
            wire: invalid,
            reason: Error::Extent(2048),
        })
    );
    assert_eq!(
        (report.descriptors, report.ppdus, report.more),
        (1, 0, true)
    );
    assert_eq!(*io.tails.borrow(), [4]);
    assert_eq!(pool.live(), 2);
    assert_eq!(*drops.borrow(), [1]);

    // A malformed remote cursor is distinguishable from a bad descriptor,
    // and may neither read nor return any additional owner.
    io.remote.set(13);
    let report = pool.poll(
        &mut ring,
        3,
        3,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            drop(event);
            Ok(())
        },
    );
    assert_eq!(
        report.fault,
        Some(PollError::State(Error::Ring(
            wireless_ath12k::srng::Error::InvalidRemotePointer(13)
        )))
    );
    assert_eq!(*io.tails.borrow(), [4]);
    assert_eq!(pool.live(), 2);
    assert_eq!(*drops.borrow(), [1]);

    let fence = fenced(BOOT)?;
    check(pool.drain(fence.quiesced().ok_or("proof")?, drop))?;
    assert_eq!(*drops.borrow(), [1, 2, 3]);
    Ok(())
}

#[test]
fn allocation_fault_publishes_only_prefix_and_empty_snapshot_catches_late_record()
-> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let drops = RefCell::new(Vec::new());
    let mut pool = check(Pool::new(BOOT, geometry, storage(geometry)?))?;
    let source_io = Io::default();
    let mut src = Source::new(geometry, source_io);
    let mut serial = 0;
    let report = pool.refill(
        &mut src,
        3,
        || {
            serial += 1;
            if serial == 3 {
                Err("allocation".to_owned())
            } else {
                page(serial, &drops)
            }
        },
        |io, slot, bytes| io.write(slot, bytes),
    );
    assert_eq!(report.posted, 2);
    assert_eq!(
        report.stop,
        Some(RefillStop::Allocate("allocation".to_owned()))
    );
    assert_eq!(pool.live(), 2);
    assert_eq!(pool.debt(), 1);
    let io = Io::default();
    *io.records.borrow_mut() = vec![wire(0, 0, 2 << 16), wire(1, 1, 2 << 16)];
    io.remote.set(4);
    let mut ring = Destination::new(geometry, io.clone());
    let mut scratch = [const { None }; 2];
    let report = pool.poll(
        &mut ring,
        0,
        2,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            drop(event);
            Ok(())
        },
    );
    assert_eq!(report.descriptors, 0);
    assert_eq!(pool.live(), 2);
    let report = pool.poll(
        &mut ring,
        2,
        2,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            // A second record arrives after the first snapshot.
            io.remote.set(8);
            drop(event);
            Ok(())
        },
    );
    assert_eq!(
        (report.descriptors, report.ppdus, report.more),
        (1, 1, true)
    );
    assert_eq!(pool.live(), 1);
    let report = pool.poll(
        &mut ring,
        2,
        2,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            drop(event);
            Ok(())
        },
    );
    assert_eq!(
        (report.descriptors, report.ppdus, report.more),
        (1, 1, false)
    );
    assert_eq!(*drops.borrow(), [1, 2]);
    assert_eq!(pool.live(), 0);
    Ok(())
}

fn capture_address(id: u32) -> Result<wireless_ath12k::monitor_status::PacketAddress, String> {
    use wireless_ath12k::monitor_status::{BUFFER_ADDRESS, Fragment};
    let header = (u64::from(BUFFER_ADDRESS) << 1) | (16 << 10);
    let mut bytes = header.to_le_bytes().to_vec();
    bytes.extend(u64::from(id).to_le_bytes());
    bytes.extend(100_u16.to_le_bytes());
    bytes.extend([0; 6]);
    check(
        check(Fragment::parse(&bytes))?
            .iter()
            .next()
            .ok_or("capture reference")?
            .packet(),
    )?
    .ok_or_else(|| "address".into())
}

#[test]
fn embedded_capture_retires_original_owner_and_prevents_double_claim() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let drops = RefCell::new(Vec::new());
    let mut pool = check(Pool::new(BOOT, geometry, storage(geometry)?))?;
    let mut src = Source::new(geometry, Io::default());
    let mut serial = 0;
    let report = pool.refill(
        &mut src,
        3,
        || {
            serial += 1;
            page(serial, &drops)
        },
        |io, slot, bytes| io.write(slot, bytes),
    );
    assert_eq!(report.posted, 3);
    let addr = capture_address(1)?;
    let status = capture_address(0)?;
    let unknown = capture_address(99)?;
    let io = Io::default();
    *io.records.borrow_mut() = vec![wire(0, 7, (2 << 16) | 0x18)];
    io.remote.set(4);
    let mut ring = Destination::new(geometry, io.clone());
    let mut scratch = [const { None }; 2];
    let report = pool.poll(
        &mut ring,
        1,
        3,
        &mut scratch,
        |io, slot| io.read(slot),
        |claims, event| {
            assert_eq!(*io.tails.borrow(), [4]);
            let Event::Buffer { buffer, .. } = event else {
                return Err(1);
            };
            assert_eq!(buffer.owner.id, 1);
            let captured = claims.capture(addr).map_err(|_| 2_u32)?;
            assert_eq!(captured.owner.id, 2);
            assert!(matches!(claims.capture(addr), Err(Error::UnknownId(1))));
            assert!(matches!(claims.capture(status), Err(Error::UnknownId(0))));
            assert!(matches!(claims.capture(unknown), Err(Error::UnknownId(99))));
            drop(captured);
            drop(buffer);
            Ok(())
        },
    );
    assert_eq!(report.fault, None);
    assert_eq!(pool.live(), 1);
    assert_eq!(pool.debt(), 2);
    assert_eq!(*drops.borrow(), [2, 1]);
    let fence = fenced(BOOT)?;
    check(pool.drain(fence.quiesced().ok_or("proof")?, drop))?;
    assert_eq!(*drops.borrow(), [2, 1, 3]);
    Ok(())
}

#[test]
fn consumer_fault_after_batch_release_preserves_unreturned_capture_owners() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let drops = RefCell::new(Vec::new());
    let mut pool = check(Pool::new(BOOT, geometry, storage(geometry)?))?;
    let mut src = Source::new(geometry, Io::default());
    let mut serial = 0;
    assert_eq!(
        pool.refill(
            &mut src,
            3,
            || {
                serial += 1;
                page(serial, &drops)
            },
            |io, slot, bytes| io.write(slot, bytes)
        )
        .posted,
        3
    );
    let io = Io::default();
    *io.records.borrow_mut() = vec![wire(0, 7, 24), wire(1, 7, (2 << 16) | 0x18)];
    io.remote.set(8);
    let mut ring = Destination::new(geometry, io.clone());
    let mut scratch = [const { None }; 2];
    let mut calls = 0;
    let report = pool.poll(
        &mut ring,
        1,
        3,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            calls += 1;
            assert_eq!(*io.tails.borrow(), [8]);
            drop(event);
            Err(42)
        },
    );
    assert_eq!(calls, 1);
    assert_eq!(report.fault, Some(PollError::Consume(42)));
    assert_eq!((report.descriptors, report.ppdus), (2, 1));
    assert!(scratch.iter().all(Option::is_none));
    assert_eq!(pool.live(), 1);
    assert_eq!(*drops.borrow(), [1, 2]);
    // The failed consumer cannot resume a partially interpreted PPDU.
    let refused = pool.poll(
        &mut ring,
        1,
        3,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            drop(event);
            Ok(())
        },
    );
    assert_eq!(refused.fault, Some(PollError::State(Error::Inactive)));
    let refused = pool.refill(
        &mut src,
        2,
        || page(4, &drops),
        |io, slot, bytes| io.write(slot, bytes),
    );
    assert_eq!(refused.stop, Some(RefillStop::State(Error::Inactive)));
    let fence = fenced(BOOT)?;
    check(pool.drain(fence.quiesced().ok_or("proof")?, drop))?;
    assert_eq!(*drops.borrow(), [1, 2, 3]);
    Ok(())
}
