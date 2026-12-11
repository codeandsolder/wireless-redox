// SPDX-License-Identifier: GPL-2.0-only
//! Behavior of the independent TX-monitor original DMA inventory.

use core::num::NonZeroU64;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use wireless_ath12k::{
    monitor::Buffer,
    platform_lifecycle::{
        DevicesDrained, GroupDrained, Inventory, Ops, Quiesced, Recovery, Shutdown,
    },
    rx_wire::Window,
    srng::{Destination, DestinationIo, Geometry, RemoteIo, Slot as RingSlot, Source, SourceIo},
    transport::BootIdentity,
    tx_monitor::{
        Completion, Record, Tlv,
        owner::{self, Error, Event, PollError, Pool, RefillStop, Slot},
    },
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

#[derive(Debug, Default)]
struct State {
    remote: Cell<u32>,
    writes: RefCell<Vec<(u32, [u8; 16])>>,
    heads: RefCell<Vec<u32>>,
    tails: RefCell<Vec<u32>>,
    records: RefCell<Vec<[u8; 16]>>,
    fail: Cell<Option<u32>>,
    drops: Cell<u32>,
}

#[derive(Debug, Clone, Default)]
struct Io(Rc<State>);

impl Drop for Io {
    fn drop(&mut self) {
        self.0.drops.set(self.0.drops.get() + 1);
    }
}
impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        self.0.remote.get()
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Io {
    fn publish_head(&mut self, offset: u32) {
        self.0.heads.borrow_mut().push(offset);
    }
}
impl DestinationIo for Io {
    fn publish_tail(&mut self, offset: u32) {
        self.0.tails.borrow_mut().push(offset);
    }
}
impl Io {
    fn write(&self, slot: RingSlot, bytes: [u8; 16]) -> Result<(), u32> {
        if self.0.fail.get() == Some(slot.index()) {
            return Err(slot.index());
        }
        self.0.writes.borrow_mut().push((slot.index(), bytes));
        Ok(())
    }
    fn read(&self, slot: RingSlot) -> Result<[u8; 16], u32> {
        if self.0.fail.get() == Some(slot.index()) {
            return Err(slot.index());
        }
        self.0
            .records
            .borrow()
            .get(slot.index() as usize)
            .copied()
            .ok_or_else(|| slot.index())
    }
    fn cookie(&self, n: usize) -> u64 {
        let bytes = self.0.writes.borrow()[n].1;
        u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ])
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

type Owner<'a> = Pool<Page<'a>, Vec<Slot<Page<'a>>>, Io>;

fn pool<'a>(geometry: Geometry, io: &Io) -> Result<Owner<'a>, String> {
    let mut source = Some(Source::new(geometry, io.clone()));
    let mut slots = Some(
        (0..check(owner::slots(geometry))?)
            .map(|_| Slot::vacant())
            .collect(),
    );
    let pool = check(Pool::new(BOOT, &mut source, &mut slots))?;
    assert!(source.is_none());
    assert!(slots.is_none());
    Ok(pool)
}

fn wire(cookie: u64, flags: u32) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&cookie.to_le_bytes());
    bytes[8..12].copy_from_slice(&123_u32.to_le_bytes());
    bytes[12..].copy_from_slice(&flags.to_le_bytes());
    bytes
}

#[derive(Default)]
struct Fence;
impl Ops for Fence {
    type Error = ();
    fn shutdown(&mut self, _: BootIdentity, _: Shutdown) -> Result<(), ()> {
        Ok(())
    }
    fn drain(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), ()> {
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
fn drain(pool: Owner<'_>) -> Result<(), String> {
    let fence = fenced(BOOT)?;
    drop(check(pool.drain(fence.quiesced().ok_or("fence")?, drop))?);
    Ok(())
}

#[test]
fn full_cookie_and_original_dma_window_are_independent() -> Result<(), String> {
    let address = check(Window::new(0x12_3456_7800))?;
    let cookie = NonZeroU64::new(0x8877_6655_4433_2211).ok_or("cookie")?;
    assert_eq!(
        owner::source(address, cookie),
        [
            0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
        ]
    );
    Ok(())
}

#[test]
fn source_consumption_and_backpressure_do_not_release_a_buffer() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let io = Io::default();
    let dst = Io::default();
    let drops = RefCell::new(Vec::new());
    let mut pool = pool(geometry, &io)?;
    let mut serial = 0;
    let mut alloc = || {
        serial += 1;
        page(serial, &drops)
    };
    io.0.fail.set(Some(2));
    let report = pool.refill(9, &mut alloc, |io, slot, bytes| io.write(slot, bytes));
    assert_eq!(report.posted, 2);
    assert_eq!(report.stop, Some(RefillStop::Write(2)));
    assert_eq!(pool.live(), 2);
    assert_eq!(*drops.borrow(), [3]);
    assert_eq!(*io.0.heads.borrow(), [8]);
    io.0.remote.set(8);
    io.0.fail.set(None);
    assert_eq!(
        pool.refill(9, &mut alloc, |io, slot, bytes| io.write(slot, bytes))
            .posted,
        1
    );
    let stale = io.cookie(1);
    io.0.remote.set(12);
    assert_eq!(
        pool.refill(9, &mut alloc, |io, slot, bytes| io.write(slot, bytes))
            .posted,
        0
    );
    assert_eq!(pool.debt(), 0);
    assert_eq!(*drops.borrow(), [3]);

    // Empty/drop entries deliberately contain the exact low bits of a live
    // cookie. They cannot retire a buffer. Then complete one out of order.
    dst.0
        .records
        .borrow_mut()
        .extend([wire(io.cookie(0), 1 << 19), wire(stale, 2 << 16)]);
    dst.0.remote.set(8);
    let mut destination = Destination::new(geometry, dst.clone());
    let mut scratch = [None, None];
    let report = pool.poll(
        &mut destination,
        9,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, event| {
            assert_eq!(*dst.0.tails.borrow(), [8]);
            match event {
                Event::Drop(descriptor) => {
                    assert!(matches!(descriptor.completion(), Completion::Drop { .. }));
                }
                Event::Buffer { buffer, .. } => assert_eq!(buffer.owner.id, 2),
            }
            Ok(())
        },
    );
    assert_eq!(report.descriptors, 2);
    assert_eq!(report.windows, 1);
    assert_eq!(report.fault, None);
    assert_eq!(pool.live(), 2);
    assert_eq!(*drops.borrow(), [3, 2]);
    assert_eq!(
        pool.refill(9, &mut alloc, |io, slot, bytes| io.write(slot, bytes))
            .posted,
        1
    );
    assert_ne!(io.cookie(3), stale);
    assert_eq!(pool.live(), 3);

    // Replayed terminal cookie cannot claim a new occupant of that slot.
    dst.0.records.borrow_mut().push(wire(stale, 2 << 16));
    dst.0.remote.set(12);
    let report = pool.poll(
        &mut destination,
        9,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, _| Err(99),
    );
    assert_eq!(report.descriptors, 0);
    assert_eq!(report.fault, Some(PollError::State(Error::Cookie(stale))));
    assert!(pool.inactive());
    assert_eq!(*dst.0.tails.borrow(), [8]);
    assert_eq!(pool.live(), 3);
    assert_eq!(
        pool.refill(9, &mut alloc, |io, slot, bytes| io.write(slot, bytes))
            .stop,
        Some(RefillStop::State(Error::Inactive))
    );

    let foreign = fenced(OTHER)?;
    let Err(error) = pool.drain(foreign.quiesced().ok_or("foreign fence")?, drop) else {
        return Err("foreign fence accepted".into());
    };
    assert_eq!(error.reason, Error::WrongBoot);
    assert_eq!(error.pool.live(), 3);
    drain(error.pool)?;
    let mut retired = drops.borrow().clone();
    retired.sort_unstable();
    assert_eq!(retired, [1, 2, 3, 4, 5]);
    assert_eq!(io.0.drops.get(), 1);
    Ok(())
}

fn packet_wire(cookie: u64, metadata: u32) -> [u8; 24] {
    let mut bytes = [0; 24];
    bytes[..8].copy_from_slice(&(442_u64 << 1 | 16 << 10).to_le_bytes());
    bytes[8..16].copy_from_slice(&cookie.to_le_bytes());
    bytes[16..20].copy_from_slice(&metadata.to_le_bytes());
    bytes
}

#[test]
fn unexpected_packet_references_are_accounted_or_retained_and_stop_capture() -> Result<(), String> {
    let geometry = check(Geometry::new(5, 16))?;
    let io = Io::default();
    let dst = Io::default();
    let drops = RefCell::new(Vec::new());
    let mut pool = pool(geometry, &io)?;
    let mut serial = 0;
    assert_eq!(
        pool.refill(
            4,
            || {
                serial += 1;
                page(serial, &drops)
            },
            |io, slot, bytes| io.write(slot, bytes)
        )
        .posted,
        4
    );
    let valid = packet_wire(io.cookie(1), 2047 | 1 << 17);
    let bad = packet_wire(io.cookie(2), 2048);
    let (valid, _) = check(Tlv::split(&valid))?;
    let (bad, _) = check(Tlv::split(&bad))?;
    let Record::Packet(valid) = check(valid.decode())? else {
        return Err("packet".into());
    };
    let Record::Packet(bad) = check(bad.decode())? else {
        return Err("packet".into());
    };
    dst.0
        .records
        .borrow_mut()
        .extend([wire(io.cookie(0), 2 << 16), wire(io.cookie(3), 1 << 16)]);
    dst.0.remote.set(8);
    let mut destination = Destination::new(geometry, dst);
    let mut scratch = [None, None];
    let mut delivered = Vec::new();
    let report = pool.poll(
        &mut destination,
        2,
        &mut scratch,
        |io, slot| io.read(slot),
        |claims, event| {
            let Event::Buffer { buffer, .. } = event else {
                return Err(123);
            };
            let id = buffer.owner.id;
            delivered.push(id);
            if id == 1 {
                let packet = claims.packet(valid).map_err(|_| 124_u32)?;
                assert_eq!(packet.owner.id, 2);
                assert_eq!(
                    claims.packet(valid).err(),
                    Some(Error::Cookie(valid.cookie()))
                );
                assert_eq!(claims.packet(bad).err(), Some(Error::Packet(bad.cookie())));
                return Err(125);
            }
            // Already copied and released descriptor still reaches the consumer
            // after the preceding status callback failed.
            Ok(())
        },
    );
    assert_eq!(report.descriptors, 2);
    assert_eq!(report.windows, 1);
    assert_eq!(report.fault, Some(PollError::Consume(125)));
    assert_eq!(delivered, [1, 4]);
    assert_eq!(pool.live(), 1);
    assert!(pool.inactive());
    assert!(!drops.borrow().contains(&3));
    drain(pool)?;
    assert!(drops.borrow().contains(&3));
    Ok(())
}

#[test]
fn successfully_accounted_unexpected_reference_still_poisoned() -> Result<(), String> {
    let geometry = check(Geometry::new(3, 16))?;
    let io = Io::default();
    let dst = Io::default();
    let drops = RefCell::new(Vec::new());
    let mut pool = pool(geometry, &io)?;
    let mut serial = 0;
    assert_eq!(
        pool.refill(
            2,
            || {
                serial += 1;
                page(serial, &drops)
            },
            |io, slot, bytes| io.write(slot, bytes)
        )
        .posted,
        2
    );
    let packet = packet_wire(io.cookie(1), 0);
    let (packet, _) = check(Tlv::split(&packet))?;
    let Record::Packet(packet) = check(packet.decode())? else {
        return Err("packet".into());
    };
    dst.0.records.borrow_mut().push(wire(io.cookie(0), 2 << 16));
    dst.0.remote.set(4);
    let mut destination = Destination::new(geometry, dst);
    let mut scratch = [None];
    let report = pool.poll(
        &mut destination,
        1,
        &mut scratch,
        |io, slot| io.read(slot),
        |claims, _| {
            drop(claims.packet(packet).map_err(|_| 5_u32)?);
            Ok(())
        },
    );
    assert_eq!(
        report.fault,
        Some(PollError::State(Error::UnexpectedPacket))
    );
    assert_eq!(pool.live(), 0);
    assert!(pool.inactive());
    drain(pool)
}

#[test]
fn occupied_or_incompatible_constructor_does_not_consume_original_inputs() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let io = Io::default();
    let mut src = Some(Source::new(geometry, io.clone()));
    let mut storage = Some(vec![Slot::<()>::vacant()]);
    assert_eq!(
        Pool::new(BOOT, &mut src, &mut storage).err(),
        Some(Error::Geometry)
    );
    assert!(src.is_some());
    assert!(storage.is_some());
    assert_eq!(io.0.drops.get(), 0);
    Ok(())
}

#[test]
fn read_fault_retains_offending_owner_and_stops_publication() -> Result<(), String> {
    let geometry = check(Geometry::new(4, 16))?;
    let io = Io::default();
    let dst = Io::default();
    let drops = RefCell::new(Vec::new());
    let mut pool = pool(geometry, &io)?;
    let mut serial = 0;
    assert_eq!(
        pool.refill(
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
    dst.0
        .records
        .borrow_mut()
        .extend([wire(io.cookie(0), 2 << 16), wire(io.cookie(1), 2 << 16)]);
    dst.0.remote.set(8);
    dst.0.fail.set(Some(1));
    let mut destination = Destination::new(geometry, dst.clone());
    let mut scratch = [None, None];
    let report = pool.poll(
        &mut destination,
        2,
        &mut scratch,
        |io, slot| io.read(slot),
        |_, _| Ok(()),
    );
    assert_eq!(report.descriptors, 1);
    assert_eq!(report.fault, Some(PollError::Read(1)));
    assert!(report.more);
    assert_eq!(*dst.0.tails.borrow(), [4]);
    assert_eq!(*drops.borrow(), [1]);
    assert_eq!(pool.live(), 2);
    assert!(pool.inactive());
    drain(pool)
}

#[test]
fn abandoning_an_exposed_pool_cannot_implicitly_release_dma_owners() -> Result<(), String> {
    let geometry = check(Geometry::new(2, 16))?;
    let io = Io::default();
    let drops = RefCell::new(Vec::new());
    let mut pool = pool(geometry, &io)?;
    let report = pool.refill(
        1,
        || page(1, &drops),
        |io, slot, bytes| io.write(slot, bytes),
    );
    assert_eq!(report.posted, 1);
    // An unqualified shutdown is deliberately a retained-resource outcome.
    drop(pool);
    assert_eq!(*drops.borrow(), []);
    assert_eq!(io.0.drops.get(), 0);
    Ok(())
}

#[test]
fn invalid_source_pointer_stops_publication_without_losing_live_owners() -> Result<(), String> {
    let geometry = check(Geometry::new(3, 16))?;
    let io = Io::default();
    let drops = RefCell::new(Vec::new());
    let mut pool = pool(geometry, &io)?;
    assert_eq!(
        pool.refill(
            1,
            || page(1, &drops),
            |io, slot, bytes| io.write(slot, bytes)
        )
        .posted,
        1
    );
    io.0.remote.set(8); // Beyond the only published descriptor.
    let mut invoked = false;
    let report = pool.refill(
        2,
        || {
            invoked = true;
            page(2, &drops)
        },
        |io, slot, bytes| io.write(slot, bytes),
    );
    assert_eq!(report.posted, 0);
    assert!(matches!(
        report.stop,
        Some(RefillStop::State(Error::Ring(_)))
    ));
    assert!(!invoked);
    assert!(pool.inactive());
    assert_eq!(pool.live(), 1);
    assert_eq!(*drops.borrow(), []);
    drain(pool)?;
    assert_eq!(*drops.borrow(), [1]);
    Ok(())
}

#[test]
fn framed_status_fault_still_retires_later_independently_framed_original_references()
-> Result<(), String> {
    use wireless_ath12k::tx_monitor::{
        self,
        owner::BUFFER_BYTES,
        status::{self, DIAGNOSTIC_SEED, InspectError, Raw, Unit},
        tag,
    };
    let geometry = check(Geometry::new(8, 16))?;
    let io = Io::default();
    let dst = Io::default();
    let drops = RefCell::new(Vec::new());
    let mut pool = pool(geometry, &io)?;
    let mut serial = 0;
    assert_eq!(
        pool.refill(
            5,
            || {
                serial += 1;
                page(serial, &drops)
            },
            |io, slot, bytes| io.write(slot, bytes)
        )
        .posted,
        5
    );

    // A bad known record's framing is still valid, so the subsequent
    // packet references have independently proven boundaries. Two are
    // valid original owners; the invalid extent must remain fenced.
    let mut bytes = [DIAGNOSTIC_SEED; BUFFER_BYTES as usize];
    bytes[..8].copy_from_slice(&(u64::from(tag::PHY_DESC) << 1 | 8 << 10).to_le_bytes());
    bytes[8..16].fill(0);
    bytes[16..40].copy_from_slice(&packet_wire(io.cookie(1), 0));
    bytes[40..64].copy_from_slice(&packet_wire(io.cookie(2), 4095));
    bytes[64..88].copy_from_slice(&packet_wire(io.cookie(3), 63));
    let mut good = [DIAGNOSTIC_SEED; BUFFER_BYTES as usize];
    good[..8].copy_from_slice(&(u64::from(tag::PHY_DESC) << 1 | 16 << 10).to_le_bytes());
    good[8..24].fill(0);
    dst.0.records.borrow_mut().extend([
        wire(io.cookie(0), 2 << 16 | 0x57),
        wire(io.cookie(4), 2 << 16 | 0x17),
    ]);
    dst.0.remote.set(8);
    let mut destination = Destination::new(geometry, dst);
    let mut scratch = [None, None];
    let mut retired = Vec::new();
    let mut accepted = Vec::new();
    let report = pool.poll(
        &mut destination,
        2,
        &mut scratch,
        |io, slot| io.read(slot).map_err(InspectError::Retire),
        |claims, event| {
            let Event::Buffer { descriptor, buffer } = event else {
                return Err(InspectError::Retire(99));
            };
            let id = buffer.owner.id;
            let raw = Raw::new(descriptor, if id == 1 { &bytes } else { &good })
                .map_err(InspectError::Extent)?;
            status::inspect(raw, Unit::Byte, claims, |packet| {
                retired.push(packet.owner.id);
                Ok(())
            })?;
            accepted.push(id);
            Ok(())
        },
    );
    assert_eq!(report.descriptors, 2);
    assert_eq!(
        report.fault,
        Some(PollError::Consume(InspectError::Record(
            tx_monitor::Error::Length(tag::PHY_DESC)
        )))
    );
    assert_eq!(retired, [2, 4]);
    assert_eq!(accepted, [5]);
    assert_eq!(pool.live(), 1);
    assert!(pool.inactive());
    assert!(!drops.borrow().contains(&3));
    drain(pool)?;
    let mut released = drops.borrow().clone();
    released.sort_unstable();
    assert_eq!(released, [1, 2, 3, 4, 5]);
    Ok(())
}
