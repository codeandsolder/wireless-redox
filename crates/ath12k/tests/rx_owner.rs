// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::cell::{Cell, RefCell};
use std::fmt::Debug;
use std::rc::Rc;
use wireless_ath12k::{
    cookie::{ConversionPage, Cookie, Directory},
    cookie_pool,
    release_layout::WAVE7,
    rx_owner::{Buffer, Error, OwnerSlot, Pool, Stop},
    rx_route::{Device, Group, LINKS, Link, Resolved},
    rx_wire::{ReoDestination, Window},
    srng::{Geometry, RemoteIo, Slot, Source, SourceIo},
    transport::BootIdentity,
};
#[path = "support/routing.rs"]
mod routing_fixture;

fn check<T, E: Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
fn nz64(value: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(value).ok_or_else(|| "zero".to_owned())
}
fn boot(device: u64) -> Result<BootIdentity, String> {
    Ok(BootIdentity {
        device: nz64(device)?,
        generation: NonZeroU64::MIN,
    })
}
#[derive(Clone, Debug, Default)]
struct Io {
    remote: Rc<Cell<u32>>,
    fail: Rc<Cell<Option<u32>>>,
    events: Rc<RefCell<Vec<Event>>>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Write(u32, Cookie),
    Doorbell(u32),
}
impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        self.remote.get()
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Io {
    fn publish_head(&mut self, words: u32) {
        self.events.borrow_mut().push(Event::Doorbell(words));
    }
}
impl Io {
    fn write(&self, slot: Slot, descriptor: [u8; 8]) -> Result<(), u32> {
        let cookie =
            u32::from_le_bytes([descriptor[4], descriptor[5], descriptor[6], descriptor[7]]) >> 12;
        let cookie = Cookie::from_raw(cookie).map_err(|_| slot.index())?;
        self.events
            .borrow_mut()
            .push(Event::Write(slot.index(), cookie));
        if self.fail.get() == Some(slot.index()) {
            Err(slot.index())
        } else {
            Ok(())
        }
    }
}
#[derive(Debug)]
struct Page<'a> {
    number: u32,
    synced: bool,
    drops: &'a RefCell<Vec<u32>>,
}
impl Drop for Page<'_> {
    fn drop(&mut self) {
        self.drops.borrow_mut().push(self.number);
    }
}
fn completion(
    group: &Group<&[ConversionPage]>,
    producer: BootIdentity,
    cookie: Cookie,
    address: u64,
    converted: u64,
    link: u8,
) -> Result<Resolved, String> {
    let refill = check(check(Window::new(address))?.refill(cookie, WAVE7.rx().refill()))?;
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&refill);
    bytes[20..28].copy_from_slice(&converted.to_le_bytes());
    bytes[28..32].copy_from_slice(&(2u32 | (u32::from(link) << 13)).to_le_bytes());
    check(group.reo(producer, check(ReoDestination::parse(&bytes))?))
}

#[test]
fn partial_refill_retries_unposted_pages_and_consumption_does_not_free_owner() -> Result<(), String>
{
    let epoch = boot(1)?;
    let drops = RefCell::new(Vec::new());
    let mut storage = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pool = check(Pool::new(
        epoch,
        20,
        NonZeroU16::MIN,
        WAVE7.rx(),
        &mut Some(storage.as_mut_slice()),
    ))?;
    let io = Io::default();
    let mut ring = Source::new(check(Geometry::new(4, 8))?, io.clone());
    let mut entries = (0..4)
        .map(|number| {
            Ok(Some(Buffer::new(
                check(Window::new(0x0010_0000 + u64::from(number) * 4096))?,
                Page {
                    number,
                    synced: false,
                    drops: &drops,
                },
            )))
        })
        .collect::<Result<Vec<_>, String>>()?;
    io.fail.set(Some(2));
    let report = check(
        pool.refill(&mut ring, &mut entries, |io, slot, descriptor| {
            io.write(slot, *descriptor)
        }),
    )?;
    assert_eq!(report.posted, 2);
    assert_eq!(report.stop, Some(Stop::Write(2)));
    assert_eq!(pool.free(), 510);
    assert!(
        entries[0].is_none()
            && entries[1].is_none()
            && entries[2].is_some()
            && entries[3].is_some()
    );
    assert!(drops.borrow().is_empty());
    assert_eq!(io.events.borrow().last(), Some(&Event::Doorbell(4)));
    io.remote.set(4);
    io.fail.set(None);
    let report = check(
        pool.refill(&mut ring, &mut entries[2..], |io, slot, descriptor| {
            io.write(slot, *descriptor)
        }),
    )?;
    assert_eq!(report.posted, 2);
    assert_eq!(report.stop, None);
    assert_eq!(pool.free(), 508);
    assert_eq!(ring.consumed(), 0);
    assert_eq!(io.events.borrow().last(), Some(&Event::Doorbell(0)));
    let cookies = io
        .events
        .borrow()
        .iter()
        .filter_map(|event| match event {
            Event::Write(_, cookie) => Some(*cookie),
            Event::Doorbell(_) => None,
        })
        .collect::<Vec<_>>();
    // The failed third descriptor's cookie was never published.
    let recovery = check(quiescence::fenced(epoch))?;
    let proof = recovery.quiesced().ok_or("missing fence")?;
    for cookie in [cookies[0], cookies[1], cookies[3], cookies[4]] {
        drop(
            check(pool.drain_quiesced(proof, cookie))?
                .ok_or_else(|| "missing published buffer".to_owned())?,
        );
    }
    assert_eq!(pool.free(), 512);
    assert_eq!(*drops.borrow(), [0, 1, 2, 3]);
    Ok(())
}

#[test]
fn partner_completion_transfers_page_once_and_requires_cpu_sync() -> Result<(), String> {
    let a = boot(1)?;
    let b = boot(2)?;
    let stride = NonZeroU32::new(64).ok_or_else(|| "zero".to_owned())?;
    let pages_a = [check(ConversionPage::new(20, nz64(0x10000)?, stride))?];
    let pages_b = [check(ConversionPage::new(21, nz64(0x20000)?, stride))?];
    let dir_a = check(Directory::new(a, pages_a.as_slice()))?;
    let dir_b = check(Directory::new(b, pages_b.as_slice()))?;
    let devices = [
        Device {
            id: 0,
            directory: dir_a,
        },
        Device {
            id: 1,
            directory: dir_b,
        },
    ];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 1, pdev: 0 });
    let group = check(Group::new(
        &check(routing_fixture::inventory(&devices))?,
        devices,
        links,
    ))?;
    let drops = RefCell::new(Vec::new());
    let mut slots_a = (0..512)
        .map(|_| OwnerSlot::<Page<'_>>::vacant())
        .collect::<Vec<_>>();
    let mut slots_b = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pool_a = check(Pool::new(
        a,
        20,
        NonZeroU16::MIN,
        WAVE7.rx(),
        &mut Some(slots_a.as_mut_slice()),
    ))?;
    let mut pool_b = check(Pool::new(
        b,
        21,
        NonZeroU16::MIN,
        WAVE7.rx(),
        &mut Some(slots_b.as_mut_slice()),
    ))?;
    let io = Io::default();
    let mut ring = Source::new(check(Geometry::new(4, 8))?, io);
    let mut entries = [Some(Buffer::new(
        check(Window::new(0x0010_0000))?,
        Page {
            number: 42,
            synced: false,
            drops: &drops,
        },
    ))];
    check(
        pool_b.refill(&mut ring, &mut entries, |io, slot, descriptor| {
            io.write(slot, *descriptor)
        }),
    )?;
    let cookie = check(Cookie::new(21, 0))?;
    let va = check(pages_b[0].address(cookie))?;
    let resolved = completion(&group, a, cookie, 0x0010_0000, va, 5)?;
    let wrong = pool_a
        .claim(resolved)
        .err()
        .ok_or_else(|| "wrong pool accepted".to_owned())?;
    assert_eq!(wrong.reason, Error::Pool(cookie_pool::Error::WrongBoot));
    let bad = pool_b
        .claim(completion(&group, a, cookie, 0x0010_0080, va, 5)?)
        .err()
        .ok_or_else(|| "wrong DMA window accepted".to_owned())?;
    assert_eq!(
        bad.reason,
        Error::Pool(cookie_pool::Error::OwnerUnavailable)
    );
    let reaped = check(pool_b.claim(wrong.completion))?;
    assert_eq!(reaped.origin().device, 1);
    assert_eq!(pool_b.free(), 512);
    assert!(drops.borrow().is_empty());
    let duplicate = pool_b
        .claim(completion(&group, a, cookie, 0x0010_0000, va, 5)?)
        .err()
        .ok_or_else(|| "duplicate accepted".to_owned())?;
    assert_eq!(
        duplicate.reason,
        Error::Pool(cookie_pool::Error::NotPublished)
    );
    let failed = reaped
        .sync(|_, _| Err(7))
        .err()
        .ok_or_else(|| "sync succeeded unexpectedly".to_owned())?;
    assert_eq!(failed.reason, 7);
    let cpu = check(failed.reaped.sync(|page, window| {
        assert_eq!(window.address(), 0x0010_0000);
        page.synced = true;
        Ok::<(), u32>(())
    }))?;
    assert!(cpu.owner().synced);
    assert_eq!(cpu.identity().cookie, cookie);
    assert_eq!(cpu.origin().boot, b);
    assert_eq!(cpu.owner().number, 42);
    drop(cpu);
    assert_eq!(*drops.borrow(), [42]);
    Ok(())
}

#[path = "support/quiescence.rs"]
mod quiescence;
