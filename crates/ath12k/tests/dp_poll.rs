// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use std::{cell::RefCell, fmt::Debug, rc::Rc};
use wireless_ath12k::{
    cookie::{ConversionPage, Cookie, Directory},
    dp_hw::Role,
    dp_poll::{self, Exception, Fault, InvalidRx, RxRecord, TxRecord, Worker},
    release_layout::WAVE7,
    reo::{Kind, Outcome},
    rx_route::{Device, Group, LINKS, Link},
    rx_wire::Window,
    srng::{Destination, DestinationIo, Geometry, RemoteIo, Slot},
    transport::BootIdentity,
};

#[path = "support/routing.rs"]
mod routing_fixture;

fn check<T, E: Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
fn boot(device: u64) -> Result<BootIdentity, String> {
    Ok(BootIdentity {
        device: NonZeroU64::new(device).ok_or("device")?,
        generation: NonZeroU64::MIN,
    })
}
fn page(index: u16, base: u64) -> Result<ConversionPage, String> {
    check(ConversionPage::new(
        index,
        NonZeroU64::new(base).ok_or("base")?,
        NonZeroU32::MIN.saturating_add(7),
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Head(u32),
    Acquire,
    Read(u32),
    Tail(u32),
}

#[derive(Debug, Default)]
struct State {
    head: u32,
    entries: Vec<Vec<u8>>,
    trace: Vec<Event>,
    fail: Option<u32>,
    advance: Option<u32>,
}

#[derive(Clone, Debug)]
struct Io(Rc<RefCell<State>>);
impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        let mut state = self.0.borrow_mut();
        let head = state.head;
        state.trace.push(Event::Head(head));
        head
    }
    fn acquire_remote(&mut self) {
        self.0.borrow_mut().trace.push(Event::Acquire);
    }
}
impl DestinationIo for Io {
    fn publish_tail(&mut self, words: u32) {
        self.0.borrow_mut().trace.push(Event::Tail(words));
    }
}
impl dp_poll::Io for Io {
    type Error = u32;
    fn read_entry(&mut self, slot: Slot, output: &mut [u8]) -> Result<(), u32> {
        let mut state = self.0.borrow_mut();
        let index = slot.index();
        state.trace.push(Event::Read(index));
        if state.fail == Some(index) {
            return Err(index);
        }
        let bytes = state.entries.get(index as usize).ok_or(index)?;
        if bytes.len() != output.len() {
            return Err(index);
        }
        output.copy_from_slice(bytes);
        if let Some(head) = state.advance.take() {
            state.head = head;
        }
        Ok(())
    }
}

fn worker(
    boot: BootIdentity,
    role: Role,
    entries: Vec<Vec<u8>>,
    head: u32,
    stride: u32,
) -> Result<(Worker<Io>, Io), String> {
    let count = u32::try_from(entries.len()).map_err(|_| "entries")?;
    let io = Io(Rc::new(RefCell::new(State {
        head,
        entries,
        ..State::default()
    })));
    let ring = Destination::new(check(Geometry::new(count, stride))?, io.clone());
    Ok((check(Worker::new(boot, role, &mut Some(ring)))?, io))
}

fn tx(cookie: Cookie, source: u32, reason: u32) -> Vec<u8> {
    let mut bytes = vec![0; 32];
    bytes[4..8].copy_from_slice(&(cookie.raw() << 12).to_le_bytes());
    bytes[8..12].copy_from_slice(&(source | reason << 13).to_le_bytes());
    bytes
}

#[test]
fn tx_snapshot_copies_prefix_before_owner_callbacks_and_does_not_follow_head() -> Result<(), String>
{
    let epoch = boot(1)?;
    let dir = check(Directory::new(epoch, vec![page(10, 0x10000)?]))?;
    let cookie = check(Cookie::new(10, 1))?;
    let invalid = check(Cookie::new(11, 2))?;
    let entries = vec![
        tx(cookie, 0, 0),
        tx(invalid, 3, 5),
        tx(invalid, 0, 0),
        tx(cookie, 0, 1),
        tx(cookie, 0, 2),
    ];
    let (mut worker, io) = worker(epoch, Role::TxCompletion(0), entries, 24, 32)?;
    io.0.borrow_mut().advance = Some(32);
    io.0.borrow_mut().fail = Some(1);
    let mut batch = [const { None }; 4];
    {
        let mut poll = check(worker.snapshot())?;
        let report = check(poll.tx(&dir, &mut batch))?;
        assert_eq!(
            (report.copied, report.remaining, report.fault),
            (1, 2, Some(Fault::Io(1)))
        );
        assert!(matches!(batch[0].take(),Some(TxRecord::Terminal(t)) if t.cookie()==cookie));
        assert_eq!(
            io.0.borrow().trace,
            [
                Event::Head(24),
                Event::Acquire,
                Event::Read(0),
                Event::Read(1),
                Event::Tail(8)
            ]
        );
        io.0.borrow_mut().fail = None;
        let report = check(poll.tx(&dir, &mut batch))?;
        assert_eq!((report.copied, report.remaining), (2, 0));
        assert!(matches!(batch[0].take(), Some(TxRecord::Notification(_))));
        assert!(matches!(batch[1].take(), Some(TxRecord::Invalid { .. })));
        assert_eq!(io.0.borrow().trace.last(), Some(&Event::Tail(24)));
    }
    assert_eq!(worker.statistics().terminal, 2);
    assert_eq!(worker.statistics().firmware_statuses[5], 1);
    let mut poll = check(worker.snapshot())?;
    assert_eq!(poll.remaining(), 1);
    assert_eq!(check(poll.tx(&dir, &mut batch))?.copied, 1);
    Ok(())
}

fn group() -> Result<Group<Vec<ConversionPage>>, String> {
    let devices = [
        Device {
            id: 0,
            directory: check(Directory::new(boot(1)?, vec![page(20, 0x20000)?]))?,
        },
        Device {
            id: 2,
            directory: check(Directory::new(boot(2)?, vec![page(21, 0x21000)?]))?,
        },
    ];
    let mut links = [None; LINKS];
    links[1] = Some(Link { device: 0, pdev: 0 });
    links[5] = Some(Link { device: 2, pdev: 1 });
    check(Group::new(
        &check(routing_fixture::inventory(&devices))?,
        devices,
        links,
    ))
}

fn reo(cookie: Cookie, flags: u32, info: u32) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; 32];
    bytes[..8].copy_from_slice(&check(
        check(Window::new(0x0010_0000))?.refill(cookie, WAVE7.rx().refill()),
    )?);
    bytes[16..20].copy_from_slice(&flags.to_le_bytes());
    bytes[28..32].copy_from_slice(&info.to_le_bytes());
    Ok(bytes)
}

#[test]
fn rx_budget_counts_terminals_and_preserves_inline_capture_boundary() -> Result<(), String> {
    let group = group()?;
    let cookie = check(Cookie::new(21, 0))?;
    let link = 5 << 13;
    let entries = vec![
        reo(cookie, 4, link)?,
        reo(cookie, 0, link)?,
        reo(cookie, 0, 1 << 13)?,
        reo(cookie, 0, link | 1 << 8)?,
        vec![0; 32],
    ];
    let (mut worker, io) = worker(boot(1)?, Role::ReoDestination(0), entries, 32, 32)?;
    let mut batch = [const { None }; 4];
    let mut poll = check(worker.snapshot())?;
    assert_eq!(check(poll.rx(&group, WAVE7.rx(), 0, &mut batch))?.copied, 0);
    let report = check(poll.rx(&group, WAVE7.rx(), 1, &mut batch))?;
    assert_eq!((report.copied, report.remaining), (2, 2));
    assert!(
        matches!(batch[0].take(),Some(RxRecord::Packet(packet)) if packet.origin().device==2 && packet.event().msdu().continuation())
    );
    assert!(
        matches!(batch[1].take(),Some(RxRecord::Packet(packet)) if packet.origin().boot==boot(2)?)
    );
    let report = check(poll.rx(&group, WAVE7.rx(), 4, &mut batch))?;
    assert_eq!(
        (report.copied, report.remaining, report.fault),
        (1, 1, Some(Fault::InlineCapture))
    );
    assert!(matches!(
        batch[0].take(),
        Some(RxRecord::Invalid(InvalidRx::Route {
            continuation: false,
            ..
        }))
    ));
    assert_eq!(io.0.borrow().trace.last(), Some(&Event::Tail(24)));
    Ok(())
}

#[test]
fn exception_snapshot_distinguishes_direct_and_link_owners() -> Result<(), String> {
    let group = group()?;
    let cookie = check(Cookie::new(21, 0))?;
    let entries = vec![
        reo(cookie, 0, 5 << 13)?,
        reo(cookie, 0, (5 << 13) | 1)?,
        reo(cookie, 0, (7 << 13) | 1)?,
        vec![0; 32],
    ];
    let (mut worker, io) = worker(boot(1)?, Role::Exception, entries, 24, 32)?;
    let mut poll = check(worker.snapshot())?;
    let mut output = None;
    assert_eq!(check(poll.exception(&group, &mut output))?.copied, 1);
    assert!(matches!(
        output.take(),
        Some(Exception::Packet(RxRecord::Packet(_)))
    ));
    assert_eq!(check(poll.exception(&group, &mut output))?.copied, 1);
    assert!(matches!(output.take(),Some(Exception::Link(arrival)) if arrival.origin().device==2));
    let report = check(poll.exception(&group, &mut output))?;
    assert_eq!(
        (report.copied, report.remaining, report.fault),
        (
            0,
            1,
            Some(Fault::Route(wireless_ath12k::rx_route::Error::UnknownLink))
        )
    );
    assert_eq!(io.0.borrow().trace.last(), Some(&Event::Read(2)));
    Ok(())
}

#[test]
fn status_snapshot_preserves_malformed_records_without_retiring_any_command() -> Result<(), String>
{
    let mut status = vec![0; 112];
    let header = (u32::from(Kind::UpdateQueue.status_tag()) << 1) | (8 << 10);
    status[..4].copy_from_slice(&header.to_le_bytes());
    status[8..10].copy_from_slice(&1u16.to_le_bytes());
    let entries = vec![status, vec![0; 112], vec![0; 112]];
    let (mut worker, io) = worker(boot(1)?, Role::ReoStatus, entries, 56, 112)?;
    let mut batch = [const { None }; 2];
    let mut poll = check(worker.snapshot())?;
    assert_eq!(check(poll.status(&mut batch))?.copied, 2);
    assert!(
        matches!(batch[0].take(),Some(Ok(status)) if status.kind()==Kind::UpdateQueue && status.outcome()==Outcome::Success)
    );
    assert!(matches!(batch[1].take(), Some(Err(_))));
    assert_eq!(io.0.borrow().trace.last(), Some(&Event::Tail(56)));
    Ok(())
}

#[test]
fn owned_routing_rejects_numeric_aliases_and_moves_to_worker() -> Result<(), String> {
    let mut links = [None; LINKS];
    links[0] = Some(Link { device: 0, pdev: 0 });
    let devices = [
        Device {
            id: 0,
            directory: check(Directory::new(boot(1)?, vec![page(20, 0x20000)?]))?,
        },
        Device {
            id: 1,
            directory: check(Directory::new(boot(2)?, vec![page(21, 0x20000)?]))?,
        },
    ];
    assert!(matches!(
        Group::new(
            &check(routing_fixture::inventory(&devices))?,
            devices,
            links
        ),
        Err(wireless_ath12k::rx_route::Error::OverlappingConversion)
    ));
    let group = group()?;
    let thread = std::thread::spawn(move || {
        let cookie = check(Cookie::new(21, 511))?;
        let descriptor = check(wireless_ath12k::rx_wire::ReoDestination::parse(&reo(
            cookie,
            0,
            5 << 13,
        )?))?;
        assert_eq!(check(group.reo(boot(1)?, descriptor))?.origin().device, 2);
        Ok::<(), String>(())
    });
    thread.join().map_err(|_| "worker panicked".to_owned())?
}
