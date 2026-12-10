// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::cell::{Cell, RefCell};
use std::fmt::Debug;
use std::rc::Rc;
use wireless_ath12k::{
    cookie::{ConversionPage, Cookie, Directory},
    rx_link::{self, Action, Bank, Descriptor, LinkCookie, Pool, ReturnStop, State},
    rx_route::{Device, Group, LINKS, Link},
    rx_wire::{BufferAddress, ReoDestination},
    srng::{Geometry, RemoteIo, Slot, Source, SourceIo},
    transport::BootIdentity,
};

#[path = "support/routing.rs"]
mod routing_fixture;

fn check<T, E: Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
fn nz16(value: u16) -> Result<NonZeroU16, String> {
    NonZeroU16::new(value).ok_or_else(|| "zero".to_owned())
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

#[test]
fn all_bank_cookie_ordinals_and_exact_extent_validation() -> Result<(), String> {
    let slots = nz16(rx_link::BANK_CAPACITY)?;
    for bank_id in 0..rx_link::BANKS {
        let base = 0x0100_0000 + u64::from(bank_id) * 0x0020_0000;
        let bank = check(Bank::new(bank_id, base, slots))?;
        for index in 0..slots.get() {
            let address = check(bank.address(index, 1))?;
            let cookie = check(LinkCookie::decode(address.cookie))?;
            assert_eq!(cookie.bank(), bank_id);
            assert_eq!(cookie.remaining(), slots.get() - index);
            assert_eq!(
                cookie.wire().raw(),
                ((0x4000 + u32::from(slots.get() - index)) << 3) | u32::from(bank_id)
            );
            assert_eq!(bank.resolve(address), Ok(index));
            assert_eq!(
                bank.resolve(BufferAddress {
                    address: address.address + 1,
                    ..address
                }),
                Err(rx_link::Error::WrongAddress)
            );
        }
    }
    assert_eq!(LinkCookie::new(8, 1), Err(rx_link::Error::InvalidCookie));
    assert_eq!(LinkCookie::new(0, 0), Err(rx_link::Error::InvalidCookie));
    assert_eq!(
        LinkCookie::new(0, 16385),
        Err(rx_link::Error::InvalidCookie)
    );
    assert_eq!(Bank::new(8, 128, slots), Err(rx_link::Error::InvalidBank));
    assert_eq!(Bank::new(0, 129, slots), Err(rx_link::Error::InvalidExtent));
    assert_eq!(
        Bank::new(0, (1u64 << 40) - 128, slots),
        Err(rx_link::Error::InvalidExtent)
    );
    Ok(())
}

#[test]
fn descriptor_prefix_preserves_all_six_entries_and_full_address_sentinel() -> Result<(), String> {
    let mut bytes = [0; rx_link::BYTES];
    let bank = check(Bank::new(4, 0x1000, nz16(2)?))?;
    let next = check(bank.address(1, 2))?;
    bytes[4..12].copy_from_slice(&check(next.encode())?);
    bytes[..4].copy_from_slice(&0x64u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&0x0001_1234u32.to_le_bytes());
    bytes[16..20].copy_from_slice(&0xabcd_ef01u32.to_le_bytes());
    for (index, entry) in bytes[32..].as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let index = u32::try_from(index).map_err(|error| format!("{error:?}"))?;
        let addr = BufferAddress {
            address: (1u64 << 32) + u64::from(index) * 128,
            cookie: check(Cookie::from_raw(index + 1))?,
            manager: 10,
        };
        entry[..8].copy_from_slice(&check(addr.encode())?);
        entry[8..12].copy_from_slice(&(index + 1).to_le_bytes());
        entry[12..16].copy_from_slice(&((5 << 27) | (128 << 15) | index).to_le_bytes());
    }
    for len in 0..rx_link::BYTES {
        assert_eq!(
            Descriptor::parse(&bytes[..len]),
            Err(rx_link::Error::Truncated)
        );
    }
    let link = check(Descriptor::parse(&bytes))?;
    assert_eq!(link.count(), 6);
    assert_eq!(link.next(), Some(next));
    assert_eq!(link.header(), 0x64);
    assert_eq!(link.queue_info(), 0x0001_1234);
    assert_eq!(link.packet_number(), [0xabcd_ef01, 0, 0, 0]);
    for (index, entry) in (0u32..).zip(link.entries()) {
        assert_eq!(entry.buffer.address, (1u64 << 32) + u64::from(index) * 128);
        assert_eq!(entry.buffer.cookie.raw(), index + 1);
        assert_eq!(entry.msdu.raw(), index + 1);
        assert_eq!(entry.source_link(), 5);
        assert_eq!(entry.data_offset(), 128);
        assert_eq!(u32::from(entry.destination()), index);
    }
    // A truly zero address terminates the prefix even if following
    // uninitialized descriptor bytes still contain old entries.
    bytes[64..72].fill(0);
    let link = check(Descriptor::parse(&bytes))?;
    assert_eq!(link.count(), 2);
    Ok(())
}

#[derive(Debug, Clone, Default)]
struct Io {
    remote: Rc<Cell<u32>>,
    fail: Rc<Cell<Option<u32>>>,
    events: Rc<RefCell<Vec<Event>>>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
enum Event {
    Write(u32, [u8; 32]),
    Publish(u32),
}
impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        self.remote.get()
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Io {
    fn publish_head(&mut self, offset: u32) {
        self.events.borrow_mut().push(Event::Publish(offset));
    }
}
impl Io {
    fn write(&mut self, slot: Slot, bytes: &[u8; 32]) -> Result<(), u32> {
        self.events
            .borrow_mut()
            .push(Event::Write(slot.index(), *bytes));
        if self.fail.get() == Some(slot.index()) {
            Err(slot.index())
        } else {
            Ok(())
        }
    }
}
fn arrival(
    group: &Group<wireless_ath12k::cookie::Directory<&[ConversionPage]>>,
    producer: BootIdentity,
    address: BufferAddress,
    link: u8,
) -> Result<rx_link::Arrival, String> {
    let mut descriptor = [0; 32];
    descriptor[..8].copy_from_slice(&check(address.encode())?);
    descriptor[8..12].copy_from_slice(&(1u32 << 8).to_le_bytes());
    descriptor[28..32].copy_from_slice(&(1u32 | (u32::from(link) << 13)).to_le_bytes());
    check(group.reo_link(producer, check(ReoDestination::parse(&descriptor))?))
}

#[test]
fn partner_bank_claim_and_partial_return_preserve_unposted_owners() -> Result<(), String> {
    let a = boot(1)?;
    let b = boot(2)?;
    let stride = NonZeroU32::new(64).ok_or_else(|| "zero".to_owned())?;
    let pages_a = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let pages_b = [check(ConversionPage::new(31, nz64(0x20000)?, stride))?];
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
    let group = check(routing_fixture::group(devices, links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(4)?))?;
    let mut states = [State::Vacant; 4];
    let mut pool = check(Pool::new(b, bank, 2, &mut states[..]))?;
    let mut other_states = [State::Vacant; 4];
    let mut other = check(Pool::new(a, bank, 1, &mut other_states[..]))?;
    let addresses = [
        check(bank.address(0, 2))?,
        check(bank.address(1, 2))?,
        check(bank.address(2, 2))?,
    ];
    let rejected = other
        .claim(arrival(&group, a, addresses[0], 5)?)
        .err()
        .ok_or_else(|| "wrong device".to_owned())?;
    assert_eq!(rejected.reason, rx_link::Error::WrongOrigin);
    let first = check(pool.claim(rejected.arrival))?;
    assert_eq!(first.origin().boot, b);
    let bad = pool
        .claim(arrival(
            &group,
            a,
            BufferAddress {
                address: addresses[1].address + 128,
                ..addresses[1]
            },
            5,
        )?)
        .err()
        .ok_or_else(|| "accepted wrong physical address".to_owned())?;
    assert_eq!(bad.reason, rx_link::Error::WrongAddress);
    let duplicate = pool
        .claim(arrival(&group, a, addresses[0], 5)?)
        .err()
        .ok_or_else(|| "duplicate accepted".to_owned())?;
    assert_eq!(duplicate.reason, rx_link::Error::AlreadyClaimed);
    let second = check(pool.claim(arrival(&group, a, addresses[1], 5)?))?;
    let third = check(pool.claim(arrival(&group, a, addresses[2], 5)?))?;
    let mut requests = [
        Some(first.return_request(Action::Idle)),
        Some(second.return_request(Action::ReleaseList)),
        Some(third.return_request(Action::Idle)),
    ];
    let io = Io::default();
    let mut ring = Source::new(check(Geometry::new(3, 32))?, io.clone());
    io.fail.set(Some(1));
    let report = check(pool.return_batch(&mut ring, &mut requests, Io::write))?;
    assert_eq!(report.posted, 1);
    assert_eq!(report.stop, Some(ReturnStop::Write(1)));
    assert!(requests[0].is_none() && requests[1].is_some() && requests[2].is_some());
    assert_eq!(io.events.borrow().last(), Some(&Event::Publish(8)));
    // A failed return leaves the coherent link host-owned.
    let duplicate = pool
        .claim(arrival(&group, a, addresses[1], 5)?)
        .err()
        .ok_or_else(|| "unposted link re-claimed".to_owned())?;
    assert_eq!(duplicate.reason, rx_link::Error::AlreadyClaimed);
    io.fail.set(None);
    let report = check(pool.return_batch(&mut ring, &mut requests, Io::write))?;
    assert_eq!(report.posted, 1);
    assert_eq!(
        report.stop,
        Some(ReturnStop::Invalid(rx_link::Error::RingFull))
    );
    io.remote.set(16);
    let report = check(pool.return_batch(&mut ring, &mut requests, Io::write))?;
    assert_eq!(report.posted, 1);
    assert_eq!(report.stop, None);
    assert!(requests.iter().all(Option::is_none));
    let events = io.events.borrow();
    for event in events.iter() {
        if let Event::Write(index, bytes) = event {
            let command = if *index == 1 { 0x4c_u32 } else { 0x44_u32 };
            assert_eq!(&bytes[8..12], &command.to_le_bytes());
            assert!(bytes[12..].iter().all(|byte| *byte == 0));
        }
    }
    let returned = check(pool.claim(arrival(&group, a, addresses[0], 5)?))?;
    assert_eq!(returned.address(), addresses[0]);
    // The test ends with quiescence rather than silently publishing
    // another link return.
    Ok(())
}

#[derive(Clone, Debug)]
struct BankWords {
    words: Rc<RefCell<Vec<u32>>>,
    fail: Rc<Cell<Option<u32>>>,
}

impl BankWords {
    fn new(count: usize) -> Self {
        Self {
            words: Rc::new(RefCell::new(vec![0; count])),
            fail: Rc::new(Cell::new(None)),
        }
    }

    fn set_descriptor(&self, index: usize, bytes: &[u8; 128]) {
        let start = index * 32;
        for (word, bytes) in self.words.borrow_mut()[start..start + 32]
            .iter_mut()
            .zip(bytes.as_chunks::<4>().0)
        {
            *word = u32::from_le_bytes(*bytes);
        }
    }
}

impl wireless_ath12k::ring_io::Words for BankWords {
    type Error = u32;

    fn words(&self) -> u32 {
        u32::try_from(self.words.borrow().len()).unwrap_or_default()
    }

    fn read_word(&mut self, index: u32) -> Result<u32, Self::Error> {
        if self.fail.get() == Some(index) {
            return Err(index);
        }
        self.words
            .borrow()
            .get(usize::try_from(index).map_err(|_| index)?)
            .copied()
            .ok_or(index)
    }

    fn write_word(&mut self, index: u32, value: u32) -> Result<(), Self::Error> {
        if self.fail.get() == Some(index) {
            return Err(index);
        }
        *self
            .words
            .borrow_mut()
            .get_mut(usize::try_from(index).map_err(|_| index)?)
            .ok_or(index)? = value;
        Ok(())
    }
}

fn link_bytes(
    next: Option<BufferAddress>,
    packets: &[BufferAddress],
) -> Result<[u8; rx_link::BYTES], String> {
    let mut bytes = [0; rx_link::BYTES];
    if let Some(address) = next {
        bytes[4..12].copy_from_slice(&check(address.encode())?);
    }
    for (entry, packet) in bytes[32..].as_chunks_mut::<16>().0.iter_mut().zip(packets) {
        entry[..8].copy_from_slice(&check(packet.encode())?);
        entry[8..12].copy_from_slice(&3u32.to_le_bytes());
        entry[12..16].copy_from_slice(&(5u32 << 27).to_le_bytes());
    }
    Ok(bytes)
}

fn link_descriptor(
    next: Option<BufferAddress>,
    packets: &[BufferAddress],
) -> Result<Descriptor, String> {
    check(Descriptor::parse(&link_bytes(next, packets)?))
}

#[test]
fn chain_claims_each_packet_independently_and_rejects_bad_tail_transactionally()
-> Result<(), String> {
    use wireless_ath12k::{
        release_layout::WAVE7,
        rx_link::ChainError,
        rx_owner::{Buffer, OwnerSlot, Pool as PacketPool},
        rx_wire::Window,
    };
    let producer = boot(1)?;
    let stride = NonZeroU32::new(64).ok_or_else(|| "zero".to_owned())?;
    let pages = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let directory = check(Directory::new(producer, pages.as_slice()))?;
    let devices = [Device { id: 0, directory }];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(routing_fixture::group(devices, links))?;
    let bank_a = check(Bank::new(2, 0x0020_0000, nz16(2)?))?;
    let bank_b = check(Bank::new(3, 0x0040_0000, nz16(2)?))?;
    let root = check(bank_a.address(0, 1))?;
    let tail = check(bank_b.address(0, 1))?;
    let mut packet_slots = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut packet_pool = check(PacketPool::new(
        producer,
        30,
        NonZeroU16::MIN,
        WAVE7.rx(),
        &mut Some(packet_slots.as_mut_slice()),
    ))?;
    let mut refill = Source::new(check(Geometry::new(4, 8))?, Io::default());
    let mut buffers = [
        Some(Buffer::new(check(Window::new(0x0080_0000))?, 11)),
        Some(Buffer::new(check(Window::new(0x0080_1000))?, 22)),
    ];
    let mut addresses = Vec::new();
    let report = check(
        packet_pool.refill(&mut refill, &mut buffers, |_, _, bytes| {
            let word = u64::from_le_bytes(*bytes);
            addresses.push(BufferAddress {
                address: word & 0xff_ffff_ffff,
                cookie: Cookie::from_raw(
                    u32::try_from(word >> 44).map_err(|error| format!("{error:?}"))?,
                )
                .map_err(|error| format!("{error:?}"))?,
                manager: WAVE7.rx().refill(),
            });
            Ok::<(), String>(())
        }),
    )?;
    assert_eq!(report.posted, 2);
    let first = addresses[0];
    let second = addresses[1];
    let fixture = ChainFixture {
        producer,
        bank_a,
        bank_b,
        root,
        tail,
        first,
        second,
    };
    // Run each fault scenario against the same still-published packet owners.
    for (bad, expected) in [
        (first, Some(ChainError::DuplicatePacket)),
        (
            BufferAddress {
                address: second.address + 128,
                ..second
            },
            Some(ChainError::Packet(wireless_ath12k::rx_owner::Error::Pool(
                wireless_ath12k::cookie_pool::Error::OwnerUnavailable,
            ))),
        ),
        (
            BufferAddress {
                manager: 4,
                ..second
            },
            Some(ChainError::Packet(
                wireless_ath12k::rx_owner::Error::WrongManager,
            )),
        ),
        (second, None),
    ] {
        verify_chain_case(&fixture, &group, &mut packet_pool, bad, expected)?;
    }
    Ok(())
}

struct ChainFixture {
    producer: BootIdentity,
    bank_a: Bank,
    bank_b: Bank,
    root: BufferAddress,
    tail: BufferAddress,
    first: BufferAddress,
    second: BufferAddress,
}

fn exercise_bank_reads(
    chain: &mut rx_link::Chain<Vec<Option<rx_link::Held>>>,
    pool_a: &mut Pool<&mut [State]>,
    pool_b: &mut Pool<&mut [State]>,
    fixture: &ChainFixture,
    bad: BufferAddress,
) -> Result<(), String> {
    use wireless_ath12k::{
        rx_link::{BankMemory, ChainError, MemoryError, StepError},
        srng_hw::DmaRegion,
    };
    let root = fixture.root;
    let tail = fixture.tail;
    let a = BankWords::new(64);
    let b = BankWords::new(64);
    a.set_descriptor(0, &link_bytes(Some(tail), &[fixture.first])?);
    b.set_descriptor(0, &link_bytes(None, &[bad])?);
    let mut memory_a = check(BankMemory::new(
        pool_a,
        fixture.producer,
        check(DmaRegion::new(root.address, 256))?,
        a.clone(),
    ))?;
    let mut memory_b = check(BankMemory::new(
        pool_b,
        fixture.producer,
        check(DmaRegion::new(tail.address, 256))?,
        b,
    ))?;
    assert_eq!(chain.pending_address(), Ok(root));
    for word in 0..32 {
        a.fail.set(Some(word));
        assert!(
            matches!(chain.advance(pool_a, |pool, claim| memory_a.snapshot(pool,claim)), Err(StepError::Read(MemoryError::Access(index))) if index == word)
        );
        assert_eq!(chain.pending_address(), Ok(root));
    }
    assert!(matches!(
        chain.advance(pool_b, |pool, claim| memory_b.snapshot(pool, claim)),
        Err(StepError::Chain(ChainError::Link(
            rx_link::Error::InvalidBank
        )))
    ));
    assert_eq!(chain.pending_address(), Ok(root));
    a.fail.set(None);
    assert!(!check(
        chain.advance(pool_a, |pool, claim| memory_a.snapshot(pool, claim))
    )?);
    assert_eq!(chain.len(), 1);
    assert_eq!(chain.capacity(), 1);
    let mut too_short = Some(Vec::new());
    assert_eq!(
        chain.replace_storage(&mut too_short),
        Err(ChainError::StorageFull)
    );
    assert_eq!(chain.pending_address(), Ok(tail));
    let mut replacement = Some(Vec::from([None, None]));
    check(chain.replace_storage(&mut replacement))?;
    assert_eq!(replacement.as_ref().map(Vec::len), Some(1));
    assert!(
        replacement
            .as_ref()
            .is_some_and(|slots| slots.iter().all(Option::is_none))
    );
    assert_eq!(chain.capacity(), 2);
    assert!(matches!(
        chain.advance(pool_a, |pool, claim| memory_a.snapshot(pool, claim)),
        Err(StepError::Chain(ChainError::Link(
            rx_link::Error::InvalidBank
        )))
    ));
    assert_eq!(chain.pending_address(), Ok(tail));
    assert!(check(
        chain.advance(pool_b, |pool, claim| memory_b.snapshot(pool, claim))
    )?);
    Ok(())
}

fn verify_chain_case(
    fixture: &ChainFixture,
    group: &Group<wireless_ath12k::cookie::Directory<&[ConversionPage]>>,
    packet_pool: &mut wireless_ath12k::rx_owner::Pool<
        i32,
        &mut [wireless_ath12k::rx_owner::OwnerSlot<i32>],
    >,
    bad: BufferAddress,
    expected: Option<rx_link::ChainError>,
) -> Result<(), String> {
    use wireless_ath12k::{
        rx_link::{Chain, ChainError, Disposition},
        rx_route::Event as RxEvent,
    };
    let ChainFixture {
        producer,
        bank_a,
        bank_b,
        root,
        tail: _,
        first,
        second,
    } = *fixture;
    let mut state_a = [State::Vacant; 2];
    let mut state_b = [State::Vacant; 2];
    let mut pool_a = check(Pool::new(producer, bank_a, 1, &mut state_a[..]))?;
    let mut pool_b = check(Pool::new(producer, bank_b, 1, &mut state_b[..]))?;
    let mut storage = Some(Vec::from([None]));
    let mut chain = check(Chain::new(&mut storage, arrival(group, producer, root, 5)?))?;
    assert!(storage.is_none());
    exercise_bank_reads(&mut chain, &mut pool_a, &mut pool_b, fixture, bad)?;
    assert_eq!(chain.packet_count(), Ok(2));
    assert_eq!(chain.disposition(), Ok(Disposition::Drop));
    let mut cookies = [0; 2];
    let mut owners = [None, None];
    assert!(matches!(chain.take_idle(0), Err(ChainError::NotReady)));
    assert_eq!(
        chain.claim_packets(group, packet_pool, &mut cookies[..1], &mut owners),
        Err(ChainError::PacketStorage)
    );
    if let Some(error) = expected {
        assert_eq!(
            chain.claim_packets(group, packet_pool, &mut cookies, &mut owners),
            Err(error)
        );
        assert!(owners.iter().all(Option::is_none));
        assert_eq!(packet_pool.free(), 510);
        // Fixture's synthetic device is stopped before discarding claims.
    } else {
        assert_eq!(
            chain.claim_packets(group, packet_pool, &mut cookies, &mut owners),
            Ok(2)
        );
        assert_eq!(packet_pool.free(), 512);
        for (slot, value, address) in [(0, 11, first), (1, 22, second)] {
            let owner = owners[slot]
                .take()
                .ok_or_else(|| "missing packet".to_owned())?;
            assert!(matches!(owner.event(),RxEvent::Link{packet,..} if packet.buffer==address));
            assert_eq!(owner.origin().boot, producer);
            let cpu = check(owner.sync(|_, _| Ok::<(), ()>(())))?;
            assert_eq!(cpu.into_owner(), value);
        }
        return exercise_returns(chain, storage, &mut pool_a, &mut pool_b);
    }
    assert!(matches!(chain.take_idle(0), Err(ChainError::NotReady)));
    let mut input = Some(chain);
    assert_eq!(
        Chain::recycle(&mut input, &mut storage),
        Err(ChainError::NotReady)
    );
    assert!(input.is_some());
    Ok(())
}

fn exercise_returns(
    chain: rx_link::Chain<Vec<Option<rx_link::Held>>>,
    mut storage: Option<Vec<Option<rx_link::Held>>>,
    pool_a: &mut Pool<&mut [State]>,
    pool_b: &mut Pool<&mut [State]>,
) -> Result<(), String> {
    use wireless_ath12k::rx_exception::{Error, Returns};
    let mut chain = Some(chain);
    let mut queue = check(Returns::new([None, None]))?;
    assert_eq!(check(queue.fill(chain.as_mut().ok_or("chain")?))?, 2);
    assert_eq!(queue.finish(&mut chain, &mut storage), Err(Error::Busy));
    let first = check(queue.run())?.ok_or("first bank")?;
    assert_eq!((first.bank, first.records.clone()), (2, 0..1));
    let io = Io::default();
    let mut ring = Source::new(check(Geometry::new(4, 32))?, io.clone());
    let report =
        check(pool_a.return_batch(&mut ring, check(queue.records(&first))?, |_, _, _| Err(())))?;
    assert_eq!(report.posted, 0);
    assert_eq!(report.stop, Some(ReturnStop::Write(())));
    assert_eq!(check(queue.run())?, Some(first.clone()));
    let report = check(pool_a.return_batch(
        &mut ring,
        check(queue.records(&first))?,
        |_, _, _| Ok::<(), ()>(()),
    ))?;
    assert_eq!(report.posted, 1);
    let second = check(queue.run())?.ok_or("second bank")?;
    assert_eq!((second.bank, second.records.clone()), (3, 1..2));
    assert!(matches!(queue.records(&first), Err(Error::WrongOrigin)));
    let report = check(pool_b.return_batch(
        &mut ring,
        check(queue.records(&second))?,
        |_, _, _| Ok::<(), ()>(()),
    ))?;
    assert_eq!(report.posted, 1);
    assert!(!queue.pending());
    check(queue.finish(&mut chain, &mut storage))?;
    assert!(chain.is_none());
    assert_eq!(storage.as_ref().map(Vec::len), Some(2));
    assert!(
        storage
            .as_ref()
            .is_some_and(|slots| slots.iter().all(Option::is_none))
    );
    assert_eq!(pool_a.states(), &[State::Device; 2]);
    assert_eq!(pool_b.states(), &[State::Device; 2]);
    assert_eq!(*io.events.borrow(), [Event::Publish(8), Event::Publish(16)]);
    Ok(())
}

#[test]
fn chain_cycle_and_capacity_never_release_acquired_links() -> Result<(), String> {
    use wireless_ath12k::rx_link::{Chain, ChainError, StepError};
    let producer = boot(1)?;
    let stride = NonZeroU32::new(64).ok_or_else(|| "zero".to_owned())?;
    let pages = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let directory = check(Directory::new(producer, pages.as_slice()))?;
    let devices = [Device { id: 0, directory }];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(routing_fixture::group(devices, links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(2)?))?;
    let root = check(bank.address(0, 1))?;
    for capacity in [1, 2] {
        let mut states = [State::Vacant; 2];
        let mut pool = check(Pool::new(producer, bank, 1, &mut states[..]))?;
        let mut held = [None, None];
        let mut chain = check(Chain::new(
            &mut Some(&mut held[..capacity]),
            arrival(&group, producer, root, 5)?,
        ))?;
        assert!(!check(
            chain.advance(&mut pool, |_, _| link_descriptor(Some(root), &[]))
        )?);
        let result = chain.advance(&mut pool, |_, _| link_descriptor(None, &[]));
        if capacity == 1 {
            assert!(matches!(
                result,
                Err(StepError::Chain(ChainError::StorageFull))
            ));
        } else {
            assert!(matches!(
                result,
                Err(StepError::Chain(ChainError::Link(
                    rx_link::Error::AlreadyClaimed
                )))
            ));
        }
        assert!(matches!(chain.take_idle(0), Err(ChainError::NotReady)));
        assert_eq!(chain.pending_address(), Ok(root));
    }
    Ok(())
}

#[test]
fn reinjection_mapping_extent_and_length_are_checked() -> Result<(), String> {
    use wireless_ath12k::{rx_compact, rx_reinject};
    assert_eq!(
        rx_reinject::Window::new(0, 4096, 100),
        Err(rx_reinject::Error::InvalidExtent)
    );
    assert_eq!(
        rx_reinject::Window::new(1, 128, 0),
        Err(rx_reinject::Error::InvalidExtent)
    );
    assert_eq!(
        rx_reinject::Window::new(1, 4096, 4096),
        Err(rx_reinject::Error::InvalidExtent)
    );
    assert_eq!(
        rx_reinject::Window::new(1, 20000, 16384),
        Err(rx_reinject::Error::InvalidExtent)
    );
    assert_eq!(
        rx_reinject::Window::new((1u64 << 40) - 4095, 4096, 100),
        Err(rx_reinject::Error::InvalidExtent)
    );
    let mut descriptor = [0; rx_compact::DESCRIPTOR_BYTES];
    assert_eq!(
        rx_compact::set_reassembled_length(&mut descriptor, 1),
        Err(rx_compact::Error::Incomplete)
    );
    descriptor[47] = 128;
    assert_eq!(
        rx_compact::set_reassembled_length(&mut descriptor, 0),
        Err(rx_compact::Error::InvalidLength)
    );
    assert_eq!(
        rx_compact::set_reassembled_length(&mut descriptor, 16384),
        Err(rx_compact::Error::InvalidLength)
    );
    check(rx_compact::set_reassembled_length(&mut descriptor, 16383))?;
    assert_eq!(
        check(rx_compact::Metadata::decode(&descriptor, &descriptor))?
            .msdu
            .end(false)
            .length,
        16383
    );
    Ok(())
}

#[derive(Debug)]
struct TestOwner {
    bytes: Vec<u8>,
    slot: Option<Box<wireless_ath12k::rx_fragment::ReplaySlot>>,
}

impl TestOwner {
    const fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
    const fn bytes_mut(&mut self) -> &mut [u8] {
        self.bytes.as_mut_slice()
    }
    const fn page(bytes: Vec<u8>) -> Self {
        Self { bytes, slot: None }
    }
    fn streaming(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            slot: Some(Box::default()),
        }
    }
}

impl wireless_ath12k::rx_fragment::ReplayOwner for TestOwner {
    fn replay_slot(&mut self) -> Option<&mut wireless_ath12k::rx_fragment::ReplaySlot> {
        self.slot.as_deref_mut()
    }
}

fn raw_fragment(
    number: u8,
    more: bool,
    payload: &[u8],
    pn: Option<u64>,
) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; 2048];
    let protected = pn.is_some();
    let overhead = if protected { 20 } else { 4 };
    let frame_len =
        u16::try_from(26 + payload.len() + overhead).map_err(|error| format!("{error:?}"))?;
    let fc = 0x0088u16 | (u16::from(more) << 10) | (u16::from(protected) << 14);
    let sequence = 0x1230 | u16::from(number);
    let transmitter = [2, 6, 7, 8, 9, 10];
    let receiver = [2, 1, 2, 3, 4, 5];
    let bssid = [2, 11, 12, 13, 14, 15];
    bytes[10..12].copy_from_slice(&((7u16 << 3) | (3 << 12)).to_le_bytes());
    bytes[16..20].copy_from_slice(&u32::from(frame_len).to_le_bytes());
    bytes[47] = 128;
    bytes[82..84].copy_from_slice(&123u16.to_le_bytes());
    bytes[84..88]
        .copy_from_slice(&((0x123u32 << 20) | 0xdf | (u32::from(protected) << 9)).to_le_bytes());
    bytes[96..98].copy_from_slice(&fc.to_le_bytes());
    bytes[100..106].copy_from_slice(&receiver);
    bytes[106..112].copy_from_slice(&transmitter);
    bytes[112..118].copy_from_slice(&bssid);
    bytes[118..120].copy_from_slice(&sequence.to_le_bytes());
    bytes[126] = 7;
    if let Some(pn) = pn {
        bytes[52..60].copy_from_slice(&pn.to_le_bytes());
        bytes[68..72].copy_from_slice(&(6u32 << 2).to_le_bytes());
    }
    let raw = &mut bytes[128..];
    raw[..2].copy_from_slice(&fc.to_le_bytes());
    raw[4..10].copy_from_slice(&receiver);
    raw[10..16].copy_from_slice(&transmitter);
    raw[16..22].copy_from_slice(&bssid);
    raw[22..24].copy_from_slice(&sequence.to_le_bytes());
    raw[24] = 7;
    let offset = pn.map_or(26, |pn| {
        let n = pn.to_le_bytes();
        raw[26..34].copy_from_slice(&[n[0], n[1], 0, 0x20, n[2], n[3], n[4], n[5]]);
        34
    });
    raw[offset..offset + payload.len()].copy_from_slice(payload);
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scenario {
    Open,
    Protected,
    Stale,
    Competing,
    StaleBeforePublish,
    CompetingBeforePublish,
    WrongLookup,
}

#[test]
fn reinjection_transaction_preserves_link_and_streaming_owner_until_doorbell() -> Result<(), String>
{
    for scenario in [
        Scenario::Open,
        Scenario::Protected,
        Scenario::Stale,
        Scenario::Competing,
        Scenario::StaleBeforePublish,
        Scenario::CompetingBeforePublish,
        Scenario::WrongLookup,
    ] {
        exercise_reinjection(scenario)?;
    }
    Ok(())
}

fn fragment_arrival(
    group: &Group<wireless_ath12k::cookie::Directory<&[ConversionPage]>>,
    producer: BootIdentity,
    address: BufferAddress,
    peer: u32,
) -> Result<rx_link::Arrival, String> {
    let mut descriptor = [0; 32];
    descriptor[..8].copy_from_slice(&check(address.encode())?);
    descriptor[8..12].copy_from_slice(&(1u32 << 8).to_le_bytes());
    descriptor[12..16].copy_from_slice(&peer.to_le_bytes());
    descriptor[28..32].copy_from_slice(&(1u32 | (5 << 13)).to_le_bytes());
    check(group.reo_link(producer, check(ReoDestination::parse(&descriptor))?))
}

use wireless_ath12k::{
    htt::PeerMap,
    peer::{Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, StationSlot},
    release_layout::WAVE7,
    reo::{Allocation, AllocationId, Peer, Queue, Tid},
    rx_admission::{self, Admitted, Cleartext, Policy},
    rx_fragment::{Collector, Error, Input, Live, Packet, Prepared},
    rx_msdu::{Assembler, Fragment, Progress},
    rx_owner::{Buffer, Mapping, OwnerSlot, Pool as PacketPool, Stop},
    rx_poll::Budget,
    rx_reinject::{self, QueueMode, Request, Wire},
    rx_wire::{MetadataVersion, Window},
};
use wireless_mac80211::{
    rx_data::Role,
    rx_fragments::{FRAGMENTS, PacketNumber, Progress as FragmentProgress, Stored},
    rx_security::{Algorithm, Identity, Install, Keys, Outcome, Scope, Traffic},
};

type TestKeys = Keys<[u8; 16]>;
type TestLive<'a, 'r> = Live<'a, 'r, [u8; 16]>;

fn exercise_reinjection(scenario: Scenario) -> Result<(), String> {
    let producer = boot(1)?;
    let stride = NonZeroU32::new(64).ok_or("zero stride")?;
    let pages = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let directory = check(Directory::new(producer, pages.as_slice()))?;
    let devices = [Device { id: 0, directory }];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(routing_fixture::group(devices, links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(3)?))?;
    let roots = [
        check(bank.address(0, 1))?,
        check(bank.address(1, 1))?,
        check(bank.address(2, 1))?,
    ];
    let mut states = [State::Vacant; 3];
    let mut link_pool = check(Pool::new(producer, bank, 1, &mut states[..]))?;
    let mut packet_slots = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut packet_pool = check(PacketPool::new(
        producer,
        30,
        NonZeroU16::MIN,
        WAVE7.rx(),
        &mut Some(packet_slots.as_mut_slice()),
    ))?;
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default()];
    let mut registry_links = [LinkSlot::default()];
    let mut ids = [None; 128];
    let mut mlds = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(producer);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        128,
        &mut stations,
        &mut registry_links,
        &mut ids,
        &mut mlds,
    ))?;

    let mut fixture = Fixture {
        producer,
        group: &group,
        roots,
        link_pool: &mut link_pool,
        packet_pool: &mut packet_pool,
    };
    run_scenario(scenario, &mut fixture, &mut registry)
}

fn run_scenario(
    scenario: Scenario,
    fixture: &mut Fixture<'_, '_, '_>,
    registry: &mut Registry<'_>,
) -> Result<(), String> {
    let (mut keys, identity) = install_peer(registry, fixture.producer)?;
    let traffic = Traffic::Qos(wireless_ieee80211::qos::Tid::new(7).ok_or("tid")?);
    let (inputs, mut budget) = fixture.fragments(scenario)?;
    let (queue, replaced) = queues(fixture.producer)?;
    let allocation = queue.allocation();
    let live = Live {
        registry,
        keys: Some(&keys),
        allocation,
        metadata_version: MetadataVersion::V0,
    };
    let prepared = collect(
        &live,
        replaced.allocation(),
        fixture.roots,
        inputs,
        scenario != Scenario::Open,
    )?;
    let (pending, window) = map(prepared)?;
    assert_eq!(
        check(keys.floor(identity, traffic))?.map(PacketNumber::get),
        Some(0)
    );
    let mut publication = Publication::new(queue, replaced, pending, window)?;
    if !fixture.verify_failed_publications(scenario, &live, &mut publication)? {
        return Ok(());
    }
    if matches!(
        scenario,
        Scenario::StaleBeforePublish | Scenario::CompetingBeforePublish
    ) {
        change_replay(scenario, &mut keys, identity, traffic)?;
        let current = Live {
            registry,
            keys: Some(&keys),
            allocation,
            metadata_version: MetadataVersion::V0,
        };
        fixture.verify_stale(&current, &mut publication)?;
        return Ok(());
    }
    let wire = fixture.publish(&live, &mut publication)?;
    let mut packet = fixture.reap(&wire, window, &mut budget)?;
    change_replay(scenario, &mut keys, identity, traffic)?;
    verify_admission(
        scenario,
        registry,
        &mut keys,
        &publication.queue,
        &mut packet,
        identity,
        traffic,
    )
}

fn install_peer(
    registry: &mut Registry<'_>,
    producer: BootIdentity,
) -> Result<(TestKeys, Identity), String> {
    let address = [2, 6, 7, 8, 9, 10];
    let station = check(registry.create_station(address, Mode::Single))?;
    let link = check(registry.create_link(
        station,
        LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 5,
            logical_link: 0,
            ieee_link: 0,
            vif: wireless_ath12k::transport::VifTarget {
                radio: wireless_ath12k::transport::Radio {
                    boot: producer,
                    firmware_pdev: 0,
                },
                vdev: 0,
                incarnation: NonZeroU64::MIN,
            },
            address,
        },
    ))?;
    let command = check(registry.prepare_create(
        link,
        wireless_ath12k::wmi_peer::Kind::Default,
        &mut [0; 36],
    ))?;
    check(registry.publication(command.ticket()))?.commit();
    check(registry.map_link(
        0,
        producer,
        PeerMap {
            vdev: 0,
            peer: 123,
            address,
            hardware: None,
        },
    ))?;
    check(registry.activate(link))?;
    let mut keys = Keys::new(
        Scope::Pairwise {
            peer: station.generation(),
        },
        false,
    );
    let mut material = Some([0x59; 16]);
    let mut retired = None;
    let Install::Program(operation) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut material, &mut retired))?
    else {
        return Err("key install".to_owned());
    };
    check(keys.finish_install(operation, Outcome::Accepted))?;
    let identity = operation.identity();

    Ok((keys, identity))
}

fn queues(producer: BootIdentity) -> Result<(Queue<()>, Queue<()>), String> {
    let tid = Tid::new(7).ok_or("tid")?;
    let allocation = check(Allocation::new(
        AllocationId {
            boot: producer,
            serial: NonZeroU64::MIN,
        },
        0x0100_0000,
        128,
        Peer::Link(123),
        tid,
    ))?;
    let queue = Queue::new(allocation, ());
    let replaced = Queue::new(
        check(Allocation::new(
            AllocationId {
                boot: producer,
                serial: nz64(2)?,
            },
            allocation.address(),
            128,
            Peer::Link(123),
            tid,
        ))?,
        (),
    );

    Ok((queue, replaced))
}

struct Fixture<'a, 'l, 'p> {
    producer: BootIdentity,
    group: &'a Group<wireless_ath12k::cookie::Directory<&'a [ConversionPage]>>,
    roots: [BufferAddress; 3],
    link_pool: &'a mut Pool<&'l mut [State]>,
    packet_pool: &'a mut PacketPool<TestOwner, &'p mut [OwnerSlot<TestOwner>]>,
}

impl Fixture<'_, '_, '_> {
    fn fragments(&mut self, scenario: Scenario) -> Result<(Vec<Input<TestOwner>>, Budget), String> {
        let protected = scenario != Scenario::Open;
        let payload_len = if protected { 4050 } else { 4066 };
        let mut payload = vec![0x5a; payload_len];
        payload[..8].copy_from_slice(&[0xaa, 0xaa, 3, 0, 0, 0, 8, 0]);
        let mut buffers = [None, None, None];
        for (index, slot) in buffers.iter_mut().enumerate() {
            let n = u8::try_from(index).map_err(|e| format!("{e:?}"))?;
            let end = if index == 2 {
                payload.len()
            } else {
                (index + 1) * 1350
            };
            *slot = Some(Buffer::new(
                check(Window::new(0x0080_0000 + u64::from(n) * 4096))?,
                TestOwner::page(raw_fragment(
                    n,
                    index != 2,
                    &payload[index * 1350..end],
                    protected.then_some(10 + u64::from(n)),
                )?),
            ));
        }
        let mut refill = Source::new(check(Geometry::new(4, 8))?, Io::default());
        let mut addresses = Vec::new();
        assert_eq!(
            check(
                self.packet_pool
                    .refill(&mut refill, &mut buffers, |_, _, bytes| {
                        let word = u64::from_le_bytes(*bytes);
                        addresses.push(BufferAddress {
                            address: word & 0xff_ffff_ffff,
                            cookie: check(Cookie::from_raw(
                                u32::try_from(word >> 44).map_err(|e| format!("{e:?}"))?,
                            ))?,
                            manager: WAVE7.rx().refill(),
                        });
                        Ok::<(), String>(())
                    })
            )?
            .posted,
            3
        );
        let mut budget = Budget::new(4, 4);
        let mut inputs = Vec::new();
        for (root, address) in self.roots.into_iter().zip(addresses) {
            let mut held = [None];
            let mut chain = check(rx_link::Chain::new(
                &mut Some(held.as_mut_slice()),
                fragment_arrival(
                    self.group,
                    self.producer,
                    root,
                    if scenario == Scenario::WrongLookup {
                        124
                    } else {
                        123
                    },
                )?,
            ))?;
            assert!(check(chain.advance(self.link_pool, |_, _| {
                let mut bytes = [0; rx_link::BYTES];
                bytes[32..40].copy_from_slice(&check(address.encode())?);
                bytes[40..44].copy_from_slice(&3u32.to_le_bytes());
                bytes[44..48].copy_from_slice(&((5u32 << 27) | 3).to_le_bytes());
                check(Descriptor::parse(&bytes))
            }))?);
            let mut cookies = [0];
            let mut reaped = [None];
            assert_eq!(
                chain.claim_packets(self.group, self.packet_pool, &mut cookies, &mut reaped),
                Ok(1)
            );
            let link = check(chain.take_fragment())?;
            let reaped = reaped[0].take().ok_or("missing packet")?;
            check(budget.record(&reaped))?;
            let buffer = check(reaped.sync(|_, _| Ok::<(), ()>(())))?;
            inputs.push(Input { link, buffer });
        }

        Ok((inputs, budget))
    }

    fn verify_failed_publications(
        &mut self,
        scenario: Scenario,
        live: &TestLive<'_, '_>,
        publication: &mut Publication,
    ) -> Result<bool, String> {
        assert_eq!(
            self.packet_pool.reinject(
                self.link_pool,
                &publication.replaced,
                live,
                &mut publication.ring,
                &mut publication.request,
                |_, _, _, _, _| Ok::<(), ()>(())
            ),
            Err(wireless_ath12k::rx_owner::Error::Reinjection(
                rx_reinject::Error::WrongQueue
            ))
        );
        assert!(publication.request.is_some());
        if scenario == Scenario::WrongLookup {
            assert!(matches!(
                self.packet_pool.reinject(
                    self.link_pool,
                    &publication.queue,
                    live,
                    &mut publication.ring,
                    &mut publication.request,
                    |_, _, _, _, _| Err::<(), _>("must not write")
                ),
                Err(wireless_ath12k::rx_owner::Error::Reinjection(
                    rx_reinject::Error::Replay(Error::Peer(_))
                ))
            ));
            let (idle, extent, _) = check(
                publication
                    .request
                    .take()
                    .ok_or("missing request")?
                    .cancel(),
            )?;
            assert_eq!(idle.address(), self.roots[0]);
            assert_eq!(extent, publication.window);
            return Ok(false);
        }
        assert!(check(publication.ring.stage(|_, _| Ok::<(), ()>(())))?);
        assert_eq!(publication.ring.publish(), 1);
        let report = check(self.packet_pool.reinject(
            self.link_pool,
            &publication.queue,
            live,
            &mut publication.ring,
            &mut publication.request,
            |_, _, _, _, _| Err::<(), _>("must not write"),
        ))?;
        assert_eq!(report.posted, 0);
        assert_eq!(report.stop, Some(Stop::RingFull));
        assert_eq!(self.packet_pool.free(), 512);
        publication.io.remote.set(8);
        let report = check(self.packet_pool.reinject(
            self.link_pool,
            &publication.queue,
            live,
            &mut publication.ring,
            &mut publication.request,
            |_, _, _, _, _| Err::<(), _>("write failed"),
        ))?;
        assert_eq!(report.stop, Some(Stop::Write("write failed")));
        assert_eq!(self.packet_pool.free(), 512);
        assert!(publication.request.is_some());
        assert_eq!(
            self.link_pool
                .claim(fragment_arrival(
                    self.group,
                    self.producer,
                    self.roots[0],
                    if scenario == Scenario::WrongLookup {
                        124
                    } else {
                        123
                    }
                )?)
                .err()
                .map(|error| error.reason),
            Some(rx_link::Error::AlreadyClaimed)
        );

        Ok(true)
    }

    fn verify_stale(
        &mut self,
        live: &TestLive<'_, '_>,
        publication: &mut Publication,
    ) -> Result<(), String> {
        assert!(matches!(
            self.packet_pool.reinject(
                self.link_pool,
                &publication.queue,
                live,
                &mut publication.ring,
                &mut publication.request,
                |_, _, _, _, _| Err::<(), _>("must not write")
            ),
            Err(wireless_ath12k::rx_owner::Error::Reinjection(
                rx_reinject::Error::Replay(Error::Key(_))
            ))
        ));
        assert_eq!(self.packet_pool.free(), 512);
        let (idle, extent, owner) = check(
            publication
                .request
                .take()
                .ok_or("missing unpublished owner")?
                .cancel(),
        )?;
        assert_eq!(idle.address(), self.roots[0]);
        assert_eq!(extent, publication.window);
        assert_eq!(owner.bytes.len(), 4608);

        Ok(())
    }

    fn publish(
        &mut self,
        live: &TestLive<'_, '_>,
        publication: &mut Publication,
    ) -> Result<Wire, String> {
        let words = BankWords::new(96);
        words.words.borrow_mut().fill(0x1234_5678);
        let mut memory = check(rx_link::BankMemory::new(
            self.link_pool,
            self.producer,
            check(wireless_ath12k::srng_hw::DmaRegion::new(
                self.roots[0].address,
                384,
            ))?,
            words.clone(),
        ))?;
        for index in 8..32 {
            words.fail.set(Some(index));
            let report = check(self.packet_pool.reinject(
                self.link_pool,
                &publication.queue,
                live,
                &mut publication.ring,
                &mut publication.request,
                |pool, link, _, _, wire| memory.replace_entries(pool, link, &wire.entries),
            ))?;
            assert_eq!(report.posted, 0);
            assert_eq!(
                report.stop,
                Some(Stop::Write(rx_link::MemoryError::Access(index)))
            );
            assert!(publication.request.is_some());
            assert_eq!(self.packet_pool.free(), 512);
        }
        words.fail.set(None);
        let mut captured: Option<Wire> = None;
        let report = check(self.packet_pool.reinject(
            self.link_pool,
            &publication.queue,
            live,
            &mut publication.ring,
            &mut publication.request,
            |pool, link, _, slot, wire| {
                assert_eq!(slot.index(), 1);
                memory.replace_entries(pool, link, &wire.entries)?;
                captured = Some(wire.clone());
                Ok::<(), rx_link::MemoryError<u32>>(())
            },
        ))?;
        assert_eq!(report.posted, 1);
        assert!(publication.request.is_none());
        assert_eq!(self.packet_pool.free(), 511);
        let wire = captured.ok_or_else(|| "missing reinjection wire".to_owned())?;
        assert_eq!(wire.link, self.roots[0]);
        assert_eq!(&wire.entrance[..8], &check(self.roots[0].encode())?);
        assert_eq!(&wire.entrance[8..12], &0x7800_3001u32.to_le_bytes());
        assert_eq!(&wire.entrance[20..24], &(3u32 << 22).to_le_bytes());
        assert_eq!(&wire.entrance[24..28], &(0x123u32 << 19).to_le_bytes());
        assert_eq!(&wire.entrance[28..32], &(5u32 << 16).to_le_bytes());
        assert_eq!(
            &wire.entries[8..12],
            &(3u32 | (4096 << 3) | (1 << 18) | (1 << 19)).to_le_bytes()
        );
        assert_eq!(&wire.entries[12..16], &((5u32 << 27) | 3).to_le_bytes());
        assert!(wire.entries[16..].iter().all(|byte| *byte == 0));
        let words = words.words.borrow();
        assert_eq!(&words[..8], &[0x1234_5678; 8]);
        assert_eq!(&words[32..], &[0x1234_5678; 64]);
        for (word, bytes) in words[8..32].iter().zip(wire.entries.as_chunks::<4>().0) {
            assert_eq!(*word, u32::from_le_bytes(*bytes));
        }

        Ok(wire)
    }

    fn reap(
        &mut self,
        wire: &Wire,
        window: rx_reinject::Window,
        budget: &mut Budget,
    ) -> Result<Fragment<TestOwner>, String> {
        // Return the reinjected packet through normal REO, not a refill page.
        let mut completion = [0; 32];
        completion[..8].copy_from_slice(&wire.entries[..8]);
        completion[8..12].copy_from_slice(&0x7800_0001u32.to_le_bytes());
        completion[12..16].copy_from_slice(&123u32.to_le_bytes());
        completion[16..20].copy_from_slice(&3u32.to_le_bytes());
        completion[28..32].copy_from_slice(&(2u32 | (5 << 13)).to_le_bytes());
        let resolved = check(
            self.group
                .reo(self.producer, check(ReoDestination::parse(&completion))?),
        )?;
        let reaped = check(self.packet_pool.claim(resolved))?;
        assert_eq!(reaped.mapping(), Mapping::Reinjected(window));
        check(budget.record(&reaped))?;
        assert_eq!(budget.refill()[0], 3);
        assert_eq!(budget.completed(), 4);
        let cpu = check(reaped.sync(|owner, mapping| {
            assert_eq!(mapping, Mapping::Reinjected(window));
            assert_eq!(mapping.mapped_bytes(), 4608);
            assert_eq!(owner.bytes.len(), 4608);
            Ok::<(), ()>(())
        }))?;
        let mut scratch = [None];
        let mut assembler = check(Assembler::new(&mut scratch))?;
        assert_eq!(check(assembler.push(cpu))?, Progress::Ready);
        let (mut packet, metadata) = check(assembler.finish_compact(self.group, TestOwner::bytes))?;
        assert_eq!(metadata.msdu.end(false).length, 4096);
        assert!(rx_admission::Route::from_packet(&packet, MetadataVersion::V0).is_err());
        let part = packet
            .next()
            .ok_or_else(|| "missing reassembled packet".to_owned())?;
        assert_eq!((part.offset, part.length), (128, 4096));
        assert!(packet.next().is_none());
        assert_eq!(self.packet_pool.free(), 512);

        Ok(part)
    }
}

fn collect(
    live: &TestLive<'_, '_>,
    replacement: Allocation,
    roots: [BufferAddress; 3],
    mut inputs: Vec<Input<TestOwner>>,
    protected: bool,
) -> Result<Prepared<TestOwner>, String> {
    let mut slots: [Option<Stored<Packet<TestOwner>>>; FRAGMENTS] = std::array::from_fn(|_| None);
    let mut collector = check(Collector::new(&mut slots, 4096, nz64(10)?))?;
    let mut third = Some(inputs.pop().ok_or("third")?);
    let second = inputs.pop().ok_or("second")?;
    let first = inputs.pop().ok_or("first")?;
    let mut swapped = Some(Input {
        link: first.link,
        buffer: second.buffer,
    });
    assert_eq!(
        collector
            .admit(0, live, &mut swapped, TestOwner::bytes)
            .err(),
        Some(Error::WrongOwner)
    );
    let swapped = swapped.take().ok_or("lost rejected owners")?;
    let mut first = Some(Input {
        link: swapped.link,
        buffer: first.buffer,
    });
    let mut second = Some(Input {
        link: second.link,
        buffer: swapped.buffer,
    });
    if protected {
        second.as_mut().ok_or("second")?.buffer.owner_mut().bytes[52] ^= 1;
        assert_eq!(
            collector
                .admit(0, live, &mut second, TestOwner::bytes)
                .err(),
            Some(Error::InvalidMetadata)
        );
        second.as_mut().ok_or("second")?.buffer.owner_mut().bytes[52] ^= 1;
    }
    let result = check(collector.admit(1, live, &mut second, TestOwner::bytes))?;
    assert_eq!(result.progress, FragmentProgress::Pending);
    assert_eq!(result.idle.ok_or("idle")?.address(), roots[1]);
    let wrong = Live {
        allocation: replacement,
        ..*live
    };
    assert_eq!(
        collector
            .admit(2, &wrong, &mut first, TestOwner::bytes)
            .err(),
        Some(Error::WrongSession)
    );
    let result = check(collector.admit(2, live, &mut third, TestOwner::bytes))?;
    assert_eq!(result.progress, FragmentProgress::Pending);
    assert_eq!(result.idle.ok_or("idle")?.address(), roots[2]);
    let result = check(collector.admit(3, live, &mut first, TestOwner::bytes))?;
    assert_eq!(result.progress, FragmentProgress::Complete);
    assert!(result.idle.is_none());
    assert!(first.is_none() && second.is_none() && third.is_none());

    finish_collection(&mut collector, live)
}

fn finish_collection(
    collector: &mut Collector<'_, TestOwner>,
    live: &TestLive<'_, '_>,
) -> Result<Prepared<TestOwner>, String> {
    let mut owners = [None, None, None];
    let mut output = Some(TestOwner::streaming(vec![0x55; 128]));
    assert!(
        collector
            .finish(
                live,
                TestOwner::bytes,
                TestOwner::bytes_mut,
                &mut output,
                &mut owners
            )
            .is_err()
    );
    assert!(
        output
            .as_ref()
            .ok_or("output")?
            .bytes
            .iter()
            .all(|b| *b == 0x55)
    );
    output = Some(TestOwner::streaming(vec![0x55; 4608]));
    let prepared = check(collector.finish(
        live,
        TestOwner::bytes,
        TestOwner::bytes_mut,
        &mut output,
        &mut owners,
    ))?;
    assert_eq!(prepared.frame_bytes(), 4096);
    assert_eq!(prepared.owner().bytes[129] & 4, 0);
    assert!(output.is_none());
    assert!(owners.iter().all(Option::is_some));
    assert_eq!(collector.deadline(), None);

    Ok(prepared)
}

fn map(
    prepared: Prepared<TestOwner>,
) -> Result<(Option<Request<TestOwner>>, rx_reinject::Window), String> {
    let mut prepared = Some(prepared);
    assert_eq!(
        Prepared::mapped(&mut prepared, 0, 4608, QueueMode::Lookup).err(),
        Some(rx_reinject::Error::InvalidExtent)
    );
    assert!(prepared.is_some());
    let request = Some(check(Prepared::mapped(
        &mut prepared,
        0x0090_0007,
        4608,
        QueueMode::Lookup,
    ))?);
    let window = check(rx_reinject::Window::new(0x0090_0007, 4608, 4096))?;

    Ok((request, window))
}

struct Publication {
    queue: Queue<()>,
    replaced: Queue<()>,
    ring: Source<Io>,
    io: Io,
    request: Option<Request<TestOwner>>,
    window: rx_reinject::Window,
}

impl Publication {
    fn new(
        queue: Queue<()>,
        replaced: Queue<()>,
        request: Option<Request<TestOwner>>,
        window: rx_reinject::Window,
    ) -> Result<Self, String> {
        let io = Io::default();
        let ring = Source::new(check(Geometry::new(2, 32))?, io.clone());
        Ok(Self {
            queue,
            replaced,
            ring,
            io,
            request,
            window,
        })
    }
}

fn change_replay(
    scenario: Scenario,
    keys: &mut TestKeys,
    identity: Identity,
    traffic: Traffic,
) -> Result<(), String> {
    if matches!(scenario, Scenario::Stale | Scenario::StaleBeforePublish) {
        let op = check(keys.reprogram_quiesced(identity))?;
        check(keys.finish_install(op, Outcome::Accepted))?;
    }
    if matches!(
        scenario,
        Scenario::Competing | Scenario::CompetingBeforePublish
    ) {
        let n = PacketNumber::new(11).ok_or("PN")?;
        let ticket = check(keys.preflight(identity, traffic, &[n]))?;
        let _competing = check(keys.commit_authenticated(ticket))?;
    }
    Ok(())
}

fn verify_admission(
    scenario: Scenario,
    registry: &Registry<'_>,
    keys: &mut TestKeys,
    queue: &Queue<()>,
    part: &mut Fragment<TestOwner>,
    identity: Identity,
    traffic: Traffic,
) -> Result<(), String> {
    let policy = Policy {
        role: Role::AdHoc,
        local: [2, 1, 2, 3, 4, 5],
        four_address: false,
        direct_link_peer: false,
        port: wireless_mac80211::rx_data::Port {
            authorized: true,
            protocol: 0x888e,
        },
        cleartext: Cleartext::Allowed,
    };
    let route = wireless_ath12k::rx_fragment::ReplayOwner::replay_slot(part.buffer.owner_mut())
        .and_then(|slot| slot.route())
        .ok_or("missing route")?;
    assert_eq!(route.allocation, queue.allocation());
    assert_eq!(
        route
            .key
            .map(wireless_mac80211::rx_security::KeyEpoch::identity),
        (!matches!(scenario, Scenario::Open)).then_some(identity)
    );
    let result = rx_admission::admit_reinjected(
        registry,
        Some(&mut *keys),
        queue,
        part,
        policy,
        TestOwner::bytes,
    );
    match scenario {
        Scenario::Open => {
            let admitted = check(result)?;
            assert_eq!(admitted.route, route);
            assert!(matches!(admitted.admitted, Admitted::Open));
        }
        Scenario::Protected => {
            let admitted = check(result)?;
            assert_eq!(admitted.route, route);
            let Admitted::Protected(proof) = admitted.admitted else {
                return Err("missing proof".to_owned());
            };
            assert_eq!(proof.range().0.get(), 10);
            assert_eq!(proof.range().1.get(), 12);
        }
        Scenario::Stale | Scenario::Competing => assert!(matches!(result, Err(Error::Key(_)))),
        Scenario::WrongLookup | Scenario::StaleBeforePublish | Scenario::CompetingBeforePublish => {
            return Err("unpublished scenario reached completion".to_owned());
        }
    }
    assert_eq!(
        check(keys.floor(identity, traffic))?.map(PacketNumber::get),
        Some(match scenario {
            Scenario::Protected => 12,
            Scenario::Competing => 11,
            _ => 0,
        })
    );
    assert!(matches!(
        rx_admission::admit_reinjected(
            registry,
            Some(&mut *keys),
            queue,
            part,
            policy,
            TestOwner::bytes
        ),
        Err(Error::WrongOwner)
    ));
    Ok(())
}

#[path = "support/umac_recovery.rs"]
mod recovery_fixture;

struct RecoveryOps<F> {
    firmware: recovery_fixture::Firmware,
    action: F,
}

use wireless_ath12k::htt::umac_recovery::PairOps;

impl<F> PairOps for RecoveryOps<F>
where
    F: FnMut(&wireless_ath12k::htt::umac_recovery::StagePermit) -> Result<(), String>,
{
    type Error = String;

    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        check(self.firmware.now_ns())
    }
    fn observe(
        &mut self,
        setup: wireless_ath12k::htt::umac_recovery::Setup,
    ) -> Result<Option<wireless_ath12k::htt::umac_recovery::Observation>, Self::Error> {
        check(self.firmware.observe(setup))
    }
    fn consume_initiation(
        &mut self,
        observation: wireless_ath12k::htt::umac_recovery::Observation,
    ) -> Result<(), Self::Error> {
        check(self.firmware.consume_initiation(observation))
    }
    fn publish_start(
        &mut self,
        start: wireless_ath12k::htt::umac_recovery::Start,
    ) -> Result<bool, Self::Error> {
        check(self.firmware.publish_start(start))
    }
    fn host_stage(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<bool, Self::Error> {
        use wireless_ath12k::htt::umac_recovery::Stage;
        if permit.stage() == Stage::PostResetStart && permit.setup() == self.firmware.members[0] {
            (self.action)(permit)?;
        }
        Ok(true)
    }
    fn acknowledge(
        &mut self,
        ack: wireless_ath12k::htt::umac_recovery::Acknowledgement,
    ) -> Result<(), Self::Error> {
        check(self.firmware.acknowledge(ack))
    }
}

fn recovery_stage(
    action: impl FnMut(&wireless_ath12k::htt::umac_recovery::StagePermit) -> Result<(), String>,
) -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        htt::umac_recovery::{Pair, PairProgress, Setup, Stage},
        srng_hw::DmaRegion,
    };
    let a = check(Setup::new(
        boot(1)?,
        check(DmaRegion::new(0x1234_8000, 12))?,
        Chip::Ipq5332,
    ))?;
    let b = check(Setup::new(
        boot(2)?,
        check(DmaRegion::new(0x1234_9000, 12))?,
        Chip::Qcn6432,
    ))?;
    let mut pair = check(Pair::new(a, b, nz64(100_000_000)?))?;
    let mut ops = RecoveryOps {
        firmware: recovery_fixture::Firmware::new([a, b]),
        action,
    };
    ops.firmware.request(0, 8);
    assert_eq!(check(pair.advance(&mut ops))?, PairProgress::Started);
    for stage in [
        Stage::PreReset,
        Stage::PostResetStart,
        Stage::PostResetComplete,
    ] {
        for index in 0..2 {
            ops.firmware.words[index][8..12].fill(0);
            ops.firmware.request(index, stage as u32);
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
    for words in &mut ops.firmware.words {
        words[8..12].fill(0);
    }
    assert_eq!(check(pair.advance(&mut ops))?, PairProgress::Recovered);
    Ok(())
}

#[test]
fn reset_reconciles_exact_local_link_claims() -> Result<(), String> {
    recovery_stage(|permit| {
        reset_reclaims_partial_chain(permit)?;
        reset_reclaims_pending_return(permit)
    })
}

fn reset_reclaims_partial_chain(
    permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
) -> Result<(), String> {
    use wireless_ath12k::rx_link::{Chain, RecoveryError, StepError};
    let producer = boot(1)?;
    let stride = NonZeroU32::new(64).ok_or("stride")?;
    let pages = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let directory = check(Directory::new(producer, pages.as_slice()))?;
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(routing_fixture::group([Device { id: 0, directory }], links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(3)?))?;
    let root = check(bank.address(0, 1))?;
    let tail = check(bank.address(1, 1))?;
    let unrelated = check(bank.address(2, 1))?;
    let mut states = [State::Vacant; 3];
    let mut pool = check(Pool::new(producer, bank, 1, &mut states[..]))?;
    let other = check(pool.claim(arrival(&group, producer, unrelated, 5)?))?;
    let mut storage = Some(vec![None, None]);
    let scratch = storage.as_ref().ok_or("scratch")?.as_ptr();
    let mut chain = check(Chain::new(
        &mut storage,
        arrival(&group, producer, root, 5)?,
    ))?;
    assert!(!check(
        chain.advance(&mut pool, |_, _| link_descriptor(Some(tail), &[]))
    )?);
    assert!(matches!(
        chain.advance(&mut pool, |_, _| Err("failed read")),
        Err(StepError::Read("failed read"))
    ));
    let mut chain = Some(chain);
    let original = pool.states().to_vec();
    let mut calls = Vec::new();
    // Fixture: synthetic producers are stopped and no packet pages were
    // attached. Reclaim exact original bank owners before rebuilding.
    let result = Chain::reconcile_for_recovery(&mut chain, &mut storage, |claim| {
        calls.push(claim.address());
        if claim.address() == tail {
            return Err("blocked");
        }
        pool.reclaim_for_recovery(permit, claim)
            .map_err(|_| "claim")
    });
    assert_eq!(result, Err(RecoveryError::Claim("blocked")));
    assert_eq!(calls, [root, tail]);
    assert!(storage.is_none());
    assert_eq!(pool.states(), &[State::Device, original[1], original[2]]);
    assert_eq!(
        check(chain.as_ref().ok_or("chain")?.pending_address())?,
        tail
    );
    // Fixture: the same simulated excluded producers and original bank.
    check(Chain::reconcile_for_recovery(
        &mut chain,
        &mut storage,
        |claim| {
            calls.push(claim.address());
            pool.reclaim_for_recovery(permit, claim)
        },
    ))?;
    assert_eq!(calls, [root, tail, tail]);
    assert!(chain.is_none());
    let recovered = storage.as_ref().ok_or("recovered scratch")?;
    assert_eq!(recovered.as_ptr(), scratch);
    assert!(recovered.iter().all(Option::is_none));
    assert_eq!(pool.states(), &[State::Device, State::Device, original[2]]);
    // An unrelated live claim remains excluded from the rebuilt list.
    // Fixture: simulated old packet references are all joined.
    let _receipt = check(pool.reclaim_for_recovery(permit, &other))?;
    // Fixture: deliberately repeat the original receipt to verify stale
    // rejection without any device publication.
    assert_eq!(
        pool.reclaim_for_recovery(permit, &other),
        Err(rx_link::Error::StaleClaim)
    );
    assert_eq!(pool.states(), &[State::Device; 3]);
    Ok(())
}

fn reset_reclaims_pending_return(
    permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
) -> Result<(), String> {
    use wireless_ath12k::rx_exception::Returns;
    let producer = boot(1)?;
    let partner = boot(2)?;
    let stride = NonZeroU32::new(64).ok_or("stride")?;
    let pages_a = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let pages_b = [check(ConversionPage::new(31, nz64(0x20000)?, stride))?];
    let devices = [
        Device {
            id: 0,
            directory: check(Directory::new(producer, pages_a.as_slice()))?,
        },
        Device {
            id: 1,
            directory: check(Directory::new(partner, pages_b.as_slice()))?,
        },
    ];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 1, pdev: 0 });
    let group = check(routing_fixture::group(devices, links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(2)?))?;
    let address = check(bank.address(0, 2))?;
    let unrelated = check(bank.address(1, 2))?;
    let mut local_states = [State::Vacant; 2];
    let mut local = check(Pool::new(producer, bank, 1, &mut local_states[..]))?;
    let mut states = [State::Vacant; 2];
    let mut pool = check(Pool::new(partner, bank, 2, &mut states[..]))?;
    let claim = check(pool.claim(arrival(&group, producer, address, 5)?))?;
    let other = check(pool.claim(arrival(&group, producer, unrelated, 5)?))?;
    let original = pool.states()[0];
    let other_state = pool.states()[1];
    // The local bank has the same numeric geometry but a different boot.
    assert_eq!(
        local.reclaim_for_recovery(permit, &claim),
        Err(rx_link::Error::WrongOrigin)
    );
    let mut queue = check(Returns::new([None, None]))?;
    check(queue.fragment(&mut Some(claim.return_request(Action::ReleaseList))))?;
    // An interrupted callback leaves the actual return pending.
    assert_eq!(
        queue.reconcile_for_recovery(|_| Err("blocked")),
        Err(rx_link::RecoveryError::Claim("blocked"))
    );
    assert!(queue.pending());
    assert_eq!(pool.states(), &[original, other_state]);
    // A genuine receipt for another claim does not consume this one.
    assert_eq!(
        queue.reconcile_for_recovery(|_| pool.reclaim_for_recovery(permit, &other)),
        Err(rx_link::RecoveryError::Identity)
    );
    assert!(queue.pending());
    assert_eq!(pool.states(), &[original, State::Device]);
    // The producer's permit may reconcile the partner's original bank.
    check(queue.reconcile_for_recovery(|claim| pool.reclaim_for_recovery(permit, claim)))?;
    assert!(!queue.pending());
    assert_eq!(pool.states(), &[State::Device; 2]);
    assert_eq!(local.states(), &[State::Device; 2]);
    let fresh = check(pool.claim(arrival(&group, producer, address, 5)?))?;
    assert_ne!(pool.states()[0], original);
    check(queue.fragment(&mut Some(fresh.return_request(Action::Idle))))?;
    assert!(queue.pending());
    Ok(())
}
