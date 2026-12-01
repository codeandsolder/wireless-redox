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
    group: &Group<'_>,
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
    let dir_a = check(Directory::new(a, &pages_a))?;
    let dir_b = check(Directory::new(b, &pages_b))?;
    let devices = [
        Device {
            id: 0,
            directory: &dir_a,
        },
        Device {
            id: 1,
            directory: &dir_b,
        },
    ];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 1, pdev: 0 });
    let group = check(Group::new(&devices, links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(4)?))?;
    let mut states = [State::Vacant; 4];
    let mut pool = check(Pool::new(b, bank, 2, &mut states))?;
    let mut other_states = [State::Vacant; 4];
    let mut other = check(Pool::new(a, bank, 1, &mut other_states))?;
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

fn link_descriptor(
    next: Option<BufferAddress>,
    packets: &[BufferAddress],
) -> Result<Descriptor, String> {
    let mut bytes = [0; rx_link::BYTES];
    if let Some(address) = next {
        bytes[4..12].copy_from_slice(&check(address.encode())?);
    }
    for (entry, packet) in bytes[32..].as_chunks_mut::<16>().0.iter_mut().zip(packets) {
        entry[..8].copy_from_slice(&check(packet.encode())?);
        entry[8..12].copy_from_slice(&3u32.to_le_bytes());
        entry[12..16].copy_from_slice(&(5u32 << 27).to_le_bytes());
    }
    check(Descriptor::parse(&bytes))
}

#[test]
fn chain_claims_each_packet_independently_and_rejects_bad_tail_transactionally()
-> Result<(), String> {
    use wireless_ath12k::{
        release_layout::WAVE7,
        rx_link::{Chain, ChainError, Disposition, StepError},
        rx_owner::{Buffer, OwnerSlot, Pool as PacketPool},
        rx_route::Event as RxEvent,
        rx_wire::Window,
    };
    let producer = boot(1)?;
    let stride = NonZeroU32::new(64).ok_or_else(|| "zero".to_owned())?;
    let pages = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let directory = check(Directory::new(producer, &pages))?;
    let devices = [Device {
        id: 0,
        directory: &directory,
    }];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(Group::new(&devices, links))?;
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
        &mut packet_slots,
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
        let mut state_a = [State::Vacant; 2];
        let mut state_b = [State::Vacant; 2];
        let mut pool_a = check(Pool::new(producer, bank_a, 1, &mut state_a))?;
        let mut pool_b = check(Pool::new(producer, bank_b, 1, &mut state_b))?;
        let mut held = [None, None];
        let mut chain = check(Chain::new(&mut held, arrival(&group, producer, root, 5)?))?;
        assert_eq!(chain.pending_address(), Ok(root));
        assert!(matches!(
            chain.advance(&mut pool_a, |_| Err::<Descriptor, _>("read fault")),
            Err(StepError::Read("read fault"))
        ));
        assert_eq!(chain.pending_address(), Ok(root));
        assert!(!check(chain.advance(&mut pool_a, |claim| {
            assert_eq!(claim.address(), root);
            link_descriptor(Some(tail), &[first])
        }))?);
        assert!(matches!(
            chain.advance(&mut pool_a, |_| link_descriptor(None, &[])),
            Err(StepError::Chain(ChainError::Link(
                rx_link::Error::InvalidBank
            )))
        ));
        assert_eq!(chain.pending_address(), Ok(tail));
        assert!(check(chain.advance(&mut pool_b, |claim| {
            assert_eq!(claim.address(), tail);
            link_descriptor(None, &[bad])
        }))?);
        assert_eq!(chain.packet_count(), Ok(2));
        assert_eq!(chain.disposition(), Ok(Disposition::Drop));
        let mut cookies = [0; 2];
        let mut owners = [None, None];
        assert!(matches!(chain.take_idle(0), Err(ChainError::NotReady)));
        assert_eq!(
            chain.claim_packets(&group, &mut packet_pool, &mut cookies[..1], &mut owners),
            Err(ChainError::PacketStorage)
        );
        if let Some(error) = expected {
            assert_eq!(
                chain.claim_packets(&group, &mut packet_pool, &mut cookies, &mut owners),
                Err(error)
            );
            assert!(owners.iter().all(Option::is_none));
            assert_eq!(packet_pool.free(), 510);
            assert!(matches!(chain.take_idle(0), Err(ChainError::NotReady)));
            // Fixture's synthetic device is stopped before discarding claims.
        } else {
            assert_eq!(
                chain.claim_packets(&group, &mut packet_pool, &mut cookies, &mut owners),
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
            assert_eq!(check(chain.take_idle(0))?.address(), root);
            assert_eq!(check(chain.take_idle(1))?.address(), tail);
            assert!(matches!(chain.take_idle(0), Err(ChainError::NotReady)));
        }
    }
    Ok(())
}

#[test]
fn chain_cycle_and_capacity_never_release_acquired_links() -> Result<(), String> {
    use wireless_ath12k::rx_link::{Chain, ChainError, StepError};
    let producer = boot(1)?;
    let stride = NonZeroU32::new(64).ok_or_else(|| "zero".to_owned())?;
    let pages = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let directory = check(Directory::new(producer, &pages))?;
    let devices = [Device {
        id: 0,
        directory: &directory,
    }];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(Group::new(&devices, links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(2)?))?;
    let root = check(bank.address(0, 1))?;
    for capacity in [1, 2] {
        let mut states = [State::Vacant; 2];
        let mut pool = check(Pool::new(producer, bank, 1, &mut states))?;
        let mut held = [None, None];
        let mut chain = check(Chain::new(
            &mut held[..capacity],
            arrival(&group, producer, root, 5)?,
        ))?;
        assert!(!check(
            chain.advance(&mut pool, |_| link_descriptor(Some(root), &[]))
        )?);
        let result = chain.advance(&mut pool, |_| link_descriptor(None, &[]));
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
fn reinjection_transaction_preserves_link_and_streaming_owner_until_doorbell() -> Result<(), String>
{
    use wireless_ath12k::{
        release_layout::WAVE7,
        reo::{Allocation, AllocationId, Peer, Queue, Tid},
        rx_compact,
        rx_link::{Chain, Disposition},
        rx_msdu::{Assembler, Progress},
        rx_owner::{Buffer, Mapping, OwnerSlot, Pool as PacketPool, Stop},
        rx_poll::Budget,
        rx_reinject::{self, QueueMode, Request, Wire},
        rx_wire::Window,
    };
    let producer = boot(1)?;
    let stride = NonZeroU32::new(64).ok_or_else(|| "zero".to_owned())?;
    let pages = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let directory = check(Directory::new(producer, &pages))?;
    let devices = [Device {
        id: 0,
        directory: &directory,
    }];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(Group::new(&devices, links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(2)?))?;
    let root = check(bank.address(0, 1))?;
    let mut states = [State::Vacant; 2];
    let mut link_pool = check(Pool::new(producer, bank, 1, &mut states))?;
    let mut packet_slots = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut packet_pool = check(PacketPool::new(
        producer,
        30,
        NonZeroU16::MIN,
        WAVE7.rx(),
        &mut packet_slots,
    ))?;
    let mut refill = Source::new(check(Geometry::new(2, 8))?, Io::default());
    let mut initial = [Some(Buffer::new(
        check(Window::new(0x0080_0000))?,
        vec![0; 2048],
    ))];
    let mut initial_address = None;
    assert_eq!(
        check(
            packet_pool.refill(&mut refill, &mut initial, |_, _, bytes| {
                let word = u64::from_le_bytes(*bytes);
                initial_address = Some(BufferAddress {
                    address: word & 0xff_ffff_ffff,
                    cookie: check(Cookie::from_raw(
                        u32::try_from(word >> 44).map_err(|error| format!("{error:?}"))?,
                    ))?,
                    manager: WAVE7.rx().refill(),
                });
                Ok::<(), String>(())
            })
        )?
        .posted,
        1
    );
    let initial_address = initial_address.ok_or_else(|| "initial address".to_owned())?;
    let mut held = [None];
    let mut chain = check(Chain::new(&mut held, arrival(&group, producer, root, 5)?))?;
    assert!(check(chain.advance(&mut link_pool, |_| {
        let mut bytes = [0; rx_link::BYTES];
        bytes[32..40].copy_from_slice(&check(initial_address.encode())?);
        bytes[40..44].copy_from_slice(&3u32.to_le_bytes());
        bytes[44..48].copy_from_slice(&((5u32 << 27) | 3).to_le_bytes());
        check(Descriptor::parse(&bytes))
    }))?);
    assert_eq!(chain.disposition(), Ok(Disposition::Fragment));
    let mut cookies = [0];
    let mut reaped = [None];
    assert_eq!(
        chain.claim_packets(&group, &mut packet_pool, &mut cookies, &mut reaped),
        Ok(1)
    );
    let fragment = check(chain.take_fragment())?;
    let mut budget = Budget::new(4, 4);
    let original = reaped[0]
        .take()
        .ok_or_else(|| "missing initial owner".to_owned())?;
    check(budget.record(&original))?;
    assert_eq!(budget.refill()[0], 1);
    let original = check(original.sync(|_, mapping| {
        assert!(matches!(mapping, Mapping::Refill(_)));
        Ok::<(), ()>(())
    }))?;
    let mut bytes = original.into_owner();
    bytes.resize(4608, 0);
    bytes[47] = 128;
    bytes[10..12].copy_from_slice(&(2u16 << 10).to_le_bytes()); // reinjection ignores RXDMA padding
    bytes[16..20].copy_from_slice(&0xface_0010u32.to_le_bytes());
    check(rx_compact::set_reassembled_length(&mut bytes, 4096))?;
    assert_eq!(&bytes[16..20], &0xface_1000u32.to_le_bytes());
    let window = check(rx_reinject::Window::new(0x0090_0007, 4608, 4096))?;
    let tid = Tid::new(7).ok_or_else(|| "invalid TID".to_owned())?;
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
    let mut request = Some(Request::new(
        fragment,
        bytes,
        window,
        allocation,
        4095,
        QueueMode::Lookup,
    ));
    let io = Io::default();
    let mut ring = Source::new(check(Geometry::new(2, 32))?, io.clone());
    assert_eq!(
        packet_pool.reinject(
            &mut link_pool,
            &replaced,
            &mut ring,
            &mut request,
            |_, _, _| Ok::<(), ()>(())
        ),
        Err(wireless_ath12k::rx_owner::Error::Reinjection(
            rx_reinject::Error::WrongQueue
        ))
    );
    assert!(request.is_some());
    assert!(check(ring.stage(|_, _| Ok::<(), ()>(())))?);
    assert_eq!(ring.publish(), 1);
    let report = check(packet_pool.reinject(
        &mut link_pool,
        &queue,
        &mut ring,
        &mut request,
        |_, _, _| Err::<(), _>("must not write"),
    ))?;
    assert_eq!(report.posted, 0);
    assert_eq!(report.stop, Some(Stop::RingFull));
    assert_eq!(packet_pool.free(), 512);
    io.remote.set(8);
    let report = check(packet_pool.reinject(
        &mut link_pool,
        &queue,
        &mut ring,
        &mut request,
        |_, _, _| Err::<(), _>("write failed"),
    ))?;
    assert_eq!(report.stop, Some(Stop::Write("write failed")));
    assert_eq!(packet_pool.free(), 512);
    assert!(request.is_some());
    assert_eq!(
        link_pool
            .claim(arrival(&group, producer, root, 5)?)
            .err()
            .map(|error| error.reason),
        Some(rx_link::Error::AlreadyClaimed)
    );
    let mut captured: Option<Wire> = None;
    let report = check(packet_pool.reinject(
        &mut link_pool,
        &queue,
        &mut ring,
        &mut request,
        |_, slot, wire| {
            assert_eq!(slot.index(), 1);
            captured = Some(wire.clone());
            Ok::<(), ()>(())
        },
    ))?;
    assert_eq!(report.posted, 1);
    assert!(request.is_none());
    assert_eq!(packet_pool.free(), 511);
    let wire = captured.ok_or_else(|| "missing reinjection wire".to_owned())?;
    assert_eq!(wire.link, root);
    assert_eq!(&wire.entrance[..8], &check(root.encode())?);
    assert_eq!(&wire.entrance[8..12], &0x7800_3001u32.to_le_bytes());
    assert_eq!(&wire.entrance[20..24], &(3u32 << 22).to_le_bytes());
    assert_eq!(&wire.entrance[24..28], &(4095u32 << 19).to_le_bytes());
    assert_eq!(&wire.entrance[28..32], &(5u32 << 16).to_le_bytes());
    assert_eq!(
        &wire.entries[8..12],
        &(3u32 | (4096 << 3) | (1 << 18) | (1 << 19)).to_le_bytes()
    );
    assert_eq!(&wire.entries[12..16], &((5u32 << 27) | 3).to_le_bytes());
    assert!(wire.entries[16..].iter().all(|byte| *byte == 0));
    // Return the reinjected packet through normal REO, not a refill page.
    let mut completion = [0; 32];
    completion[..8].copy_from_slice(&wire.entries[..8]);
    completion[16..20].copy_from_slice(&3u32.to_le_bytes());
    completion[28..32].copy_from_slice(&(2u32 | (5 << 13)).to_le_bytes());
    let resolved = check(group.reo(producer, check(ReoDestination::parse(&completion))?))?;
    let reaped = check(packet_pool.claim(resolved))?;
    assert_eq!(reaped.mapping(), Mapping::Reinjected(window));
    check(budget.record(&reaped))?;
    assert_eq!(budget.refill()[0], 1);
    assert_eq!(budget.completed(), 2);
    let cpu = check(reaped.sync(|owner, mapping| {
        assert_eq!(mapping, Mapping::Reinjected(window));
        assert_eq!(mapping.mapped_bytes(), 4608);
        assert_eq!(owner.len(), 4608);
        Ok::<(), ()>(())
    }))?;
    let mut scratch = [None];
    let mut assembler = check(Assembler::new(&mut scratch))?;
    assert_eq!(check(assembler.push(cpu))?, Progress::Ready);
    let (mut packet, metadata) = check(assembler.finish_compact(&group, Vec::as_slice))?;
    assert_eq!(metadata.msdu.end(false).length, 4096);
    let part = packet
        .next()
        .ok_or_else(|| "missing reassembled packet".to_owned())?;
    assert_eq!((part.offset, part.length), (128, 4096));
    assert!(packet.next().is_none());
    assert_eq!(packet_pool.free(), 512);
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

fn raw_fragment(number: u8, more: bool, payload: &[u8]) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; 2048];
    let frame_len = u16::try_from(26 + payload.len() + 4).map_err(|error| format!("{error:?}"))?;
    let fc = 0x0088u16 | (u16::from(more) << 10);
    let sequence = 0x1230 | u16::from(number);
    let transmitter = [2, 6, 7, 8, 9, 10];
    bytes[10..12].copy_from_slice(&((7u16 << 3) | (3 << 12)).to_le_bytes());
    bytes[16..20].copy_from_slice(&u32::from(frame_len).to_le_bytes());
    bytes[47] = 128;
    bytes[82..84].copy_from_slice(&123u16.to_le_bytes());
    bytes[84..88].copy_from_slice(&((0x123u32 << 20) | (1 << 6) | (1 << 3) | 1).to_le_bytes());
    bytes[96..98].copy_from_slice(&fc.to_le_bytes());
    bytes[106..112].copy_from_slice(&transmitter);
    bytes[118..120].copy_from_slice(&sequence.to_le_bytes());
    let raw = &mut bytes[128..];
    raw[..2].copy_from_slice(&fc.to_le_bytes());
    raw[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    raw[10..16].copy_from_slice(&transmitter);
    raw[16..22].copy_from_slice(&[2, 11, 12, 13, 14, 15]);
    raw[22..24].copy_from_slice(&sequence.to_le_bytes());
    raw[24] = 7;
    raw[26..26 + payload.len()].copy_from_slice(payload);
    Ok(bytes)
}

#[test]
fn raw_exception_owners_reconstruct_and_map_without_cookie_aliasing() -> Result<(), String> {
    use wireless_ath12k::{
        release_layout::WAVE7,
        reo::{Allocation, AllocationId, Peer, Tid},
        rx_fragment::{Collector, Error, Input, Packet, Session},
        rx_owner::{Buffer, OwnerSlot, Pool as PacketPool},
        rx_reinject::QueueMode,
        rx_wire::Window,
    };
    use wireless_mac80211::rx_fragments::{
        Domain, FRAGMENTS, Progress, Stored,
        raw::{Cipher, Context},
    };
    let producer = boot(1)?;
    let stride = NonZeroU32::new(64).ok_or("zero stride")?;
    let pages = [check(ConversionPage::new(30, nz64(0x10000)?, stride))?];
    let directory = check(Directory::new(producer, &pages))?;
    let devices = [Device {
        id: 0,
        directory: &directory,
    }];
    let mut links = [None; LINKS];
    links[5] = Some(Link { device: 0, pdev: 0 });
    let group = check(Group::new(&devices, links))?;
    let bank = check(Bank::new(2, 0x0020_0000, nz16(2)?))?;
    let roots = [check(bank.address(0, 1))?, check(bank.address(1, 1))?];
    let mut states = [State::Vacant; 2];
    let mut link_pool = check(Pool::new(producer, bank, 1, &mut states))?;
    let mut packet_slots = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut packet_pool = check(PacketPool::new(
        producer,
        30,
        NonZeroU16::MIN,
        WAVE7.rx(),
        &mut packet_slots,
    ))?;
    let mut ring = Source::new(check(Geometry::new(4, 8))?, Io::default());
    let mut buffers = [
        Some(Buffer::new(
            check(Window::new(0x0080_0000))?,
            raw_fragment(0, true, b"first")?,
        )),
        Some(Buffer::new(
            check(Window::new(0x0080_1000))?,
            raw_fragment(1, false, b"last")?,
        )),
    ];
    let mut addresses = Vec::new();
    assert_eq!(
        check(packet_pool.refill(&mut ring, &mut buffers, |_, _, bytes| {
            let word = u64::from_le_bytes(*bytes);
            addresses.push(BufferAddress {
                address: word & 0xff_ffff_ffff,
                cookie: check(Cookie::from_raw(
                    u32::try_from(word >> 44).map_err(|error| format!("{error:?}"))?,
                ))?,
                manager: WAVE7.rx().refill(),
            });
            Ok::<(), String>(())
        }))?
        .posted,
        2
    );
    let mut inputs = Vec::new();
    for (root, address) in roots.into_iter().zip(addresses) {
        let mut held = [None];
        let mut chain = check(rx_link::Chain::new(
            &mut held,
            arrival(&group, producer, root, 5)?,
        ))?;
        assert!(check(chain.advance(&mut link_pool, |_| link_descriptor(
            None,
            &[address]
        )))?);
        let mut cookies = [0];
        let mut reaped = [None];
        assert_eq!(
            chain.claim_packets(&group, &mut packet_pool, &mut cookies, &mut reaped),
            Ok(1)
        );
        let link = check(chain.take_fragment())?;
        let buffer = check(
            reaped[0]
                .take()
                .ok_or("missing packet")?
                .sync(|_, _| Ok::<(), ()>(())),
        )?;
        assert_eq!(link.packet_identity(), buffer.identity());
        inputs.push(Input { link, buffer });
    }
    let second = inputs.pop().ok_or("second input")?;
    let first = inputs.pop().ok_or("first input")?;
    let session = Session {
        context: Context {
            domain: Domain {
                peer: NonZeroU64::MIN,
                link: 5,
            },
            cipher: Cipher::Open,
            key: None,
        },
        peer_id: 123,
        transmitter: [2, 6, 7, 8, 9, 10],
        allocation: check(Allocation::new(
            AllocationId {
                boot: producer,
                serial: NonZeroU64::MIN,
            },
            0x0100_0000,
            128,
            Peer::Link(123),
            Tid::new(7).ok_or("tid")?,
        ))?,
    };
    let mut slots: [Option<Stored<Packet<Vec<u8>>>>; FRAGMENTS] = std::array::from_fn(|_| None);
    let mut collector = check(Collector::new(&mut slots, 4096, nz64(10)?))?;
    // Deliberately swap the coherent link with the other allocation.
    let mut swapped = Some(Input {
        link: first.link,
        buffer: second.buffer,
    });
    assert_eq!(
        collector
            .admit(0, session, &mut swapped, Vec::as_slice)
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
    let result = check(collector.admit(1, session, &mut second, Vec::as_slice))?;
    assert!(second.is_none());
    assert_eq!(result.progress, Progress::Pending);
    assert_eq!(
        result.idle.ok_or("missing idle return")?.address(),
        roots[1]
    );
    let wrong = Session {
        peer_id: 124,
        ..session
    };
    assert_eq!(
        collector.admit(2, wrong, &mut first, Vec::as_slice).err(),
        Some(Error::WrongSession)
    );
    let result = check(collector.admit(2, session, &mut first, Vec::as_slice))?;
    assert!(first.is_none());
    assert_eq!(result.progress, Progress::Complete);
    assert!(result.idle.is_none());
    let mut owners: [Option<Stored<Packet<Vec<u8>>>>; 2] = [None, None];
    let mut output = vec![0x55; 512];
    assert!(
        collector
            .finish(
                session,
                None,
                Vec::as_slice,
                &mut output[..128],
                &mut owners
            )
            .is_err()
    );
    assert!(output.iter().all(|byte| *byte == 0x55));
    let prepared = check(collector.finish(session, None, Vec::as_slice, &mut output, &mut owners))?;
    assert_eq!(prepared.frame_bytes(), 39);
    assert_eq!(&output[154..163], b"firstlast");
    assert_eq!(output[129] & 4, 0);
    assert_eq!(
        check(wireless_ath12k::rx_compact::Metadata::decode(
            &output, &output
        ))?
        .msdu
        .end(false)
        .length,
        39
    );
    assert!(owners.iter().all(Option::is_some));
    assert_eq!(collector.deadline(), None);
    let mut prepared = Some(prepared);
    let mut output = Some(output);
    assert_eq!(
        wireless_ath12k::rx_fragment::Prepared::mapped(
            &mut prepared,
            &mut output,
            0,
            512,
            QueueMode::Lookup
        )
        .err(),
        Some(wireless_ath12k::rx_reinject::Error::InvalidExtent)
    );
    assert!(prepared.is_some() && output.is_some());
    let request = check(wireless_ath12k::rx_fragment::Prepared::mapped(
        &mut prepared,
        &mut output,
        0x0090_0000,
        512,
        QueueMode::Lookup,
    ))?;
    assert!(prepared.is_none() && output.is_none());
    let (idle, window, owner) = check(request.cancel())?;
    assert_eq!(idle.address(), roots[0]);
    assert_eq!(window.frame_bytes(), 39);
    assert_eq!(&owner[154..163], b"firstlast");
    Ok(())
}
