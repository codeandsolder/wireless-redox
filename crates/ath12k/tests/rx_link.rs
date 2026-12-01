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
