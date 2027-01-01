// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Debug;
use std::rc::Rc;
use wireless_ath12k::{
    cookie::{ConversionPage, Cookie, Directory},
    release_layout::WAVE7,
    rx_msdu::{Assembler, End, Error, Layout, Progress},
    rx_owner::{Buffer, CpuBuffer, OwnerSlot, Pool, Reaped},
    rx_poll::{self, Budget},
    rx_route::{Device, Group, LINKS, Link},
    rx_wire::{RX_DMA_BYTES, ReoDestination, WbmRelease, Window},
    srng::{Geometry, RemoteIo, Source, SourceIo},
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

#[derive(Debug)]
struct Page {
    id: usize,
    descriptor: [u8; RX_DMA_BYTES as usize],
    drops: Rc<RefCell<Vec<usize>>>,
}
impl Drop for Page {
    fn drop(&mut self) {
        self.drops.borrow_mut().push(self.id);
    }
}
#[derive(Debug)]
struct Io;
impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        0
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Io {
    fn publish_head(&mut self, _words: u32) {}
}
#[derive(Clone, Copy, Debug)]
enum Spec {
    Reo { device: u8, flags: u32 },
    Wbm { device: u8, flags: u32, code: u8 },
}
impl Spec {
    const fn device(self) -> u8 {
        match self {
            Self::Reo { device, .. } | Self::Wbm { device, .. } => device,
        }
    }
}
const fn normal(device: u8, flags: u32) -> Spec {
    Spec::Reo { device, flags }
}
const fn error(device: u8, flags: u32, code: u8) -> Spec {
    Spec::Wbm {
        device,
        flags,
        code,
    }
}

fn create_one(
    group: &Group<wireless_ath12k::cookie::Directory<&[ConversionPage]>>,
    pool: &mut Pool<Page, &mut [OwnerSlot<Page>]>,
    ring: &mut Source<Io>,
    cookie: Cookie,
    spec: Spec,
    page: Page,
) -> Result<Reaped<Page>, String> {
    let device = spec.device();
    let address =
        0x0010_0000 + u64::try_from(page.id).map_err(|error| format!("{error:?}"))? * 4096;
    let window = check(Window::new(address))?;
    let mut entry = [Some(Buffer::new(window, page))];
    let mut descriptor = [0; 32];
    let report = check(pool.refill(ring, &mut entry, |_, _, bytes| {
        descriptor[..8].copy_from_slice(bytes);
        Ok::<(), ()>(())
    }))?;
    assert_eq!(report.posted, 1);
    let link = if device == 0 { 1 } else { 5 };
    let resolved = match spec {
        Spec::Reo { flags, .. } => {
            descriptor[16..20].copy_from_slice(&flags.to_le_bytes());
            descriptor[28..32].copy_from_slice(&(2u32 | (link << 13)).to_le_bytes());
            check(group.reo(boot(1)?, check(ReoDestination::parse(&descriptor))?))?
        }
        Spec::Wbm { flags, code, .. } => {
            descriptor[8..12].copy_from_slice(&(2u32 | (u32::from(code) << 26)).to_le_bytes());
            descriptor[20..24].copy_from_slice(&flags.to_le_bytes());
            check(group.wbm(boot(1)?, check(WbmRelease::parse(&descriptor, WAVE7.rx()))?))?
        }
    };
    assert_eq!(resolved.cookie(), cookie);
    check(pool.claim(resolved))
}

type Queue = VecDeque<Reaped<Page>>;

fn fixture(
    specs: &[Spec],
    test: impl FnOnce(
        &Group<wireless_ath12k::cookie::Directory<&[ConversionPage]>>,
        Queue,
        &RefCell<Vec<usize>>,
    ) -> Result<(), String>,
) -> Result<(), String> {
    let boots = [boot(1)?, boot(2)?];
    let stride = NonZeroU32::new(64).ok_or_else(|| "zero".to_owned())?;
    let pages_a = [check(ConversionPage::new(10, nz64(0x10000)?, stride))?];
    let pages_b = [check(ConversionPage::new(11, nz64(0x20000)?, stride))?];
    let dir_a = check(Directory::new(boots[0], pages_a.as_slice()))?;
    let dir_b = check(Directory::new(boots[1], pages_b.as_slice()))?;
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
    links[1] = Some(Link { device: 0, pdev: 0 });
    links[5] = Some(Link { device: 1, pdev: 1 });
    let group = check(routing_fixture::group(devices, links))?;
    let mut storage_a = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut storage_b = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pools = [
        check(Pool::new(
            boots[0],
            10,
            NonZeroU16::MIN,
            WAVE7.rx(),
            &mut Some(storage_a.as_mut_slice()),
        ))?,
        check(Pool::new(
            boots[1],
            11,
            NonZeroU16::MIN,
            WAVE7.rx(),
            &mut Some(storage_b.as_mut_slice()),
        ))?,
    ];
    let geometry = check(Geometry::new(64, 8))?;
    let mut rings = [Source::new(geometry, Io), Source::new(geometry, Io)];
    let mut indices = [0u16; 2];
    let drops = Rc::new(RefCell::new(Vec::new()));
    let mut queue = Queue::new();
    for (id, spec) in specs.iter().copied().enumerate() {
        let index = usize::from(spec.device());
        let cookie = check(Cookie::new(10 + u16::from(spec.device()), indices[index]))?;
        indices[index] += 1;
        queue.push_back(create_one(
            &group,
            &mut pools[index],
            &mut rings[index],
            cookie,
            spec,
            Page {
                id,
                descriptor: [0; RX_DMA_BYTES as usize],
                drops: drops.clone(),
            },
        )?);
    }
    assert!(pools.iter().all(|pool| pool.free() == 512));
    test(&group, queue, &drops)
}

fn cpu(queue: &mut Queue, budget: &mut Budget) -> Result<CpuBuffer<Page>, String> {
    let reaped = queue
        .pop_front()
        .ok_or_else(|| "missing buffer".to_owned())?;
    check(budget.record(&reaped))?;
    check(reaped.sync(|_, _| Ok::<(), ()>(())))
}
const fn end(length: u16) -> End {
    End {
        length,
        l3_padding: 2,
        done: true,
        hardware_link: None,
    }
}
fn scratch(count: usize) -> Vec<Option<CpuBuffer<Page>>> {
    (0..count).map(|_| None).collect()
}

#[test]
fn reo_adjacency_survives_detach_and_counts_entire_chains() -> Result<(), String> {
    fixture(
        &[normal(0, 1), normal(0, 4), normal(0, 2), normal(0, 3)],
        |group, mut queue, _| {
            let mut budget = Budget::new(4, 8);
            let layout = check(Layout::new(128))?;
            let mut ring = check(Assembler::new_reo(scratch(2), 0))?;
            let mut packet = |length, count| {
                for _ in 0..count {
                    check(ring.push(cpu(&mut queue, &mut budget)?))?;
                }
                check(check(ring.finish(layout, end(length), group))?.detach(scratch(count)))
            };
            let first = packet(40, 1)?;
            let mut middle = packet(2000, 2)?;
            let last = packet(80, 1)?;
            assert!(middle.follows_reo(&first));
            assert!(last.follows_reo(&middle));
            assert!(!last.follows_reo(&first));
            assert!(!first.follows_reo(&middle));
            assert!(middle.next().is_some());
            assert!(!last.follows_reo(&middle));
            assert!(!middle.follows_reo(&first));
            Ok(())
        },
    )
}

#[test]
fn lost_claim_rejected_descriptor_and_origin_change_break_reo_adjacency() -> Result<(), String> {
    fixture(
        &[
            normal(0, 1),
            normal(0, 0),
            normal(0, 1 << 17),
            normal(0, 0),
            normal(1, 2),
        ],
        |group, mut queue, _| {
            let mut budget = Budget::new(6, 8);
            let layout = check(Layout::new(128))?;
            let mut ring = check(Assembler::new_reo(scratch(1), 2))?;
            let mut next = |ring: &mut Assembler<Page, Vec<Option<CpuBuffer<Page>>>>| {
                let ready = check(ring.push(cpu(&mut queue, &mut budget)?))?;
                if let Progress::Dropped(reason) = ready {
                    assert_eq!(reason, Error::RejectedEvent);
                    return Ok::<_, String>(None);
                }
                let part = check(ring.finish(layout, end(90), group))?;
                Ok(Some(check(part.detach(scratch(1)))?))
            };
            let first = next(&mut ring)?.ok_or("missing first")?;
            ring.invalidate(Some(false));
            let second = next(&mut ring)?.ok_or("missing second")?;
            assert!(!second.follows_reo(&first));
            assert!(next(&mut ring)?.is_none());
            let third = next(&mut ring)?.ok_or("missing third")?;
            assert!(!third.follows_reo(&second));
            let other = next(&mut ring)?.ok_or("missing fourth")?;
            assert!(!other.follows_reo(&third));
            Ok(())
        },
    )
}

#[test]
fn reported_ring_id_does_not_substitute_for_physical_destination() -> Result<(), String> {
    fixture(&[normal(0, 3); 6], |group, mut queue, _| {
        let mut budget = Budget::new(6, 8);
        let layout = check(Layout::new(128))?;
        let mut next = |ring: &mut Assembler<Page, Vec<Option<CpuBuffer<Page>>>>| {
            check(ring.push(cpu(&mut queue, &mut budget)?))?;
            check(check(ring.finish(layout, end(90), group))?.detach(scratch(1)))
        };
        let mut left = check(Assembler::new_reo(scratch(1), 0))?;
        let mut right = check(Assembler::new_reo(scratch(1), 1))?;
        let mut unknown = check(Assembler::new(scratch(1)))?;
        let first = next(&mut left)?;
        let other = next(&mut right)?;
        let next_other = next(&mut right)?;
        assert!(next_other.follows_reo(&other));
        assert!(!next_other.follows_reo(&first));
        assert!(next(&mut left)?.follows_reo(&first));
        let a = next(&mut unknown)?;
        assert!(!next(&mut unknown)?.follows_reo(&a));
        Ok(())
    })
}

#[test]
fn three_pages_form_one_zero_copy_packet_and_three_refills() -> Result<(), String> {
    fixture(
        &[normal(1, 5), normal(1, 4), normal(1, 2)],
        |group, mut queue, drops| {
            let mut budget = Budget::new(1, 8);
            let mut storage = scratch(8);
            let mut assembler = check(Assembler::new(&mut storage))?;
            for expected in [Progress::Pending, Progress::Pending, Progress::Ready] {
                assert_eq!(
                    check(assembler.push(cpu(&mut queue, &mut budget)?))?,
                    expected
                );
            }
            assert!(!budget.can_consume());
            assert_eq!(
                (budget.consumed(), budget.completed(), budget.remaining()),
                (3, 1, 0)
            );
            assert_eq!(budget.refill()[1], 3);
            assert!(drops.borrow().is_empty());
            let layout = check(Layout::new(128))?;
            let packet = check(assembler.finish(layout, end(4000), group))?;
            assert_eq!(packet.origin().device, 1);
            assert_eq!(packet.origin().link, Some(5));
            assert_eq!(packet.length(), 4000);
            assert!(packet.first_event().msdu().first());
            assert!(packet.last_event().msdu().last());
            assert_eq!(packet.len(), 3);
            {
                let mut slices = [&[][..]; 3];
                let payload = check(packet.borrow(|page| &page.descriptor, &mut slices))?;
                let mut offset = 0;
                for (id, chunk) in payload.chunks().enumerate() {
                    let backing = check(packet.locate(chunk, |page| &page.descriptor))?;
                    assert_eq!(backing.owner.id, id);
                    assert_eq!(usize::from(backing.length), chunk.len());
                    let clipped = &chunk[1..chunk.len() - 1];
                    let sub = check(packet.locate(clipped, |page| &page.descriptor))?;
                    assert_eq!(sub.offset, backing.offset + 1);
                    assert_eq!(sub.length, backing.length - 2);
                    let metadata = &backing.owner.descriptor[..128];
                    assert!(matches!(
                        packet.locate(metadata, |page| &page.descriptor),
                        Err(Error::InvalidLength)
                    ));
                    offset += chunk.len();
                }
                assert_eq!(offset, 4000);
                assert!(matches!(
                    packet.locate(&[0; 8], |page| &page.descriptor),
                    Err(Error::InvalidLength)
                ));
            }
            let mut packet = check(packet.detach(scratch(3)))?;
            // Ring scratch is immediately reusable while all deferred page
            // owners remain live in the independent packet chain.
            assert!(assembler.ends().is_none());
            assert!(drops.borrow().is_empty());
            let mut fragments = Vec::new();
            for fragment in &mut packet {
                fragments.push((fragment.buffer.owner().id, fragment.offset, fragment.length));
            }
            assert_eq!(fragments, [(0, 130, 1918), (1, 128, 1920), (2, 128, 162)]);
            assert_eq!(*drops.borrow(), [0, 1, 2]);
            drop(packet);
            assert!(assembler.ends().is_none());
            Ok(())
        },
    )
}

#[test]
fn crossed_origin_and_orphan_tail_cannot_become_a_packet() -> Result<(), String> {
    fixture(
        &[normal(0, 4), normal(1, 4), normal(1, 0), normal(0, 3)],
        |group, mut queue, drops| {
            let mut budget = Budget::new(2, 8);
            let mut storage = scratch(4);
            let mut assembler = check(Assembler::new(&mut storage))?;
            for expected in [
                Progress::Pending,
                Progress::Dropped(Error::OriginMismatch),
                Progress::Dropped(Error::Incomplete),
                Progress::Ready,
            ] {
                assert_eq!(
                    check(assembler.push(cpu(&mut queue, &mut budget)?))?,
                    expected
                );
            }
            assert_eq!((budget.completed(), budget.consumed()), (2, 4));
            assert_eq!(&budget.refill()[..2], &[2, 2]);
            assert_eq!(*drops.borrow(), [0, 1, 2]);
            let packet = check(assembler.finish(check(Layout::new(128))?, end(50), group))?;
            assert_eq!(packet.len(), 1);
            drop(packet);
            assert_eq!(*drops.borrow(), [0, 1, 2, 3]);
            Ok(())
        },
    )
}

#[test]
fn incomplete_snapshot_and_invalid_entries_preserve_refill_accounting() -> Result<(), String> {
    fixture(
        &[normal(0, 4), normal(0, 0), normal(1, 0)],
        |group, mut queue, drops| {
            let mut budget = Budget::new(1, 1);
            let mut storage = scratch(2);
            let mut assembler = check(Assembler::new(&mut storage))?;
            assert_eq!(
                check(assembler.push(cpu(&mut queue, &mut budget)?))?,
                Progress::Pending
            );
            assert!(!budget.can_consume());
            assert_eq!(budget.completed(), 0);
            assert_eq!(budget.refill()[0], 1);
            // No complete packet is required to replenish the first origin.
            assert!(assembler.purge_incomplete());
            assert_eq!(*drops.borrow(), [0]);
            let mut next = Budget::new(2, 4);
            assert_eq!(
                check(assembler.push(cpu(&mut queue, &mut next)?))?,
                Progress::Dropped(Error::Incomplete)
            );
            assembler.invalidate(None);
            check(next.record_invalid(None))?;
            assert_eq!(
                check(assembler.push(cpu(&mut queue, &mut next)?))?,
                Progress::Dropped(Error::Incomplete)
            );
            assert_eq!(
                (next.consumed(), next.completed(), next.invalid()),
                (3, 2, 1)
            );
            assert_eq!(&next.refill()[..2], &[1, 1]);
            assert!(
                assembler
                    .finish(check(Layout::new(128))?, end(50), group)
                    .is_err()
            );
            let mut zero = Budget::new(0, 8);
            assert!(!zero.can_consume());
            assert_eq!(
                zero.record_invalid(Some(false)),
                Err(rx_poll::Error::Exhausted)
            );
            assert_eq!(zero.consumed(), 0);
            assert_eq!(*drops.borrow(), [0, 1, 2]);
            Ok(())
        },
    )
}

#[test]
fn wbm_requires_final_link_and_complete_tlv_geometry() -> Result<(), String> {
    fixture(
        &[
            error(1, 4, 11),
            error(1, 0, 11),
            error(1, 4, 11),
            error(1, 0, 11),
            normal(0, 0),
            normal(0, 0),
            error(1, 0, 31),
        ],
        |group, mut queue, drops| {
            let mut budget = Budget::new(5, 12);
            let mut storage = scratch(4);
            let mut assembler = check(Assembler::new(&mut storage))?;
            let layout = check(Layout::new(128))?;
            for _ in 0..2 {
                check(assembler.push(cpu(&mut queue, &mut budget)?))?;
            }
            assert!(matches!(
                assembler.finish(layout, end(2000), group),
                Err(Error::InvalidLink)
            ));
            for _ in 0..2 {
                check(assembler.push(cpu(&mut queue, &mut budget)?))?;
            }
            let packet = check(assembler.finish(
                layout,
                End {
                    hardware_link: Some(5),
                    ..end(2000)
                },
                group,
            ))?;
            assert_eq!(packet.origin().pdev, Some(1));
            assert_eq!(packet.len(), 2);
            drop(packet);
            check(assembler.push(cpu(&mut queue, &mut budget)?))?;
            assert!(matches!(
                assembler.finish(layout, end(1919), group),
                Err(Error::InvalidLength)
            ));
            check(assembler.push(cpu(&mut queue, &mut budget)?))?;
            assert!(matches!(
                assembler.finish(
                    layout,
                    End {
                        done: false,
                        ..end(100)
                    },
                    group
                ),
                Err(Error::MissingEnd)
            ));
            assert_eq!(
                check(assembler.push(cpu(&mut queue, &mut budget)?))?,
                Progress::Dropped(Error::RejectedEvent)
            );
            assert_eq!(budget.completed(), 5);
            assert_eq!(drops.borrow().len(), 7);
            Ok(())
        },
    )
}

#[test]
fn bounded_storage_discards_tail_and_ready_state_returns_unconsumed_owner() -> Result<(), String> {
    fixture(
        &[
            normal(0, 4),
            normal(0, 4),
            normal(0, 0),
            normal(0, 0),
            normal(0, 0),
        ],
        |group, mut queue, drops| {
            let mut budget = Budget::new(3, 8);
            let mut storage = scratch(1);
            let mut assembler = check(Assembler::new(&mut storage))?;
            for expected in [
                Progress::Pending,
                Progress::Dropped(Error::StorageFull),
                Progress::Dropped(Error::Incomplete),
                Progress::Ready,
            ] {
                assert_eq!(
                    check(assembler.push(cpu(&mut queue, &mut budget)?))?,
                    expected
                );
            }
            let rejected = assembler
                .push(cpu(&mut queue, &mut budget)?)
                .err()
                .ok_or_else(|| "ready packet overwritten".to_owned())?;
            assert_eq!(rejected.owner.owner().id, 4);
            drop(check(assembler.finish(
                check(Layout::new(128))?,
                end(50),
                group,
            ))?);
            assert_eq!(check(assembler.push(rejected.owner))?, Progress::Ready);
            drop(check(assembler.finish(
                check(Layout::new(128))?,
                end(50),
                group,
            ))?);
            assert_eq!(*drops.borrow(), [0, 1, 2, 3, 4]);
            Ok(())
        },
    )
}

#[test]
fn actual_compact_prefixes_drive_scattered_wbm_packet() -> Result<(), String> {
    fixture(
        &[error(1, 4, 11), error(1, 0, 11)],
        |group, mut queue, drops| {
            let mut budget = Budget::new(1, 2);
            let mut storage = scratch(2);
            let mut assembler = check(Assembler::new(&mut storage))?;
            let mut first = cpu(&mut queue, &mut budget)?;
            // First buffer contains a deliberately invalid/incomplete MSDU end.
            first.owner_mut().descriptor[16..20].copy_from_slice(&7u32.to_le_bytes());
            first.owner_mut().descriptor[82..84].copy_from_slice(&321u16.to_le_bytes());
            assert_eq!(check(assembler.push(first))?, Progress::Pending);
            let mut last = cpu(&mut queue, &mut budget)?;
            let bytes = &mut last.owner_mut().descriptor;
            bytes[..4].copy_from_slice(&(5u32 << 22).to_le_bytes());
            bytes[10..12].copy_from_slice(&(2u16 << 10).to_le_bytes());
            bytes[16..20].copy_from_slice(&2000u32.to_le_bytes());
            bytes[20..24].copy_from_slice(&(2u32 << 8).to_le_bytes());
            bytes[44..48].copy_from_slice(&(1u32 << 31).to_le_bytes());
            // Final MPDU start is not the first buffer's peer.
            bytes[82..84].copy_from_slice(&999u16.to_le_bytes());
            assert_eq!(check(assembler.push(last))?, Progress::Ready);
            let (packet, metadata) =
                check(assembler.finish_compact(group, |page| &page.descriptor))?;
            assert_eq!(packet.origin().link, Some(5));
            assert_eq!(metadata.mpdu.peer_id, 321);
            assert_eq!(metadata.msdu.decap(), 2);
            assert_eq!(
                packet
                    .map(|part| (part.offset, part.length))
                    .collect::<Vec<_>>(),
                [(130, 1918), (128, 82)]
            );
            assert_eq!(*drops.borrow(), [0, 1]);
            Ok(())
        },
    )
}

#[test]
fn different_wbm_error_codes_cannot_form_one_chain() -> Result<(), String> {
    fixture(
        &[
            error(1, 4, 0),
            error(1, 4, 11),
            error(1, 0, 0),
            normal(1, 3),
        ],
        |group, mut queue, drops| {
            let mut budget = Budget::new(2, 8);
            let mut storage = scratch(4);
            let mut assembler = check(Assembler::new(&mut storage))?;
            for expected in [
                Progress::Pending,
                Progress::Dropped(Error::MixedException),
                Progress::Dropped(Error::Incomplete),
                Progress::Ready,
            ] {
                assert_eq!(
                    check(assembler.push(cpu(&mut queue, &mut budget)?))?,
                    expected
                );
            }
            assert_eq!(*drops.borrow(), [0, 1, 2]);
            drop(check(assembler.finish(
                check(Layout::new(128))?,
                end(50),
                group,
            ))?);
            assert_eq!(*drops.borrow(), [0, 1, 2, 3]);
            Ok(())
        },
    )
}

struct ProcessIo {
    queue: Queue,
    delivered: Vec<(u8, u16, usize)>,
    rejected: usize,
    fail_sync: Option<usize>,
}

impl rx_poll::Io for ProcessIo {
    type Packet = Page;
    type Error = ();

    fn claim(&mut self, resolved: wireless_ath12k::rx_route::Resolved) -> Result<Reaped<Page>, ()> {
        let next = self.queue.front().ok_or(())?;
        if next.identity().cookie != resolved.cookie()
            || next.origin() != resolved.origin()
            || next.event() != resolved.event()
        {
            return Err(());
        }
        self.queue.pop_front().ok_or(())
    }

    fn synchronize(
        &mut self,
        packet: &mut Page,
        _: wireless_ath12k::rx_owner::Mapping,
    ) -> Result<(), ()> {
        if self.fail_sync == Some(packet.id) {
            return Err(());
        }
        packet.descriptor[16..20].copy_from_slice(&2000u32.to_le_bytes());
        packet.descriptor[44..48].copy_from_slice(&(1u32 << 31).to_le_bytes());
        Ok(())
    }

    fn bytes(packet: &Page) -> &[u8] {
        &packet.descriptor
    }

    fn deliver(
        &mut self,
        packet: wireless_ath12k::rx_msdu::Packet<'_, Page>,
        _: wireless_ath12k::rx_compact::Metadata,
    ) {
        self.delivered
            .push((packet.origin().device, packet.length(), packet.len()));
    }

    fn rejected(&mut self, _: rx_poll::Failure<()>) {
        self.rejected += 1;
    }
}

fn records(
    group: &Group<wireless_ath12k::cookie::Directory<&[ConversionPage]>>,
    queue: &Queue,
) -> Result<Vec<Option<wireless_ath12k::dp_poll::RxRecord>>, String> {
    queue
        .iter()
        .map(|buffer| {
            let wireless_ath12k::rx_route::Event::Reo(entry) = buffer.event() else {
                return Err("expected REO".to_owned());
            };
            Ok(Some(wireless_ath12k::dp_poll::RxRecord::Packet(check(
                group.reo(boot(1)?, entry),
            )?)))
        })
        .collect()
}

#[test]
fn copied_rx_prefix_survives_poll_boundary_and_preserves_origin_debt() -> Result<(), String> {
    fixture(&[normal(1, 5), normal(1, 2)], |group, queue, drops| {
        let mut records = records(group, &queue)?;
        let mut io = ProcessIo {
            queue,
            delivered: Vec::new(),
            rejected: 0,
            fail_sync: None,
        };
        let mut assembler = check(Assembler::new(scratch(2)))?;
        let mut debt = rx_poll::Debt::default();
        for index in 0..2 {
            let mut budget = Budget::new(1, 1);
            let result = check(rx_poll::process(
                &mut budget,
                group,
                &mut assembler,
                &mut records[index..=index],
                &mut io,
            ))?;
            assert_eq!(result.claimed, 1);
            assert_eq!(
                result.assembled,
                u32::try_from(index).map_err(|error| error.to_string())?
            );
            check(debt.absorb(&mut budget))?;
            check(debt.absorb(&mut budget))?;
            assert_eq!(
                debt.outstanding()[1],
                u32::try_from(index).map_err(|error| error.to_string())? + 1
            );
        }
        assert_eq!(io.delivered, [(1, 2000, 2)]);
        assert_eq!(*drops.borrow(), [0, 1]);
        assert_eq!(io.rejected, 0);
        check(debt.posted(1, 1))?;
        assert_eq!(debt.outstanding()[1], 1);
        assert!(debt.posted(1, 2).is_err());
        assert_eq!(debt.outstanding()[1], 1);
        Ok(())
    })
}

#[test]
fn failed_sync_still_earns_refill_and_discards_the_incomplete_chain() -> Result<(), String> {
    fixture(&[normal(1, 5), normal(1, 2)], |group, queue, drops| {
        let mut records = records(group, &queue)?;
        let mut io = ProcessIo {
            queue,
            delivered: Vec::new(),
            rejected: 0,
            fail_sync: Some(1),
        };
        let mut assembler = check(Assembler::new(scratch(2)))?;
        let mut budget = Budget::new(1, 2);
        let result = check(rx_poll::process(
            &mut budget,
            group,
            &mut assembler,
            &mut records,
            &mut io,
        ))?;
        assert_eq!(result.claimed, 2);
        assert_eq!(result.assembled, 0);
        assert_eq!(result.rejected, 1);
        assert_eq!(budget.refill()[1], 2);
        assert_eq!(budget.completed(), 1);
        assert_eq!(io.rejected, 1);
        assert_eq!(io.delivered, [] as [(u8, u16, usize); 0]);
        assert!(assembler.ends().is_none());
        assert_eq!(*drops.borrow(), [0, 1]);
        Ok(())
    })
}

#[test]
fn exception_chain_charges_every_origin_even_when_packet_quota_is_one() -> Result<(), String> {
    fixture(
        &[normal(1, 5), normal(1, 2), normal(0, 3)],
        |_, queue, _| {
            let chain = queue.into_iter().map(Some).collect::<Vec<_>>();
            let mut budget = Budget::new(1, 1);
            check(budget.record_exception(&chain))?;
            assert_eq!(budget.consumed(), 1);
            assert_eq!(budget.completed(), 1);
            assert_eq!(budget.refill()[0], 1);
            assert_eq!(budget.refill()[1], 2);
            let mut debt = rx_poll::Debt::default();
            check(debt.add(1, u32::MAX))?;
            assert_eq!(debt.absorb(&mut budget), Err(rx_poll::Error::Overflow));
            assert_eq!(debt.outstanding()[0], 0);
            assert_eq!(budget.refill()[0], 1);
            check(debt.posted(1, 2))?;
            check(debt.absorb(&mut budget))?;
            assert_eq!(debt.outstanding()[0], 1);
            assert_eq!(debt.outstanding()[1], u32::MAX);
            Ok(())
        },
    )
}

#[test]
fn poll_local_debt_transfers_once_and_preserves_overflowing_inputs() -> Result<(), String> {
    let mut group = rx_poll::Debt::default();
    let mut local = rx_poll::Debt::default();
    check(group.add(0, u32::MAX))?;
    check(local.add(0, 1))?;
    check(local.add(2, 4))?;
    assert_eq!(group.merge(&mut local), Err(rx_poll::Error::Overflow));
    assert_eq!(
        (group.outstanding()[0], group.outstanding()[2]),
        (u32::MAX, 0)
    );
    assert_eq!((local.outstanding()[0], local.outstanding()[2]), (1, 4));
    check(group.posted(0, 1))?;
    check(group.merge(&mut local))?;
    check(group.merge(&mut local))?;
    assert_eq!(
        (group.outstanding()[0], group.outstanding()[2]),
        (u32::MAX, 4)
    );
    assert_eq!(
        *local.outstanding(),
        [0; wireless_ath12k::platform_lifecycle::MAX_DEVICES]
    );
    Ok(())
}

#[test]
fn recovery_debt_rebases_only_the_exact_origin() -> Result<(), String> {
    use wireless_ath12k::rx_poll::{Debt, Error};
    let mut debt = Debt::default();
    check(debt.add(0, 100))?;
    check(debt.add(1, 200))?;
    check(debt.rebase_recovery(0, 4095, 4000))?;
    assert_eq!(debt.outstanding()[0], 95);
    assert_eq!(debt.outstanding()[1], 200);
    assert_eq!(
        debt.rebase_recovery(0, 4095, 4096),
        Err(Error::InvalidRefill)
    );
    assert_eq!(debt.outstanding()[0], 95);
    check(debt.posted(0, 95))?;
    assert_eq!(debt.outstanding()[0], 0);
    assert_eq!(debt.outstanding()[1], 200);
    Ok(())
}
