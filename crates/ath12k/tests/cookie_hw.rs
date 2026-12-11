// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    cookie::{ConversionPage, Cookie, PPT_ENTRIES, SPT_ENTRIES},
    cookie_hw::{Error, GroupLayout, Io, Member, Page, SptAddress, Table, Tables},
    dp_hw::Cmem,
    qmi_target::DeviceMemory,
    srng_hw::DmaRegion,
    transport::BootIdentity,
    wmi_init::MemoryProfile,
};

#[path = "support/cookie_hw.rs"]
mod fixture;
use fixture::{pages, spt};

const PROFILES: [MemoryProfile; 3] = [
    MemoryProfile::Default,
    MemoryProfile::Low512,
    MemoryProfile::Low256,
];

fn checked<T, E: core::fmt::Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}

const fn member(index: u64, profile: MemoryProfile) -> Member {
    Member {
        boot: BootIdentity {
            device: NonZeroU64::MIN.saturating_add(index),
            generation: NonZeroU64::MIN,
        },
        profile,
    }
}

fn counts(profile: MemoryProfile) -> (u16, u16) {
    if profile == MemoryProfile::Default {
        (256, 24)
    } else {
        (128, 12)
    }
}

#[test]
fn every_group_profile_combination_has_disjoint_rx_ranges() -> Result<(), String> {
    for a in PROFILES {
        for b in PROFILES {
            for c in PROFILES {
                let members = [member(0, a), member(1, b), member(2, c)];
                for count in 1..=members.len() {
                    let group = checked(GroupLayout::new(&members[..count]))?;
                    let mut first_rx = members[..count]
                        .iter()
                        .map(|member| counts(member.profile).0)
                        .max()
                        .ok_or("empty group")?;
                    for (layout, member) in group.members().zip(members) {
                        let (tx, rx) = counts(member.profile);
                        assert_eq!(layout.boot, member.boot);
                        assert_eq!(layout.pages(), tx + rx);
                        assert_eq!(layout.tx.slots_per_pool(), usize::from(tx / 4) * 512);
                        assert_eq!(layout.rx.slots_per_pool(), usize::from(rx) * 512);
                        for index in 0..layout.pages() {
                            let expected = if index < tx {
                                index
                            } else {
                                first_rx + index - tx
                            };
                            assert_eq!(layout.ppt_slot(index), Some(expected));
                            let cookie = checked(Cookie::new(expected, 511))?;
                            if index < tx {
                                assert_eq!(checked(layout.tx.pool(cookie))?, index / (tx / 4));
                                assert!(layout.rx.pool(cookie).is_err());
                            } else {
                                assert_eq!(checked(layout.rx.pool(cookie))?, 0);
                                assert!(layout.tx.pool(cookie).is_err());
                            }
                        }
                        assert_eq!(layout.ppt_slot(layout.pages()), None);
                        first_rx += rx;
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn reject_duplicate_physical_devices_even_with_different_generations() {
    let a = member(0, MemoryProfile::Default);
    let mut b = a;
    b.boot.generation = NonZeroU64::MIN.saturating_add(1);
    assert_eq!(
        GroupLayout::new(&[a, b]).err(),
        Some(Error::DuplicateDevice)
    );
    assert_eq!(GroupLayout::new(&[]).err(), Some(Error::Count));
    assert_eq!(GroupLayout::new(&[a; 4]).err(), Some(Error::Count));
}

fn cmem(boot: BootIdentity) -> Result<Cmem, String> {
    checked(Cmem::new(
        boot,
        DeviceMemory {
            start: 0x0010_0000,
            size: 8192,
        },
    ))
}

fn tables<'a>(layout: &GroupLayout, pages: &'a [Vec<Page>]) -> Result<Vec<Table<'a>>, String> {
    layout
        .members()
        .zip(pages)
        .map(|(member, pages)| {
            Ok(Table {
                cmem: cmem(member.boot)?,
                pages,
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Spt(BootIdentity, DmaRegion, u16, u64),
    Barrier(BootIdentity),
    Ppt(BootIdentity, u32, u32),
}

#[derive(Debug, Default)]
struct Trace {
    events: Vec<Event>,
    fail_at: Option<usize>,
}

impl Trace {
    fn record(&mut self, event: Event) -> Result<(), usize> {
        if self.fail_at == Some(self.events.len()) {
            return Err(self.events.len());
        }
        self.events.push(event);
        Ok(())
    }
}

impl Io for Trace {
    type Error = usize;

    fn prepare_spt(&mut self, boot: BootIdentity, page: Page) -> Result<(), usize> {
        for (entry, identity) in (0..SPT_ENTRIES).zip(page.conversion.entries()) {
            self.record(Event::Spt(boot, page.local.region(), entry, identity))?;
        }
        Ok(())
    }

    fn publish_dma(&mut self, boot: BootIdentity) -> Result<(), usize> {
        self.record(Event::Barrier(boot))
    }

    fn write_ppt(
        &mut self,
        boot: BootIdentity,
        entries: impl Iterator<Item = (u32, u32)>,
    ) -> Result<(), usize> {
        for (address, word) in entries {
            self.record(Event::Ppt(boot, address, word))?;
        }
        Ok(())
    }
}

fn expected(tables: &[Table<'_>]) -> Result<Vec<Event>, String> {
    let mut result = Vec::new();
    for table in tables {
        for page in table.pages {
            for entry in 0..SPT_ENTRIES {
                let cookie = checked(Cookie::new(page.conversion.page(), entry))?;
                let identity = checked(page.conversion.address(cookie))?;
                result.push(Event::Spt(
                    table.cmem.boot(),
                    page.local.region(),
                    entry,
                    identity,
                ));
            }
        }
        result.push(Event::Barrier(table.cmem.boot()));
    }
    for (target, table) in tables.iter().enumerate() {
        let mut ppt = vec![0; usize::from(PPT_ENTRIES)];
        for (source, owner) in tables.iter().enumerate() {
            for page in owner.pages {
                let view = if source == target {
                    Some(page.local)
                } else {
                    page.partners[target]
                };
                if let Some(view) = view {
                    ppt[usize::from(page.conversion.page())] =
                        checked(u32::try_from(view.region().address() / 4096))?;
                }
            }
        }
        for (slot, word) in (0..PPT_ENTRIES).zip(ppt) {
            result.push(Event::Ppt(
                table.cmem.boot(),
                table.cmem.base() + u32::from(slot) * 4,
                word,
            ));
        }
    }
    Ok(result)
}

#[test]
fn program_all_spts_before_local_and_partner_ppts_and_stop_on_failure() -> Result<(), String> {
    let layout = checked(GroupLayout::new(&[
        member(0, MemoryProfile::Low512),
        member(1, MemoryProfile::Default),
        member(2, MemoryProfile::Low256),
    ]))?;
    let pages = layout
        .members()
        .enumerate()
        .map(|(index, layout)| pages(layout, index, 3))
        .collect::<Result<Vec<_>, _>>()?;
    let tables = tables(&layout, &pages)?;
    let expected = expected(&tables)?;
    let mut trace = Trace::default();
    let programmed = checked(checked(Tables::new(&layout, &tables))?.program(&mut trace))?;
    assert_eq!(programmed.members().count(), 3);
    for (member, table) in layout.members().zip(&tables) {
        assert_eq!(
            checked(programmed.member(table.cmem, member.profile))?,
            member
        );
        let wrong_cmem = checked(Cmem::new(
            member.boot,
            DeviceMemory {
                start: 0x0010_1000,
                size: 4096,
            },
        ))?;
        assert_eq!(
            programmed.member(wrong_cmem, member.profile),
            Err(Error::DmaView)
        );
        let stale = BootIdentity {
            generation: member.boot.generation.saturating_add(1),
            ..member.boot
        };
        assert_eq!(
            programmed.member(cmem(stale)?, member.profile),
            Err(Error::WrongBoot)
        );
    }

    assert_eq!(trace.events, expected);
    let first_ppt = expected
        .iter()
        .position(|event| matches!(event, Event::Ppt(..)))
        .ok_or("no PPT")?;
    assert!(matches!(expected[first_ppt - 1], Event::Barrier(_)));
    for fail_at in [0, 511, pages[0].len() * 512, first_ppt, expected.len() - 1] {
        let mut trace = Trace {
            fail_at: Some(fail_at),
            ..Trace::default()
        };
        assert_eq!(
            checked(Tables::new(&layout, &tables))?
                .program(&mut trace)
                .err(),
            Some(fail_at)
        );
        assert_eq!(trace.events, expected[..fail_at]);
    }
    Ok(())
}

#[test]
fn preflight_rejects_missing_partner_views_and_aliases() -> Result<(), String> {
    let layout = checked(GroupLayout::new(&[
        member(0, MemoryProfile::Low256),
        member(1, MemoryProfile::Low512),
    ]))?;
    let mut pages = layout
        .members()
        .enumerate()
        .map(|(index, layout)| pages(layout, index, 2))
        .collect::<Result<Vec<_>, _>>()?;
    let original = pages[0][128];
    pages[0][128].partners[1] = None;
    assert_eq!(
        Tables::new(&layout, &tables(&layout, &pages)?).err(),
        Some(Error::DmaView)
    );
    pages[0][128] = original;
    pages[0][128].partners[1] = Some(pages[1][0].local);
    assert_eq!(
        Tables::new(&layout, &tables(&layout, &pages)?).err(),
        Some(Error::OverlappingDma)
    );
    pages[0][128] = original;
    let original = pages[0][1];
    pages[0][1].local = pages[0][0].local;
    assert_eq!(
        Tables::new(&layout, &tables(&layout, &pages)?).err(),
        Some(Error::OverlappingDma)
    );
    pages[0][1] = original;
    let base = NonZeroU64::new(checked(
        pages[0][0].conversion.address(checked(Cookie::new(0, 0))?),
    )?)
    .ok_or("identity")?;
    pages[0][1].conversion = checked(ConversionPage::new(
        1,
        base,
        NonZeroU32::MIN.saturating_add(7),
    ))?;
    assert_eq!(
        Tables::new(&layout, &tables(&layout, &pages)?).err(),
        Some(Error::OverlappingIdentity)
    );
    pages[0][1] = pages[0][0];
    assert_eq!(
        Tables::new(&layout, &tables(&layout, &pages)?).err(),
        Some(Error::Page)
    );
    pages[0][1] = original;
    let mut invalid = tables(&layout, &pages)?;
    invalid[1].cmem = invalid[0].cmem;
    assert_eq!(Tables::new(&layout, &invalid).err(), Some(Error::WrongBoot));
    Ok(())
}

#[test]
fn require_exact_aligned_spt_page() -> Result<(), String> {
    for (address, size) in [(0, 4096), (0x1001, 4096), (0x1000, 4095), (0x1000, 8192)] {
        assert_eq!(
            SptAddress::new(checked(DmaRegion::new(address, size))?),
            Err(Error::DmaView)
        );
    }
    assert!(spt((1_u64 << 40) - 4096).is_ok());
    Ok(())
}

#[test]
fn generated_conversion_ids_are_unique_and_sorted_across_all_profiles() -> Result<(), String> {
    use wireless_ath12k::cookie::{Directory, Reference};
    for a in PROFILES {
        for b in PROFILES {
            for c in PROFILES {
                let group = checked(GroupLayout::new(&[
                    member(0, a),
                    member(1, b),
                    member(2, c),
                ]))?;
                let mut expected = 4096u64;
                for layout in group.members() {
                    let pages = (0..layout.pages())
                        .map(|index| checked(group.conversion(layout.boot, index)))
                        .collect::<Result<Vec<_>, _>>()?;
                    let (tx, rx) = pages.split_at(usize::from(layout.tx_pages()));
                    for directory in [
                        checked(Directory::new(layout.boot, tx))?,
                        checked(Directory::new(layout.boot, rx))?,
                    ] {
                        for page in pages.iter().filter(|page| directory.owns_page(page.page())) {
                            for index in [0, 511] {
                                let cookie = checked(Cookie::new(page.page(), index))?;
                                let identity = checked(page.address(cookie))?;
                                assert_eq!(
                                    checked(directory.resolve(Reference::Converted(identity)))?,
                                    cookie
                                );
                                assert_eq!(identity, expected + u64::from(index) * 8);
                            }
                            expected += 4096;
                        }
                    }
                    assert_eq!(
                        group.conversion(layout.boot, layout.pages()),
                        Err(Error::Page)
                    );
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Acquisition {
    Fill,
    Map(usize),
    Unmap(usize),
    Free,
}

#[derive(Debug)]
struct Ram(std::rc::Rc<std::cell::RefCell<Vec<Acquisition>>>);

impl Drop for Ram {
    fn drop(&mut self) {
        self.0.borrow_mut().push(Acquisition::Free);
    }
}

#[derive(Debug)]
struct View {
    trace: std::rc::Rc<std::cell::RefCell<Vec<Acquisition>>>,
    target: usize,
}

impl Drop for View {
    fn drop(&mut self) {
        self.trace
            .borrow_mut()
            .push(Acquisition::Unmap(self.target));
    }
}

#[derive(Debug, Default)]
struct AcquireIo {
    trace: std::rc::Rc<std::cell::RefCell<Vec<Acquisition>>>,
    fail: Option<Acquisition>,
    invalid: Option<usize>,
}

impl wireless_ath12k::cookie_hw::PageIo for AcquireIo {
    type Error = Acquisition;
    type Ram = Ram;
    type View = View;

    fn fill(&mut self, _: ConversionPage) -> Result<Ram, Self::Error> {
        self.trace.borrow_mut().push(Acquisition::Fill);
        if self.fail == Some(Acquisition::Fill) {
            return Err(Acquisition::Fill);
        }
        Ok(Ram(self.trace.clone()))
    }

    fn map(&mut self, ram: &Ram, target: usize) -> Result<(View, u64), Self::Error> {
        assert!(std::rc::Rc::ptr_eq(&ram.0, &self.trace));
        let event = Acquisition::Map(target);
        self.trace.borrow_mut().push(event);
        if self.fail == Some(event) {
            return Err(event);
        }
        let address = if self.invalid == Some(target) {
            1
        } else {
            (target as u64 + 1) * 4096
        };
        Ok((
            View {
                trace: self.trace.clone(),
                target,
            },
            address,
        ))
    }
}

fn expected_rollback(mapped: usize, failure: Acquisition, invalid: bool) -> Vec<Acquisition> {
    let mut trace = vec![Acquisition::Fill];
    for target in 0..mapped {
        trace.push(Acquisition::Map(target));
    }
    trace.push(failure);
    let count = mapped + usize::from(invalid);
    trace.extend((0..count).map(Acquisition::Unmap));
    trace.push(Acquisition::Free);
    trace
}

#[test]
fn actual_page_acquisition_maps_each_rx_view_and_rolls_back_before_free() -> Result<(), String> {
    use wireless_ath12k::cookie_hw::MapError;
    let group = checked(GroupLayout::new(&[
        member(0, MemoryProfile::Default),
        member(1, MemoryProfile::Low256),
        member(2, MemoryProfile::Low512),
    ]))?;
    let layout = group.members().nth(1).ok_or("member")?;
    let index = layout.tx_pages();
    let mut io = AcquireIo {
        fail: Some(Acquisition::Fill),
        ..AcquireIo::default()
    };
    assert_eq!(
        group.allocate_page(layout.boot, index, &mut io).err(),
        Some(MapError::Io(Acquisition::Fill))
    );
    assert_eq!(*io.trace.borrow(), [Acquisition::Fill]);
    for target in 0..3 {
        let failure = Acquisition::Map(target);
        let mut io = AcquireIo {
            fail: Some(failure),
            ..AcquireIo::default()
        };
        assert_eq!(
            group.allocate_page(layout.boot, index, &mut io).err(),
            Some(MapError::Io(failure))
        );
        assert_eq!(
            *io.trace.borrow(),
            expected_rollback(target, failure, false)
        );
        let mut io = AcquireIo {
            invalid: Some(target),
            ..AcquireIo::default()
        };
        assert_eq!(
            group.allocate_page(layout.boot, index, &mut io).err(),
            Some(MapError::Layout(Error::DmaView))
        );
        assert_eq!(*io.trace.borrow(), expected_rollback(target, failure, true));
    }
    let mut io = AcquireIo::default();
    let owner = checked(group.allocate_page(layout.boot, index, &mut io))?;
    let meta = owner.metadata();
    assert_eq!(meta.local.region().address(), 8192);
    assert_eq!(meta.partners, [Some(spt(4096)?), None, Some(spt(12_288)?)]);
    assert_eq!(
        *io.trace.borrow(),
        [
            Acquisition::Fill,
            Acquisition::Map(0),
            Acquisition::Map(1),
            Acquisition::Map(2)
        ]
    );
    drop(owner);
    assert_eq!(
        *io.trace.borrow(),
        [
            Acquisition::Fill,
            Acquisition::Map(0),
            Acquisition::Map(1),
            Acquisition::Map(2),
            Acquisition::Unmap(0),
            Acquisition::Unmap(1),
            Acquisition::Unmap(2),
            Acquisition::Free
        ]
    );
    Ok(())
}

#[test]
fn tx_pages_never_map_partner_devices_and_unknown_pages_never_allocate() -> Result<(), String> {
    use wireless_ath12k::cookie_hw::MapError;
    let group = checked(GroupLayout::new(&[
        member(0, MemoryProfile::Default),
        member(1, MemoryProfile::Low256),
    ]))?;
    let layout = group.members().nth(1).ok_or("member")?;
    let mut io = AcquireIo::default();
    let owner = checked(group.allocate_page(layout.boot, 0, &mut io))?;
    assert_eq!(owner.metadata().local.region().address(), 8192);
    assert_eq!(owner.metadata().partners, [None; 3]);
    drop(owner);
    assert_eq!(
        *io.trace.borrow(),
        [
            Acquisition::Fill,
            Acquisition::Map(1),
            Acquisition::Unmap(1),
            Acquisition::Free
        ]
    );
    io.trace.borrow_mut().clear();
    assert_eq!(
        group
            .allocate_page(layout.boot, layout.pages(), &mut io)
            .err(),
        Some(MapError::Layout(Error::Page))
    );
    let stale = BootIdentity {
        generation: layout.boot.generation.saturating_add(1),
        ..layout.boot
    };
    assert_eq!(
        group.allocate_page(stale, 0, &mut io).err(),
        Some(MapError::Layout(Error::WrongBoot))
    );
    assert_eq!(*io.trace.borrow(), [] as [Acquisition; 0]);
    Ok(())
}

#[path = "support/quiescence.rs"]
mod quiescence;

#[test]
fn publication_witness_is_movable_and_only_full_group_fence_retires_it() -> Result<(), String> {
    let members = [
        member(0, MemoryProfile::Low256),
        member(1, MemoryProfile::Default),
    ];
    let mut programmed = {
        let layout = checked(GroupLayout::new(&members))?;
        let pages = layout
            .members()
            .enumerate()
            .map(|(index, layout)| pages(layout, index, 2))
            .collect::<Result<Vec<_>, _>>()?;
        let tables = tables(&layout, &pages)?;
        checked(checked(Tables::new(&layout, &tables))?.program(&mut Trace::default()))?
    };
    let partial = checked(quiescence::fenced(members[0].boot))?;
    assert_eq!(
        programmed.retire(partial.quiesced().ok_or("partial fence")?),
        Err(Error::WrongBoot)
    );
    for member in members {
        assert!(
            programmed
                .member(cmem(member.boot)?, member.profile)
                .is_ok()
        );
    }
    let full = checked(quiescence::fenced_group(&members.map(|member| member.boot)))?;
    checked(programmed.retire(full.quiesced().ok_or("group fence")?))?;
    for member in members {
        assert_eq!(
            programmed.member(cmem(member.boot)?, member.profile),
            Err(Error::Inactive)
        );
    }
    Ok(())
}

#[test]
fn optional_ppe_pools_preserve_tcl_and_reserve_disjoint_group_rx_namespace() -> Result<(), String> {
    use core::num::NonZeroU16;
    use wireless_ath12k::cookie_hw::PpeReservation;

    // Vary the physical order, memory profiles, and which original devices
    // require PPE. A smaller ordinary TX prefix can become the largest
    // combined prefix. Unreserved devices must not acquire extra pages.
    for a in PROFILES {
        for b in PROFILES {
            for c in PROFILES {
                let members = [member(0, a), member(1, b), member(2, c)];
                let extra = [17u16, 160, 1];
                for mask in 0..8 {
                    let reservations = members
                        .iter()
                        .zip(extra)
                        .enumerate()
                        .rev()
                        .filter(|(index, _)| mask & (1 << index) != 0)
                        .map(|(_, (member, pages))| {
                            Ok(PpeReservation {
                                boot: member.boot,
                                pages: NonZeroU16::new(pages).ok_or("pages")?,
                            })
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    let group = checked(GroupLayout::with_ppe(&members, &reservations))?;
                    let mut first_rx = members
                        .iter()
                        .zip(extra)
                        .enumerate()
                        .map(|(index, (member, pages))| {
                            counts(member.profile).0
                                + if mask & (1 << index) != 0 { pages } else { 0 }
                        })
                        .max()
                        .ok_or("members")?;
                    for (index, (layout, member)) in group.members().zip(members).enumerate() {
                        let (ordinary, rx) = counts(member.profile);
                        let ppe = if mask & (1 << index) != 0 {
                            extra[index]
                        } else {
                            0
                        };
                        assert_eq!(layout.tx_pages(), ordinary + ppe);
                        assert_eq!(layout.pages(), ordinary + ppe + rx);
                        assert_eq!(layout.ppe_tx.is_some(), ppe != 0);
                        for local in 0..layout.pages() {
                            let slot = layout.ppt_slot(local).ok_or("slot")?;
                            let cookie = checked(Cookie::new(slot, 511))?;
                            if local < ordinary {
                                assert_eq!(slot, local);
                                assert_eq!(
                                    checked(layout.tx.pool(cookie))?,
                                    local / (ordinary / 4)
                                );
                                assert!(!layout.is_ppe_tx(local));
                            } else if local < ordinary + ppe {
                                assert_eq!(slot, local);
                                assert!(layout.is_ppe_tx(local));
                                assert!(layout.tx.pool(cookie).is_err());
                                assert_eq!(checked(layout.ppe_tx.ok_or("PPE")?.pool(cookie))?, 0);
                            } else {
                                assert_eq!(slot, first_rx + local - ordinary - ppe);
                                assert!(layout.is_rx(local));
                                assert!(!layout.is_ppe_tx(local));
                                assert!(layout.tx.pool(cookie).is_err());
                            }
                            assert_eq!(layout.rx.pool(cookie).is_ok(), layout.is_rx(local));
                            assert_eq!(
                                layout.ppe_tx.is_some_and(|pool| pool.pool(cookie).is_ok()),
                                layout.is_ppe_tx(local)
                            );
                        }
                        assert!(!layout.is_ppe_tx(layout.pages()));
                        first_rx += rx;
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn ppe_reservations_reject_foreign_duplicate_or_oversized_inventory() -> Result<(), String> {
    use core::num::NonZeroU16;
    use wireless_ath12k::cookie_hw::PpeReservation;
    let members = [
        member(0, MemoryProfile::Default),
        member(1, MemoryProfile::Low256),
    ];
    let request = PpeReservation {
        boot: members[0].boot,
        pages: NonZeroU16::MIN,
    };
    assert_eq!(
        GroupLayout::with_ppe(&members, &[request, request]).err(),
        Some(Error::Layout)
    );
    let stale = PpeReservation {
        boot: BootIdentity {
            generation: request.boot.generation.saturating_add(1),
            ..request.boot
        },
        ..request
    };
    assert_eq!(
        GroupLayout::with_ppe(&members, &[stale]).err(),
        Some(Error::WrongBoot)
    );
    // 256 ordinary pages + 24/12 RX pages + 732 PPE pages exactly
    // fill the actual 1024-entry native PPT, not the 2048 wire field.
    let max = NonZeroU16::new(732).ok_or("capacity")?;
    let request = PpeReservation {
        pages: max,
        ..request
    };
    let group = checked(GroupLayout::with_ppe(&members, &[request]))?;
    let last = group.members().last().ok_or("last member")?;
    assert_eq!(last.ppt_slot(last.pages() - 1), Some(PPT_ENTRIES - 1));
    for pages in [max.saturating_add(1), NonZeroU16::MAX] {
        assert_eq!(
            GroupLayout::with_ppe(&members, &[PpeReservation { pages, ..request }]).err(),
            Some(Error::Layout)
        );
    }
    Ok(())
}

#[test]
fn ppe_pages_are_local_and_programmed_before_any_rx_or_tx_producer() -> Result<(), String> {
    use core::num::NonZeroU16;
    use wireless_ath12k::cookie_hw::PpeReservation;
    let members = [
        member(0, MemoryProfile::Default),
        member(1, MemoryProfile::Low256),
    ];
    let group = checked(GroupLayout::with_ppe(
        &members,
        &[PpeReservation {
            boot: members[1].boot,
            pages: NonZeroU16::new(160).ok_or("pages")?,
        }],
    ))?;
    let ppe = group.members().nth(1).ok_or("PPE member")?;
    let index = checked(ppe.ppe_tx.ok_or("PPE pool")?.first_page(0))?;
    let mut io = AcquireIo::default();
    let owner = checked(group.allocate_page(ppe.boot, index, &mut io))?;
    assert_eq!(owner.metadata().local.region().address(), 8192);
    assert_eq!(owner.metadata().partners, [None; 3]);
    drop(owner);
    assert_eq!(
        *io.trace.borrow(),
        [
            Acquisition::Fill,
            Acquisition::Map(1),
            Acquisition::Unmap(1),
            Acquisition::Free,
        ]
    );

    let pages = group
        .members()
        .enumerate()
        .map(|(index, layout)| pages(layout, index, 2))
        .collect::<Result<Vec<_>, _>>()?;
    let tables = tables(&group, &pages)?;
    let mut trace = Trace::default();
    let programmed = checked(checked(Tables::new(&group, &tables))?.program(&mut trace))?;
    assert_eq!(trace.events, expected(&tables)?);
    let reserved = checked(programmed.member(tables[1].cmem, ppe.profile))?;
    assert_eq!(reserved.ppe_tx, ppe.ppe_tx);
    assert!(
        checked(programmed.member(tables[0].cmem, members[0].profile))?
            .ppe_tx
            .is_none()
    );
    // Last PPE page is beyond the partner's ordinary TX prefix and
    // cannot appear in its PPT. Both devices see the common RX ranges.
    let slot = ppe.tx_pages() - 1;
    let foreign_word = Event::Ppt(
        members[0].boot,
        tables[0].cmem.base() + u32::from(slot) * 4,
        0,
    );
    assert!(trace.events.contains(&foreign_word));
    Ok(())
}
