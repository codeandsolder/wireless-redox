// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    cookie::{ConversionPage, Cookie, SPT_ENTRIES},
    cookie_hw::{
        DeviceLayout, Error, GroupLayout, Io, Member, Page, SPT_BYTES, SptAddress, Table, Tables,
    },
    dp_hw::Cmem,
    qmi_target::DeviceMemory,
    srng_hw::DmaRegion,
    transport::BootIdentity,
    wmi_init::MemoryProfile,
};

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

fn spt(address: u64) -> Result<SptAddress, String> {
    checked(SptAddress::new(checked(DmaRegion::new(
        address, SPT_BYTES,
    ))?))
}

fn pages(layout: DeviceLayout, source: usize, count: usize) -> Result<Vec<Page>, String> {
    let source_base = u64::try_from(source).map_err(|error| format!("{error:?}"))? * 0x0100_0000;
    (0..layout.pages())
        .map(|index| {
            let slot = layout.ppt_slot(index).ok_or("invalid slot")?;
            let identity = NonZeroU64::new(0x1000_0000 + source_base + u64::from(index) * 4096)
                .ok_or("identity")?;
            let local = spt(0x0010_0000 + source_base + u64::from(index) * 4096)?;
            let conversion = checked(ConversionPage::new(
                slot,
                identity,
                NonZeroU32::MIN.saturating_add(7),
            ))?;
            let mut partners = [None; 3];
            if layout.rx.first_page(0).is_ok_and(|first| slot >= first) {
                for (target, view) in partners[..count].iter_mut().enumerate() {
                    if target != source {
                        *view = Some(spt(local.region().address() + 0x0800_0000)?);
                    }
                }
            }
            Ok(Page {
                conversion,
                local,
                partners,
            })
        })
        .collect()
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

    fn write_spt(
        &mut self,
        boot: BootIdentity,
        page: DmaRegion,
        entry: u16,
        identity: u64,
    ) -> Result<(), usize> {
        self.record(Event::Spt(boot, page, entry, identity))
    }

    fn publish_dma(&mut self, boot: BootIdentity) -> Result<(), usize> {
        self.record(Event::Barrier(boot))
    }

    fn write_ppt(&mut self, boot: BootIdentity, address: u32, word: u32) -> Result<(), usize> {
        self.record(Event::Ppt(boot, address, word))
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
        for (source, owner) in tables.iter().enumerate() {
            for page in owner.pages {
                let view = if source == target {
                    Some(page.local)
                } else {
                    page.partners[target]
                };
                if let Some(view) = view {
                    let address = table.cmem.base() + u32::from(page.conversion.page()) * 4;
                    let word = checked(u32::try_from(view.region().address() / 4096))?;
                    result.push(Event::Ppt(table.cmem.boot(), address, word));
                }
            }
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
    assert_eq!(programmed.tables().len(), 3);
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
