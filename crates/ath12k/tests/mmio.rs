// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    mmio::{self, BarIo, Direct, Error, Hybrid},
    srng_hw::{Register, Space},
};

const fn device(offset: u32) -> Register {
    Register {
        space: Space::Device,
        offset,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Read(u32),
    Write(u32, u32),
    Delay,
}

#[derive(Debug, Default)]
struct Backend {
    events: Vec<Event>,
    selector: u32,
    delay_reads: u8,
    stuck: bool,
    fail_at: Option<usize>,
}

impl BarIo for Backend {
    fn read32(&mut self, offset: u32) -> Result<u32, Error> {
        if self.fail_at == Some(self.events.len()) {
            return Err(Error::Access);
        }
        self.events.push(Event::Read(offset));
        if offset == mmio::SELECTOR {
            if self.stuck {
                return Ok(0);
            }
            if self.delay_reads != 0 {
                self.delay_reads -= 1;
                return Ok(0);
            }
            Ok(self.selector)
        } else {
            Ok(0x1234_5678)
        }
    }

    fn write32(&mut self, offset: u32, value: u32) -> Result<(), Error> {
        if self.fail_at == Some(self.events.len()) {
            return Err(Error::Access);
        }
        self.events.push(Event::Write(offset, value));
        if offset == mmio::SELECTOR {
            self.selector = value;
        }
        Ok(())
    }

    fn delay_millisecond(&mut self) {
        self.events.push(Event::Delay);
    }
}

#[test]
fn direct_and_static_windows_respect_complete_word_boundaries() -> Result<(), Error> {
    let direct = Direct {
        device_bytes: mmio::UMAC_BASE + 0x1000,
        ce_bytes: 0x8_0000,
    };
    let last = device(mmio::UMAC_BASE + 0xffc);
    assert_eq!(direct.resolve(last)?, last);
    assert_eq!(
        direct.resolve(device(mmio::UMAC_BASE + 0x1000)),
        Err(Error::Extent)
    );
    assert_eq!(
        direct.resolve(device(mmio::UMAC_BASE + 1)),
        Err(Error::Address)
    );
    assert_eq!(direct.resolve_cmem(0xffc), Ok(()));
    assert_eq!(direct.resolve_cmem(direct.device_bytes), Err(Error::Extent));
    for (base, window) in [(mmio::CE_BASE, 2), (mmio::UMAC_BASE, 3)] {
        for offset in [0, mmio::WINDOW_BYTES - 4] {
            let route = mmio::hybrid_register(device(base + offset))?;
            assert_eq!(route.bar_offset, window * mmio::WINDOW_BYTES + offset);
            assert_eq!(route.dynamic_page(), None);
        }
        let route = mmio::hybrid_register(device(base + mmio::WINDOW_BYTES))?;
        assert_eq!(route.dynamic_page(), Some(base / mmio::WINDOW_BYTES + 1));
    }
    assert_eq!(
        mmio::hybrid_register(device(0x0200_0000)),
        Err(Error::Address)
    );
    assert_eq!(
        mmio::hybrid_register(Register {
            space: Space::CopyEngine,
            offset: 0
        }),
        Err(Error::Space)
    );
    assert_eq!(
        mmio::hybrid_cmem(mmio::SELECTOR),
        Err(Error::SelectorAccess)
    );
    assert_eq!(mmio::hybrid_cmem(0x7_fffc)?.bar_offset, 0x7_fffc);
    assert_eq!(mmio::hybrid_cmem(mmio::CE_BASE)?.dynamic_page(), Some(55));
    Ok(())
}

#[test]
fn dynamic_pages_preserve_static_windows_and_read_back_before_access() -> Result<(), Error> {
    let backend = Backend {
        delay_reads: 1,
        ..Backend::default()
    };
    let mut bar = Hybrid::new(backend, mmio::BAR_BYTES)?;
    assert_eq!(bar.read(device(mmio::CE_BASE)), Err(Error::NotConfigured));
    bar.configure()?;
    bar.write(device(mmio::CE_BASE + 0x400), 7)?;
    assert_eq!(bar.read_cmem(0x12_0004)?, 0x1234_5678);
    bar.write(device(mmio::UMAC_BASE + 8), 3)?;
    bar.write_cmem(0x12_0008, 5)?;
    bar.write(device(0x24), 6)?;
    bar.invalidate();
    assert_eq!(bar.read(device(mmio::UMAC_BASE)), Err(Error::NotConfigured));
    let events = bar.into_inner().events;
    let static_value = 0x4001_4dc0;
    assert_eq!(
        events,
        [
            Event::Write(mmio::SELECTOR, static_value),
            Event::Read(mmio::SELECTOR),
            Event::Delay,
            Event::Read(mmio::SELECTOR),
            Event::Write(0x10_0400, 7),
            Event::Write(mmio::SELECTOR, static_value | 2),
            Event::Read(mmio::SELECTOR),
            Event::Read(0xa_0004),
            Event::Write(0x18_0008, 3),
            Event::Write(0xa_0008, 5),
            Event::Write(mmio::SELECTOR, static_value),
            Event::Read(mmio::SELECTOR),
            Event::Write(0x8_0024, 6),
        ]
    );
    Ok(())
}

#[test]
fn selector_timeout_never_accesses_the_wrong_page() -> Result<(), Error> {
    let mut bar = Hybrid::new(
        Backend {
            stuck: true,
            ..Backend::default()
        },
        mmio::BAR_BYTES,
    )?;
    assert_eq!(bar.configure(), Err(Error::SelectorTimeout));
    assert_eq!(
        bar.write(device(mmio::CE_BASE), 42),
        Err(Error::NotConfigured)
    );
    let events = bar.into_inner().events;
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::Delay))
            .count(),
        10
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, Event::Read(mmio::SELECTOR)))
            .count(),
        11
    );
    assert_eq!(events.len(), 22);
    Ok(())
}

#[test]
fn fixed_window_witness_checks_static_fields_and_rejects_dynamic_routes() -> Result<(), Error> {
    let selector = 0x4001_4dc0;
    for page in 0..64 {
        let windows = mmio::FixedWindows::verify(mmio::BAR_BYTES, selector | page)?;
        assert_eq!(
            windows.resolve(device(mmio::CE_BASE + 0x8400)),
            Ok(0x10_8400)
        );
        assert_eq!(windows.resolve(device(mmio::UMAC_BASE + 8)), Ok(0x18_0008));
        assert_eq!(windows.resolve(device(0x24)), Err(Error::Space));
    }
    for bit in 6..32 {
        assert!(mmio::FixedWindows::verify(mmio::BAR_BYTES, selector ^ (1 << bit)).is_err());
    }
    assert!(matches!(
        mmio::FixedWindows::verify(mmio::BAR_BYTES - 1, selector),
        Err(Error::Extent)
    ));
    Ok(())
}

#[test]
fn attach_uses_current_dynamic_page_and_preserves_static_windows() -> Result<(), Error> {
    let backend = Backend {
        selector: 0x4001_4dc2,
        ..Backend::default()
    };
    let mut bar = Hybrid::attach(backend, mmio::BAR_BYTES)?;
    bar.write_cmem(0x12_0008, 7)?;
    bar.write_cmem(0x24, 9)?;
    bar.write_cmem(0x1a_0000, 11)?;
    assert_eq!(
        bar.into_inner().events,
        [
            Event::Read(mmio::SELECTOR),
            Event::Write(0xa_0008, 7),
            Event::Write(0x24, 9),
            Event::Write(mmio::SELECTOR, 0x4001_4dc3),
            Event::Read(mmio::SELECTOR),
            Event::Write(0xa_0000, 11),
        ]
    );
    Ok(())
}

#[test]
fn failed_selector_access_invalidates_dynamic_owner() -> Result<(), Error> {
    for fail_at in [1, 2] {
        let backend = Backend {
            selector: 0x4001_4dc0,
            fail_at: Some(fail_at),
            ..Backend::default()
        };
        let mut bar = Hybrid::attach(backend, mmio::BAR_BYTES)?;
        assert_eq!(bar.write_cmem(0x12_0000, 7), Err(Error::Access));
        assert_eq!(bar.write_cmem(0x12_0000, 8), Err(Error::NotConfigured));
        assert_eq!(bar.into_inner().events.len(), fail_at);
    }
    Ok(())
}

#[test]
fn host_routes_exclude_firmware_owned_lmac_even_inside_large_resources() -> Result<(), Error> {
    let direct = Direct {
        device_bytes: 0x0200_0000,
        ce_bytes: mmio::WINDOW_BYTES,
    };
    let hybrid = mmio::FixedWindows::verify(mmio::BAR_BYTES, 0x4001_4dc0)?;
    for offset in [
        0x0094_27f8,
        0x0094_2888,
        mmio::UMAC_BASE - 4,
        mmio::UMAC_BASE + mmio::WINDOW_BYTES,
        0,
    ] {
        assert_eq!(direct.resolve(device(offset)), Err(Error::Space));
        assert_eq!(hybrid.resolve(device(offset)), Err(Error::Space));
    }
    for offset in [mmio::UMAC_BASE, mmio::UMAC_BASE + mmio::WINDOW_BYTES - 4] {
        assert_eq!(direct.resolve(device(offset))?, device(offset));
        assert!(hybrid.resolve(device(offset)).is_ok());
    }
    let ce = Register {
        space: Space::CopyEngine,
        offset: mmio::WINDOW_BYTES - 4,
    };
    assert_eq!(direct.resolve(ce)?, ce);
    assert_eq!(
        direct.resolve(Register {
            offset: mmio::WINDOW_BYTES,
            ..ce
        }),
        Err(Error::Extent)
    );
    Ok(())
}
