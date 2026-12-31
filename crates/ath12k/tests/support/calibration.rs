// SPDX-License-Identifier: GPL-2.0-only
//! Common real WMI handshake and calibration event fixture.

use super::{cookie_fixture, wmi_fixture};
use wireless_ath12k::{
    ce_hw::Chip,
    cookie_hw::{self, GroupLayout, Member, Table, Tables},
    htc::Endpoint,
    rx_link,
    transport::{BootIdentity, Transport},
    wmi_init::{Decap, MemoryProfile},
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

// Recovered event 0x4017, tag 0x274, 36-byte body. The last five
// bytes are deliberately nonzero: the producer writes only 19 MCN bytes.
pub const REPORT: [u8; 44] = [
    0x17, 0x40, 0, 0, 36, 0, 0x74, 2, 0x78, 0x56, 0x34, 0x12, 0x21, 0x43, 0x65, 0x87, 1, 0, 0, 0,
    b'A', b'C', b'E', b'R', 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xaa, 0xbb, 0xcc,
    0xdd, 0xee,
];

struct CookieIo;
impl cookie_hw::Io for CookieIo {
    type Error = core::convert::Infallible;
    fn prepare_spt(&mut self, _: BootIdentity, _: cookie_hw::Page) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self, _: BootIdentity) -> Result<(), Self::Error> {
        Ok(())
    }
    fn write_ppt(
        &mut self,
        _: BootIdentity,
        entries: impl Iterator<Item = (u32, u32)>,
    ) -> Result<(), Self::Error> {
        for _ in entries {}
        Ok(())
    }
}

pub fn acknowledge(
    transport: &mut Transport,
    boot: BootIdentity,
    endpoint: Endpoint,
    chip: Chip,
    advertised: bool,
) -> Result<(), String> {
    acknowledge_pdev(transport, boot, endpoint, chip, advertised, 42)
}

pub fn acknowledge_pdev(
    transport: &mut Transport,
    boot: BootIdentity,
    endpoint: Endpoint,
    chip: Chip,
    advertised: bool,
    pdev: u16,
) -> Result<(), String> {
    let rx_pipe = transport.binding(endpoint).ok_or("WMI binding")?.rx_pipe;
    let [mut base, ext] = wmi_fixture::discovery_events_with_pdev(1, pdev)?;
    if advertised {
        // Base WMI service bitmap: four service bits per LE32 word.
        // Fixed header (4), fixed TLV (4+128), array header (4),
        // then word 30, bit 2 = service 122.
        base[260] = 4;
    }
    for payload in [&base, &ext] {
        check(transport.receive(
            boot,
            rx_pipe,
            &wmi_fixture::htc_event(endpoint, payload)?,
            None,
        ))?;
    }
    let plan = check(transport.wmi_plan(chip, MemoryProfile::Low256, Decap::NativeWifi))?
        .ok_or("complete discovery")?;
    let hardware = wmi_fixture::hardware(plan)?;
    let mut links = [rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut links)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let layout = check(GroupLayout::new(&[Member {
        boot,
        profile: plan.profile(),
    }]))?;
    let pages = cookie_fixture::pages(layout.members().next().ok_or("member")?, 0, 1)?;
    let tables = [Table {
        cmem: hardware.cmem(),
        pages: &pages,
    }];
    let cookies = check(check(Tables::new(&layout, &tables))?.program(&mut CookieIo))?;
    let init = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    check(transport.published(init.into_reservation(), None))?;
    assert_eq!(transport.calibration_version(), None);
    check(transport.receive(boot, rx_pipe, &wmi_fixture::ready(endpoint, 0)?, None))?;
    Ok(())
}
