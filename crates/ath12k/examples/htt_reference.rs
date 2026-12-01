// SPDX-License-Identifier: GPL-2.0-only
//! Replay original HTT constructor inputs across ring geometry boundaries.
use std::io::{self, Write};
use wireless_ath12k::htt::{
    Addresses, Geometry, Interrupt, MetadataVersion, RingSetup, Role, Route, Swaps,
};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for version in [MetadataVersion::V2, MetadataVersion::V1] {
        out.write_all(&version.request())?;
    }
    for role in [
        Role::RxBuffer,
        Role::RxBuffer,
        Role::FirmwareRefill,
        Role::RxBuffer,
        Role::RxDestination,
        Role::MonitorBuffer,
        Role::MonitorStatus,
        Role::MonitorDestination,
        Role::MonitorDescriptor,
    ] {
        for mac in 0..3 {
            let route = Route::lmac(role, mac).map_err(error)?;
            for words in 1..=255_u32 {
                for entries in [1, u32::from(u16::MAX) / words] {
                    let geometry = Geometry::new(entries, words * 4).map_err(error)?;
                    for flags in 0..16_u32 {
                        let setup = RingSetup {
                            route,
                            geometry,
                            addresses: Addresses {
                                ring: 0x0123_4567_89ab_cdec,
                                head: 0x1111_2222_3333_4444,
                                tail: 0xaaaa_bbbb_cccc_dddc,
                                msi: 0x1111_0000_1111_0000,
                                msi_data: 0x1234_5678,
                            },
                            swaps: Swaps {
                                msi: flags & 1 != 0,
                                host_firmware: flags & 2 != 0,
                                tlv: flags & 4 != 0,
                            },
                            interrupt: Interrupt {
                                batch_entries: entries / 2,
                                timer_us: words * 2048 + flags,
                                low_threshold: if flags & 8 != 0 {
                                    Some(u16::try_from(entries / 4).map_err(error)?)
                                } else {
                                    None
                                },
                                ..Interrupt::default()
                            },
                        };
                        out.write_all(&setup.encode().map_err(error)?)?;
                    }
                }
            }
        }
    }
    out.flush()
}
