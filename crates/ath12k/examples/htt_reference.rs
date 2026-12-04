// SPDX-License-Identifier: GPL-2.0-only
//! Replay original HTT constructor inputs across ring geometry boundaries.
use std::io::{self, Write};
use wireless_ath12k::htt::{
    Addresses, CompactMasks, Geometry, Interrupt, MetadataVersion, MonitorFilter, RingSetup, Role,
    Route, RxFilter, RxOffsets, Swaps,
};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for version in [MetadataVersion::V2, MetadataVersion::V1] {
        out.write_all(&version.request())?;
    }
    let roles = [
        Role::RxBuffer,
        Role::RxBuffer,
        Role::FirmwareRefill,
        Role::RxBuffer,
        Role::RxDestination,
        Role::MonitorBuffer,
        Role::MonitorStatus,
        Role::MonitorDestination,
        Role::MonitorDescriptor,
    ];
    for role in roles {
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
    for role in roles {
        for mac in 0..3 {
            let route = Route::lmac(role, mac).map_err(error)?;
            for n in 0..256_u16 {
                out.write_all(&filter(route, n)?.encode().map_err(error)?)?;
            }
        }
    }
    for mac in 0..3 {
        let route = Route::lmac(Role::MonitorDestination, mac).map_err(error)?;
        for flags in 0..4 {
            let swaps = Swaps {
                msi: flags & 1 != 0,
                tlv: flags & 2 != 0,
                host_firmware: false,
            };
            for mode in [
                MonitorFilter::Status,
                MonitorFilter::Capture,
                MonitorFilter::Status,
                MonitorFilter::Disabled,
            ] {
                out.write_all(&mode.encode(route, swaps).map_err(error)?)?;
            }
        }
    }
    out.flush()
}

fn filter(route: Route, n: u16) -> io::Result<RxFilter> {
    let v = u32::from(n);
    Ok(RxFilter {
        route,
        swaps: Swaps {
            msi: n & 1 != 0,
            tlv: n & 2 != 0,
            host_firmware: false,
        },
        buffer_bytes: 1 + n * 127,
        capture_lengths: [
            u8::try_from(n & 7).map_err(error)?,
            u8::try_from((n >> 2) & 7).map_err(error)?,
            u8::try_from((n >> 4) & 7).map_err(error)?,
        ],
        packet_flags: [v * 0x0001_0101, v * 31, v * 65537, !v],
        tlvs: v * 257,
        offsets: (n & 4 != 0).then_some(RxOffsets {
            packet: n * 13,
            header: n * 17,
            mpdu_end: n * 19,
            mpdu_start: n * 23,
            msdu_end: n * 29,
            msdu_start: n * 31,
            attention: n * 37,
        }),
        compact: (n & 8 != 0).then_some(CompactMasks {
            mpdu_start: (n + 1) * 31,
            mpdu_end: u8::try_from(n & 7).map_err(error)?,
            msdu_end: (v + 1) * 257,
        }),
        drop_threshold: (n & 16 != 0).then_some(n * 3),
        logs: [n & 1 != 0, n & 2 != 0, n & 128 != 0],
        packet_tlv_offset: (n & 32 != 0).then_some(n * 61),
        monitor_enabled: n & 64 == 0,
    })
}
