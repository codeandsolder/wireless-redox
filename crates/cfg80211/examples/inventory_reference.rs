// SPDX-License-Identifier: GPL-2.0-only
//! Compare qualified interface combinations with the pinned Linux evaluator.
use wireless_cfg80211::inventory::capability::{Combination, Limit, Limits, Role, Usage};

fn main() -> Result<(), &'static str> {
    let roles = Role::Station.bit() | Role::Ap.bit() | Role::P2pDevice.bit() | Role::Monitor.bit();
    let software = Role::Monitor.bit();
    let limits = Limits::new(&[
        Limit {
            roles: Role::Station.bit() | Role::Ap.bit(),
            max: 3,
        },
        Limit {
            roles: Role::P2pDevice.bit(),
            max: 1,
        },
    ])
    .ok_or("limits")?;
    for (channels, radar, regions, gcd) in [(2, 0, 0, 0), (1, 3, 0, 25), (1, 1, 6, 50)] {
        let c = Combination {
            limits,
            max_interfaces: 4,
            max_channels: channels,
            radar_widths: radar,
            radar_regions: regions,
            beacon_min_gcd: gcd,
            beacon_infra_match: false,
        };
        println!("{}", u8::from(c.valid(roles, software, false)));
        for sta in 0..=4 {
            for ap in 0..=4 {
                for p2p in 0..=2 {
                    for monitor in 0..=2 {
                        for used_channels in 0..=3 {
                            for widths in 0..=3 {
                                for region in 0..=3 {
                                    for (interval, different) in [
                                        (0, false),
                                        (10, true),
                                        (25, true),
                                        (50, true),
                                        (100, false),
                                    ] {
                                        let mut usage = Usage {
                                            channels: used_channels,
                                            radar_widths: widths,
                                            radar_region: 1 << region,
                                            beacon_gcd: interval,
                                            beacon_different: different,
                                            ..Usage::default()
                                        };
                                        usage.counts[Role::Station as usize] = sta;
                                        usage.counts[Role::Ap as usize] = ap;
                                        usage.counts[Role::P2pDevice as usize] = p2p;
                                        usage.counts[Role::Monitor as usize] = monitor;
                                        println!("{}", u8::from(c.allows(&usage, software)));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
