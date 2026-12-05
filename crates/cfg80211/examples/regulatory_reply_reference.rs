// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::io::{self, Write};
use wireless_cfg80211::{
    dispatch::replies::{
        Encoding, RegBandwidth, RegChange, RegChangeCommand, RegDevice, RegDomain, RegInitiator,
        RegReply, RegRule, RegScope,
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, Link, Profile, Radio, Wiphy, WiphyId,
        capability::{Common, Role},
    },
    regulatory::{Classes, DfsRegion, Limits, PowerClass, Restrictions, Rule, Source},
};
fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn emit(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    for b in bytes {
        write!(output, "{b:02x}")?;
    }
    writeln!(output)
}
fn main() -> Result<(), String> {
    let ns = NonZeroU64::MIN;
    let profile = Profile {
        radios: &[Radio {
            id: ns,
            common: Common {
                roles: Role::Station.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: true,
            },
            frequencies: &[FrequencyRange {
                low: 2_400_000,
                high: 2_500_000,
            }],
            combinations: &[],
        }],
        software_roles: 0,
        combinations: &[],
    };
    let mut authority = checked(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [None::<Interface>; 1],
        [None::<Link>; 1],
    ))?;
    let mut registry = authority.registry();
    let wiphy = checked(registry.reserve_wiphy(ns, profile))?;
    checked(registry.publish_wiphy(wiphy))?;
    let mut output = io::BufWriter::new(io::stdout().lock());
    events(wiphy, &mut output)?;
    domains(wiphy, &mut output)?;
    checked(output.flush())
}

const COUNTRIES: [[u8; 2]; 4] = [*b"00", *b"99", *b"98", *b"PL"];

fn events(wiphy: WiphyId, output: &mut impl Write) -> Result<(), String> {
    let mut bytes = [0; 512];
    for alpha2 in COUNTRIES {
        for intersect in [false, true] {
            for initiator in [
                RegInitiator::Core,
                RegInitiator::User,
                RegInitiator::Driver,
                RegInitiator::CountryIe,
            ] {
                for device in [
                    None,
                    None,
                    Some(RegDevice {
                        wiphy,
                        self_managed: false,
                    }),
                    Some(RegDevice {
                        wiphy,
                        self_managed: true,
                    }),
                ] {
                    for command in [RegChangeCommand::Global, RegChangeCommand::Wiphy] {
                        let event = checked(
                            RegChange {
                                command,
                                initiator,
                                alpha2,
                                intersect,
                                device,
                            }
                            .event(Encoding::new(&mut bytes, 0, false)),
                        )?;
                        checked(emit(output, &bytes[..event.length]))?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn domains(wiphy: WiphyId, output: &mut impl Write) -> Result<(), String> {
    let mut bytes = [0; 512];
    for (alpha, alpha2) in COUNTRIES.into_iter().enumerate() {
        for dfs_region in [
            DfsRegion::Unset,
            DfsRegion::Fcc,
            DfsRegion::Etsi,
            DfsRegion::Jp,
        ] {
            for flags in 0..32u32 {
                let mut restrictions = Restrictions::NONE;
                let mut wire_flags = 1 << 11;
                if flags & 4 != 0 {
                    restrictions = restrictions.union(Restrictions::NO_160);
                    wire_flags |= 1 << 16;
                }
                if flags & 8 != 0 {
                    restrictions = restrictions.union(Restrictions::NO_80);
                    wire_flags |= 1 << 15;
                }
                if flags & 16 != 0 {
                    wire_flags |= 1 << 20;
                }
                let raw = [0u32, 1].map(|i| Rule {
                    start_khz: 5_000_000 + i * 80_000,
                    end_khz: 5_080_000 + i * 80_000,
                    max_bw_khz: if flags & (1 << i) != 0 { 40_000 } else { 0 },
                    auto_bw: true,
                    classes: Classes::one(PowerClass::Legacy),
                    restrictions,
                    limits: Limits::default(),
                    cac_ms: 0,
                    wmm: None,
                });
                let source = Source::ordered(&raw);
                let mut rules = Vec::new();
                for (i, rule) in raw.into_iter().enumerate() {
                    let idx = checked(u32::try_from(i))?;
                    let psd = checked(i8::try_from(
                        -32 + checked(i32::try_from(alpha))? * 16 + checked(i32::try_from(i))?,
                    ))?;
                    rules.push(RegRule {
                        flags: wire_flags,
                        start_khz: rule.start_khz,
                        end_khz: rule.end_khz,
                        bandwidth: checked(RegBandwidth::from_source(
                            source,
                            i,
                            PowerClass::Legacy,
                        ))?,
                        gain_mbi: 600 + idx * 100,
                        eirp_mbm: 2300 + idx * 100,
                        cac_ms: if dfs_region == DfsRegion::Unset {
                            0
                        } else {
                            60_000
                        },
                        psd_dbm_mhz: (flags & 16 != 0).then_some(psd),
                    });
                }
                for scope in [
                    RegScope::Global { cell_hint: false },
                    RegScope::Global { cell_hint: true },
                    RegScope::Inherited(wiphy),
                    RegScope::Private(RegDevice {
                        wiphy,
                        self_managed: false,
                    }),
                    RegScope::Private(RegDevice {
                        wiphy,
                        self_managed: true,
                    }),
                ] {
                    for mode in [RegReply::Single, RegReply::Dump] {
                        if matches!(scope, RegScope::Inherited(_)) && mode == RegReply::Dump {
                            continue;
                        }
                        let n = checked(
                            RegDomain {
                                alpha2,
                                dfs_region,
                                rules: &rules,
                                scope,
                            }
                            .encode(mode, Encoding::new(&mut bytes, 0, false)),
                        )?;
                        checked(emit(output, &bytes[..n]))?;
                    }
                }
            }
        }
    }
    Ok(())
}
