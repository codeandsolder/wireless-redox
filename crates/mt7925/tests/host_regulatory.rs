// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mt7925::{
    capability::Capabilities,
    clc::Environment,
    host_regulatory::{self, BoardLimit, ChannelSnapshot, Domain, Error, Snapshot},
    power::{Density, Rates, SKU_LEN},
    profile::{BandLimit, Limits, Modes, Profile, Role, Roles, Width},
    regulatory::{Access, HostChannel, flags},
};

const DOMAIN: Domain = Domain {
    environment: Environment::Any,
    unii: 0x1f,
    eht: true,
    world_fallback: false,
};
const BOARD: BoardLimit<'static> = BoardLimit {
    access: Access::Initiate,
    conducted: 44,
    sar: 36,
    user: 38,
    antenna_gain: 6,
    eirp_gain: 10,
    rates: None,
    spreading: None,
};

fn profile(bands: [Option<BandLimit>; 3]) -> Result<Profile, String> {
    let bytes = [
        3, 0, 0, 0, 7, 0, 10, 0, 2, 1, 2, 3, 4, 5, 8, 0, 17, 0, 1, 1, 1, 3, 2, 1, 1, 1, 1, 1, 3, 1,
        1, 24, 0, 5, 0, 1,
    ];
    let caps = Capabilities::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    Profile::new(
        caps,
        Limits {
            roles: Roles::one(Role::Station),
            bands,
            streams: 1,
            random_scan: false,
        },
    )
    .map_err(|error| format!("{error:?}"))
}

const LIMIT: BandLimit = BandLimit {
    width: Width::Mhz160,
    modes: Modes::ALL,
    power_dbm: 23,
};

fn inventory(profile: Profile) -> Vec<ChannelSnapshot> {
    profile
        .bands()
        .flat_map(wireless_mt7925::profile::BandProfile::channels)
        .map(|channel| ChannelSnapshot {
            channel,
            flags: 0,
            power_dbm: 23,
            reg_power_dbm: 20,
            antenna_gain_dbi: 3,
            dfs_state: 0,
            psd_dbm_mhz: 0,
        })
        .collect()
}

const fn snapshot(channels: &[ChannelSnapshot]) -> Snapshot<'_> {
    Snapshot {
        country: Some(*b"PL"),
        country_ie_environment: 0,
        channels,
    }
}

#[test]
fn complete_reordered_inventory_and_power_limits() -> Result<(), String> {
    let profile = profile([Some(LIMIT); 3])?;
    let mut rows = inventory(profile);
    rows.reverse();
    let mut output = vec![host_regulatory::empty(); rows.len()];
    let policy = host_regulatory::resolve(
        profile,
        DOMAIN,
        snapshot(&rows),
        |_| Some(BOARD),
        &mut output,
    )
    .map_err(|error| format!("{error:?}"))?;
    assert_eq!(policy.channels.len(), 101);
    assert_eq!(policy.streams, 1);
    for (row, host) in rows.iter().zip(policy.channels) {
        assert_eq!(row.channel, host.channel);
        assert_eq!(host.limit, 30);
        assert_eq!(
            host.access,
            if row.channel.band == Band::Ghz6 {
                Access::Client
            } else {
                Access::Initiate
            }
        );
        assert_eq!(
            host.width,
            if row.channel.band == Band::Ghz2 {
                Width::Mhz40
            } else {
                Width::Mhz160
            }
        );
    }
    Ok(())
}

fn resolve_one(
    mut row: ChannelSnapshot,
    domain: Domain,
    board: Option<BoardLimit<'_>>,
) -> Result<HostChannel<'_>, String> {
    let profile = profile([None, Some(LIMIT), None])?;
    let mut rows = inventory(profile);
    row.channel = rows[0].channel;
    rows[0] = row;
    let mut output = vec![host_regulatory::empty(); rows.len()];
    host_regulatory::resolve(profile, domain, snapshot(&rows), |_| board, &mut output)
        .map_err(|error| format!("{error:?}"))?;
    Ok(output[0])
}

const fn base() -> ChannelSnapshot {
    ChannelSnapshot {
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
        flags: 0,
        power_dbm: 23,
        reg_power_dbm: 20,
        antenna_gain_dbi: 3,
        dfs_state: 0,
        psd_dbm_mhz: -5,
    }
}

#[test]
fn dfs_environment_and_gain_are_independent() -> Result<(), String> {
    for (bits, dfs, expected) in [
        (0, 0, Access::Initiate),
        (flags::NO_IR, 0, Access::Client),
        (flags::RADAR, 0, Access::Client),
        (flags::RADAR, 1, Access::Listen),
        (flags::RADAR, 2, Access::Initiate),
        (flags::RADAR, 3, Access::Listen),
        (flags::INDOOR_ONLY, 0, Access::Listen),
        (flags::DISABLED, 0, Access::Listen),
        (flags::NO_20, 0, Access::Listen),
    ] {
        let host = resolve_one(
            ChannelSnapshot {
                flags: bits,
                dfs_state: dfs,
                ..base()
            },
            DOMAIN,
            Some(BOARD),
        )?;
        assert_eq!(host.access, expected);
    }
    let indoor = Domain {
        environment: Environment::Indoor,
        ..DOMAIN
    };
    assert_eq!(
        resolve_one(
            ChannelSnapshot {
                flags: flags::INDOOR_ONLY,
                ..base()
            },
            indoor,
            Some(BOARD)
        )?
        .access,
        Access::Initiate
    );
    assert_eq!(
        resolve_one(
            ChannelSnapshot {
                antenna_gain_dbi: 2,
                ..base()
            },
            DOMAIN,
            Some(BOARD)
        )?
        .access,
        Access::Listen
    );
    assert_eq!(
        resolve_one(
            ChannelSnapshot {
                antenna_gain_dbi: 0,
                ..base()
            },
            DOMAIN,
            Some(BOARD)
        )?
        .limit,
        30
    );
    assert_eq!(resolve_one(base(), DOMAIN, None)?.access, Access::Listen);
    Ok(())
}

#[test]
fn power_bounds_and_qualified_spectral_envelopes() -> Result<(), String> {
    for (board, expected) in [
        (BoardLimit { sar: 20, ..BOARD }, 20),
        (BoardLimit { user: -4, ..BOARD }, -4),
        (
            BoardLimit {
                conducted: 12,
                ..BOARD
            },
            12,
        ),
        (
            BoardLimit {
                eirp_gain: 50,
                ..BOARD
            },
            -10,
        ),
    ] {
        assert_eq!(resolve_one(base(), DOMAIN, Some(board))?.limit, expected);
    }
    assert_eq!(
        resolve_one(
            base(),
            DOMAIN,
            Some(BoardLimit {
                sar: i8::MIN,
                ..BOARD
            })
        )?
        .access,
        Access::Listen
    );
    assert_eq!(
        resolve_one(
            base(),
            DOMAIN,
            Some(BoardLimit {
                eirp_gain: i16::MAX,
                ..BOARD
            })
        )?
        .access,
        Access::Listen
    );
    assert_eq!(
        resolve_one(
            ChannelSnapshot {
                power_dbm: 10,
                reg_power_dbm: 30,
                ..base()
            },
            DOMAIN,
            Some(BOARD)
        )?
        .limit,
        20
    );
    let mut spread = Rates::uniform(0);
    spread.he[0] = [6; 12];
    spread.eht[15] = [24; 16];
    let row = ChannelSnapshot {
        flags: flags::PSD,
        ..base()
    };
    let scalar = resolve_one(row, DOMAIN, Some(BOARD))?
        .density
        .ok_or("PSD scalar")?;
    let mut limits = [40; SKU_LEN];
    scalar.restrict(Band::Ghz5, &mut limits);
    assert_eq!(limits, [-20; SKU_LEN]);
    let density = resolve_one(
        row,
        DOMAIN,
        Some(BoardLimit {
            spreading: Some(&spread),
            ..BOARD
        }),
    )?
    .density
    .ok_or("PSD envelope")?;
    let mut limits = [40; SKU_LEN];
    density.restrict(Band::Ghz5, &mut limits);
    assert_eq!(&limits[109..121], &[-14; 12]);
    assert_eq!(&limits[433..], &[4; 16]);
    assert_eq!(&limits[0..109], &[-20; 109]);
    assert!(Density::new(-128, None).is_none());
    assert!(Density::new(0, Some(&Rates::uniform(-1))).is_none());
    assert!(Density::new(0, Some(&Rates::uniform(51))).is_none());
    Ok(())
}

#[test]
fn invalid_snapshot_cannot_publish_partial_policy() -> Result<(), String> {
    let profile = profile([Some(LIMIT), None, None])?;
    let rows = inventory(profile);
    let mut output = vec![host_regulatory::empty(); rows.len()];
    for country in [None, Some(*b"pL"), Some(*b"1A")] {
        assert!(matches!(
            host_regulatory::resolve(
                profile,
                DOMAIN,
                Snapshot {
                    country,
                    ..snapshot(&rows)
                },
                |_| Some(BOARD),
                &mut output
            ),
            Err(Error::Domain)
        ));
    }
    for domain in [
        Domain {
            unii: 0xff,
            ..DOMAIN
        },
        Domain {
            world_fallback: true,
            ..DOMAIN
        },
    ] {
        assert!(matches!(
            host_regulatory::resolve(
                profile,
                domain,
                snapshot(&rows),
                |_| Some(BOARD),
                &mut output
            ),
            Err(Error::Domain)
        ));
    }
    let mut duplicate = rows.clone();
    duplicate[1] = duplicate[0];
    assert!(matches!(
        host_regulatory::resolve(
            profile,
            DOMAIN,
            snapshot(&duplicate),
            |_| Some(BOARD),
            &mut output
        ),
        Err(Error::Inventory)
    ));
    let mut foreign = rows.clone();
    foreign[1].channel = Channel {
        band: Band::Ghz5,
        number: 36,
    };
    assert!(matches!(
        host_regulatory::resolve(
            profile,
            DOMAIN,
            snapshot(&foreign),
            |_| Some(BOARD),
            &mut output
        ),
        Err(Error::Inventory)
    ));
    let shorter = &rows[..rows.len() - 1];
    assert!(matches!(
        host_regulatory::resolve(
            profile,
            DOMAIN,
            snapshot(shorter),
            |_| Some(BOARD),
            &mut output
        ),
        Err(Error::Output)
    ));
    assert!(matches!(
        host_regulatory::resolve(
            profile,
            DOMAIN,
            snapshot(shorter),
            |_| Some(BOARD),
            &mut output[..shorter.len()]
        ),
        Err(Error::Inventory)
    ));
    Ok(())
}

#[test]
fn country_ie_is_not_indoor_evidence() -> Result<(), String> {
    let profile = profile([None, Some(LIMIT), None])?;
    let mut rows = inventory(profile);
    rows[0].flags = flags::INDOOR_ONLY;
    let mut output = vec![host_regulatory::empty(); rows.len()];
    let input = Snapshot {
        country_ie_environment: 1,
        ..snapshot(&rows)
    };
    let policy = host_regulatory::resolve(profile, DOMAIN, input, |_| Some(BOARD), &mut output)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(policy.environment, Environment::Any);
    assert_eq!(policy.channels[0].access, Access::Listen);
    let outdoor = Domain {
        environment: Environment::Outdoor,
        ..DOMAIN
    };
    assert!(matches!(
        host_regulatory::resolve(profile, outdoor, input, |_| Some(BOARD), &mut output),
        Err(Error::Domain)
    ));
    Ok(())
}
