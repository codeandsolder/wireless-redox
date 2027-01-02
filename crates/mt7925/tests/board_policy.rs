// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/wyse.rs"]
mod wyse;

use core::num::NonZeroU64;
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mt7925::{
    board_policy::{Board, Digests, Error, Identity, Installation, Power, PowerRange},
    capability::Capabilities,
    clc::{Clc, Country, Environment},
    eeprom::Encapsulation,
    host_regulatory,
    profile::{BandLimit, Limits, Modes, Profile, Role, Roles, Width},
    regulatory::{Access, flags},
};
use wyse::{STOCK, Workspace};

fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

fn caps() -> Result<Capabilities, String> {
    checked(Capabilities::parse(&[
        4, 0, 0, 0, 7, 0, 10, 0, 2, 1, 2, 3, 4, 5, 8, 0, 17, 0, 1, 1, 1, 3, 2, 1, 1, 1, 1, 1, 3, 1,
        1, 24, 0, 5, 0, 1, 0x20, 0, 12, 0, 0x20, 0, 0, 0, 0, 0, 0, 0,
    ]))
}

// Compact synthetic CLC records. These are not Wyse installation evidence.
fn clc_bytes(mask: u8, blocked_eht: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut power = [0; 27];
    power[0] = 1;
    power[4..8].copy_from_slice(&24u32.to_le_bytes());
    power[8..12].copy_from_slice(&3u32.to_le_bytes());
    power[16..24].copy_from_slice(&[b'P', b'L', b'A', b'B', 1, mask, 0, 0]);
    let mut eht = [0; 16];
    eht[0] = 1;
    eht[4..6].copy_from_slice(if blocked_eht { b"PL" } else { b"US" });
    let mut reg = [0; 68];
    reg[..2].copy_from_slice(b"PL");
    reg[2] = 1;
    reg[4] = 1;
    reg[8] = 1;
    for (index, data) in [(0, power.as_slice()), (1, &power), (2, &eht), (3, &reg)] {
        let mut header = [0; 16];
        header[..4]
            .copy_from_slice(&(u32::try_from(data.len()).unwrap_or_default() + 16).to_le_bytes());
        header[4] = index;
        header[5] = 2;
        if index < 2 {
            header[6] = 255;
            header[7] = 1;
            header[8] = 1;
        } else {
            header[6] = 1;
        }
        out.extend(header);
        out.extend(data);
    }
    out
}

fn installation(ranges: &[PowerRange]) -> Result<Installation<&[PowerRange]>, String> {
    Ok(Installation {
        country: checked(Country::new(*b"PL"))?,
        environment: Environment::Indoor,
        expires_ms: 10_000,
        reference: None,
        ranges,
    })
}

fn board(ranges: &[PowerRange]) -> Result<Board<&[PowerRange]>, String> {
    let bytes = clc_bytes(2, false);
    checked(Board::new(
        Identity::WYSE,
        caps()?,
        Digests::WYSE,
        Some(checked(Clc::parse(
            &bytes,
            Encapsulation::from_hardware_type(1),
        ))?),
        installation(ranges)?,
        0,
    ))
}

const FRONTEND: Limits = Limits {
    roles: Roles::one(Role::Station),
    bands: [Some(BandLimit {
        width: Width::Mhz160,
        modes: Modes::ALL,
        power_dbm: 23,
    }); 3],
    streams: 2,
    random_scan: false,
};
const POWER: Power = Power {
    access: Access::Initiate,
    conducted: 44,
    sar: 36,
    user: 38,
    antenna_gain: 4,
    eirp_gain: 6,
};
const fn ch(band: Band, number: u16) -> Channel {
    Channel { band, number }
}

fn request(
    policy: rf::Policy<'_>,
    board: Board<&[PowerRange]>,
    channel: Channel,
    operation: rf::Operation,
) -> Result<Option<i32>, String> {
    let def = checked(rf::ChannelDef::new(
        channel,
        rf::Width::Mhz20,
        channel.frequency_khz().ok_or("frequency")?,
        None,
        0,
    ))?;
    request_def(policy, board, def, operation, 0)
}

fn request_def(
    policy: rf::Policy<'_>,
    board: Board<&[PowerRange]>,
    def: rf::ChannelDef,
    operation: rf::Operation,
    now: u64,
) -> Result<Option<i32>, String> {
    let history = rf::History::fresh(
        NonZeroU64::MIN,
        now,
        vec![rf::DfsSlot::empty(); policy.channels.len()],
    )
    .map_err(|(e, _)| format!("{e:?}"))?;
    let mut authority = rf::Authority::start(
        rf::Resources {
            history,
            policy,
            grants: [rf::GrantSlot::empty(); 1],
            networks: [rf::NetworkSlot::empty(); 1],
        },
        now,
    )
    .map_err(|(e, _)| format!("{e:?}"))?;
    let grant = checked(authority.owner().request(
        rf::Request {
            channel: def,
            operation,
            phy: rf::Phy::He,
            power: board.power(def).or(Some(rf::PowerEvidence::Measured {
                eirp_gain: 0,
                antenna_gain: 0,
                spectral_spreading: 0,
            })),
            expires_ms: now + 5000,
        },
        now,
    ))?;
    Ok(grant.admission.conducted_mbm)
}

#[test]
fn no_installation_evidence_never_grants_tx() -> Result<(), String> {
    let board = board(&[])?;
    let profile = checked(Profile::new(caps()?, board.profile_limits(FRONTEND)))?;
    let mut ws = Workspace::new(profile, &board);
    let r = checked(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
    assert_eq!(r.snapshot.channels.len(), 101);
    let mut out = vec![host_regulatory::empty(); 101];
    let native = checked(host_regulatory::resolve(
        profile,
        r.domain,
        r.snapshot,
        |c| board.limit(c),
        &mut out,
    ))?;
    assert!(
        native
            .channels
            .iter()
            .all(|c| c.access == Access::Listen && c.limit == -127)
    );
    let c = ch(Band::Ghz2, 1);
    assert_eq!(
        request(
            r.shared,
            board,
            c,
            rf::Operation::Listen(rf::PowerClass::Legacy)
        )?,
        None
    );
    assert!(
        request(
            r.shared,
            board,
            c,
            rf::Operation::Initiate(rf::PowerClass::Legacy)
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn independent_country_limits_and_complete_channel_coverage() -> Result<(), String> {
    let ranges = [
        PowerRange {
            start_khz: 2_400_000,
            end_khz: 2_483_500,
            power: POWER,
        },
        PowerRange {
            start_khz: 5_725_000,
            end_khz: 5_875_000,
            power: POWER,
        },
    ];
    let board = board(&ranges)?;
    let profile = checked(Profile::new(caps()?, board.profile_limits(FRONTEND)))?;
    let mut ws = Workspace::new(profile, &board);
    let r = checked(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
    let mut out = vec![host_regulatory::empty(); 101];
    let native = checked(host_regulatory::resolve(
        profile,
        r.domain,
        r.snapshot,
        |c| board.limit(c),
        &mut out,
    ))?;
    for (c, limit) in [(ch(Band::Ghz2, 1), 34), (ch(Band::Ghz5, 149), 20)] {
        let row = native
            .channels
            .iter()
            .find(|row| row.channel == c)
            .ok_or("channel")?;
        assert_eq!((row.access, row.limit), (Access::Initiate, limit));
        assert_eq!(
            request(
                r.shared,
                board,
                c,
                rf::Operation::Initiate(rf::PowerClass::Legacy)
            )?,
            Some(i32::from(limit) * 50)
        );
    }
    for c in [ch(Band::Ghz2, 14), ch(Band::Ghz5, 144), ch(Band::Ghz6, 97)] {
        assert_ne!(
            r.snapshot
                .channels
                .iter()
                .find(|row| row.channel == c)
                .ok_or("channel")?
                .flags
                & flags::DISABLED,
            0
        );
    }
    Ok(())
}

#[test]
fn evidence_gaps_expiry_and_firmware_identity() -> Result<(), String> {
    let ranges = [
        PowerRange {
            start_khz: 2_402_000,
            end_khz: 2_411_999,
            power: POWER,
        },
        PowerRange {
            start_khz: 2_412_000,
            end_khz: 2_422_000,
            power: POWER,
        },
    ];
    let board = board(&ranges)?;
    assert!(board.limit(ch(Band::Ghz2, 1)).is_none());
    let bytes = clc_bytes(0, true);
    let clc = Some(checked(Clc::parse(
        &bytes,
        Encapsulation::from_hardware_type(1),
    ))?);
    let i = installation(&[])?;
    assert!(matches!(
        Board::new(
            Identity {
                subsystem_device: 0,
                ..Identity::WYSE
            },
            caps()?,
            Digests::WYSE,
            clc,
            i,
            0
        ),
        Err(Error::Identity)
    ));
    assert!(matches!(
        Board::new(
            Identity::WYSE,
            caps()?,
            Digests {
                ram: [0; 32],
                ..Digests::WYSE
            },
            clc,
            i,
            0
        ),
        Err(Error::Firmware)
    ));
    assert!(matches!(
        Board::new(Identity::WYSE, caps()?, Digests::WYSE, None, i, 0),
        Err(Error::Firmware)
    ));
    assert!(matches!(
        Board::new(Identity::WYSE, caps()?, Digests::WYSE, clc, i, i.expires_ms),
        Err(Error::Installation)
    ));
    let narrowed = checked(Board::new(
        Identity::WYSE,
        caps()?,
        Digests::WYSE,
        clc,
        i,
        0,
    ))?;
    assert_eq!(narrowed.domain().unii, 0);
    assert!(!narrowed.domain().eht);
    Ok(())
}

#[test]
fn shared_and_native_reject_unqualified_bonded_spectrum() -> Result<(), String> {
    let ranges = [PowerRange {
        start_khz: 5_945_000,
        end_khz: 6_425_000,
        power: POWER,
    }];
    let bytes = clc_bytes(0, false);
    let clc = Some(checked(Clc::parse(
        &bytes,
        Encapsulation::from_hardware_type(1),
    ))?);
    let board = checked(Board::new(
        Identity::WYSE,
        caps()?,
        Digests::WYSE,
        clc,
        installation(&ranges)?,
        0,
    ))?;
    let profile = checked(Profile::new(caps()?, board.profile_limits(FRONTEND)))?;
    let mut ws = Workspace::new(profile, &board);
    let r = checked(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
    let primary = ch(Band::Ghz6, 1);
    let wide = checked(rf::ChannelDef::new(
        primary,
        rf::Width::Mhz80,
        5_985_000,
        None,
        0,
    ))?;
    assert!(
        r.snapshot
            .channels
            .iter()
            .filter(|row| row.channel.band == Band::Ghz6)
            .all(|row| row.flags & flags::DISABLED != 0)
    );
    assert!(
        request_def(
            r.shared,
            board,
            wide,
            rf::Operation::Listen(rf::PowerClass::Lpi),
            0
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn frontend_and_expiry_constrain_shared_authority() -> Result<(), String> {
    let ranges = [PowerRange {
        start_khz: 2_400_000,
        end_khz: 2_483_500,
        power: POWER,
    }];
    let board = board(&ranges)?;
    let limit = BandLimit {
        width: Width::Mhz40,
        modes: Modes::ALL,
        power_dbm: 8,
    };
    let profile = checked(Profile::new(
        caps()?,
        board.profile_limits(Limits {
            bands: [Some(limit), None, None],
            ..FRONTEND
        }),
    ))?;
    let mut ws = Workspace::new(profile, &board);
    let r = checked(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
    let mut out = vec![host_regulatory::empty(); 14];
    let native = checked(host_regulatory::resolve(
        profile,
        r.domain,
        r.snapshot,
        |c| board.limit(c),
        &mut out,
    ))?;
    let c = ch(Band::Ghz2, 1);
    let row = native
        .channels
        .iter()
        .find(|row| row.channel == c)
        .ok_or("channel")?;
    assert_eq!((row.access, row.limit), (Access::Initiate, 16));
    let def = checked(rf::ChannelDef::new(c, rf::Width::Mhz20, 2_412_000, None, 0))?;
    assert_eq!(
        request_def(
            r.shared,
            board,
            def,
            rf::Operation::Initiate(rf::PowerClass::Legacy),
            0
        )?,
        Some(800)
    );
    assert!(
        request_def(
            r.shared,
            board,
            def,
            rf::Operation::Initiate(rf::PowerClass::Legacy),
            10_000
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn indoor_only_channels_remain_visible_to_passive_scan() -> Result<(), String> {
    let bytes = clc_bytes(2, false);
    let clc = checked(Clc::parse(&bytes, Encapsulation::from_hardware_type(1)))?;
    let ranges = [PowerRange {
        start_khz: 5_150_000,
        end_khz: 5_250_000,
        power: POWER,
    }];
    for environment in [Environment::Any, Environment::Outdoor] {
        let board = checked(Board::new(
            Identity::WYSE,
            caps()?,
            Digests::WYSE,
            Some(clc),
            Installation {
                environment,
                ..installation(&ranges)?
            },
            0,
        ))?;
        let profile = checked(Profile::new(caps()?, board.profile_limits(FRONTEND)))?;
        let mut ws = Workspace::new(profile, &board);
        let r = checked(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
        let c = ch(Band::Ghz5, 36);
        let mut out = vec![host_regulatory::empty(); r.snapshot.channels.len()];
        let native = checked(host_regulatory::resolve(
            profile,
            r.domain,
            r.snapshot,
            |c| board.limit(c),
            &mut out,
        ))?;
        let row = native
            .channels
            .iter()
            .find(|row| row.channel == c)
            .ok_or("missing channel 36")?;
        assert_eq!(row.flags & flags::DISABLED, 0);
        assert_ne!(row.flags & flags::INDOOR_ONLY, 0);
        assert_eq!(row.access, Access::Listen);
        assert_eq!(
            request(
                r.shared,
                board,
                c,
                rf::Operation::Listen(rf::PowerClass::Legacy)
            )?,
            None
        );
        assert!(
            request(
                r.shared,
                board,
                c,
                rf::Operation::Initiate(rf::PowerClass::Legacy)
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn imported_owned_ranges_constrain_real_board_after_source_is_gone() -> Result<(), String> {
    use wireless_mt7925::board_policy::record::Record;
    let installation = {
        let source = String::from(
            "wireless-redox-wyse-installation-v1\nPL indoor 10000 20000\n\
             2400000 2422000 initiate 44 36 38 4 6\n",
        );
        let record = checked(Record::parse(source.as_bytes()))?;
        let ranges = checked(record.ranges().collect::<Result<Vec<_>, _>>())?;
        checked(record.install(ranges, 12_000, 2_000))?
    };
    let bytes = clc_bytes(2, false);
    let board = checked(Board::new(
        Identity::WYSE,
        caps()?,
        Digests::WYSE,
        Some(checked(Clc::parse(
            &bytes,
            Encapsulation::from_hardware_type(1),
        ))?),
        installation,
        2_001,
    ))?;
    let profile = checked(Profile::new(caps()?, board.profile_limits(FRONTEND)))?;
    let mut ws = Workspace::new(profile, &board);
    let resolved = checked(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
    let mut out = vec![host_regulatory::empty(); 101];
    let native = checked(host_regulatory::resolve(
        profile,
        resolved.domain,
        resolved.snapshot,
        |c| board.limit(c),
        &mut out,
    ))?;
    for (number, expected) in [
        (1, Access::Initiate),
        (2, Access::Listen),
        (6, Access::Listen),
    ] {
        let row = native
            .channels
            .iter()
            .find(|row| row.channel == ch(Band::Ghz2, number))
            .ok_or("missing channel")?;
        assert_eq!(row.access, expected);
    }
    assert_eq!(board.expires_ms(), 10_000);
    assert_eq!(resolved.shared.expires_ms, 10_000);
    Ok(())
}

fn stock_board(caps: Capabilities) -> Result<Board<&'static [PowerRange]>, String> {
    calibrated_board(STOCK, caps)
}

fn calibrated_board(
    input: &str,
    caps: Capabilities,
) -> Result<Board<&'static [PowerRange]>, String> {
    let record = checked(wireless_mt7925::board_policy::record::Record::parse(
        input.as_bytes(),
    ))?;
    let installation = checked(record.install(&[] as &[PowerRange], 100, 0))?;
    let bytes = clc_bytes(2, false);
    checked(Board::new(
        Identity::WYSE,
        caps,
        Digests::WYSE,
        Some(checked(Clc::parse(
            &bytes,
            Encapsulation::from_hardware_type(1),
        ))?),
        installation,
        0,
    ))
}

#[test]
fn stock_reference_binds_one_radio_and_one_calibration() -> Result<(), String> {
    use wireless_mt7925::board_policy::record::Record;
    for invalid in [
        STOCK.replace("indoor", "unknown"),
        STOCK.replace("indoor", "outdoor"),
        STOCK.replace("2412", "2437"),
        STOCK.replace("2412", "5180"),
        STOCK.replace("HE20", "HE40"),
        STOCK.replace("3 3", "1 3"),
        STOCK.replace("02:01", "03:01"),
        STOCK.replace("19 25", "19 26"),
        format!("{STOCK}2402000 2422000 client 20 20 20 0 0\n"),
    ] {
        assert!(Record::parse(invalid.as_bytes()).is_err());
    }
    let record = checked(Record::parse(STOCK.as_bytes()))?;
    assert!(record.install(&[], 10100, 0).is_err());
    let mut other = caps()?;
    other.mac = Some([2, 1, 2, 3, 4, 6]);
    assert!(stock_board(other).is_err());
    other.mac = None;
    assert!(stock_board(other).is_err());
    Ok(())
}

#[test]
fn stock_sku_and_shared_grant_require_the_same_twenty_mhz_client() -> Result<(), String> {
    check_client(STOCK, ch(Band::Ghz2, 1), 22, 26, [13, 19, 25, 26])?;
    let five = "wireless-redox-wyse-stock-v1\nPL indoor 100 10100\n5180 HE20 3 3 02:01:02:03:04:05\n37 25 26 26 9 15 21 26\n";
    assert!(calibrated_board(&five.replace("5180", "2412"), caps()?).is_err());
    assert!(calibrated_board(&five.replace("5180", "5200"), caps()?).is_err());
    check_client(five, ch(Band::Ghz5, 36), 127, 25, [9, 15, 21, 26])
}

fn check_client(
    record: &str,
    primary: Channel,
    cck: i8,
    ofdm: i8,
    he: [i8; 4],
) -> Result<(), String> {
    let board = calibrated_board(record, caps()?)?;
    let profile = checked(Profile::new(caps()?, board.profile_limits(FRONTEND)))?;
    let mut ws = Workspace::new(profile, &board);
    let r = checked(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
    let mut out = vec![host_regulatory::empty(); r.snapshot.channels.len()];
    let native = checked(host_regulatory::resolve(
        profile,
        r.domain,
        r.snapshot,
        |c| board.limit(c),
        &mut out,
    ))?;
    let center = primary.frequency_khz().ok_or("no frequency")?;
    let mut clients = native
        .channels
        .iter()
        .filter(|row| row.access != Access::Listen);
    let row = clients.next().ok_or("no client")?;
    assert!(clients.next().is_none());
    assert_eq!(
        (row.channel, row.width, row.access, row.limit),
        (primary, Width::Mhz20, Access::Client, 26)
    );
    let sku = row.rates.ok_or("no SKU")?.encode(primary.band);
    assert_eq!(&sku[0..4], &[cck; 4]);
    assert_eq!(&sku[4..12], &[ofdm; 8]);
    assert_eq!(&sku[12..44], &[127; 32]);
    assert_eq!(&sku[44..52], &[26; 8]);
    assert_eq!(&sku[52..60], &[-127; 8]);
    assert_eq!(&sku[61..71], &[26; 10]);
    for (row, cap) in sku[109..157].as_chunks::<12>().0.iter().zip(he) {
        assert_eq!(row, &[cap; 12]);
    }
    assert!(sku[157..].iter().all(|&limit| limit == -127));
    let def = checked(rf::ChannelDef::new(
        primary,
        rf::Width::Mhz20,
        center,
        None,
        0,
    ))?;
    let bonded = checked(rf::ChannelDef::new(
        primary,
        rf::Width::Mhz40,
        center + 10_000,
        None,
        0,
    ))?;
    assert!(board.power(bonded).is_none());
    check_client_grant(r.shared, &board, def, row.limit)
}

#[test]
fn eighty_mhz_reference_bonds_components_only_under_channel_36() -> Result<(), String> {
    let record = "wireless-redox-wyse-stock-v1\nPL indoor 100 10100\n5180 HE80 3 3 02:01:02:03:04:05\n37 25 26 26 9 15 21 26 28 28 28 28 28\n";
    for invalid in [
        record.replace("HE80", "HE20"),
        record.replace("5180", "5200"),
        record.replace("28 28", "28 29"),
        record.replace("28 28 28 28 28", ""),
    ] {
        assert!(calibrated_board(&invalid, caps()?).is_err());
    }
    let board = calibrated_board(record, caps()?)?;
    let profile = checked(Profile::new(caps()?, board.profile_limits(FRONTEND)))?;
    let mut ws = Workspace::new(profile, &board);
    let r = checked(board.resolve(profile, &mut ws.native, &mut ws.radio, &mut ws.rules))?;
    let mut out = vec![host_regulatory::empty(); r.snapshot.channels.len()];
    let native = checked(host_regulatory::resolve(
        profile,
        r.domain,
        r.snapshot,
        |c| board.limit(c),
        &mut out,
    ))?;
    let primary = ch(Band::Ghz5, 36);
    let def = checked(rf::ChannelDef::new(
        primary,
        rf::Width::Mhz80,
        5_210_000,
        None,
        0,
    ))?;
    let mut active = Vec::new();
    for row in native
        .channels
        .iter()
        .filter(|row| row.access != Access::Listen)
    {
        active.push(row.channel.number);
        assert_eq!(row.width, Width::Mhz80);
        assert_eq!(row.limit, 28);
        assert_eq!(row.secondary_only, row.channel != primary);
        let rates = row.rates.ok_or("no bonded SKU")?;
        assert_eq!(rates.mcs, [[26; 10], [28; 10], [28; 10], [-127; 10]]);
        assert_eq!(rates.he, [9, 15, 21, 26, 28, 28, -127].map(|cap| [cap; 12]));
        let same_span = checked(rf::ChannelDef::new(
            row.channel,
            rf::Width::Mhz80,
            5_210_000,
            None,
            0,
        ))?;
        assert_eq!(board.power(same_span).is_some(), row.channel == primary);
    }
    assert_eq!(active, [36, 40, 44, 48]);
    for width in [rf::Width::Mhz20, rf::Width::Mhz40] {
        assert!(
            board
                .power(checked(def.primary_contiguous(width))?)
                .is_some()
        );
    }
    let too_wide = checked(rf::ChannelDef::new(
        primary,
        rf::Width::Mhz160,
        5_250_000,
        None,
        0,
    ))?;
    assert!(board.power(too_wide).is_none());
    check_client_grant(r.shared, &board, def, 28)
}

fn check_client_grant(
    policy: rf::Policy<'_>,
    board: &Board<&[PowerRange]>,
    def: rf::ChannelDef,
    limit: i8,
) -> Result<(), String> {
    let history = rf::History::fresh(
        NonZeroU64::MIN,
        0,
        vec![rf::DfsSlot::empty(); policy.channels.len()],
    )
    .map_err(|(e, _)| format!("{e:?}"))?;
    let mut authority = rf::Authority::start(
        rf::Resources {
            history,
            policy,
            grants: [rf::GrantSlot::empty(); 1],
            networks: [rf::NetworkSlot::empty(); 1],
        },
        0,
    )
    .map_err(|(e, _)| format!("{e:?}"))?;
    let mut owner = authority.owner();
    let mut request = rf::Request {
        channel: def,
        operation: rf::Operation::Initiate(rf::PowerClass::Legacy),
        phy: rf::Phy::He,
        power: board.power(def),
        expires_ms: 10_000,
    };
    assert!(owner.request(request, 0).is_err());
    let network = checked(owner.authorize_network(
        rf::NetworkEvidence {
            bssid: [2, 0, 0, 0, 0, 1],
            channel: def,
            class: rf::PowerClass::Legacy,
            limits: rf::Limits::default(),
            expires_ms: 5000,
        },
        1,
    ))?;
    request.operation = rf::Operation::Client(network);
    let grant = checked(owner.request(request, 2))?;
    assert_eq!(grant.admission.conducted_mbm, Some(i32::from(limit) * 50));
    assert_eq!(grant.admission.expires_ms, 5000);
    checked(owner.withdraw_network(network, 3))?;
    assert!(owner.validate(grant.ticket, true, 3).is_err());
    Ok(())
}

#[test]
fn discovery_never_advertises_station_authentication_without_a_reference() -> Result<(), String> {
    use wireless_cfg80211::nl80211::uapi as u;
    let passive = board(&[])?.frontend();
    let client = stock_board(caps()?)?.frontend();
    for frontend in [passive, client] {
        assert!(frontend.supports(u::NL80211_CMD_TRIGGER_SCAN));
        assert_eq!(frontend.limits().scan_ssids, 0);
        assert!(!frontend.supports(u::NL80211_CMD_CONNECT));
        assert!(!frontend.supports(u::NL80211_CMD_START_AP));
    }
    for command in [
        u::NL80211_CMD_AUTHENTICATE,
        u::NL80211_CMD_ASSOCIATE,
        u::NL80211_CMD_NEW_KEY,
        u::NL80211_CMD_CONTROL_PORT_FRAME,
    ] {
        assert!(!passive.supports(command));
        assert!(client.supports(command));
    }
    assert_eq!(passive.limits().ciphers, []);
    assert_eq!(passive.capabilities().features, 0);
    assert_ne!(client.capabilities().features & (1 << 5), 0);
    assert_eq!(client.limits().akms, &[0x000f_ac08]);
    Ok(())
}
