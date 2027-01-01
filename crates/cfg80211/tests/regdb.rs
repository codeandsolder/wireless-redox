// SPDX-License-Identifier: GPL-2.0-only
use wireless_cfg80211::regulatory::{
    DfsRegion, PowerClass, Restrictions,
    regdb::{Database, Error, Flags},
};

type Test = Result<(), Box<dyn std::error::Error>>;

// A small v20 database: two countries sharing the original WMM object,
// distinct collections and a shared legacy rule, with an independent 6 GHz
// rule. The offsets are word pointers, not byte offsets.
const FIXTURE: [u8; 104] = [
    b'R', b'G', b'D', b'B', 0, 0, 0, 20, b'0', b'0', 0, 5, b'P', b'L', 0, 7, 0, 0, 0, 0,
    // Collection 00 at 20, PL at 28.
    3, 1, 0, 0, 0, 9, 0, 0, 3, 2, 2, 0, 0, 9, 0, 13,
    // Rule at 36: 2400000..2483500, 40 MHz, 20 dBm, NO_IR.
    16, 8, 0x07, 0xd0, 0x00, 0x24, 0x9f, 0x00, 0x00, 0x25, 0xe5, 0x2c, 0x00, 0x00, 0x9c, 0x40,
    // Rule at 52: 5945000..6425000, 320 MHz, 23 dBm, indoor/DFS/AUTO_BW.
    20, 0x16, 0x08, 0xfc, 0x00, 0x5a, 0xb6, 0xa8, 0x00, 0x62, 0x09, 0xa8, 0x00, 0x04, 0xe2, 0x00,
    0x00, 0x3c, 0x00, 0x12, // WMM at 72, original PL regulatory record.
    0x23, 2, 0, 2, 0x34, 2, 0, 4, 0x4a, 3, 0, 6, 0x4a, 7, 0, 6, 0x23, 1, 0, 2, 0x34, 1, 0, 4, 0x46,
    3, 0, 6, 0x4a, 7, 0, 6,
];

fn check<T>(r: Result<T, Error>) -> Result<T, Box<dyn std::error::Error>> {
    r.map_err(|e| format!("{e:?}").into())
}

#[test]
fn country_rules_preserve_order_units_flags_and_wmm() -> Test {
    let db = check(Database::parse(&FIXTURE))?;
    assert_eq!(
        db.countries()
            .map(|r| r.map(|c| c.alpha2))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{e:?}"))?,
        [*b"00", *b"PL"]
    );
    let world = check(db.country(*b"00"))?.ok_or("world")?;
    let pl = check(db.country(*b"PL"))?.ok_or("PL")?;
    assert_eq!(world.dfs_region, DfsRegion::Unset);
    assert_eq!(pl.dfs_region, DfsRegion::Etsi);
    assert_eq!(world.len(), 1);
    assert_eq!(pl.len(), 2);
    assert!(check(db.country(*b"US"))?.is_none());

    let mut iter = pl.rules();
    let a = check(iter.next().ok_or("legacy rule")?)?;
    assert_eq!(a, check(world.rules().next().ok_or("world rule")?)?);
    assert_eq!(a.start_khz, 2_400_000);
    assert_eq!(a.end_khz, 2_483_500);
    assert_eq!(a.max_bw_khz, 40_000);
    assert_eq!(a.eirp_mbm, 2000);
    assert_eq!(a.flags.nl80211(), 1 << 7);
    assert_eq!(a.wmm, None);
    assert!(check(a.policy_rule())?.classes.contains(PowerClass::Legacy));

    let b = check(iter.next().ok_or("6GHz rule")?)?;
    assert_eq!(b.start_khz, 5_945_000);
    assert_eq!(b.end_khz, 6_425_000);
    assert_eq!(b.max_bw_khz, 320_000);
    assert_eq!(b.eirp_mbm, 2300);
    assert_eq!(b.cac_ms, 60_000);
    assert_eq!(b.flags.nl80211(), (1 << 3) | (1 << 4) | (1 << 11));
    let wmm = b.wmm.ok_or("WMM")?;
    assert_eq!(
        (
            wmm.client[0].cw_min,
            wmm.client[0].cw_max,
            wmm.client[0].cot
        ),
        (3, 7, 62)
    );
    assert_eq!(
        (
            wmm.ap[2].cw_min,
            wmm.ap[2].cw_max,
            wmm.ap[2].aifsn,
            wmm.ap[2].cot
        ),
        (15, 63, 3, 187)
    );
    let rule = check(b.policy_rule())?;
    assert!(rule.classes.contains(PowerClass::Lpi));
    assert!(rule.classes.contains(PowerClass::Vlp));
    assert!(rule.classes.contains(PowerClass::Standard));
    assert!(rule.restrictions.intersects(Restrictions::INDOOR));
    assert!(rule.restrictions.intersects(Restrictions::DFS));
    assert!(rule.auto_bw);
    assert!(iter.next().is_none());
    Ok(())
}

#[test]
fn generic_six_ghz_ceiling_preserves_original_flags_for_each_class() -> Test {
    for flags in [0, 8] {
        let mut data = FIXTURE;
        data[53] = flags;
        let country = check(check(Database::parse(&data))?.country(*b"PL"))?.ok_or("PL")?;
        let original = check(country.rules().nth(1).ok_or("rule")?)?;
        assert!(!original.flags.contains(Flags::NO_OUTDOOR));
        let policy = check(original.policy_rule())?;
        for class in [PowerClass::Lpi, PowerClass::Vlp, PowerClass::Standard] {
            assert!(policy.classes.contains(class));
        }
        assert!(!policy.classes.contains(PowerClass::Legacy));
        assert_eq!(
            policy.restrictions.intersects(Restrictions::NO_IR),
            flags == 8
        );
        assert!(!policy.restrictions.intersects(Restrictions::NO_CLIENT));
    }
    Ok(())
}

#[test]
fn entire_database_is_validated_before_any_country_is_visible() {
    // All proper prefixes truncate a required object.
    for len in 0..FIXTURE.len() {
        assert!(Database::parse(&FIXTURE[..len]).is_err(), "prefix {len}");
    }
    for (offset, value) in [
        (7, 21),    // version
        (12, b'0'), // invalid second alpha2
        (14, 0xff), // foreign collection pointer
        (16, b'X'), // malformed terminator
        (28, 4),    // unknown collection extension
        (30, 4),    // unknown DFS region
        (35, 1),    // points into country table
        (52, 19),   // half of optional WMM pointer
        (53, 0x80), // unknown rule flag
        (70, 0xff), // WMM pointer outside database
        (72, 0x33), // invalid contention window ordering
        (73, 0),    // invalid AIFSN
    ] {
        let mut data = FIXTURE;
        data[offset] = value;
        assert!(Database::parse(&data).is_err(), "mutation {offset}");
    }
    let mut duplicate = FIXTURE;
    duplicate[12..14].copy_from_slice(b"00");
    assert!(matches!(Database::parse(&duplicate), Err(Error::Country)));
}

#[test]
fn released_wireless_regdb_has_valid_complete_domains() -> Test {
    let bytes = include_bytes!("regdb-fixtures/regulatory-2026.09.03.db");
    let db = check(Database::parse(bytes))?;
    assert!(!check(db.country(*b"00"))?.ok_or("world")?.is_empty());
    let mut countries = 0;
    let mut rules = 0;
    for country in db.countries() {
        let country = check(country)?;
        countries += 1;
        for record in country.rules() {
            check(check(record)?.policy_rule())?;
            rules += 1;
        }
    }
    assert_eq!(countries, 182);
    println!("validated {countries} countries, {rules} ordered rule references");
    Ok(())
}

#[test]
fn released_pl_channel_36_has_etsi_wmm_and_channel_1_has_no_wmm_rule() -> Test {
    let bytes = include_bytes!("regdb-fixtures/regulatory-2026.09.03.db");
    let db = check(Database::parse(bytes))?;
    let pl = check(db.country(*b"PL"))?.ok_or("PL")?;
    let mut at_2412 = 0;
    let mut at_5180 = 0;
    for record in pl.rules() {
        let record = check(record)?;
        let spectrum = record.start_khz..=record.end_khz;
        if spectrum.contains(&2_412_000) {
            assert_eq!(record.wmm, None);
            at_2412 += 1;
        }
        if spectrum.contains(&5_180_000) {
            let wmm = record.wmm.ok_or("ETSI WMM")?;
            assert_eq!(wmm.ap[0].aifsn, 1);
            assert_eq!(wmm.ap[0].cot, 2000 / 32);
            assert_eq!(wmm.ap[2].cw_max, 63);
            assert_eq!(wmm.client[2].cw_max, 1023);
            at_5180 += 1;
        }
    }
    assert_eq!((at_2412, at_5180), (1, 1));
    Ok(())
}
