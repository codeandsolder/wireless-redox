// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::{
    board_policy::{Error, Power, PowerRange, record::Record},
    clc::Environment,
    regulatory::Access,
};

const HEADER: &str = "wireless-redox-wyse-installation-v1\nPL indoor 10000 20000\n";
const FIRST: &str = "2400000 2420000 client 44 36 38 4 6\n";
const SECOND: &str = "2420000 2483500 initiate 42 32 34 8 10\n";

fn checked<T>(value: Result<T, Error>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}

#[test]
fn explicit_evidence_survives_original_input_and_rebind() -> Result<(), String> {
    let owned = {
        let input = format!("{HEADER}{FIRST}{SECOND}");
        let record = checked(Record::parse(input.as_bytes()))?;
        assert_eq!(record.range_count(), 2);
        let rows = checked(record.ranges().collect::<Result<Vec<_>, _>>())?;
        let initial = checked(record.install(rows.clone(), 12_000, 1_000))?;
        let rebound = checked(record.install(rows, 16_000, 5_000))?;
        assert_eq!(initial.expires_ms, 9_000);
        assert_eq!(rebound.expires_ms, initial.expires_ms);
        initial
    };
    assert_eq!(owned.country.bytes(), *b"PL");
    assert_eq!(owned.environment, Environment::Indoor);
    assert_eq!(
        owned.ranges[0],
        PowerRange {
            start_khz: 2_400_000,
            end_khz: 2_420_000,
            power: Power {
                access: Access::Client,
                conducted: 44,
                sar: 36,
                user: 38,
                antenna_gain: 4,
                eirp_gain: 6,
            },
        }
    );
    assert_eq!(owned.ranges[1].power.access, Access::Initiate);
    Ok(())
}

#[test]
fn rejects_partial_replaced_and_outside_window_storage() -> Result<(), String> {
    let input = format!("{HEADER}{FIRST}{SECOND}");
    let record = checked(Record::parse(input.as_bytes()))?;
    let rows = checked(record.ranges().collect::<Result<Vec<_>, _>>())?;
    for utc in [0, 9_999, 20_000, 20_001] {
        assert!(record.install(rows.clone(), utc, 10).is_err());
    }
    assert!(record.install(rows.clone(), 10_000, u64::MAX).is_err());
    assert!(record.install(&rows[..1], 10_000, 10).is_err());
    let mut reversed = rows.clone();
    reversed.reverse();
    assert!(record.install(reversed, 10_000, 10).is_err());
    let mut replaced = rows;
    replaced[0].power.sar += 1;
    assert!(record.install(replaced, 10_000, 10).is_err());
    Ok(())
}

#[test]
fn malformed_evidence_never_becomes_a_partial_installation() {
    for row in [
        "2400000 2420000 client 44 36 38 4\n",
        "2400000 2420000 client 44 36 38 4 6 extra\n",
        "2400000 2420000 unknown 44 36 38 4 6\n",
        "2400000 2420000 client 44 -127 38 4 6\n",
        "2400000 2420000 client 128 36 38 4 6\n",
        "2400000 2400000 client 44 36 38 4 6\n",
        "2399999 2420000 client 44 36 38 4 6\n",
        "2420000 5151000 client 44 36 38 4 6\n",
        "2400001 2420001 client 44 36 38 4 6\n",
        "\n",
    ] {
        let input = format!("{HEADER}{FIRST}{row}");
        assert!(Record::parse(input.as_bytes()).is_err(), "{row:?}");
    }
    for header in [
        "wireless-redox-wyse-installation-v2\nPL indoor 10000 20000\n",
        "wireless-redox-wyse-installation-v1\nUS indoor 10000 20000\n",
        "wireless-redox-wyse-installation-v1\nPL everywhere 10000 20000\n",
        "wireless-redox-wyse-installation-v1\nPL indoor 0 20000\n",
        "wireless-redox-wyse-installation-v1\nPL indoor 20000 10000\n",
        "wireless-redox-wyse-installation-v1\nPL indoor 10000 10000\n",
        "wireless-redox-wyse-installation-v1\nPL indoor 10000 20000 extra\n",
    ] {
        assert!(Record::parse(header.as_bytes()).is_err(), "{header:?}");
    }
    assert!(Record::parse(b"\xff").is_err());
}

#[test]
fn explicitly_empty_record_and_disjoint_ranges_are_valid() -> Result<(), String> {
    let empty = checked(Record::parse(HEADER.as_bytes()))?;
    assert_eq!(empty.range_count(), 0);
    let installed = checked(empty.install(Vec::<PowerRange>::new(), 10_000, 0))?;
    assert_eq!(installed.ranges, [] as [PowerRange; 0]);
    let input = format!("{HEADER}{FIRST}2430000 2483500 listen 0 0 0 0 0\n");
    let record = checked(Record::parse(input.as_bytes()))?;
    let rows = checked(record.ranges().collect::<Result<Vec<_>, _>>())?;
    assert_eq!(rows[1].start_khz, 2_430_000);
    assert_eq!(rows[1].power.access, Access::Listen);
    checked(record.install(rows, 10_000, 0))?;
    Ok(())
}
