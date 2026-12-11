// SPDX-License-Identifier: GPL-2.0-only
//! Pinned QSDK event grammar; no success or multicast inference.

use wireless_ath12k::peer_link_priority::observation::{Record, Timing};

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

#[test]
fn tuple_telemetry_preserves_raw_priority_and_separates_primary_secondary_tids()
-> Result<(), String> {
    let packet = words(&[
        0x7f04_800c,
        0x04e0_0024,
        0x0302_0102,
        0xdead_0504,
        6,
        2,
        0,
        u32::MAX,
        19,
        0x8004_1041,
        0x0003_9470,
    ]);
    let Record::Tuple(tuple) = Record::parse(&packet).map_err(|error| format!("{error:?}"))? else {
        return Err("not tuple".into());
    };
    assert_eq!(tuple.mld, [2, 1, 2, 3, 4, 5]);
    assert_eq!(tuple.priority, [6, 2, 0, u32::MAX, 19]);
    assert_eq!(tuple.bitmaps, [0x8004_1041, 0x0003_9470]);
    assert_eq!(
        (0..8).map(|tid| tuple.tid_mask(tid)).collect::<Vec<_>>(),
        [
            Some(1),
            Some(2),
            Some(3),
            Some(16),
            Some(4),
            Some(5),
            Some(8),
            Some(7)
        ]
    );
    assert_eq!(tuple.tid_mask(8), None);
    for extent in 0..packet.len() {
        assert!(Record::parse(&packet[..extent]).is_err());
    }
    let mut invalid = packet.clone();
    invalid[8] |= 1;
    assert!(Record::parse(&invalid).is_err());
    let mut invalid = packet;
    invalid.extend_from_slice(&0x0012_0000u32.to_le_bytes());
    assert!(Record::parse(&invalid).is_err());
    Ok(())
}

#[test]
fn peer_mapping_event_is_timer_status_not_the_equal_command_id() {
    for (status, expected) in [
        (0, Timing::SwitchTsf),
        (1, Timing::SwitchExpired),
        (2, Timing::DurationExpired),
        (9, Timing::Unknown(9)),
    ] {
        let packet = words(&[0x4800d, 0x04e4_0008, status, 15]);
        assert_eq!(
            Record::parse(&packet),
            Ok(Record::Timing {
                vdev: 15,
                status: expected
            })
        );
        for extent in 0..packet.len() {
            assert!(Record::parse(&packet[..extent]).is_err());
        }
    }
    assert!(Record::parse(&words(&[0x48005, 0x0473_000c, 15, 0, 0])).is_err());
    assert!(Record::parse(&words(&[0x4800d, 0x04e4_000c, 0, 15, 0])).is_err());
    assert!(Record::parse(&words(&[0x4800d, 0x04e0_0008, 0, 15])).is_err());
}
