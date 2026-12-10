// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::txfree::{Error, Header, Notification, Record, Release};

fn frame(count: u16, version: u8, records: &[u32]) -> Vec<u8> {
    let len = u16::try_from((records.len() + 2) * 4).unwrap_or_default();
    let mut bytes = Vec::new();
    for word in [
        (6 << 27) | (u32::from(count) << 16) | u32::from(len),
        u32::from(version) << 16,
    ]
    .into_iter()
    .chain(records.iter().copied())
    {
        bytes.extend(word.to_le_bytes());
    }
    bytes
}

#[test]
fn pair_priority_status_sentinels_and_every_fragment_partition() -> Result<(), Error> {
    let bytes = frame(
        3,
        4,
        &[
            0xc000_0000 | (0x123 << 12),
            0x4000_0000 | (5 << 24) | (2 << 28),
            0x7fff | (8191 << 15),
            0x8000_0000 | (0x456 << 12),
            0x456 | (0x789 << 15),
            0xffff_ffff,
        ],
    );
    let records = [
        Record::Pair { wlan: 0x123 },
        Record::Header {
            wlan: Some(0x123),
            attempts: 5,
            status: 2,
        },
        Record::Tokens {
            wlan: Some(0x123),
            ids: [None, Some(8191)],
        },
        Record::Pair { wlan: 0x456 },
        Record::Tokens {
            wlan: Some(0x456),
            ids: [Some(0x456), Some(0x789)],
        },
    ];
    let releases = [
        Release {
            id: 8191,
            wlan: Some(0x123),
        },
        Release {
            id: 0x456,
            wlan: Some(0x456),
        },
        Release {
            id: 0x789,
            wlan: Some(0x456),
        },
    ];
    for first in 0..=bytes.len() {
        for second in first..=bytes.len() {
            let input = [&bytes[..first], &bytes[first..second], &bytes[second..]];
            let notification = Notification::parse(input.into_iter())?;
            assert_eq!(
                notification.header(),
                Header {
                    count: 3,
                    rx_bytes: 32,
                    version: 4
                }
            );
            assert_eq!(notification.records().collect::<Vec<_>>(), records);
            assert_eq!(notification.releases().collect::<Vec<_>>(), releases);
        }
    }
    let bytes = bytes.chunks(1);
    assert_eq!(
        Notification::parse(bytes)?.releases().collect::<Vec<_>>(),
        releases
    );
    Ok(())
}

#[test]
fn malformed_count_and_truncation_are_rejected_before_records_escape() {
    let valid = frame(
        3,
        4,
        &[0x8000_0000, 0x4000_0000, 1 | (2 << 15), 3 | (0x7fff << 15)],
    );
    for length in 0..valid.len() {
        let result = Notification::parse(core::iter::once(&valid[..length]));
        assert_eq!(
            result.err(),
            Some(if length < 8 {
                Error::Header
            } else {
                Error::Extent
            })
        );
    }
    let extra = frame(1, 4, &[1 | (2 << 15)]);
    assert_eq!(
        Notification::parse(core::iter::once(extra.as_slice())).err(),
        Some(Error::Count)
    );
    let padding = frame(1, 4, &[0x3fff_ffff, 1 | (0x7fff << 15)]);
    assert_eq!(
        Notification::parse(core::iter::once(padding.as_slice()))
            .map(|notice| notice.releases().count()),
        Ok(1)
    );
    let mut wrong = valid;
    wrong[3] = 0;
    assert_eq!(
        Notification::parse(core::iter::once(wrong.as_slice())).err(),
        Some(Error::PacketType)
    );
}

#[test]
fn declared_extent_is_independent_of_counted_token_prefix() -> Result<(), Error> {
    let words = [
        0x8000_1000,
        0x4100_0000,
        1 | (0x7fff << 15),
        0xdead_beef, // suffix inside the declared extent, not a token
    ];
    let valid = frame(1, 4, &words);
    for declared in [0_u16, 4, 7, 8, 12, 16, 20, 23, 25, 28, u16::MAX] {
        let mut bad = valid.clone();
        bad[..2].copy_from_slice(&declared.to_le_bytes());
        assert_eq!(
            Notification::parse(bad.chunks(3)).err(),
            Some(Error::Extent)
        );
    }
    let complete = Notification::parse(valid.chunks(3))?;
    assert_eq!(
        complete.releases().collect::<Vec<_>>(),
        [Release {
            id: 1,
            wlan: Some(1)
        }]
    );
    // Removing only the ignored suffix is still a broken DMA extent.
    assert_eq!(
        Notification::parse(valid[..20].chunks(3)).err(),
        Some(Error::Extent)
    );
    let mut extra = valid.clone();
    extra.extend([0; 4]);
    assert_eq!(
        Notification::parse(extra.chunks(3)).err(),
        Some(Error::Extent)
    );
    // A coherent declared length cannot turn partial words into padding.
    let mut unaligned = valid;
    unaligned.push(0);
    unaligned[..2].copy_from_slice(&25_u16.to_le_bytes());
    assert_eq!(
        Notification::parse(unaligned.chunks(3)).err(),
        Some(Error::Extent)
    );
    // An internally short counted prefix still has its own error.
    let missing = frame(2, 4, &words[..3]);
    assert_eq!(
        Notification::parse(missing.chunks(3)).err(),
        Some(Error::Truncated)
    );
    Ok(())
}

#[test]
fn full_wire_id_version_and_statistics_domains() -> Result<(), Error> {
    for version in 0..=15 {
        let bytes = frame(0, version, &[0xffff_ffff]);
        let result = Notification::parse(core::iter::once(bytes.as_slice()));
        if version < 4 {
            assert_eq!(result.err(), Some(Error::Version(version)));
        } else {
            assert_eq!(result?.records().count(), 0);
        }
    }
    for id in 0..0x7fff_u16 {
        let bytes = frame(1, 4, &[u32::from(id) | (0x7fff << 15)]);
        let notice = Notification::parse(core::iter::once(bytes.as_slice()))?;
        assert_eq!(notice.releases().next(), Some(Release { id, wlan: None }));
    }
    for attempts in 0..16_u8 {
        for status in 0..4_u8 {
            let bytes = frame(
                1,
                15,
                &[
                    0x4000_0000 | (u32::from(attempts) << 24) | (u32::from(status) << 28),
                    0x7fff,
                ],
            );
            let notice = Notification::parse(core::iter::once(bytes.as_slice()))?;
            assert_eq!(
                notice.records().next(),
                Some(Record::Header {
                    wlan: None,
                    attempts,
                    status
                })
            );
        }
    }
    let records: Vec<_> = (0..511_u32)
        .map(|id| id | ((id + 511) << 15))
        .chain(core::iter::once(0x03fe | (0x7fff << 15)))
        .collect();
    let bytes = frame(1023, 4, &records);
    assert_eq!(
        Notification::parse(bytes.chunks(3))?.releases().count(),
        1023
    );
    Ok(())
}

#[test]
fn aggregate_sections_require_every_original_token_to_match_the_pair() -> Result<(), String> {
    use core::num::NonZeroU64;
    use wireless_mt7925::{
        session::Epoch,
        status::{Pool, Slot, Station},
        txfree::PairGroup,
    };
    let station = Station {
        epoch: Epoch {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        wlan: 3,
        incarnation: NonZeroU64::MIN,
    };
    let replacement = Station {
        incarnation: NonZeroU64::MIN.saturating_add(1),
        ..station
    };
    let mut group = PairGroup::new(Some(3));
    group.header(0, 0);
    group.header(15, 2);
    assert_eq!(group.station(), None);
    group.token(Some(station));
    group.token(Some(station));
    group.token(Some(station));
    assert_eq!(group.station(), Some(station));
    let counts = group.counters();
    assert_eq!(counts.groups, 1);
    assert_eq!(counts.tokens, 3);
    assert_eq!(counts.count_codes[0], 1);
    assert_eq!(counts.count_codes[15], 1);
    assert_eq!(counts.reference_retry_sum(), Some(14));
    assert_eq!(counts.reference_failure_sum(), Some(1));

    let mut original = Pool::new(station, [Slot::<()>::vacant()]).map_err(|e| format!("{e:?}"))?;
    let mut new = Pool::new(replacement, [Slot::<()>::vacant()]).map_err(|e| format!("{e:?}"))?;
    original
        .record_txfree(&group)
        .map_err(|e| format!("{e:?}"))?;
    assert!(new.record_txfree(&group).is_err());
    assert_eq!(new.txfree_counters().groups, 0);
    original.close();
    original.reopen_quiesced().map_err(|e| format!("{e:?}"))?;
    assert_eq!(original.txfree_counters(), counts);

    // One unknown or duplicate token, an unrelated WCID, or a mixture of
    // old and new incarnations invalidates the entire section.
    for uncertain in [
        None,
        Some(replacement),
        Some(Station { wlan: 4, ..station }),
    ] {
        let mut group = PairGroup::new(Some(3));
        group.header(7, 1);
        group.token(Some(station));
        group.token(uncertain);
        group.token(Some(station));
        assert_eq!(group.station(), None);
        assert!(original.record_txfree(&group).is_err());
        assert_eq!(group.counters().reference_retry_sum(), Some(6));
        assert_eq!(group.counters().tokens, 3);
    }
    let mut no_pair = PairGroup::new(None);
    no_pair.header(1, 0);
    no_pair.token(Some(station));
    assert_eq!(no_pair.station(), None);
    assert_eq!(original.txfree_counters(), counts);
    Ok(())
}

#[test]
fn aggregate_counter_overflow_cannot_wrap_into_a_usable_total() {
    use wireless_mt7925::txfree::Counters;
    let mut counts = Counters::default();
    counts.count_codes[15] = u64::MAX;
    assert_eq!(counts.reference_retry_sum(), None);
    let mut another = Counters::default();
    another.count_codes[15] = 1;
    counts.merge(&another);
    assert!(counts.saturated);
    assert_eq!(counts.count_codes[15], u64::MAX);
    assert_eq!(counts.reference_retry_sum(), None);
    assert_eq!(counts.reference_failure_sum(), None);
}

#[test]
fn counted_wire_sections_are_observed_once_without_assigning_headers_to_tokens()
-> Result<(), String> {
    use core::num::NonZeroU64;
    use wireless_mt7925::{session::Epoch, status::Station};
    let station = |wlan| Station {
        epoch: Epoch {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        wlan,
        incarnation: NonZeroU64::MIN,
    };
    let bytes = frame(
        6,
        4,
        &[
            0x4100_0000,  // unpaired header
            0x7fff << 15, // one unpaired token
            0x8000_3000,
            0x8000_3000, // empty section is not an observation
            0x4200_0000,
            0x6f00_0000, // two headers for three tokens
            1 | (2 << 15),
            3 | (0x7fff << 15),
            0x8000_4000,
            0x5000_0000,
            4 | (5 << 15), // second token unknown
            0x4f00_0000,   // outside counted prefix, not observable
        ],
    );
    let notification = Notification::parse(bytes.chunks(1)).map_err(|e| format!("{e:?}"))?;
    let mut groups = Vec::new();
    let mut releases = Vec::new();
    notification.observe_pairs(
        |release| {
            releases.push(release.id);
            Ok::<_, String>(if release.id == 5 {
                None
            } else {
                release.wlan.map(station)
            })
        },
        |group| groups.push((group.station(), group.counters().clone())),
    )?;
    assert_eq!(releases, [0, 1, 2, 3, 4, 5]);
    assert_eq!(groups.len(), 3);
    assert_eq!(groups[0].0, None);
    assert_eq!(groups[0].1.tokens, 1);
    assert_eq!(groups[1].0, Some(station(3)));
    assert_eq!(groups[1].1.tokens, 3);
    assert_eq!(groups[1].1.count_codes[2], 1);
    assert_eq!(groups[1].1.count_codes[15], 1);
    assert_eq!(groups[2].0, None);
    assert_eq!(groups[2].1.tokens, 2);
    assert_eq!(groups[2].1.count_codes[15], 0);
    // If a later token is invalid, only already complete sections escape.
    let mut completed = Vec::new();
    let result = notification.observe_pairs(
        |release| {
            if release.id == 5 {
                Err("invalid transition")
            } else {
                Ok(release.wlan.map(station))
            }
        },
        |group| completed.push((group.station(), group.counters().clone())),
    );
    assert_eq!(result, Err("invalid transition"));
    assert_eq!(completed, groups[..2]);
    Ok(())
}
