// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    monitor_eht::{Aggregate, Allocation, Error, Format, Signal, SignalUser},
    monitor_telemetry::{Coding, Ru, UserPhy},
};

const EMPTY: Ru = Ru { kind: 15, start: 0 };

const fn phy(reception: u32, bandwidth: u32, ru: [Ru; 4]) -> UserPhy {
    UserPhy {
        phy_id: 1,
        rssi: 0,
        packet_type: 6,
        reception,
        mcs: 5,
        gi: 0,
        ranging: false,
        stream_bitmap: 3,
        bandwidth,
        dl_user: 0,
        content_channel: false,
        nss: 2,
        stream_offset: 0,
        coding: Coding {
            stbc: false,
            dcm: false,
            ldpc: true,
        },
        ru,
        fd_rssi: [0; 4],
    }
}

fn decode(words: &[u32], usig: [u32; 2]) -> Result<Signal, String> {
    let bytes = words
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect::<Vec<_>>();
    let mut aggregate = Aggregate::default();
    aggregate.append(&bytes).map_err(|e| format!("{e:?}"))?;
    aggregate
        .decode(usig)
        .map_err(|e| format!("{e:?}"))?
        .ok_or_else(|| "missing EHT-SIG".into())
}

#[test]
fn aggregate_preserves_every_split_and_overflow_is_atomic() -> Result<(), String> {
    let raw = [0x37; 128];
    for split in 0..=raw.len() {
        let mut a = Aggregate::default();
        a.append(&raw[..split]).map_err(|e| format!("{e:?}"))?;
        a.append(&raw[split..]).map_err(|e| format!("{e:?}"))?;
        assert_eq!(a.bytes(), raw);
        assert_eq!(a.append(&[1]), Err(Error::Overflow));
        assert_eq!(a.bytes(), raw);
        assert!(a.decode([0, 0]).is_ok());
    }
    for (usig, len) in [
        ([0, 1], 4),
        ([0, 1 | (1 << 9)], 8),
        ([0, 2], 8),
        ([0, 0], 20),
    ] {
        for i in 0..len {
            let mut a = Aggregate::default();
            a.append(&raw[..i]).map_err(|e| format!("{e:?}"))?;
            assert_eq!(a.decode(usig), Err(Error::Length));
        }
    }
    for usig in [[1, 0], [6 << 3, 0], [0, 3], [1 << 6, 0], [1 << 6, 2]] {
        assert_eq!(Aggregate::default().decode(usig), Ok(None));
    }
    Ok(())
}

#[test]
fn ndp_fields_do_not_overlap_and_tail_is_not_invented() -> Result<(), String> {
    let raw = 0xa | (2 << 4) | (3 << 6) | (5 << 9) | (1 << 13) | (2 << 14) | (9 << 16);
    let signal = decode(&[raw], [0, 1])?;
    assert_eq!(signal.common.format, Format::Sounding);
    assert_eq!(signal.common.known, 0x0006_2216);
    assert_eq!(
        signal.common.data[0],
        (10 << 3) | (3 << 9) | (3 << 11) | (2 << 18) | (9 << 22)
    );
    assert_eq!(signal.common.data[7], (5 << 12) | (1 << 16));
    assert_eq!(signal.user_word, None);
    assert_eq!(decode(&[7 << 6], [0, 1])?.common.known & 0x10, 0);
    Ok(())
}

#[test]
fn ofdma_all_bandwidths_and_user_formats() -> Result<(), String> {
    let first = 0x12_u64 | (0x1af << 17) | (0x13c << 26);
    let second = [1_u64, 15, 31, 63, 127, 511]
        .into_iter()
        .enumerate()
        .fold(0, |v, (i, n)| v | (n << (9 * i)));
    let raw = 0x141_u32 | (5 << 11) | (1 << 16) | (1 << 20) | (1 << 21);
    let words = [first, second]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .chain(raw.to_le_bytes())
        .collect::<Vec<_>>();
    let mut a = Aggregate::default();
    a.append(&words).map_err(|e| format!("{e:?}"))?;
    let fields = [
        (1, 13, 0x1af),
        (2, 10, 0x13c),
        (3, 0, 1),
        (3, 20, 15),
        (4, 10, 31),
        (5, 0, 63),
        (5, 20, 127),
        (6, 10, 511),
    ];
    for (bw, count) in [1, 1, 2, 4, 8, 8].into_iter().enumerate() {
        let bw = u32::try_from(bw).map_err(|e| format!("{e:?}"))?;
        let s = a
            .decode([bw << 3, 0])
            .map_err(|e| format!("{e:?}"))?
            .ok_or("OFDMA")?;
        assert_eq!(s.common.format, Format::Ofdma { bandwidth: bw });
        for (i, (word, shift, value)) in fields.into_iter().enumerate() {
            assert_eq!(
                (s.common.data[word] >> shift) & 1023,
                if i < count { value | 512 } else { 0 }
            );
        }
        let u = s.user_for_phy(phy(2, 4, [EMPTY; 4])).ok_or("user")?;
        assert_eq!(
            u.radiotap(),
            0x37 | (321 << 8) | (1 << 19) | (5 << 20) | (1 << 24) | (1 << 29)
        );
        assert!(s.user_for_phy(phy(3, 4, [EMPTY; 4])).is_none());
    }
    let raw_mu = 0x63 | (5 << 11) | (1 << 15) | (21 << 16);
    let s = decode(&[0x1a5d, raw_mu], [0, 2])?;
    let u = s.user_for_phy(phy(1, 4, [EMPTY; 4])).ok_or("MU user")?;
    assert_eq!(
        u.radiotap(),
        0x47 | (99 << 8) | (1 << 19) | (5 << 20) | (21 << 24)
    );
    assert_eq!(
        SignalUser {
            raw: raw_mu | (1 << 22),
            mu_mimo: true
        }
        .radiotap()
            & 0x40,
        0
    );
    assert!(s.user_for_phy(phy(0, 4, [EMPTY; 4])).is_none());
    assert_eq!(
        decode(&[0, raw], [0, 1 | (1 << 9)])?.common.format,
        Format::Single
    );
    Ok(())
}

#[test]
fn intersection_is_fieldwise_and_never_resurrects_unknown_values() -> Result<(), String> {
    let a = decode(&[0x12, 0, 0, 0, 0], [3 << 3, 0])?.common;
    let b = decode(&[0x13 | (7 << 17), 0, 0, 0, 0], [3 << 3, 0])?.common;
    let intersection = a.intersection(b);
    assert_eq!(intersection.known & 2, 0);
    assert_eq!(intersection.data[0] & 0x78, 0);
    assert_eq!(intersection.data[1] & (1023 << 13), 0);
    assert_eq!(intersection.data[3], a.data[3]);
    assert_eq!(intersection.intersection(a), intersection);
    assert_eq!(a.intersection(b), b.intersection(a));
    Ok(())
}

#[test]
fn all_28_documented_mru_placements() {
    for (width, kind, size, starts) in [
        (2, 8, 11, &[0, 2][..]),
        (3, 9, 13, &[0, 1][..]),
        (4, 10, 15, &[0][..]),
    ] {
        let mut index = 0;
        for &first in starts {
            for half in 0..width {
                for start in [1, 0] {
                    let mut ru = [EMPTY; 4];
                    ru[first..first + width].fill(Ru { kind, start: 0 });
                    ru[first + half] = Ru { kind: 6, start };
                    assert_eq!(
                        Allocation::from_phy(phy(2, 4, ru)),
                        Some(Allocation {
                            size,
                            index: Some(index)
                        })
                    );
                    index += 1;
                }
            }
        }
        assert_eq!(index, if width == 3 { 12 } else { 8 });
    }
}

#[test]
fn single_ru_and_wide_allocations_preserve_size_and_index() {
    for (kind, size, positions) in [
        (0, 0, 37),
        (1, 1, 16),
        (2, 8, 12),
        (3, 2, 8),
        (4, 9, 8),
        (5, 3, 4),
        (6, 4, 2),
        (7, 10, 4),
        (8, 5, 1),
    ] {
        for segment in 0..4 {
            let mut ru = [EMPTY; 4];
            ru[segment] = Ru {
                kind,
                start: positions - 1,
            };
            let segment = u32::try_from(segment).unwrap_or_default();
            assert_eq!(
                Allocation::from_phy(phy(6, 4, ru)),
                Some(Allocation {
                    size,
                    index: Some((segment + 1) * positions - 1)
                })
            );
        }
    }
    let a = Ru { kind: 9, start: 0 };
    assert_eq!(
        Allocation::from_phy(phy(2, 4, [EMPTY, EMPTY, a, a])),
        Some(Allocation {
            size: 6,
            index: Some(1)
        })
    );
    assert_eq!(
        Allocation::from_phy(phy(2, 3, [a, EMPTY, EMPTY, EMPTY])),
        Some(Allocation {
            size: 6,
            index: Some(0)
        })
    );
    assert_eq!(
        Allocation::from_phy(phy(2, 4, [Ru { kind: 10, start: 0 }, EMPTY, EMPTY, EMPTY])),
        Some(Allocation {
            size: 14,
            index: None
        })
    );
    assert_eq!(
        Allocation::from_phy(phy(
            2,
            4,
            [
                Ru { kind: 7, start: 1 },
                Ru { kind: 8, start: 0 },
                EMPTY,
                EMPTY
            ]
        )),
        Some(Allocation {
            size: 12,
            index: None
        })
    );
    assert_eq!(Allocation::from_phy(phy(0, 4, [EMPTY; 4])), None);
    assert_eq!(
        Allocation::from_phy(phy(2, 2, [EMPTY, a, EMPTY, EMPTY])),
        None
    );
    assert_eq!(
        Allocation::from_phy(phy(
            2,
            4,
            [
                Ru { kind: 6, start: 0 },
                EMPTY,
                Ru { kind: 8, start: 0 },
                EMPTY
            ]
        )),
        None
    );
    assert_eq!(
        Allocation::from_phy(phy(2, 0, [Ru { kind: 6, start: 0 }, EMPTY, EMPTY, EMPTY])),
        None
    );
    assert_eq!(
        Allocation::from_phy(phy(2, 4, [Ru { kind: 0, start: 63 }, EMPTY, EMPTY, EMPTY])),
        None
    );
}
