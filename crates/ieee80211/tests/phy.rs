// SPDX-License-Identifier: GPL-2.0-only
//! Independent arithmetic vectors and finite-domain boundary checks.
use wireless_ieee80211::phy::{
    Aggregate, Allocation, Bandwidth, Boundary, Cck, CckPreamble, Coding, DataField, Error,
    Exchange, Format, Guard, LdpcPlan, Ltf, LtfMode, Ofdm, PacketExtension, Preamble, Rate, Ru,
    ShortGi, valid_puncturing,
};

#[test]
fn ht_all_mcs() -> Result<(), Error> {
    // IEEE HT N_DBPS at 20 MHz. MCS32 has separate duplicate geometry.
    let bits = [
        26, 52, 78, 104, 156, 208, 234, 260, 52, 104, 156, 208, 312, 416, 468, 520, 78, 156, 234,
        312, 468, 624, 702, 780, 104, 208, 312, 416, 624, 832, 936, 1040, 0, 156, 208, 260, 234,
        312, 390, 208, 260, 260, 312, 364, 364, 416, 312, 390, 390, 468, 546, 546, 624, 260, 312,
        364, 312, 364, 416, 468, 416, 468, 520, 520, 572, 390, 468, 546, 468, 546, 624, 702, 624,
        702, 780, 780, 858,
    ];
    for (mcs, expected) in (0..=76).zip(bits) {
        for gi in [ShortGi::Normal, ShortGi::Short] {
            for bandwidth in [Bandwidth::M20, Bandwidth::M40] {
                let rate = Rate::Ht { mcs, bandwidth, gi };
                if mcs == 32 && bandwidth == Bandwidth::M20 {
                    assert_eq!(rate.symbols(), Err(Error::Invalid));
                    continue;
                }
                let expected = if mcs == 32 {
                    24
                } else if bandwidth == Bandwidth::M40 {
                    expected * 108 / 52
                } else {
                    expected
                };
                let symbol = rate.symbols()?;
                assert_eq!(symbol.bits().numerator(), expected);
                assert_eq!(symbol.bits().denominator(), 1);
                assert_eq!(symbol.ns(), if gi == ShortGi::Normal { 4000 } else { 3600 });
            }
        }
    }
    assert_eq!(
        Rate::Ht {
            mcs: 77,
            bandwidth: Bandwidth::M20,
            gi: ShortGi::Normal
        }
        .symbols(),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn exact_vht_rates_and_invalid_families() -> Result<(), Error> {
    let vht = Rate::Vht {
        mcs: 9,
        nss: 3,
        bandwidth: Bandwidth::M20,
        gi: ShortGi::Short,
    };
    assert_eq!(vht.kbps()?.round(), 288_889);
    assert_eq!(
        Rate::Vht {
            mcs: 9,
            nss: 1,
            bandwidth: Bandwidth::M20,
            gi: ShortGi::Normal
        }
        .symbols(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Rate::Vht {
            mcs: 9,
            nss: 3,
            bandwidth: Bandwidth::M160,
            gi: ShortGi::Normal
        }
        .symbols(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Rate::Vht {
            mcs: 6,
            nss: 7,
            bandwidth: Bandwidth::M80,
            gi: ShortGi::Normal
        }
        .symbols(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Rate::Vht {
            mcs: 9,
            nss: 6,
            bandwidth: Bandwidth::M80,
            gi: ShortGi::Normal
        }
        .symbols(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Rate::Vht {
            mcs: 10,
            nss: 1,
            bandwidth: Bandwidth::M40,
            gi: ShortGi::Normal
        }
        .symbols(),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn exact_he_eht_rates_and_invalid_families() -> Result<(), Error> {
    let he = Rate::He {
        mcs: 11,
        nss: 1,
        allocation: Allocation::Full(Bandwidth::M80),
        gi: Guard::Ns800,
        dcm: false,
    };
    let s = he.symbols()?;
    assert_eq!((s.bits().numerator(), s.bits().denominator()), (24_500, 3));
    assert_eq!(s.coded_bits(), 9800);
    assert_eq!(
        (s.code_rate().numerator(), s.code_rate().denominator()),
        (5, 6)
    );
    assert_eq!(he.kbps()?.round(), 600_490);
    let eht = Rate::Eht {
        mcs: 13,
        nss: 8,
        allocation: Allocation::Full(Bandwidth::M320),
        gi: Guard::Ns800,
    };
    assert_eq!(eht.kbps()?.round(), 23_058_824);
    let dcm = Rate::He {
        mcs: 0,
        nss: 1,
        allocation: Allocation::Ru(Ru::R26),
        gi: Guard::Ns800,
        dcm: true,
    };
    assert_eq!(dcm.kbps()?.round(), 441);
    assert_eq!(
        Rate::He {
            mcs: 2,
            nss: 1,
            allocation: Allocation::Ru(Ru::R26),
            gi: Guard::Ns800,
            dcm: true
        }
        .symbols(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Rate::He {
            mcs: 12,
            nss: 1,
            allocation: Allocation::Full(Bandwidth::M20),
            gi: Guard::Ns800,
            dcm: false
        }
        .symbols(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Rate::Eht {
            mcs: 14,
            nss: 1,
            allocation: Allocation::Full(Bandwidth::M80),
            gi: Guard::Ns800
        }
        .kbps()?
        .round(),
        9007
    );
    assert_eq!(
        Rate::Eht {
            mcs: 14,
            nss: 1,
            allocation: Allocation::Full(Bandwidth::M20),
            gi: Guard::Ns800
        }
        .symbols(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Rate::Eht {
            mcs: 15,
            nss: 2,
            allocation: Allocation::Full(Bandwidth::M80),
            gi: Guard::Ns800
        }
        .symbols(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Allocation::Full(Bandwidth::M80Plus80).tones(false),
        Ok(1960)
    );
    assert_eq!(
        Allocation::Full(Bandwidth::M80Plus80).tones(true),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn allocation_geometry() -> Result<(), Error> {
    for (ru, tones) in [
        (Ru::R26, 24),
        (Ru::R52, 48),
        (Ru::R106, 102),
        (Ru::R242, 234),
        (Ru::R484, 468),
        (Ru::R996, 980),
        (Ru::Two996, 1960),
        (Ru::R52Plus26, 72),
        (Ru::R106Plus26, 126),
        (Ru::R484Plus242, 702),
        (Ru::R996Plus484, 1448),
        (Ru::R996Plus484Plus242, 1682),
        (Ru::Two996Plus484, 2428),
        (Ru::Three996, 2940),
        (Ru::Three996Plus484, 3408),
        (Ru::Four996, 3920),
    ] {
        assert_eq!(Allocation::Ru(ru).tones(true)?, tones);
    }
    assert_eq!(
        Allocation::Ru(Ru::R52Plus26).tones(false),
        Err(Error::Invalid)
    );
    for (bandwidth, mask, tones) in [
        (Bandwidth::M80, 8, 702),
        (Bandwidth::M160, 0x80, 1682),
        (Bandwidth::M160, 0xc0, 1448),
        (Bandwidth::M320, 0xc000, 3408),
        (Bandwidth::M320, 0xf000, 2940),
        (Bandwidth::M320, 0xfc00, 2428),
    ] {
        assert!(valid_puncturing(bandwidth, 0, mask));
        let allocation = Allocation::Punctured {
            bandwidth,
            primary: 0,
            mask,
        };
        assert_eq!(allocation.tones(true)?, tones);
        assert_eq!(allocation.tones(false), Err(Error::Invalid));
    }
    assert!(!valid_puncturing(Bandwidth::M80, 0, 1));
    assert!(!valid_puncturing(Bandwidth::M80, 0, 0x30));
    assert!(!valid_puncturing(Bandwidth::M320, 16, 0));
    assert!(!valid_puncturing(Bandwidth::M80Plus80, 0, 0x80));
    Ok(())
}

const fn preamble(format: Format, ltf: Ltf) -> Preamble {
    Preamble {
        format,
        ltf,
        signal_extension: false,
        packet_extension: PacketExtension::None,
    }
}

const BCC: DataField = DataField {
    coding: Coding::Bcc(1),
    stbc: false,
    qualified_symbols: None,
};
const LDPC: DataField = DataField {
    coding: Coding::Ldpc,
    stbc: false,
    qualified_symbols: None,
};

#[test]
fn legacy_ht_vht_duration() -> Result<(), Error> {
    let legacy = Rate::Ofdm(Ofdm::M54);
    let p = preamble(Format::Legacy, Ltf::None);
    let t = legacy.duration(1500, p, BCC)?;
    assert_eq!(t.symbols, 56);
    assert_eq!(t.total_ns(), 244_000);
    assert_eq!(legacy.duration(4096, p, BCC), Err(Error::Length));
    assert_eq!(legacy.duration(100, p, LDPC), Err(Error::Invalid));
    let ack = Rate::Ofdm(Ofdm::M24).duration(14, p, BCC)?;
    assert_eq!(ack.total_ns(), 28_000);
    let mut exchange = Exchange::default();
    exchange.push(t, 0)?;
    exchange.push(ack, 16000)?;
    assert_eq!(exchange.ns(), 288_000);
    let cck = Rate::Cck(Cck::M11);
    let c = cck.duration(
        1500,
        preamble(Format::Cck(CckPreamble::Short), Ltf::None),
        DataField {
            coding: Coding::Uncoded,
            ..BCC
        },
    )?;
    assert_eq!(c.total_ns(), 1_186_910);
    let ht = Rate::Ht {
        mcs: 7,
        bandwidth: Bandwidth::M20,
        gi: ShortGi::Short,
    };
    let ht_time = ht.duration(
        1500,
        preamble(
            Format::HtMixed,
            Ltf::Ht {
                data: 1,
                extension: 0,
            },
        ),
        BCC,
    )?;
    assert_eq!(ht_time.symbols, 47);
    assert_eq!(ht_time.total_ns(), 205_200);
    let vht = Rate::Vht {
        mcs: 9,
        nss: 2,
        bandwidth: Bandwidth::M80,
        gi: ShortGi::Short,
    };
    let vht_time = vht.duration(1500, preamble(Format::Vht, Ltf::Legacy(2)), BCC)?;
    assert_eq!(vht_time.symbols, 4);
    assert_eq!(vht_time.total_ns(), 58_400);
    Ok(())
}

#[test]
fn modern_qualified_timing() -> Result<(), Error> {
    let rate = Rate::He {
        mcs: 11,
        nss: 2,
        allocation: Allocation::Full(Bandwidth::M80),
        gi: Guard::Ns800,
        dcm: false,
    };
    let p = Preamble {
        packet_extension: PacketExtension::Us8,
        ..preamble(
            Format::HeSu,
            Ltf::Modern {
                count: 2,
                mode: LtfMode::Two800,
                midambles: 0,
            },
        )
    };
    let min = rate.minimum_symbols(1500, LDPC)?;
    assert_eq!(min, 1);
    assert_eq!(rate.duration(1500, p, LDPC), Err(Error::Unsupported));
    let t = rate.duration(
        1500,
        p,
        DataField {
            qualified_symbols: Some(2),
            ..LDPC
        },
    )?;
    assert_eq!(t.preamble_ns, 50_400);
    assert_eq!(t.data_ns, 27_200);
    assert_eq!(t.total_ns(), 85_600);
    assert_eq!(
        rate.duration(
            1500,
            p,
            DataField {
                qualified_symbols: Some(0),
                ..LDPC
            }
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        rate.duration(
            1500,
            p,
            DataField {
                qualified_symbols: Some(u32::MAX),
                ..LDPC
            }
        ),
        Err(Error::Length)
    );
    Ok(())
}

#[test]
fn aggregate_padding() -> Result<(), Error> {
    let mut aggregate = Aggregate::default();
    assert_eq!(aggregate.padded(0), Err(Error::Length));
    aggregate.push(101, 11454)?;
    assert_eq!(aggregate.bytes(), 105);
    aggregate.push(102, 11454)?;
    assert_eq!(aggregate.bytes(), 214);
    aggregate.push(103, 11454)?;
    assert_eq!(aggregate.bytes(), 323);
    assert_eq!(aggregate.padded(2)?, 332);
    assert_eq!(aggregate.mpdus(), 3);
    let original = aggregate;
    assert_eq!(aggregate.push(11455, 11454), Err(Error::Length));
    assert_eq!(aggregate, original);
    assert_eq!(aggregate.padded(u32::MAX), Err(Error::Length));
    Ok(())
}

#[test]
fn ldpc_codeword_thresholds() -> Result<(), Error> {
    let half = Rate::Ofdm(Ofdm::M6).symbols()?.code_rate();
    for (information, available, count, bits) in [
        (300, 648, 1, 648),
        (192, 648, 1, 1296),
        (193, 648, 1, 648),
        (564, 1296, 1, 1944),
        (565, 1296, 1, 1296),
        (900, 1944, 1, 1944),
        (1134, 2592, 2, 1944),
        (1135, 2592, 2, 1296),
        (1300, 2600, 2, 1944),
        (1945, 3900, 3, 1944),
    ] {
        let plan = LdpcPlan::new(information, available, half)?;
        assert_eq!((plan.codewords(), plan.codeword_bits()), (count, bits));
        let total = count * u32::from(bits);
        assert_eq!(plan.shortened(), total / 2 - information);
        assert_eq!(
            total - plan.shortened() - plan.punctured() + plan.repeated(),
            available
        );
        let extended = plan.extend(available + 200)?;
        assert_eq!(extended.shortened(), plan.shortened());
        assert_eq!(extended.codewords(), plan.codewords());
        assert_eq!(extended.codeword_bits(), plan.codeword_bits());
        assert_eq!(
            total - extended.shortened() - extended.punctured() + extended.repeated(),
            available + 200
        );
        assert_eq!(plan.extend(available - 1), Err(Error::Invalid));
    }
    assert!(LdpcPlan::new(200, 400, half)?.needs_extra());
    assert!(!LdpcPlan::new(300, 648, half)?.needs_extra());
    assert_eq!(LdpcPlan::new(301, 300, half), Err(Error::Invalid));
    assert_eq!(LdpcPlan::new(u32::MAX, u32::MAX, half), Err(Error::Length));
    Ok(())
}

#[test]
fn modern_padding_boundaries() -> Result<(), Error> {
    let first = Boundary::new(2, 1)?;
    assert_eq!(first.coded_bits(234, 60, true)?, 120);
    let second = first.extra(true)?;
    assert_eq!(second.coded_bits(234, 60, true)?, 240);
    let third = second.extra(true)?;
    assert_eq!(third.coded_bits(234, 60, true)?, 360);
    let fourth = third.extra(true)?;
    assert_eq!(fourth.coded_bits(234, 60, true)?, 468);
    let next = fourth.extra(true)?;
    assert_eq!((next.symbols(), next.factor()), (4, 1));
    assert_eq!(next.coded_bits(234, 60, true)?, 588);
    assert_eq!(Boundary::new(1, 4)?.extra(true), Err(Error::Invalid));
    assert_eq!(Boundary::new(0, 1), Err(Error::Invalid));
    assert_eq!(Boundary::new(2, 5), Err(Error::Invalid));
    assert_eq!(Boundary::new(u32::MAX, 4)?.extra(false), Err(Error::Length));
    assert_eq!(
        Boundary::new(u32::MAX, 4)?.coded_bits(u32::MAX, 1, false),
        Err(Error::Length)
    );
    Ok(())
}

#[test]
fn ht_vht_ldpc_and_greenfield() -> Result<(), Error> {
    let ht = Rate::Ht {
        mcs: 0,
        bandwidth: Bandwidth::M20,
        gi: ShortGi::Normal,
    };
    let (symbols, plan) = ht.ldpc(23, false)?;
    assert_eq!(symbols, 9);
    assert_eq!(plan.information(), 200);
    assert_eq!(plan.available(), 468);
    assert_eq!(plan.codeword_bits(), 648);
    assert_eq!(plan.shortened(), 124);
    assert_eq!(plan.punctured(), 56);
    let p = preamble(
        Format::HtGreenfield,
        Ltf::Ht {
            data: 1,
            extension: 0,
        },
    );
    assert_eq!(ht.duration(23, p, LDPC)?.total_ns(), 60_000);
    assert_eq!(
        ht.duration(
            23,
            p,
            DataField {
                qualified_symbols: Some(8),
                ..LDPC
            }
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        ht.duration(23, p, DataField { stbc: true, ..LDPC }),
        Err(Error::Invalid)
    );
    let p = preamble(
        Format::HtMixed,
        Ltf::Ht {
            data: 2,
            extension: 1,
        },
    );
    assert!(
        ht.duration(23, p, DataField { stbc: true, ..LDPC })?
            .symbols
            .is_multiple_of(2)
    );
    Ok(())
}

#[test]
fn short_segment_capacity_and_minimal_boundary() -> Result<(), Error> {
    let he = Rate::He {
        mcs: 0,
        nss: 1,
        allocation: Allocation::Ru(Ru::R26),
        gi: Guard::Ns800,
        dcm: true,
    };
    assert_eq!(he.short_coded_bits()?, 2);
    let eht = Rate::Eht {
        mcs: 14,
        nss: 1,
        allocation: Allocation::Full(Bandwidth::M320),
        gi: Guard::Ns800,
    };
    assert_eq!(eht.short_coded_bits()?, 246);
    let he = Rate::He {
        mcs: 11,
        nss: 1,
        allocation: Allocation::Full(Bandwidth::M160),
        gi: Guard::Ns800,
        dcm: false,
    };
    let symbols = he.symbols()?;
    // 1960 data tones, 1024-QAM, rate 5/6. The last segment
    // completes the full symbol rather than repeating the rounded short size.
    let full = 19_600;
    let short = 4920;
    assert_eq!(symbols.coded_bits(), full);
    assert_eq!(he.short_coded_bits()?, short);
    let rate = symbols.code_rate();
    assert_eq!((rate.numerator(), rate.denominator()), (5, 6));
    for stbc in [false, true] {
        let group = if stbc { 2 } else { 1 };
        let mut previous = 0;
        let mut coded = 0;
        for whole_groups in 1..=16 {
            for (factor, increment) in (1..=4).zip([4920, 4920, 4920, 4840]) {
                coded += increment * group;
                let capacity = coded * 5 / 6;
                let boundary = Boundary::new(whole_groups * group, factor)?;
                assert_eq!(
                    boundary.information_bits(rate, full, short, stbc)?,
                    capacity
                );
                for requested in [previous + 1, capacity] {
                    let actual = Boundary::for_information(requested, rate, full, short, stbc)?;
                    assert_eq!(
                        (actual.symbols(), actual.factor()),
                        (whole_groups * group, factor)
                    );
                }
                previous = capacity;
            }
        }
    }
    assert_eq!(
        Boundary::minimum(0, full, short, false),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn malformed_stream_counts_rejected_before_stbc_arithmetic() {
    let modern = Ltf::Modern {
        count: 2,
        mode: LtfMode::Two800,
        midambles: 0,
    };
    for nss in 0..=u8::MAX {
        // NSS=1 is a positive control for each format. Other legal counts
        // need different training/STBC geometry, so skip them here.
        if (2..=8).contains(&nss) {
            continue;
        }
        let cases = [
            (
                Rate::Vht {
                    mcs: 0,
                    nss,
                    bandwidth: Bandwidth::M80,
                    gi: ShortGi::Normal,
                },
                preamble(Format::Vht, Ltf::Legacy(2)),
                true,
            ),
            (
                Rate::He {
                    mcs: 0,
                    nss,
                    allocation: Allocation::Full(Bandwidth::M80),
                    gi: Guard::Ns800,
                    dcm: false,
                },
                preamble(Format::HeSu, modern),
                true,
            ),
            (
                Rate::Eht {
                    mcs: 0,
                    nss,
                    allocation: Allocation::Full(Bandwidth::M80),
                    gi: Guard::Ns800,
                },
                preamble(
                    Format::EhtMu {
                        sig: 1,
                        compressed: true,
                    },
                    modern,
                ),
                false, // EHT does not support STBC
            ),
        ];
        for (rate, preamble, stbc) in cases {
            let field = DataField {
                stbc,
                qualified_symbols: Some(64),
                ..LDPC
            };
            if nss == 1 {
                assert_eq!(rate.spatial_streams(), Ok(1));
                assert!(rate.minimum_symbols(100, field).is_ok());
                assert!(rate.duration(100, preamble, field).is_ok());
            } else {
                assert_eq!(rate.spatial_streams(), Err(Error::Invalid));
                assert_eq!(rate.minimum_symbols(100, field), Err(Error::Invalid));
                assert_eq!(rate.duration(100, preamble, field), Err(Error::Invalid));
            }
        }
    }
}
