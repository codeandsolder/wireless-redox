// SPDX-License-Identifier: GPL-2.0-only
//! Compare TOAE register geometry and coefficient upload against original firmware.

use wireless_mt7925::ftm::{
    PhyTimingInput, TimingInput,
    engine::{Banks, Coefficient, CoefficientUpload, EngineInput, StageConfig, candidate_selector},
};

#[test]
fn coefficient_upload_matches_original_instruction_execution() -> Result<(), String> {
    let fixture = include_bytes!("ftm/engine-coefficients.bin");
    assert_eq!(fixture.len(), (1_344 + 224) * 4);
    for width in 0..=4 {
        for primary in 0..=15 {
            let upload = CoefficientUpload::new(width, primary).ok_or("valid table input")?;
            assert_eq!(upload.len(), 1_344);
            // The original mapping assigns subchannels across the FFT halves.
            // Independent oracle fixture holds the full positive sequence and
            // the negative final filter; masks obtained by executing all 80
            // width/primary combinations in the original oracle.
            let inverted = [0, 2, 14, 252, 65280][usize::from(width)] & (1 << primary) != 0;
            for (i, item) in upload.enumerate() {
                let index = if inverted && i >= 1_120 { i + 224 } else { i };
                let bytes = fixture.get(index * 4..index * 4 + 4).ok_or("fixture")?;
                let expected = [
                    u16::from_le_bytes([bytes[0], bytes[1]]),
                    u16::from_le_bytes([bytes[2], bytes[3]]),
                ];
                assert_eq!(
                    [item.value, item.index],
                    expected,
                    "width {width}, primary {primary}, item {i}"
                );
            }
        }
    }
    assert!(CoefficientUpload::new(5, 0).is_none());
    assert!(CoefficientUpload::new(0, 16).is_none());
    Ok(())
}

#[test]
fn bank_geometry_preserves_original_masks_and_clock_safe_gate_order() -> Result<(), String> {
    let banks = Banks::new(0, 0).ok_or("band zero")?;
    let changes = banks.enable(true);
    assert_eq!(
        changes.map(wireless_mt7925::ftm::engine::RegisterChange::address),
        [0x8308_0008, 0x8308_0004, 0x830a_3050, 0x830a_3054]
    );
    assert_eq!(
        changes.map(|change| change.apply(0)),
        [0x2000_0002, 0x2000_0002, 0xc, 0xc]
    );
    assert_eq!(changes[2].apply(0xc0), 0xcc);
    let mode = banks.receive_mode(3).ok_or("fine mode")?;
    assert_eq!(mode.apply(0x4000_0000), 0x4000_c000);
    let idle = banks.receive_mode(0).ok_or("idle mode")?;
    assert_eq!(idle.apply(0x4000_c000), 0x4000_0000);
    let disable = banks.enable(false);
    assert_eq!(disable[2].apply(0xcc), 0xc0);
    for logical in 0..2 {
        for physical in 0..2 {
            let bank = Banks::new(logical, physical).ok_or("bank")?;
            let a = bank.logical_register(0x8308_0004);
            let b = bank.logical_register(0x8308_0008);
            // Simulate each intermediate bus-visible state, not just
            // the equal endpoint values of the original transformation.
            let (mut va, mut vb) = (0x1234, 0x5678);
            for enabled in [true, true, false] {
                for change in bank.enable(enabled) {
                    if change.address() == a {
                        va = change.apply(va);
                    } else if change.address() == b {
                        vb = change.apply(vb);
                    }
                    assert!(va & 2 == 0 || vb & 2 != 0);
                }
                assert_eq!(va & 0x2000_0002, if enabled { 0x2000_0002 } else { 0 });
                assert_eq!(vb & 0x2000_0002, if enabled { 0x2000_0002 } else { 0 });
                assert_eq!(va & !0x2000_0002, 0x1234);
                assert_eq!(vb & !0x2000_0002, 0x5678);
            }
        }
    }
    let other = Banks::new(1, 0).ok_or("logical bank one")?;
    assert_eq!(other.indexed_ports(), banks.indexed_ports());
    assert_eq!(other.enable(true)[0].address(), 0x8309_0008);
    let second_phy = Banks::new(0, 1).ok_or("physical bank one")?;
    assert_eq!(second_phy.enable(true)[0].address(), 0x8308_0008);
    assert_eq!(second_phy.indexed_ports(), [0x831a_5e64, 0x831a_5e68]);
    assert_eq!(second_phy.availability(), 0x831a_5e88);
    // The original helper e00ac9a0 uses the logical bank, while
    // e00ac8ca shifts its separate physical argument by 20 bits.
    assert_eq!(
        banks.timing_ports(),
        [
            0x8308_0cb0,
            0x8308_0cb4,
            0x8308_0cb8,
            0x8308_0cbc,
            0x8308_0cc0,
            0x8308_0cc4,
            0x8308_0cc8,
            0x8308_1000
        ]
    );
    assert_eq!(
        banks.front_end_ports(),
        [0x8308_0c40, 0x8308_0ce8, 0x8308_0cc8]
    );
    assert_eq!(other.timing_ports()[6], 0x8309_0cc8);
    assert_eq!(other.front_end_ports(), banks.front_end_ports());
    assert_eq!(second_phy.timing_ports(), banks.timing_ports());
    assert_eq!(
        second_phy.front_end_ports(),
        [0x8318_0c40, 0x8318_0ce8, 0x8318_0cc8]
    );
    assert_eq!(Banks::BUSY_STATUS, 0x830a_5e88);
    // e00ac346: BFOZ (0,4) maps input a2=1 to bit 4, while
    // BFOZ (1,3) inserts a3 in bits 3:1. The preceding ANDI -31
    // retains bit 0; readback need not retain the write-only field.
    let coefficient = Coefficient {
        value: 0x400,
        index: 0,
    };
    assert_eq!(coefficient.selector_word(0), 0x0800_0014);
    assert_eq!(coefficient.selector_word(u32::MAX), 0x0800_0015);
    assert_eq!(candidate_selector(0, 4, 1), Some(0x9b));
    assert_eq!(candidate_selector(0, 4, 0), Some(0x9a));
    assert_eq!(candidate_selector(1, 4, 1), Some(0x13b));
    assert_eq!(candidate_selector(3, 4, 1), Some(0x27b));
    assert_eq!(candidate_selector(15, 4, 1), Some(0x9fb));
    assert_eq!(candidate_selector(16, 0, 1), None);
    assert_eq!(candidate_selector(0, 5, 1), None);
    Ok(())
}

#[test]
fn decode_captured_phy_input_before_stock_correction() -> Result<(), String> {
    // PHY from the first latched record of 2z2UN7; exact firmware
    // fields were retained in the workspace before loading coefficients.
    // Representative ordinary header from the actual host-route captures.
    let report = TimingInput {
        flags: 0x2700,
        selector: 96,
        code: 0,
        metadata: 0x0340,
        header: 0x0102,
        address: [0; 6],
        optional: Some(0),
        input_ticks: 0,
        timing_metadata: 0,
        trailing_metadata: [0; 4],
    };
    let phy = PhyTimingInput {
        words: [
            0x100a,
            0x001c_0006,
            0x5000_3408,
            0x0003_8000,
            0xaa098,
            0x0604_0000,
            0x2002_0c00,
        ],
        width_config: 0x8000_0000,
    };
    let input = EngineInput::decode(report, phy, 0, 0x0101_0000, 0x801f_945a, 0x2002_0c00)
        .ok_or("normal report")?;
    assert_eq!(
        (input.width, input.mode, input.request, input.primary),
        (0, 0, 2, 0)
    );
    assert_eq!((input.groups, input.chains, input.paths), (1, 2, 2));
    assert_eq!(input.noise_signal, 6);
    assert_eq!(input.retained_gain, 0x001f_945a);
    assert_eq!(input.filter_index(), Some(0));
    assert!(!input.retained_flag);
    // The later independent read of 83080cc8 must describe the same
    // original latched word, not just carry a plausible flag value.
    assert!(EngineInput::decode(report, phy, 0, 0x0101_0000, 0x801f_945a, 0x2302_0c00).is_none());
    let mut flagged = phy;
    flagged.words[6] = 0x2302_0c00;
    let flagged = EngineInput::decode(report, flagged, 0, 0x0101_0000, 0x801f_945a, 0x2302_0c00)
        .ok_or("coherent flagged report")?;
    assert!(flagged.retained_flag);
    assert_eq!(flagged.paths, 2);

    // Original control-flow cases: class 13 follows ordinary preparation
    // even with the optional flag; class 8 permits absent bit 9 but does
    // not bypass special preparation. Class 5 has a different readiness
    // routine. These are geometry checks, not permission to access MMIO.
    for (class, flags, ordinary) in [
        (13, 0x0600, true),
        (13, 0x0400, false),
        (13, 0x0200, true),
        (8, 0, true),
        (8, 0x0400, false),
        (8, 0x0600, false),
        (5, 0x0200, false),
        (5, 0x0600, false),
        (0, 0x0200, true),
        (0, 0x0600, false),
        (0, 0, false),
        (15, 0x0200, true),
    ] {
        let report = TimingInput {
            metadata: class << 6,
            flags,
            optional: (flags & 0x400 != 0).then_some(0),
            ..report
        };
        assert_eq!(
            EngineInput::decode(report, phy, 0, 0x0101_0000, 0x801f_945a, 0x2002_0c00).is_some(),
            ordinary,
            "class {class}, flags {flags:#x}"
        );
    }
    // Different logical/physical register addresses are not duplicate
    // observations. Their values may differ; the transaction still rejects
    // unqualified nonzero bank execution independently.
    let other = TimingInput {
        metadata: report.metadata | 0x4000,
        ..report
    };
    assert!(EngineInput::decode(other, phy, 0, 0x0101_0000, 0x801f_945a, 0x2302_0c00).is_some());
    assert!(EngineInput::decode(report, phy, 1, 0x0101_0000, 0x801f_945a, 0x2302_0c00).is_some());
    Ok(())
}

#[test]
fn stage_configuration_matches_original_execution() -> Result<(), String> {
    let fixture = include_bytes!("ftm/engine-stage.bin");
    assert_eq!(fixture.len(), 128 * 23 * 4);
    for record in fixture.as_chunks::<{ 23 * 4 }>().0 {
        let mut words = [0_u32; 23];
        for (word, bytes) in words.iter_mut().zip(record.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let prior: [u32; 16] = words[3..19].try_into().map_err(|_| "bank")?;
        let algorithm = u8::try_from(words[1]).map_err(|_| "algorithm")?;
        let stage = u8::try_from(words[2]).map_err(|_| "stage")?;
        let actual = StageConfig::new(algorithm, stage, words[0], prior).ok_or("stage")?;
        assert_eq!(
            [
                u32::from(actual.state),
                u32::from(actual.stage),
                actual.fft[0],
                actual.fft[1]
            ],
            words[19..],
            "algorithm {algorithm}, stage {stage}, initial {}",
            words[0]
        );
    }
    assert!(StageConfig::new(2, 0, 0, [0; 16]).is_none());
    assert!(StageConfig::new(0, 16, 0, [0; 16]).is_none());
    // The stock live stage transitions preserve the path map.
    // e00ac634 is C.LUI with signed immediate -1, not unsigned 63.
    let first = StageConfig::new(0, 0, 0, [0; 16]).ok_or("first stage")?;
    assert_eq!(first.state_word(0x0808_4000), 0x0808_4080);
    let next = StageConfig::new(0, 1, 0, [0; 16]).ok_or("next stage")?;
    assert_eq!(next.state_word(0x0808_4080), 0x0808_4088);
    Ok(())
}

#[test]
fn preparation_matches_original_pass_arguments() -> Result<(), String> {
    use wireless_mt7925::ftm::engine::Preparation;
    let fixture = include_bytes!("ftm/engine-pass.bin");
    let mut records = fixture.as_chunks::<12>().0.iter();
    let mut input = EngineInput {
        banks: Banks::new(0, 0).ok_or("banks")?,
        request: 2,
        mode: 0,
        width: 0,
        primary: 0,
        signal_class: 0,
        noise_signal: 6,
        groups: 1,
        chains: 2,
        paths: 2,
        gain_class: 0,
        retained_gain: 0,
        retained_flag: false,
    };
    let mut compare = |input, index| -> Result<(), String> {
        let plan = Preparation::new(input).ok_or("preparation")?;
        let pass = plan.pass(index).ok_or("pass")?;
        let expected = records.next().ok_or("fixture")?.as_chunks::<2>().0;
        assert_eq!(
            [
                pass.gain,
                pass.paths,
                pass.csd[0][0],
                pass.csd[0][1],
                pass.csd[1][0],
                pass.csd[1][1]
            ],
            core::array::from_fn(|i| u16::from_le_bytes(expected[i])),
            "{input:?} pass {index}"
        );
        assert!(plan.pass(plan.pass_count()).is_none());
        Ok(())
    };
    for width in 0..5 {
        for mode in 0..5 {
            for primary in 0..16 {
                for gain_class in [0, 1, 2, 4, 5] {
                    input.width = width;
                    input.mode = mode;
                    input.primary = primary;
                    input.gain_class = gain_class;
                    compare(input, 0)?;
                }
            }
        }
    }
    input.width = 0;
    input.mode = 0;
    input.primary = 0;
    input.gain_class = 1;
    for chains in 1..=4 {
        for groups in 1..=8 {
            input.chains = chains;
            input.groups = groups;
            input.paths = chains * groups;
            for index in 0..=(input.paths >> 2) {
                compare(input, index)?;
            }
        }
    }
    assert!(records.next().is_none());
    input.chains = 0;
    assert!(Preparation::new(input).is_none());
    Ok(())
}

#[test]
fn preparation_register_images_match_original_mmio_execution() -> Result<(), String> {
    use wireless_mt7925::ftm::engine::Preparation;
    let fixture = include_bytes!("ftm/engine-mmio.bin");
    assert_eq!(fixture.len(), 128 * 34 * 4);
    for record in fixture.as_chunks::<{ 34 * 4 }>().0 {
        let words: [u32; 34] =
            core::array::from_fn(|i| u32::from_le_bytes(record.as_chunks::<4>().0[i]));
        let byte = |index: usize| words[index].to_le_bytes()[0];
        let chains = byte(8);
        let input = EngineInput {
            banks: Banks::new(byte(1), byte(11)).ok_or("banks")?,
            request: byte(3),
            mode: byte(6),
            width: byte(5),
            primary: byte(4),
            signal_class: byte(2),
            noise_signal: words[7],
            groups: byte(9) / chains,
            chains,
            paths: byte(9),
            gain_class: [0, 1, 2, 4, 5][usize::from(byte(10))],
            retained_gain: 0,
            retained_flag: false,
        };
        let plan = Preparation::new(input).ok_or("plan")?;
        let registers = [
            0x830a_5bc4,
            0x830a_5e10,
            0x830a_5e50,
            0x830a_5e54,
            0x830a_5e58,
            0x830a_5e5c,
            0x830a_5e60,
        ]
        .map(|addr| input.banks.phy_register(addr));
        let mut image: [u32; 7] = words[13..20].try_into().map_err(|_| "image")?;
        let apply = |image: &mut [u32; 7],
                     writes: &[wireless_mt7925::ftm::engine::RegisterChange]|
         -> Result<(), String> {
            for change in writes {
                let position = registers
                    .iter()
                    .position(|&addr| addr == change.address())
                    .ok_or("unexpected register")?;
                image[position] = change.apply(image[position]);
            }
            Ok(())
        };
        apply(&mut image, &plan.initial_writes())?;
        assert_eq!(image, words[20..27], "{input:?} initial");
        apply(&mut image, &plan.pass_writes(byte(0)).ok_or("pass")?)?;
        assert_eq!(image, words[27..34], "{input:?} pass {}", byte(0));
    }
    Ok(())
}

fn next_raw<T: core::str::FromStr>(
    fields: &mut core::str::SplitAsciiWhitespace<'_>,
) -> Result<T, String> {
    fields
        .next()
        .ok_or_else(|| "truncated raw firmware oracle fixture".to_owned())?
        .parse()
        .map_err(|_| "invalid raw firmware oracle fixture value".to_owned())
}

#[test]
fn raw_indexed_samples_match_original_firmware_search() -> Result<(), String> {
    use wireless_mt7925::ftm::fine::{
        FineDelayCandidate, FineEstimate, FineSearch, FineStageEnergy, FineStageResult,
    };

    // The oracle executes e0061d58, e0061722 and e0061446 as well as
    // the original search; only the physical indexed reads are supplied.
    let mut fields = include_str!("ftm/raw-search-vectors.txt").split_ascii_whitespace();
    let searches: usize = next_raw(&mut fields)?;
    assert_eq!(searches, 64);
    let mut stage_total = 0;
    for case in 0..searches {
        let mode = next_raw(&mut fields)?;
        let initial = next_raw(&mut fields)?;
        let gain = next_raw(&mut fields)?;
        let count: usize = next_raw(&mut fields)?;
        let estimate: i16 = next_raw(&mut fields)?;
        let mut search = FineSearch::from_registers(mode, initial, gain).ok_or("oracle mode")?;
        assert!((1..=16).contains(&count));
        stage_total += count;
        for stage in 0..count {
            let residual = next_raw(&mut fields)?;
            let expected = FineStageResult {
                selected: next_raw(&mut fields)?,
                distribution: next_raw(&mut fields)?,
                spread: next_raw(&mut fields)?,
                strength: next_raw(&mut fields)?,
                energy: FineStageEnergy {
                    threshold: next_raw(&mut fields)?,
                    remaining: next_raw(&mut fields)?,
                    previous: next_raw(&mut fields)?,
                },
                earliest_only: next_raw::<u8>(&mut fields)? == 1,
                continue_search: next_raw::<u8>(&mut fields)? == 1,
            };
            let mut candidates = Vec::new();
            for _ in 0..=stage {
                let mut words = [0; 5];
                for word in &mut words {
                    *word = next_raw(&mut fields)?;
                }
                candidates.push(FineDelayCandidate::from_engine_words(words));
            }
            assert_eq!(search.estimate(), None);
            assert_eq!(
                search.advance(&candidates, residual),
                Some(expected),
                "raw search {case}, stage {stage}"
            );
            assert_eq!(expected.continue_search, stage + 1 < count);
        }
        assert_eq!(search.estimate(), FineEstimate::new(estimate));
    }
    assert_eq!(stage_total, 287);
    assert_eq!(fields.next(), None);
    Ok(())
}

#[test]
fn physical_wyse_candidate_prefixes_match_original_search() -> Result<(), String> {
    use wireless_mt7925::ftm::fine::{FineDelayCandidate, FineEstimate, FineSearch};

    type PhysicalStage<'a> = (&'a [[u32; 5]], u32, i16, u32, bool);

    // ap-test-pGISBc, 2026-12-10, after restoring indexed selection
    // bit 4. Original RV32 replay of these exact live words independently
    // selected 1044, 903, 903 and terminated after the third stage.
    let mut search = FineSearch::from_registers(0, 893_954, 56).ok_or("physical input")?;
    let stages: [PhysicalStage<'_>; 3] = [
        (
            &[[1044, 1_052_573_052, 988_939_005, 1_052_573_052, 988_939_005]],
            0,
            1044,
            498_307,
            true,
        ),
        (
            &[
                [1044, 8_519_940, 920_025_813, 8_519_940, 920_025_813],
                [
                    903,
                    1_025_571_398,
                    1_016_201_953,
                    1_025_571_398,
                    1_016_201_953,
                ],
            ],
            11_444,
            903,
            728_448,
            true,
        ),
        (
            &[
                [1044, 1_049_558_330, 886_503_031, 1_049_558_330, 886_503_031],
                [903, 819_687_082, 1_017_053_896, 819_687_082, 1_017_053_896],
                [1268, 1_052_015_933, 916_715_205, 1_052_015_933, 916_715_205],
            ],
            12_100,
            903,
            875_392,
            false,
        ),
    ];
    for (words, residual, selected, strength, more) in stages {
        let candidates: Vec<_> = words
            .iter()
            .copied()
            .map(FineDelayCandidate::from_engine_words)
            .collect();
        let result = search
            .advance(&candidates, residual)
            .ok_or("physical stage")?;
        assert_eq!(
            (result.selected, result.strength, result.continue_search),
            (selected, strength, more)
        );
    }
    assert_eq!(search.estimate(), FineEstimate::new(903));
    Ok(())
}

#[test]
fn timestamp_lanes_and_bias_match_original_instruction_execution() -> Result<(), String> {
    use wireless_mt7925::ftm::{
        Pair,
        correction::{SecondLane, TableAdjustment, TableCoefficients, TimestampCorrection},
        fine::FineEstimate,
    };
    // These are captured DLM table contents used by the independent RV32
    // oracle, not default coefficients in the production implementation.
    let second = [940, 240, 112];
    let first = [
        [2454, 2338, 2367],
        [0, 1254, 1283],
        [0, 0, 750],
        [0; 3],
        [0; 3],
    ];
    let bias = [2454, 1254, 750];
    let mut count = 0;
    for (case, line) in include_str!("ftm/timestamp-correction.txt")
        .lines()
        .enumerate()
    {
        let mut fields = line.split_ascii_whitespace();
        let gate = next_raw(&mut fields)?;
        let format: u8 = next_raw(&mut fields)?;
        let width: u8 = next_raw(&mut fields)?;
        let mode = next_raw(&mut fields)?;
        let role = next_raw(&mut fields)?;
        let fraction: u32 = next_raw(&mut fields)?;
        let fine = FineEstimate::new(next_raw(&mut fields)?).ok_or("fine")?;
        let retained_bias = next_raw(&mut fields)?;
        let input_ticks = next_raw(&mut fields)?;
        let coarse: u64 = next_raw(&mut fields)?;
        let alternate = next_raw(&mut fields)?;
        let code = next_raw(&mut fields)?;
        let timing_metadata = next_raw(&mut fields)?;
        let selected =
            TableCoefficients::select(width, mode, &second, &first, &bias).ok_or("table")?;
        assert_eq!(
            selected,
            TableCoefficients {
                second: next_raw(&mut fields)?,
                first: next_raw(&mut fields)?,
                bias: next_raw(&mut fields)?,
            }
        );
        let expected = TimestampCorrection {
            pair: Pair {
                first: next_raw(&mut fields)?,
                second: next_raw(&mut fields)?,
            },
            next_bias: next_raw(&mut fields)?,
        };
        assert_eq!(fields.next(), None);
        let input = TimingInput {
            flags: 0,
            selector: 1,
            code,
            metadata: 0,
            header: 0,
            address: [0; 6],
            optional: None,
            input_ticks,
            timing_metadata,
            trailing_metadata: [0; 4],
        };
        let source = if format == 1 {
            SecondLane::Alternate {
                counter: alternate,
                role,
            }
        } else {
            let bytes = coarse.to_le_bytes();
            let low = u32::from_le_bytes(bytes[..4].try_into().map_err(|_| "coarse")?);
            let high = u32::from_le_bytes(bytes[4..].try_into().map_err(|_| "coarse")?);
            SecondLane::Ordinary(PhyTimingInput {
                words: [0, 0, fraction << 8, 0, low, high, 0],
                width_config: u32::from(width) << 24,
            })
        };
        let table = TableAdjustment::from_gate(gate, Some(selected)).ok_or("gate")?;
        assert_eq!(
            TimestampCorrection::calculate(input, source, fine, table, retained_bias),
            Some(expected),
            "original timestamp case {case}"
        );
        count += 1;
    }
    assert_eq!(count, 600);
    assert_eq!(TableAdjustment::from_gate(1, None), None);
    assert_eq!(
        TableAdjustment::from_gate(2, None),
        Some(TableAdjustment::Disabled)
    );
    assert_eq!(
        TableCoefficients::select(3, 0, &second, &first, &bias),
        None
    );
    assert_eq!(
        TableCoefficients::select(0, 5, &second, &first, &bias),
        None
    );
    Ok(())
}

#[test]
fn live_latch_admission_allows_dma_skew_but_rejects_ambiguous_identity() -> Result<(), String> {
    use core::num::NonZeroU64;
    use wireless_mt7925::ftm::admission::{Candidate, LatchWindow};

    // JEKpi7: frame and matching report were delivered 3.280211 ms
    // apart, despite a single held latch. Relative to the frame arrival:
    // route already active, latch observed about 344 us later.
    let window = LatchWindow::new(0, 344_224, NonZeroU64::new(5_000_000).ok_or("budget")?)
        .ok_or("window")?;
    let matching = Candidate {
        vector: 237,
        selector: 236,
        frame_ns: 0,
        report_ns: 3_280_211,
        frames: 1,
        reports: 1,
    };
    assert_eq!(
        window
            .select(4_000_000, [matching])
            .map(core::num::NonZeroU8::get),
        Some(237)
    );
    assert_eq!(window.select(3_000_000, [matching]), None);
    assert_eq!(window.select(5_344_224, [matching]), None);
    for ambiguous in [
        Candidate {
            frames: 2,
            ..matching
        },
        Candidate {
            reports: 2,
            ..matching
        },
    ] {
        assert_eq!(window.select(4_000_000, [ambiguous]), None);
    }
    let wrapped = Candidate {
        vector: 1,
        selector: 255,
        ..matching
    };
    assert_eq!(window.select(4_000_000, [matching, wrapped]), None);
    assert_eq!(
        window
            .select(
                4_000_000,
                [Candidate {
                    frame_ns: 3_280_211,
                    report_ns: 0,
                    vector: 1,
                    selector: 255,
                    ..matching
                }]
            )
            .map(core::num::NonZeroU8::get),
        Some(1)
    );
    assert_eq!(
        window.select(
            4_000_000,
            [Candidate {
                vector: 238,
                ..matching
            }]
        ),
        None
    );
    assert_eq!(
        window.select(
            4_000_000,
            [Candidate {
                selector: 0,
                ..matching
            }]
        ),
        None
    );
    assert_eq!(
        window.select(
            4_000_000,
            [Candidate {
                reports: 0,
                ..matching
            }]
        ),
        None
    );
    let next = LatchWindow::new(1, 344_224, NonZeroU64::MIN).ok_or("window")?;
    assert_eq!(next.select(344_224, [matching]), None);
    Ok(())
}

#[test]
fn phy_snapshot_requires_held_latch_before_and_after_stable_register_reads() {
    use wireless_mt7925::ftm::admission::coherent_phy_snapshot;

    // xaD3jz: previous exchange's register bank was visible during the
    // initial capture, then the actual FTM counter appeared. An asserted
    // end status does not establish that the earlier reads belonged to it.
    let old = PhyTimingInput {
        words: [
            0x000b_0742,
            0x0024_0002,
            0x5380_3608,
            0x3942_9400,
            598_946,
            0x1204_0000,
            0x0002_0c00,
        ],
        width_config: 0x8000_0000,
    };
    let current = PhyTimingInput {
        words: [
            0x0000_054a,
            0x0020_0002,
            0x4e80_3108,
            0x5783_7c00,
            694_306,
            0x0204_0000,
            0x2002_0c00,
        ],
        width_config: 0x8000_0000,
    };
    let idle = 0xe0d3_4d34;
    let held = 0xf0d3_4d34;
    assert_eq!(coherent_phy_snapshot(idle, old, old, held), None);
    assert_eq!(coherent_phy_snapshot(held, old, current, held), None);
    assert_eq!(coherent_phy_snapshot(held, current, current, idle), None);
    assert_eq!(
        coherent_phy_snapshot(held, current, current, held),
        Some(current)
    );
    // A changed fraction or width is also a torn input even if the
    // coarse counter happens to be unchanged.
    let mut changed = current;
    changed.words[2] ^= 0x100;
    assert_eq!(coherent_phy_snapshot(held, current, changed, held), None);
    changed = current;
    changed.width_config ^= 1 << 24;
    assert_eq!(coherent_phy_snapshot(held, current, changed, held), None);
}

#[test]
fn captured_status_transition_does_not_admit_preceding_phy_registers() {
    use wireless_mt7925::ftm::admission::coherent_phy_snapshot;

    // 9a2dCo, two consecutive captures separated by 1.773417 ms.
    // The old post-only status read would accept the first snapshot:
    // its late RMAC status is f0d34d34 even though both status reads
    // bracketing the PHY words are e0d34d34.
    let old = PhyTimingInput {
        words: [
            0x000b_063d,
            0x0024_0002,
            0x5200_3b08,
            0x0003_7c00,
            597_984,
            0x0a02_0000,
            0x1302_0c00,
        ],
        width_config: 0x8000_0000,
    };
    let current = PhyTimingInput {
        words: [
            0x0000_0547,
            0x0024_0002,
            0x4d80_3708,
            0x0003_7c00,
            693_344,
            0x0803_0000,
            0x2002_0c00,
        ],
        width_config: 0x8000_0000,
    };
    let idle = 0xe0d3_4d34;
    let held = 0xf0d3_4d34;
    assert_eq!(coherent_phy_snapshot(idle, old, old, idle), None);
    assert_eq!(
        coherent_phy_snapshot(held, current, current, held),
        Some(current)
    );
}

const NATIVE_BURSTS: &[(u8, u8, bool, &[i64])] = &[
    (
        6,
        6,
        false,
        &[1_766_355, 1_766_662, 1_769_127, 1_832_040, 1_761_967],
    ),
    (
        1,
        6,
        false,
        &[1_814_703, 1_816_123, 1_816_444, 1_815_768, 1_815_455],
    ),
    (
        11,
        6,
        false,
        &[1_801_631, 1_768_417, 2_193_191, 1_766_454, 1_763_811],
    ),
    (
        6,
        6,
        false,
        &[1_796_641, 1_799_326, 1_796_875, 1_796_751, 1_798_000],
    ),
    (
        6,
        6,
        false,
        &[1_768_454, 1_773_413, 1_770_014, 1_765_352, 1_766_967],
    ),
    (
        6,
        6,
        false,
        &[1_765_283, 1_760_285, 2_188_780, 1_764_397, 1_773_392],
    ),
    (
        6,
        6,
        false,
        &[1_768_087, 1_766_960, 1_767_249, 1_767_270, 1_764_860],
    ),
    (
        6,
        12,
        true,
        &[
            1_762_483, 1_757_030, 1_828_823, 1_757_058, 2_185_675, 1_758_367, 1_756_963, 1_760_800,
            1_759_066, 2_182_735, 2_184_655, 1_823_748,
        ],
    ),
    (
        11,
        11,
        false,
        &[
            1_809_453, 2_234_875, 2_230_138, 1_809_375, 1_809_168, 1_762_791, 1_753_880, 1_805_950,
            1_809_045, 1_809_300,
        ],
    ),
    (
        6,
        6,
        false,
        &[2_183_555, 1_758_962, 1_758_038, 2_184_218, 1_759_128],
    ),
    (
        6,
        6,
        false,
        &[2_186_794, 1_879_808, 1_763_156, 1_763_479, 2_188_833],
    ),
];

fn native_capture_frame<'a>(
    data: &mut &'a [u8],
) -> Result<
    (
        wireless_mt7925::mac_rx::Metadata,
        wireless_ieee80211::ranging::Ftm<'a>,
    ),
    String,
> {
    use wireless_ieee80211::{frame::Frame, ranging::Ftm};
    use wireless_mt7925::mac_rx;
    let (len, rest) = data.split_first_chunk::<2>().ok_or("frame length")?;
    let (raw, rest) = rest
        .split_at_checked(usize::from(u16::from_le_bytes(*len)))
        .ok_or("frame")?;
    *data = rest;
    let rx = mac_rx::parse(raw.chunks(7)).map_err(|e| format!("{e:?}"))?;
    let frame = Ftm::parse(Frame::parse(&raw[rx.offset..]).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("{e:?}"))?;
    Ok((rx, frame))
}

fn native_capture_pair(
    data: &mut &[u8],
    rx: &wireless_mt7925::mac_rx::Metadata,
    frame: wireless_ieee80211::ranging::Ftm<'_>,
) -> Result<wireless_mt7925::ftm::Pair, String> {
    use wireless_ieee80211::scatter::Span;
    use wireless_mt7925::ftm::{
        Pair, TimingReport,
        correction::{SecondLane, TableAdjustment, TimestampCorrection},
        fine::FineEstimate,
    };
    let (tmr, rest) = data.split_first_chunk::<48>().ok_or("timing report")?;
    let (timing, rest) = rest.split_first_chunk::<67>().ok_or("timing inputs")?;
    *data = rest;
    let input = TimingReport::parse(Span::linear(tmr))
        .map_err(|e| format!("{e:?}"))?
        .input();
    assert_eq!(
        input.rx_vector_candidate().map(core::num::NonZeroU8::get),
        Some(rx.rx_vector_sequence())
    );
    assert_eq!(input.address, frame.header().addresses.transmitter);
    let mut words = [0; 8];
    let (phy_words, trailing) = timing[..32].as_chunks::<4>();
    assert_eq!(trailing, []);
    for (dst, bytes) in words.iter_mut().zip(phy_words) {
        *dst = u32::from_le_bytes(*bytes);
    }
    let phy = PhyTimingInput {
        words: words[..7].try_into().map_err(|_| "PHY words")?,
        width_config: words[7],
    };
    // Independent ancillary values from the original capture receipt,
    // not reconstructed from the coherent PHY words.
    let mut ancillary = [0; 3];
    for (dst, bytes) in ancillary.iter_mut().zip(timing[55..].as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*bytes);
    }
    let [gain, retained, flag] = ancillary;
    let decoded = EngineInput::decode(input, phy, 0, gain, retained, flag)
        .ok_or("coherent original engine input")?;
    assert_eq!(decoded.retained_flag, phy.words[6] & (1 << 25) != 0);
    assert!(EngineInput::decode(input, phy, 0, gain, retained, flag ^ (1 << 25)).is_none());
    let fine = FineEstimate::new(i16::from_le_bytes(
        timing[32..34].try_into().map_err(|_| "fine")?,
    ))
    .ok_or("fine domain")?;
    let table = TableAdjustment::from_gate(timing[34], None).ok_or("table gate")?;
    let bias = i32::from_le_bytes(timing[35..39].try_into().map_err(|_| "bias")?);
    let expected_pair = Pair {
        first: u64::from_le_bytes(timing[39..47].try_into().map_err(|_| "first")?),
        second: u64::from_le_bytes(timing[47..55].try_into().map_err(|_| "second")?),
    };
    let correction =
        TimestampCorrection::calculate(input, SecondLane::Ordinary(phy), fine, table, bias)
            .ok_or("correction")?;
    assert_eq!(correction.pair, expected_pair);
    assert_eq!(correction.next_bias, bias);
    Ok(correction.pair)
}

fn check_native_feedback(
    frame: wireless_ieee80211::ranging::Ftm<'_>,
    token: u8,
    prior: wireless_mt7925::ftm::Pair,
    expected: i64,
) -> Result<(), String> {
    let feedback = frame.feedback().ok_or("missing feedback")?;
    assert_eq!(feedback.token.get(), token);
    let local = prior.reporting_ticks().map_err(|e| format!("{e:?}"))?;
    let local = i64::try_from(local.first - local.second).map_err(|_| "local")?;
    let remote =
        i64::try_from(feedback.toa.ticks() - feedback.tod.ticks()).map_err(|_| "remote")?;
    assert_eq!(remote - local, expected);
    assert_eq!(feedback.tod.error().to_wire(), [0; 2]);
    assert_eq!(feedback.toa.error().to_wire(), [0; 2]);
    Ok(())
}

#[test]
fn captured_native_bursts_match_original_timestamps_and_peer_followups() -> Result<(), String> {
    use core::num::NonZeroU8;
    // Eleven actual bursts, including a terminal feedback without its own TMR.
    // Original RX frame, TMR, coherent PHY words, independently read
    // ancillary words, oracle fine/lanes and table/bias. Nominal
    // diagnostic intervals, not calibrated range.
    let mut data = &include_bytes!("ftm/native-burst.bin")[..];
    for &(channel, count, terminal, residuals) in NATIVE_BURSTS {
        let (header, rest) = data.split_first_chunk::<3>().ok_or("burst header")?;
        assert_eq!(*header, [channel, count, u8::from(terminal)]);
        data = rest;
        let mut previous = None;
        let mut matched = 0;
        for index in 0..count {
            let dialog = if !terminal && index + 1 == count {
                None
            } else {
                Some(12 + index)
            };
            let (rx, frame) = native_capture_frame(&mut data)?;
            let pair = native_capture_pair(&mut data, &rx, frame)?;
            if let Some((token, prior)) = previous.take() {
                check_native_feedback(frame, token, prior, residuals[matched])?;
                matched += 1;
            } else {
                assert_eq!(dialog, Some(12));
                assert_eq!(frame.feedback(), None);
            }
            assert_eq!(frame.dialog().map(NonZeroU8::get), dialog);
            previous = dialog.map(|token| (token, pair));
        }
        if terminal {
            let (times, rest) = data
                .split_first_chunk::<16>()
                .ok_or("terminal timestamps")?;
            let arrival = u64::from_le_bytes(times[..8].try_into().map_err(|_| "arrival")?);
            let end = u64::from_le_bytes(times[8..].try_into().map_err(|_| "end")?);
            assert_eq!(end - arrival, 2_016);
            data = rest;
            let (_, frame) = native_capture_frame(&mut data)?;
            assert_eq!(frame.dialog(), None);
            let (token, prior) = previous.take().ok_or("prior terminal exchange")?;
            check_native_feedback(frame, token, prior, residuals[matched])?;
            matched += 1;
        }
        assert!(previous.is_none());
        assert_eq!(matched, residuals.len());
    }
    assert_eq!(data, []);
    Ok(())
}

fn stock_fixtures() -> Result<(&'static [u8], &'static [u8]), String> {
    let (length, data) = include_bytes!("ftm/stock-feedback.bin")
        .split_first_chunk::<2>()
        .ok_or("stock fixture header")?;
    data.split_at_checked(usize::from(u16::from_le_bytes(*length)))
        .ok_or_else(|| "stock fixture length".into())
}

#[test]
fn captured_stock_pairs_reproduce_second_lane_and_peer_feedback() -> Result<(), String> {
    use wireless_ieee80211::{frame::Frame, ranging::Ftm};
    use wireless_mt7925::{
        ftm::{Pair, WorkspaceCorrection, fine::FineEstimate},
        mac_rx,
    };

    // kHNqnA: MCU-owned route, three newly produced stable ready workspace pairs,
    // matched by unique original RX vector/selector and following dialog.
    // The MCU route hides the original TMR from the host, so only the second
    // lane is independently reconstructed; the first is the actual workspace.
    // Peer validity stayed clear; this is not a committed peer observation.
    let (mut data, _) = stock_fixtures()?;
    for (dialog, residual, alternate) in [
        (12, 1_766_523_i64, false),
        (14, 1_803_378, true),
        (16, 1_807_317, true),
    ] {
        let (len, rest) = data.split_first_chunk::<2>().ok_or("frame length")?;
        let (raw, rest) = rest
            .split_at_checked(usize::from(u16::from_le_bytes(*len)))
            .ok_or("frame")?;
        let (len, rest) = rest.split_first_chunk::<2>().ok_or("feedback length")?;
        let (next_raw, rest) = rest
            .split_at_checked(usize::from(u16::from_le_bytes(*len)))
            .ok_or("feedback frame")?;
        let (timing, rest) = rest.split_first_chunk::<79>().ok_or("stock timing")?;
        data = rest;
        let rx = mac_rx::parse(raw.chunks(7)).map_err(|e| format!("{e:?}"))?;
        let next_rx = mac_rx::parse(next_raw.chunks(7)).map_err(|e| format!("{e:?}"))?;
        let frame = Ftm::parse(Frame::parse(&raw[rx.offset..]).map_err(|e| format!("{e:?}"))?)
            .map_err(|e| format!("{e:?}"))?;
        let next =
            Ftm::parse(Frame::parse(&next_raw[next_rx.offset..]).map_err(|e| format!("{e:?}"))?)
                .map_err(|e| format!("{e:?}"))?;
        assert_eq!(frame.dialog().map(core::num::NonZeroU8::get), Some(dialog));
        assert_eq!(
            frame.header().addresses.transmitter,
            next.header().addresses.transmitter
        );
        let feedback = next.feedback().ok_or("stock followup")?;
        assert_eq!(feedback.token.get(), dialog);
        assert_eq!(rx.rx_vector_sequence(), timing[0] + 1);
        let mut words = [0; 8];
        let (phy_words, trailing) = timing[1..33].as_chunks::<4>();
        assert_eq!(trailing, []);
        for (dst, bytes) in words.iter_mut().zip(phy_words) {
            *dst = u32::from_le_bytes(*bytes);
        }
        let phy = PhyTimingInput {
            words: words[..7].try_into().map_err(|_| "PHY words")?,
            width_config: words[7],
        };
        let fine = FineEstimate::new(i16::from_le_bytes(
            timing[33..35].try_into().map_err(|_| "fine")?,
        ))
        .ok_or("fine domain")?;
        let stored = Pair {
            first: u64::from_le_bytes(timing[35..43].try_into().map_err(|_| "first")?),
            second: u64::from_le_bytes(timing[43..51].try_into().map_err(|_| "second")?),
        };
        let workspace = WorkspaceCorrection {
            format: timing[51],
            fine_paths: timing[52],
            table_state: timing[53],
            width_shift: timing[54],
            fraction: i16::from_le_bytes(timing[55..57].try_into().map_err(|_| "fraction")?),
            fine: i16::from_le_bytes(timing[57..59].try_into().map_err(|_| "scaled fine")?),
            coarse: u64::from_le_bytes(timing[59..67].try_into().map_err(|_| "coarse")?),
            alternate: u64::from_le_bytes(timing[67..75].try_into().map_err(|_| "alternate")?),
            last_fine_estimate: fine.raw(),
            table_bias: i32::from_le_bytes(timing[75..79].try_into().map_err(|_| "bias")?),
        };
        assert_eq!(workspace.single_pass_fine(), Some(fine));
        let candidates = workspace.coarse_candidates().ok_or("ordinary workspace")?;
        assert_eq!(candidates[0], stored.second);
        assert_eq!(phy.coarse(), workspace.coarse);
        assert_eq!(
            i32::from(phy.fraction_bits()),
            i32::from(workspace.fraction)
        );
        assert_eq!(phy.width_shift(), workspace.width_shift);
        // Post-commit PHY flag is not an authoritative format receipt.
        assert_eq!(phy.alternate_format(), alternate);
        assert_eq!(
            phy.second_before_table(fine),
            (!alternate).then_some(stored.second)
        );
        let local = stored.reporting_ticks().map_err(|e| format!("{e:?}"))?;
        let local = i64::try_from(local.first - local.second).map_err(|_| "local")?;
        let remote =
            i64::try_from(feedback.toa.ticks() - feedback.tod.ticks()).map_err(|_| "remote")?;
        assert_eq!(remote - local, residual);
    }
    assert_eq!(data, []);
    Ok(())
}

#[test]
fn stable_stock_ready_pair_can_belong_to_previous_selector() -> Result<(), String> {
    use core::num::NonZeroU8;
    use wireless_mt7925::ftm::{Pair, WorkspaceCorrection};

    // Actual stock MCU route captures from seven independent sessions with original
    // workspace pair/selector/alternate/flag bracketed around the full
    // snapshot and repeated unchanged. Row 29 of haLTsx has new selector
    // and coarse input but the old ready pair: even a stable bracket
    // cannot establish fresh timestamp ownership.
    let (_, mut data) = stock_fixtures()?;
    for (dialog, residual) in [
        (15, Some(1_799_072)),
        (19, Some(1_798_934)),
        (15, None),
        (11, Some(1_756_194)),
        (13, Some(1_758_719)),
        (15, Some(1_755_403)),
        // 56zvNL: two stable old pairs with new coarse input; the
        // later matching selector-164 pair must still be admitted.
        (22, None),
        (34, None),
        (34, Some(1_801_130)),
        // R1kEL2: independent maximum-spacing stock control. The final
        // workspace remains valid even when the later PHY latch changed.
        (11, Some(1_760_367)),
        (13, Some(1_760_740)),
        (15, Some(1_760_535)),
        // Independent six-frame stock sessions at channel 6/11/1.
        (11, Some(1_749_366)),
        (11, Some(1_819_961)),
        (13, Some(1_820_027)),
        (15, Some(1_821_363)),
        (11, Some(1_741_349)),
        (14, Some(1_720_369)),
    ] {
        let (rx, frame) = native_capture_frame(&mut data)?;
        let (_, next) = native_capture_frame(&mut data)?;
        let (bracket, rest) = data.split_first_chunk::<64>().ok_or("stock bracket")?;
        let (snapshot, rest) = rest.split_first_chunk::<68>().ok_or("stock snapshot")?;
        data = rest;
        let b: [u32; 16] =
            core::array::from_fn(|i| u32::from_le_bytes(bracket.as_chunks::<4>().0[i]));
        let w: [u32; 17] =
            core::array::from_fn(|i| u32::from_le_bytes(snapshot.as_chunks::<4>().0[i]));
        assert_eq!(b[..8], b[8..]);
        assert_eq!(b[..7], [w[0], w[1], w[2], w[3], w[4], w[10], w[11]]);
        assert_eq!(b[7] & 0xffff, 0);
        let [_, _, selector, _] = w[0].to_le_bytes();
        assert_eq!(
            rx.rx_vector_sequence(),
            selector.checked_add(1).ok_or("selector")?
        );
        assert_eq!(frame.dialog().map(NonZeroU8::get), Some(dialog));
        assert_eq!(
            frame.header().addresses.transmitter,
            next.header().addresses.transmitter
        );
        assert_eq!(next.feedback().ok_or("feedback")?.token.get(), dialog);
        assert_eq!(w[4].to_le_bytes()[2], 1);
        assert_eq!(w[16].to_le_bytes()[1], 0); // peer validity did not commit
        let ticks = |low: u32, high: u32| u64::from(low) | (u64::from(high & 65535) << 32);
        let stored = Pair {
            first: ticks(w[3], w[4]),
            second: ticks(w[1], w[2]),
        };
        let raw = w[13].to_le_bytes();
        let frac = w[7].to_le_bytes();
        let workspace = WorkspaceCorrection {
            format: w[5].to_le_bytes()[0],
            width_shift: w[6].to_le_bytes()[0],
            coarse: ticks(w[8], w[9]),
            alternate: ticks(w[10], w[11]),
            fraction: i16::from_le_bytes([frac[2], frac[3]]),
            fine: i16::from_le_bytes([raw[2], raw[3]]),
            last_fine_estimate: i16::from_le_bytes([raw[0], raw[1]]),
            fine_paths: w[14].to_le_bytes()[0],
            table_state: w[15].to_le_bytes()[1],
            table_bias: i32::from_le_bytes(w[12].to_le_bytes()),
        };
        assert!(workspace.single_pass_fine().is_some());
        let candidates = workspace.coarse_candidates().ok_or("ordinary workspace")?;
        if let Some(residual) = residual {
            assert!(candidates.contains(&stored.second));
            check_native_feedback(next, dialog, stored, residual)?;
        } else {
            assert!(!candidates.contains(&stored.second));
        }
    }
    assert_eq!(data, []);
    Ok(())
}

#[test]
fn newly_held_phy_latch_must_not_reuse_retired_coarse_timestamp() {
    use wireless_mt7925::ftm::admission::{
        OrdinarySnapshotError, checked_ordinary_snapshot, coherent_phy_snapshot,
    };

    // z28K5W rows 34/35: the previous latch was exactly ACKed
    // (15->14); a new TMR and FTM frame arrived and ready reasserted.
    // The full PHY words changed, but the complete coarse counter did
    // not. This input cannot identify a fresh physical timestamp.
    let retired = PhyTimingInput {
        words: [
            0x1071,
            0x001c_0008,
            0x4c00_3d16,
            0x4683_8400,
            0x0822_cf2b,
            0x0a04_0000,
            0x2002_0c00,
        ],
        width_config: 0x8000_0000,
    };
    let stale = PhyTimingInput {
        words: [
            0x0552,
            0x0020_0002,
            0x5100_3208,
            0x4683_7c00,
            0x0822_cf2b,
            0x0404_0000,
            0x2002_0c00,
        ],
        width_config: 0x8000_0000,
    };
    let held = 0xf0d3_4d34;
    assert_ne!(retired, stale);
    assert_eq!(coherent_phy_snapshot(held, stale, stale, held), Some(stale));
    assert_eq!(
        checked_ordinary_snapshot(held, stale, stale, held, Some(retired)),
        Err(OrdinarySnapshotError::StaleCoarse)
    );
    // Same low word, different counter high bit is not a repeat.
    let mut next = stale;
    next.words[5] |= 1;
    assert_eq!(
        checked_ordinary_snapshot(held, next, next, held, Some(retired)),
        Ok(next)
    );
    // A real wrap to zero is not inherently invalid.
    let mut last = retired;
    last.words[4] = u32::MAX;
    last.words[5] |= 0x7ff;
    next.words[4] = 0;
    next.words[5] &= !0x7ff;
    assert_eq!(
        checked_ordinary_snapshot(held, next, next, held, Some(last)),
        Ok(next)
    );
    assert_eq!(
        checked_ordinary_snapshot(held, next, next, held, Some(next)),
        Err(OrdinarySnapshotError::StaleCoarse)
    );
    assert_eq!(
        checked_ordinary_snapshot(held, next, stale, held, Some(last)),
        Err(OrdinarySnapshotError::Incoherent)
    );
    assert_eq!(
        checked_ordinary_snapshot(0xe0d3_4d34, next, next, held, Some(last)),
        Err(OrdinarySnapshotError::Incoherent)
    );
    next.words[3] |= 1 << 22;
    assert_eq!(
        checked_ordinary_snapshot(held, next, next, held, Some(last)),
        Err(OrdinarySnapshotError::AlternateFormat)
    );
}
