// SPDX-License-Identifier: GPL-2.0-only
//! Independent evidence and discontinuity tests for read-only oscillator trim.

use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    oscillator_trim::{
        BoardSource, BoardTrim, Codes, Error, Limit, Loss, Observation, Readback, Scope, Tracker,
        Update,
    },
    transport::{BootIdentity, Radio},
};
use wireless_mac80211::telemetry::{Clock, Stamp};

type Test = Result<(), Error>;

const BOARD: NonZeroU64 = NonZeroU64::MIN;
const OTHER: NonZeroU64 = NonZeroU64::MIN.saturating_add(1);

#[test]
fn original_template_and_caldata_fields_are_distinct_provenance() -> Test {
    // Exact bytes from the four distinct source-file hashes; stock and
    // WBE artifacts were identical for each corresponding board source.
    let mut section = vec![0x55; 0xa000];
    for (board, source, bytes, expected) in [
        (
            BOARD,
            BoardSource::Template,
            [0xf0, 1, 0x70, 0],
            Codes {
                input: 496,
                output: 112,
            },
        ),
        (
            OTHER,
            BoardSource::FactoryCalibration,
            [0xf0, 1, 0x70, 0],
            Codes {
                input: 496,
                output: 112,
            },
        ),
        (
            BOARD,
            BoardSource::Template,
            [0x80, 1, 0x28, 0],
            Codes {
                input: 384,
                output: 40,
            },
        ),
        (
            OTHER,
            BoardSource::FactoryCalibration,
            [0xa6, 1, 0x26, 0],
            Codes {
                input: 422,
                output: 38,
            },
        ),
    ] {
        section[0x66c4..0x66c8].copy_from_slice(&bytes);
        let trim = BoardTrim::from_common(board, source, &section)?;
        assert_eq!(trim.board, board);
        assert_eq!(trim.source, source);
        assert_eq!(trim.codes, expected);
    }
    // A runtime BDF snapshot can contain the same bytes but is not a
    // physical readback, nor proof that anything was saved to storage.
    let a = BoardTrim::from_common(BOARD, BoardSource::Template, &section)?;
    let b = BoardTrim::from_common(OTHER, BoardSource::FirmwareMemory, &section)?;
    assert_eq!(a.codes, b.codes);
    assert_ne!(a, b);
    // Raw BDF words must not silently truncate to the narrower PHY fields.
    section[0x66c4..0x66c8].copy_from_slice(&[0xff, 0xff, 0x34, 0x12]);
    let raw = BoardTrim::from_common(BOARD, BoardSource::FirmwareMemory, &section)?;
    assert_eq!(
        raw.codes,
        Codes {
            input: u16::MAX,
            output: 0x1234
        }
    );
    for len in [0, 4, 0x66c3, 0x66c4, 0x66c5, 0x66c6, 0x66c7] {
        assert_eq!(
            BoardTrim::from_common(BOARD, BoardSource::Template, &section[..len]),
            Err(Error::Truncated)
        );
    }
    assert_eq!(
        BoardTrim::from_common(BOARD, BoardSource::FirmwareMemory, &section[..0x66c8])?,
        raw
    );
    Ok(())
}

#[test]
fn physical_readback_uses_correct_radio_layout_and_retains_raw_evidence() {
    // Fixed independent vectors from recovered field positions. The same
    // raw word deliberately has different meanings on the two chips.
    for (raw, pd1, pd2) in [
        (0, (0, 0), (0, 0)),
        (u32::MAX, (1023, 511), (1023, 1023)),
        (0xdead_beef, (890, 365), (490, 879)),
        (0x1234_5678, (72, 418), (291, 277)),
        (0x8000_0000, (512, 0), (0, 0)),
        (0x7c0e_0000, (496, 112), (960, 896)),
        (0x1a60_9800, (105, 260), (422, 38)),
        (0x1800_a000, (96, 5), (384, 40)),
    ] {
        for (chip, (input, output)) in [(Chip::Ipq5332, pd1), (Chip::Qcn6432, pd2)] {
            let readback = Readback::decode(chip, raw);
            assert_eq!(readback.chip(), chip);
            assert_eq!(readback.raw(), raw);
            assert_eq!(readback.codes(), Codes { input, output });
        }
    }
}

#[test]
fn every_readback_bit_has_only_its_documented_effect() {
    // Bit-position truth table from the independent instruction audit.
    let weights = [1, 2, 4, 8, 16, 32, 64, 128, 256, 512];
    for (chip, capin, capout, out_width) in
        [(Chip::Ipq5332, 22, 13, 9), (Chip::Qcn6432, 20, 10, 10)]
    {
        for bit in 0..32 {
            let expected = if (capin..capin + 10).contains(&bit) {
                Codes {
                    input: weights[bit - capin],
                    output: 0,
                }
            } else if (capout..capout + out_width).contains(&bit) {
                Codes {
                    input: 0,
                    output: weights[bit - capout],
                }
            } else {
                Codes {
                    input: 0,
                    output: 0,
                }
            };
            assert_eq!(Readback::decode(chip, 1_u32 << bit).codes(), expected);
        }
    }
}

#[test]
fn nominal_model_exact_lut_signed_requests_and_validated_limits() -> Test {
    // Recovered verbatim from all four firmware images, not generated
    // by rounding a linear model. Check both signs and saturation.
    let expected = [
        0, 3, 6, 9, 12, 15, 19, 22, 25, 28, 32, 35, 38, 41, 44, 47, 51, 54, 57, 61, 64,
    ];
    assert_eq!(Limit::STOCK_PD2_INITIAL.half_ppm(), 8);
    assert_eq!(Limit::STOCK_PD2_INITIAL.model(50).steps(), 25);
    for (i, steps) in (0_i16..=20).zip(expected) {
        for signed in [i, -i] {
            let model = Limit::TABLE_MAX.model(signed);
            assert_eq!(model.request_half_ppm(), signed);
            assert_eq!(model.steps(), steps);
        }
    }
    for half_ppm in 0..=20 {
        let limit = Limit::new(half_ppm)?;
        assert_eq!(limit.half_ppm(), half_ppm);
        for request in [i16::MIN, -21, 21, i16::MAX] {
            let model = limit.model(request);
            assert_eq!(model.request_half_ppm(), request);
            assert_eq!(model.steps(), expected[usize::from(half_ppm)]);
        }
        assert_eq!(limit.model(0).steps(), 0);
    }
    for invalid in 21..=u16::MAX {
        assert_eq!(Limit::new(invalid), Err(Error::Limit));
    }
    assert_eq!(
        Limit::TABLE_MAX.model(i16::MIN).nominal_quarter_ppb(),
        40_000
    );
    assert_eq!(
        Limit::STOCK_PD2_INITIAL.model(-20).nominal_quarter_ppb(),
        15_625
    );
    assert_eq!(Limit::TABLE_MAX.model(1).nominal_quarter_ppb(), 1_875);
    Ok(())
}

const SCOPE: Scope = Scope {
    radio: Radio {
        boot: BootIdentity {
            device: BOARD,
            generation: BOARD,
        },
        firmware_pdev: 0,
    },
    phy: BOARD,
    collector: BOARD,
    chip: Chip::Qcn6432,
};
const CLOCK: Clock = Clock {
    domain: OTHER,
    hz: NonZeroU64::MIN.saturating_add(999_999),
};

const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: CLOCK,
        ticks,
    }
}

const fn observation(ticks: u64, raw: u32) -> Observation {
    Observation {
        scope: SCOPE,
        stamp: stamp(ticks),
        readback: Readback::decode(SCOPE.chip, raw),
    }
}

#[test]
fn observed_change_is_bracketed_and_unrelated_bits_do_not_change_epoch() -> Test {
    let mut tracker = Tracker::new(SCOPE, CLOCK);
    assert!(tracker.last().is_none());
    let first = tracker.observe(observation(10, 0x1a60_9800))?;
    let Update::First(first) = first else {
        return Err(Error::Order);
    };
    assert_eq!(first.epoch().scope(), SCOPE);
    assert_eq!(first.epoch().serial(), NonZeroU64::MIN);
    assert_eq!(first.stamp(), stamp(10));
    assert_eq!(
        first.readback().codes(),
        Codes {
            input: 422,
            output: 38
        }
    );
    let equal = tracker.observe(observation(14, 0xda60_9bff))?;
    let Update::Equal { previous, current } = equal else {
        return Err(Error::Order);
    };
    assert_eq!(previous, first);
    assert_eq!(current.epoch(), first.epoch());
    assert_eq!(current.readback().raw(), 0xda60_9bff);
    assert_eq!(tracker.last(), Some(current));
    let changed = tracker.observe(observation(20, 0x1800_a000))?;
    let Update::Changed { previous, current } = changed else {
        return Err(Error::Order);
    };
    assert_eq!(previous.stamp(), stamp(14));
    assert_eq!(current.stamp(), stamp(20));
    assert_eq!(
        current.readback().codes(),
        Codes {
            input: 384,
            output: 40
        }
    );
    assert_eq!(current.epoch().serial(), OTHER);
    assert_ne!(current.epoch(), first.epoch());
    // A return to exactly the original capacitor codes is a new epoch.
    let Update::Changed { current, .. } = tracker.observe(observation(21, 0x1a60_9800))? else {
        return Err(Error::Order);
    };
    assert_eq!(current.readback(), first.readback());
    assert_eq!(current.epoch().serial().get(), 3);
    Ok(())
}

#[test]
fn gap_invalidates_even_if_codes_and_clock_tick_are_unchanged() -> Test {
    let mut tracker = Tracker::new(SCOPE, CLOCK);
    let Update::First(first) = tracker.observe(observation(10, 0x1a60_9800))? else {
        return Err(Error::Order);
    };
    let gap = tracker.lose(SCOPE, stamp(10), Loss::CaptureGap)?;
    assert_eq!(gap.previous, Some(first));
    assert_eq!(gap.reason, Loss::CaptureGap);
    assert_eq!(gap.stamp, first.stamp());
    assert_eq!(tracker.epoch(), gap.epoch);
    assert_ne!(gap.epoch, first.epoch());
    assert_eq!(tracker.last(), None);
    assert_eq!(
        tracker.observe(observation(10, 0x1a60_9800)),
        Err(Error::Order)
    );
    let Update::First(after) = tracker.observe(observation(11, 0x1a60_9800))? else {
        return Err(Error::Order);
    };
    assert_eq!(after.epoch(), gap.epoch);
    assert_eq!(after.readback(), first.readback());
    let gap2 = tracker.lose(SCOPE, stamp(12), Loss::Reconfiguration)?;
    let gap3 = tracker.lose(SCOPE, stamp(13), Loss::Recovery)?;
    assert_eq!(gap2.previous, Some(after));
    assert_eq!(gap3.previous, None);
    assert_ne!(gap2.epoch, gap3.epoch);
    Ok(())
}

#[test]
fn stale_and_wrong_scope_observations_cannot_change_existing_state() -> Test {
    let mut tracker = Tracker::new(SCOPE, CLOCK);
    let _ = tracker.observe(observation(100, 0x1234_5678))?;
    let before = tracker.last();
    let epoch = tracker.epoch();
    let fresh = observation(101, 0);
    for scope in [
        Scope {
            phy: OTHER,
            ..SCOPE
        },
        Scope {
            collector: OTHER,
            ..SCOPE
        },
        Scope {
            chip: Chip::Ipq5332,
            ..SCOPE
        },
        Scope {
            radio: Radio {
                firmware_pdev: 1,
                ..SCOPE.radio
            },
            ..SCOPE
        },
        Scope {
            radio: Radio {
                boot: BootIdentity {
                    generation: OTHER,
                    ..SCOPE.radio.boot
                },
                ..SCOPE.radio
            },
            ..SCOPE
        },
        Scope {
            radio: Radio {
                boot: BootIdentity {
                    device: OTHER,
                    ..SCOPE.radio.boot
                },
                ..SCOPE.radio
            },
            ..SCOPE
        },
    ] {
        assert_eq!(
            tracker.observe(Observation { scope, ..fresh }),
            Err(Error::Scope)
        );
        assert_eq!(
            tracker.lose(scope, fresh.stamp, Loss::CaptureGap),
            Err(Error::Scope)
        );
    }
    assert_eq!(
        tracker.observe(Observation {
            readback: Readback::decode(Chip::Ipq5332, 0),
            ..fresh
        }),
        Err(Error::Scope)
    );
    for clock in [
        Clock {
            domain: BOARD,
            ..CLOCK
        },
        Clock { hz: OTHER, ..CLOCK },
    ] {
        let wrong_stamp = Stamp {
            clock,
            ..fresh.stamp
        };
        assert_eq!(
            tracker.observe(Observation {
                stamp: wrong_stamp,
                ..fresh
            }),
            Err(Error::Clock)
        );
        assert_eq!(
            tracker.lose(SCOPE, wrong_stamp, Loss::Recovery),
            Err(Error::Clock)
        );
    }
    for ticks in [0, 99, 100, 100 + (1_u64 << 63), u64::MAX] {
        assert_eq!(tracker.observe(observation(ticks, 0)), Err(Error::Order));
    }
    assert_eq!(
        tracker.lose(SCOPE, stamp(99), Loss::CaptureGap),
        Err(Error::Order)
    );
    assert_eq!(tracker.last(), before);
    assert_eq!(tracker.epoch(), epoch);
    // The failed observations must not consume the next timestamp.
    assert!(matches!(tracker.observe(fresh)?, Update::Changed { .. }));
    Ok(())
}

#[test]
fn wrapping_timestamps_and_collector_recreation_remain_distinct() -> Test {
    let mut tracker = Tracker::new(SCOPE, CLOCK);
    let Update::First(first) = tracker.observe(observation(u64::MAX - 1, 0))? else {
        return Err(Error::Order);
    };
    let Update::Changed { current, .. } = tracker.observe(observation(1, 0x1a60_9800))? else {
        return Err(Error::Order);
    };
    assert_eq!(current.stamp().elapsed_ns(first.stamp()), Some(3000));
    assert_eq!(tracker.observe(observation(u64::MAX, 0)), Err(Error::Order));
    let next_scope = Scope {
        collector: OTHER,
        ..SCOPE
    };
    let mut next = Tracker::new(next_scope, CLOCK);
    assert_eq!(next.observe(observation(2, 0)), Err(Error::Scope));
    let Update::First(sample) = next.observe(Observation {
        scope: next_scope,
        ..observation(2, 0)
    })?
    else {
        return Err(Error::Order);
    };
    assert_eq!(sample.epoch().serial(), first.epoch().serial());
    assert_ne!(sample.epoch(), first.epoch());
    Ok(())
}
