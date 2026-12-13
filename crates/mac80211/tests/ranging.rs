// SPDX-License-Identifier: GPL-2.0-only
//! Qualified FTM/802.11az arithmetic, calibration and reference-path regression.

use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use wireless_mac80211::{
    clock_correlation::{Class, Direction, Domain, Radio},
    ranging::*,
    telemetry::{Clock, Scope, Stamp},
};

const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(id) => id,
        None => NonZeroU64::MIN,
    }
}

const fn freq(value: u32) -> NonZeroU32 {
    match NonZeroU32::new(value) {
        Some(hz) => hz,
        None => NonZeroU32::MIN,
    }
}

const fn radio(value: u64) -> Radio {
    Radio {
        device: nz(value),
        radio: nz(value + 10),
    }
}

const fn domain(owner: Radio, id: u64, hz: u64) -> Domain {
    Domain {
        clock: Clock {
            domain: nz(id),
            hz: nz(hz),
        },
        class: Class::PacketCounter {
            radio: owner,
            counter: nz(id),
        },
    }
}

const fn channel() -> ChannelPath {
    ChannelPath {
        center_khz: freq(5_210_000),
        primary_khz: freq(5_180_000),
        configured: Width::Mhz80,
        dynamic_center_khz: freq(5_190_000),
        dynamic: Width::Mhz40,
        packet_center_khz: freq(5_180_000),
        packet: Width::Mhz20,
    }
}

fn key(owner: Radio, direction: Direction) -> Result<CalibrationKey> {
    Ok(CalibrationKey {
        radio: owner,
        board: owner.device,
        phy: owner.radio,
        generation: nz(7),
        direction,
        chains: nz(3),
        channel: channel(),
        preamble: Preamble::He,
        ltf: None,
        mode: Mode::NonTriggerBased { secure: true },
        temperature_mc: Some(31_000),
        stages: Stages::new(&[Stage::Base, Stage::Chain])?,
    })
}

struct Fixture {
    id: ExchangeId,
    peer_radio: Radio,
    keys: [CalibrationKey; 4],
    observations: [Observation; 4],
}

impl Fixture {
    fn new(ticks: [u64; 4]) -> Result<Self> {
        Self::with_counters(
            ticks,
            Counter::new(domain(radio(1), 21, 10_000_000_000), 48, 0)?,
            Counter::new(domain(radio(2), 22, 10_000_000_000), 48, 0)?,
        )
    }

    fn with_counters(ticks: [u64; 4], responder: Counter, initiator: Counter) -> Result<Self> {
        let local = radio(2);
        let remote = radio(1);
        let id = ExchangeId {
            scope: Scope {
                device: local.device,
                radio: local.radio,
                interface: Some(nz(31)),
                link: Some(nz(32)),
                peer: Some(nz(33)),
            },
            channel_generation: nz(34),
            session: nz(35),
            measurement: nz(36),
        };
        let keys = [
            key(remote, Direction::Tx)?,
            key(local, Direction::Rx)?,
            key(local, Direction::Tx)?,
            key(remote, Direction::Rx)?,
        ];
        let counters = [responder, initiator, initiator, responder];
        let roles = [Role::T1, Role::T2, Role::T3, Role::T4];
        let observations = core::array::from_fn(|i| Observation {
            exchange: id,
            role: roles[i],
            counter: counters[i],
            reported: Stamp {
                clock: counters[i].domain().clock,
                ticks: ticks[i],
            },
            validity: Validity::Valid,
            uncertainty_ps: Bounds::point(0),
            fine: FineCorrection::NotRequired,
            state: ReportState::FirmwareCorrected {
                key: keys[i],
                original: None,
            },
        });
        Ok(Self {
            id,
            peer_radio: remote,
            keys,
            observations,
        })
    }

    fn exchange(&self) -> Result<Exchange<'_>> {
        let [a, b, c, d] = &self.observations;
        let [ka, kb, kc, kd] = &self.keys;
        Exchange::new(
            self.id,
            self.peer_radio,
            Timestamp::qualify(a, ka, None)?,
            Timestamp::qualify(b, kb, None)?,
            Timestamp::qualify(c, kc, None)?,
            Timestamp::qualify(d, kd, None)?,
        )
    }

    fn set_measurement(&mut self, serial: u64) {
        self.id.measurement = nz(serial);
        for obs in &mut self.observations {
            obs.exchange = self.id;
        }
    }

    const fn set_key(&mut self, index: usize, key: CalibrationKey) {
        self.keys[index] = key;
        self.observations[index].state = ReportState::FirmwareCorrected {
            key,
            original: None,
        };
    }
}

#[test]
fn legacy_48_bit_rollover_signed_rtt_and_distance() -> Result<()> {
    let fixture = Fixture::new([(1 << 48) - 100, 1_000_000, 1_000_150, 100])?;
    let exchange = fixture.exchange()?;
    let measured = exchange.measure(nz(100_000))?;
    assert_eq!(measured.responder_ps(), Bounds::point(20_000));
    assert_eq!(measured.initiator_ps(), Bounds::point(15_000));
    assert_eq!(measured.rtt_ps(), Bounds::point(5_000));
    let distance = measured.distance_mm()?;
    assert_eq!((distance.lower(), distance.upper()), (749, 750));

    let fixture = Fixture::new([1_000, 20_000, 20_200, 1_150])?;
    let exchange = fixture.exchange()?;
    let measured = exchange.measure(nz(100_000))?;
    assert_eq!(measured.rtt_ps(), Bounds::point(-5_000));
    let distance = measured.distance_mm()?;
    assert_eq!((distance.lower(), distance.upper()), (-750, -749));
    Ok(())
}

#[test]
fn signed_distance_is_outward_rounded_over_wide_ranges() -> Result<()> {
    for ticks in [
        -1_000_000_000_i64,
        -1_000_003,
        -333,
        -1,
        0,
        1,
        333,
        1_000_003,
        1_000_000_000,
    ] {
        let (responder, initiator) = if ticks < 0 {
            (0, ticks.unsigned_abs())
        } else {
            (ticks.unsigned_abs(), 0)
        };
        let fixture = Fixture::new([0, 0, initiator, responder])?;
        let exchange = fixture.exchange()?;
        let measurement = exchange.measure(nz(200_000_000_000))?;
        assert_eq!(measurement.rtt_ps(), Bounds::point(ticks * 100));
        let distance = measurement.distance_mm()?;
        // c * RTT / 2, converted from picoseconds to millimetres.
        let numerator = i128::from(ticks) * 100 * 299_792_458;
        let denominator = 2_000_000_000;
        let lo = numerator.div_euclid(denominator);
        let hi = lo + i128::from(numerator.rem_euclid(denominator) != 0);
        assert_eq!(
            (i128::from(distance.lower()), i128::from(distance.upper())),
            (lo, hi)
        );
    }
    Ok(())
}

#[test]
fn heterogeneous_clock_rates_and_quantization() -> Result<()> {
    let responder = Counter::new(domain(radio(1), 21, 960_000_000), 32, 0)?;
    let initiator = Counter::new(domain(radio(2), 22, 10_000_000_000), 48, 0)?;
    let fixture =
        Fixture::with_counters([u64::from(u32::MAX) - 1, 200, 220, 1], responder, initiator)?;
    let exchange = fixture.exchange()?;
    let measured = exchange.measure(nz(100_000))?;
    assert_eq!(measured.responder_ps(), Bounds::point(3_125));
    assert_eq!(measured.initiator_ps(), Bounds::point(2_000));
    assert_eq!(measured.rtt_ps(), Bounds::point(1_125));

    let fixture = Fixture::with_counters([0, 0, 0, 1], responder, initiator)?;
    let exchange = fixture.exchange()?;
    assert_eq!(
        exchange.measure(nz(100_000))?.rtt_ps(),
        Bounds::new(1_041, 1_042)?
    );
    Ok(())
}

#[test]
fn wide_counter_avoids_overflow_in_intermediate_scaling() -> Result<()> {
    let responder = Counter::new(domain(radio(1), 21, u64::MAX), 64, 0)?;
    let initiator = Counter::new(domain(radio(2), 22, u64::MAX), 64, 0)?;
    let fixture = Fixture::with_counters([0, 0, 0, 1 << 62], responder, initiator)?;
    let exchange = fixture.exchange()?;
    assert_eq!(
        exchange.measure(nz(300_000_000_000))?.rtt_ps(),
        Bounds::new(250_000_000_000, 250_000_000_001)?,
    );
    let responder = Counter::new(domain(radio(1), 21, 1), 64, 0)?;
    let fixture = Fixture::with_counters([0, 0, 0, 1 << 62], responder, initiator)?;
    let exchange = fixture.exchange()?;
    assert_eq!(exchange.measure(nz(u64::MAX)), Err(Error::Overflow));
    Ok(())
}

#[test]
fn independent_rate_uncertainty_is_outward_rounded() -> Result<()> {
    let responder = Counter::new(domain(radio(1), 21, 10_000_000_000), 48, 1_000)?;
    let initiator = Counter::new(domain(radio(2), 22, 10_000_000_000), 48, 2_000)?;
    let fixture = Fixture::with_counters([0, 0, 1_000_000, 1_000_100], responder, initiator)?;
    let exchange = fixture.exchange()?;
    let measured = exchange.measure(nz(200_000_000))?;
    assert_eq!(
        measured.responder_ps(),
        Bounds::new(100_009_899, 100_010_101)?
    );
    assert_eq!(
        measured.initiator_ps(),
        Bounds::new(99_999_800, 100_000_201)?
    );
    assert_eq!(measured.rtt_ps(), Bounds::new(9_698, 10_301)?);
    Ok(())
}

#[test]
fn half_period_horizon_and_duration_rejections() -> Result<()> {
    let a = Counter::new(domain(radio(1), 21, 10_000_000_000), 8, 0)?;
    let b = Counter::new(domain(radio(2), 22, 10_000_000_000), 8, 0)?;
    let fixture = Fixture::with_counters([250, 20, 22, 4], a, b)?;
    let exchange = fixture.exchange()?;
    assert_eq!(exchange.measure(nz(1_000))?.rtt_ps(), Bounds::point(800));
    assert_eq!(exchange.measure(nz(999)), Err(Error::Duration));
    assert_eq!(exchange.measure(nz(12_800)), Err(Error::Ambiguous));
    let fixture = Fixture::with_counters([0, 0, 0, 128], a, b)?;
    assert_eq!(
        fixture.exchange()?.measure(nz(12_700)),
        Err(Error::Ambiguous)
    );
    let fixture = Fixture::with_counters([5, 0, 0, 4], a, b)?;
    assert_eq!(
        fixture.exchange()?.measure(nz(12_700)),
        Err(Error::Ambiguous)
    );
    let fixture = Fixture::with_counters([0, 0, 0, 256], a, b)?;
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    Ok(())
}

#[test]
fn invalid_clock_formats_and_role_identities() -> Result<()> {
    let local = radio(2);
    let d = domain(local, 22, 10_000_000_000);
    assert_eq!(Counter::new(d, 0, 0), Err(Error::Invalid));
    assert_eq!(Counter::new(d, 65, 0), Err(Error::Invalid));
    assert_eq!(Counter::new(d, 48, 1_000_000_000), Err(Error::Invalid));
    let host = Domain {
        class: Class::HostMonotonic(nz(1)),
        ..d
    };
    assert_eq!(Counter::new(host, 48, 0), Err(Error::Invalid));

    let mut fixture = Fixture::new([0, 0, 20, 30])?;
    let original = fixture.observations[0];
    fixture.observations[0].role = Role::T3;
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    fixture.observations[0] = original;
    fixture.observations[0].exchange.session = nz(99);
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    fixture.observations[0] = original;
    fixture.observations[0].exchange.channel_generation = nz(99);
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    fixture.observations[0] = original;
    fixture.observations[0].reported.clock = d.clock;
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    fixture.observations[0] = original;
    fixture.observations[0].counter = Counter::new(domain(radio(3), 21, 10_000_000_000), 48, 0)?;
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    Ok(())
}

#[test]
fn same_frequency_is_not_same_clock_and_stale_peer_is_rejected() -> Result<()> {
    let mut fixture = Fixture::new([0, 0, 20, 30])?;
    let original = fixture.observations[3];
    let wrong = Counter::new(domain(radio(1), 99, 10_000_000_000), 48, 0)?;
    fixture.observations[3].counter = wrong;
    fixture.observations[3].reported.clock = wrong.domain().clock;
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    fixture.observations[3] = original;
    let mut wrong = fixture.keys[3];
    wrong.generation = nz(99);
    fixture.set_key(3, wrong);
    assert_eq!(fixture.exchange(), Err(Error::Identity));

    let mut fixture = Fixture::new([0, 0, 20, 30])?;
    fixture.peer_radio = radio(3);
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    Ok(())
}

#[test]
fn different_frame_contexts_are_checked_without_forcing_equal_ack_rate() -> Result<()> {
    let mut fixture = Fixture::new([0, 0, 20, 30])?;
    let mut changed = fixture.keys[1];
    changed.mode = Mode::NonTriggerBased { secure: false };
    fixture.set_key(1, changed);
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    changed = fixture.keys[0];
    changed.radio = radio(2);
    changed.direction = Direction::Rx;
    changed.board = radio(2).device;
    fixture.set_key(1, changed);
    let mut tx = fixture.keys[2];
    let mut rx = fixture.keys[3];
    tx.preamble = Preamble::Legacy;
    rx.preamble = Preamble::Legacy;
    fixture.set_key(2, tx);
    fixture.set_key(3, rx);
    assert!(fixture.exchange().is_ok());
    rx.channel.packet_center_khz = freq(5_200_000);
    fixture.set_key(3, rx);
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    Ok(())
}

#[test]
fn validity_and_calibration_state_are_not_inferred_from_zero() -> Result<()> {
    let mut fixture = Fixture::new([0, 0, 20, 30])?;
    assert!(fixture.exchange().is_ok());
    for validity in [Validity::Missing, Validity::Invalid, Validity::Unknown] {
        fixture.observations[0].validity = validity;
        assert_eq!(fixture.exchange(), Err(Error::Invalid));
    }
    fixture.observations[0].validity = Validity::Valid;
    fixture.observations[0].state = ReportState::Unknown;
    assert_eq!(fixture.exchange(), Err(Error::Calibration));
    fixture.observations[0].state = ReportState::Raw;
    assert_eq!(fixture.exchange(), Err(Error::Calibration));
    let original = fixture.keys[0];
    fixture.set_key(0, original);
    fixture.observations[0].fine = FineCorrection::Unknown;
    assert_eq!(fixture.exchange(), Err(Error::Calibration));
    Ok(())
}

#[test]
fn exact_stage_coverage_and_signed_cancellation() -> Result<()> {
    let mut key = key(radio(1), Direction::Tx)?;
    assert_eq!(Stages::new(&[]), Err(Error::Calibration));
    assert_eq!(
        Stages::new(&[Stage::Base, Stage::Base]),
        Err(Error::Calibration)
    );
    assert_eq!(Stages::new(&[Stage::Chain]), Err(Error::Calibration));
    let base = Contribution {
        stage: Stage::Base,
        correction_ps: Bounds::point(0),
    };
    let chain = Contribution {
        stage: Stage::Chain,
        correction_ps: Bounds::new(-200, -100)?,
    };
    let unexpected = Contribution {
        stage: Stage::Lpc,
        correction_ps: Bounds::point(10),
    };
    assert_eq!(Calibration::new(key, &[base]), Err(Error::Calibration));
    assert_eq!(
        Calibration::new(key, &[base, base]),
        Err(Error::Calibration)
    );
    assert_eq!(
        Calibration::new(key, &[base, unexpected]),
        Err(Error::Calibration)
    );
    let contributions = [base, chain];
    let valid = Calibration::new(key, &contributions)?;
    assert_eq!(valid.total_ps(), Bounds::new(-200, -100)?);
    assert_eq!(valid.contributions(), &contributions);
    key.stages = Stages::new(&[Stage::Base, Stage::Chain, Stage::Lpc])?;
    let wide = [
        Contribution {
            correction_ps: Bounds::point(i64::MAX),
            ..base
        },
        Contribution {
            correction_ps: Bounds::point(1),
            ..chain
        },
        Contribution {
            correction_ps: Bounds::point(-1),
            ..unexpected
        },
    ];
    assert_eq!(
        Calibration::new(key, &wide)?.total_ps(),
        Bounds::point(i64::MAX)
    );
    let wide = [
        wide[0],
        wide[1],
        Contribution {
            correction_ps: Bounds::point(0),
            ..unexpected
        },
    ];
    assert_eq!(Calibration::new(key, &wide), Err(Error::Overflow));
    Ok(())
}

#[test]
fn channel_and_temperature_calibration_are_exact() -> Result<()> {
    let mut key = key(radio(1), Direction::Tx)?;
    assert!(key.validate().is_ok());
    key.channel.dynamic = Width::Mhz160;
    assert_eq!(key.validate(), Err(Error::Invalid));
    key.channel = channel();
    key.channel.primary_khz = freq(5_300_000);
    assert_eq!(key.validate(), Err(Error::Invalid));
    key.channel = channel();
    key.channel.packet_center_khz = freq(5_220_000);
    assert_eq!(key.validate(), Err(Error::Invalid));
    key.channel = channel();
    key.stages = Stages::new(&[Stage::Base, Stage::Temperature])?;
    key.temperature_mc = None;
    assert_eq!(key.validate(), Err(Error::Calibration));
    Ok(())
}

#[test]
fn host_correction_is_borrowed_and_firmware_cannot_be_corrected_twice() -> Result<()> {
    let mut fixture = Fixture::new([0, 0, 20, 30])?;
    let key = fixture.keys[0];
    let stages = [
        Contribution {
            stage: Stage::Base,
            correction_ps: Bounds::new(-200, -100)?,
        },
        Contribution {
            stage: Stage::Chain,
            correction_ps: Bounds::point(-50),
        },
    ];
    let calibration = Calibration::new(key, &stages)?;
    let original = fixture.observations[0];
    assert_eq!(
        Timestamp::qualify(&original, &key, Some(&calibration)),
        Err(Error::Calibration),
    );
    fixture.observations[0].state = ReportState::Raw;
    fixture.observations[0].uncertainty_ps = Bounds::new(-10, 10)?;
    fixture.observations[0].fine = FineCorrection::Apply(FineEvidence::Qualcomm {
        raw: 1,
        uncertainty_ps: 2,
    });
    let qualified = Timestamp::qualify(&fixture.observations[0], &key, Some(&calibration))?;
    assert_eq!(qualified.applied(), Applied::Host(&calibration));
    assert!(core::ptr::eq(
        qualified.observation(),
        &raw const fixture.observations[0]
    ));
    assert_eq!(qualified.offset_ps(), Bounds::new(-360, -235)?);
    let [_, b, c, d] = &fixture.observations;
    let [_, kb, kc, kd] = &fixture.keys;
    let exchange = Exchange::new(
        fixture.id,
        fixture.peer_radio,
        qualified,
        Timestamp::qualify(b, kb, None)?,
        Timestamp::qualify(c, kc, None)?,
        Timestamp::qualify(d, kd, None)?,
    )?;
    assert_eq!(
        exchange.measure(nz(100_000))?.rtt_ps(),
        Bounds::new(1_235, 1_360)?
    );

    let mut stale = key;
    stale.chains = nz(1);
    assert_eq!(
        Timestamp::qualify(&fixture.observations[0], &stale, Some(&calibration)),
        Err(Error::Calibration),
    );
    Ok(())
}

#[test]
fn already_applied_fine_correction_retains_only_residual_error() -> Result<()> {
    let mut fixture = Fixture::new([0, 0, 20, 30])?;
    let evidence = FineEvidence::Qualcomm {
        raw: -1,
        uncertainty_ps: 2,
    };
    fixture.observations[0].fine = FineCorrection::AlreadyApplied(Some(AppliedFineEvidence {
        evidence,
        applied_ps: 97,
    }));
    let exchange = fixture.exchange()?;
    assert_eq!(exchange.timestamps()[0].offset_ps(), Bounds::new(-2, 3)?);
    assert_eq!(
        exchange.measure(nz(100_000))?.rtt_ps(),
        Bounds::new(997, 1_002)?
    );

    fixture.observations[0].fine = FineCorrection::Apply(FineEvidence::Qualcomm {
        raw: i16::MIN,
        uncertainty_ps: 0,
    });
    assert_eq!(fixture.exchange(), Err(Error::Calibration));
    Ok(())
}

#[test]
fn corrected_reports_can_retain_original_different_counter_format() -> Result<()> {
    let mut fixture = Fixture::new([0, 0, 20, 30])?;
    let raw = Counter::new(domain(radio(1), 51, 960_000_000), 32, 10_000)?;
    let source = RawCounterSample {
        counter: raw,
        stamp: Stamp {
            clock: raw.domain().clock,
            ticks: 0xffff_fffe,
        },
    };
    fixture.observations[0].state = ReportState::FirmwareCorrected {
        key: fixture.keys[0],
        original: Some(source),
    };
    let exchange = fixture.exchange()?;
    assert_eq!(exchange.timestamps()[0].applied(), Applied::Firmware);
    assert_eq!(
        exchange.timestamps()[0].observation().state,
        ReportState::FirmwareCorrected {
            key: fixture.keys[0],
            original: Some(source)
        },
    );
    let mut invalid = source;
    invalid.stamp.ticks = 1 << 32;
    fixture.observations[0].state = ReportState::FirmwareCorrected {
        key: fixture.keys[0],
        original: Some(invalid),
    };
    assert_eq!(fixture.exchange(), Err(Error::Identity));
    Ok(())
}

#[test]
fn qualcomm_fine_and_nominal_cycle_conversion_follow_physical_units() -> Result<()> {
    for raw in i16::MIN..=i16::MAX {
        let observed = qualcomm_fine_reported_ps(raw);
        if raw == i16::MIN {
            assert_eq!(observed, None);
            continue;
        }
        let magnitude = i64::from(raw.unsigned_abs()) * 3_125;
        let integer = magnitude >> 5;
        let rounded = if raw > 0 { -integer } else { integer };
        assert_eq!(observed, Some(rounded));
        let bounds = FineEvidence::Qualcomm {
            raw,
            uncertainty_ps: 0,
        }
        .bounds()?;
        let exact_numerator = i64::from(raw) * -3_125;
        assert!(bounds.lower() * 32 <= exact_numerator);
        assert!(bounds.upper() * 32 >= exact_numerator);
        assert!(bounds.upper() - bounds.lower() <= 1);
    }
    let mut rng = 0x0080_211a_u32;
    for cycles in [0, 1, 2, 3, 0x7fff_ffff, u32::MAX - 1, u32::MAX]
        .into_iter()
        .chain((0..100_000).map(|_| {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            rng
        }))
    {
        // 960 MHz nominal counter: a report is the integer floor in ps.
        // Check the physical timing inequality rather than reproducing
        // the stock firmware's reciprocal-multiply instruction sequence.
        let picoseconds = u128::from(cycles) * 1_000_000_000_000;
        let reported = u128::from(qualcomm_nominal_ps(cycles));
        assert!(reported * 960_000_000 <= picoseconds);
        assert!((reported + 1) * 960_000_000 > picoseconds);
    }
    Ok(())
}

#[test]
fn robust_reference_path_preserves_shared_error_and_rejects_outliers() -> Result<()> {
    let fixtures = [99_u64, 100, 101, 102, 200]
        .into_iter()
        .enumerate()
        .map(|(index, ticks)| {
            let mut fixture = Fixture::new([0, 0, 20, ticks + 20])?;
            fixture.set_measurement(u64::try_from(index).map_err(|_| Error::Overflow)? + 100);
            fixture.observations[0].uncertainty_ps = Bounds::new(-10, 10)?;
            Ok(fixture)
        })
        .collect::<Result<Vec<_>>>()?;
    let exchanges = fixtures
        .iter()
        .map(Fixture::exchange)
        .collect::<Result<Vec<_>>>()?;
    let measurements = exchanges
        .iter()
        .map(|ex| ex.measure(nz(100_000)))
        .collect::<Result<Vec<_>>>()?;
    let observations = measurements
        .iter()
        .map(|measured| ReferenceObservation {
            measured,
            reference: nz(99),
            reference_rtt_ps: Bounds::point(10_000),
        })
        .collect::<Vec<_>>();
    let mut scratch = [ReferenceScratch::EMPTY; 5];
    let min = NonZeroUsize::new(3).ok_or(Error::Invalid)?;
    let shared = Bounds::new(-50, 80)?;
    let result = characterize(&observations, &mut scratch, min, 250, shared)?;
    assert_eq!(result.median_bias_ps, 100);
    assert_eq!(result.median_absolute_deviation_ps, 100);
    assert_eq!((result.inliers, result.outliers), (4, 1));
    assert_eq!(result.observed_bias_ps, Bounds::new(-110, 210)?);
    assert_eq!(result.bias_ps, Bounds::new(-160, 290)?);
    assert_eq!(
        characterize(&observations, &mut scratch, min, 0, shared),
        Err(Error::InsufficientEvidence),
    );
    assert_eq!(
        characterize(&observations, &mut scratch[..4], min, 250, shared),
        Err(Error::InsufficientEvidence),
    );
    let duplicated = [observations[0], observations[1], observations[0]];
    assert_eq!(
        characterize(&duplicated, &mut scratch, min, 250, shared),
        Err(Error::Identity),
    );
    let invalid = [
        ReferenceObservation {
            reference_rtt_ps: Bounds::point(-1),
            ..observations[0]
        },
        observations[1],
        observations[2],
    ];
    assert_eq!(
        characterize(&invalid, &mut scratch, min, 250, shared),
        Err(Error::Invalid),
    );
    Ok(())
}

fn characterize_pair(a: &Fixture, b: &Fixture) -> Result<Characterization> {
    let ea = a.exchange()?;
    let eb = b.exchange()?;
    let ma = ea.measure(nz(100_000))?;
    let mb = eb.measure(nz(100_000))?;
    // Different characterized reference paths are allowed when the
    // radio calibration is identical. Their known RTTs need not match.
    characterize(
        &[
            ReferenceObservation {
                measured: &ma,
                reference: nz(1),
                reference_rtt_ps: Bounds::point(1_000),
            },
            ReferenceObservation {
                measured: &mb,
                reference: nz(2),
                reference_rtt_ps: Bounds::point(1_100),
            },
        ],
        &mut [ReferenceScratch::EMPTY; 2],
        NonZeroUsize::new(2).ok_or(Error::Invalid)?,
        10,
        Bounds::point(0),
    )
}

#[test]
fn reference_characterization_rejects_recalibration_and_retune() -> Result<()> {
    let a = Fixture::new([0, 0, 20, 30])?;
    let mut b = Fixture::new([0, 0, 20, 31])?;
    b.set_measurement(99);
    let valid = characterize_pair(&a, &b)?;
    assert_eq!(valid.inliers, 2);
    assert_eq!(valid.bias_ps, Bounds::point(0));
    // Both timestamps of the remote radio are independently qualified
    // under the new calibration; the exchange is valid, but pooling isn't.
    for i in [0, 3] {
        b.set_key(
            i,
            CalibrationKey {
                generation: nz(101),
                ..b.keys[i]
            },
        );
    }
    assert!(b.exchange().is_ok());
    assert_eq!(characterize_pair(&a, &b), Err(Error::Identity));
    for i in [0, 3] {
        b.set_key(i, a.keys[i]);
    }
    assert_eq!(characterize_pair(&a, &b)?, valid);
    b.id.channel_generation = nz(100);
    for obs in &mut b.observations {
        obs.exchange = b.id;
    }
    assert!(b.exchange().is_ok());
    assert_eq!(characterize_pair(&a, &b), Err(Error::Identity));
    Ok(())
}

#[test]
fn training_field_and_high_level_calibration_units() -> Result<()> {
    let mut k = key(radio(1), Direction::Tx)?;
    k.stages = Stages::new(&[Stage::Base, Stage::Ltf])?;
    assert_eq!(k.validate(), Err(Error::Calibration));
    k.ltf = Some(Ltf {
        format: LtfFormat::FourX,
        repetitions: core::num::NonZeroU8::new(2).ok_or(Error::Invalid)?,
    });
    k.validate()?;
    let contributions = [
        Contribution::from_100ps(Stage::Base, -9, -8)?,
        Contribution::from_100ps(Stage::Ltf, 1, 2)?,
    ];
    let cal = Calibration::new(k, &contributions)?;
    assert_eq!(cal.total_ps(), Bounds::new(-800, -600)?);
    assert_eq!(
        Contribution::from_100ps(Stage::Base, i64::MAX, i64::MAX),
        Err(Error::Overflow),
    );
    assert_eq!(
        Contribution::from_100ps(Stage::Base, 1, -1),
        Err(Error::Invalid),
    );
    Ok(())
}

#[test]
fn reference_characterization_rejects_reincarnated_clock() -> Result<()> {
    let a = Fixture::new([0, 0, 20, 30])?;
    let mut b = Fixture::with_counters(
        [0, 0, 20, 30],
        Counter::new(domain(radio(1), 81, 10_000_000_000), 48, 0)?,
        Counter::new(domain(radio(2), 82, 10_000_000_000), 48, 0)?,
    )?;
    b.set_measurement(99);
    let ea = a.exchange()?;
    let eb = b.exchange()?;
    let ma = ea.measure(nz(100_000))?;
    let mb = eb.measure(nz(100_000))?;
    let observations = [
        ReferenceObservation {
            measured: &ma,
            reference: nz(1),
            reference_rtt_ps: Bounds::point(1_000),
        },
        ReferenceObservation {
            measured: &mb,
            reference: nz(2),
            reference_rtt_ps: Bounds::point(1_000),
        },
    ];
    let mut scratch = [ReferenceScratch::EMPTY; 2];
    assert_eq!(
        characterize(
            &observations,
            &mut scratch,
            NonZeroUsize::MIN,
            10,
            Bounds::point(0)
        ),
        Err(Error::Identity),
    );
    Ok(())
}

#[test]
fn modular_duration_matches_independent_rational_oracle() -> Result<()> {
    let mut rng = 0x0080_211a_0055_4321_u64;
    for _ in 0..10_000 {
        rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let bits = u8::try_from(16 + rng % 17).map_err(|_| Error::Overflow)?;
        let hz = 1_000_000 + (rng >> 17) % 10_000_000_000;
        let error = u32::try_from((rng >> 32) % 100_000).map_err(|_| Error::Overflow)?;
        let mask = (1_u64 << bits) - 1;
        let delta = rng % 1000;
        let start = mask - (rng >> 48) % 512;
        let end = (start + delta) & mask;
        let numerator = u128::from(delta) * 1_000_000_000_000_000_000_000;
        let low_div = u128::from(hz) * (1_000_000_000 + u128::from(error));
        let high_div = u128::from(hz) * (1_000_000_000 - u128::from(error));
        let half_numerator = u128::from(1_u64 << (bits - 1)) * 1_000_000_000_000_000_000_000;
        let horizon =
            u64::try_from(half_numerator.div_ceil(low_div) - 1).map_err(|_| Error::Overflow)?;
        let fixture = Fixture::with_counters(
            [start, 10, 10, end],
            Counter::new(domain(radio(1), 21, hz), bits, error)?,
            Counter::new(domain(radio(2), 22, hz), bits, error)?,
        )?;
        let exchange = fixture.exchange()?;
        let measured = exchange.measure(nz(horizon))?;
        let expected = Bounds::new(
            i64::try_from(numerator / low_div).map_err(|_| Error::Overflow)?,
            i64::try_from(numerator.div_ceil(high_div)).map_err(|_| Error::Overflow)?,
        )?;
        assert_eq!(measured.rtt_ps(), expected);
    }
    Ok(())
}

mod peer_feedback {
    use super::*;
    use wireless_ieee80211::{frame::Frame, ranging::Ftm};
    use wireless_mac80211::{mlme::topology::Address, ranging::peer::*};

    const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];
    const PEER: [u8; 6] = [2, 6, 7, 8, 9, 10];

    pub fn wire(tod: u64, toa: u64, errors: [u16; 2]) -> [u8; 44] {
        let mut bytes = [0; 44];
        bytes[0] = 0xd0;
        bytes[4..10].copy_from_slice(&LOCAL);
        bytes[10..16].copy_from_slice(&PEER);
        bytes[16..22].copy_from_slice(&PEER);
        bytes[24..28].copy_from_slice(&[4, 33, 8, 1]);
        bytes[28..34].copy_from_slice(&tod.to_le_bytes()[..6]);
        bytes[34..40].copy_from_slice(&toa.to_le_bytes()[..6]);
        bytes[40..42].copy_from_slice(&errors[0].to_le_bytes());
        bytes[42..44].copy_from_slice(&errors[1].to_le_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Ftm<'_>> {
        Ftm::parse(Frame::parse(bytes).map_err(|_| Error::Invalid)?).map_err(|_| Error::Invalid)
    }

    pub fn fixture() -> Result<Fixture> {
        let mut f = Fixture::new([0, 1000, 1150, 0])?;
        for i in [1, 2] {
            f.set_key(
                i,
                CalibrationKey {
                    mode: Mode::Ftm,
                    ..f.keys[i]
                },
            );
        }
        Ok(f)
    }

    const fn time(ticks: u64) -> Stamp {
        Stamp {
            clock: Clock {
                domain: nz(1000),
                hz: nz(1_000_000_000),
            },
            ticks,
        }
    }

    fn expected(id: ExchangeId) -> Result<Expectation> {
        Ok(Expectation {
            id,
            dialog: core::num::NonZeroU8::MIN,
            local: Address::new(LOCAL).ok_or(Error::Invalid)?,
            peer: Address::new(PEER).ok_or(Error::Invalid)?,
            bssid: Some(PEER),
            started: time(100),
            timeout_ns: nz(500),
        })
    }

    pub const fn capture(id: ExchangeId) -> Capture {
        Capture {
            id,
            received: time(200),
            validity: [Validity::Valid; 2],
            clock: PairClock::Common,
        }
    }

    fn pending(id: ExchangeId) -> Result<Pending> {
        Pending::new(expected(id)?).map_err(|_| Error::Invalid)
    }

    pub fn report(bytes: &[u8], cap: Capture) -> Result<Report<'_>> {
        pending(cap.id)?
            .accept(cap.id, cap, time(300), decode(bytes)?)
            .map_err(|_| Error::Identity)
    }

    pub fn measure<'a>(
        f: &'a Fixture,
        report: &Report<'a>,
        rate: PeerRate,
    ) -> Result<wireless_mac80211::ranging::peer::Measurement<'a>> {
        report.measure(
            Timestamp::qualify(&f.observations[1], &f.keys[1], None)?,
            Timestamp::qualify(&f.observations[2], &f.keys[2], None)?,
            rate,
            nz(100_000),
        )
    }

    #[test]
    fn nominal_wrap_and_conditional_bound_keep_distinct_provenance() -> Result<()> {
        let f = fixture()?;
        let bytes = wire((1 << 48) - 10_000, 10_000, [0x8008, 9]);
        let r = report(&bytes, capture(f.id))?;
        let m = measure(&f, &r, PeerRate::Unknown)?;
        assert_eq!(m.nominal_rtt_ps(), Bounds::point(5000));
        assert_eq!(m.bounded_rtt_ps(), None);
        let rate = PeerRate::Bounded {
            id: f.id,
            source: nz(100),
            error_ppb: 0,
        };
        let m = measure(&f, &r, rate)?;
        assert_eq!(m.bounded_rtt_ps(), Some(Bounds::new(4616, 5384)?));
        assert_eq!(m.evidence().2, rate);
        assert_eq!(m.evidence().0.frame().fixed(), &bytes[24..]);
        let rate = PeerRate::Bounded {
            id: f.id,
            source: nz(100),
            error_ppb: 100_000,
        };
        let m = measure(&f, &r, rate)?;
        assert_eq!(m.bounded_rtt_ps(), Some(Bounds::new(4614, 5387)?));
        Ok(())
    }

    #[test]
    fn unknown_and_saturated_errors_never_bound_or_clamp_signed_rtt() -> Result<()> {
        let f = fixture()?;
        let rate = PeerRate::Bounded {
            id: f.id,
            source: nz(100),
            error_ppb: 0,
        };
        for errors in [[0, 1], [1, 0x7fff], [0xffff, 0x8000]] {
            let bytes = wire(1000, 11_000, errors);
            let m = measure(&f, &report(&bytes, capture(f.id))?, rate)?;
            assert_eq!(m.nominal_rtt_ps(), Bounds::point(-5000));
            assert_eq!(m.bounded_distance_mm()?, None);
        }
        Ok(())
    }

    #[test]
    fn captured_ax200_relative_feedback_uses_picoseconds() -> Result<()> {
        // Original FTM response captured independently by Redmi, 2026-12-07,
        // dialog 13 / follow-up 12. Radiotap removed, MAC bytes unchanged.
        // AX200 reports a relative interval from zero, not an absolute clock.
        let bytes = [
            0xd0, 0x00, 0x3c, 0x00, 0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a, 0x08, 0x5b, 0xd6, 0x35,
            0x2e, 0x2e, 0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x60, 0x06, 0x04, 0x21, 0x0d, 0x0c, 0,
            0, 0, 0, 0, 0, 0xc6, 0x64, 0xe6, 0x06, 0, 0, 0, 0, 0, 0,
        ];
        let frame = decode(&bytes)?;
        let mut f = fixture()?;
        // Synthetic local interval (115.7 us), NOT a measured local pair.
        // 115.762374 us - 115.7 us = 62,374 ps RTT.
        f.observations[1].reported.ticks = 1000;
        f.observations[2].reported.ticks = 1_158_000;
        let addresses = frame.header().addresses;
        let mut pending = Pending::new(Expectation {
            dialog: core::num::NonZeroU8::new(12).ok_or(Error::Invalid)?,
            local: Address::new(addresses.receiver).ok_or(Error::Invalid)?,
            peer: Address::new(addresses.transmitter).ok_or(Error::Invalid)?,
            bssid: addresses.bssid,
            ..expected(f.id)?
        })
        .map_err(|_| Error::Invalid)?;
        let report = pending
            .accept(f.id, capture(f.id), time(300), frame)
            .map_err(|_| Error::Identity)?;
        let result = report.measure(
            Timestamp::qualify(&f.observations[1], &f.keys[1], None)?,
            Timestamp::qualify(&f.observations[2], &f.keys[2], None)?,
            PeerRate::Bounded {
                id: f.id,
                source: nz(100),
                error_ppb: 0,
            },
            nz(200_000_000),
        )?;
        assert_eq!(result.nominal_rtt_ps(), Bounds::point(62_374));
        let distance = result.nominal_distance_mm()?;
        assert_eq!((distance.lower(), distance.upper()), (9349, 9350));
        assert_eq!(result.bounded_rtt_ps(), None);
        Ok(())
    }

    #[test]
    fn invalid_source_and_foreign_rate_or_local_exchange_rejected() -> Result<()> {
        let mut f = fixture()?;
        let bytes = wire(1000, 21_000, [7, 8]);
        for validity in [Validity::Unknown, Validity::Invalid, Validity::Missing] {
            let cap = Capture {
                validity: [Validity::Valid, validity],
                ..capture(f.id)
            };
            assert_eq!(
                measure(&f, &report(&bytes, cap)?, PeerRate::Unknown),
                Err(Error::Invalid)
            );
        }
        for clock in [PairClock::Unknown, PairClock::Discontinuous] {
            let cap = Capture {
                clock,
                ..capture(f.id)
            };
            assert_eq!(
                measure(&f, &report(&bytes, cap)?, PeerRate::Unknown),
                Err(Error::Invalid)
            );
        }
        let r = report(&bytes, capture(f.id))?;
        let rate = PeerRate::Bounded {
            id: ExchangeId {
                session: nz(999),
                ..f.id
            },
            source: nz(100),
            error_ppb: 0,
        };
        assert_eq!(measure(&f, &r, rate), Err(Error::Identity));
        f.set_measurement(900);
        assert_eq!(measure(&f, &r, PeerRate::Unknown), Err(Error::Identity));
        Ok(())
    }

    #[test]
    fn pending_rejects_stale_wrong_token_address_time_and_duplicates() -> Result<()> {
        let f = fixture()?;
        let bytes = wire(1000, 21_000, [7, 8]);
        let frame = decode(&bytes)?;
        let mut p = pending(f.id)?;
        let cap = capture(f.id);
        for id in [
            ExchangeId {
                session: nz(999),
                ..f.id
            },
            ExchangeId {
                channel_generation: nz(999),
                ..f.id
            },
            ExchangeId {
                scope: Scope {
                    link: Some(nz(999)),
                    ..f.id.scope
                },
                ..f.id
            },
        ] {
            assert_eq!(
                p.accept(id, cap, time(300), frame),
                Err(CorrelationError::Identity)
            );
            assert_eq!(
                p.accept(f.id, Capture { id, ..cap }, time(300), frame),
                Err(CorrelationError::Identity)
            );
        }
        for (offset, value, error) in [
            (27, 8, CorrelationError::Identity),
            (27, 0, CorrelationError::Absent),
            (5, 99, CorrelationError::Identity),
            (11, 99, CorrelationError::Identity),
            (17, 99, CorrelationError::Identity),
        ] {
            let mut foreign = bytes;
            foreign[offset] = value;
            assert_eq!(
                p.accept(f.id, cap, time(300), decode(&foreign)?),
                Err(error)
            );
        }
        assert_eq!(
            p.accept(f.id, cap, time(199), frame),
            Err(CorrelationError::Time)
        );
        assert_eq!(
            p.accept(
                f.id,
                Capture {
                    received: time(99),
                    ..cap
                },
                time(300),
                frame
            ),
            Err(CorrelationError::Time)
        );
        assert_eq!(
            p.accept(f.id, cap, time(600), frame),
            Err(CorrelationError::Expired)
        );
        assert!(p.accept(f.id, cap, time(300), frame).is_ok());
        assert_eq!(
            p.accept(f.id, cap, time(300), frame),
            Err(CorrelationError::Duplicate)
        );
        Ok(())
    }
}

#[path = "ranging/burst.rs"]
mod burst_tests;

#[test]
fn signed_picosecond_bounds_keep_extreme_midpoints() -> Result<()> {
    assert_eq!(Bounds::new(1, 0), Err(Error::Invalid));
    assert_eq!(Bounds::new(i64::MIN, i64::MAX)?.midpoint(), 0);
    assert_eq!(
        Bounds::new(i64::MIN, i64::MIN + 1)?.midpoint(),
        i64::MIN + 1
    );
    assert_eq!(
        Bounds::new(i64::MAX - 1, i64::MAX)?.midpoint(),
        i64::MAX - 1
    );
    assert_eq!(Bounds::point(i64::MIN).lower(), i64::MIN);
    assert_eq!(Bounds::point(i64::MAX).upper(), i64::MAX);
    Ok(())
}

#[test]
fn elapsed_corrections_cancel_before_final_narrowing() -> Result<()> {
    let mut fixture = Fixture::new([0, 0, 0, 1])?;
    fixture.observations[0].uncertainty_ps = Bounds::point(i64::MAX);
    fixture.observations[3].uncertainty_ps = Bounds::point(i64::MAX);
    let exchange = fixture.exchange()?;
    assert_eq!(exchange.measure(nz(1_000))?.rtt_ps(), Bounds::point(100));

    fixture.observations[0].uncertainty_ps = Bounds::point(0);
    let exchange = fixture.exchange()?;
    assert!(matches!(exchange.measure(nz(1_000)), Err(Error::Overflow)));
    Ok(())
}
