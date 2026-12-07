// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    diagnostic_catalog::{Identifier, Profile, Release},
    pmlo_telemetry::{
        ChannelCounters, ChannelFractions, Context, Direction, Error, EstimateCase, Load,
        ModelDetail, Observation, PayloadModel, Percent, PreferredLink, Record,
    },
    transport::{BootIdentity, Radio},
};
use wireless_mac80211::{
    telemetry::{Clock, Stamp},
    tx_scheduler::Ac,
};

const fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::MIN.saturating_add(n.saturating_sub(1))
}

const CLOCK: Clock = Clock {
    domain: nz(5),
    hz: nz(1_000_000),
};
const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: nz(1),
        generation: nz(2),
    },
    firmware_pdev: 1,
};
const CATALOGS: [(Chip, &str, bool, u32, [u32; 3]); 4] = [
    (
        Chip::Ipq5332,
        "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2",
        false,
        6723,
        [6396, 6453, 6655],
    ),
    (
        Chip::Qcn6432,
        "fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4",
        false,
        6972,
        [6637, 6695, 6898],
    ),
    (
        Chip::Ipq5332,
        "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
        true,
        6144,
        [5804, 5861, 6069],
    ),
    (
        Chip::Qcn6432,
        "5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1",
        true,
        6386,
        [6038, 6096, 6305],
    ),
];

fn profile(index: usize) -> Result<Profile, String> {
    let (chip, digest, ..) = CATALOGS[index];
    Profile::from_digest(chip, digest).map_err(|e| format!("{e:?}"))
}
const fn context(chip: Chip) -> Context {
    Context {
        radio: RADIO,
        chip,
        stamp: Stamp {
            clock: CLOCK,
            ticks: 20,
        },
        window: Some(nz(6)),
    }
}
const fn id(embedded: bool, number: u32) -> Identifier {
    if embedded {
        Identifier::EmbeddedOrdinal(number)
    } else {
        Identifier::DictionaryId(number)
    }
}
fn decode(index: usize, number: u32, words: &[u32]) -> Result<Record, String> {
    let p = profile(index)?;
    Observation::decode(p, id(CATALOGS[index].2, number), context(p.chip()), words)
        .map(|o| o.record)
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn original_stock_and_wbe_descriptors_have_exact_layouts() -> Result<(), String> {
    // Independent argument counts from the dictionary and embedded tables.
    let stock = [5, 6, 4, 4, 4, 4, 6, 6, 3, 3, 4, 5, 3, 3, 2, 6, 4, 2, 4, 3];
    let wbe = [
        5, 9, 6, 5, 5, 6, 2, 2, 2, 2, 4, 4, 2, 4, 4, 5, 4, 4, 4, 6, 6, 3, 3, 4, 1, 2, 1, 3, 5, 2,
        3, 3, 2, 6, 4, 2, 4, 4, 4, 3,
    ];
    for (i, (chip, _, embedded, start, other)) in CATALOGS.into_iter().enumerate() {
        let p = profile(i)?;
        let ctx = context(chip);
        let counts: &[usize] = if embedded { &wbe } else { &stock };
        for (offset, &count) in counts.iter().enumerate() {
            let number = start + u32::try_from(offset).map_err(|e| e.to_string())?;
            let mut args = vec![0; count];
            if offset == if embedded { 33 } else { 15 } {
                args[0] = RADIO.firmware_pdev;
            }
            if offset == if embedded { 39 } else { 19 } {
                args[1] = RADIO.firmware_pdev;
            }
            let identifier = id(embedded, number);
            assert!(
                Observation::decode(p, identifier, ctx, &args).is_ok(),
                "{i}: {number}"
            );
            for len in 0..count {
                assert!(
                    matches!(
                        Observation::decode(p, identifier, ctx, &args[..len]),
                        Err(Error::ArgumentCount)
                    ),
                    "{i}: {number}, {len}"
                );
            }
            args.push(0);
            assert_eq!(
                Observation::decode(p, identifier, ctx, &args),
                Err(Error::ArgumentCount)
            );
            assert_eq!(
                Observation::decode(p, id(!embedded, number), ctx, &args[..count]),
                Err(Error::UnknownIdentifier)
            );
        }
        for (number, count) in other.into_iter().zip([4, 5, 4]) {
            assert!(Observation::decode(p, id(embedded, number), ctx, &[0; 5][..count]).is_ok());
            assert_eq!(
                Observation::decode(p, id(embedded, number), ctx, &[0; 6][..=count]),
                Err(Error::ArgumentCount)
            );
        }
        let count = u32::try_from(counts.len()).map_err(|e| e.to_string())?;
        for number in [start - 1, start + count, u32::MAX] {
            assert_eq!(
                Observation::decode(p, id(embedded, number), ctx, &[0; 4]),
                Err(Error::UnknownIdentifier)
            );
        }
    }
    Ok(())
}

#[test]
fn radio_ownership_and_wire_ac_order_are_not_linux_queue_order() -> Result<(), String> {
    for (i, (chip, _, embedded, start, _)) in CATALOGS.into_iter().enumerate() {
        let p = profile(i)?;
        let ctx = context(chip);
        let number = start + if embedded { 33 } else { 15 };
        let words = [1, 0x6456_3412, 18, 52, 86, 100];
        let Record::DownlinkAirtime(values) = decode(i, number, &words)? else {
            return Err("wrong record".into());
        };
        assert_eq!(values.get(Ac::Voice), Percent(100));
        assert_eq!(values.get(Ac::Video), Percent(86));
        assert_eq!(values.get(Ac::BestEffort), Percent(18));
        assert_eq!(values.get(Ac::Background), Percent(52));
        assert_eq!(
            values.wire_order(),
            [Percent(18), Percent(52), Percent(86), Percent(100)]
        );
        for n in 2..6 {
            let mut broken = words;
            broken[n] ^= 0x100;
            assert_eq!(
                Observation::decode(p, id(embedded, number), ctx, &broken),
                Err(Error::PackedMismatch)
            );
        }
        let mut wrong = words;
        wrong[0] = 2;
        assert_eq!(
            Observation::decode(p, id(embedded, number), ctx, &wrong),
            Err(Error::WrongRadio)
        );
        let other_chip = if chip == Chip::Qcn6432 {
            Chip::Ipq5332
        } else {
            Chip::Qcn6432
        };
        assert_eq!(
            Observation::decode(p, id(embedded, number), context(other_chip), &words),
            Err(Error::WrongRadio)
        );
        let load = start + if embedded { 19 } else { 6 };
        for (selector, ac) in [
            (0, Ac::BestEffort),
            (1, Ac::Background),
            (2, Ac::Video),
            (3, Ac::Voice),
        ] {
            assert_eq!(
                decode(i, load, &[selector, 9, 10, 11, 12, 13])?,
                Record::Load(Load {
                    ac,
                    effective_ul_raw: 9,
                    ac_ul_duration_raw: 10,
                    non_ac_ul_duration_raw: 11,
                    associated_stations: 12,
                    queue_idle_ms: 13,
                })
            );
        }
        for selector in [4, 255, u32::MAX] {
            assert_eq!(
                Observation::decode(p, id(embedded, load), ctx, &[selector, 9, 10, 11, 12, 13]),
                Err(Error::InvalidAc)
            );
        }
    }
    Ok(())
}

#[test]
fn measured_inputs_and_model_outputs_keep_distinct_types() -> Result<(), String> {
    assert_eq!(
        decode(1, 6972, &[u32::MAX, 123, 456, 789, 42])?,
        Record::ChannelCounters(ChannelCounters {
            cycles: u32::MAX,
            cca_busy: 123,
            tx_us: 456,
            pre_rx_us: 789,
            own_rx_us: 42
        })
    );
    assert_eq!(
        decode(1, 6973, &[0, 100, 10, 25, 101, u32::MAX])?,
        Record::ChannelFractions(ChannelFractions {
            free: Percent(0),
            own_rx: Percent(100),
            own_tx: Percent(10),
            obss_rx: Percent(25),
            in_bss: Percent(101),
            non_wifi: Percent(u32::MAX)
        })
    );
    for percent in 0..=100 {
        assert_eq!(
            Percent(percent).permille(),
            Some(u16::try_from(percent * 10).map_err(|e| e.to_string())?)
        );
    }
    assert_eq!(Percent(101).permille(), None);
    assert_eq!(Percent(u32::MAX).permille(), None);
    assert_eq!(
        decode(1, 6976, &[2, 17, 300, 42])?,
        Record::PayloadModel(PayloadModel {
            direction: Direction::Uplink,
            ac: Ac::Video,
            effective_busy_raw: 17,
            payload_ratio_raw: 300,
            overhead_raw: 42
        })
    );
    let Record::EstimatedAirtime(estimate) = decode(1, 6990, &[20, 40, 60, 80])? else {
        return Err("wrong estimator".into());
    };
    assert_eq!(estimate.get(Ac::BestEffort).permille(), Some(200));
    assert_eq!(
        decode(1, 6982, &[31, 7, 40, 22])?,
        Record::Detail(ModelDetail::Estimate {
            case: EstimateCase::Ht,
            airtime: Percent(31),
            inputs: [7, 40, 22],
            count: 3,
        })
    );
    assert_eq!(
        decode(1, 6983, &[1, 2, 3, 4, 5])?,
        Record::Detail(ModelDetail::StockLatencyCalculation([1, 2, 3, 4, 5]))
    );
    assert_eq!(
        decode(3, 6415, &[24_000, 41])?,
        Record::Detail(ModelDetail::WbeLatencyResult {
            latency_us: 24_000,
            availability_raw: 41
        })
    );
    assert_eq!(
        decode(3, 6401, &[3, 7, 8, 9, 10])?,
        Record::Detail(ModelDetail::Imbalance {
            ac: Some(Ac::Voice),
            active_dl: 7,
            effective_ul: 8,
            asymmetry_ul: 9,
            asymmetry_dl: 10,
        })
    );
    assert_eq!(
        decode(1, 6974, &[7, 8, 9, 10])?,
        Record::Detail(ModelDetail::Imbalance {
            ac: None,
            active_dl: 7,
            effective_ul: 8,
            asymmetry_ul: 9,
            asymmetry_dl: 10,
        })
    );
    Ok(())
}

#[test]
fn latency_is_window_local_and_zero_denominator_is_not_a_measurement() -> Result<(), String> {
    let p = profile(1)?;
    let ctx = context(p.chip());
    let o = Observation::decode(p, Identifier::DictionaryId(6695), ctx, &[1, 30, 120, 4, 30])
        .map_err(|e| format!("{e:?}"))?;
    let Record::Latency(sample) = o.record else {
        return Err("wrong record".into());
    };
    assert_eq!(sample.ac, Ac::Background);
    assert_eq!(sample.sample_raw, Some(30));
    assert_eq!(sample.average(), Some(30));
    assert!(o.preferred_snapshot(nz(3)).is_none());
    let Record::Latency(window) = decode(1, 6637, &[1, 20, 1, 20])? else {
        return Err("wrong window".into());
    };
    assert_eq!(window.sample_raw, None);
    assert_eq!(window.average(), Some(20));
    let Record::Latency(zero) = decode(1, 6637, &[1, 0, 0, 42])? else {
        return Err("wrong window".into());
    };
    assert_eq!(zero.average(), None);
    assert_eq!(zero.average_raw, 42);
    Ok(())
}

#[test]
fn preferred_link_deltas_require_same_boot_epoch_and_forward_clock() -> Result<(), String> {
    let p = profile(1)?;
    let mut ctx = context(p.chip());
    ctx.stamp.ticks = u64::MAX - 2;
    let read = |ctx, words: &[u32]| {
        Observation::decode(p, Identifier::DictionaryId(6898), ctx, words)
            .map_err(|e| format!("{e:?}"))?
            .preferred_snapshot(nz(7))
            .ok_or_else(|| "wrong record".to_string())
    };
    let a = read(ctx, &[10, 20, 30, 40])?;
    ctx.stamp.ticks = 2;
    let b = read(ctx, &[15, 21, 30, 50])?;
    assert_eq!(
        b.since(a),
        Ok(PreferredLink {
            secondary_scheduled: 5,
            preferred_timeout: 1,
            schedule_delay_ipc: 0,
            timeout_ipc: 10,
        })
    );
    assert_eq!(a.since(b), Err(Error::Unordered));
    assert_eq!(a.since(a), Err(Error::Unordered));
    let mut wrong = b;
    wrong.generation = nz(8);
    assert_eq!(wrong.since(a), Err(Error::DifferentStream));
    wrong = b;
    wrong.radio.boot.generation = nz(99);
    assert_eq!(wrong.since(a), Err(Error::DifferentStream));
    wrong = b;
    wrong.stamp.clock.domain = nz(99);
    assert_eq!(wrong.since(a), Err(Error::DifferentStream));
    wrong = b;
    wrong.profile = profile(0)?;
    assert_eq!(wrong.since(a), Err(Error::DifferentStream));
    for n in 0..4 {
        let mut counts = [15, 21, 30, 50];
        counts[n] = 0;
        assert_eq!(read(ctx, &counts)?.since(a), Err(Error::Discontinuity));
    }
    assert_eq!(p.release(), Release::Stock);
    Ok(())
}
