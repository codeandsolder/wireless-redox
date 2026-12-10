// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    calibration_cache::{
        Combined, Context, CounterScope, Counts, Diagnostic, EndToEnd, Error, Observation, Paprd,
        REFERENCE_BODY_BYTES, Rxdco, Snapshot, SwitchSite, SwitchStats, SwitchTiming, Temperature,
        TemperatureSite, Validity,
    },
    ce_hw::Chip,
    diagnostic_catalog::{self, Identifier, Profile},
    transport::{BootIdentity, Radio},
};
use wireless_mac80211::telemetry::{Clock, Stamp};

const fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::MIN.saturating_add(n.saturating_sub(1))
}

const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: nz(1),
        generation: nz(2),
    },
    firmware_pdev: 0,
};
const CLOCK: Clock = Clock {
    domain: nz(3),
    hz: nz(1_000_000),
};
const SCOPE: CounterScope = CounterScope {
    radio: RADIO,
    generation: nz(4),
};

fn history(count: u32) -> Vec<u8> {
    let mut bytes = vec![0xA5; 364];
    for index in 0..count.min(10) {
        let sequence = count.saturating_sub(10) + index + 1;
        let offset = index as usize * 36;
        // Realistic packed frequencies, independently chosen field values.
        let words = [
            0x143c_1432,
            0xab05_0307,
            sequence,
            0,
            7,
            42,
            3,
            12,
            0xdead_beef,
        ];
        for (i, word) in words.iter().enumerate() {
            bytes[offset + i * 4..offset + i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
    }
    bytes[360..364].copy_from_slice(&count.to_le_bytes());
    bytes
}

fn snapshot(bytes: &[u8], ticks: u64) -> Result<Snapshot<'_>, Error> {
    Ok(Snapshot {
        scope: SCOPE,
        stamp: Stamp {
            clock: CLOCK,
            ticks,
        },
        stats: SwitchStats::decode(bytes)?,
    })
}

#[test]
fn reference_record_layout_and_inactive_slots() -> Result<(), Error> {
    let mut bytes = history(1);
    bytes.extend_from_slice(&[0x01, 0x02, 0x03]);
    let stats = SwitchStats::decode(&bytes)?;
    assert_eq!(REFERENCE_BODY_BYTES, 364);
    assert_eq!(stats.count(), 1);
    assert_eq!(stats.trailing(), &[1, 2, 3]);
    assert_eq!(
        stats.records().collect::<Vec<_>>(),
        [SwitchTiming {
            primary_mhz: 5170,
            center_mhz: 5180,
            phy_mode: 7,
            tx_chain_mask: 3,
            rx_chain_mask: 5,
            switch_profile: 0xab,
            total_us: 1,
            calibration_us: 0,
            ini_us: 7,
            tpc_and_ctl_us: 42,
            miscellaneous_us: 3,
            ctl_us: 12,
            reserved: 0xdead_beef,
        }]
    );
    for len in 0..364 {
        assert!(matches!(
            SwitchStats::decode(&bytes[..len]),
            Err(Error::Truncated)
        ));
    }
    let empty = history(0);
    assert_eq!(SwitchStats::decode(&empty)?.records().len(), 0);
    let full = history(25);
    let stats = SwitchStats::decode(&full)?;
    assert_eq!(stats.count(), 25);
    assert_eq!(
        stats
            .records()
            .map(|record| record.total_us)
            .collect::<Vec<_>>(),
        (16..=25).collect::<Vec<_>>()
    );
    assert_eq!(stats.records().next_back().map(|r| r.total_us), Some(25));
    Ok(())
}

#[test]
fn snapshot_overlap_gap_and_discontinuity() -> Result<(), Error> {
    let first = history(2);
    let second = history(5);
    let third = history(12);
    let fourth = history(25);
    let a = snapshot(&first, u64::MAX - 2)?;
    let b = snapshot(&second, 2)?;
    let c = snapshot(&third, 3)?;
    let d = snapshot(&fourth, 4)?;
    let delta = b.since(a)?;
    assert_eq!(delta.lost, 0);
    assert_eq!(
        delta.records().map(|r| r.total_us).collect::<Vec<_>>(),
        [3, 4, 5]
    );
    let delta = c.since(b)?;
    assert_eq!(
        delta.records().map(|r| r.total_us).collect::<Vec<_>>(),
        (6..=12).collect::<Vec<_>>()
    );
    let delta = d.since(c)?;
    assert_eq!(delta.lost, 3);
    assert_eq!(delta.records().len(), 10);
    assert_eq!(delta.records().next_back().map(|r| r.total_us), Some(25));
    let repeat = snapshot(&fourth, 5)?.since(d)?;
    assert_eq!(repeat.records().len(), 0);
    assert_eq!(repeat.lost, 0);
    assert!(matches!(
        snapshot(&first, 6)?.since(d),
        Err(Error::CounterDiscontinuity)
    ));
    assert!(d.since(c)?.records().next().is_some());
    assert!(matches!(d.since(d), Err(Error::Unordered)));
    assert!(matches!(c.since(d), Err(Error::Unordered)));
    let wrong = Snapshot {
        scope: CounterScope {
            generation: nz(5),
            ..SCOPE
        },
        ..d
    };
    assert!(matches!(wrong.since(c), Err(Error::DifferentStream)));
    let wrong = Snapshot {
        stamp: Stamp {
            clock: Clock {
                domain: nz(5),
                ..CLOCK
            },
            ticks: 4,
        },
        ..d
    };
    assert!(matches!(wrong.since(c), Err(Error::Unordered)));
    let mut changed = second.clone();
    changed[8] ^= 0x80;
    assert!(matches!(
        snapshot(&changed, 2)?.since(a),
        Err(Error::HistoryDiscontinuity)
    ));
    let mut changed = fourth.clone();
    changed[4] ^= 1;
    assert!(matches!(
        snapshot(&changed, 5)?.since(d),
        Err(Error::HistoryDiscontinuity)
    ));
    let maximal = history(u32::MAX);
    assert_eq!(snapshot(&maximal, 6)?.since(d)?.lost, u32::MAX - 35);
    Ok(())
}

const CATALOGS: [(Chip, &str, bool, [u32; 8]); 4] = [
    (
        Chip::Ipq5332,
        "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2",
        false,
        [7398, 7403, 7481, 7483, 7372, 9527, 9530, 7366],
    ),
    (
        Chip::Qcn6432,
        "fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4",
        false,
        [7659, 7664, 7742, 7744, 7633, 9800, 9803, 7627],
    ),
    (
        Chip::Ipq5332,
        "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
        true,
        [6864, 6870, 6955, 6957, 6834, 9349, 9352, 6828],
    ),
    (
        Chip::Qcn6432,
        "5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1",
        true,
        [7118, 7124, 7209, 7211, 7088, 9621, 9624, 7082],
    ),
];

const fn context(chip: Chip) -> Context {
    Context {
        radio: RADIO,
        chip,
        phy: Some(nz(9)),
        board: Some(nz(10)),
        configuration: Some(nz(11)),
        calibration: None,
        stamp: Stamp {
            clock: CLOCK,
            ticks: 17,
        },
    }
}

#[test]
fn exact_firmware_catalogs_preserve_diagnostic_values_and_provenance() -> Result<(), Error> {
    for (chip, digest, embedded, ids) in CATALOGS {
        let profile = Profile::from_digest(chip, digest).map_err(|_| Error::UnknownIdentifier)?;
        let ctx = context(chip);
        let id = |i: usize| {
            if embedded {
                Identifier::EmbeddedOrdinal(ids[i])
            } else {
                Identifier::DictionaryId(ids[i])
            }
        };
        let decode = |i: usize, words: &[u32]| {
            let observation = Observation::decode(profile, id(i), ctx, words)?;
            assert_eq!(observation.profile, profile);
            assert_eq!(observation.identifier, id(i));
            assert_eq!(observation.context, ctx);
            Ok::<_, Error>(observation.diagnostic)
        };
        assert_eq!(
            decode(0, &[2, 3, 7, 0, 0xa000_0001])?,
            Diagnostic::Rxdco(Rxdco {
                phy: 2,
                chain: 3,
                database: 7,
                result: Validity::Zero,
                pin_test_mask: 0xa000_0001,
            })
        );
        assert_eq!(
            decode(1, &[12, 2, 4, 17, 3, 1])?,
            Diagnostic::Combined(Combined {
                table: 12,
                chain: 2,
                chain_offset: 4,
                reported_chain: 17,
                result: Validity::Other(3),
                temperature_result: Validity::One,
            })
        );
        assert_eq!(
            decode(2, &[u32::MAX, 39, 5])?,
            Diagnostic::Temperature(Temperature {
                site: TemperatureSite::Current,
                latest: -1,
                saved: 39,
                hysteresis_c: 5,
            })
        );
        assert_eq!(
            decode(3, &[41, 12, 0x8000_0000, 8])?,
            Diagnostic::Temperature(Temperature {
                site: TemperatureSite::Synopsis(12),
                latest: 41,
                saved: i32::MIN,
                hysteresis_c: 8,
            })
        );
        assert_eq!(
            decode(4, &[4, 3, 100, 8, 70, 1])?,
            Diagnostic::Counts(Counts {
                profile: 4,
                calibration_type: 3,
                triggered: 100,
                failed: 8,
                fast_switch: 70,
                fast_switch_failed: 1,
            })
        );
        for (i, site) in [(5, SwitchSite::First), (6, SwitchSite::Second)] {
            assert_eq!(
                decode(i, &[5, u32::MAX, 12])?,
                Diagnostic::Switch(EndToEnd {
                    site,
                    vdev: 5,
                    duration_us: u32::MAX,
                    page_faults: 12,
                })
            );
        }
        let paprd = [1, 0, 36, 44, 1, 7, u32::MAX, 11, 0xfedc_ba98];
        assert_eq!(
            decode(7, &paprd[..if embedded { 9 } else { 8 }])?,
            Diagnostic::Paprd(Paprd {
                phy: 1,
                home: 0,
                channel: 36,
                calibration_channel: 44,
                timer_active: 1,
                dpd_state: 7,
                valid: Validity::Other(-1),
                status: 11,
                current_time_raw: embedded.then_some(0xfedc_ba98),
            })
        );
    }
    Ok(())
}

#[test]
fn wrong_firmware_namespace_and_argument_lengths_are_rejected() -> Result<(), Error> {
    for (chip, digest, embedded, ids) in CATALOGS {
        let profile = Profile::from_digest(chip, digest).map_err(|_| Error::UnknownIdentifier)?;
        let other_chip = if chip == Chip::Ipq5332 {
            Chip::Qcn6432
        } else {
            Chip::Ipq5332
        };
        assert_eq!(
            Profile::from_digest(other_chip, digest),
            Err(diagnostic_catalog::Error::UnknownImage)
        );
        assert_eq!(
            Profile::from_digest(chip, &digest[1..]),
            Err(diagnostic_catalog::Error::UnknownImage)
        );
        let ctx = context(chip);
        let correct = |id| {
            if embedded {
                Identifier::EmbeddedOrdinal(id)
            } else {
                Identifier::DictionaryId(id)
            }
        };
        let wrong = if embedded {
            Identifier::DictionaryId(ids[0])
        } else {
            Identifier::EmbeddedOrdinal(ids[0])
        };
        assert_eq!(
            Observation::decode(profile, wrong, ctx, &[0; 5]),
            Err(Error::UnknownIdentifier)
        );
        assert_eq!(
            Observation::decode(profile, correct(0), ctx, &[]),
            Err(Error::UnknownIdentifier)
        );
        assert_eq!(
            Observation::decode(profile, correct(ids[0]), context(other_chip), &[0; 5]),
            Err(Error::WrongChip)
        );
        for (id, length) in ids
            .into_iter()
            .zip([5, 6, 3, 4, 6, 3, 3, if embedded { 9 } else { 8 }])
        {
            for n in 0..=10 {
                let result = Observation::decode(profile, correct(id), ctx, &[0; 10][..n]);
                if n == length {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(result, Err(Error::ArgumentCount));
                }
            }
        }
    }
    Ok(())
}

/// Additional descriptors from the four independent image exports, ordered by
/// source site rather than by firmware-local numeric ID.
const SWITCH_IDS: [[u32; 13]; 4] = [
    [
        658, 659, 4538, 3463, 3465, 3467, 3468, 7321, 7336, 7339, 7343, 8478, 8481,
    ],
    [
        660, 661, 4745, 3671, 3673, 3675, 3676, 7582, 7597, 7600, 7604, 8742, 8745,
    ],
    [
        687, 688, 3748, 3291, 3293, 3295, 3296, 6782, 6797, 6800, 6804, 8100, 8104,
    ],
    [
        690, 691, 3951, 3495, 3497, 3499, 3500, 7036, 7051, 7054, 7058, 8357, 8361,
    ],
];

#[derive(Debug)]
struct SwitchCatalog {
    profile: Profile,
    context: Context,
    ids: [u32; 13],
    embedded: bool,
}

impl SwitchCatalog {
    const fn id(&self, index: usize) -> Identifier {
        if self.embedded {
            Identifier::EmbeddedOrdinal(self.ids[index])
        } else {
            Identifier::DictionaryId(self.ids[index])
        }
    }

    fn decode(&self, index: usize, words: &[u32]) -> Result<Diagnostic, Error> {
        let id = self.id(index);
        let observation = Observation::decode(self.profile, id, self.context, words)?;
        assert_eq!(observation.context, self.context);
        assert_eq!(observation.profile, self.profile);
        assert_eq!(observation.identifier, id);
        Ok(observation.diagnostic)
    }
}

fn for_switch_catalogs(
    mut test: impl FnMut(SwitchCatalog) -> Result<(), Error>,
) -> Result<(), Error> {
    for ((chip, digest, embedded, _), ids) in CATALOGS.into_iter().zip(SWITCH_IDS) {
        let profile = Profile::from_digest(chip, digest).map_err(|_| Error::UnknownIdentifier)?;
        test(SwitchCatalog {
            profile,
            context: context(chip),
            ids,
            embedded,
        })?;
    }
    Ok(())
}

#[test]
fn switch_phase_timings_retain_raw_values() -> Result<(), Error> {
    use wireless_ath12k::calibration_cache::{HalStages, HalSwitch, WalStages};
    for_switch_catalogs(|catalog| {
        assert_eq!(
            catalog.decode(0, &[24, 5, 32, 0, u32::MAX])?,
            Diagnostic::HalSwitch(HalSwitch {
                phy: 24,
                transmit_reset: 5,
                total: 32,
                phy_page_faults: 0,
                total_page_faults: -1,
            })
        );
        assert_eq!(
            catalog.decode(1, &[1, 2, 3, 4, 5])?,
            Diagnostic::HalStages(HalStages {
                home_channel: 1,
                mac: 2,
                phy_clock_reset: 3,
                mac_mtu: 4,
                dss_unlock: 5,
            })
        );
        assert_eq!(
            catalog.decode(2, &[1, 2, 3, 4, 5, 6, 7, 8, 9])?,
            Diagnostic::WalStages(WalStages {
                dpd_abort_spectral: 1,
                tx_abort: 2,
                rx_suspend: 3,
                pm_pre: 4,
                hal_switch: 5,
                pm_post: 6,
                rx_resume: 7,
                tx_resume: 8,
                dpd_resume_spectral: 9,
            })
        );

        Ok(())
    })
}

#[test]
fn calibration_save_routes_remain_distinct() -> Result<(), Error> {
    use wireless_ath12k::calibration_cache::{Save, SavePath};
    for_switch_catalogs(|catalog| {
        for (site, path) in [
            (
                3,
                SavePath::Home {
                    combined_iq: Validity::Other(3),
                },
            ),
            (4, SavePath::Primary20),
            (
                5,
                SavePath::S2w {
                    combined_iq: Validity::Other(3),
                },
            ),
            (
                6,
                SavePath::Scan {
                    calibration_success: Validity::Other(3),
                },
            ),
        ] {
            let words = [5, u32::MAX, 1, 0, 3];
            assert_eq!(
                catalog.decode(site, &words[..if site == 4 { 4 } else { 5 }])?,
                Diagnostic::Save(Save {
                    phy: 5,
                    index: -1,
                    success: Validity::One,
                    rxdco: Validity::Zero,
                    path,
                })
            );
        }
        Ok(())
    })
}

#[test]
fn calibration_decisions_retain_site_and_release_specific_flags() -> Result<(), Error> {
    use wireless_ath12k::calibration_cache::{CalibrationDecision, Decision, ScanDecisionSite};
    for_switch_catalogs(|catalog| {
        let words = [5, 7, 1, 0, 3, 1, u32::MAX, 0];
        assert_eq!(
            catalog.decode(7, &words[..if catalog.embedded { 8 } else { 7 }])?,
            Diagnostic::Decision(CalibrationDecision {
                phy: 5,
                calling_context: 7,
                decision: Decision::Channel {
                    overall: Validity::One,
                    combined_iq: Validity::Zero,
                    rxdco: Validity::Other(3),
                    pdc: Validity::One,
                    rx_spur: Validity::Other(-1),
                    pdet: catalog.embedded.then_some(Validity::Zero),
                },
            })
        );
        assert_eq!(
            catalog.decode(8, &[3, 2, 0])?,
            Diagnostic::Decision(CalibrationDecision {
                phy: 3,
                calling_context: 2,
                decision: Decision::Dtim {
                    rxdco: Validity::Zero
                },
            })
        );
        for (i, site) in [(9, ScanDecisionSite::First), (10, ScanDecisionSite::Second)] {
            assert_eq!(
                catalog.decode(i, &[3, 6, 12, 1])?,
                Diagnostic::Decision(CalibrationDecision {
                    phy: 3,
                    calling_context: 6,
                    decision: Decision::Scan {
                        site,
                        index: 12,
                        rxdco: Validity::One,
                    },
                })
            );
        }
        Ok(())
    })
}

#[test]
fn explicit_fcs_failures_preserve_all_flags() -> Result<(), Error> {
    use wireless_ath12k::calibration_cache::FcsFailure;
    for_switch_catalogs(|catalog| {
        assert_eq!(
            catalog.decode(11, &[3, 0])?,
            Diagnostic::FcsFailure(FcsFailure::Dtim {
                phy: 3,
                rxdco: Validity::Zero
            })
        );
        assert_eq!(
            catalog.decode(12, &[3, 1, 0, 4, u32::MAX, 1])?,
            Diagnostic::FcsFailure(FcsFailure::Home {
                phy: 3,
                tpc: Validity::One,
                rxdco: Validity::Zero,
                combined_iq: Validity::Other(4),
                reload_ini: Validity::Other(-1),
                home2: Validity::One,
            })
        );
        Ok(())
    })
}

#[test]
fn switch_diagnostics_reject_wrong_namespace_and_lengths() -> Result<(), Error> {
    for_switch_catalogs(|catalog| {
        for (i, count) in [
            5,
            5,
            9,
            5,
            4,
            5,
            5,
            if catalog.embedded { 8 } else { 7 },
            3,
            4,
            4,
            2,
            6,
        ]
        .into_iter()
        .enumerate()
        {
            for n in 0..=10 {
                let result = Observation::decode(
                    catalog.profile,
                    catalog.id(i),
                    catalog.context,
                    &[0; 10][..n],
                );
                if n == count {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(result, Err(Error::ArgumentCount));
                }
            }
            let wrong_namespace = if catalog.embedded {
                Identifier::DictionaryId(catalog.ids[i])
            } else {
                Identifier::EmbeddedOrdinal(catalog.ids[i])
            };
            assert_eq!(
                Observation::decode(
                    catalog.profile,
                    wrong_namespace,
                    catalog.context,
                    &[0; 10][..count]
                ),
                Err(Error::UnknownIdentifier)
            );
        }
        Ok(())
    })
}

mod latency {
    use super::{CATALOGS, context};
    use wireless_ath12k::{
        calibration_cache::latency::{Error, GroupKind, Operation, Report, Row, TLV_BYTES},
        diagnostic_catalog::Profile,
    };

    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0xA5; 1820];
        bytes[..4].copy_from_slice(&0x0071_80c1_u32.to_le_bytes());
        for (index, count) in [0_u32, 2, 1, 8].into_iter().enumerate() {
            bytes[12 + index * 4..16 + index * 4].copy_from_slice(&count.to_le_bytes());
        }
        for (offset, name) in [
            (60, b"FULL_CHAN_SWITCH\0".as_slice()),
            (92, b"SCAN_CHAN_SWITCH\0".as_slice()),
            (124, b"DPD_SPLIT_CAL\0".as_slice()),
        ] {
            bytes[offset..offset + name.len()].copy_from_slice(name);
        }
        for (offset, calibration_type) in [(572, 1_u32), (624, 25), (988, 13)] {
            row(&mut bytes, offset, calibration_type);
        }
        for index in 0_u32..8 {
            row(&mut bytes, 1404 + index as usize * 52, index);
        }
        bytes
    }

    fn row(bytes: &mut [u8], offset: usize, calibration_type: u32) {
        let words = [
            37,
            10,
            0xffff_ffff,
            100,
            1000,
            20,
            2,
            3,
            5,
            7,
            11,
            13,
            calibration_type,
        ];
        for (index, value) in words.into_iter().enumerate() {
            bytes[offset + index * 4..offset + index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    #[test]
    fn exact_target_layout_and_active_rows() -> Result<(), Error> {
        let bytes = fixture();
        assert_eq!(TLV_BYTES, 1820);
        for (chip, digest, _, _) in CATALOGS {
            let profile = Profile::from_digest(chip, digest).map_err(|_| Error::WrongChip)?;
            let report = Report::decode(profile, context(chip), &bytes)?;
            assert_eq!(report.profile, profile);
            assert_eq!(report.context, context(chip));
            assert_eq!(report.raw(), bytes);
            let groups: Vec<_> = report.groups().collect();
            assert_eq!(
                groups.iter().map(|g| g.kind).collect::<Vec<_>>(),
                [
                    GroupKind::ColdBoot,
                    GroupKind::FullChannelSwitch,
                    GroupKind::ScanChannelSwitch,
                    GroupKind::DpdSplit,
                ]
            );
            assert_eq!(
                groups.iter().map(|g| g.rows().len()).collect::<Vec<_>>(),
                [0, 2, 1, 8]
            );
            assert_eq!(
                groups[1].rows().next().ok_or(Error::Count)?,
                Row {
                    calibration_type: 1,
                    count: 37,
                    min_us: 10,
                    max_us: u32::MAX,
                    last_us: 100,
                    total_us: 1000,
                    histogram_interval_us: 20,
                    histogram: [2, 3, 5],
                    fault_last: 7,
                    fault_total: 11,
                    fault_max: 13,
                }
            );
            assert_eq!(
                groups[1]
                    .rows()
                    .map(|r| r.calibration_type)
                    .collect::<Vec<_>>(),
                [1, 25]
            );
            assert_eq!(
                groups[2]
                    .rows()
                    .map(|r| r.calibration_type)
                    .collect::<Vec<_>>(),
                [13]
            );
            assert_eq!(
                groups[3]
                    .rows()
                    .map(|r| r.calibration_type)
                    .collect::<Vec<_>>(),
                [0, 1, 2, 3, 4, 5, 6, 7]
            );
        }
        Ok(())
    }

    #[test]
    fn exact_firmware_type_names_preserve_unlabelled_rows() -> Result<(), Error> {
        // File-backed dispatch table entries from each of the four original
        // images: descriptor-selected label, not descriptor ordinal.
        let labels = [
            Some("ADC"),
            Some("DAC"),
            None,
            Some("NOISE_FLOOR"),
            Some("RXDCO"),
            Some("COMB_TXLO_TXIQ_RXIQ"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("DPD_MEMORYLESS"),
            Some("DPD_MEMORY"),
            Some("IBF"),
            Some("PDET_AND_PAL"),
            Some("RXDCO_IQ"),
            Some("RXDCO_DTIM"),
            None,
            None,
            Some("BWFILTER"),
            None,
            Some("PADROOP"),
            None,
            Some("RXSPUR"),
        ];
        for (chip, digest, _, _) in CATALOGS {
            let profile = Profile::from_digest(chip, digest).map_err(|_| Error::WrongChip)?;
            // Each group holds no more than eight original rows.
            // Replace one emitted row at a time; even unknown printer
            // categories remain valid data and keep their original index.
            for (index, label) in labels.into_iter().enumerate() {
                let index = u32::try_from(index).map_err(|_| Error::CalibrationType)?;
                let mut bytes = fixture();
                row(&mut bytes, 988, index);
                let report = Report::decode(profile, context(chip), &bytes)?;
                let decoded = report
                    .groups()
                    .nth(2)
                    .ok_or(Error::Count)?
                    .rows()
                    .next()
                    .ok_or(Error::Count)?;
                assert_eq!(decoded.calibration_type, index);
                assert_eq!(decoded.operation().map(Operation::name), label);
                assert_eq!(report.raw(), bytes);
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_format_and_malformed_active_rows() -> Result<(), Error> {
        let (chip, digest, _, _) = CATALOGS[0];
        let profile = Profile::from_digest(chip, digest).map_err(|_| Error::WrongChip)?;
        let bytes = fixture();
        for len in 0..bytes.len() {
            assert_eq!(
                Report::decode(profile, context(chip), &bytes[..len]).err(),
                Some(Error::Length)
            );
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            Report::decode(profile, context(chip), &longer).err(),
            Some(Error::Length)
        );
        assert_eq!(
            Report::decode(profile, context(CATALOGS[1].0), &bytes).err(),
            Some(Error::WrongChip)
        );
        for (offset, value, error) in [
            (0, 0x0071_80a8_u32, Error::Tag),
            (0, 0x0071_90c1, Error::Length),
            (16, 9, Error::Count),
            (16, u32::MAX, Error::Count),
            (60, 0, Error::Name),
            (620, 26, Error::CalibrationType),
            (672, 1, Error::CalibrationType),
            (672, 0, Error::CalibrationType),
        ] {
            let mut corrupted = bytes.clone();
            corrupted[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert_eq!(
                Report::decode(profile, context(chip), &corrupted).err(),
                Some(error)
            );
        }
        Ok(())
    }
    #[test]
    fn original_repeated_reports_compare_without_inventing_calibrations() -> Result<(), String> {
        use super::{CounterScope, nz};
        use wireless_ath12k::calibration_cache::latency::comparison::{
            Difference, GroupComparison, Snapshot,
        };
        // Both independently captured repeat frames were byte-identical.
        let fixtures = [
            include_bytes!("support/calibration-wbe-ipq5332.bin"),
            include_bytes!("support/calibration-wbe-qcn6432.bin"),
        ];
        for (index, bytes) in fixtures.into_iter().enumerate() {
            let (chip, digest, _, _) = CATALOGS[index + 2];
            let profile =
                Profile::from_digest(chip, digest).map_err(|error| format!("{error:?}"))?;
            let old = context(chip);
            let mut new = old;
            new.stamp.ticks += 31_000_000;
            let scope = CounterScope {
                radio: old.radio,
                generation: nz(10),
            };
            let before =
                Report::decode(profile, old, &bytes[16..]).map_err(|error| format!("{error:?}"))?;
            let after =
                Report::decode(profile, new, &bytes[16..]).map_err(|error| format!("{error:?}"))?;
            let prior = Snapshot::new(before, scope).map_err(|error| format!("{error:?}"))?;
            let later = Snapshot::new(after, scope).map_err(|error| format!("{error:?}"))?;
            let comparison = later.since(prior).map_err(|error| format!("{error:?}"))?;
            assert_eq!(comparison.before().context, old);
            assert_eq!(comparison.after().context, new);
            assert_eq!(
                comparison
                    .groups()
                    .map(|g| g.rows().count())
                    .collect::<Vec<_>>(),
                [0, 8, 0, 1]
            );
            for row in comparison.groups().flat_map(GroupComparison::rows) {
                let d = row
                    .observed_differences()
                    .ok_or("both physical rows present")?;
                assert_eq!(d.invocations, Difference::Nondecreasing(0));
                assert_eq!(d.total_us, Difference::Nondecreasing(0));
                assert_eq!(d.histogram, Some([Difference::Nondecreasing(0); 3]));
                assert_eq!(d.fault_total, Difference::Nondecreasing(0));
            }
        }
        Ok(())
    }

    #[test]
    fn changed_prefix_preserves_visibility_and_counter_discontinuity() -> Result<(), String> {
        use super::{CounterScope, nz};
        use wireless_ath12k::calibration_cache::latency::comparison::{
            Difference, Presence, Snapshot,
        };
        let (chip, digest, _, _) = CATALOGS[2];
        let profile = Profile::from_digest(chip, digest).map_err(|error| format!("{error:?}"))?;
        let old = context(chip);
        let mut new = old;
        new.stamp.ticks += 10;
        new.configuration = Some(nz(19));
        let scope = CounterScope {
            radio: old.radio,
            generation: nz(41),
        };
        let mut a = fixture();
        let mut b = fixture();
        // Full group: a newly visible low index pushes a previously
        // visible high index outside the producer's emitted prefix.
        // Another previously absent low index becomes visible without
        // receiving a synthetic zero baseline.
        for (slot, (left, right)) in [2_u32, 4, 6, 8, 10, 12, 14, 16]
            .into_iter()
            .zip([1, 2, 4, 5, 6, 8, 10, 12])
            .enumerate()
        {
            row(&mut a, 1404 + slot * 52, left);
            row(&mut b, 1404 + slot * 52, right);
        }
        // Type 4 remains visible; its count advanced before completion,
        // its total decreased, and the histogram interval changed.
        let offset = 1404 + 2 * 52;
        for (word, value) in [(0, 38_u32), (4, 10), (5, 40), (10, 14)] {
            b[offset + word * 4..offset + word * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        let before = Report::decode(profile, old, &a).map_err(|error| format!("{error:?}"))?;
        let after = Report::decode(profile, new, &b).map_err(|error| format!("{error:?}"))?;
        let prior = Snapshot::new(before, scope).map_err(|error| format!("{error:?}"))?;
        let later = Snapshot::new(after, scope).map_err(|error| format!("{error:?}"))?;
        let comparison = later.since(prior).map_err(|error| format!("{error:?}"))?;
        let group = comparison
            .groups()
            .find(|g| g.kind() == GroupKind::DpdSplit)
            .ok_or("DPD group")?;
        let rows = group.rows().collect::<Vec<_>>();
        assert_eq!(
            rows.iter().map(|r| r.calibration_type).collect::<Vec<_>>(),
            [1, 2, 4, 5, 6, 8, 10, 12, 14, 16]
        );
        for id in [1, 5] {
            let r = rows
                .iter()
                .find(|r| r.calibration_type == id)
                .ok_or("newly visible")?;
            assert_eq!(r.before, Presence::NotEmitted);
            assert!(matches!(r.after, Presence::Emitted(_)));
            assert_eq!(r.observed_differences(), None);
        }
        for id in [14, 16] {
            let r = rows
                .iter()
                .find(|r| r.calibration_type == id)
                .ok_or("no longer visible")?;
            assert!(matches!(r.before, Presence::Emitted(_)));
            assert_eq!(r.after, Presence::BeyondCapacity);
            assert_eq!(r.observed_differences(), None);
        }
        let retained = rows
            .iter()
            .find(|r| r.calibration_type == 4)
            .ok_or("matched by type")?;
        let d = retained.observed_differences().ok_or("both rows")?;
        assert_eq!(d.invocations, Difference::Nondecreasing(1));
        assert_eq!(
            d.total_us,
            Difference::Decreased {
                before: 1000,
                after: 10
            }
        );
        assert_eq!(d.histogram, None);
        assert_eq!(d.fault_total, Difference::Nondecreasing(3));
        // Reversing the observations is rejected, not a wrap calculation.
        assert_eq!(prior.since(later).err(), Some(super::Error::Unordered));
        Ok(())
    }

    #[test]
    fn comparisons_refuse_counter_identity_or_clock_substitution() -> Result<(), String> {
        use super::{CounterScope, nz};
        use wireless_ath12k::calibration_cache::latency::comparison::Snapshot;
        let (chip, digest, _, _) = CATALOGS[2];
        let profile = Profile::from_digest(chip, digest).map_err(|error| format!("{error:?}"))?;
        let bytes = fixture();
        let old = context(chip);
        let scope = CounterScope {
            radio: old.radio,
            generation: nz(41),
        };
        let prior = Snapshot::new(
            Report::decode(profile, old, &bytes).map_err(|error| format!("{error:?}"))?,
            scope,
        )
        .map_err(|error| format!("{error:?}"))?;
        let mut new = old;
        new.stamp.ticks += 100;
        let report = Report::decode(profile, new, &bytes).map_err(|error| format!("{error:?}"))?;
        let reset_scope = CounterScope {
            generation: nz(42),
            ..scope
        };
        assert_eq!(
            Snapshot::new(report, reset_scope)
                .map_err(|error| format!("{error:?}"))?
                .since(prior)
                .err(),
            Some(super::Error::DifferentStream)
        );
        let mut reboot = new;
        reboot.radio.boot.generation = nz(87);
        let report =
            Report::decode(profile, reboot, &bytes).map_err(|error| format!("{error:?}"))?;
        assert_eq!(
            Snapshot::new(report, scope).err(),
            Some(super::Error::DifferentStream)
        );
        let reboot_scope = CounterScope {
            radio: reboot.radio,
            ..scope
        };
        assert_eq!(
            Snapshot::new(report, reboot_scope)
                .map_err(|error| format!("{error:?}"))?
                .since(prior)
                .err(),
            Some(super::Error::DifferentStream)
        );
        let other_profile =
            Profile::from_digest(chip, CATALOGS[0].1).map_err(|error| format!("{error:?}"))?;
        assert_eq!(
            Snapshot::new(
                Report::decode(other_profile, new, &bytes).map_err(|error| format!("{error:?}"))?,
                scope
            )
            .map_err(|error| format!("{error:?}"))?
            .since(prior)
            .err(),
            Some(super::Error::DifferentStream)
        );
        new.stamp.clock.domain = nz(88);
        assert_eq!(
            Snapshot::new(
                Report::decode(profile, new, &bytes).map_err(|error| format!("{error:?}"))?,
                scope
            )
            .map_err(|error| format!("{error:?}"))?
            .since(prior)
            .err(),
            Some(super::Error::Unordered)
        );
        assert_eq!(prior.since(prior).err(), Some(super::Error::Unordered));
        Ok(())
    }
}

mod retention {
    use super::{CATALOGS, context};
    use wireless_ath12k::{
        calibration_cache::{
            Diagnostic, Error, FcsFailure, Observation, Validity,
            retention::{
                Call, CallSite, Diagnostic as Retention, EdpdSave, EdpdSaveSite, EdpdState,
                Eligibility, EligibilityPath, InputSite, NominalPath, Parameters,
                RegisterOperation, RestorePath,
            },
        },
        diagnostic_catalog::{Identifier, Profile},
    };

    // Descriptor export order: all four independent catalogs; final two rows
    // are WBE-only source sites and have no stock identifiers.
    const IDS: [[Option<u32>; 4]; 26] = [
        [Some(3470), Some(3678), Some(3298), Some(3502)],
        [Some(3477), Some(3685), Some(3304), Some(3508)],
        [Some(3490), Some(3698), Some(3312), Some(3516)],
        [Some(3473), Some(3681), Some(3300), Some(3504)],
        [Some(3474), Some(3682), Some(3301), Some(3505)],
        [Some(3484), Some(3692), Some(3308), Some(3512)],
        [Some(3489), Some(3697), Some(3311), Some(3515)],
        [Some(3478), Some(3686), Some(3305), Some(3509)],
        [Some(3491), Some(3699), Some(3313), Some(3517)],
        [Some(3476), Some(3684), Some(3303), Some(3507)],
        [Some(8454), Some(8718), Some(8077), Some(8334)],
        [Some(8468), Some(8732), Some(8090), Some(8347)],
        [Some(8471), Some(8735), Some(8093), Some(8350)],
        [Some(3475), Some(3683), Some(3302), Some(3506)],
        [Some(8482), Some(8746), Some(8105), Some(8362)],
        [Some(4058), Some(4266), Some(3214), Some(3418)],
        [Some(4059), Some(4267), Some(3215), Some(3419)],
        [Some(3464), Some(3672), Some(3292), Some(3496)],
        [Some(3466), Some(3674), Some(3294), Some(3498)],
        [Some(3472), Some(3680), Some(3299), Some(3503)],
        [Some(8485), Some(8749), Some(8108), Some(8365)],
        [Some(8480), Some(8744), Some(8103), Some(8360)],
        [Some(8483), Some(8747), Some(8106), Some(8363)],
        [Some(8484), Some(8748), Some(8107), Some(8364)],
        [None, None, Some(3297), Some(3501)],
        [None, None, Some(8101), Some(8358)],
    ];

    #[derive(Clone, Copy)]
    struct Catalog {
        profile: Profile,
        index: usize,
        embedded: bool,
    }

    impl Catalog {
        fn id(self, site: usize) -> Result<Identifier, Error> {
            let number = IDS[site][self.index].ok_or(Error::UnknownIdentifier)?;
            Ok(if self.embedded {
                Identifier::EmbeddedOrdinal(number)
            } else {
                Identifier::DictionaryId(number)
            })
        }

        fn decode(self, site: usize, words: &[u32]) -> Result<Diagnostic, Error> {
            let ctx = context(self.profile.chip());
            let identifier = self.id(site)?;
            let observation = Observation::decode(self.profile, identifier, ctx, words)?;
            assert_eq!(observation.profile, self.profile);
            assert_eq!(observation.context, ctx);
            assert_eq!(observation.identifier, identifier);
            Ok(observation.diagnostic)
        }
    }

    fn catalogs(mut test: impl FnMut(Catalog) -> Result<(), Error>) -> Result<(), Error> {
        for (index, (chip, digest, embedded, _)) in CATALOGS.into_iter().enumerate() {
            let profile =
                Profile::from_digest(chip, digest).map_err(|_| Error::UnknownIdentifier)?;
            test(Catalog {
                profile,
                index,
                embedded,
            })?;
        }
        Ok(())
    }

    #[test]
    fn exact_namespace_and_descriptor_shapes() -> Result<(), Error> {
        catalogs(|catalog| {
            let counts = [
                2,
                2,
                2,
                6,
                7,
                if catalog.embedded { 7 } else { 8 },
                6,
                4,
                4,
                2,
                1,
                1,
                1,
                1,
                1,
                8,
                8,
                1,
                1,
                1,
                6,
                2,
                3,
                4,
                6,
                5,
            ];
            for (site, count) in counts.into_iter().enumerate() {
                let Some(number) = IDS[site][catalog.index] else {
                    assert_eq!(
                        catalog.decode(site, &[0; 8][..count]),
                        Err(Error::UnknownIdentifier)
                    );
                    continue;
                };
                for len in 0..=9 {
                    let result = catalog.decode(site, &[0; 9][..len]);
                    if len == count {
                        assert!(result.is_ok(), "site {site}: {result:?}");
                    } else {
                        assert_eq!(result, Err(Error::ArgumentCount));
                    }
                }
                let wrong = if catalog.embedded {
                    Identifier::DictionaryId(number)
                } else {
                    Identifier::EmbeddedOrdinal(number)
                };
                assert_eq!(
                    Observation::decode(
                        catalog.profile,
                        wrong,
                        context(catalog.profile.chip()),
                        &[0; 9][..count]
                    ),
                    Err(Error::UnknownIdentifier)
                );
            }
            Ok(())
        })
    }

    #[test]
    fn result_and_call_sites_distinguish_absence_and_raw_failure() -> Result<(), Error> {
        catalogs(|catalog| {
            for (site, operation) in [
                (0, RegisterOperation::Save),
                (1, RegisterOperation::Restore),
                (2, RegisterOperation::HomeRestore),
            ] {
                assert_eq!(
                    catalog.decode(site, &[u32::MAX, 75])?,
                    Diagnostic::Retention(Retention::RegisterResult {
                        operation,
                        result: -1,
                        duration_raw: 75,
                    })
                );
            }
            let words = [0x8000_0007, 9, 0, 3, u32::MAX, 42, u32::MAX, 600];
            let parameters = Parameters {
                chain_mask: 0x8000_0007,
                index: 9,
                save: Validity::Zero,
                restore: Validity::Other(3),
                group: -1,
                switch_profile: 42,
            };
            for (site, source, len, result, duration_raw) in [
                (3, CallSite::EdpdRestore, 6, None, None),
                (4, CallSite::RestoreReturn, 7, Some(-1), None),
                (
                    5,
                    CallSite::HomeSave,
                    if catalog.embedded { 7 } else { 8 },
                    Some(-1),
                    if catalog.embedded { None } else { Some(600) },
                ),
                (6, CallSite::HomeRestore, 6, None, None),
            ] {
                assert_eq!(
                    catalog.decode(site, &words[..len])?,
                    Diagnostic::Retention(Retention::Call(Call {
                        site: source,
                        parameters,
                        result,
                        duration_raw,
                    }))
                );
            }
            if catalog.embedded {
                assert_eq!(
                    catalog.decode(24, &words[..6])?,
                    Diagnostic::Retention(Retention::Call(Call {
                        site: CallSite::Save,
                        parameters,
                        result: None,
                        duration_raw: None,
                    }))
                );
            }
            Ok(())
        })
    }

    #[test]
    fn rejected_restore_and_nominal_paths_preserve_original_evidence() -> Result<(), Error> {
        catalogs(|catalog| {
            for (site, path) in [(7, RestorePath::Normal), (8, RestorePath::Home)] {
                assert_eq!(
                    catalog.decode(site, &[3, 42, u32::MAX, 7])?,
                    Diagnostic::Retention(Retention::InvalidRestore {
                        path,
                        phy: 3,
                        switch_profile: 42,
                        slot: -1,
                        saved: Validity::Other(7),
                    })
                );
            }
            assert_eq!(
                catalog.decode(9, &[3, 42])?,
                Diagnostic::Retention(Retention::RestoreFailure {
                    phy: 3,
                    switch_profile: 42,
                })
            );
            for (site, path) in [
                (10, NominalPath::Emlsr),
                (11, NominalPath::Channel),
                (12, NominalPath::RetentionChannel),
            ] {
                assert_eq!(
                    catalog.decode(site, &[u32::MAX])?,
                    Diagnostic::Retention(Retention::Nominal { path, result: -1 })
                );
            }
            for (site, state) in [(13, EdpdState::Restore), (14, EdpdState::Clear)] {
                assert_eq!(
                    catalog.decode(site, &[7])?,
                    Diagnostic::Retention(Retention::Edpd {
                        state,
                        value: Validity::Other(7)
                    })
                );
            }
            for (site, source) in [(15, EdpdSaveSite::Save), (16, EdpdSaveSite::End)] {
                assert_eq!(
                    catalog.decode(site, &[5, 6, 1, 0, 7, 8, 9, u32::MAX])?,
                    Diagnostic::Retention(Retention::EdpdSave(EdpdSave {
                        site: source,
                        chain_mask: 5,
                        index: 6,
                        save: Validity::One,
                        restore: Validity::Zero,
                        group: 7,
                        module: 8,
                        slot: 9,
                        saved: Validity::Other(-1),
                    }))
                );
            }
            for (site, source) in [
                (17, InputSite::DtimSave),
                (18, InputSite::S2wSave),
                (19, InputSite::S2wRestore),
            ] {
                assert_eq!(
                    catalog.decode(site, &[1])?,
                    Diagnostic::Retention(Retention::Input {
                        site: source,
                        value: Validity::One
                    })
                );
            }
            Ok(())
        })
    }

    #[test]
    fn eligibility_and_scan_rejections_do_not_imply_completion() -> Result<(), Error> {
        catalogs(|catalog| {
            let eligibility = Eligibility {
                path: EligibilityPath::Channel {
                    home_channel: Validity::Other(9),
                },
                phy: 3,
                enable_mask: 0x8000_0001,
                slot: 7,
                saved_index: 8,
                saved: Validity::Zero,
            };
            let words = [3, 0x8000_0001, 7, 8, 0, 9];
            assert_eq!(
                catalog.decode(20, &words)?,
                Diagnostic::Retention(Retention::Eligible(eligibility))
            );
            if catalog.embedded {
                assert_eq!(
                    catalog.decode(25, &words[..5])?,
                    Diagnostic::Retention(Retention::Eligible(Eligibility {
                        path: EligibilityPath::Dtim,
                        ..eligibility
                    }))
                );
            }
            assert_eq!(
                catalog.decode(21, &[1, u32::MAX])?,
                Diagnostic::Retention(Retention::HomeFlags {
                    home_channel: Validity::One,
                    home2: Validity::Other(-1),
                })
            );
            assert_eq!(
                catalog.decode(22, &[3, 1, 0])?,
                Diagnostic::FcsFailure(FcsFailure::AgileScan {
                    phy: 3,
                    scan: Validity::One,
                    reload_ini: Validity::Zero,
                })
            );
            assert_eq!(
                catalog.decode(23, &[3, 0, 7, u32::MAX])?,
                Diagnostic::FcsFailure(FcsFailure::Scan {
                    phy: 3,
                    scan: Validity::Zero,
                    tpc: Validity::Other(7),
                    reload_ini: Validity::Other(-1),
                })
            );
            Ok(())
        })
    }
}

mod exchange {
    use super::{CATALOGS, context, nz};
    use wireless_ath12k::{
        calibration_cache::{
            Context,
            exchange::{Error, Fragment, Progress, Request},
            latency::{self, GroupKind, Operation},
        },
        diagnostic_catalog::Profile,
    };

    const COOKIE: u64 = 0x1234_5678_fedc_ba98;

    fn binding() -> Result<(Profile, Context), Error> {
        let (chip, digest, _, _) = CATALOGS[2];
        let profile = Profile::from_digest(chip, digest).map_err(|_| Error::WrongChip)?;
        let mut ctx = context(chip);
        ctx.radio.firmware_pdev = 1;
        Ok((profile, ctx))
    }

    fn tlv() -> Vec<u8> {
        let mut bytes = vec![0; 1820];
        bytes[..4].copy_from_slice(&0x0071_80c1_u32.to_le_bytes());
        // One active scan group; other slots are deliberately unqualified.
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[92..109].copy_from_slice(b"SCAN_CHAN_SWITCH\0");
        bytes[988..992].copy_from_slice(&19_u32.to_le_bytes());
        bytes[1036..1040].copy_from_slice(&25_u32.to_le_bytes());
        bytes
    }

    fn frame(cookie: u64, selector: u8, status: u8, done: bool, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x1c, 0x22, 0x33, 0x44];
        bytes.extend_from_slice(&cookie.to_le_bytes());
        let length = u16::try_from(payload.len()).unwrap_or_default();
        let info = u32::from(length) << 16
            | 0x5000
            | (u32::from(done) << 11)
            | u32::from(status) << 8
            | u32::from(selector);
        bytes.extend_from_slice(&info.to_le_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn exact_wire_request_and_confirmation() -> Result<(), Error> {
        let (profile, mut ctx) = binding()?;
        for (pdev, mask) in [(1, 2), (2, 4), (7, 128)] {
            ctx.radio.firmware_pdev = pdev;
            let bytes = Request::new(profile, ctx, nz(COOKIE))?.encode();
            assert_eq!(
                bytes,
                [
                    0x10, mask, 52, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0x98, 0xba, 0xdc, 0xfe, 0x78, 0x56, 0x34, 0x12,
                ]
            );
        }
        for pdev in [0, 8, 255, u32::MAX] {
            ctx.radio.firmware_pdev = pdev;
            assert_eq!(
                Request::new(profile, ctx, nz(COOKIE)).err(),
                Some(Error::Pdev)
            );
        }
        ctx.chip = CATALOGS[3].0;
        assert_eq!(
            Request::new(profile, ctx, nz(COOKIE)).err(),
            Some(Error::WrongChip)
        );
        let bytes = frame(COOKIE, 52, 1, true, &[1, 2, 3]);
        let fragment = Fragment::parse(&bytes)?;
        assert_eq!(fragment.cookie, COOKIE);
        assert_eq!(fragment.selector, 52);
        assert_eq!(fragment.status, 1);
        assert!(fragment.done);
        assert_eq!(fragment.payload, &[1, 2, 3]);
        assert_eq!(fragment.info0, 0x4433_221c);
        assert_eq!(fragment.info1, 0x0003_5934);
        for n in 0..bytes.len() {
            assert_eq!(Fragment::parse(&bytes[..n]), Err(Error::Length));
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(Fragment::parse(&longer), Err(Error::Length));
        longer[0] = 0x1d;
        assert_eq!(Fragment::parse(&longer), Err(Error::Message));
        Ok(())
    }

    #[test]
    fn arbitrary_fragment_boundaries_preserve_the_exact_report() -> Result<(), Error> {
        let (profile, ctx) = binding()?;
        let report = tlv();
        // Include an unknown non-aligned-length TLV and a trailing zero-body
        // TLV; neither is allowed to hide a malformed or duplicate report.
        let mut payload = vec![0x17, 0x30, 0, 0, 1, 2, 3];
        payload.extend_from_slice(&report);
        payload.extend_from_slice(&[0x42, 0, 0, 0]);
        let mut final_ctx = ctx;
        final_ctx.stamp.ticks += 100;
        let mut storage = vec![0xa5; payload.len()];
        for offset in 0..=payload.len() {
            let mut collector = Request::new(profile, ctx, nz(COOKIE))?.collect(&mut storage);
            assert_eq!(collector.report().err(), Some(Error::Incomplete));
            assert_eq!(
                collector.accept(ctx, &frame(COOKIE, 52, 1, false, &payload[..offset]))?,
                Progress::Pending
            );
            assert_eq!(collector.payload(), Err(Error::Incomplete));
            assert_eq!(
                collector.accept(final_ctx, &frame(COOKIE, 52, 0, true, &payload[offset..]))?,
                Progress::Complete
            );
            assert_eq!(collector.payload()?, payload);
            let result = collector.report()?;
            assert_eq!(result.profile, profile);
            assert_eq!(result.context, final_ctx);
            assert_eq!(result.raw(), report);
            let group = result
                .groups()
                .find(|g| g.kind == GroupKind::ScanChannelSwitch)
                .ok_or(Error::MissingReport)?;
            let row = group.rows().next().ok_or(Error::MissingReport)?;
            assert_eq!((row.calibration_type, row.count), (25, 19));
        }
        Ok(())
    }

    #[test]
    fn unrelated_responses_do_not_modify_the_original_exchange() -> Result<(), Error> {
        let (profile, ctx) = binding()?;
        let mut other = ctx;
        other.radio.boot.generation = nz(99);
        let mut other_pdev = ctx;
        other_pdev.radio.firmware_pdev = 2;
        let bytes = tlv();
        let mut storage = vec![0; bytes.len()];
        let mut collector = Request::new(profile, ctx, nz(COOKIE))?.collect(&mut storage);
        for foreign in [other, other_pdev] {
            assert_eq!(
                collector.accept(foreign, &frame(COOKIE, 52, 2, true, &[]))?,
                Progress::Unrelated
            );
        }
        assert_eq!(
            collector.accept(ctx, &frame(COOKIE + 1, 99, 2, true, &[]))?,
            Progress::Unrelated
        );
        assert_eq!(collector.accept(ctx, &[0x1d])?, Progress::Unrelated);
        assert_eq!(
            collector.accept(ctx, &frame(COOKIE, 52, 0, true, &bytes))?,
            Progress::Complete
        );
        assert_eq!(
            collector.accept(ctx, &frame(COOKIE, 52, 0, true, &bytes)),
            Err(Error::Terminal)
        );
        assert_eq!(collector.report()?.raw(), bytes);
        Ok(())
    }

    #[test]
    fn matching_protocol_failures_are_terminal() -> Result<(), Error> {
        let (profile, ctx) = binding()?;
        let mut storage = vec![0; 1820];
        for (selector, status, done, expected) in [
            (76, 0, true, Error::Selector),
            (52, 1, true, Error::Partial),
            (52, 2, false, Error::FirmwareFailure),
            (52, 3, true, Error::Unsupported),
            (52, 4, true, Error::Status(4)),
            (52, 7, false, Error::Status(7)),
        ] {
            let mut collector = Request::new(profile, ctx, nz(COOKIE))?.collect(&mut storage);
            assert_eq!(
                collector.accept(ctx, &frame(COOKIE, selector, status, done, &[])),
                Err(expected)
            );
            assert_eq!(
                collector.accept(ctx, &frame(COOKIE, 52, 0, true, &tlv())),
                Err(Error::Terminal)
            );
            assert_eq!(collector.report().err(), Some(expected));
        }
        let mut invalid = frame(COOKIE, 52, 0, true, &[1]);
        invalid.pop();
        let mut collector = Request::new(profile, ctx, nz(COOKIE))?.collect(&mut storage);
        assert_eq!(collector.accept(ctx, &invalid), Err(Error::Length));
        assert_eq!(
            collector.accept(ctx, &frame(COOKIE, 52, 0, true, &tlv())),
            Err(Error::Terminal)
        );
        Ok(())
    }

    #[test]
    fn provenance_and_capacity_failures_never_publish() -> Result<(), Error> {
        let (profile, ctx) = binding()?;
        let mut changed = ctx;
        changed.configuration = Some(nz(987));
        let mut reversed = ctx;
        reversed.stamp.ticks -= 1;
        let mut clock = ctx;
        clock.stamp.clock.domain = nz(123);
        let bytes = tlv();
        let mut storage = vec![0; 1819];
        for (observed, expected) in [
            (changed, Error::Context),
            (reversed, Error::Clock),
            (clock, Error::Clock),
            (ctx, Error::Capacity),
        ] {
            let mut collector = Request::new(profile, ctx, nz(COOKIE))?.collect(&mut storage);
            assert_eq!(
                collector.accept(observed, &frame(COOKIE, 52, 0, true, &bytes)),
                Err(expected)
            );
            assert_eq!(collector.report().err(), Some(expected));
        }
        let mut collector = Request::new(profile, ctx, nz(COOKIE))?.collect(&mut storage);
        assert_eq!(
            collector.accept(ctx, &frame(COOKIE, 52, 0, false, &[0; 4]))?,
            Progress::Pending
        );
        collector.invalidate();
        assert_eq!(collector.report().err(), Some(Error::Invalidated));
        assert_eq!(
            collector.accept(ctx, &frame(COOKIE, 52, 0, true, &[])),
            Err(Error::Terminal)
        );
        Ok(())
    }

    #[test]
    fn complete_response_requires_one_valid_report_and_entire_tlv_stream() -> Result<(), Error> {
        let (profile, ctx) = binding()?;
        let bytes = tlv();
        let mut duplicate = bytes.clone();
        duplicate.extend_from_slice(&bytes);
        let mut bad = bytes.clone();
        bad[12..16].copy_from_slice(&9_u32.to_le_bytes());
        let mut trailing = bytes.clone();
        trailing.push(0);
        let mut storage = vec![0; duplicate.len()];
        for (payload, expected) in [
            (vec![], Error::MissingReport),
            (vec![0x17, 0x30, 0, 0, 1, 2], Error::TlvLength),
            (duplicate, Error::DuplicateReport),
            (bad, Error::Report(latency::Error::Count)),
            (trailing, Error::TlvLength),
        ] {
            let mut collector = Request::new(profile, ctx, nz(COOKIE))?.collect(&mut storage);
            assert_eq!(
                collector.accept(ctx, &frame(COOKIE, 52, 0, true, &payload))?,
                Progress::Complete
            );
            assert_eq!(collector.report().err(), Some(expected));
        }
        Ok(())
    }
    #[test]
    fn boot_owner_gates_early_response_on_real_publication_and_reuses_allocation()
    -> Result<(), wireless_ath12k::calibration_cache::exchange::owner::Error> {
        use wireless_ath12k::calibration_cache::exchange::owner::{Error as OwnerError, Owner};
        let (profile, ctx) = binding()?;
        let mut owner = Owner::new(ctx.radio.boot, profile, vec![0xa5; 1820].into_boxed_slice());
        let first = owner.prepare(ctx)?;
        assert_eq!(owner.pending_radio(), Some(ctx.radio));
        assert_eq!(first.ticket.cookie().get(), 1);
        assert_eq!(first.bytes[24..], 1_u64.to_le_bytes());
        assert_eq!(owner.prepare(ctx).err(), Some(OwnerError::Busy));
        assert_eq!(owner.retire(first.ticket), Err(OwnerError::Unpublished));
        let bytes = tlv();
        // Device response can beat the host-side doorbell receipt.
        assert_eq!(
            owner.observe(ctx, &frame(1, 52, 0, true, &bytes))?,
            Progress::Complete
        );
        assert_eq!(
            owner.report(first.ticket).err(),
            Some(OwnerError::Unpublished)
        );
        owner.published(first.ticket)?;
        assert_eq!(owner.report(first.ticket)?.raw(), bytes);
        assert_eq!(owner.published(first.ticket), Err(OwnerError::Published));
        assert_eq!(
            owner.cancel_unpublished(first.ticket),
            Err(OwnerError::Published)
        );
        owner.retire(first.ticket)?;
        assert_eq!(owner.pending_radio(), None);
        // Same boot, different acknowledged radio and a distinct cookie.
        let mut second_ctx = ctx;
        second_ctx.radio.firmware_pdev = 7;
        let second = owner.prepare(second_ctx)?;
        assert_eq!(second.ticket.cookie().get(), 2);
        assert_eq!(second.ticket.radio(), second_ctx.radio);
        assert_eq!(second.bytes[1], 128);
        assert_eq!(owner.published(first.ticket), Err(OwnerError::WrongTicket));
        assert_eq!(owner.abandon(first.ticket), Err(OwnerError::WrongTicket));
        assert_eq!(
            owner.observe(second_ctx, &frame(1, 52, 0, true, &bytes))?,
            Progress::Unrelated
        );
        owner.published(second.ticket)?;
        assert_eq!(
            owner.report(second.ticket).err(),
            Some(OwnerError::Exchange(Error::Incomplete))
        );
        assert_eq!(owner.retire(second.ticket), Err(OwnerError::Pending));
        assert_eq!(
            owner.observe(second_ctx, &frame(2, 52, 0, true, &bytes))?,
            Progress::Complete
        );
        assert_eq!(owner.report(second.ticket)?.context, second_ctx);
        owner.retire(second.ticket)?;
        Ok(())
    }

    #[test]
    fn boot_owner_never_reuses_cancelled_or_abandoned_cookies()
    -> Result<(), wireless_ath12k::calibration_cache::exchange::owner::Error> {
        use wireless_ath12k::calibration_cache::exchange::owner::{Error as OwnerError, Owner};
        let (profile, ctx) = binding()?;
        let mut next_boot = ctx;
        next_boot.radio.boot.generation = nz(912);
        let mut owner = Owner::new(ctx.radio.boot, profile, vec![0; 1820]);
        assert_eq!(owner.prepare(next_boot).err(), Some(OwnerError::WrongBoot));
        let cancelled = owner.prepare(ctx)?;
        // Unrelated original HTT traffic is not evidence of publication.
        assert_eq!(
            owner.observe(ctx, &frame(999, 52, 0, true, &[]))?,
            Progress::Unrelated
        );
        owner.cancel_unpublished(cancelled.ticket)?;
        let timed_out = owner.prepare(ctx)?;
        owner.published(timed_out.ticket)?;
        assert_eq!(
            owner.observe(
                ctx,
                &frame(timed_out.ticket.cookie().get(), 52, 0, false, &[0; 4])
            )?,
            Progress::Pending
        );
        owner.abandon(timed_out.ticket)?;
        let next = owner.prepare(ctx)?;
        assert_eq!(next.ticket.cookie().get(), 3);
        assert_eq!(
            owner.observe(ctx, &frame(1, 52, 0, true, &tlv()))?,
            Progress::Unrelated
        );
        assert_eq!(
            owner.observe(ctx, &frame(2, 52, 0, true, &tlv()))?,
            Progress::Unrelated
        );
        assert_eq!(
            owner.observe(next_boot, &frame(3, 52, 0, true, &tlv()))?,
            Progress::Unrelated
        );
        owner.published(next.ticket)?;
        assert_eq!(
            owner.observe(ctx, &frame(3, 52, 0, true, &tlv()))?,
            Progress::Complete
        );
        assert_eq!(owner.report(next.ticket)?.raw(), tlv());
        owner.retire(next.ticket)?;
        Ok(())
    }

    #[test]
    fn cancellation_conflict_and_terminal_firmware_failure_cannot_publish_report()
    -> Result<(), wireless_ath12k::calibration_cache::exchange::owner::Error> {
        use wireless_ath12k::calibration_cache::exchange::owner::{Error as OwnerError, Owner};
        let (profile, ctx) = binding()?;
        let mut owner = Owner::new(ctx.radio.boot, profile, vec![0; 1820]);
        let request = owner.prepare(ctx)?;
        assert_eq!(
            owner.observe(ctx, &frame(1, 52, 0, true, &tlv()))?,
            Progress::Complete
        );
        assert_eq!(
            owner.cancel_unpublished(request.ticket),
            Err(OwnerError::PublicationConflict)
        );
        assert_eq!(owner.prepare(ctx).err(), Some(OwnerError::Busy));
        owner.published(request.ticket)?;
        assert_eq!(
            owner.report(request.ticket).err(),
            Some(OwnerError::Exchange(Error::Invalidated))
        );
        owner.retire(request.ticket)?;
        let unsupported = owner.prepare(ctx)?;
        owner.published(unsupported.ticket)?;
        assert_eq!(
            owner.observe(ctx, &frame(2, 52, 3, true, &[])),
            Err(OwnerError::Exchange(Error::Unsupported))
        );
        assert_eq!(
            owner.report(unsupported.ticket).err(),
            Some(OwnerError::Exchange(Error::Unsupported))
        );
        owner.retire(unsupported.ticket)?;
        assert_eq!(owner.pending_radio(), None);
        Ok(())
    }
    fn assert_physical_operations(groups: &[latency::Group<'_>]) {
        assert_eq!(
            groups[1]
                .rows()
                .map(latency::Row::operation)
                .collect::<Vec<_>>(),
            [
                Some(Operation::Adc),
                Some(Operation::Dac),
                Some(Operation::Rxdco),
                Some(Operation::CombinedIq),
                Some(Operation::PdetAndPal),
                Some(Operation::BwFilter),
                Some(Operation::PaDroop),
                Some(Operation::RxSpur),
            ]
        );
        assert_eq!(
            groups[3].rows().next().and_then(latency::Row::operation),
            Some(Operation::DpdMemory)
        );
    }

    #[test]
    fn original_wbe_calibration_frames_replay_on_their_exact_physical_radios() -> Result<(), Error>
    {
        // Two original 0x1c frames from the qualified stock observer, each
        // repeated byte-for-byte in an independent request 31 seconds later.
        // The reference driver reuses the same cookie on the two devices;
        // it must not be interpreted as a globally unique radio identity.
        let fixtures = [
            (
                include_bytes!("support/calibration-wbe-ipq5332.bin"),
                [1, 3, 1639, 33450, 372, 11, 17, 4],
                26,
            ),
            (
                include_bytes!("support/calibration-wbe-qcn6432.bin"),
                [2_571, 120_451, 4_180, 350_224, 672, 861, 23, 17_793],
                30,
            ),
        ];
        for (i, (frame, expected, dpd)) in fixtures.into_iter().enumerate() {
            let (chip, digest, _, _) = CATALOGS[i + 2];
            let profile = Profile::from_digest(chip, digest).map_err(|_| Error::WrongChip)?;
            let mut ctx = context(chip);
            // Capture envelope independently identifies the original member;
            // this test supplies distinct replay boot identities, not the
            // reference driver's recycled cookie or host MAC index.
            ctx.radio.boot.device = nz(100 + i as u64);
            ctx.radio.firmware_pdev = 1;
            let mut other = ctx;
            other.radio.boot.device = nz(101 - i as u64);
            let mut observed = ctx;
            observed.stamp.ticks += 10;
            let fragment = Fragment::parse(frame)?;
            assert_eq!(fragment.cookie, 0xf0f0_f0f0_0000_0001);
            assert_eq!(fragment.selector, 52);
            assert_eq!(fragment.status, 0);
            assert!(fragment.done);
            assert_eq!(fragment.payload.len(), 1820);
            let mut storage = vec![0; 1820];
            let mut collector =
                Request::new(profile, ctx, nz(fragment.cookie))?.collect(&mut storage);
            assert_eq!(
                collector.accept(other, fixtures[1 - i].0)?,
                Progress::Unrelated
            );
            assert_eq!(collector.accept(observed, frame)?, Progress::Complete);
            let report = collector.report()?;
            assert_eq!(report.context, observed);
            assert_eq!(report.raw(), &frame[16..]);
            let groups = report.groups().collect::<Vec<_>>();
            assert_eq!(
                groups.iter().map(|g| g.rows().len()).collect::<Vec<_>>(),
                [0, 8, 0, 1]
            );
            assert_eq!(groups[1].kind, GroupKind::FullChannelSwitch);
            assert_eq!(groups[3].kind, GroupKind::DpdSplit);
            assert_physical_operations(&groups);
            for (row, (kind, raw)) in groups[1]
                .rows()
                .zip([0, 1, 4, 5, 16, 21, 23, 25].into_iter().zip(expected))
                .chain(groups[3].rows().zip([(14, dpd)]))
            {
                assert_eq!(row.calibration_type, kind);
                assert_eq!(row.count, 1);
                assert_eq!(
                    (row.min_us, row.max_us, row.last_us, row.total_us),
                    (raw, raw, raw, raw)
                );
                assert_eq!(row.histogram_interval_us, 2000);
                assert_eq!(
                    row.histogram,
                    if raw < 2000 {
                        [1, 0, 0]
                    } else if raw < 4000 {
                        [0, 1, 0]
                    } else {
                        [0, 0, 1]
                    }
                );
                assert_eq!((row.fault_last, row.fault_total, row.fault_max), (0, 0, 0));
            }
        }
        Ok(())
    }
}
