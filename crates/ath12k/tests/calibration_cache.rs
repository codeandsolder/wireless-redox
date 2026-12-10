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
