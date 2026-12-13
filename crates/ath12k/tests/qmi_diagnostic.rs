// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::ce_hw::Chip;
use wireless_ath12k::qmi::{
    Datagram, Error, FirmwareResult, Header, Kind, MessageId,
    diagnostic::{
        Command, FirmwareWord, HWMLO_RECOVERY_PREDICATES, MloEnable, MxiInterface, MxiSample,
        PMAC_RECOVERY_PREDICATES, PeerMlo, PreResetGate, PreResetPair, PreResetPairError,
        PreResetPhase, PredicateSample, ReadResult, RegisterWord, Reply, STAGE_TEN_PREDICATES,
        TqmCache, TqmPrefetch,
    },
};

const fn response(payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Response,
            transaction: 1,
            message: MessageId::ATHDIAG_READ,
        },
        payload,
    }
}

#[test]
fn standard_word_request_has_exact_wire_and_does_not_alias() -> Result<(), Error> {
    let reg = RegisterWord::new(0x0094_27f8).ok_or(Error::LengthMismatch)?;
    let mut output = [0; 28];
    assert_eq!(reg.encode(0x1234, &mut output)?, 28);
    assert_eq!(
        output,
        [
            0, 0x34, 0x12, 0x30, 0, 21, 0, 1, 4, 0, 0xf8, 0x27, 0x94, 0, 2, 4, 0, 0, 0, 0, 0, 3, 4,
            0, 4, 0, 0, 0,
        ]
    );
    let mut short = [0xa5; 27];
    assert_eq!(reg.encode(1, &mut short), Err(Error::BufferTooShort));
    assert_eq!(short, [0xa5; 27]);
    assert!(RegisterWord::new(0x0094_27f9).is_none());
    assert!(RegisterWord::new(0x0194_27f8).is_none());
    assert!(RegisterWord::new(0x00ff_fffc).is_some());
    Ok(())
}

#[test]
fn word_response_distinguishes_refusal_and_unavailable_registers() -> Result<(), Error> {
    let mut payload = [
        2, 4, 0, 0, 0, 0, 0, 0x10, 6, 0, 4, 0, 0xc0, 0xe0, 0x0d, 0x4e,
    ];
    assert_eq!(
        ReadResult::response(response(&payload))?,
        ReadResult::Word(0x4e0d_e0c0)
    );
    for sentinel in [u32::MAX, 0xdead_c0de] {
        payload[12..].copy_from_slice(&sentinel.to_le_bytes());
        assert_eq!(
            ReadResult::response(response(&payload))?,
            ReadResult::Unavailable(sentinel)
        );
    }
    assert_eq!(
        ReadResult::response(response(&[2, 4, 0, 1, 0, 0x11, 0]))?,
        ReadResult::Rejected(FirmwareResult {
            result: 1,
            error: 0x11
        })
    );
    assert_eq!(
        ReadResult::response(response(&[2, 4, 0, 0, 0, 0, 0])),
        Err(Error::MissingField(0x10))
    );
    Ok(())
}

#[test]
fn malformed_or_wrong_message_never_yields_a_word() {
    let valid = [2, 4, 0, 0, 0, 0, 0, 0x10, 6, 0, 4, 0, 1, 0, 0, 0];
    for len in 0..valid.len() {
        assert!(ReadResult::response(response(&valid[..len])).is_err());
    }
    let mut bad = valid;
    bad[10] = 3;
    assert_eq!(
        ReadResult::response(response(&bad)),
        Err(Error::LengthMismatch)
    );
    let mut duplicate = valid.to_vec();
    duplicate.extend_from_slice(&valid[7..]);
    assert_eq!(
        ReadResult::response(response(&duplicate)),
        Err(Error::DuplicateField(0x10))
    );
    let mut wrong = response(&valid);
    wrong.header.message = MessageId::DEVICE_INFO;
    assert_eq!(ReadResult::response(wrong), Err(Error::WrongMessage));
    let mut unknown = valid.to_vec();
    unknown.extend([3, 0, 0]);
    assert_eq!(
        ReadResult::response(response(&unknown)),
        Err(Error::UnknownMandatory(3))
    );
}

#[test]
fn firmware_tqm_control_uses_counted_four_byte_write() -> Result<(), Error> {
    for (command, value) in [(TqmPrefetch::Block, 9), (TqmPrefetch::Restore, 1)] {
        let mut out = [0; 30];
        assert_eq!(Command::Tqm(command).encode(0xabcd, &mut out)?, 30);
        assert_eq!(
            out,
            [
                0, 0xcd, 0xab, 0x31, 0, 23, 0, 1, 4, 0, 0, 0xc0, 0xa3, 0, 2, 4, 0, 0, 0, 0, 0, 3,
                6, 0, 4, 0, value, 0, 0, 0,
            ]
        );
        let mut short = [0xa5; 29];
        assert_eq!(command.encode(1, &mut short), Err(Error::BufferTooShort));
        assert_eq!(short, [0xa5; 29]);
    }
    let mut reply = response(&[2, 4, 0, 0, 0, 0, 0]);
    reply.header.message = MessageId::ATHDIAG_WRITE;
    assert_eq!(
        Reply::response(reply)?,
        Reply::Write(FirmwareResult {
            result: 0,
            error: 0
        })
    );
    let mut reply = response(&[2, 4, 0, 1, 0, 23, 0]);
    reply.header.message = MessageId::ATHDIAG_WRITE;
    assert_eq!(
        Reply::response(reply)?,
        Reply::Write(FirmwareResult {
            result: 1,
            error: 23
        })
    );
    Ok(())
}

#[test]
fn firmware_cache_control_encodes_exact_observed_command() -> Result<(), Error> {
    for (command, value) in [(TqmCache::FlushEntire, 3), (TqmCache::Restore, 0)] {
        let mut out = [0; 30];
        assert_eq!(Command::TqmCache(command).encode(0xabcd, &mut out)?, 30);
        assert_eq!(
            out,
            [
                0, 0xcd, 0xab, 0x31, 0, 23, 0, 1, 4, 0, 0x38, 0xe0, 0xa3, 0, 2, 4, 0, 0, 0, 0, 0,
                3, 6, 0, 4, 0, value, 0, 0, 0,
            ]
        );
    }
    Ok(())
}

#[test]
fn firmware_mlo_write_changes_only_qualified_local_enable_bit() -> Result<(), Error> {
    let layouts = [
        (
            PeerMlo::RxDmaReo.rings(Chip::Ipq5332),
            [0x0094_2808_u32, 0x0094_2898, 0x00a3_8120, 0x00a3_81b0],
        ),
        (
            PeerMlo::Tqm.rings(Chip::Ipq5332),
            [0x00a3_c634, 0x00a3_c6c4, 0x00a3_c514, 0x00a3_c5a4],
        ),
        (
            PeerMlo::Tqm.rings(Chip::Qcn6432),
            [0x00a3_c638, 0x00a3_c6c8, 0x00a3_c518, 0x00a3_c5a8],
        ),
    ];
    for (ring, address) in layouts
        .into_iter()
        .flat_map(|(rings, addresses)| rings.into_iter().zip(addresses))
    {
        let disable = MloEnable::new(ring, 0x43, false).ok_or(Error::LengthMismatch)?;
        assert_eq!(disable.word(), 3);
        assert!(disable.matches_before(0x43));
        assert!(disable.matches_before(0xc3));
        assert!(!disable.matches_before(3));
        assert!(!disable.matches_before(0x143));
        assert!(!disable.matches_before(0xdead_c0de));
        assert!(disable.matches(3));
        assert!(disable.matches(0x83));
        assert!(!disable.matches(0x43));
        assert!(!disable.matches(0x103));
        let restore = MloEnable::new(ring, 3, true).ok_or(Error::LengthMismatch)?;
        assert_eq!(restore.word(), 0x43);
        assert!(restore.matches(0x43));
        assert!(restore.matches_before(3));
        assert!(!restore.matches_before(0x43));
        let already_disabled = MloEnable::new(ring, 3, false).ok_or(Error::LengthMismatch)?;
        assert!(already_disabled.matches_before(3));
        assert!(!already_disabled.matches_before(0x43));
        let mut bytes = [0; 30];
        assert_eq!(Command::Mlo(disable).encode(0xabcd, &mut bytes)?, 30);
        let [a, b, c, d] = address.to_le_bytes();
        assert_eq!(
            bytes,
            [
                0, 0xcd, 0xab, 0x31, 0, 23, 0, 1, 4, 0, a, b, c, d, 2, 4, 0, 0, 0, 0, 0, 3, 6, 0,
                4, 0, 3, 0, 0, 0
            ]
        );
        for invalid in [0x80, 0, 0x143, 0x1043, u32::MAX, 0xdead_c0de] {
            assert!(MloEnable::new(ring, invalid, false).is_none());
        }
    }
    Ok(())
}

#[test]
fn firmware_stage_zero_clears_only_enable_on_original_dmac_register() -> Result<(), Error> {
    let gate = PreResetGate::Dmac
        .prepare(0x7ab5)
        .ok_or(Error::LengthMismatch)?;
    let mut out = [0; 30];
    assert_eq!(Command::PreReset(gate).message(), MessageId::ATHDIAG_WRITE);
    assert_eq!(Command::PreReset(gate).encode(0xabcd, &mut out)?, 30);
    assert_eq!(
        out,
        [
            0, 0xcd, 0xab, 0x31, 0, 23, 0, 1, 4, 0, 0x78, 0x40, 0x94, 0, 2, 4, 0, 0, 0, 0, 0, 3, 6,
            0, 4, 0, 0xb4, 0x7a, 0, 0,
        ]
    );
    assert_eq!(gate.word(), 0x7ab4);
    for unavailable_or_disabled in [0, 0x7ab4, u32::MAX, 0xdead_c0de] {
        assert!(
            PreResetGate::Dmac
                .prepare(unavailable_or_disabled)
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn paired_stage_zero_skips_closed_member_and_preserves_every_other_bit() {
    use core::cell::Cell;
    let words = Cell::new([0x1234, 0x8abc_def1]);
    let writes = Cell::new(0);
    let result = PreResetPair::hold(
        PreResetGate::Dmac,
        |_| Ok::<_, ()>(words.get()),
        |member, gate| {
            assert_eq!(member, 1);
            let mut observed = words.get();
            observed[member] = gate.word();
            words.set(observed);
            writes.set(writes.get() + 1);
            Ok(())
        },
    );
    assert_eq!(
        result,
        Ok(PreResetPair {
            gate: PreResetGate::Dmac,
            original: [0x1234, 0x8abc_def1],
            held: [0x1234, 0x8abc_def0],
        })
    );
    assert_eq!(writes.get(), 1);
}

#[test]
fn paired_stage_zero_stops_after_refusal_or_unexpected_peer_change() {
    use core::cell::Cell;
    for fault in 0..3 {
        let words = Cell::new([0x11, if fault == 0 { u32::MAX } else { 0x21 }]);
        let writes = Cell::new(0);
        let result = PreResetPair::hold(
            PreResetGate::Dmac,
            |_| Ok::<_, ()>(words.get()),
            |member, gate| {
                assert_eq!(member, 0);
                writes.set(writes.get() + 1);
                if fault == 1 {
                    return Err(());
                }
                words.set([gate.word(), 0x23]);
                Ok(())
            },
        );
        let expected = match fault {
            0 => PreResetPairError::Unavailable([0x11, u32::MAX]),
            1 => PreResetPairError::Access {
                phase: PreResetPhase::Write(0),
                error: (),
            },
            _ => PreResetPairError::Changed {
                phase: PreResetPhase::AfterWrite(0),
                expected: [0x10, 0x21],
                observed: [0x10, 0x23],
            },
        };
        assert_eq!(result, Err(expected));
        assert_eq!(writes.get(), usize::from(fault != 0));
    }
}

#[test]
fn pmac_recovery_reports_low_14_bits_and_preserves_unavailable_results() -> Result<(), Error> {
    let mut replies = [
        ReadResult::Word(0xffff_c000),
        ReadResult::Word(0x0000_2000),
        ReadResult::Unavailable(u32::MAX),
        ReadResult::Rejected(FirmwareResult {
            result: 1,
            error: 23,
        }),
    ]
    .into_iter();
    let mut offsets = Vec::new();
    let sample = PredicateSample::read(&PMAC_RECOVERY_PREDICATES, |register| {
        offsets.push(register.offset());
        replies.next().ok_or(Error::LengthMismatch)
    })?;
    assert_eq!(offsets, [0xa8_6960, 0xa8_6964, 0xa8_6968, 0xa8_696c]);
    assert_eq!(sample.matches, [Some(true), Some(false), None, None]);
    assert_eq!(sample.words[0], ReadResult::Word(0xffff_c000));
    assert_eq!(sample.words[2], ReadResult::Unavailable(u32::MAX));
    let all_clear = PredicateSample::read(&PMAC_RECOVERY_PREDICATES, |_| {
        Ok::<_, Error>(ReadResult::Word(0xffff_c000))
    })?;
    assert_eq!(all_clear.matches, [Some(true); 4]);
    Ok(())
}

#[test]
fn pmac_recovery_stops_at_transport_failure_without_a_partial_sample() {
    let mut offsets = Vec::new();
    let sample = PredicateSample::read(&PMAC_RECOVERY_PREDICATES, |register| {
        offsets.push(register.offset());
        if register.offset() == 0xa8_6964 {
            Err(Error::WrongMessage)
        } else {
            Ok(ReadResult::Word(0))
        }
    });
    assert_eq!(sample, Err(Error::WrongMessage));
    assert_eq!(offsets, [0xa8_6960, 0xa8_6964]);
}

#[test]
fn pmac_hardware_bit_preserves_unrelated_bits_and_uses_original_register() -> Result<(), Error> {
    let gate = PreResetGate::PmacBit12
        .prepare(0x0c00)
        .ok_or(Error::LengthMismatch)?;
    let mut out = [0; 30];
    assert_eq!(Command::PreReset(gate).encode(0xabcd, &mut out)?, 30);
    assert_eq!(
        out,
        [
            0, 0xcd, 0xab, 0x31, 0, 23, 0, 1, 4, 0, 0xb8, 0x12, 0xaa, 0, 2, 4, 0, 0, 0, 0, 0, 3, 6,
            0, 4, 0, 0, 0x1c, 0, 0,
        ]
    );
    for original in [0x1c00, u32::MAX, 0xdead_c0de] {
        assert!(PreResetGate::PmacBit12.prepare(original).is_none());
    }
    Ok(())
}

#[test]
fn paired_pmac_gate_skips_held_member_and_rejects_lost_readback() {
    use core::cell::Cell;
    for lost in [false, true] {
        let words = Cell::new([0x0c00, 0xa000_1000]);
        let writes = Cell::new(0);
        let result = PreResetPair::hold(
            PreResetGate::PmacBit12,
            |reg| {
                assert_eq!(reg.offset(), 0x00aa_12b8);
                Ok::<_, ()>(words.get())
            },
            |member, command| {
                assert_eq!(member, 0);
                assert_eq!(command.word(), 0x1c00);
                writes.set(writes.get() + 1);
                if !lost {
                    words.set([command.word(), 0xa000_1000]);
                }
                Ok(())
            },
        );
        assert_eq!(writes.get(), 1);
        assert_eq!(
            result,
            if lost {
                Err(PreResetPairError::Changed {
                    phase: PreResetPhase::AfterWrite(0),
                    expected: [0x1c00, 0xa000_1000],
                    observed: [0x0c00, 0xa000_1000],
                })
            } else {
                Ok(PreResetPair {
                    gate: PreResetGate::PmacBit12,
                    original: [0x0c00, 0xa000_1000],
                    held: [0x1c00, 0xa000_1000],
                })
            }
        );
    }
}

#[test]
fn stage_ten_predicates_use_masked_dmac_and_pmac_but_exact_aggregate() -> Result<(), Error> {
    let mut replies = [
        ReadResult::Word(0x0180_0001),
        ReadResult::Word(0x0080_0000),
        ReadResult::Word(0x17f),
        ReadResult::Unavailable(u32::MAX),
    ]
    .into_iter();
    let mut offsets = Vec::new();
    let sample = PredicateSample::read(&STAGE_TEN_PREDICATES, |reg| {
        offsets.push(reg.offset());
        replies.next().ok_or(Error::LengthMismatch)
    })?;
    assert_eq!(offsets, [0x90_6020, 0x90_9020, 0x90_30a4, 0xa8_9288]);
    assert_eq!(sample.matches, [Some(true), Some(false), Some(false), None]);
    let sample = PredicateSample::read(&STAGE_TEN_PREDICATES, |reg| {
        Ok::<_, Error>(ReadResult::Word(if reg.offset() == 0x90_30a4 {
            0x7f
        } else {
            0x0180_0000
        }))
    })?;
    assert_eq!(sample.matches, [Some(true); 4]);
    Ok(())
}

#[test]
fn hwmlo_recovery_checks_three_independent_status_fields() -> Result<(), Error> {
    let mut replies = [
        ReadResult::Word(0x10),
        ReadResult::Word(0x8),
        ReadResult::Word(0xf),
    ]
    .into_iter();
    let mut offsets = Vec::new();
    let sample = PredicateSample::read(&HWMLO_RECOVERY_PREDICATES, |reg| {
        offsets.push(reg.offset());
        replies.next().ok_or(Error::LengthMismatch)
    })?;
    assert_eq!(offsets, [0xaa_4170, 0xaa_43a0, 0xb3_d01c]);
    assert_eq!(sample.matches, [Some(true); 3]);
    Ok(())
}

#[test]
fn wsib_pause_preserves_other_bits_without_authorizing_reset() -> Result<(), Error> {
    let command = PreResetGate::WsibPause
        .prepare(0x21)
        .ok_or(Error::LengthMismatch)?;
    let mut out = [0; 30];
    assert_eq!(Command::PreReset(command).encode(0xabcd, &mut out)?, 30);
    assert_eq!(
        out,
        [
            0, 0xcd, 0xab, 0x31, 0, 23, 0, 1, 4, 0, 0x00, 0xc0, 0xb3, 0, 2, 4, 0, 0, 0, 0, 0, 3, 6,
            0, 4, 0, 0xa1, 0, 0, 0,
        ]
    );
    for original in [0xa1, u32::MAX, 0xdead_c0de] {
        assert!(PreResetGate::WsibPause.prepare(original).is_none());
    }
    Ok(())
}

#[test]
fn paired_gate_access_errors_distinguish_before_and_after_first_write() {
    use core::cell::Cell;
    for (failing_read, phase, expected_writes) in [
        (0, PreResetPhase::Baseline, 0),
        (1, PreResetPhase::BeforeWrite(0), 0),
        (2, PreResetPhase::AfterWrite(0), 1),
        (3, PreResetPhase::BeforeWrite(1), 1),
        (4, PreResetPhase::AfterWrite(1), 2),
    ] {
        let reads = Cell::new(0);
        let writes = Cell::new(0);
        let words = Cell::new([0, 0]);
        let result = PreResetPair::hold(
            PreResetGate::WsibPause,
            |_| {
                let i = reads.get();
                reads.set(i + 1);
                if i == failing_read {
                    Err("lost owner")
                } else {
                    Ok(words.get())
                }
            },
            |member, command| {
                let mut current = words.get();
                current[member] = command.word();
                words.set(current);
                writes.set(writes.get() + 1);
                Ok(())
            },
        );
        assert_eq!(
            result,
            Err(PreResetPairError::Access {
                phase,
                error: "lost owner"
            })
        );
        assert_eq!(writes.get(), expected_writes);
    }
}

#[test]
fn mxi_samples_four_distinct_fifo_reads_and_all_original_addresses() -> Result<(), Error> {
    for (interface, base) in [
        (MxiInterface::Umac, 0x00a3_0000),
        (MxiInterface::Dmac, 0x0090_0000),
        (MxiInterface::Pmac0, 0x00a8_3000),
    ] {
        let mut offsets = Vec::new();
        // None of these FIFO words is independently balanced; the
        // four ordered fields are equal in their respective pairs.
        let mut replies = [0x211, 0x8500_0000, 0x00c5_0000, 0x0000_c700, 0x87, 0].into_iter();
        let sample = MxiSample::read(interface, |register| {
            offsets.push(register.offset());
            replies
                .next()
                .map(ReadResult::Word)
                .ok_or(Error::LengthMismatch)
        })?;
        assert_eq!(
            offsets,
            [
                base + 0xc4,
                base + 0x128,
                base + 0x128,
                base + 0x128,
                base + 0x128,
                base + 0xf8
            ]
        );
        assert_eq!(sample.matches(), [Some(true); 3]);
    }
    Ok(())
}

#[test]
fn mxi_reports_nonzero_watchdog_even_when_state_matches_and_refusals_separately() {
    let sample = MxiSample {
        state: ReadResult::Word(0x211),
        fifo: [
            ReadResult::Word(0),
            ReadResult::Word(0x0001_0000),
            ReadResult::Word(0),
            ReadResult::Word(0),
        ],
        watchdog: ReadResult::Word(1),
    };
    assert_eq!(sample.matches(), [Some(true), Some(false), Some(false)]);
    let unavailable = MxiSample {
        fifo: [ReadResult::Unavailable(u32::MAX); 4],
        ..sample
    };
    assert_eq!(unavailable.matches(), [Some(true), None, Some(false)]);
}

#[test]
fn mxi_fifo_pointer_advancement_is_not_a_within_word_imbalance() {
    // Physical PD2 DMXI capture after PMAC bit12.
    let sample = MxiSample {
        state: ReadResult::Word(0x211),
        fifo: [0x0000_1818, 0x0c0c_1d1d, 0x1919_1d1d, 0x0a0a_0202].map(ReadResult::Word),
        watchdog: ReadResult::Word(0),
    };
    assert_eq!(sample.matches(), [Some(true), Some(false), Some(true)]);
    assert_eq!(sample.fifo_balanced_words(), [Some(true); 4]);
    let sample = MxiSample {
        fifo: [
            ReadResult::Word(0x0102_0303),
            ReadResult::Word(0x0101_0304),
            ReadResult::Unavailable(u32::MAX),
            ReadResult::Word(0x8181_4242),
        ],
        ..sample
    };
    assert_eq!(
        sample.fifo_balanced_words(),
        [Some(false), Some(false), None, Some(true)]
    );
}

#[test]
fn peer_fetch_observations_follow_exact_chip_and_direction_layouts() -> Result<(), Error> {
    use wireless_ath12k::qmi::diagnostic::MloFetchSample;
    for (family, chip, expected) in [
        (
            PeerMlo::RxDmaReo,
            Chip::Ipq5332,
            [
                (0x0094_286c, None),
                (0x0094_28fc, None),
                (0x00a3_8184, Some(0x00a3_8150)),
                (0x00a3_8214, Some(0x00a3_81e0)),
            ],
        ),
        (
            PeerMlo::Tqm,
            Chip::Ipq5332,
            [
                (0x00a3_c698, None),
                (0x00a3_c728, None),
                (0x00a3_c578, Some(0x00a3_c544)),
                (0x00a3_c608, Some(0x00a3_c5d4)),
            ],
        ),
        (
            PeerMlo::Tqm,
            Chip::Qcn6432,
            [
                (0x00a3_c69c, None),
                (0x00a3_c72c, None),
                (0x00a3_c57c, Some(0x00a3_c548)),
                (0x00a3_c60c, Some(0x00a3_c5d8)),
            ],
        ),
    ] {
        for (ring, (engine, timer)) in family.rings(chip).into_iter().zip(expected) {
            let mut offsets = Vec::new();
            let sample = MloFetchSample::read(ring, |register| {
                offsets.push(register.offset());
                Ok::<_, Error>(ReadResult::Word(0))
            })?;
            let mut expected = vec![engine];
            if let Some(timer) = timer {
                expected.extend([timer, timer + 4]);
            }
            assert_eq!(offsets, expected);
            assert_eq!(sample.prefetch.is_some(), timer.is_some());
        }
    }
    Ok(())
}

#[test]
fn peer_fetch_decode_preserves_unrelated_engine_fields_and_unavailable_status() -> Result<(), Error>
{
    use wireless_ath12k::qmi::diagnostic::{ConsumerPrefetch, MloEngineWord};
    // Actual configured endpoint from Wave7 physical fixtures.
    let engine = MloEngineWord::new(0x000a_0415).ok_or(Error::LengthMismatch)?;
    assert_eq!(engine.interval(), 1);
    assert_eq!(engine.state3(), 0);
    assert_eq!(engine.without_interval(), 0x000a_0405);
    assert_eq!(engine.raw(), 0x000a_0415);
    assert!(MloEngineWord::new(u32::MAX).is_none());
    assert!(MloEngineWord::new(0xdead_c0de).is_none());
    let prefetch = ConsumerPrefetch {
        timer: ReadResult::Word(3),
        status: ReadResult::Word(0x0002_1234),
    };
    assert_eq!(
        (prefetch.mode(), prefetch.count(), prefetch.tail()),
        (Some(3), Some(2), Some(0x1234))
    );
    let prefetch = ConsumerPrefetch {
        status: ReadResult::Unavailable(0xdead_c0de),
        ..prefetch
    };
    assert_eq!(
        (prefetch.mode(), prefetch.count(), prefetch.tail()),
        (Some(3), None, None)
    );
    Ok(())
}

#[test]
fn wsi_recovery_trigger_uses_chip_specific_raw_status_before_masking() -> Result<(), Error> {
    use wireless_ath12k::qmi::diagnostic::WsiInterruptSample;
    for (chip, base) in [(Chip::Ipq5332, 0x00b6_8350), (Chip::Qcn6432, 0x00b6_8354)] {
        let mut reads = Vec::new();
        let mut words = [
            ReadResult::Word(0x12),
            ReadResult::Word(0x10),
            ReadResult::Word(0x04),
            ReadResult::Word(0x06),
        ]
        .into_iter();
        let sample = WsiInterruptSample::read(chip, |reg| {
            reads.push(reg.offset());
            words.next().ok_or(Error::LengthMismatch)
        })?;
        assert_eq!(reads, [base, base + 4, base + 8, base + 12]);
        assert_eq!(sample.fast_recovery_pending(), Some(true));
        assert_eq!(sample.masked_status(), [Some(0x10), Some(4)]);
    }
    Ok(())
}

#[test]
fn wsi_unavailable_status_is_not_a_clear_interrupt() {
    use wireless_ath12k::qmi::diagnostic::WsiInterruptSample;
    let sample = WsiInterruptSample {
        words: [
            ReadResult::Unavailable(0xdead_c0de),
            ReadResult::Word(0),
            ReadResult::Rejected(FirmwareResult {
                result: 1,
                error: 23,
            }),
            ReadResult::Word(0),
        ],
    };
    assert_eq!(sample.fast_recovery_pending(), None);
    assert_eq!(sample.masked_status(), [None, None]);
    let sample = WsiInterruptSample {
        words: [ReadResult::Word(0); 4],
    };
    assert_eq!(sample.fast_recovery_pending(), Some(false));
    assert_eq!(sample.masked_status(), [Some(0), Some(0)]);
}

#[test]
fn firmware_word_is_domain_bound_and_uses_dsp_address_type() -> Result<(), Error> {
    let word = FirmwareWord::new(Chip::Qcn6432, 0xd057_f5c4).ok_or(Error::LengthMismatch)?;
    assert_eq!(word.chip(), Chip::Qcn6432);
    assert!(FirmwareWord::new(Chip::Ipq5332, 0xd057_f5c4).is_none());
    assert!(FirmwareWord::new(Chip::Qcn6432, 0xd057_f5c8).is_none());
    let mut output = [0; 28];
    let command = Command::FirmwareWord(word);
    assert_eq!(command.message(), MessageId::ATHDIAG_READ);
    assert_eq!(command.encode(0x1234, &mut output)?, 28);
    assert_eq!(
        output,
        [
            0, 0x34, 0x12, 0x30, 0, 21, 0, 1, 4, 0, 0xc4, 0xf5, 0x57, 0xd0, 2, 4, 0, 0x40, 0, 0, 0,
            3, 4, 0, 4, 0, 0, 0
        ]
    );
    Ok(())
}
