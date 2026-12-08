// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mac80211::{
    clock_correlation::{Class, Domain, Radio},
    ranging::{Bounds, Counter, ExchangeId, FineCorrection, ReportState, Role, Validity},
    telemetry::{Clock, Scope},
};
use wireless_mt7925::ftm::{
    Error, Evidence, Mode, Pair, REGION_MIN_LEN, Snapshot, State, TimestampEvidence,
};

const ID: NonZeroU64 = NonZeroU64::MIN;
const RADIO: Radio = Radio {
    device: ID,
    radio: ID,
};
const ADDRESS: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];

fn idle_capture() -> Vec<u8> {
    // All decoded bytes from both archived December 2 idle captures:
    // zero except the state word and global selector. Capture hashes in docs.
    let mut ram = vec![0; REGION_MIN_LEN];
    ram[0x67e48..0x67e50].copy_from_slice(&[1, 0, 0, 0, 255, 0, 0, 0]);
    ram
}

fn active_capture() -> Vec<u8> {
    let mut ram = idle_capture();
    // Construct an independent fixture with nonzero upper words, deliberately
    // different previous/workspace values and nonzero intervening bytes.
    ram[0x67a34..0x67a38].copy_from_slice(&[2, 0, 0, 0]);
    ram[0x67e48..0x67e50].copy_from_slice(&[8, 0, 0, 0, 7, 0, 0, 0]);
    ram[0x677d8] = 1;
    ram[0x677e0] = 7;
    ram[0x67802..0x67808].copy_from_slice(&ADDRESS);
    ram[0x67880..0x67882].copy_from_slice(&[9, 1]);
    ram[0x67887] = 1;
    ram[0x67888..0x67898].copy_from_slice(&[
        0xde, 0xad, 0x34, 0x12, 0xfe, 0xff, 0xff, 0xff, 0x35, 0x12, 0xbe, 0xef, 0x02, 0x00, 0x00,
        0x00,
    ]);
    ram[0x678a8..0x678b8].copy_from_slice(&[
        0xaa, 0xbb, 0x33, 0x12, 0x98, 0x76, 0x54, 0x32, 0x33, 0x12, 0xcc, 0xdd, 0x99, 0x76, 0x54,
        0x32,
    ]);
    ram[0x5daad..0x5dab3].copy_from_slice(&ADDRESS);
    ram[0x5daba] = 9;
    ram[0x5dad0..0x5dadf].copy_from_slice(&[
        0x04, 0x00, 0x00, 0x00, 0x36, 0x12, 0x77, 0x88, 0xff, 0xff, 0xff, 0xff, 0x35, 0x12, 1,
    ]);
    ram
}

fn evidence() -> Result<Evidence, String> {
    let clock = Clock { domain: ID, hz: ID };
    let domain = Domain {
        clock,
        class: Class::PacketCounter {
            radio: RADIO,
            counter: ID,
        },
    };
    let counter = Counter::new(domain, 48, 100).map_err(|e| format!("{e:?}"))?;
    let timestamp = |role| TimestampEvidence {
        role,
        uncertainty_ps: Bounds::point(17),
        fine: FineCorrection::Unknown,
        state: ReportState::Unknown,
    };
    Ok(Evidence {
        exchange: ExchangeId {
            scope: Scope {
                device: ID,
                radio: ID,
                interface: Some(ID),
                link: Some(ID),
                peer: Some(ID),
            },
            channel_generation: ID,
            session: ID,
            measurement: ID,
        },
        counter,
        peer: ADDRESS,
        selector: 7,
        timestamps: [timestamp(Role::T2), timestamp(Role::T3)],
    })
}

#[test]
fn archived_idle_capture_is_not_a_measurement() -> Result<(), String> {
    let bytes = idle_capture();
    let snapshot = Snapshot::decode(&bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(snapshot.state, State::Idle);
    assert_eq!(snapshot.mode, Mode::None);
    assert_eq!(snapshot.selector, 255);
    assert_eq!(snapshot.peer.active, 0);
    assert_eq!(snapshot.peer.valid, 0);
    assert_eq!(snapshot.workspace.ready, 0);
    assert_eq!(snapshot.observations(&evidence()?), Err(Error::InvalidPair));
    for length in [0, 1, 0x5dadf, 0x678b8, REGION_MIN_LEN - 1] {
        assert_eq!(Snapshot::decode(&bytes[..length]), Err(Error::Truncated));
    }
    Ok(())
}

#[test]
fn split_counters_and_commit_order() -> Result<(), String> {
    let bytes = active_capture();
    let snapshot = Snapshot::decode(&bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(snapshot.state, State::Measure);
    assert_eq!(snapshot.mode, Mode::Initiator);
    assert_eq!(snapshot.peer.address, ADDRESS);
    assert_eq!(snapshot.peer.pending, 9);
    assert_eq!(snapshot.peer.pending_flag, 1);
    assert_eq!(
        snapshot.peer.current,
        Pair {
            first: 0x1234_ffff_fffe,
            second: 0x1235_0000_0002
        }
    );
    assert_eq!(
        snapshot.peer.previous,
        Pair {
            first: 0x1233_3254_7698,
            second: 0x1233_3254_7699
        }
    );
    assert_eq!(snapshot.workspace.address, ADDRESS);
    assert_eq!(
        snapshot.workspace.pair,
        Pair {
            first: 0x1235_ffff_ffff,
            second: 0x1236_0000_0004
        }
    );
    assert!(snapshot.workspace.matches_pending(9));
    assert!(!snapshot.workspace.matches_pending(7));
    let evidence = evidence()?;
    let observations = snapshot
        .observations(&evidence)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(observations[0].reported.ticks, 0x1234_ffff_fffe);
    assert_eq!(observations[1].reported.ticks, 0x1235_0000_0002);
    assert_eq!(
        (observations[0].role, observations[1].role),
        (Role::T2, Role::T3)
    );
    for observation in observations {
        assert_eq!(observation.exchange, evidence.exchange);
        assert_eq!(observation.counter, evidence.counter);
        assert_eq!(observation.reported.clock, evidence.counter.domain().clock);
        assert_eq!(observation.validity, Validity::Valid);
        assert_eq!(observation.fine, FineCorrection::Unknown);
        assert_eq!(observation.state, ReportState::Unknown);
        assert_eq!(observation.uncertainty_ps, Bounds::point(17));
    }
    Ok(())
}

#[test]
fn invalid_or_foreign_evidence_is_never_projected() -> Result<(), String> {
    let bytes = active_capture();
    let snapshot = Snapshot::decode(&bytes).map_err(|e| format!("{e:?}"))?;
    let context = evidence()?;
    for peer in [[0; 6], [0xff; 6]] {
        assert_eq!(
            snapshot.observations(&Evidence { peer, ..context }),
            Err(Error::Identity)
        );
    }
    assert_eq!(
        snapshot.observations(&Evidence {
            selector: 9,
            ..context
        }),
        Err(Error::Identity)
    );
    let mut duplicate_role = context;
    duplicate_role.timestamps[1].role = Role::T2;
    assert_eq!(snapshot.observations(&duplicate_role), Err(Error::Identity));
    let mut invalid = snapshot;
    invalid.peer.valid = 2;
    assert_eq!(invalid.observations(&context), Err(Error::InvalidPair));
    invalid = snapshot;
    invalid.peer.active = 0;
    assert_eq!(invalid.observations(&context), Err(Error::InvalidPair));
    let mut wrong_width = context;
    wrong_width.counter =
        Counter::new(context.counter.domain(), 64, 100).map_err(|e| format!("{e:?}"))?;
    assert_eq!(snapshot.observations(&wrong_width), Err(Error::Identity));
    let mut foreign_clock = context;
    let other = NonZeroU64::MIN.saturating_add(1);
    foreign_clock.counter = Counter::new(
        Domain {
            class: Class::WlanGlobal(other),
            ..context.counter.domain()
        },
        48,
        100,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(snapshot.observations(&foreign_clock), Err(Error::Identity));
    let mut foreign_selector = snapshot;
    foreign_selector.selector = 0x107; // low-byte alias of the expected selector
    assert_eq!(
        foreign_selector.observations(&context),
        Err(Error::Identity)
    );
    foreign_selector.selector = 255;
    assert_eq!(
        foreign_selector.observations(&context),
        Err(Error::Identity)
    );
    for scope in [
        Scope {
            peer: None,
            ..context.exchange.scope
        },
        Scope {
            interface: None,
            ..context.exchange.scope
        },
        Scope {
            link: None,
            ..context.exchange.scope
        },
    ] {
        let mut unowned = context;
        unowned.exchange.scope = scope;
        assert_eq!(snapshot.observations(&unowned), Err(Error::Identity));
    }
    Ok(())
}

#[test]
fn raw_flags_and_future_state_are_preserved() -> Result<(), String> {
    let mut bytes = active_capture();
    bytes[0x67e48..0x67e4c].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    bytes[0x67a34..0x67a38].copy_from_slice(&[0x44, 0, 0, 0]);
    bytes[0x5daa8] = 0x80;
    let snapshot = Snapshot::decode(&bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(snapshot.state, State::Unknown(0x7856_3412));
    assert_eq!(snapshot.mode, Mode::Unknown(0x44));
    assert_eq!(snapshot.workspace.status, 0x80);
    assert!(!snapshot.workspace.matches_pending(9));
    assert_eq!(snapshot.observations(&evidence()?), Err(Error::Identity));
    Ok(())
}

#[test]
fn original_input_prefix_keeps_raw_hardware_fields() -> Result<(), String> {
    use wireless_mt7925::ftm::TimingInput;
    // Independently constructed layout fixture from the disassembled
    // receive parser; no active timing records were captured.
    let mut bytes = [
        0x91, 0x82, 0x00, 0x04, 0x73, 0xff, 0x55, 0x66, 0x78, 0x89, 0x11, 0x22, 2, 0x11, 0xaa,
        0xbb, 0x22, 0x33, 0x44, 0x55, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0x19, 0x20, 0x12, 0x34,
        0x56, 0x78, 0xaa, 0xbb, 0xcc, 0xdd, 0x13, 0x57, 0x9b, 0xdf, 0x55,
    ];
    let prefix = TimingInput::decode(&bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(prefix.flags, 0x400);
    assert_eq!(prefix.selector, 0x73);
    assert_eq!(prefix.code, 0xff);
    assert_eq!(prefix.metadata, 0x6655);
    assert_eq!(prefix.header, 0x8978);
    assert_eq!(prefix.address, ADDRESS);
    assert_eq!(prefix.optional, Some(0xbbaa));
    assert_eq!(prefix.input_ticks, 0xfffe_ffff_ffff);
    assert_eq!(prefix.timing_metadata, 0x7856_3412);
    assert_eq!(prefix.trailing_metadata, [0x13, 0x57, 0x9b, 0xdf]);
    // The four bytes are independent: no interpreted field masks away a lane.
    for offset in 0x24..0x28 {
        for value in [0, 1, 0x80, 0xff] {
            let mut varied = bytes;
            varied[offset] = value;
            let decoded = TimingInput::decode(&varied).map_err(|e| format!("{e:?}"))?;
            let mut expected = [0x13, 0x57, 0x9b, 0xdf];
            expected[offset - 0x24] = value;
            assert_eq!(decoded.trailing_metadata, expected);
            assert_eq!(decoded.input_ticks, prefix.input_ticks);
        }
    }
    bytes[3] = 0;
    assert_eq!(TimingInput::decode(&bytes).map(|p| p.optional), Ok(None));
    for len in 0..TimingInput::PREFIX_LEN {
        assert_eq!(TimingInput::decode(&bytes[..len]), Err(Error::Truncated));
    }
    Ok(())
}

#[test]
fn responder_pair_preserves_explicit_order_and_link_identity() -> Result<(), String> {
    let mut bytes = active_capture();
    bytes[0x67a34..0x67a38].copy_from_slice(&1_u32.to_le_bytes());
    bytes[0x67e48..0x67e4c].copy_from_slice(&13_u32.to_le_bytes());
    let snapshot = Snapshot::decode(&bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(snapshot.mode, Mode::Responder);
    assert_eq!(snapshot.state, State::ResponderMeasure);
    let mut context = evidence()?;
    assert_eq!(snapshot.observations(&context), Err(Error::Identity));
    context.timestamps[0].role = Role::T4;
    context.timestamps[1].role = Role::T1;
    context.counter = Counter::new(
        Domain {
            class: Class::Tsf {
                radio: RADIO,
                link: Some(ID),
            },
            ..context.counter.domain()
        },
        48,
        100,
    )
    .map_err(|e| format!("{e:?}"))?;
    let observations = snapshot
        .observations(&context)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        (observations[0].role, observations[0].reported.ticks),
        (Role::T4, 0x1234_ffff_fffe)
    );
    assert_eq!(
        (observations[1].role, observations[1].reported.ticks),
        (Role::T1, 0x1235_0000_0002)
    );
    context.exchange.scope.link = Some(ID.saturating_add(1));
    assert_eq!(snapshot.observations(&context), Err(Error::Identity));
    context.exchange.scope.link = None;
    assert_eq!(snapshot.observations(&context), Err(Error::Identity));
    Ok(())
}

#[test]
fn firmware_report_scale_preserves_full_width_and_modular_wrap() {
    use wireless_mt7925::ftm::NOMINAL_STORED_TICK_PS;
    assert_eq!(NOMINAL_STORED_TICK_PS, 250);
    // Golden vectors calculated in independent integer arithmetic; include
    // both the native high word and the on-air modulo boundary.
    for (input, expected) in [
        (0, 0),
        (1, 250),
        (0x1_0000_0000, 0xfa_0000_0000),
        (0x0106_24dd_2f1a, 0xffff_ffff_ff64),
        (0x0106_24dd_2f1b, 94),
        (0x8000_0000_0000, 0),
        (0xffff_ffff_ffff, 0xffff_ffff_ff06),
    ] {
        let pair = Pair {
            first: input,
            second: input,
        };
        assert_eq!(
            pair.reporting_ticks(),
            Ok(Pair {
                first: expected,
                second: expected
            })
        );
    }
    assert_eq!(
        Pair {
            first: 1 << 48,
            second: 0
        }
        .reporting_ticks(),
        Err(Error::InvalidPair)
    );
    assert_eq!(
        Pair {
            first: 0,
            second: u64::MAX
        }
        .reporting_ticks(),
        Err(Error::InvalidPair)
    );
}

#[test]
fn remote_feedback_matches_actual_frame_without_relabeling_local_ticks() -> Result<(), String> {
    use wireless_ieee80211::{
        frame::Frame,
        ranging::{Ftm, MaximumError},
    };
    fn parse(bytes: &[u8]) -> Result<Ftm<'_>, String> {
        Ftm::parse(Frame::parse(bytes).map_err(|e| format!("{e:?}"))?).map_err(|e| format!("{e:?}"))
    }

    let mut ram = active_capture();
    // Independent literals reflecting the recovered scatter layout.
    ram[0x67888..0x6788a].copy_from_slice(&[0x44, 0x55]);
    ram[0x678e0..0x678f4].copy_from_slice(&[
        99, 17, 0x05, 0x06, 1, 2, 3, 4, 0xff, 0xff, 0xaa, 0xbb, 0xfe, 0xff, 0xff, 0xff, 2, 0x80,
        0xff, 0x7f,
    ]);
    let snapshot = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        (snapshot.peer.tx_dialog, snapshot.peer.tx_follow_up),
        (0x44, 0x55)
    );
    let remote = snapshot.peer.received;
    assert_eq!((remote.dialog, remote.follow_up), (99, 17));
    assert_eq!(
        remote.timestamps,
        Pair {
            first: 0x0605_0403_0201,
            second: 0xffff_ffff_fffe
        }
    );
    assert_eq!(remote.errors[0].not_continuous(), Some(true));
    assert_eq!(remote.errors[1].not_continuous(), None);
    assert_eq!(remote.errors[0].exponent(), 2);
    assert_eq!(remote.errors[1].maximum(), MaximumError::Saturated);
    assert_eq!(
        snapshot.peer.current,
        Pair {
            first: 0x1234_ffff_fffe,
            second: 0x1235_0000_0002
        }
    );
    let mut air = [0; 47];
    air[0] = 0xd0;
    air[10..16].copy_from_slice(&ADDRESS);
    air[24..44].copy_from_slice(&[
        4, 33, 99, 17, 1, 2, 3, 4, 5, 6, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0x80, 0xff, 0x7f,
    ]);
    air[44..47].copy_from_slice(&[221, 1, 42]);
    assert!(snapshot.matches_received_feedback(parse(&air)?));
    for offset in 26..44 {
        let mut changed = air;
        changed[offset] ^= 1;
        assert!(
            !snapshot.matches_received_feedback(parse(&changed)?),
            "changed byte {offset}"
        );
    }
    air[10] ^= 4;
    assert!(!snapshot.matches_received_feedback(parse(&air)?));
    air[10] ^= 4;
    air[27] = 0;
    ram[0x678e1] = 0;
    let absent = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
    let frame = parse(&air)?;
    assert!(absent.matches_received_feedback(frame));
    assert!(frame.feedback().is_none());
    ram[0x67e4c] = 8;
    let foreign = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
    assert!(!foreign.matches_received_feedback(frame));
    ram[0x67e4c] = 7;
    ram[0x67a34] = 1;
    let responder = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
    assert!(!responder.matches_received_feedback(frame));
    Ok(())
}

#[test]
fn estimator_bookkeeping_is_not_a_qualified_measurement() -> Result<(), String> {
    use wireless_mt7925::ftm::EstimatorDiagnostics;
    let mut ram = idle_capture();
    let idle = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        idle.peer.estimator,
        EstimatorDiagnostics {
            frames_per_burst: 0,
            remaining_bursts: 0,
            last_dialog: 0,
            last_follow_up: 0,
            last_remote: Pair {
                first: 0,
                second: 0
            },
            estimate: 0,
            processed: 0,
            accepted: 0,
            initial_sum: 0,
        }
    );

    // Independently encoded diagnostic context. A stale nonzero estimate and
    // counters must remain inspectable even when the local pair is invalid.
    ram[0x67882..0x67886].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    ram[0x67900..0x67910].copy_from_slice(&[
        9, 8, 0x45, 0x23, 0xde, 0xad, 0xbe, 0xef, 0x46, 0x23, 0x66, 0x77, 0x98, 0x76, 0x54, 0x32,
    ]);
    ram[0x67938..0x6793c].copy_from_slice(&[0x78, 0x56, 0x34, 0x12]);
    ram[0x67948..0x67954].copy_from_slice(&[
        0x0a, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0xfc, 0xff, 0xff, 0xff,
    ]);
    let snapshot = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        snapshot.peer.estimator,
        EstimatorDiagnostics {
            frames_per_burst: 0x0201,
            remaining_bursts: 0x0403,
            last_dialog: 9,
            last_follow_up: 8,
            last_remote: Pair {
                first: 0x2345_efbe_adde,
                second: 0x2346_3254_7698
            },
            estimate: 0x1234_5678,
            processed: 10,
            accepted: 5,
            initial_sum: 0xffff_fffc,
        }
    );
    assert_eq!(
        snapshot.peer.received.timestamps,
        Pair {
            first: 0,
            second: 0
        }
    );
    assert_eq!(snapshot.observations(&evidence()?), Err(Error::InvalidPair));
    Ok(())
}

#[test]
fn retained_negotiation_requires_one_complete_matching_wire_element() -> Result<(), String> {
    use wireless_ieee80211::{frame::Frame, ranging::Ftm};
    fn matches(snapshot: &Snapshot, bytes: &[u8]) -> Result<bool, String> {
        let frame = Frame::parse(bytes).map_err(|e| format!("{e:?}"))?;
        let ftm = Ftm::parse(frame).map_err(|e| format!("{e:?}"))?;
        Ok(snapshot.matches_received_parameters(ftm))
    }
    let idle = Snapshot::decode(&idle_capture()).map_err(|e| format!("{e:?}"))?;
    assert_eq!(idle.peer.parameters, [0; 9]);

    let mut ram = active_capture();
    // Independent wire-layout fixture, with a poison byte in the alignment
    // gap at peer +0x55. The firmware stores the remaining two pairs LE.
    ram[0x6782a..0x67834]
        .copy_from_slice(&[0x11, 0x22, 0x33, 0xff, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99]);
    let snapshot = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        snapshot.peer.parameters,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99]
    );

    let mut air = vec![0_u8; 44];
    air[0] = 0xd0;
    air[10..16].copy_from_slice(&ADDRESS);
    air[24..26].copy_from_slice(&[4, 33]);
    assert!(!matches(&snapshot, &air)?);
    // Unknown optional IE before the standard FTM parameters.
    air.extend_from_slice(&[
        1, 1, 0x81, 206, 9, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
    ]);
    assert!(matches(&snapshot, &air)?);
    for offset in 49..58 {
        let mut wrong = air.clone();
        wrong[offset] ^= 0x80;
        assert!(!matches(&snapshot, &wrong)?);
    }
    for end in 45..air.len() {
        assert!(!matches(&snapshot, &air[..end])?);
    }
    let mut duplicate = air.clone();
    duplicate.extend_from_slice(&air[47..]);
    assert!(!matches(&snapshot, &duplicate)?);
    let mut malformed = air.clone();
    malformed.push(0xff);
    assert!(!matches(&snapshot, &malformed)?);
    let mut extended = air.clone();
    extended[48] = 10;
    extended.push(0);
    assert!(!matches(&snapshot, &extended)?);
    let mut foreign = air.clone();
    foreign[10] ^= 4;
    assert!(!matches(&snapshot, &foreign)?);
    let mut stale = snapshot;
    stale.selector = 255;
    assert!(!matches(&stale, &air)?);
    Ok(())
}

#[test]
fn captured_workspace_corrections_reproduce_stored_coarse_timestamp() -> Result<(), String> {
    // Exact sparse words from 2026-12-08 captures ap-test-3TJIIS
    // and ap-test-n1xbwj, after stable ready transitions. These are
    // not synthetic measurements and are not calibrated distance results.
    for (coarse, fraction, fine, stored, status) in [
        (1_394_682_u32, 68_u16, 710_u16, 34_842_960_u32, 0),
        (9_946_528, 74, 643, 248_640_243, 0),
        (1_052_146, 49, 808, 26_275_858, 0),
        (11_986_360, 82, 795, 299_637_795, 16),
    ] {
        let mut ram = active_capture();
        ram[0x5da9c] = 0; // format +0x108
        ram[0x5daa0] = 0; // width +0x10c
        ram[0x5daa8] = status;
        ram[0x5daaa..0x5daac].copy_from_slice(&fraction.to_le_bytes());
        ram[0x5dac0..0x5dac4].copy_from_slice(&coarse.to_le_bytes());
        ram[0x5dac4..0x5dac6].fill(0);
        ram[0x5da66..0x5da68].copy_from_slice(&fine.to_le_bytes());
        ram[0x5dad0..0x5dad4].copy_from_slice(&stored.to_le_bytes());
        ram[0x5dad4..0x5dad6].fill(0);
        ram[0x300a1] = 0;
        let snap = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
        assert_eq!(snap.workspace.pair.second, u64::from(stored));
        assert_eq!(snap.workspace.status, status);
        let candidates = snap
            .workspace
            .correction
            .coarse_candidates()
            .ok_or("missing reconstruction")?;
        assert_eq!(candidates[0], u64::from(stored));
        assert!(
            candidates[1..]
                .iter()
                .all(|candidate| *candidate != u64::from(stored))
        );
        // A reproduced workspace value is still not an independently
        // valid committed pair; status 16 fails the original gate.
        assert_eq!(
            snap.workspace.matches_pending(snap.workspace.selector),
            status == 0
        );
    }
    Ok(())
}

#[test]
fn coarse_reconstruction_preserves_sign_ambiguity_wrap_and_path_gates() {
    use wireless_mt7925::ftm::WorkspaceCorrection;
    let input = WorkspaceCorrection {
        format: 0,
        width_shift: 1,
        coarse: 1_540,
        alternate: 0x1234,
        fraction: 2,
        fine: 7,
        last_fine_estimate: 0,
        fine_paths: 0,
        table_state: 0,
        table_bias: 123,
    };
    assert_eq!(
        input.coarse_candidates(),
        Some([307, 293, (1 << 48) - 93, (1 << 48) - 107])
    );
    assert_eq!(
        WorkspaceCorrection { format: 1, ..input }.coarse_candidates(),
        None
    );
    assert_eq!(
        WorkspaceCorrection {
            table_state: 1,
            ..input
        }
        .coarse_candidates(),
        None
    );
    assert_eq!(
        WorkspaceCorrection {
            coarse: 1 << 48,
            ..input
        }
        .coarse_candidates(),
        None
    );
}

#[test]
fn captured_ftm_descriptors_preserve_rx_vector_and_followup_identity() -> Result<(), String> {
    use wireless_ieee80211::{frame::Frame, ranging::Ftm};
    use wireless_mt7925::mac_rx;
    // Unmodified Connac3 packets captured on Wyse, ap-test-HWwFGb.
    // Two timing-report candidates and the following frames carrying
    // their peer feedback. Original group-2 TSF and sequence fields.
    const RX_11: [u8; 246] = [
        0xf6, 0x00, 0x00, 0x10, 0x01, 0x00, 0x17, 0x80, 0x00, 0x8c, 0x00, 0x60, 0xaa, 0x06, 0x41,
        0x00, 0x04, 0x00, 0xbd, 0x85, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xad, 0xb6, 0x17, 0x00, 0x59, 0x92, 0x2a, 0x80, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x04, 0x00, 0x10, 0x40, 0x10, 0x00,
        0x00, 0x7e, 0x89, 0xff, 0xff, 0x20, 0x40, 0x1c, 0x00, 0x08, 0x00, 0xc8, 0x3f, 0xd8, 0x04,
        0x00, 0x10, 0x34, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x7e,
        0x89, 0xff, 0xff, 0xd2, 0xd7, 0x00, 0x00, 0x01, 0xbb, 0x35, 0x00, 0x00, 0x00, 0x00, 0xd4,
        0xff, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0xfb, 0xf7, 0xef,
        0xdf, 0x3f, 0xff, 0xfe, 0xfd, 0x23, 0x2d, 0x60, 0x03, 0x00, 0xa5, 0x5b, 0x03, 0x00, 0xe0,
        0x7d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x3c, 0x00, 0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a, 0x08,
        0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x80, 0x06, 0x04, 0x21,
        0x0b, 0x00, 0x7f, 0x10, 0x7e, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xce, 0x09, 0x01, 0xb0, 0x64, 0xee, 0x27, 0x46, 0x24, 0x00, 0x00, 0xff,
        0x05, 0x09, 0x00, 0xb7, 0x9f, 0x00,
    ];
    const RX_12: [u8; 228] = [
        0xe4, 0x00, 0x00, 0x10, 0x01, 0x00, 0x17, 0x80, 0x00, 0x8c, 0x00, 0x60, 0xad, 0x06, 0x41,
        0x00, 0x04, 0x00, 0xc9, 0x85, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xbd, 0xde, 0x17, 0x00, 0xc1, 0xdf, 0x03, 0xe0, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10, 0x40, 0x10, 0x00,
        0x00, 0x7e, 0x89, 0xff, 0xff, 0x20, 0x40, 0x1c, 0x00, 0x08, 0x00, 0xd0, 0x3e, 0xe8, 0x03,
        0x00, 0x10, 0x34, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x7e,
        0x89, 0xff, 0xff, 0xd3, 0xd7, 0x00, 0x00, 0xf2, 0x1a, 0x36, 0x00, 0x00, 0x00, 0x00, 0xd5,
        0xff, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0xfb, 0xf7, 0xef,
        0xdf, 0x3f, 0xff, 0xfe, 0xfd, 0x23, 0x2c, 0x98, 0x03, 0x00, 0xa5, 0x5f, 0x03, 0x00, 0xe0,
        0x7d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x3c, 0x00, 0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a, 0x08,
        0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x90, 0x06, 0x04, 0x21,
        0x0c, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x72, 0x2d, 0x55, 0x08, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    const RX_16: [u8; 228] = [
        0xe4, 0x00, 0x00, 0x10, 0x01, 0x00, 0x17, 0x80, 0x00, 0x8c, 0x00, 0x60, 0xbd, 0x06, 0x41,
        0x00, 0x04, 0x00, 0x23, 0x86, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x70, 0x8c, 0x18, 0x00, 0x4a, 0xa6, 0x8e, 0xcb, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10, 0x40, 0x10, 0x00,
        0x00, 0x7e, 0x89, 0xff, 0xff, 0x20, 0x40, 0x1c, 0x00, 0x08, 0x00, 0xa0, 0x00, 0xe8, 0x03,
        0x00, 0x10, 0x34, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x7e,
        0x89, 0xff, 0xff, 0xd2, 0xd6, 0x00, 0x00, 0xf2, 0xda, 0x35, 0x00, 0x00, 0x00, 0x00, 0xd4,
        0xff, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0xfb, 0xf7, 0xef,
        0xdf, 0x3f, 0xff, 0xfe, 0xfd, 0x23, 0x34, 0xa0, 0x03, 0x00, 0xa4, 0x5b, 0x03, 0x00, 0x80,
        0x7e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x3c, 0x00, 0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a, 0x08,
        0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0xd0, 0x06, 0x04, 0x21,
        0x10, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xec, 0x17, 0xe7, 0x06, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    const RX_17: [u8; 228] = [
        0xe4, 0x00, 0x00, 0x10, 0x01, 0x00, 0x17, 0x80, 0x00, 0x8c, 0x00, 0x60, 0xc1, 0x06, 0x41,
        0x00, 0x04, 0x00, 0x3d, 0x86, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x49, 0xc9, 0x18, 0x00, 0x74, 0xd1, 0x32, 0xc7, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10, 0x40, 0x10, 0x00,
        0x00, 0x7e, 0x89, 0xff, 0xff, 0x20, 0x40, 0x1c, 0x00, 0x08, 0x00, 0xa0, 0x02, 0xe8, 0x03,
        0x00, 0x10, 0x34, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x7e,
        0x89, 0xff, 0xff, 0xd2, 0xd7, 0x00, 0x00, 0x01, 0xbb, 0x35, 0x00, 0x00, 0x00, 0x00, 0xd5,
        0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0xfb, 0xf7, 0xef,
        0xdf, 0x3f, 0xff, 0xfe, 0xfd, 0x23, 0x2e, 0xa0, 0x03, 0x00, 0xa5, 0x5b, 0x03, 0x00, 0x40,
        0x7e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x3c, 0x00, 0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a, 0x08,
        0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0xe0, 0x06, 0x04, 0x21,
        0x11, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x19, 0xe7, 0x06, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];

    for (first, next, dialog, sequence, tsf, elapsed) in [
        (&RX_11[..], &RX_12[..], 11, 170, 1_554_093, 139_799_922),
        (&RX_16[..], &RX_17[..], 16, 189, 1_608_816, 115_808_624),
    ] {
        let rx = mac_rx::parse(first.chunks(7)).map_err(|e| format!("{e:?}"))?;
        assert_eq!(rx.wlan, 1);
        assert_eq!(rx.raw[1].to_le_bytes()[1], 0);
        assert_eq!(rx.rx_vector_sequence(), sequence);
        assert_eq!(rx.timestamp, Some(tsf));
        let frame = Ftm::parse(Frame::parse(&first[rx.offset..]).map_err(|e| format!("{e:?}"))?)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(frame.dialog().map(core::num::NonZeroU8::get), Some(dialog));
        let following = mac_rx::parse(next.chunks(3)).map_err(|e| format!("{e:?}"))?;
        let feedback =
            Ftm::parse(Frame::parse(&next[following.offset..]).map_err(|e| format!("{e:?}"))?)
                .map_err(|e| format!("{e:?}"))?
                .feedback()
                .ok_or("missing followup")?;
        assert_eq!(feedback.token.get(), dialog);
        assert_eq!(feedback.tod.ticks(), 0);
        assert_eq!(feedback.toa.ticks(), elapsed);
    }
    Ok(())
}

#[test]
fn captured_host_timing_reports_preserve_complete_extent_and_input() -> Result<(), String> {
    use wireless_ieee80211::scatter::Span;
    use wireless_mt7925::ftm::TimingReport;

    // Real host RX_TMR packets captured on Wyse under #373. See the
    // capture IDs and original byte strings in the qualification document.
    let first = [
        0x30, 0x00, 0x00, 0x27, 0xf5, 0x05, 0x40, 0x03, 0x02, 0x01, 0x10, 0x04, 0x08, 0x5b, 0xc0,
        0x06, 0xd6, 0x35, 0x2e, 0x2e, 0x2e, 0x40, 0x0e, 0x01, 0x00, 0x00, 0x1a, 0x10, 0x01, 0x06,
        0x13, 0x41, 0x7b, 0x96, 0xff, 0xff, 0xd0, 0xd9, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00,
        0x00, 0x00, 0x00,
    ];
    let second = [
        0x30, 0x00, 0x00, 0x27, 0xd6, 0x05, 0x40, 0x03, 0x02, 0x01, 0x64, 0x06, 0x08, 0x5b, 0x30,
        0x06, 0xd6, 0x35, 0x2e, 0x2e, 0xc2, 0x6a, 0x0e, 0x01, 0x00, 0x00, 0x1a, 0x10, 0x01, 0x06,
        0x13, 0x41, 0x85, 0x97, 0xff, 0xff, 0xd4, 0xde, 0x00, 0x00, 0x00, 0x00, 0x10, 0x0e, 0x00,
        0x00, 0x00, 0x00,
    ];
    for (bytes, selector, optional, ticks, metadata) in [
        (first, 245, 0x06c0, 0x010e_402e, [0xd0, 0xd9, 0, 0]),
        (second, 214, 0x0630, 0x010e_6ac2, [0xd4, 0xde, 0, 0]),
    ] {
        for split in 0..=bytes.len() {
            let slices = [&bytes[..split], &[][..], &bytes[split..]];
            let raw = Span::new(&slices).map_err(|e| format!("{e:?}"))?;
            let report = TimingReport::parse(raw).map_err(|e| format!("{e:?}"))?;
            let input = report.input();
            assert_eq!(report.raw(), Span::linear(&bytes));
            assert_eq!(input.flags, 0x2700);
            assert_eq!(input.selector, selector);
            assert_eq!(input.code, 5);
            assert_eq!(input.metadata, 0x0340);
            assert_eq!(input.header, 0x0102);
            assert_eq!(input.address, [0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e]);
            assert_eq!(input.optional, Some(optional));
            assert_eq!(input.input_ticks, ticks);
            assert_eq!(input.timing_metadata, 0x4113_0601);
            assert_eq!(input.trailing_metadata, metadata);
        }
    }
    Ok(())
}

#[test]
fn raw_timing_report_rejects_bad_packet_geometry() {
    use wireless_ieee80211::scatter::Span;
    use wireless_mt7925::ftm::{TimingReport, TimingReportError};

    let mut bytes = [0; 48];
    bytes[0] = 48;
    bytes[3] = 0x27;
    for len in 0..bytes.len() {
        assert!(TimingReport::parse(Span::linear(&bytes[..len])).is_err());
    }
    bytes[3] = 0x10;
    assert_eq!(
        TimingReport::parse(Span::linear(&bytes)),
        Err(TimingReportError::PacketType)
    );
    bytes[3] = 0x27;
    bytes[0] = 47;
    assert_eq!(
        TimingReport::parse(Span::linear(&bytes)),
        Err(TimingReportError::Length)
    );
    bytes[0] = 39;
    assert_eq!(
        TimingReport::parse(Span::linear(&bytes[..39])),
        Err(TimingReportError::Truncated)
    );
}

#[test]
fn latched_phy_and_raw_report_reconstruct_pre_correction_intervals() -> Result<(), String> {
    use wireless_ieee80211::scatter::Span;
    use wireless_mt7925::ftm::{FineEstimate, PhyTimingInput, TimingReport};

    // First two successive hardware reports and their latched register
    // captures from h0aoGA. The external dialog feedback is 139778992
    // and 115845107 ps respectively; these local partial computations
    // deliberately do not reproduce the remote interval.
    let first = [
        0x30, 0x00, 0x00, 0x27, 0xf7, 0x05, 0x40, 0x03, 0x02, 0x01, 0x52, 0x04, 0x08, 0x5b, 0x70,
        0x06, 0xd6, 0x35, 0x2e, 0x2e, 0xa2, 0xab, 0x24, 0x01, 0x00, 0x00, 0x1a, 0x10, 0x01, 0x06,
        0x13, 0x41, 0x80, 0x98, 0xff, 0xff, 0xd3, 0xde, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x0a, 0x00,
        0x00, 0x00, 0x00,
    ];
    let second = [
        0x30, 0x00, 0x00, 0x27, 0xfb, 0x05, 0x40, 0x03, 0x02, 0x01, 0x65, 0x04, 0x08, 0x5b, 0x90,
        0x06, 0xd6, 0x35, 0x2e, 0x2e, 0x62, 0x7f, 0x10, 0x04, 0x00, 0x00, 0x1a, 0x10, 0x01, 0x06,
        0x13, 0x41, 0x80, 0x98, 0xff, 0xff, 0xd3, 0xdd, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x0a, 0x00,
        0x00, 0x00, 0x00,
    ];
    let first_phy = PhyTimingInput {
        words: [
            0x0000_0591,
            0x0024_0003,
            0x4c80_3608,
            0x1f03_7800,
            0x000b_62da,
            0x0204_0000,
            0x2002_0c00,
        ],
        width_config: 0x8000_0000,
    };
    let second_phy = PhyTimingInput {
        words: [
            0x0000_0570,
            0x001c_0002,
            0x5280_5808,
            0x3c83_7800,
            0x0029_5a8a,
            0x0204_0000,
            0x2002_0c00,
        ],
        width_config: 0x8000_0000,
    };
    for (packet, phy, coarse, fraction, a, b, interval) in [
        (
            first,
            first_phy,
            746_202,
            54,
            19_180_430,
            18_627_450,
            138_245_000,
        ),
        (
            second,
            second_phy,
            2_710_154,
            88,
            68_190_030,
            67_733_050,
            114_245_000,
        ),
    ] {
        let report = TimingReport::parse(Span::linear(&packet)).map_err(|e| format!("{e:?}"))?;
        assert!(!phy.alternate_format());
        assert_eq!(phy.coarse(), coarse);
        assert_eq!(phy.fraction_bits(), fraction);
        assert_eq!(phy.width_shift(), 0);
        assert_eq!(report.input().first_before_table(), a);
        assert_eq!(phy.second_before_table(FineEstimate::ZERO), Some(b));
        assert_eq!((a - b) * 250, interval);
    }
    Ok(())
}

#[test]
fn phy_coarse_wrap_preserves_signed_fraction_and_format_boundary() {
    use wireless_mt7925::ftm::{FineEstimate, PhyTimingInput};

    let mut phy = PhyTimingInput {
        words: [0; 7],
        width_config: 0x0200_0000,
    };
    // -1 at the original 11-bit sign boundary, 50 ticks at width shift 2.
    phy.words[2] = 0x7ff00;
    phy.words[4] = 1536;
    assert_eq!(
        phy.second_before_table(FineEstimate::ZERO),
        Some((1_u64 << 48) - 50)
    );
    // Full high counter word is retained; not a 32-bit timestamp.
    phy.words[5] = 1;
    assert_eq!(phy.coarse(), (1_u64 << 32) + 1536);
    assert_eq!(
        phy.second_before_table(FineEstimate::ZERO),
        Some((1_u64 << 32) * 25 - 50)
    );
    phy.words[3] = 1 << 22;
    assert_eq!(phy.second_before_table(FineEstimate::ZERO), None);
}

#[test]
fn captured_timing_report_sequence_skips_zero_and_distinguishes_retries() -> Result<(), String> {
    use wireless_ieee80211::{frame::Frame, ranging::Ftm, scatter::Span};
    use wireless_mt7925::{ftm::TimingReport, mac_rx};
    // Original RX packets from uwvCvO and 4OmdT8. The nonzero wrap
    // occurs at dialog 23, while two attempts share dialog 20.
    const WRAP_FRAME: [u8; 228] = [
        0xe4, 0x00, 0x00, 0x10, 0x01, 0x00, 0x17, 0x80, 0x00, 0x8c, 0x00, 0x60, 0x01, 0x06, 0x41,
        0x00, 0x04, 0x00, 0xf0, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x93, 0x18, 0x00, 0x6f, 0xab, 0x7c, 0x73, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10, 0x40, 0x10, 0x00,
        0x00, 0x80, 0x95, 0xff, 0xff, 0x20, 0x40, 0x1c, 0x00, 0x08, 0x00, 0x40, 0x01, 0xe8, 0x03,
        0x00, 0x10, 0x24, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x80,
        0x95, 0xff, 0xff, 0xd3, 0xdd, 0x00, 0x00, 0x13, 0x9b, 0x37, 0x00, 0x00, 0x00, 0x00, 0xda,
        0xff, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0xfb, 0xf7, 0xef,
        0xdf, 0x3f, 0xff, 0xfe, 0xfd, 0x23, 0x2c, 0x98, 0x03, 0x00, 0xa7, 0x79, 0x03, 0x00, 0x20,
        0x7e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x3c, 0x00, 0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a, 0x08,
        0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x80, 0x06, 0x04, 0x21,
        0x17, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3b, 0x1a, 0xe7, 0x06, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    const WRAP_REPORT: [u8; 48] = [
        0x30, 0x00, 0x00, 0x27, 0xff, 0x05, 0x40, 0x03, 0x02, 0x01, 0xf7, 0x08, 0x08, 0x5b, 0x80,
        0x06, 0xd6, 0x35, 0x2e, 0x2e, 0x3e, 0xa0, 0x77, 0x09, 0x00, 0x00, 0x1a, 0x10, 0x01, 0x06,
        0x13, 0x41, 0x80, 0x95, 0xff, 0xff, 0xd3, 0xdd, 0x00, 0x00, 0x00, 0x00, 0x90, 0x0b, 0x00,
        0x00, 0x00, 0x00,
    ];
    const FIRST_FRAME: [u8; 228] = [
        0xe4, 0x00, 0x00, 0x10, 0x01, 0x00, 0x17, 0x80, 0x00, 0x8c, 0x00, 0x60, 0xf0, 0x06, 0x41,
        0x00, 0x04, 0x00, 0x76, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xc7, 0x0f, 0x1b, 0x00, 0xcc, 0x13, 0xf0, 0xfe, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10, 0x40, 0x10, 0x00,
        0x00, 0x7e, 0x96, 0xff, 0xff, 0x20, 0x40, 0x1c, 0x00, 0x08, 0x00, 0xb0, 0x3c, 0xe8, 0x03,
        0x00, 0x10, 0x24, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x7e,
        0x96, 0xff, 0xff, 0xd2, 0xdd, 0x00, 0x00, 0xd2, 0x9a, 0x37, 0x00, 0x00, 0x00, 0x00, 0xdb,
        0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0xfb, 0xf7, 0xef,
        0xdf, 0x3f, 0xff, 0xfe, 0xfd, 0x23, 0x31, 0x98, 0x03, 0x00, 0xa4, 0x77, 0x03, 0x00, 0xb0,
        0x7d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xd0, 0x00, 0x3c, 0x00, 0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a, 0x08,
        0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x90, 0x06, 0x04, 0x21,
        0x14, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x69, 0x7b, 0xe6, 0x06, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    const RETRY_FRAME: [u8; 228] = [
        0xe4, 0x00, 0x00, 0x10, 0x01, 0x00, 0x17, 0x80, 0x00, 0x8c, 0x00, 0x60, 0xf1, 0x06, 0x41,
        0x00, 0x04, 0x00, 0x73, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x04, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xbc, 0x10, 0x1b, 0x00, 0xd7, 0xae, 0xfc, 0xab, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x10, 0x40, 0x10, 0x00,
        0x00, 0x8c, 0x99, 0xff, 0xff, 0x20, 0x40, 0x1c, 0x80, 0x08, 0x00, 0xb0, 0x3c, 0xe8, 0x03,
        0x00, 0x10, 0x12, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x8c,
        0x99, 0xff, 0xff, 0xd9, 0xdf, 0x00, 0x00, 0x82, 0x5c, 0x3b, 0x00, 0x00, 0x00, 0x00, 0xdd,
        0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfc, 0xfb, 0xf7, 0xef,
        0xdf, 0x3f, 0xff, 0xfe, 0xfd, 0x23, 0x41, 0x98, 0x03, 0x00, 0xb3, 0x91, 0x03, 0x00, 0x30,
        0x7e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xd0, 0x08, 0x3c, 0x00, 0x28, 0x2e, 0x89, 0xbb, 0xb9, 0x8a, 0x08,
        0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x08, 0x5b, 0xd6, 0x35, 0x2e, 0x2e, 0x90, 0x06, 0x04, 0x21,
        0x14, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x69, 0x7b, 0xe6, 0x06, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    const FIRST_REPORT: [u8; 48] = [
        0x30, 0x00, 0x00, 0x27, 0xef, 0x05, 0x40, 0x03, 0x02, 0x01, 0x85, 0x00, 0x08, 0x5b, 0x90,
        0x06, 0xd6, 0x35, 0x2e, 0x2e, 0x86, 0x00, 0xf1, 0x0f, 0x00, 0x00, 0x1a, 0x10, 0x01, 0x06,
        0x13, 0x41, 0x7e, 0x96, 0xff, 0xff, 0xd2, 0xdd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    const RETRY_REPORT: [u8; 48] = [
        0x30, 0x00, 0x00, 0x27, 0xf0, 0x05, 0x40, 0x03, 0x02, 0x05, 0x79, 0x00, 0x08, 0x5b, 0x90,
        0x06, 0xd6, 0x35, 0x2e, 0x2e, 0x9e, 0xed, 0xff, 0x0f, 0x00, 0x00, 0x1a, 0x10, 0x01, 0x06,
        0x13, 0x41, 0x8c, 0x99, 0xff, 0xff, 0xd9, 0xdf, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];

    for (frame, report, expected_rxv, expected_dialog) in [
        (&WRAP_FRAME[..], &WRAP_REPORT[..], 1, 23),
        (&FIRST_FRAME[..], &FIRST_REPORT[..], 240, 20),
        (&RETRY_FRAME[..], &RETRY_REPORT[..], 241, 20),
    ] {
        let metadata = mac_rx::parse([frame].into_iter()).map_err(|e| format!("{e:?}"))?;
        let ftm =
            Ftm::parse(Frame::parse(&frame[metadata.offset..]).map_err(|e| format!("{e:?}"))?)
                .map_err(|e| format!("{e:?}"))?;
        let timing = TimingReport::parse(Span::linear(report)).map_err(|e| format!("{e:?}"))?;
        assert_eq!(ftm.fixed()[2], expected_dialog);
        assert_eq!(metadata.rx_vector_sequence(), expected_rxv);
        assert_eq!(
            timing
                .input()
                .rx_vector_candidate()
                .map(core::num::NonZeroU8::get),
            Some(expected_rxv)
        );
    }
    let mut unqualified = WRAP_REPORT;
    unqualified[4] = 0;
    let timing = TimingReport::parse(Span::linear(&unqualified)).map_err(|e| format!("{e:?}"))?;
    assert_eq!(timing.input().rx_vector_candidate(), None);
    Ok(())
}

#[test]
fn captured_single_pass_fine_estimates_reproduce_scaled_and_stored_timestamps() -> Result<(), String>
{
    use wireless_mt7925::ftm::FineEstimate;

    // Seven newly completed stock firmware results, repeated unchanged
    // across adjacent capture records. Exact raw estimates at +0xd0,
    // scaled magnitudes at +0xd2, and stored second-lane timestamp.
    // 3TJIIS, n1xbwj, lKQ4c8, I5jTjs; hashes and selectors in #375.
    for (coarse, fraction, raw, scaled, stored, status) in [
        (1_394_682_u32, 68_u16, 910_i16, 710_i16, 34_842_960_u32, 0),
        (9_946_528, 74, 824, 643, 248_640_243, 0),
        (1_052_146, 49, 1035, 808, 26_275_858, 0),
        (11_986_360, 82, 1018, 795, 299_637_795, 16),
        (700_924, 42, 876, 684, 17_493_784, 0),
        (1_534_942, 78, 890, 695, 38_351_445, 16),
        (11_701_724, 57, 898, 701, 292_516_801, 16),
    ] {
        let mut ram = active_capture();
        ram[0x5da9c] = 0;
        ram[0x5daa0] = 0;
        ram[0x5daa8] = status;
        ram[0x5daaa..0x5daac].copy_from_slice(&fraction.to_le_bytes());
        ram[0x5dac0..0x5dac4].copy_from_slice(&coarse.to_le_bytes());
        ram[0x5dac4..0x5dac6].fill(0);
        ram[0x5da64..0x5da66].copy_from_slice(&raw.to_le_bytes());
        ram[0x5da66..0x5da68].copy_from_slice(&scaled.to_le_bytes());
        ram[0x5db00] = 2;
        ram[0x5dad0..0x5dad4].copy_from_slice(&stored.to_le_bytes());
        ram[0x5dad4..0x5dad6].fill(0);
        ram[0x300a1] = 0;
        let snap = Snapshot::decode(&ram).map_err(|e| format!("{e:?}"))?;
        let correction = snap.workspace.correction;
        let estimate = correction.single_pass_fine().ok_or("missing estimate")?;
        assert_eq!(estimate.raw(), raw);
        assert_eq!(estimate.scaled_ticks(), i64::from(scaled));
        // Recreate the independently recovered raw PHY register geometry
        // using the observed positive fractional input for these records.
        // Expected second value is the actual firmware stored result.
        let phy = wireless_mt7925::ftm::PhyTimingInput {
            words: [0, 0, u32::from(fraction) << 8, 0, coarse, 0, 0],
            width_config: 0,
        };
        assert_eq!(phy.second_before_table(estimate), Some(u64::from(stored)));
        assert_eq!(snap.workspace.pair.second, u64::from(stored));
        assert_eq!(snap.workspace.status, status);
        assert_eq!(
            wireless_mt7925::ftm::WorkspaceCorrection {
                fine_paths: 4,
                ..correction
            }
            .single_pass_fine(),
            None
        );
        assert_eq!(
            wireless_mt7925::ftm::WorkspaceCorrection {
                fine: scaled + 1,
                ..correction
            }
            .single_pass_fine(),
            None
        );
    }
    assert_eq!(FineEstimate::new(-8193), None);
    assert_eq!(FineEstimate::new(8192), None);
    Ok(())
}

#[test]
fn signed_fine_scaling_and_counter_wrap() -> Result<(), String> {
    use wireless_mt7925::ftm::{FineEstimate, PhyTimingInput};
    let negative = FineEstimate::new(-65).ok_or("negative estimate")?;
    let positive = FineEstimate::new(65).ok_or("positive estimate")?;
    assert_eq!(negative.scaled_ticks(), -50);
    assert_eq!(positive.scaled_ticks(), 50);
    assert_eq!(
        FineEstimate::new(-1).map(FineEstimate::scaled_ticks),
        Some(0)
    );
    assert_eq!(
        FineEstimate::new(-8192).map(FineEstimate::scaled_ticks),
        Some(-6400)
    );
    assert_eq!(
        FineEstimate::new(8191).map(FineEstimate::scaled_ticks),
        Some(6399)
    );

    let phy = PhyTimingInput {
        words: [0, 0, 0, 0, 1536, 0, 0],
        width_config: 0,
    };
    assert_eq!(phy.second_before_table(negative), Some((1_u64 << 48) - 50));
    assert_eq!(phy.second_before_table(positive), Some(50));
    Ok(())
}

#[test]
fn captured_fine_complex_samples_and_candidate_powers() -> Result<(), String> {
    use wireless_mt7925::ftm::FineComplexSample;
    // Raw final engine words, decoded component arrays and separately stored
    // candidate powers from two stock-firmware captures (channels 6 and 11).
    let cases = [
        (
            0x374a_02ed,
            [[640, 1992], [-2200, -91], [640, 1992], [-2200, -91]],
            18_451_890_u32,
        ),
        (
            0x3882_011b,
            [[476, 3232], [2264, 130], [476, 3232], [2264, 130]],
            31_629_992_u32,
        ),
        (
            0x3771_02e6,
            [[7, 808], [-2256, -72], [7, 808], [-2256, -72]],
            11_495_266_u32,
        ),
        (
            0x3c80_82cb,
            [[626, 902], [-2472, 514], [626, 902], [-2472, 514]],
            15_160_920_u32,
        ),
        (
            0x00a1_7676,
            [[1428, 238], [-394, 2576], [1428, 238], [-394, 2576]],
            17_773_680_u32,
        ),
        (
            0x3d4d_f19a,
            [[2648, -427], [205, -714], [2648, -427], [205, -714]],
            15_492_108_u32,
        ),
        (
            0x3ed4_f690,
            [[321, -427], [-368, 1700], [321, -427], [-368, 1700]],
            6_621_588_u32,
        ),
        (
            0x393d_6946,
            [[423, -458], [40, -195], [423, -458], [40, -195]],
            856_636_u32,
        ),
    ];
    for (raw, components, power) in cases {
        let last = FineComplexSample::decode(raw);
        assert_eq!(last.components(), components[3]);
        assert_eq!(FineComplexSample::decode(raw | 0xc000_0000), last);
        let mut samples = [last; 4];
        for (sample, [low, high]) in samples.iter_mut().zip(components) {
            *sample = FineComplexSample::new(low, high).ok_or("invalid captured component")?;
        }
        assert_eq!(FineComplexSample::candidate_power(samples), power);
    }
    Ok(())
}

#[test]
fn fine_complex_sample_signed_shift_and_saturation() -> Result<(), String> {
    use wireless_mt7925::ftm::FineComplexSample;
    // -3 with exponent -4: floor to -2, not truncation toward zero.
    // 511 with exponent 15: saturates, never wraps.
    assert_eq!(
        FineComplexSample::decode(0x73fd | (0x3dff << 15)).components(),
        [-2, 16383]
    );
    // -512 with exponent 15 and +1 with exponent -16.
    assert_eq!(
        FineComplexSample::decode(0x3e00 | (0x4001 << 15)).components(),
        [-16383, 0]
    );
    assert!(FineComplexSample::new(-16384, 0).is_none());
    assert!(FineComplexSample::new(0, 16384).is_none());
    let maximum = FineComplexSample::new(16383, -16383).ok_or("valid maximum")?;
    assert_eq!(
        FineComplexSample::candidate_power([maximum; 4]),
        2_147_221_512
    );
    Ok(())
}

// Expected values generated by RV32 QEMU execution of e0061e4c,
// with PP16 instructions expanded and the original DLM table mapped.
// Includes both directions of phase wrap, threshold boundaries, all
// mode branches, overflowing power ratios and the full 16-entry stage.
type FineWeightCase<'a> = (&'a [(i16, u32)], u8, bool, i16);
const FINE_WEIGHT_CASES: &[FineWeightCase<'_>] = &[
    (&[(1234, 800)], 0, false, 1234),
    (&[(1200, 100), (1100, 100)], 0, false, 1100),
    (&[(1200, 200), (1100, 100)], 0, false, 1127),
    (&[(1200, 400), (1100, 100)], 0, false, 1160),
    (&[(1200, 800), (1100, 100)], 0, false, 1200),
    (&[(1200, 1_600), (1100, 100)], 0, false, 1200),
    (&[(1200, 3_200), (1100, 100)], 0, false, 1200),
    (&[(1200, 100), (1100, 100)], 1, false, 1100),
    (&[(1200, 200), (1100, 100)], 1, false, 1118),
    (&[(1200, 400), (1100, 100)], 1, false, 1127),
    (&[(1200, 800), (1100, 100)], 1, false, 1160),
    (&[(1200, 1_600), (1100, 100)], 1, false, 1200),
    (&[(1200, 3_200), (1100, 100)], 1, false, 1200),
    (&[(1200, 100), (1100, 100)], 2, false, 1100),
    (&[(1200, 200), (1100, 100)], 2, false, 1100),
    (&[(1200, 400), (1100, 100)], 2, false, 1102),
    (&[(1200, 800), (1100, 100)], 2, false, 1110),
    (&[(1200, 1_600), (1100, 100)], 2, false, 1118),
    (&[(1200, 3_200), (1100, 100)], 2, false, 1127),
    (&[(1200, 100), (1100, 100)], 3, false, 1100),
    (&[(1200, 200), (1100, 100)], 3, false, 1100),
    (&[(1200, 400), (1100, 100)], 3, false, 1100),
    (&[(1200, 800), (1100, 100)], 3, false, 1100),
    (&[(1200, 1_600), (1100, 100)], 3, false, 1100),
    (&[(1200, 3_200), (1100, 100)], 3, false, 1100),
    (&[(1200, 100), (1100, 100)], 4, false, 1100),
    (&[(1200, 200), (1100, 100)], 4, false, 1100),
    (&[(1200, 400), (1100, 100)], 4, false, 1100),
    (&[(1200, 800), (1100, 100)], 4, false, 1100),
    (&[(1200, 1_600), (1100, 100)], 4, false, 1100),
    (&[(1200, 3_200), (1100, 100)], 4, false, 1100),
    (&[(1200, 100), (1100, 100)], 5, false, 1100),
    (&[(1200, 200), (1100, 100)], 5, false, 1100),
    (&[(1200, 400), (1100, 100)], 5, false, 1100),
    (&[(1200, 800), (1100, 100)], 5, false, 1100),
    (&[(1200, 1_600), (1100, 100)], 5, false, 1100),
    (&[(1200, 3_200), (1100, 100)], 5, false, 1100),
    (&[(4090, 1_000), (3707, 100)], 1, false, 3707),
    (&[(4090, 1_000), (3706, 100)], 1, false, 3706),
    (&[(4090, 1_000), (3705, 100)], 1, false, 4090),
    (&[(4090, 1_000), (2043, 100)], 1, false, 4090),
    (&[(4090, 1_000), (2042, 100)], 1, false, 4090),
    (&[(4090, 1_000), (2041, 100)], 1, false, 4090),
    (&[(4090, 1_000), (-5, 100)], 1, false, 4090),
    (&[(4090, 100), (20, 200)], 3, false, 4090),
    (&[(4090, 100), (20, 200)], 3, true, 4090),
    (&[(20, 100), (4090, 200)], 3, false, -6),
    (&[(20, 100), (4090, 200)], 3, true, -6),
    (&[(0, 100), (8192, 200)], 3, false, 0),
    (&[(0, 100), (8192, 200)], 3, true, 0),
    (&[(8192, 100), (0, 200)], 3, false, 8192),
    (&[(8192, 100), (0, 200)], 3, true, 8192),
    (&[(1500, 100), (1400, 200), (1300, 300)], 3, false, 1300),
    (&[(1500, 100), (1400, 200), (1300, 300)], 3, true, 1300),
    (
        &[(2000, 100), (1800, 200), (1900, 300), (1700, 400)],
        3,
        false,
        1700,
    ),
    (
        &[(2000, 100), (1800, 200), (1900, 300), (1700, 400)],
        3,
        true,
        1700,
    ),
    (&[(1000, 100), (1000, 200), (1001, 300)], 3, false, 1000),
    (&[(1000, 100), (1000, 200), (1001, 300)], 3, true, 1000),
    (
        &[(2000, 100), (1700, 200), (1800, 300), (1600, 400)],
        3,
        false,
        1600,
    ),
    (
        &[(2000, 100), (1700, 200), (1800, 300), (1600, 400)],
        3,
        true,
        1600,
    ),
    (&[(1200, 0), (1100, 0)], 1, false, 1200),
    (
        &[(1200, 2_000_000_000), (1100, 1_000_000_000)],
        4,
        false,
        1100,
    ),
    (
        &[(1200, 1_000_000_000), (1100, 2_000_000_000)],
        4,
        false,
        1100,
    ),
    (
        &[
            (1304, 383_545_569),
            (1067, 1_668_491_445),
            (1452, 2_070_050_526),
        ],
        0,
        true,
        1067,
    ),
    (
        &[
            (1398, 1_322_499_608),
            (974, 1_673_502_649),
            (709, 1_891_273_249),
        ],
        2,
        true,
        1398,
    ),
    (
        &[(2252, 859_897_790), (1541, 80_997_207), (1552, 181_718_930)],
        4,
        false,
        2252,
    ),
    (
        &[
            (2489, 230_840_938),
            (2094, 178_178_766),
            (2113, 1_055_789_581),
        ],
        5,
        false,
        2113,
    ),
    (
        &[
            (77, 292_128_902),
            (603, 1_696_913_792),
            (4084, 341_490_987),
            (1016, 840_758_531),
        ],
        0,
        true,
        -12,
    ),
    (
        &[
            (2314, 1_368_398_139),
            (3221, 1_545_688_288),
            (2450, 875_340_431),
            (2475, 1_977_068_617),
        ],
        2,
        true,
        2314,
    ),
    (
        &[
            (775, 691_725_562),
            (328, 1_072_429_490),
            (1084, 1_943_247_367),
            (545, 235_388_335),
        ],
        4,
        false,
        545,
    ),
    (
        &[
            (571, 124_410_100),
            (1264, 785_955_423),
            (444, 1_964_669_209),
            (555, 1_070_716_078),
        ],
        5,
        true,
        444,
    ),
    (
        &[
            (867, 1_889_866_402),
            (1586, 1_784_305_733),
            (960, 2_111_258_013),
            (896, 300_730_692),
            (1056, 2_103_952_712),
            (1119, 2_014_679_409),
            (1339, 590_591_591),
            (1441, 1_151_681_635),
        ],
        0,
        false,
        867,
    ),
    (
        &[
            (858, 1_656_319_770),
            (1280, 1_279_221_404),
            (985, 632_513_253),
            (1280, 1_175_251_271),
            (327, 1_962_230_328),
            (946, 1_776_403_967),
            (499, 1_778_461_388),
            (945, 418_586_531),
        ],
        2,
        false,
        499,
    ),
    (
        &[
            (4074, 1_766_465_146),
            (3712, 641_064_410),
            (123, 151_329_475),
            (3520, 536_814_323),
            (3540, 1_508_346_366),
            (3581, 1_920_827_218),
            (3890, 569_323_957),
            (76, 2_090_558_678),
        ],
        4,
        true,
        3520,
    ),
    (
        &[
            (238, 580_222_894),
            (1146, 1_139_138_399),
            (72, 318_670_041),
            (604, 421_245_877),
            (73, 627_339_639),
            (1006, 1_731_446_297),
            (585, 1_695_962_838),
            (195, 1_433_433_402),
        ],
        5,
        true,
        72,
    ),
    (
        &[
            (286, 1_060_706_745),
            (357, 200_665_221),
            (815, 1_531_553_654),
            (161, 1_293_848_186),
            (648, 196_089_439),
            (75, 1_349_494_201),
            (359, 9_757_678),
            (571, 306_231_657),
            (3922, 206_185_774),
            (3903, 517_551_834),
            (405, 920_006_720),
            (687, 359_662_319),
            (3976, 805_218_052),
            (839, 739_403_550),
            (291, 274_644_282),
            (4050, 890_169_243),
        ],
        0,
        true,
        -193,
    ),
    (
        &[
            (2027, 1_105_798_888),
            (1750, 1_670_481_021),
            (2804, 831_441_542),
            (2211, 567_094_607),
            (1940, 668_721_776),
            (2091, 940_499_709),
            (2376, 1_600_835_858),
            (2378, 1_248_348_595),
            (2301, 815_362_817),
            (2491, 624_026_029),
            (2267, 1_143_651_288),
            (2310, 1_781_162_376),
            (2551, 2_079_873_949),
            (2624, 336_173_685),
            (2552, 1_550_983_206),
            (2482, 1_323_227_231),
        ],
        2,
        true,
        1750,
    ),
    (
        &[
            (2441, 1_424_531_830),
            (1574, 1_326_705_524),
            (1662, 715_115_207),
            (2031, 975_247_163),
            (2229, 852_679_632),
            (2521, 1_383_436_785),
            (2204, 2_047_895_548),
            (2293, 486_949_359),
            (1905, 1_225_666_769),
            (2304, 787_927_908),
            (2385, 1_056_353_601),
            (2345, 237_384_027),
            (1365, 1_067_676_352),
            (2467, 1_239_328_229),
            (1591, 405_389_600),
            (2510, 989_975_920),
        ],
        4,
        false,
        1591,
    ),
    (
        &[
            (219, 376_277_963),
            (3582, 210_015_122),
            (3929, 284_908_892),
            (514, 1_117_327_878),
            (485, 289_133_922),
            (195, 1_009_475_715),
            (3429, 1_153_414_482),
            (3622, 1_846_882_023),
            (46, 270_107_089),
            (3894, 312_256_284),
            (337, 1_265_954_886),
            (219, 1_160_846_275),
            (3417, 1_521_721_023),
            (268, 504_145_711),
            (3881, 698_792_882),
            (3856, 1_072_506_925),
        ],
        5,
        true,
        -240,
    ),
];

#[test]
fn fine_delay_selection_matches_lifted_firmware_execution() {
    use wireless_mt7925::ftm::{FineDelayCandidate, select_fine_delay};
    for &(entries, mode, earliest_only, expected) in FINE_WEIGHT_CASES {
        let candidates: Vec<_> = entries
            .iter()
            .map(|&(delay, power)| FineDelayCandidate { delay, power })
            .collect();
        assert_eq!(
            select_fine_delay(&candidates, mode, earliest_only),
            Some(expected),
            "{entries:?}, mode {mode}, earliest-only {earliest_only}"
        );
    }
    assert_eq!(select_fine_delay(&[], 1, false), None);
    assert_eq!(
        select_fine_delay(&[FineDelayCandidate { delay: 0, power: 0 }; 17], 1, false),
        None
    );
}

#[test]
fn fine_candidate_decodes_delay_magnitude_and_sample_groups() {
    use wireless_mt7925::ftm::FineDelayCandidate;
    let candidate = FineDelayCandidate::from_engine_words([
        0x3ffd,
        0x374a_02ed,
        0x374a_02ed,
        0x374a_02ed,
        0x374a_02ed,
    ]);
    assert_eq!(candidate.delay, 3);
    assert_eq!(candidate.power, 19_393_124);
    assert_eq!(
        FineDelayCandidate::from_engine_words([0x2000, 0, 0, 0, 0]).delay,
        8192
    );
    assert_eq!(
        FineDelayCandidate::from_engine_words([0x1fff, 0, 0, 0, 0]).delay,
        8191
    );
}
