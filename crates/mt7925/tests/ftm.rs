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
    let mut unowned = context;
    unowned.exchange.scope.peer = None;
    assert_eq!(snapshot.observations(&unowned), Err(Error::Identity));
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
        0x56, 0x78, 0xaa, 0xbb,
    ];
    let prefix = TimingInput::decode(&bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(prefix.flags, 0x400);
    assert_eq!(prefix.code, 0xff);
    assert_eq!(prefix.metadata, 0x6655);
    assert_eq!(prefix.header, 0x8978);
    assert_eq!(prefix.address, ADDRESS);
    assert_eq!(prefix.optional, Some(0xbbaa));
    assert_eq!(prefix.input_ticks, 0xfffe_ffff_ffff);
    assert_eq!(prefix.timing_metadata, 0x7856_3412);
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
