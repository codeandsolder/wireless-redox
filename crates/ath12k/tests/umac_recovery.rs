// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    htt::umac_recovery::{
        self as recovery, Error, Initiation, NotificationRoute, Setup, Stage, State,
    },
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

fn setup() -> Result<Setup, String> {
    let region = DmaRegion::new(0x12_3456_7800, 12).map_err(|e| format!("{e:?}"))?;
    Setup::new(BOOT, region, Chip::Qcn6432).map_err(|e| format!("{e:?}"))
}

#[test]
fn native_recovery_trial_uses_original_wal_command_without_teardown() {
    let payload = recovery::test_command(7);
    let words = payload
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .collect::<Vec<_>>();
    assert_eq!(
        words,
        [0x1f003, 0x0147_0010, 7, 0x48, 2, 0, 0x0010_0008, 0x28e, 1]
    );
}

#[test]
fn firmware_setup_has_original_five_words_and_initial_mailbox() -> Result<(), String> {
    let s = setup()?;
    assert_eq!(
        s.encode(),
        [
            0x21, 0, 0, 0, 7, 0, 0, 0, 12, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0,
        ]
    );
    assert_eq!(
        recovery::initial_mailbox(),
        [0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    Ok(())
}

#[test]
fn acknowledge_only_exact_pending_recovery_stage() -> Result<(), String> {
    let s = setup()?;
    let mut mailbox = recovery::initial_mailbox();
    for stage in [
        Stage::PreReset,
        Stage::PostResetStart,
        Stage::PostResetComplete,
    ] {
        let bit = stage as u32;
        mailbox[4..8].copy_from_slice(&bit.to_le_bytes());
        mailbox[8..12].fill(0);
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::Pending(stage));
        let ack = sample
            .acknowledgement(s, stage)
            .map_err(|e| format!("{e:?}"))?;
        mailbox[8..12].copy_from_slice(&ack.ack_word());
        mailbox[4..8]
            .copy_from_slice(&wireless_ath12k::htt::umac_recovery::Acknowledgement::request_word());
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::AwaitingFirmware(stage));
        assert_eq!(sample.acknowledgement(s, stage), Err(Error::NotPending));
        // Firmware, not the host, clears the acknowledgement.
        mailbox[8..12].fill(0);
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::Idle);
    }
    Ok(())
}

#[test]
fn reject_wrong_owner_or_ambiguous_request_without_erasing_notification() -> Result<(), String> {
    let s = setup()?;
    let mut mailbox = recovery::initial_mailbox();
    let wrong = BootIdentity {
        device: BOOT.device,
        generation: NonZeroU64::new(2).ok_or("generation")?,
    };
    assert_eq!(
        s.observe(wrong, s.region(), &mailbox),
        Err(Error::Ownership)
    );
    assert_eq!(
        s.observe(BOOT, s.region(), &mailbox[..8]),
        Err(Error::Extent)
    );
    for mask in [3_u32, 9, 17, 24, 0x8000_0001] {
        mailbox[4..8].copy_from_slice(&mask.to_le_bytes());
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.request(), mask);
        assert_eq!(sample.state(), State::Other);
        assert_eq!(
            sample.acknowledgement(s, Stage::PreReset),
            Err(Error::NotPending)
        );
    }
    mailbox[0] = 0;
    assert_eq!(s.observe(BOOT, s.region(), &mailbox), Err(Error::Magic));
    Ok(())
}

#[test]
fn recovery_mailbox_requires_original_aligned_extent() -> Result<(), String> {
    for (address, length) in [
        (0, 12),
        (0x1234_8001, 12),
        (0x1234_8004, 12),
        (0x1234_8000, 16),
    ] {
        let region = DmaRegion::new(address, length).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            Setup::new(BOOT, region, Chip::Qcn6432),
            Err(Error::Geometry)
        );
    }
    let s = setup()?;
    let other = DmaRegion::new(0x1234_9000, 12).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        s.observe(BOOT, other, &recovery::initial_mailbox()),
        Err(Error::Ownership)
    );
    Ok(())
}

#[test]
fn original_wave7_dedicated_ipc_routes_are_not_ordinary_msi() -> Result<(), String> {
    let integrated = NotificationRoute::new(Chip::Ipq5332);
    let hybrid = NotificationRoute::new(Chip::Qcn6432);
    assert_eq!((integrated.spi(), integrated.setup_data()), (419, 451));
    assert_eq!((hybrid.spi(), hybrid.setup_data()), (410, 7));
    assert_eq!(integrated.pcie_clear(), None);
    let clear = hybrid.pcie_clear().ok_or("missing QCN6432 W1C")?;
    assert_eq!((clear.address, clear.mask), (0x1800_0884, 0x100));
    assert!(clear.cleared(0x8000_0001));
    assert!(!clear.cleared(0x8000_0101));
    let region = DmaRegion::new(0x12_3456_7800, 12).map_err(|e| format!("{e:?}"))?;
    let setup = Setup::new(BOOT, region, Chip::Ipq5332).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        setup.encode(),
        [
            0x21, 0, 0, 0, 0xc3, 1, 0, 0, 12, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0
        ]
    );
    Ok(())
}

#[test]
fn original_initiation_events_are_not_stage_acknowledgements() -> Result<(), String> {
    let s = setup()?;
    for (mask, initiation) in [
        (8_u32, Initiation::UmacHang),
        (16, Initiation::TargetRecovery),
    ] {
        let mut mailbox = recovery::initial_mailbox();
        mailbox[4..8].copy_from_slice(&mask.to_le_bytes());
        let observation = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(observation.state(), State::Initiate(initiation));
        for stage in [
            Stage::PreReset,
            Stage::PostResetStart,
            Stage::PostResetComplete,
        ] {
            assert_eq!(
                observation.acknowledgement(s, stage),
                Err(Error::NotPending)
            );
        }
    }
    Ok(())
}

#[path = "support/umac_recovery.rs"]
mod recovery_fixture;

use recovery::{Pair, PairFailure, PairProgress};
use recovery_fixture::{Event, Firmware};

fn pair() -> Result<(Pair, Firmware), String> {
    let hybrid = setup()?;
    let integrated = Setup::new(
        BootIdentity {
            device: BOOT.device.saturating_add(1),
            ..BOOT
        },
        DmaRegion::new(0x12_3456_8800, 12).map_err(|e| format!("{e:?}"))?,
        Chip::Ipq5332,
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok((
        Pair::new(
            integrated,
            hybrid,
            core::num::NonZeroU64::new(100).ok_or("timeout")?,
        )
        .map_err(|e| format!("{e:?}"))?,
        Firmware::new([integrated, hybrid]),
    ))
}

fn advance(pair: &mut Pair, fw: &mut Firmware) -> Result<PairProgress, String> {
    pair.advance(fw).map_err(|e| format!("{e:?}"))
}

#[test]
fn paired_recovery_waits_for_both_real_host_operations_before_acknowledgement() -> Result<(), String>
{
    let (mut pair, mut fw) = pair()?;
    let [a, b] = fw.members;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert_eq!(fw.events, []);
    fw.request(1, 8);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
    assert_eq!(fw.events[0], Event::Consume(b));
    let [Event::Start(start_a), Event::Start(start_b)] = fw.events[1..3] else {
        return Err("missing paired starts".into());
    };
    assert_eq!(start_a.setup(), a);
    assert_eq!(start_b.setup(), b);
    assert_eq!(start_a.encode(), [0x22, 2, 0, 0]);
    assert_eq!(start_b.encode(), [0x22, 3, 0, 0]);
    assert_eq!(start_a.serial(), start_b.serial());
    assert_eq!(fw.words, [recovery::initial_mailbox(); 2]);

    for stage in [
        Stage::PreReset,
        Stage::PostResetStart,
        Stage::PostResetComplete,
    ] {
        fw.events.clear();
        // One target can reach the next stage before its peer consumes the
        // previous ACK. No host reset action is allowed yet.
        fw.words[0][8..12].fill(0);
        fw.request(0, stage as u32);
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
        assert_eq!(fw.events, []);
        fw.words[1][8..12].fill(0);
        fw.request(1, stage as u32);
        assert_eq!(
            advance(&mut pair, &mut fw)?,
            PairProgress::StageReady(stage)
        );
        assert_eq!(fw.events, []);
        fw.host_done = [true, false];
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
        assert_eq!(fw.events, [Event::Host(a, stage), Event::Host(b, stage)]);
        assert_eq!(fw.words[0][8..12], [0; 4]);
        assert_eq!(fw.words[1][8..12], [0; 4]);
        fw.host_done[1] = true;
        assert_eq!(
            advance(&mut pair, &mut fw)?,
            PairProgress::Acknowledged(stage)
        );
        assert_eq!(
            fw.events,
            [
                Event::Host(a, stage),
                Event::Host(b, stage),
                Event::Host(b, stage),
                Event::Ack(a, stage),
                Event::Ack(b, stage),
            ]
        );
        for words in fw.words {
            assert_eq!(words[4..8], [0; 4]);
            assert_eq!(words[8..12], (stage as u32).to_le_bytes());
        }
    }
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    fw.words[0][8..12].fill(0);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    fw.words[1][8..12].fill(0);
    let PairProgress::Recovered(completed) = advance(&mut pair, &mut fw)? else {
        return Err("missing paired readmission receipt".into());
    };
    assert!(completed.contains(a, b, start_a.serial()));
    assert!(completed.contains(b, a, start_a.serial()));
    assert!(!completed.contains(a, a, start_a.serial()));

    // Repeated recovery must come from another firmware initiation. It
    // uses a new serial and the actual new initiating member and reason.
    fw.events.clear();
    fw.request(0, 16);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
    assert_eq!(fw.events[0], Event::Consume(a));
    let [Event::Start(next_a), Event::Start(next_b)] = fw.events[1..3] else {
        return Err("missing second paired starts".into());
    };
    assert_eq!(next_a.encode(), [0x22, 1, 0, 0]);
    assert_eq!(next_b.encode(), [0x22, 0, 0, 0]);
    assert!(next_a.serial() > start_a.serial());
    assert_eq!(next_a.serial(), next_b.serial());
    assert!(!completed.contains(a, b, next_a.serial()));
    Ok(())
}

#[test]
fn unsolicited_out_of_order_or_mixed_notifications_fault_without_writes() -> Result<(), String> {
    for requests in [[1, 0], [8, 8], [16, 8], [9, 0], [0, 0x8000_0000]] {
        let (mut pair, mut fw) = pair()?;
        fw.request(0, requests[0]);
        fw.request(1, requests[1]);
        let before = fw.words;
        assert_eq!(pair.advance(&mut fw), Err(PairFailure::Protocol));
        assert_eq!(fw.events, []);
        assert_eq!(fw.words, before);
        fw.words = [recovery::initial_mailbox(); 2];
        assert_eq!(pair.advance(&mut fw), Err(PairFailure::Faulted));
        assert_eq!(fw.events, []);
    }

    let (mut pair, mut fw) = pair()?;
    fw.request(0, 8);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
    fw.events.clear();
    fw.request(0, 1);
    fw.request(1, 2);
    assert_eq!(pair.advance(&mut fw), Err(PairFailure::Protocol));
    assert_eq!(fw.events, []);
    Ok(())
}

#[test]
fn failed_host_stage_or_uncertain_ack_cannot_restart_or_acknowledge_other_member()
-> Result<(), String> {
    for fail_ack in [false, true] {
        let (mut pair, mut fw) = pair()?;
        let [a, b] = fw.members;
        fw.request(0, 8);
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
        fw.request(0, 1);
        fw.request(1, 1);
        assert_eq!(
            advance(&mut pair, &mut fw)?,
            PairProgress::StageReady(Stage::PreReset)
        );
        fw.events.clear();
        fw.fail = Some(if fail_ack {
            Event::Ack(a, Stage::PreReset)
        } else {
            Event::Host(b, Stage::PreReset)
        });
        assert_eq!(
            pair.advance(&mut fw),
            Err(PairFailure::Backend("injected failure"))
        );
        assert!(!fw.events.contains(&Event::Ack(b, Stage::PreReset)));
        assert_eq!(fw.words[1][4..8], [1, 0, 0, 0]);
        assert_eq!(fw.words[1][8..12], [0; 4]);
        if !fail_ack {
            assert!(!fw.events.contains(&Event::Ack(a, Stage::PreReset)));
        }
        let count = fw.events.len();
        fw.fail = None;
        assert_eq!(pair.advance(&mut fw), Err(PairFailure::Faulted));
        assert_eq!(fw.events.len(), count);
    }
    Ok(())
}

#[test]
fn terminal_invalidation_never_publishes_pending_recovery_work() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.request(0, 16);
    pair.invalidate();
    assert_eq!(pair.advance(&mut fw), Err(PairFailure::Faulted));
    assert_eq!(fw.words[0][4..8], [16, 0, 0, 0]);
    assert_eq!(fw.events, []);
    assert!(Pair::new(fw.members[1], fw.members[0], core::num::NonZeroU64::MIN).is_err());
    Ok(())
}

#[test]
fn asynchronous_publication_retains_exact_starts_and_original_deadline() -> Result<(), String> {
    for blocked in 0..2 {
        let (mut pair, mut fw) = pair()?;
        fw.request(1, 8);
        fw.now_ns = 5;
        fw.start_ready[blocked] = false;
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
        assert_eq!(pair.deadline_ns(), Some(105));
        let published = 1 - blocked;
        let original = fw.start_attempts[blocked];
        let published_start = fw.start_attempts[published];
        assert_eq!(
            fw.events,
            [Event::Consume(fw.members[1]), Event::Start(published_start)]
        );
        fw.request(published, Stage::PreReset as u32);
        fw.now_ns = 40;
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
        assert_eq!(fw.start_attempts.last(), Some(&original));
        assert_eq!(fw.events.len(), 2);
        fw.start_ready[blocked] = true;
        fw.now_ns = 60;
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
        assert_eq!(pair.deadline_ns(), Some(105));
        assert_eq!(
            fw.events,
            [
                Event::Consume(fw.members[1]),
                Event::Start(published_start),
                Event::Start(original)
            ]
        );
        fw.request(blocked, Stage::PreReset as u32);
        assert_eq!(
            advance(&mut pair, &mut fw)?,
            PairProgress::StageReady(Stage::PreReset)
        );
        assert_eq!(fw.permits, []);
        assert_eq!(
            advance(&mut pair, &mut fw)?,
            PairProgress::Acknowledged(Stage::PreReset)
        );
        assert_eq!(
            fw.permits,
            [
                (fw.members[0], Stage::PreReset, original.serial(), 105),
                (fw.members[1], Stage::PreReset, original.serial(), 105),
            ]
        );
        assert_eq!(pair.deadline_ns(), Some(160));
    }
    Ok(())
}

#[test]
fn unstable_samples_defer_without_repeating_completed_host_work() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.request(0, 8);
    fw.unstable[1] = true;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert_eq!(fw.events, []);
    assert_eq!(pair.deadline_ns(), Some(100));
    assert!(pair.needs_observation_retry());
    fw.unstable[1] = false;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
    fw.request(0, 1);
    fw.request(1, 1);
    fw.unstable[0] = true;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    fw.unstable[0] = false;
    assert_eq!(
        advance(&mut pair, &mut fw)?,
        PairProgress::StageReady(Stage::PreReset)
    );
    fw.events.clear();
    fw.unstable_after_host[1] = true;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert_eq!(
        fw.events,
        [
            Event::Host(fw.members[0], Stage::PreReset),
            Event::Host(fw.members[1], Stage::PreReset)
        ]
    );
    fw.unstable[1] = false;
    assert_eq!(
        advance(&mut pair, &mut fw)?,
        PairProgress::Acknowledged(Stage::PreReset)
    );
    assert_eq!(
        fw.events,
        [
            Event::Host(fw.members[0], Stage::PreReset),
            Event::Host(fw.members[1], Stage::PreReset),
            Event::Ack(fw.members[0], Stage::PreReset),
            Event::Ack(fw.members[1], Stage::PreReset),
        ]
    );
    Ok(())
}

#[test]
fn expired_or_regressed_clock_never_replays_or_acks() -> Result<(), String> {
    // All non-idle phases keep a bounded deadline, including final ACK
    // consumption and backpressure. In particular a timeout during a
    // host callback must not publish the ACK or invoke the other member.
    for phase in 0..5 {
        let (mut pair, mut fw) = pair()?;
        fw.request(0, 8);
        if phase == 0 {
            fw.start_ready[1] = false;
            assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
        } else {
            assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
            if phase >= 2 {
                for stage in [
                    Stage::PreReset,
                    Stage::PostResetStart,
                    Stage::PostResetComplete,
                ] {
                    for words in &mut fw.words {
                        words[8..12].fill(0);
                    }
                    fw.request(0, stage as u32);
                    fw.request(1, stage as u32);
                    assert_eq!(
                        advance(&mut pair, &mut fw)?,
                        PairProgress::StageReady(stage)
                    );
                    if phase == 2 {
                        break;
                    }
                    if phase == 3 {
                        fw.host_delay_ns = 100;
                        fw.events.clear();
                        assert_eq!(pair.advance(&mut fw), Err(PairFailure::Timeout));
                        assert_eq!(fw.events, [Event::Host(fw.members[0], stage)]);
                        break;
                    }
                    assert_eq!(
                        advance(&mut pair, &mut fw)?,
                        PairProgress::Acknowledged(stage)
                    );
                }
            }
        }
        if phase != 3 {
            fw.events.clear();
            fw.now_ns = pair.deadline_ns().ok_or("deadline")?;
            assert_eq!(pair.advance(&mut fw), Err(PairFailure::Timeout));
            assert_eq!(fw.events, []);
        }
        let count = fw.events.len();
        assert_eq!(pair.advance(&mut fw), Err(PairFailure::Faulted));
        assert_eq!(fw.events.len(), count);
    }
    let (mut pair, mut fw) = pair()?;
    fw.now_ns = 10;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    fw.now_ns = 9;
    fw.request(0, 8);
    assert_eq!(pair.advance(&mut fw), Err(PairFailure::Clock));
    assert_eq!(fw.events, []);
    Ok(())
}

#[test]
fn uncertain_second_publication_faults_without_replaying_first() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.request(1, 16);
    fw.start_ready[1] = false;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    let attempted = fw.start_attempts[1];
    fw.start_ready[1] = true;
    fw.fail = Some(Event::Start(attempted));
    assert_eq!(
        pair.advance(&mut fw),
        Err(PairFailure::Backend("injected failure"))
    );
    assert_eq!(
        fw.start_attempts,
        [fw.start_attempts[0], attempted, attempted]
    );
    let count = fw.events.len();
    fw.fail = None;
    assert_eq!(pair.advance(&mut fw), Err(PairFailure::Faulted));
    assert_eq!(fw.events.len(), count);
    Ok(())
}

#[test]
fn next_stage_budget_begins_before_first_ack_and_timeout_stops_second_ack() -> Result<(), String> {
    for ack_delay in [10, 100] {
        let (mut pair, mut fw) = pair()?;
        fw.request(0, 8);
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
        fw.request(0, 1);
        fw.request(1, 1);
        assert_eq!(
            advance(&mut pair, &mut fw)?,
            PairProgress::StageReady(Stage::PreReset)
        );
        fw.now_ns = 20;
        fw.ack_delay_ns = ack_delay;
        fw.events.clear();
        if ack_delay == 10 {
            assert_eq!(
                advance(&mut pair, &mut fw)?,
                PairProgress::Acknowledged(Stage::PreReset)
            );
            assert_eq!(pair.deadline_ns(), Some(120));
            assert_eq!(fw.now_ns, 40);
        } else {
            assert_eq!(pair.advance(&mut fw), Err(PairFailure::Timeout));
            assert_eq!(
                fw.events,
                [
                    Event::Host(fw.members[0], Stage::PreReset),
                    Event::Host(fw.members[1], Stage::PreReset),
                    Event::Ack(fw.members[0], Stage::PreReset),
                ]
            );
            assert_eq!(fw.words[1][4..8], [1, 0, 0, 0]);
            assert_eq!(fw.words[1][8..12], [0; 4]);
        }
    }
    Ok(())
}

#[test]
fn unstable_idle_is_bounded_and_stable_idle_releases_budget() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.unstable[0] = true;
    fw.now_ns = 5;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert_eq!(pair.deadline_ns(), Some(105));
    assert!(pair.needs_observation_retry());
    fw.now_ns = 50;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert_eq!(pair.deadline_ns(), Some(105));
    fw.unstable[0] = false;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert_eq!(pair.deadline_ns(), None);
    assert!(!pair.needs_observation_retry());
    fw.unstable[1] = true;
    fw.now_ns = 200;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    fw.now_ns = 299;
    fw.unstable[1] = false;
    fw.request(1, 8);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
    assert_eq!(pair.deadline_ns(), Some(300));
    let events = fw.events.clone();
    fw.now_ns = 300;
    assert_eq!(pair.advance(&mut fw), Err(PairFailure::Timeout));
    assert_eq!(fw.events, events);
    assert!(!pair.needs_observation_retry());
    Ok(())
}

#[test]
fn peer_stage_is_revalidated_after_each_host_operation() -> Result<(), String> {
    for changed in 0..2 {
        let (mut pair, mut fw) = pair()?;
        fw.request(0, 8);
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
        fw.request(0, 1);
        fw.request(1, 1);
        assert_eq!(
            advance(&mut pair, &mut fw)?,
            PairProgress::StageReady(Stage::PreReset)
        );
        fw.events.clear();
        fw.request_after_host = Some((0, changed, 2));
        assert_eq!(pair.advance(&mut fw), Err(PairFailure::Protocol));
        assert_eq!(fw.events, [Event::Host(fw.members[0], Stage::PreReset)]);
        assert_eq!(pair.advance(&mut fw), Err(PairFailure::Faulted));
    }
    Ok(())
}

#[test]
fn unstable_between_members_defers_peer_without_repeating_completed_work() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.request(0, 8);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
    fw.request(0, 1);
    fw.request(1, 1);
    assert_eq!(
        advance(&mut pair, &mut fw)?,
        PairProgress::StageReady(Stage::PreReset)
    );
    fw.events.clear();
    fw.unstable_after_host[0] = true;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert_eq!(fw.events, [Event::Host(fw.members[0], Stage::PreReset)]);
    assert!(pair.needs_observation_retry());
    fw.unstable[0] = false;
    assert_eq!(
        advance(&mut pair, &mut fw)?,
        PairProgress::Acknowledged(Stage::PreReset)
    );
    assert_eq!(
        fw.events,
        [
            Event::Host(fw.members[0], Stage::PreReset),
            Event::Host(fw.members[1], Stage::PreReset),
            Event::Ack(fw.members[0], Stage::PreReset),
            Event::Ack(fw.members[1], Stage::PreReset)
        ]
    );
    Ok(())
}

#[test]
fn upper_command_topology_remains_closed_until_both_final_acks() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.command_admission = Some(
        fw.members
            .map(|member| recovery::CommandAdmission::new(member.boot())),
    );
    let mut previous = None;
    for _ in 0..2 {
        assert!(
            fw.command_admission
                .as_ref()
                .ok_or("missing gates")?
                .iter()
                .all(recovery::CommandAdmission::open)
        );
        fw.request(0, 8);
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
        for stage in [
            Stage::PreReset,
            Stage::PostResetStart,
            Stage::PostResetComplete,
        ] {
            for member in 0..2 {
                fw.words[member][8..12].fill(0);
                fw.request(member, stage as u32);
            }
            assert_eq!(
                advance(&mut pair, &mut fw)?,
                PairProgress::StageReady(stage)
            );
            fw.host_done = [true, false];
            assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
            for gate in fw.command_admission.as_mut().ok_or("missing gates")? {
                assert!(!gate.open());
                if let Some(stale) = previous {
                    assert_eq!(gate.resume(stale), Err(Error::Ownership));
                    assert!(!gate.open());
                }
            }
            fw.host_done[1] = true;
            assert_eq!(
                advance(&mut pair, &mut fw)?,
                PairProgress::Acknowledged(stage)
            );
        }
        // One firmware final ACK is not sufficient to reopen either
        // original interface/peer namespace.
        fw.words[0][8..12].fill(0);
        assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
        assert!(
            fw.command_admission
                .as_ref()
                .ok_or("missing gates")?
                .iter()
                .all(|gate| !gate.open())
        );
        fw.words[1][8..12].fill(0);
        let PairProgress::Recovered(completed) = advance(&mut pair, &mut fw)? else {
            return Err("missing final paired receipt".into());
        };
        for gate in fw.command_admission.as_mut().ok_or("missing gates")? {
            gate.resume(completed).map_err(|e| format!("{e:?}"))?;
            assert!(gate.open());
            assert_eq!(gate.resume(completed), Err(Error::Ownership));
        }
        previous = Some(completed);
    }
    Ok(())
}
