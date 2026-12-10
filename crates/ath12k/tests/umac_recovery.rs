// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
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
        mailbox[4..8].copy_from_slice(&ack.request_word());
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

fn budget() -> Result<NonZeroU32, String> {
    NonZeroU32::new(100).ok_or_else(|| "budget".into())
}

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
        Pair::new(integrated, hybrid, budget()?).map_err(|e| format!("{e:?}"))?,
        Firmware::new([integrated, hybrid]),
    ))
}

fn advance(pair: &mut Pair, fw: &mut Firmware) -> Result<PairProgress, String> {
    pair.advance(fw, 0).map_err(|e| format!("{e:?}"))
}

#[test]
fn paired_recovery_waits_for_both_real_host_operations_before_acknowledgement() -> Result<(), String>
{
    let (mut pair, mut fw) = pair()?;
    let [a, b] = fw.members;
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert!(!pair.needs_observation_retry());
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
    assert!(pair.needs_observation_retry());
    fw.words[0][8..12].fill(0);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Pending);
    assert!(pair.needs_observation_retry());
    fw.words[1][8..12].fill(0);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Recovered);
    assert!(!pair.needs_observation_retry());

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
    Ok(())
}

#[test]
fn unsolicited_out_of_order_or_mixed_notifications_fault_without_writes() -> Result<(), String> {
    for requests in [[1, 0], [8, 8], [16, 8], [9, 0], [0, 0x8000_0000]] {
        let (mut pair, mut fw) = pair()?;
        fw.request(0, requests[0]);
        fw.request(1, requests[1]);
        let before = fw.words;
        assert_eq!(pair.advance(&mut fw, 0), Err(PairFailure::Protocol));
        assert_eq!(fw.events, []);
        assert_eq!(fw.words, before);
        fw.words = [recovery::initial_mailbox(); 2];
        assert_eq!(pair.advance(&mut fw, 0), Err(PairFailure::Faulted));
        assert_eq!(fw.events, []);
    }

    let (mut pair, mut fw) = pair()?;
    fw.request(0, 8);
    assert_eq!(advance(&mut pair, &mut fw)?, PairProgress::Started);
    fw.events.clear();
    fw.request(0, 1);
    fw.request(1, 2);
    assert_eq!(pair.advance(&mut fw, 0), Err(PairFailure::Protocol));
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
            pair.advance(&mut fw, 0),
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
        assert_eq!(pair.advance(&mut fw, 0), Err(PairFailure::Faulted));
        assert_eq!(fw.events.len(), count);
    }
    Ok(())
}

#[test]
fn terminal_invalidation_never_publishes_pending_recovery_work() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.request(0, 16);
    pair.invalidate();
    assert_eq!(pair.advance(&mut fw, 0), Err(PairFailure::Faulted));
    assert_eq!(fw.words[0][4..8], [16, 0, 0, 0]);
    assert_eq!(fw.events, []);
    assert!(Pair::new(fw.members[1], fw.members[0], budget()?).is_err());
    Ok(())
}

#[test]
fn asynchronous_publication_retains_original_start_and_deadline() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.publish_ready = [false, true];
    fw.request(1, 8);
    assert_eq!(pair.advance(&mut fw, 10), Ok(PairProgress::Pending));
    assert!(!pair.needs_observation_retry());
    let first = fw.attempts[0];
    let second = fw.attempts[1];
    assert_eq!(
        fw.events,
        [Event::Consume(fw.members[1]), Event::Start(second)]
    );
    let deadline = recovery::Deadline {
        waiting: recovery::Waiting::Publication,
        at_ms: 110,
    };
    assert_eq!(pair.deadline(), Some(deadline));
    assert_eq!(pair.advance(&mut fw, 109), Ok(PairProgress::Pending));
    assert_eq!(fw.attempts, [first, second, first]);
    assert_eq!(pair.deadline(), Some(deadline));
    fw.publish_ready[0] = true;
    assert_eq!(
        pair.advance(&mut fw, 110),
        Err(PairFailure::Timeout(deadline))
    );
    assert_eq!(fw.attempts, [first, second, first]);
    assert_eq!(pair.advance(&mut fw, 111), Err(PairFailure::Faulted));

    let (mut pair, mut fw) = self::pair()?;
    fw.publish_ready = [true, false];
    fw.request(0, 16);
    assert_eq!(pair.advance(&mut fw, 10), Ok(PairProgress::Pending));
    let first = fw.attempts[0];
    let second = fw.attempts[1];
    fw.request(0, 1); // First firmware reaches pre-reset before its peer.
    fw.publish_ready[1] = true;
    assert_eq!(pair.advance(&mut fw, 20), Ok(PairProgress::Started));
    assert_eq!(fw.attempts, [first, second, second]);
    assert_eq!(
        fw.events,
        [
            Event::Consume(fw.members[0]),
            Event::Start(first),
            Event::Start(second)
        ]
    );
    assert_eq!(
        pair.deadline(),
        Some(recovery::Deadline {
            waiting: recovery::Waiting::Stage(Stage::PreReset),
            at_ms: 120
        })
    );
    assert_eq!(pair.advance(&mut fw, 21), Ok(PairProgress::Pending));
    Ok(())
}

#[test]
fn unstable_sample_after_host_completion_never_replays_host_stage() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.unstable[1] = true;
    fw.request(0, 8);
    assert_eq!(pair.advance(&mut fw, 10), Ok(PairProgress::Pending));
    assert_eq!(fw.events, []);
    fw.unstable[1] = false;
    assert_eq!(pair.advance(&mut fw, 20), Ok(PairProgress::Started));
    fw.request(0, 1);
    fw.request(1, 1);
    fw.unstable_after_host = true;
    assert_eq!(
        pair.advance(&mut fw, 30),
        Ok(PairProgress::StageReady(Stage::PreReset))
    );
    let deadline = pair.deadline();
    assert_eq!(pair.advance(&mut fw, 40), Ok(PairProgress::Pending));
    assert!(pair.needs_observation_retry());
    assert_eq!(fw.permits.len(), 2);
    assert_eq!(fw.permits[0].serial(), fw.attempts[0].serial());
    assert_eq!(fw.permits[1].serial(), fw.attempts[1].serial());
    assert_eq!(pair.deadline(), deadline);
    assert_eq!(pair.advance(&mut fw, 50), Ok(PairProgress::Pending));
    fw.unstable[1] = false;
    assert_eq!(
        pair.advance(&mut fw, 60),
        Ok(PairProgress::Acknowledged(Stage::PreReset))
    );
    assert!(!pair.needs_observation_retry());
    assert_eq!(fw.permits.len(), 2);
    assert_eq!(
        pair.deadline(),
        Some(recovery::Deadline {
            waiting: recovery::Waiting::Stage(Stage::PostResetStart),
            at_ms: 160
        })
    );
    Ok(())
}

#[test]
fn host_and_firmware_share_original_stage_budget() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.request(0, 8);
    assert_eq!(pair.advance(&mut fw, 10), Ok(PairProgress::Started));
    fw.request(0, 1);
    fw.request(1, 1);
    assert_eq!(
        pair.advance(&mut fw, 109),
        Ok(PairProgress::StageReady(Stage::PreReset))
    );
    let deadline = recovery::Deadline {
        waiting: recovery::Waiting::Stage(Stage::PreReset),
        at_ms: 110,
    };
    assert_eq!(pair.deadline(), Some(deadline));
    assert_eq!(
        pair.advance(&mut fw, 110),
        Err(PairFailure::Timeout(deadline))
    );
    assert!(fw.permits.is_empty());
    assert!(fw.events.iter().all(|e| !matches!(e, Event::Ack(..))));
    Ok(())
}

#[test]
fn unstable_idle_observation_is_bounded_and_clock_cannot_regress() -> Result<(), String> {
    let (mut pair, mut fw) = pair()?;
    fw.unstable[0] = true;
    assert_eq!(pair.advance(&mut fw, 50), Ok(PairProgress::Pending));
    let deadline = recovery::Deadline {
        waiting: recovery::Waiting::Observation,
        at_ms: 150,
    };
    assert_eq!(pair.deadline(), Some(deadline));
    assert_eq!(pair.advance(&mut fw, 149), Ok(PairProgress::Pending));
    assert_eq!(
        pair.advance(&mut fw, 150),
        Err(PairFailure::Timeout(deadline))
    );
    assert!(fw.events.is_empty());
    let (mut pair, mut fw) = self::pair()?;
    assert_eq!(pair.advance(&mut fw, 5), Ok(PairProgress::Pending));
    fw.request(0, 16);
    assert_eq!(pair.advance(&mut fw, 4), Err(PairFailure::ClockRegression));
    assert!(fw.events.is_empty());
    Ok(())
}
