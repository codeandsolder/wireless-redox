// SPDX-License-Identifier: GPL-2.0-only
//! Drive the real firmware Pair and its actual host stage sequencing.

use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    htt::{
        umac_host::{Operations, Progress, Sequence},
        umac_recovery::{
            Acknowledgement, Observation, Pair, PairOps, PairProgress, Setup, Stage, StagePermit,
            Start,
        },
    },
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

#[path = "support/umac_recovery.rs"]
mod recovery_fixture;
use recovery_fixture::{Event, Firmware};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Join,
    Pre(usize),
    Drain,
    Disable(usize),
    Detached(usize),
    Exclude(usize, u64),
    VerifyExcluded,
    Published(usize),
    Reconcile(usize, u64),
    Local(usize),
    Restore(usize, u64),
    Repopulate(usize),
    Reo(usize),
    Peers(usize),
    VerifyRetained,
    Complete(usize),
    Resume,
}

struct Host {
    members: [Setup; 2],
    now: u64,
    steps: Vec<Step>,
    blocked: Option<(Step, Option<u64>)>,
    fail: Option<Step>,
    delay: Option<(Step, u64)>,
    drained: bool,
    ready: [u64; 2],
    held: [bool; 2],
    lose_after: Option<(Step, usize)>,
}

impl Host {
    fn index(&self, permit: &StagePermit) -> Result<usize, &'static str> {
        self.members
            .iter()
            .position(|&s| s == permit.setup())
            .filter(|&i| self.members[1 - i] == permit.peer())
            .ok_or("foreign member")
    }

    fn perform(&mut self, step: Step) -> Result<(), &'static str> {
        self.steps.push(step);
        if let Some((after, member)) = self.lose_after
            && after == step
        {
            self.held[member] = false;
        }
        if self.fail == Some(step) {
            return Err("uncertain physical operation");
        }
        if let Some((delayed, now)) = self.delay
            && delayed == step
        {
            self.now = now;
        }
        Ok(())
    }

    fn progress<T>(&mut self, step: Step, value: T) -> Result<Progress<T>, &'static str> {
        self.perform(step)?;
        Ok(match self.blocked {
            Some((blocked, wake)) if blocked == step => {
                wake.map_or(Progress::AwaitEvent, Progress::WakeAt)
            }
            _ => Progress::Complete(value),
        })
    }

    fn count(&self, step: Step) -> usize {
        self.steps.iter().filter(|&&s| s == step).count()
    }
}

impl Operations for Host {
    type Error = &'static str;

    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        Ok(self.now)
    }
    fn join(&mut self, _: &StagePermit) -> Result<(), Self::Error> {
        self.perform(Step::Join)
    }
    fn pre_reset(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error> {
        self.progress(Step::Pre(self.index(permit)?), ())
    }
    fn drained(&mut self, _: &StagePermit) -> Result<bool, Self::Error> {
        self.perform(Step::Drain)?;
        Ok(self.drained)
    }
    fn disable(&mut self, permit: &StagePermit) -> Result<Progress<u64>, Self::Error> {
        let i = self.index(permit)?;
        self.progress(Step::Disable(i), self.ready[i])
    }
    fn retire_detached(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error> {
        self.progress(Step::Detached(self.index(permit)?), ())
    }
    fn exclude(&mut self, permit: &StagePermit, ready: u64) -> Result<Progress<()>, Self::Error> {
        assert!(self.now >= ready);
        let index = self.index(permit)?;
        let progress = self.progress(Step::Exclude(index, ready), ())?;
        if progress == Progress::Complete(()) {
            self.held[index] = true;
        }
        Ok(progress)
    }
    fn verify_excluded(&mut self, permit: &StagePermit, ready: u64) -> Result<(), Self::Error> {
        self.index(permit)?;
        assert!(self.now >= ready);
        self.perform(Step::VerifyExcluded)?;
        if self.held != [true; 2] {
            return Err("physical exclusion lost");
        }
        Ok(())
    }
    fn retire_published(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error> {
        self.progress(Step::Published(self.index(permit)?), ())
    }
    fn reconcile(&mut self, permit: &StagePermit, ready: u64) -> Result<Progress<()>, Self::Error> {
        assert!(self.now >= ready);
        self.progress(Step::Reconcile(self.index(permit)?, ready), ())
    }
    fn reconcile_local(&mut self, permit: &StagePermit) -> Result<(), Self::Error> {
        self.perform(Step::Local(self.index(permit)?))
    }
    fn restore(&mut self, permit: &StagePermit, ready: u64) -> Result<Progress<()>, Self::Error> {
        self.progress(Step::Restore(self.index(permit)?, ready), ())
    }
    fn repopulate(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error> {
        self.progress(Step::Repopulate(self.index(permit)?), ())
    }
    fn reconcile_reo(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error> {
        self.progress(Step::Reo(self.index(permit)?), ())
    }
    fn restore_peers(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error> {
        self.progress(Step::Peers(self.index(permit)?), ())
    }
    fn verify_retained(&mut self, permit: &StagePermit) -> Result<(), Self::Error> {
        assert_eq!(permit.stage(), Stage::PostResetComplete);
        self.perform(Step::VerifyRetained)
    }
    fn complete(&mut self, permit: &StagePermit) -> Result<Progress<()>, Self::Error> {
        self.progress(Step::Complete(self.index(permit)?), ())
    }
    fn resume(&mut self, _: &StagePermit) -> Result<(), Self::Error> {
        self.perform(Step::Resume)
    }
}

struct Fixture {
    fw: Firmware,
    host: Host,
    sequence: Sequence,
    wake: Option<u64>,
    defer_reset_ack: bool,
    reset_done: [bool; 2],
}

impl PairOps for Fixture {
    type Error = String;

    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        self.fw.now_ns().map_err(str::to_owned)
    }
    fn observe(&mut self, setup: Setup) -> Result<Option<Observation>, Self::Error> {
        self.fw.observe(setup).map_err(str::to_owned)
    }
    fn consume_initiation(&mut self, observation: Observation) -> Result<(), Self::Error> {
        self.fw
            .consume_initiation(observation)
            .map_err(str::to_owned)
    }
    fn publish_start(&mut self, start: Start) -> Result<bool, Self::Error> {
        self.fw.publish_start(start).map_err(str::to_owned)
    }
    fn host_stage(&mut self, permit: &StagePermit) -> Result<bool, Self::Error> {
        self.host.now = self.fw.now_ns;
        let progress = self.sequence.advance(permit, &mut self.host);
        self.fw.now_ns = self.host.now;
        let progress = progress.map_err(|e| format!("{e:?}"))?;
        if let Some(ns) = progress.wake_ns {
            self.wake = Some(self.wake.map_or(ns, |old| old.min(ns)));
        }
        if permit.stage() == Stage::PostResetStart && progress.complete {
            self.reset_done[self.host.index(permit).map_err(str::to_owned)?] = true;
            if self.defer_reset_ack && self.reset_done == [true; 2] {
                self.fw.unstable[0] = true;
            }
        }
        Ok(progress.complete)
    }
    fn verify_host_ready(&mut self, permit: &StagePermit) -> Result<(), Self::Error> {
        self.host.now = self.fw.now_ns;
        let result = self.sequence.verify_ready(permit, &mut self.host);
        self.fw.now_ns = self.host.now;
        result.map_err(|e| format!("{e:?}"))
    }
    fn acknowledge(&mut self, ack: Acknowledgement) -> Result<(), Self::Error> {
        self.fw.acknowledge(ack).map_err(str::to_owned)
    }
}

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

fn fixture() -> Result<(Pair, Fixture), String> {
    let a = check(Setup::new(
        BootIdentity {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        check(DmaRegion::new(0x1234_8000, 12))?,
        Chip::Ipq5332,
    ))?;
    let b = check(Setup::new(
        BootIdentity {
            device: NonZeroU64::MIN.saturating_add(1),
            generation: NonZeroU64::MIN,
        },
        check(DmaRegion::new(0x1234_9000, 12))?,
        Chip::Qcn6432,
    ))?;
    let members = [a, b];
    Ok((
        check(Pair::new(a, b, NonZeroU64::MIN.saturating_add(999)))?,
        Fixture {
            fw: Firmware::new(members),
            host: Host {
                members,
                now: 0,
                steps: Vec::new(),
                blocked: None,
                fail: None,
                delay: None,
                drained: true,
                ready: [20, 40],
                held: [false; 2],
                lose_after: None,
            },
            sequence: Sequence::default(),
            wake: None,
            defer_reset_ack: false,
            reset_done: [false; 2],
        },
    ))
}

impl Fixture {
    fn advance(&mut self, pair: &mut Pair) -> Result<PairProgress, String> {
        self.wake = None;
        check(pair.advance(self))
    }

    fn request(&mut self, pair: &mut Pair, stage: Stage) -> Result<(), String> {
        for i in 0..2 {
            self.fw.words[i][8..12].fill(0);
            self.fw.request(i, stage as u32);
        }
        assert_eq!(self.advance(pair)?, PairProgress::StageReady(stage));
        Ok(())
    }

    fn acknowledge_stage(&mut self, pair: &mut Pair, stage: Stage) -> Result<(), String> {
        for _ in 0..16 {
            match self.advance(pair)? {
                PairProgress::Acknowledged(actual) if actual == stage => return Ok(()),
                PairProgress::Pending if self.wake.is_some_and(|ns| ns <= self.fw.now_ns) => {
                    for words in self.fw.words {
                        assert_eq!(words[8..12], [0; 4]);
                    }
                }
                progress => {
                    return Err(format!(
                        "stage {stage:?} unexpectedly {progress:?}, wake {:?}",
                        self.wake
                    ));
                }
            }
        }
        Err(format!("stage {stage:?} did not finish"))
    }

    fn assert_pending(&mut self, pair: &mut Pair) -> Result<(), String> {
        assert_eq!(self.advance(pair)?, PairProgress::Pending);
        for words in self.fw.words {
            assert_eq!(words[8..12], [0; 4]);
        }
        Ok(())
    }
}

#[test]
fn paired_host_sequence_never_crosses_a_partial_barrier() -> Result<(), String> {
    let (mut pair, mut f) = fixture()?;
    f.fw.request(0, 8);
    assert_eq!(f.advance(&mut pair)?, PairProgress::Started);
    f.request(&mut pair, Stage::PreReset)?;
    f.host.blocked = Some((Step::Pre(1), Some(7)));
    f.host.drained = false;
    f.assert_pending(&mut pair)?;
    f.assert_pending(&mut pair)?;
    assert_eq!(f.wake, Some(7));
    assert_eq!(
        f.host.steps,
        [Step::Join, Step::Pre(0), Step::Pre(1), Step::Pre(1)]
    );
    f.host.blocked = None;
    f.assert_pending(&mut pair)?;
    assert_eq!(f.host.count(Step::Join), 1);
    assert_eq!(f.host.count(Step::Pre(0)), 1);
    f.host.drained = true;
    f.acknowledge_stage(&mut pair, Stage::PreReset)?;

    restore_pair(&mut pair, &mut f)?;
    finish_recovery(&mut pair, &mut f)
}

fn restore_pair(pair: &mut Pair, f: &mut Fixture) -> Result<(), String> {
    f.request(pair, Stage::PostResetStart)?;
    f.host.blocked = Some((Step::Disable(1), None));
    f.assert_pending(pair)?;
    assert_eq!(f.host.count(Step::Disable(0)), 1);
    assert_eq!(f.host.count(Step::Reconcile(0, 20)), 0);
    f.host.blocked = None;
    f.assert_pending(pair)?;
    f.assert_pending(pair)?;
    assert_eq!(f.wake, Some(40));
    f.fw.now_ns = 39;
    f.assert_pending(pair)?;
    assert_eq!(f.wake, Some(40));
    assert!(
        !f.host
            .steps
            .iter()
            .any(|s| matches!(s, Step::Reconcile(..) | Step::Restore(..) | Step::Reo(_)))
    );

    f.fw.now_ns = 40;
    f.host.blocked = Some((Step::Detached(1), None));
    f.assert_pending(pair)?;
    assert!(!f.host.steps.iter().any(|s| matches!(
        s,
        Step::Reconcile(..) | Step::Local(_) | Step::Restore(..) | Step::Reo(_)
    )));
    f.host.blocked = Some((Step::Exclude(1, 40), None));
    f.assert_pending(pair)?;
    f.assert_pending(pair)?;
    assert_eq!(f.host.count(Step::Exclude(0, 40)), 1);
    assert!(
        !f.host
            .steps
            .iter()
            .any(|s| matches!(s, Step::Published(_) | Step::Reconcile(..)))
    );
    f.host.blocked = Some((Step::Published(1), None));
    f.assert_pending(pair)?;
    f.assert_pending(pair)?;
    assert_eq!(f.host.count(Step::Published(0)), 1);
    assert!(
        !f.host
            .steps
            .iter()
            .any(|s| matches!(s, Step::Reconcile(..) | Step::Local(_) | Step::Restore(..)))
    );
    f.host.blocked = Some((Step::Reconcile(1, 40), None));
    f.assert_pending(pair)?;
    assert!(
        !f.host
            .steps
            .iter()
            .any(|s| matches!(s, Step::Local(_) | Step::Restore(..) | Step::Reo(_)))
    );
    f.host.blocked = Some((Step::Restore(1, 40), None));
    f.assert_pending(pair)?;
    f.assert_pending(pair)?;
    assert!(!f.host.steps.iter().any(|s| matches!(s, Step::Reo(_))));
    f.host.blocked = Some((Step::Repopulate(0), None));
    f.assert_pending(pair)?;
    f.assert_pending(pair)?;
    assert_eq!(f.host.count(Step::Restore(0, 40)), 1);
    assert_eq!(f.host.count(Step::Reconcile(0, 40)), 1);
    assert!(
        !f.host
            .steps
            .iter()
            .any(|s| matches!(s, Step::Reo(_) | Step::Peers(_)))
    );
    f.host.blocked = Some((Step::Reo(0), None));
    f.assert_pending(pair)?;
    f.assert_pending(pair)?;
    assert_eq!(f.host.count(Step::Repopulate(1)), 1);
    assert_eq!(f.host.count(Step::Reo(1)), 1);
    assert!(!f.host.steps.iter().any(|s| matches!(s, Step::Peers(_))));
    f.host.blocked = Some((Step::Peers(1), None));
    f.assert_pending(pair)?;
    f.assert_pending(pair)?;
    assert_eq!(f.host.count(Step::Peers(0)), 1);
    assert_eq!(f.host.count(Step::Reo(1)), 1);
    f.host.blocked = None;
    f.acknowledge_stage(pair, Stage::PostResetStart)?;
    assert_eq!(f.host.count(Step::Peers(0)), 1);

    Ok(())
}

fn finish_recovery(pair: &mut Pair, f: &mut Fixture) -> Result<(), String> {
    f.request(pair, Stage::PostResetComplete)?;
    assert_eq!(f.host.count(Step::VerifyRetained), 0);
    f.host.blocked = Some((Step::Complete(1), None));
    f.assert_pending(pair)?;
    assert_eq!(f.host.count(Step::Resume), 0);
    assert_eq!(f.host.count(Step::VerifyRetained), 1);
    let verification = f
        .host
        .steps
        .iter()
        .position(|step| *step == Step::VerifyRetained)
        .ok_or("missing retained verification")?;
    assert!(
        f.host.steps[..verification]
            .iter()
            .all(|step| !matches!(step, Step::Complete(_) | Step::Resume))
    );
    f.host.blocked = None;
    f.acknowledge_stage(pair, Stage::PostResetComplete)?;
    assert_eq!(f.host.count(Step::Complete(0)), 1);
    assert_eq!(f.host.count(Step::VerifyRetained), 1);
    assert_eq!(f.host.count(Step::Resume), 1);
    f.fw.words[0][8..12].fill(0);
    assert_eq!(f.advance(pair)?, PairProgress::Pending);
    f.fw.words[1][8..12].fill(0);
    assert!(matches!(f.advance(pair)?, PairProgress::Recovered(_)));
    check(f.sequence.recovered())?;

    // A genuinely new firmware initiation can re-use these same owners.
    f.fw.request(1, 16);
    assert_eq!(f.advance(pair)?, PairProgress::Started);
    f.request(pair, Stage::PreReset)?;
    f.acknowledge_stage(pair, Stage::PreReset)?;
    assert_eq!(f.host.count(Step::Join), 2);
    Ok(())
}

#[test]
fn uncertain_restore_never_replays_or_acknowledges_the_other_member() -> Result<(), String> {
    let (mut pair, mut f) = fixture()?;
    f.fw.request(0, 8);
    assert_eq!(f.advance(&mut pair)?, PairProgress::Started);
    f.request(&mut pair, Stage::PreReset)?;
    f.acknowledge_stage(&mut pair, Stage::PreReset)?;
    f.request(&mut pair, Stage::PostResetStart)?;
    f.assert_pending(&mut pair)?;
    f.fw.now_ns = 40;
    f.host.fail = Some(Step::Restore(0, 40));
    let mut failed = false;
    for _ in 0..16 {
        match f.advance(&mut pair) {
            Err(error) => {
                assert!(error.contains("uncertain physical operation"), "{error}");
                failed = true;
                break;
            }
            Ok(PairProgress::Pending) => {
                assert!(f.wake.is_some_and(|ns| ns <= f.fw.now_ns));
                assert!(f.fw.words.iter().all(|words| words[8..12] == [0; 4]));
            }
            Ok(progress) => {
                return Err(format!(
                    "failed restore unexpectedly advanced: {progress:?}"
                ));
            }
        }
    }
    assert!(failed);
    assert_eq!(f.host.count(Step::Restore(0, 40)), 1);
    let before = f.host.steps.clone();
    assert!(f.advance(&mut pair).is_err());
    assert_eq!(f.host.steps, before);
    assert!(!f.host.steps.iter().any(|s| matches!(
        s,
        Step::Repopulate(_)
            | Step::Reo(_)
            | Step::Peers(_)
            | Step::VerifyRetained
            | Step::Complete(_)
            | Step::Resume
    )));
    assert!(
        !f.fw
            .events
            .iter()
            .any(|e| matches!(e, Event::Ack(_, Stage::PostResetStart)))
    );
    assert!(f.sequence.recovered().is_err());
    Ok(())
}

#[test]
fn host_clock_is_checked_between_operations_not_just_firmware_passes() -> Result<(), String> {
    for (initial, after) in [(0, 1000), (10, 9)] {
        let (mut pair, mut f) = fixture()?;
        f.fw.now_ns = initial;
        f.fw.request(0, 8);
        assert_eq!(f.advance(&mut pair)?, PairProgress::Started);
        f.request(&mut pair, Stage::PreReset)?;
        f.host.delay = Some((Step::Join, after));
        assert!(f.advance(&mut pair).is_err());
        assert_eq!(f.host.steps, [Step::Join]);
        assert!(!f.fw.events.iter().any(|e| matches!(e, Event::Ack(..))));
        assert!(f.advance(&mut pair).is_err());
    }
    Ok(())
}

#[test]
fn unavailable_retained_pair_configuration_never_reopens_a_service_or_acks() -> Result<(), String> {
    let (mut pair, mut f) = fixture()?;
    f.fw.request(0, 8);
    assert_eq!(f.advance(&mut pair)?, PairProgress::Started);
    f.request(&mut pair, Stage::PreReset)?;
    f.acknowledge_stage(&mut pair, Stage::PreReset)?;
    f.request(&mut pair, Stage::PostResetStart)?;
    f.fw.now_ns = 40;
    f.acknowledge_stage(&mut pair, Stage::PostResetStart)?;
    f.request(&mut pair, Stage::PostResetComplete)?;
    f.host.fail = Some(Step::VerifyRetained);
    assert!(f.advance(&mut pair).is_err());
    assert_eq!(f.host.count(Step::VerifyRetained), 1);
    assert!(
        !f.host
            .steps
            .iter()
            .any(|step| matches!(step, Step::Complete(_) | Step::Resume))
    );
    assert!(
        !f.fw
            .events
            .iter()
            .any(|event| matches!(event, Event::Ack(_, Stage::PostResetComplete)))
    );
    let before = f.host.steps.clone();
    assert!(f.advance(&mut pair).is_err());
    assert_eq!(f.host.steps, before);
    assert!(f.sequence.recovered().is_err());
    Ok(())
}

#[test]
fn loss_of_either_original_exclusion_prevents_retiring_more_owners() -> Result<(), String> {
    for lost in [0, 1] {
        let (mut pair, mut f) = fixture()?;
        f.fw.request(0, 8);
        assert_eq!(f.advance(&mut pair)?, PairProgress::Started);
        f.request(&mut pair, Stage::PreReset)?;
        f.acknowledge_stage(&mut pair, Stage::PreReset)?;
        f.request(&mut pair, Stage::PostResetStart)?;
        f.fw.now_ns = 40;

        // Both initial exclusions were observed. One is lost during
        // the first actual transfer, before the next member may retire.
        f.host.lose_after = Some((Step::Published(1), lost));
        let mut failure = None;
        for _ in 0..16 {
            match f.advance(&mut pair) {
                Err(error) => {
                    failure = Some(error);
                    break;
                }
                Ok(PairProgress::Pending) => {}
                Ok(other) => return Err(format!("unexpected {other:?}")),
            }
        }
        assert!(failure.is_some_and(|error| error.contains("physical exclusion lost")));
        assert_eq!(f.host.count(Step::Published(1)), 1);
        assert_eq!(f.host.count(Step::Published(0)), 0);
        assert!(
            !f.host
                .steps
                .iter()
                .any(|s| matches!(s, Step::Reconcile(..) | Step::Restore(..)))
        );
        assert!(
            !f.fw
                .events
                .iter()
                .any(|e| matches!(e, Event::Ack(_, Stage::PostResetStart)))
        );
        let before = f.host.steps.clone();
        f.host.held = [true; 2];
        assert!(f.advance(&mut pair).is_err());
        assert_eq!(f.host.steps, before);
    }
    Ok(())
}

#[test]
fn lost_exclusion_while_reconstruction_is_pending_is_not_reacquired() -> Result<(), String> {
    let (mut pair, mut f) = fixture()?;
    f.fw.request(0, 8);
    assert_eq!(f.advance(&mut pair)?, PairProgress::Started);
    f.request(&mut pair, Stage::PreReset)?;
    f.acknowledge_stage(&mut pair, Stage::PreReset)?;
    f.request(&mut pair, Stage::PostResetStart)?;
    f.fw.now_ns = 40;
    f.host.blocked = Some((Step::Restore(0, 40), None));
    for _ in 0..16 {
        f.assert_pending(&mut pair)?;
        if f.host.count(Step::Restore(0, 40)) != 0 {
            break;
        }
    }
    assert_eq!(f.host.count(Step::Restore(0, 40)), 1);
    f.host.held[1] = false;
    f.host.blocked = None;
    let error = f.advance(&mut pair).err().ok_or("lost fence accepted")?;
    assert!(error.contains("physical exclusion lost"));
    assert_eq!(f.host.count(Step::Restore(0, 40)), 1);
    assert_eq!(f.host.count(Step::Exclude(0, 40)), 1);
    assert_eq!(f.host.count(Step::Exclude(1, 40)), 1);
    assert!(
        !f.host
            .steps
            .iter()
            .any(|s| matches!(s, Step::Repopulate(_) | Step::Reo(_) | Step::Peers(_)))
    );
    assert!(
        !f.fw
            .events
            .iter()
            .any(|e| matches!(e, Event::Ack(_, Stage::PostResetStart)))
    );
    Ok(())
}

#[test]
fn deferred_ack_rechecks_both_physical_exclusions_without_replaying_restore() -> Result<(), String>
{
    for lost in [None, Some(0), Some(1)] {
        let (mut pair, mut f) = fixture()?;
        f.fw.request(0, 8);
        assert_eq!(f.advance(&mut pair)?, PairProgress::Started);
        f.request(&mut pair, Stage::PreReset)?;
        f.acknowledge_stage(&mut pair, Stage::PreReset)?;
        f.request(&mut pair, Stage::PostResetStart)?;
        f.fw.now_ns = 40;
        f.defer_reset_ack = true;
        for _ in 0..16 {
            f.assert_pending(&mut pair)?;
            if f.fw.unstable[0] {
                break;
            }
        }
        assert_eq!(f.reset_done, [true; 2]);
        assert!(f.fw.unstable[0]);
        let before = f.host.steps.clone();
        f.fw.unstable[0] = false;
        if let Some(member) = lost {
            f.host.held[member] = false;
            let error = f
                .advance(&mut pair)
                .err()
                .ok_or("lost fence acknowledged")?;
            assert!(error.contains("physical exclusion lost"));
            assert!(f.fw.words.iter().all(|w| w[8..12] == [0; 4]));
            f.host.held = [true; 2];
            assert!(f.advance(&mut pair).is_err());
        } else {
            assert_eq!(
                f.advance(&mut pair)?,
                PairProgress::Acknowledged(Stage::PostResetStart)
            );
        }
        assert_eq!(f.host.steps[..before.len()], before);
        assert_eq!(f.host.steps[before.len()..], [Step::VerifyExcluded]);
    }
    Ok(())
}
