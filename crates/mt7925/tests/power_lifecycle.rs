// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::lifecycle::power::{Failure, Owner, Platform, Stage, State, Step};

#[derive(Default)]
struct Radio {
    upper_paused: bool,
    native_sleeping: bool,
    native_entry_open: bool,
    faults: Vec<Stage>,
    trace: Vec<Stage>,
    native_wakes: usize,
}

impl Radio {
    fn awake() -> Self {
        Self {
            native_entry_open: true,
            ..Self::default()
        }
    }

    fn attempt(&mut self, stage: Stage) -> Result<(), Stage> {
        self.trace.push(stage);
        if self.faults.first() == Some(&stage) {
            self.faults.remove(0);
            Err(stage)
        } else {
            Ok(())
        }
    }
}

impl Platform for Radio {
    type Error = Stage;

    fn pause_upper(&mut self) -> Result<(), Stage> {
        assert!(self.native_entry_open);
        self.upper_paused = true;
        self.attempt(Stage::PauseUpper)
    }

    fn suspend_native(&mut self) -> Result<(), Stage> {
        assert!(self.upper_paused && self.native_entry_open);
        self.native_entry_open = false;
        self.native_sleeping = true;
        self.attempt(Stage::SuspendNative)
    }

    fn resume_native(&mut self) -> Result<(), Stage> {
        assert!(self.upper_paused && !self.native_entry_open);
        self.attempt(Stage::ResumeNative)?;
        self.native_sleeping = false;
        self.native_entry_open = true;
        self.native_wakes += 1;
        Ok(())
    }

    fn resume_upper(&mut self) -> Result<(), Stage> {
        assert!(self.native_entry_open && !self.native_sleeping);
        self.attempt(Stage::ResumeUpper)?;
        self.upper_paused = false;
        Ok(())
    }
}

const fn step(stage: Stage) -> Step<Stage> {
    Step {
        stage,
        error: stage,
    }
}

#[test]
fn sleep_and_wake_preserve_native_entry_order_and_idempotent_wake() -> Result<(), Failure<Stage>> {
    let mut owner = Owner::new();
    let mut radio = Radio::awake();
    owner.suspend(&mut radio)?;
    assert_eq!(owner.state(), State::Sleeping);
    assert!(!radio.native_entry_open);
    assert!(radio.upper_paused && radio.native_sleeping);
    assert_eq!(
        owner.suspend(&mut radio),
        Err(Failure::State(State::Sleeping))
    );
    owner.resume(&mut radio)?;
    owner.resume(&mut radio)?;
    assert_eq!(owner.state(), State::Awake);
    assert!(radio.native_entry_open && !radio.upper_paused);
    assert_eq!(radio.native_wakes, 1);
    assert_eq!(
        radio.trace,
        [
            Stage::PauseUpper,
            Stage::SuspendNative,
            Stage::ResumeNative,
            Stage::ResumeUpper
        ]
    );
    Ok(())
}

#[test]
fn failed_upper_pause_rolls_back_without_touching_native_transport() {
    let mut owner = Owner::new();
    let mut radio = Radio::awake();
    radio.faults.push(Stage::PauseUpper);
    assert_eq!(
        owner.suspend(&mut radio),
        Err(Failure::Suspend {
            original: step(Stage::PauseUpper),
            rollback: None,
        })
    );
    assert_eq!(owner.state(), State::Awake);
    assert!(radio.native_entry_open && !radio.upper_paused);
    assert_eq!(radio.trace, [Stage::PauseUpper, Stage::ResumeUpper]);
    assert_eq!(radio.native_wakes, 0);
}

#[test]
fn partial_native_failure_restores_native_before_upper() {
    let mut owner = Owner::new();
    let mut radio = Radio::awake();
    radio.faults.push(Stage::SuspendNative);
    assert_eq!(
        owner.suspend(&mut radio),
        Err(Failure::Suspend {
            original: step(Stage::SuspendNative),
            rollback: None,
        })
    );
    assert_eq!(owner.state(), State::Awake);
    assert!(radio.native_entry_open && !radio.upper_paused);
    assert_eq!(
        radio.trace,
        [
            Stage::PauseUpper,
            Stage::SuspendNative,
            Stage::ResumeNative,
            Stage::ResumeUpper
        ]
    );
}

#[test]
fn rollback_failure_retains_original_error_and_never_opens_upper_early()
-> Result<(), Failure<Stage>> {
    let mut owner = Owner::new();
    let mut radio = Radio::awake();
    radio
        .faults
        .extend([Stage::SuspendNative, Stage::ResumeNative]);
    assert_eq!(
        owner.suspend(&mut radio),
        Err(Failure::Suspend {
            original: step(Stage::SuspendNative),
            rollback: Some(step(Stage::ResumeNative)),
        })
    );
    assert_eq!(owner.state(), State::Waking);
    assert!(!radio.native_entry_open && radio.upper_paused);
    assert_eq!(
        owner.suspend(&mut radio),
        Err(Failure::State(State::Waking))
    );
    owner.resume(&mut radio)?;
    assert_eq!(owner.state(), State::Awake);
    assert_eq!(radio.native_wakes, 1);
    Ok(())
}

#[test]
fn retry_upper_restoration_never_repeats_native_wake() -> Result<(), Failure<Stage>> {
    let mut owner = Owner::new();
    let mut radio = Radio::awake();
    owner.suspend(&mut radio)?;
    radio.faults.push(Stage::ResumeUpper);
    assert_eq!(
        owner.resume(&mut radio),
        Err(Failure::Resume(step(Stage::ResumeUpper)))
    );
    assert_eq!(owner.state(), State::RestoringUpper);
    assert!(radio.native_entry_open && radio.upper_paused);
    owner.resume(&mut radio)?;
    assert_eq!(owner.state(), State::Awake);
    assert_eq!(radio.native_wakes, 1);
    assert_eq!(
        radio.trace,
        [
            Stage::PauseUpper,
            Stage::SuspendNative,
            Stage::ResumeNative,
            Stage::ResumeUpper,
            Stage::ResumeUpper
        ]
    );
    Ok(())
}

#[test]
fn partial_upper_rollback_can_retry_without_native_transition() -> Result<(), Failure<Stage>> {
    let mut owner = Owner::new();
    let mut radio = Radio::awake();
    radio.faults.extend([Stage::PauseUpper, Stage::ResumeUpper]);
    assert_eq!(
        owner.suspend(&mut radio),
        Err(Failure::Suspend {
            original: step(Stage::PauseUpper),
            rollback: Some(step(Stage::ResumeUpper)),
        })
    );
    assert_eq!(owner.state(), State::RestoringUpper);
    owner.resume(&mut radio)?;
    assert_eq!(owner.state(), State::Awake);
    assert_eq!(radio.native_wakes, 0);
    Ok(())
}
