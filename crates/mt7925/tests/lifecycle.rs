// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::lifecycle::{Failure, Owner, Platform, Stage, StartupFailure, State};

const START: [Stage; 8] = [
    Stage::Reset,
    Stage::Expose,
    Stage::Refill,
    Stage::Register,
    Stage::StartDma,
    Stage::Boot,
    Stage::Discover,
    Stage::GlobalStation,
];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Progress {
    #[default]
    Unjoined,
    Joined,
    Fenced,
    Released,
}

#[derive(Default)]
struct Mock {
    attempts: Vec<Stage>,
    fail: Option<Stage>,
    cleanup_failure: Option<Stage>,
    exposed: bool,
    progress: Progress,
}

impl Mock {
    fn step(&mut self, stage: Stage) -> Result<(), Stage> {
        self.attempts.push(stage);
        if self.fail == Some(stage) || self.cleanup_failure == Some(stage) {
            return Err(stage);
        }
        Ok(())
    }
}

impl Platform for Mock {
    type Error = Stage;

    fn reset(&mut self) -> Result<(), Stage> {
        self.step(Stage::Reset)
    }
    fn expose(&mut self) -> Result<(), Stage> {
        self.exposed = true;
        self.step(Stage::Expose)
    }
    fn refill(&mut self) -> Result<(), Stage> {
        self.step(Stage::Refill)
    }
    fn register(&mut self) -> Result<(), Stage> {
        self.step(Stage::Register)
    }
    fn start_dma(&mut self) -> Result<(), Stage> {
        self.step(Stage::StartDma)
    }
    fn boot(&mut self) -> Result<(), Stage> {
        self.step(Stage::Boot)
    }
    fn discover(&mut self) -> Result<(), Stage> {
        self.step(Stage::Discover)
    }
    fn global_station(&mut self) -> Result<(), Stage> {
        self.step(Stage::GlobalStation)
    }
    fn close(&mut self) -> Result<(), Stage> {
        self.step(Stage::Close)?;
        self.progress = Progress::Joined;
        Ok(())
    }
    fn fence(&mut self) -> Result<(), Stage> {
        assert!(self.progress == Progress::Joined && self.exposed);
        self.step(Stage::Fence)?;
        self.progress = Progress::Fenced;
        Ok(())
    }
    fn release(&mut self, exposed: bool) -> Result<(), Stage> {
        assert_eq!(self.exposed, exposed);
        assert_eq!(
            self.progress,
            if exposed {
                Progress::Fenced
            } else {
                Progress::Joined
            }
        );
        self.step(Stage::Release)?;
        self.progress = Progress::Released;
        Ok(())
    }
}

#[test]
fn successful_binding_and_idempotent_retirement() -> Result<(), Failure<Stage>> {
    let mut owner = Owner::new();
    let mut platform = Mock::default();
    owner.start(&mut platform)?;
    assert_eq!(owner.state(), State::Live);
    assert_eq!(platform.attempts, START);
    assert_eq!(owner.start(&mut platform), Err(Failure::State(State::Live)));
    owner.retire(&mut platform)?;
    assert_eq!(owner.state(), State::Retired);
    assert_eq!(
        &platform.attempts[START.len()..],
        &[Stage::Close, Stage::Fence, Stage::Release]
    );
    let count = platform.attempts.len();
    owner.retire(&mut platform)?;
    assert_eq!(platform.attempts.len(), count);
    assert_eq!(
        owner.start(&mut platform),
        Err(Failure::State(State::Retired))
    );
    Ok(())
}

#[test]
fn every_startup_failure_uses_original_retirement_path() -> Result<(), Failure<Stage>> {
    for (index, stage) in START.into_iter().enumerate() {
        let mut owner = Owner::new();
        let mut platform = Mock {
            fail: Some(stage),
            ..Mock::default()
        };
        assert_eq!(
            owner.start(&mut platform),
            Err(Failure::Stage {
                stage,
                error: stage
            })
        );
        let exposed = index != 0;
        assert_eq!(owner.state(), State::Closing { exposed });
        assert_eq!(platform.attempts, START[..=index]);
        assert_eq!(
            owner.start(&mut platform),
            Err(Failure::State(owner.state()))
        );
        platform.fail = None;
        owner.retire(&mut platform)?;
        let expected = if exposed {
            &[Stage::Close, Stage::Fence, Stage::Release][..]
        } else {
            &[Stage::Close, Stage::Release][..]
        };
        assert_eq!(&platform.attempts[index + 1..], expected);
        assert_eq!(platform.progress, Progress::Released);
    }
    Ok(())
}

#[test]
fn retirement_retries_only_the_uncompleted_boundary() -> Result<(), Failure<Stage>> {
    for (stage, state, suffix) in [
        (
            Stage::Close,
            State::Closing { exposed: true },
            &[Stage::Close, Stage::Fence, Stage::Release][..],
        ),
        (
            Stage::Fence,
            State::Closed { exposed: true },
            &[Stage::Fence, Stage::Release][..],
        ),
        (Stage::Release, State::Fenced, &[Stage::Release][..]),
    ] {
        let mut owner = Owner::new();
        let mut platform = Mock::default();
        owner.start(&mut platform)?;
        platform.fail = Some(stage);
        assert_eq!(
            owner.retire(&mut platform),
            Err(Failure::Stage {
                stage,
                error: stage
            })
        );
        assert_eq!(owner.state(), state);
        assert_ne!(platform.progress, Progress::Released);
        let count = platform.attempts.len();
        assert_eq!(platform.attempts.last(), Some(&stage));
        // Repeated failure cannot advance to a subsequent phase.
        assert!(owner.retire(&mut platform).is_err());
        assert_eq!(&platform.attempts[count..], &[stage]);
        platform.fail = None;
        owner.retire(&mut platform)?;
        assert_eq!(&platform.attempts[count + 1..], suffix);
        assert_eq!(platform.progress, Progress::Released);
    }
    Ok(())
}

#[test]
fn never_exposed_graph_retries_release_without_resetting_hardware() -> Result<(), Failure<Stage>> {
    let mut owner = Owner::new();
    let mut platform = Mock {
        fail: Some(Stage::Release),
        ..Mock::default()
    };
    assert!(owner.retire(&mut platform).is_err());
    assert_eq!(owner.state(), State::Closed { exposed: false });
    assert_eq!(platform.attempts, [Stage::Close, Stage::Release]);
    platform.fail = None;
    owner.retire(&mut platform)?;
    assert_eq!(
        platform.attempts,
        [Stage::Close, Stage::Release, Stage::Release]
    );
    Ok(())
}

#[test]
fn probe_reports_both_failures_and_retains_the_original_graph() -> Result<(), Failure<Stage>> {
    for startup in START {
        let exposed = startup != Stage::Reset;
        for cleanup in [
            None,
            Some(Stage::Close),
            Some(Stage::Fence),
            Some(Stage::Release),
        ] {
            if !exposed && cleanup == Some(Stage::Fence) {
                continue;
            }
            let mut owner = Owner::new();
            let mut platform = Mock {
                fail: Some(startup),
                cleanup_failure: cleanup,
                ..Mock::default()
            };
            let startup_failure = Failure::Stage {
                stage: startup,
                error: startup,
            };
            if let Some(stage) = cleanup {
                assert_eq!(
                    owner.probe(&mut platform),
                    Err(StartupFailure::Retained {
                        startup: startup_failure,
                        retirement: Failure::Stage {
                            stage,
                            error: stage
                        },
                    })
                );
                let count = platform.attempts.len();
                assert_eq!(
                    owner.probe(&mut platform),
                    Err(StartupFailure::State(owner.state()))
                );
                assert_eq!(platform.attempts.len(), count);
                platform.cleanup_failure = None;
                owner.retire(&mut platform)?;
            } else {
                assert_eq!(
                    owner.probe(&mut platform),
                    Err(StartupFailure::Retired(startup_failure))
                );
            }
            assert_eq!(owner.state(), State::Retired);
            assert_eq!(platform.progress, Progress::Released);
            assert_eq!(
                platform
                    .attempts
                    .iter()
                    .filter(|&&stage| stage == Stage::Reset)
                    .count(),
                1
            );
            assert_eq!(
                platform
                    .attempts
                    .iter()
                    .filter(|&&stage| stage == Stage::Expose)
                    .count(),
                usize::from(exposed)
            );
        }
    }
    Ok(())
}

#[path = "support/lifecycle_entry.rs"]
mod pci_entry;
