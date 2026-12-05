// SPDX-License-Identifier: GPL-2.0-only
use super::{Failure, Mock, Owner as Native, Progress, START, Stage, State as NativeState};
use wireless_mt7925::lifecycle::entry::{
    self, Owner, ProbeFailure, RemovalFailure, Retained, Startup, State,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Call {
    Start,
    Publish,
    Close,
    Retire,
    Contain,
}

#[derive(Debug, Eq, PartialEq)]
enum Error {
    Native(Failure<Stage>),
    Publish,
    Contain,
}

#[derive(Debug, Default, PartialEq, Eq)]
enum FrontendState {
    #[default]
    Closed,
    Partial,
    Live,
}

#[derive(Default)]
struct Platform {
    native: Native,
    hardware: Mock,
    calls: Vec<Call>,
    frontend: FrontendState,
    fail_publish: bool,
    fail_contain: bool,
}

impl entry::Platform for Platform {
    type Error = Error;

    fn start(&mut self) -> Result<(), Error> {
        self.calls.push(Call::Start);
        assert_eq!(self.frontend, FrontendState::Closed);
        self.native.start(&mut self.hardware).map_err(Error::Native)
    }

    fn publish(&mut self) -> Result<(), Error> {
        self.calls.push(Call::Publish);
        assert_eq!(self.native.state(), NativeState::Live);
        // Model partially registered producers even when publish fails.
        self.frontend = FrontendState::Partial;
        if self.fail_publish {
            Err(Error::Publish)
        } else {
            self.frontend = FrontendState::Live;
            Ok(())
        }
    }

    fn close(&mut self) {
        self.calls.push(Call::Close);
        self.frontend = FrontendState::Closed;
    }

    fn retire(&mut self) -> Result<(), Error> {
        self.calls.push(Call::Retire);
        assert_eq!(self.frontend, FrontendState::Closed);
        self.native
            .retire(&mut self.hardware)
            .map_err(Error::Native)
    }

    fn contain(&mut self) -> Result<(), Error> {
        self.calls.push(Call::Contain);
        assert_eq!(self.frontend, FrontendState::Closed);
        assert_ne!(self.native.state(), NativeState::Retired);
        if self.fail_contain {
            Err(Error::Contain)
        } else {
            Ok(())
        }
    }
}

#[test]
fn publish_only_after_native_start_and_close_before_retirement() -> Result<(), String> {
    let mut entry = Owner::new();
    let mut platform = Platform::default();
    entry
        .probe(&mut platform)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(entry.state(), State::Live);
    assert_eq!(platform.calls, [Call::Start, Call::Publish]);
    assert_eq!(platform.frontend, FrontendState::Live);
    assert_eq!(
        entry.probe(&mut platform),
        Err(ProbeFailure::State(State::Live))
    );
    entry
        .remove(&mut platform)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(entry.state(), State::Retired);
    assert_eq!(
        platform.calls,
        [Call::Start, Call::Publish, Call::Close, Call::Retire]
    );
    let count = platform.calls.len();
    entry
        .remove(&mut platform)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(platform.calls.len(), count);
    assert_eq!(platform.hardware.progress, Progress::Released);
    Ok(())
}

#[test]
fn every_native_or_frontend_failure_retires_or_stays_bound() -> Result<(), String> {
    for startup in START.into_iter().map(Some).chain([None]) {
        for cleanup in [
            None,
            Some(Stage::Close),
            Some(Stage::Fence),
            Some(Stage::Release),
        ] {
            if startup == Some(Stage::Reset) && cleanup == Some(Stage::Fence) {
                continue;
            }
            for fail_contain in [false, true] {
                let mut entry = Owner::new();
                let mut platform = Platform {
                    hardware: Mock {
                        fail: startup,
                        cleanup_failure: cleanup,
                        ..Mock::default()
                    },
                    fail_publish: startup.is_none(),
                    fail_contain,
                    ..Platform::default()
                };
                let expected = startup.map_or(Startup::Frontend(Error::Publish), |stage| {
                    Startup::Native(Error::Native(Failure::Stage {
                        stage,
                        error: stage,
                    }))
                });
                match cleanup {
                    None => {
                        assert_eq!(
                            entry.probe(&mut platform),
                            Err(ProbeFailure::Retired(expected))
                        );
                        assert_eq!(entry.state(), State::Retired);
                    }
                    Some(stage) => {
                        assert_eq!(
                            entry.probe(&mut platform),
                            Err(ProbeFailure::Closed {
                                startup: expected,
                                retained: Retained {
                                    retirement: Error::Native(Failure::Stage {
                                        stage,
                                        error: stage
                                    }),
                                    containment: fail_contain.then_some(Error::Contain),
                                },
                            })
                        );
                        assert_eq!(entry.state(), State::Closed);
                        assert_eq!(platform.calls.last(), Some(&Call::Contain));
                        let count = platform.calls.len();
                        assert_eq!(
                            entry.probe(&mut platform),
                            Err(ProbeFailure::State(State::Closed))
                        );
                        assert_eq!(platform.calls.len(), count);
                        platform.hardware.cleanup_failure = None;
                        platform.hardware.fail = None;
                        entry
                            .remove(&mut platform)
                            .map_err(|error| format!("{error:?}"))?;
                        assert_eq!(&platform.calls[count..], &[Call::Retire]);
                    }
                }
                assert_eq!(entry.state(), State::Retired);
                assert_eq!(platform.frontend, FrontendState::Closed);
                assert_eq!(platform.hardware.progress, Progress::Released);
                assert_eq!(
                    platform.calls.iter().filter(|&&c| c == Call::Start).count(),
                    1
                );
                assert_eq!(
                    platform
                        .calls
                        .iter()
                        .filter(|&&c| c == Call::Publish)
                        .count(),
                    usize::from(startup.is_none())
                );
                assert_eq!(
                    platform.calls.iter().filter(|&&c| c == Call::Close).count(),
                    1
                );
            }
        }
    }
    Ok(())
}

#[test]
fn failed_unbind_is_terminal_even_if_containment_succeeds() -> Result<(), String> {
    for stage in [Stage::Close, Stage::Fence, Stage::Release] {
        for initial_failure in [false, true] {
            for fail_contain in [false, true] {
                let mut entry = Owner::new();
                let mut platform = Platform {
                    fail_publish: initial_failure,
                    fail_contain,
                    ..Platform::default()
                };
                if initial_failure {
                    platform.hardware.cleanup_failure = Some(stage);
                    assert!(matches!(
                        entry.probe(&mut platform),
                        Err(ProbeFailure::Closed { .. })
                    ));
                } else {
                    entry
                        .probe(&mut platform)
                        .map_err(|error| format!("{error:?}"))?;
                    platform.hardware.cleanup_failure = Some(stage);
                }
                assert_eq!(
                    entry.remove(&mut platform),
                    Err(RemovalFailure::Retained(Retained {
                        retirement: Error::Native(Failure::Stage {
                            stage,
                            error: stage
                        }),
                        containment: fail_contain.then_some(Error::Contain),
                    }))
                );
                assert_eq!(entry.state(), State::Quarantined);
                assert_ne!(platform.hardware.progress, Progress::Released);
                assert_eq!(platform.frontend, FrontendState::Closed);
                assert_eq!(platform.calls.last(), Some(&Call::Contain));
                // After bus remove, even a successful reset would not be
                // proof that the original DMA-domain lease still exists.
                let count = platform.calls.len();
                platform.hardware.cleanup_failure = None;
                assert_eq!(
                    entry.probe(&mut platform),
                    Err(ProbeFailure::State(State::Quarantined))
                );
                assert_eq!(
                    entry.remove(&mut platform),
                    Err(RemovalFailure::Quarantined)
                );
                assert_eq!(platform.calls.len(), count);
            }
        }
    }
    Ok(())
}

#[test]
fn private_owner_can_retire_without_ever_exposing_dma() -> Result<(), String> {
    let mut entry = Owner::new();
    let mut platform = Platform::default();
    entry
        .remove(&mut platform)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(entry.state(), State::Retired);
    assert_eq!(platform.calls, [Call::Close, Call::Retire]);
    assert_eq!(platform.hardware.attempts, [Stage::Close, Stage::Release]);
    Ok(())
}
