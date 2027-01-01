// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::remoteproc_power::{Error, Io, Phase, Power, Snapshot, State};

const OFFLINE: Snapshot = Snapshot {
    references: 0,
    state: State::Offline,
};
const RUNNING: Snapshot = Snapshot {
    references: 1,
    state: State::Running,
};

struct Backend {
    snapshot: Snapshot,
    after_stop: Snapshot,
    boots: usize,
    stops: usize,
    fail_boot: bool,
    fail_stop: bool,
    fail_observe: bool,
}

impl Default for Backend {
    fn default() -> Self {
        Self {
            snapshot: OFFLINE,
            after_stop: OFFLINE,
            boots: 0,
            stops: 0,
            fail_boot: false,
            fail_stop: false,
            fail_observe: false,
        }
    }
}

impl Io for Backend {
    type Error = &'static str;

    fn snapshot(&mut self) -> Result<Snapshot, Self::Error> {
        if self.fail_observe {
            return Err("snapshot");
        }
        Ok(self.snapshot)
    }

    fn boot(&mut self) -> Result<(), Self::Error> {
        self.boots += 1;
        self.snapshot = RUNNING;
        if self.fail_boot { Err("boot") } else { Ok(()) }
    }

    fn shutdown(&mut self) -> Result<(), Self::Error> {
        self.stops += 1;
        self.snapshot = self.after_stop;
        if self.fail_stop { Err("stop") } else { Ok(()) }
    }
}

#[test]
fn successful_reference_release_is_not_repeated_while_child_runs() -> Result<(), Error<&'static str>>
{
    let mut power = Power::new();
    let mut io = Backend {
        after_stop: RUNNING,
        ..Backend::default()
    };
    power.start(&mut io)?;
    power.start(&mut io)?;
    assert_eq!(io.boots, 1);
    assert_eq!(power.stop(&mut io), Err(Error::State(RUNNING)));
    assert_eq!(power.phase(), Phase::Released);
    assert_eq!(power.stop(&mut io), Err(Error::State(RUNNING)));
    assert_eq!(io.stops, 1);
    io.snapshot = OFFLINE;
    power.stop(&mut io)?;
    power.stop(&mut io)?;
    assert_eq!(io.stops, 1);
    assert_eq!(power.phase(), Phase::Offline);
    assert_eq!(power.start(&mut io), Err(Error::Phase(Phase::Offline)));
    Ok(())
}

#[test]
fn partial_stop_failure_never_releases_the_parent_twice() -> Result<(), Error<&'static str>> {
    let mut power = Power::new();
    let mut io = Backend {
        fail_stop: true,
        ..Backend::default()
    };
    power.start(&mut io)?;
    assert_eq!(power.stop(&mut io), Err(Error::Shutdown("stop")));
    assert_eq!(power.phase(), Phase::Uncertain);
    assert_eq!(power.stop(&mut io), Err(Error::Phase(Phase::Uncertain)));
    assert_eq!(power.start(&mut io), Err(Error::Phase(Phase::Uncertain)));
    assert_eq!(io.stops, 1);
    Ok(())
}

#[test]
fn rejects_active_child_and_retains_uncertain_boot() {
    let mut power = Power::new();
    let mut io = Backend {
        snapshot: RUNNING,
        ..Backend::default()
    };
    assert_eq!(power.start(&mut io), Err(Error::State(RUNNING)));
    assert_eq!(power.stop(&mut io), Err(Error::State(RUNNING)));
    assert_eq!(power.phase(), Phase::New);
    assert_eq!(io.boots, 0);
    assert_eq!(io.stops, 0);
    io.snapshot = OFFLINE;
    io.fail_boot = true;
    assert_eq!(power.start(&mut io), Err(Error::Boot("boot")));
    assert_eq!(power.start(&mut io), Err(Error::Phase(Phase::Uncertain)));
    assert_eq!(power.stop(&mut io), Err(Error::Phase(Phase::Uncertain)));
    assert_eq!(io.boots, 1);
    assert_eq!(io.stops, 0);
}

#[test]
fn observation_failure_does_not_duplicate_power_reference() -> Result<(), Error<&'static str>> {
    let mut power = Power::new();
    let mut io = Backend::default();
    power.start(&mut io)?;
    io.fail_observe = true;
    assert_eq!(power.stop(&mut io), Err(Error::Observe("snapshot")));
    assert_eq!(power.phase(), Phase::Released);
    io.fail_observe = false;
    power.stop(&mut io)?;
    assert_eq!(io.stops, 1);
    Ok(())
}

#[test]
fn root_restart_invalidates_original_epoch_even_if_children_appear_running()
-> Result<(), wireless_ath12k::platform_lifecycle::AdmissionError> {
    use core::num::NonZeroU64;
    use wireless_ath12k::{
        platform_lifecycle::{Admission, AdmissionError},
        remoteproc_power::{RootEvent, RootWatch},
        transport::BootIdentity,
    };
    let boot = BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let admission = Admission::new();
    let activity = admission.enter()?;
    let watch = RootWatch::new(boot);
    assert_eq!(watch.notify(RootEvent::BeforeShutdown, &admission), None);
    assert!(watch.arm());
    assert_eq!(watch.notify(RootEvent::BeforePowerup, &admission), None);
    assert_eq!(watch.notify(RootEvent::AfterPowerup, &admission), None);
    assert!(admission.is_open());
    assert_eq!(
        watch.notify(RootEvent::BeforeShutdown, &admission),
        Some(boot)
    );
    assert!(matches!(admission.enter(), Err(AdmissionError::Closed)));
    assert!(!admission.drained());
    drop(activity);
    assert!(admission.drained());
    assert_eq!(watch.notify(RootEvent::AfterShutdown, &admission), None);
    assert_eq!(watch.notify(RootEvent::AfterPowerup, &admission), None);
    assert!(!watch.arm());
    assert_eq!(watch.notify(RootEvent::BeforeShutdown, &admission), None);
    Ok(())
}

#[test]
fn intentional_root_shutdown_is_disarmed_and_late_shutdown_is_detected() {
    use core::num::NonZeroU64;
    use wireless_ath12k::{
        remoteproc_power::{RootEvent, RootWatch},
        transport::BootIdentity,
    };
    let boot = BootIdentity {
        device: NonZeroU64::MIN.saturating_add(1),
        generation: NonZeroU64::MIN,
    };
    let admission = wireless_ath12k::platform_lifecycle::Admission::new();
    let closed = RootWatch::new(boot);
    assert!(closed.arm());
    closed.close();
    assert!(!closed.invalidated());
    assert_eq!(closed.notify(RootEvent::BeforeShutdown, &admission), None);
    assert_eq!(closed.notify(RootEvent::AfterShutdown, &admission), None);
    assert!(!closed.arm());
    assert!(closed.invalidated());
    assert!(admission.is_open());
    let active = RootWatch::new(boot);
    assert!(active.arm());
    assert_eq!(
        active.notify(RootEvent::AfterShutdown, &admission),
        Some(boot)
    );
    assert!(admission.drained());
    assert!(active.invalidated());
    active.close();
    assert!(active.invalidated());
    assert_eq!(active.notify(RootEvent::BeforeShutdown, &admission), None);
}

#[test]
fn retained_processor_crash_marks_terminal_ce_paths_and_takes_priority_over_ssr()
-> Result<(), wireless_ath12k::platform_lifecycle::AdmissionError> {
    use core::num::NonZeroU64;
    use wireless_ath12k::{
        platform_lifecycle::{Admission, AdmissionError},
        remoteproc_power::{RootEvent, RootWatch},
        transport::BootIdentity,
    };
    let boot = BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let admission = Admission::new();
    let in_flight = admission.enter()?;
    let watch = RootWatch::new(boot);
    assert_eq!(watch.crash(&admission), None);
    assert!(watch.arm());
    assert_eq!(
        watch.notify(RootEvent::BeforeShutdown, &admission),
        Some(boot)
    );
    assert!(!admission.crashed());
    assert_eq!(watch.crash(&admission), Some(boot));
    assert!(admission.crashed());
    assert!(matches!(admission.enter(), Err(AdmissionError::Closed)));
    assert!(!admission.drained());
    drop(in_flight);
    assert!(admission.drained());
    assert_eq!(watch.crash(&admission), None);
    assert_eq!(watch.notify(RootEvent::AfterShutdown, &admission), None);

    let closed = Admission::new();
    let late = RootWatch::new(boot);
    assert!(late.arm());
    closed.close();
    late.close();
    assert!(!closed.crashed());
    assert_eq!(late.crash(&closed), None);
    assert!(closed.crashed());
    assert!(closed.drained());
    Ok(())
}

#[test]
fn original_epoch_rejects_recovered_root_or_child_even_if_running()
-> Result<(), wireless_ath12k::remoteproc_power::EpochError> {
    use wireless_ath12k::remoteproc_power::{Epoch, EpochError, PairSnapshot};
    let preboot = PairSnapshot {
        child: Snapshot {
            references: 0,
            state: State::Offline,
        },
        root: Snapshot {
            references: 0,
            state: State::Offline,
        },
        child_crashes: 3,
        root_crashes: 5,
    };
    let epoch = Epoch::prepare(preboot)?;
    let running = PairSnapshot {
        child: Snapshot {
            references: 1,
            state: State::Running,
        },
        root: Snapshot {
            references: 2,
            state: State::Running,
        },
        ..preboot
    };
    epoch.powered(running)?;
    assert_eq!(
        epoch.powered(PairSnapshot {
            root_crashes: 6,
            ..running
        }),
        Err(EpochError::Changed)
    );
    assert_eq!(
        epoch.powered(PairSnapshot {
            child_crashes: 4,
            ..running
        }),
        Err(EpochError::Changed)
    );
    assert_eq!(Epoch::prepare(running), Err(EpochError::State));
    for pair in [
        PairSnapshot {
            child: Snapshot {
                references: 0,
                state: State::Running,
            },
            ..running
        },
        PairSnapshot {
            child: Snapshot {
                references: 2,
                state: State::Running,
            },
            ..running
        },
        PairSnapshot {
            child: Snapshot {
                references: 1,
                state: State::Crashed,
            },
            ..running
        },
        PairSnapshot {
            root: Snapshot {
                references: 0,
                state: State::Running,
            },
            ..running
        },
        PairSnapshot {
            root: Snapshot {
                references: 2,
                state: State::Crashed,
            },
            ..running
        },
        preboot,
    ] {
        assert_eq!(epoch.powered(pair), Err(EpochError::State));
    }
    // A genuinely new, offline epoch may capture the incremented
    // counters. It must not be used to revive the former owner.
    let next = Epoch::prepare(PairSnapshot {
        child_crashes: 4,
        root_crashes: 6,
        ..preboot
    })?;
    next.powered(PairSnapshot {
        child_crashes: 4,
        root_crashes: 6,
        ..running
    })?;
    Ok(())
}

#[test]
fn powered_group_requires_both_original_children_and_exclusive_root()
-> Result<(), wireless_ath12k::remoteproc_power::EpochError> {
    use wireless_ath12k::remoteproc_power::{Epoch, EpochError, PairSnapshot};
    let first = PairSnapshot {
        child: OFFLINE,
        root: OFFLINE,
        child_crashes: 2,
        root_crashes: 5,
    };
    let second = PairSnapshot {
        child_crashes: 9,
        ..first
    };
    let epochs = [Epoch::prepare(first)?, Epoch::prepare(second)?];
    let running = Snapshot {
        references: 2,
        state: State::Running,
    };
    let first = PairSnapshot {
        child: RUNNING,
        root: running,
        ..first
    };
    let second = PairSnapshot {
        child: RUNNING,
        root: running,
        ..second
    };
    Epoch::powered_group(epochs, [first, second])?;
    for references in [0, 1, 3, 4] {
        let root = Snapshot {
            references,
            ..running
        };
        assert_eq!(
            Epoch::powered_group(
                epochs,
                [
                    PairSnapshot { root, ..first },
                    PairSnapshot { root, ..second }
                ]
            ),
            Err(EpochError::State),
        );
    }
    assert_eq!(
        Epoch::powered_group(
            epochs,
            [
                first,
                PairSnapshot {
                    child_crashes: 10,
                    ..second
                }
            ]
        ),
        Err(EpochError::Changed),
    );
    assert_eq!(
        Epoch::powered_group(
            epochs,
            [
                PairSnapshot {
                    root_crashes: 6,
                    ..first
                },
                second
            ]
        ),
        Err(EpochError::Changed),
    );
    assert_eq!(
        Epoch::powered_group(
            epochs,
            [
                first,
                PairSnapshot {
                    child: OFFLINE,
                    ..second
                }
            ]
        ),
        Err(EpochError::State),
    );
    assert_eq!(
        Epoch::powered_group(
            epochs,
            [
                first,
                PairSnapshot {
                    root: RUNNING,
                    ..second
                }
            ]
        ),
        Err(EpochError::State),
    );
    Ok(())
}

#[test]
fn exact_pair_retirement_preserves_the_surviving_root_reference()
-> Result<(), wireless_ath12k::remoteproc_power::EpochError> {
    use wireless_ath12k::remoteproc_power::{Epoch, EpochError, PairSnapshot};
    let original = [
        PairSnapshot {
            child: OFFLINE,
            root: OFFLINE,
            child_crashes: 3,
            root_crashes: 7,
        },
        PairSnapshot {
            child: OFFLINE,
            root: OFFLINE,
            child_crashes: 5,
            root_crashes: 7,
        },
    ];
    let epochs = [Epoch::prepare(original[0])?, Epoch::prepare(original[1])?];
    let running = original.map(|pair| PairSnapshot {
        child: RUNNING,
        root: Snapshot {
            references: 2,
            state: State::Running,
        },
        ..pair
    });
    Epoch::retirement_group(epochs, running, [false; 2])?;
    for first in 0..2 {
        let mut half = running.map(|pair| PairSnapshot {
            root: RUNNING,
            ..pair
        });
        half[first].child = OFFLINE;
        let mut stopped = [false; 2];
        stopped[first] = true;
        Epoch::retirement_group(epochs, half, stopped)?;
        // A root that lost both references prematurely is not a valid
        // retirement of just one child, even if it is reported offline.
        assert_eq!(
            Epoch::retirement_group(
                epochs,
                half.map(|pair| PairSnapshot {
                    root: OFFLINE,
                    ..pair
                }),
                stopped
            ),
            Err(EpochError::State)
        );
        // Nor does a child that reports an extra reference count qualify.
        let mut extra = half;
        extra[1 - first].child.references = 2;
        assert_eq!(
            Epoch::retirement_group(epochs, extra, stopped),
            Err(EpochError::State)
        );
    }
    Epoch::retirement_group(epochs, original, [true; 2])?;
    let mut restarted = original;
    restarted[1].child_crashes += 1;
    assert_eq!(
        Epoch::retirement_group(epochs, restarted, [true; 2]),
        Err(EpochError::Changed)
    );
    Ok(())
}
