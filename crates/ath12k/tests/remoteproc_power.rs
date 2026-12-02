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
