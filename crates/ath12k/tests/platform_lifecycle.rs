// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    platform_lifecycle::{
        Admission, AdmissionError, Error, Ops, Phase, Progress, Quiesced, Recovery, Shutdown,
    },
    transport::BootIdentity,
};

const A: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const B: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN.saturating_add(1),
    generation: NonZeroU64::MIN.saturating_add(2),
};
const OLD: BootIdentity = BootIdentity {
    generation: NonZeroU64::MAX,
    ..A
};

#[derive(Debug, Default)]
struct Backend {
    events: Vec<Progress>,
    fail: Option<Progress>,
}

impl Backend {
    fn record(&mut self, boot: BootIdentity, phase: Phase) -> Result<(), &'static str> {
        let step = Progress { boot, phase };
        if self.fail == Some(step) {
            return Err("failed");
        }
        self.events.push(step);
        Ok(())
    }
}

impl Ops for Backend {
    type Error = &'static str;

    fn shutdown(&mut self, boot: BootIdentity, action: Shutdown) -> Result<(), Self::Error> {
        self.record(boot, Phase::Shutdown(action))
    }

    fn drain(&mut self, boot: BootIdentity, proof: &Quiesced) -> Result<(), Self::Error> {
        assert!(proof.contains(boot));
        assert!(proof.contains(A));
        assert!(proof.contains(B));
        assert!(!proof.contains(OLD));
        self.record(boot, Phase::DrainOwners)
    }

    fn release(&mut self, boot: BootIdentity, proof: &Quiesced) -> Result<(), Self::Error> {
        assert!(proof.contains(A));
        assert!(proof.contains(B));
        self.record(boot, Phase::ReleaseResources)
    }
}

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

#[test]
fn every_group_barrier_covers_all_producers_and_failure_is_retryable() -> Result<(), String> {
    let mut recovery = check(Recovery::new(&[A, B]))?;
    let mut ops = Backend::default();
    let stages = [
        Phase::Shutdown(Shutdown::CloseAdmission),
        Phase::Shutdown(Shutdown::MaskInterrupts),
        Phase::Shutdown(Shutdown::JoinCallbacks),
        Phase::Shutdown(Shutdown::StopDma),
        Phase::DrainOwners,
        Phase::ReleaseResources,
    ];
    for phase in stages {
        for boot in [A, B] {
            let step = Progress { boot, phase };
            let count = ops.events.len();
            ops.fail = Some(step);
            let failure = recovery
                .advance(&mut ops)
                .err()
                .ok_or("accepted failed barrier")?;
            assert_eq!(failure.step, step);
            assert_eq!(recovery.phase(), phase);
            assert_eq!(ops.events.len(), count);
            assert_eq!(
                recovery.quiesced().is_some(),
                !matches!(phase, Phase::Shutdown(_))
            );
            ops.fail = None;
            assert_eq!(check(recovery.advance(&mut ops))?, Some(step));
        }
    }
    assert_eq!(recovery.phase(), Phase::Retired);
    assert_eq!(check(recovery.advance(&mut ops))?, None);
    assert_eq!(ops.events.len(), 12);
    let next = check(recovery.restart())?;
    assert_eq!(
        next,
        [
            Some(BootIdentity {
                generation: A.generation.saturating_add(1),
                ..A
            }),
            Some(BootIdentity {
                generation: B.generation.saturating_add(1),
                ..B
            }),
            None,
        ]
    );
    Ok(())
}

#[test]
fn rejects_duplicate_devices_and_preserves_early_restart_owner() -> Result<(), String> {
    assert_eq!(Recovery::new(&[]).err(), Some(Error::Inventory));
    assert_eq!(Recovery::new(&[A, OLD]).err(), Some(Error::DuplicateDevice));
    let recovery = check(Recovery::new(&[A, B]))?;
    let error = recovery.restart().err().ok_or("premature restart")?;
    assert_eq!(error.reason, Error::NotRetired);
    assert_eq!(
        error.recovery.phase(),
        Phase::Shutdown(Shutdown::CloseAdmission)
    );
    assert!(error.recovery.quiesced().is_none());
    Ok(())
}

#[test]
fn closure_is_permanent_and_waits_for_every_admitted_producer() -> Result<(), String> {
    let admission = Admission::new();
    let tx = check(admission.enter())?;
    let command = check(admission.enter())?;
    let callback = check(admission.enter())?;
    assert!(!admission.drained());
    admission.close();
    assert_eq!(admission.enter().err(), Some(AdmissionError::Closed));
    drop(tx);
    admission.close();
    assert!(!admission.drained());
    drop(command);
    assert!(!admission.drained());
    drop(callback);
    assert!(admission.drained());
    admission.close();
    assert!(admission.drained());
    assert_eq!(admission.enter().err(), Some(AdmissionError::Closed));
    Ok(())
}

#[test]
fn concurrent_producer_holds_activity_across_close() -> Result<(), String> {
    use std::{sync::Barrier, thread};
    let admission = Admission::new();
    let entered = Barrier::new(2);
    let closed = Barrier::new(2);
    thread::scope(|scope| {
        let producer = scope.spawn(|| {
            let activity = admission.enter();
            entered.wait();
            closed.wait();
            assert!(activity.is_ok());
            assert!(!admission.drained());
            assert_eq!(admission.enter().err(), Some(AdmissionError::Closed));
            drop(activity);
        });
        entered.wait();
        admission.close();
        let drained = admission.drained();
        closed.wait();
        producer
            .join()
            .map_err(|_| "producer thread failed".to_owned())?;
        assert!(!drained);
        assert!(admission.drained());
        Ok(())
    })
}
