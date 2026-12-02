// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    platform_lifecycle::{
        Admission, AdmissionError, DevicesDrained, Error, GroupDrained, Inventory, MAX_DEVICES,
        Ops, Phase, Progress, Quiesced, Recovery, Shutdown,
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
    fn record(&mut self, step: Progress) -> Result<(), &'static str> {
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
        self.record(Progress::Device {
            boot,
            phase: Phase::Shutdown(action),
        })
    }

    fn drain(&mut self, boot: BootIdentity, proof: &Quiesced) -> Result<(), Self::Error> {
        assert!(proof.contains(boot));
        assert_eq!(proof.contains(A), !proof.contains(OLD));
        assert!(proof.contains(B));
        self.record(Progress::Device {
            boot,
            phase: Phase::DrainOwners,
        })
    }

    fn drain_group(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Self::Error> {
        assert_eq!(
            proof.quiesced().contains(A),
            !proof.quiesced().contains(OLD)
        );
        assert!(proof.quiesced().contains(B));
        self.record(Progress::Group)
    }

    fn release(&mut self, boot: BootIdentity, proof: &GroupDrained<'_>) -> Result<(), Self::Error> {
        assert_eq!(
            proof.quiesced().contains(A),
            !proof.quiesced().contains(OLD)
        );
        assert!(proof.quiesced().contains(B));
        self.record(Progress::Device {
            boot,
            phase: Phase::ReleaseResources,
        })
    }
}

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn inventory(a: BootIdentity, b: BootIdentity) -> Result<Inventory, Error> {
    let mut slots = [None; MAX_DEVICES];
    slots[2] = Some(a);
    slots[7] = Some(b);
    Inventory::new(&slots)
}

fn fail_then_pass(
    recovery: &mut Recovery,
    ops: &mut Backend,
    step: Progress,
) -> Result<(), String> {
    let phase = recovery.phase();
    let count = ops.events.len();
    ops.fail = Some(step);
    let failure = recovery
        .advance(ops)
        .err()
        .ok_or("accepted failed barrier")?;
    assert_eq!(failure.step, step);
    assert_eq!(recovery.phase(), phase);
    assert_eq!(ops.events.len(), count);
    assert_eq!(
        recovery.quiesced().is_some(),
        !matches!(phase, Phase::Shutdown(_))
    );
    assert_eq!(
        recovery.devices_drained().is_some(),
        matches!(
            phase,
            Phase::DrainGroup | Phase::ReleaseResources | Phase::Retired
        )
    );
    ops.fail = None;
    assert_eq!(check(recovery.advance(ops))?, Some(step));
    Ok(())
}

#[test]
fn every_group_barrier_covers_all_producers_and_failure_is_retryable() -> Result<(), String> {
    let inventory = check(inventory(A, B))?;
    let mut recovery = Recovery::new(&inventory);
    let mut ops = Backend::default();
    let stages = [
        Phase::Shutdown(Shutdown::CloseAdmission),
        Phase::Shutdown(Shutdown::MaskInterrupts),
        Phase::Shutdown(Shutdown::JoinCallbacks),
        Phase::Shutdown(Shutdown::StopDma),
        Phase::DrainOwners,
    ];
    for phase in stages {
        for boot in [A, B] {
            fail_then_pass(&mut recovery, &mut ops, Progress::Device { boot, phase })?;
        }
    }
    assert_eq!(recovery.phase(), Phase::DrainGroup);
    assert!(recovery.restart().is_err());
    fail_then_pass(&mut recovery, &mut ops, Progress::Group)?;
    for boot in [A, B] {
        fail_then_pass(
            &mut recovery,
            &mut ops,
            Progress::Device {
                boot,
                phase: Phase::ReleaseResources,
            },
        )?;
    }
    assert_eq!(recovery.phase(), Phase::Retired);
    assert_eq!(check(recovery.advance(&mut ops))?, None);
    assert_eq!(ops.events.len(), 13);
    let restart = check(recovery.restart())?;
    assert_eq!(restart.old(), &inventory);
    let mut next = [None; MAX_DEVICES];
    next[2] = Some(BootIdentity {
        generation: A.generation.saturating_add(1),
        ..A
    });
    next[7] = Some(BootIdentity {
        generation: B.generation.saturating_add(1),
        ..B
    });
    assert_eq!(restart.next().boots(), &next);
    assert_eq!(recovery.phase(), Phase::Restarted);
    assert_eq!(recovery.restart().err(), Some(Error::NotRetired));
    assert_eq!(check(recovery.advance(&mut ops))?, None);
    Ok(())
}

#[test]
fn rejects_duplicate_devices_and_preserves_early_restart_owner() -> Result<(), String> {
    assert_eq!(
        Inventory::new(&[None; MAX_DEVICES]).err(),
        Some(Error::Inventory)
    );
    assert_eq!(inventory(A, OLD).err(), Some(Error::DuplicateDevice));
    let mut recovery = Recovery::new(&check(inventory(A, B))?);
    assert_eq!(recovery.restart().err(), Some(Error::NotRetired));
    assert_eq!(recovery.phase(), Phase::Shutdown(Shutdown::CloseAdmission));
    assert!(recovery.quiesced().is_none());
    assert!(recovery.devices_drained().is_none());
    Ok(())
}

#[test]
fn generation_exhaustion_preserves_retired_inventory_without_issuing_successor()
-> Result<(), String> {
    let inventory = check(inventory(OLD, B))?;
    let mut recovery = Recovery::new(&inventory);
    let mut ops = Backend::default();
    while recovery.phase() != Phase::Retired {
        check(recovery.advance(&mut ops))?;
    }
    assert_eq!(recovery.restart().err(), Some(Error::GenerationExhausted));
    assert_eq!(recovery.phase(), Phase::Retired);
    assert_eq!(recovery.inventory(), &inventory);
    assert_eq!(recovery.restart().err(), Some(Error::GenerationExhausted));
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
