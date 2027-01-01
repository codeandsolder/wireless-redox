// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    platform_lifecycle::{
        Admission, AdmissionError, DevicesDrained, Error, GroupDrained, GroupShutdown, Inventory,
        MAX_DEVICES, Ops, Phase, Progress, Quiesced, Recovery, Shutdown,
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

    fn shutdown_group(
        &mut self,
        inventory: &Inventory,
        action: GroupShutdown,
    ) -> Result<(), Self::Error> {
        assert_eq!(inventory.boots()[1], None);
        assert!(inventory.contains(B));
        self.record(Progress::Group {
            phase: Phase::GroupShutdown(action),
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

    fn join_producers(&mut self) -> Result<(), Self::Error> {
        self.record(Progress::Group {
            phase: Phase::JoinProducers,
        })
    }

    fn join_group_callbacks(&mut self) -> Result<(), Self::Error> {
        self.record(Progress::Group {
            phase: Phase::JoinGroupCallbacks,
        })
    }

    fn drain_group(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Self::Error> {
        assert_eq!(
            proof.quiesced().contains(A),
            !proof.quiesced().contains(OLD)
        );
        assert!(proof.quiesced().contains(B));
        self.record(Progress::Group {
            phase: Phase::DrainGroup,
        })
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
    slots[0] = Some(a);
    slots[2] = Some(b);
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
        !matches!(
            phase,
            Phase::Shutdown(_)
                | Phase::GroupShutdown(_)
                | Phase::JoinProducers
                | Phase::JoinGroupCallbacks
        )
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
        Phase::JoinProducers,
        Phase::Shutdown(Shutdown::JoinCallbacks),
        Phase::JoinGroupCallbacks,
        Phase::GroupShutdown(GroupShutdown::HaltPoweredDma),
        Phase::Shutdown(Shutdown::StopFirmware),
        Phase::GroupShutdown(GroupShutdown::StopDma),
        Phase::DrainOwners,
    ];
    for phase in stages {
        if matches!(
            phase,
            Phase::JoinProducers | Phase::JoinGroupCallbacks | Phase::GroupShutdown(_)
        ) {
            fail_then_pass(&mut recovery, &mut ops, Progress::Group { phase })?;
            continue;
        }
        for boot in [A, B] {
            fail_then_pass(&mut recovery, &mut ops, Progress::Device { boot, phase })?;
        }
    }
    assert_eq!(recovery.phase(), Phase::DrainGroup);
    assert!(recovery.restart().is_err());
    fail_then_pass(
        &mut recovery,
        &mut ops,
        Progress::Group {
            phase: Phase::DrainGroup,
        },
    )?;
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
    assert_eq!(ops.events.len(), 17);
    let restart = check(recovery.restart())?;
    assert_eq!(restart.old(), &inventory);
    let mut next = [None; MAX_DEVICES];
    next[0] = Some(BootIdentity {
        generation: A.generation.saturating_add(1),
        ..A
    });
    next[2] = Some(BootIdentity {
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

mod bound {
    use super::*;
    use std::{cell::RefCell, rc::Rc};
    use wireless_ath12k::platform_lifecycle::{
        DeviceOps, DiagnosticError, LiveDiagnostic, OwnedError, OwnedRecovery, ParkedDiagnostic,
        SharedOps,
    };

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Event {
        Start(BootIdentity, StartupStage),
        RetainShared,
        Activate,
        CloseUnbooted,
        CancelDevice(BootIdentity),
        CancelShared,
        Local(Progress),
        Close,
        JoinProducers,
        Join,
        Physical(GroupShutdown),
        Diagnostic,
        LiveDiagnostic,
        Drain,
        Release,
    }

    #[derive(Default)]
    struct Trace {
        events: Vec<Event>,
        fail: Option<Event>,
        close_on: Option<(Event, Rc<Admission>)>,
        crash_on: Option<(
            Event,
            Rc<Admission>,
            wireless_ath12k::remoteproc_power::RootWatch,
        )>,
        diagnostic_attempts: usize,
    }

    type Log = Rc<RefCell<Trace>>;

    fn record(log: &Log, event: Event) -> Result<(), &'static str> {
        let mut log = log.borrow_mut();
        if log.fail == Some(event) {
            log.fail = None;
            return Err("injected");
        }
        log.events.push(event);
        if log
            .close_on
            .as_ref()
            .is_some_and(|(step, _)| *step == event)
            && let Some((_, admission)) = log.close_on.take()
        {
            admission.close();
            assert!(!admission.drained());
        }
        if log
            .crash_on
            .as_ref()
            .is_some_and(|(step, ..)| *step == event)
            && let Some((_, admission, watch)) = log.crash_on.take()
        {
            assert_eq!(watch.crash(&admission), Some(A));
            assert!(admission.crashed());
            assert!(!admission.drained());
        }
        Ok(())
    }

    struct Device {
        boot: BootIdentity,
        log: Log,
    }

    impl DeviceOps for Device {
        type Error = &'static str;

        fn boot(&self) -> BootIdentity {
            self.boot
        }

        fn shutdown(&mut self, action: Shutdown) -> Result<(), Self::Error> {
            record(&self.log, local(self.boot, Phase::Shutdown(action)))
        }

        fn shutdown_group(
            inventory: &Inventory,
            devices: &mut [Option<Self>; MAX_DEVICES],
            action: GroupShutdown,
        ) -> Result<(), Self::Error> {
            // The paired backend sees the actual retained members together
            // in the original sparse positions on every retry.
            for (slot, boot) in devices.iter().zip(inventory.boots()) {
                assert_eq!(slot.as_ref().map(|member| member.boot), *boot);
            }
            let mut members = devices.iter().flatten();
            let first = members.next().ok_or("lost first owner")?;
            assert!(members.all(|member| Rc::ptr_eq(&first.log, &member.log)));
            record(&first.log, Event::Physical(action))
        }

        fn drain(&mut self, proof: &Quiesced) -> Result<(), Self::Error> {
            assert!(proof.contains(self.boot));
            record(&self.log, local(self.boot, Phase::DrainOwners))
        }

        fn release(&mut self, proof: &GroupDrained<'_>) -> Result<(), Self::Error> {
            assert!(proof.quiesced().contains(self.boot));
            record(&self.log, local(self.boot, Phase::ReleaseResources))
        }
    }

    impl ParkedDiagnostic for Device {
        fn diagnose_powered_group(
            inventory: &Inventory,
            devices: &mut [Option<Self>; MAX_DEVICES],
        ) -> Result<(), Self::Error> {
            for (slot, boot) in devices.iter().zip(inventory.boots()) {
                assert_eq!(slot.as_ref().map(|member| member.boot), *boot);
            }
            let mut members = devices.iter().flatten();
            let first = members.next().ok_or("lost first owner")?;
            assert!(members.all(|member| Rc::ptr_eq(&first.log, &member.log)));
            // Verify that both device joins and the shared callback join
            // really completed before the diagnostic touches any owner.
            assert_eq!(first.log.borrow().events.last(), Some(&Event::Join));
            first.log.borrow_mut().diagnostic_attempts += 1;
            record(&first.log, Event::Diagnostic)
        }
    }

    impl LiveDiagnostic for Device {
        fn prepare_live_group(
            inventory: &Inventory,
            devices: &mut [Option<Self>; MAX_DEVICES],
        ) -> Result<(), Self::Error> {
            for (slot, boot) in devices.iter().zip(inventory.boots()) {
                assert_eq!(slot.as_ref().map(|member| member.boot), *boot);
            }
            let mut members = devices.iter().flatten();
            let first = members.next().ok_or("lost first owner")?;
            assert!(members.all(|member| Rc::ptr_eq(&first.log, &member.log)));
            assert!(
                first
                    .log
                    .borrow()
                    .events
                    .ends_with(&[Event::Close, Event::JoinProducers])
            );
            record(&first.log, Event::LiveDiagnostic)
        }
    }

    struct Shared {
        inventory: Inventory,
        log: Log,
    }

    impl SharedOps for Shared {
        type Error = &'static str;

        fn inventory(&self) -> &Inventory {
            &self.inventory
        }

        fn close(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::Close)
        }

        fn join_producers(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::JoinProducers)
        }

        fn join(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::Join)
        }

        fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result<(), Self::Error> {
            assert_eq!(proof.quiesced().inventory(), &self.inventory);
            record(&self.log, Event::Drain)
        }

        fn release(&mut self, proof: &GroupDrained<'_>) -> Result<(), Self::Error> {
            assert_eq!(proof.quiesced().inventory(), &self.inventory);
            record(&self.log, Event::Release)
        }
    }

    const fn local(boot: BootIdentity, phase: Phase) -> Event {
        Event::Local(Progress::Device { boot, phase })
    }

    type Group = OwnedRecovery<Device, Shared>;
    use wireless_ath12k::platform_lifecycle::{
        StartupDevice, StartupFailure, StartupShared, StartupStage,
    };

    impl StartupDevice for Device {
        fn preflight(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::Start(self.boot, StartupStage::Preflight))
        }
        fn retain(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::Start(self.boot, StartupStage::Retain))
        }
        fn connect(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::Start(self.boot, StartupStage::Connect))
        }
        fn boot_firmware(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::Start(self.boot, StartupStage::Boot))
        }
        fn cancel_unbooted(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::CancelDevice(self.boot))
        }
    }
    impl StartupShared for Shared {
        fn retain(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::RetainShared)
        }
        fn activate_firmware(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::Activate)
        }
        fn close_unbooted(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::CloseUnbooted)
        }
        fn cancel_unbooted(&mut self) -> Result<(), Self::Error> {
            record(&self.log, Event::CancelShared)
        }
    }

    #[test]
    fn startup_is_one_attempt_and_every_stage_covers_the_group() -> Result<(), String> {
        let inv = check(inventory(A, B))?;
        let expected = [
            Event::Start(A, StartupStage::Preflight),
            Event::Start(B, StartupStage::Preflight),
            Event::RetainShared,
            Event::Start(A, StartupStage::Retain),
            Event::Start(B, StartupStage::Retain),
            Event::Start(A, StartupStage::Connect),
            Event::Start(B, StartupStage::Connect),
            Event::Activate,
            Event::Start(A, StartupStage::Boot),
            Event::Start(B, StartupStage::Boot),
        ];
        for (index, failing) in expected.iter().copied().enumerate() {
            let log = Log::default();
            let mut owner = group(inv, &log)?;
            log.borrow_mut().fail = Some(failing);
            let err = owner.start_once(&Admission::new()).err();
            let expected_error = match failing {
                Event::Start(boot, stage) => StartupFailure::Device {
                    boot,
                    stage,
                    reason: "injected",
                },
                Event::RetainShared => StartupFailure::Shared("injected"),
                Event::Activate => StartupFailure::Activate("injected"),
                _ => return Err("not a startup event".into()),
            };
            assert_eq!(err, Some(expected_error));
            assert_eq!(log.borrow().events, expected[..index]);
            assert_eq!(
                owner.is_private(),
                matches!(failing, Event::Start(_, StartupStage::Preflight))
            );
            assert_eq!(
                owner.start_once(&Admission::new()),
                Err(StartupFailure::Consumed)
            );
            let preboot = !matches!(failing, Event::Start(_, StartupStage::Boot));
            assert_eq!(check(owner.cancel_unbooted())?, preboot);
            if preboot {
                let rollback = if index < 2 { &[][..] } else { &ROLLBACK[..] };
                assert_eq!(&log.borrow().events[index..], rollback);
                assert!(owner.is_private());
                assert_eq!(owner.phase(), Phase::Shutdown(Shutdown::CloseAdmission));
            } else {
                while check(owner.advance())?.is_some() {}
                assert_eq!(owner.phase(), Phase::Retired);
            }
        }
        let log = Log::default();
        let mut owner = group(inv, &log)?;
        check(owner.start_once(&Admission::new()))?;
        assert_eq!(log.borrow().events, expected);
        assert!(!owner.is_private());
        assert!(!check(owner.cancel_unbooted())?);
        assert_eq!(
            owner.start_once(&Admission::new()),
            Err(StartupFailure::Consumed)
        );
        let mut never_started = group(inv, &log)?;
        assert!(never_started.is_private());
        let _ = check(never_started.advance())?;
        assert!(!never_started.is_private());
        assert_eq!(
            never_started.start_once(&Admission::new()),
            Err(StartupFailure::Consumed)
        );
        Ok(())
    }

    #[test]
    fn retained_processor_crash_stops_startup_and_keeps_original_owners() -> Result<(), String> {
        use wireless_ath12k::remoteproc_power::RootWatch;

        let inv = check(inventory(A, B))?;
        for stage in [StartupStage::Connect, StartupStage::Boot] {
            let admission = Rc::new(Admission::new());
            let log = Log::default();
            let mut owner = group(inv, &log)?;
            check(owner.retain_until_power_loss())?;
            let watch = RootWatch::new(A);
            assert!(watch.arm());
            let first = Event::Start(A, stage);
            log.borrow_mut().crash_on = Some((first, admission.clone(), watch));
            assert_eq!(
                owner.start_once(&admission),
                Err(StartupFailure::Admission(AdmissionError::Closed))
            );
            assert_eq!(log.borrow().events.last(), Some(&first));
            assert!(!log.borrow().events.contains(&Event::Start(B, stage)));
            assert_eq!(
                log.borrow().events.contains(&Event::Activate),
                stage == StartupStage::Boot
            );
            assert!(admission.crashed());
            assert!(admission.drained());
            assert!(!check(owner.cancel_unbooted())?);
            while check(owner.advance())?.is_some() {}
            assert_eq!(
                owner.phase(),
                Phase::GroupShutdown(GroupShutdown::HaltPoweredDma)
            );
        }
        Ok(())
    }

    #[test]
    fn same_boot_recovery_borrows_original_owners_until_shutdown() -> Result<(), String> {
        let inv = check(inventory(A, B))?;
        let log = Log::default();
        let mut owner = group(inv, &log)?;
        assert!(owner.with_live(|_, _, _| ()).is_err());
        owner
            .retain_until_power_loss()
            .map_err(|error| format!("{error:?}"))?;
        check(owner.start_once(&Admission::new()))?;
        let original = check(owner.with_live(|inventory, devices, shared| {
            assert_eq!(inventory, &inv);
            assert_eq!(shared.inventory(), &inv);
            devices
                .each_ref()
                .map(|device| device.as_ref().map(|d| (d.boot(), core::ptr::from_ref(d))))
        }))?;
        for _ in 0..3 {
            let current = check(owner.with_live(|_, devices, _| {
                devices
                    .each_ref()
                    .map(|device| device.as_ref().map(|d| (d.boot(), core::ptr::from_ref(d))))
            }))?;
            assert_eq!(current, original);
        }
        let _ = check(owner.advance())?;
        assert!(owner.with_live(|_, _, _| ()).is_err());
        Ok(())
    }

    #[test]
    fn binding_removal_stops_every_subsequent_startup_action() -> Result<(), String> {
        let inv = check(inventory(A, B))?;
        let expected = [
            Event::Start(A, StartupStage::Preflight),
            Event::Start(B, StartupStage::Preflight),
            Event::RetainShared,
            Event::Start(A, StartupStage::Retain),
            Event::Start(B, StartupStage::Retain),
            Event::Start(A, StartupStage::Connect),
            Event::Start(B, StartupStage::Connect),
            Event::Activate,
            Event::Start(A, StartupStage::Boot),
            Event::Start(B, StartupStage::Boot),
        ];
        for (index, event) in expected.iter().copied().enumerate() {
            let admission = Rc::new(Admission::new());
            let log = Log::default();
            let mut owner = group(inv, &log)?;
            log.borrow_mut().close_on = Some((event, admission.clone()));
            assert_eq!(
                owner.start_once(&admission),
                Err(StartupFailure::Admission(AdmissionError::Closed))
            );
            assert_eq!(log.borrow().events, expected[..=index]);
            assert_eq!(
                owner.is_private(),
                matches!(event, Event::Start(_, StartupStage::Preflight))
            );
            assert!(admission.drained());
            assert_eq!(owner.start_once(&admission), Err(StartupFailure::Consumed));
            let preboot = !matches!(event, Event::Activate | Event::Start(_, StartupStage::Boot));
            assert_eq!(check(owner.cancel_unbooted())?, preboot);
            if preboot {
                let rollback = if index < 2 { &[][..] } else { &ROLLBACK[..] };
                assert_eq!(&log.borrow().events[index + 1..], rollback);
                assert!(owner.is_private());
                assert_eq!(owner.phase(), Phase::Shutdown(Shutdown::CloseAdmission));
            } else {
                while check(owner.advance())?.is_some() {}
                assert_eq!(owner.phase(), Phase::Retired);
            }
        }
        let admission = Admission::new();
        admission.close();
        let log = Log::default();
        let mut owner = group(inv, &log)?;
        assert_eq!(
            owner.start_once(&admission),
            Err(StartupFailure::Admission(AdmissionError::Closed))
        );
        assert_eq!(log.borrow().events, []);
        assert!(owner.is_private());
        assert!(admission.drained());
        Ok(())
    }

    const ROLLBACK: [Event; 4] = [
        Event::CloseUnbooted,
        Event::CancelDevice(A),
        Event::CancelDevice(B),
        Event::CancelShared,
    ];

    #[test]
    fn preboot_rollback_failure_retains_the_original_group_until_retry() -> Result<(), String> {
        let inv = check(inventory(A, B))?;
        for (index, failing) in ROLLBACK.iter().copied().enumerate() {
            let log = Log::default();
            let mut owner = group(inv, &log)?;
            log.borrow_mut().fail = Some(Event::Start(B, StartupStage::Connect));
            assert!(owner.start_once(&Admission::new()).is_err());
            log.borrow_mut().events.clear();
            log.borrow_mut().fail = Some(failing);
            assert_eq!(
                owner.cancel_unbooted(),
                Err(OwnedError::Backend("injected"))
            );
            assert_eq!(log.borrow().events, ROLLBACK[..index]);
            assert!(!owner.is_private());
            assert_eq!(
                owner.start_once(&Admission::new()),
                Err(StartupFailure::Consumed)
            );
            assert_eq!(owner.phase(), Phase::Shutdown(Shutdown::CloseAdmission));

            log.borrow_mut().events.clear();
            assert!(check(owner.cancel_unbooted())?);
            assert!(owner.is_private());
            assert_eq!(log.borrow().events, ROLLBACK);
            assert!(check(owner.cancel_unbooted())?);
            assert_eq!(log.borrow().events, ROLLBACK);
            assert_eq!(owner.restart().err(), Some(Error::NotRetired));
        }
        Ok(())
    }

    #[test]
    fn cold_boot_only_retains_original_owners_after_exposure_without_retirement()
    -> Result<(), String> {
        let inv = check(inventory(A, B))?;
        for failed_start in [
            None,
            Some(Event::Start(B, StartupStage::Connect)),
            Some(Event::Start(B, StartupStage::Boot)),
        ] {
            let log = Log::default();
            let mut owner = group(inv, &log)?;
            check(owner.retain_until_power_loss())?;
            log.borrow_mut().fail = failed_start;
            let admission = Admission::new();
            assert_eq!(
                owner.start_once(&admission).is_err(),
                failed_start.is_some()
            );
            admission.close();
            assert!(!check(owner.cancel_unbooted())?);
            assert!(!owner.is_private());
            log.borrow_mut().events.clear();

            // Even a failed software barrier keeps the exact retained
            // cursor. A retry may join software, never stop firmware.
            log.borrow_mut().fail = Some(local(B, Phase::Shutdown(Shutdown::MaskInterrupts)));
            loop {
                match owner.advance() {
                    Ok(Some(_)) => (),
                    Ok(None) => return Err("software failure not observed".into()),
                    Err(failure) => {
                        assert_eq!(
                            failure.step,
                            Progress::Device {
                                boot: B,
                                phase: Phase::Shutdown(Shutdown::MaskInterrupts),
                            }
                        );
                        break;
                    }
                }
            }
            while check(owner.advance())?.is_some() {}
            assert_eq!(
                owner.phase(),
                Phase::GroupShutdown(GroupShutdown::HaltPoweredDma)
            );
            let expected = [
                Event::Close,
                local(A, Phase::Shutdown(Shutdown::CloseAdmission)),
                local(B, Phase::Shutdown(Shutdown::CloseAdmission)),
                local(A, Phase::Shutdown(Shutdown::MaskInterrupts)),
                local(B, Phase::Shutdown(Shutdown::MaskInterrupts)),
                Event::JoinProducers,
                local(A, Phase::Shutdown(Shutdown::JoinCallbacks)),
                local(B, Phase::Shutdown(Shutdown::JoinCallbacks)),
                Event::Join,
            ];
            assert_eq!(log.borrow().events, expected);
            assert!(check(owner.advance())?.is_none());
            assert_eq!(owner.restart().err(), Some(Error::NotRetired));
            assert!(!check(owner.cancel_unbooted())?);
            assert_eq!(
                owner.start_once(&Admission::new()),
                Err(StartupFailure::Consumed)
            );
            assert_eq!(log.borrow().events, expected);
        }
        Ok(())
    }

    fn diagnostic_admission(
        inv: Inventory,
    ) -> Result<wireless_ath12k::platform_group::DiagnosticAdmission, String> {
        use wireless_ath12k::platform_group::BootProgress;
        let mut progress = BootProgress::new(inv);
        for boot in inv.boots().iter().flatten() {
            check(progress.ready(*boot))?;
        }
        assert!(progress.request_diagnostic());
        progress
            .diagnostic_admission()
            .ok_or_else(|| "missing receipt".into())
    }

    #[test]
    fn diagnostic_requires_successful_start_and_complete_cold_park() -> Result<(), String> {
        let inv = check(inventory(A, B))?;
        let receipt = diagnostic_admission(inv)?;
        for (cold, failed_start) in [
            (false, None),
            (true, Some(Event::Start(B, StartupStage::Connect))),
            (true, Some(Event::Start(B, StartupStage::Boot))),
        ] {
            let log = Log::default();
            let mut owner = group(inv, &log)?;
            if cold {
                check(owner.retain_until_power_loss())?;
            }
            assert_eq!(
                owner.diagnose_parked(&receipt),
                Err(DiagnosticError::NotParked)
            );
            log.borrow_mut().fail = failed_start;
            let admission = Admission::new();
            assert_eq!(
                owner.start_once(&admission).is_err(),
                failed_start.is_some()
            );
            admission.close();
            loop {
                assert_eq!(
                    owner.diagnose_parked(&receipt),
                    Err(DiagnosticError::NotParked)
                );
                if owner.phase() == Phase::GroupShutdown(GroupShutdown::HaltPoweredDma) {
                    break;
                }
                check(owner.advance())?;
            }
            assert!(!log.borrow().events.contains(&Event::Diagnostic));
            assert_eq!(log.borrow().diagnostic_attempts, 0);
        }

        // Even a software park invoked without any startup attempt cannot
        // manufacture the original successful-start receipt.
        let log = Log::default();
        let mut owner = group(inv, &log)?;
        check(owner.retain_until_power_loss())?;
        while check(owner.advance())?.is_some() {}
        assert_eq!(
            owner.diagnose_parked(&receipt),
            Err(DiagnosticError::NotParked)
        );
        assert_eq!(log.borrow().diagnostic_attempts, 0);
        Ok(())
    }

    #[test]
    fn diagnostic_is_one_shot_even_on_failure_and_never_grants_retirement() -> Result<(), String> {
        let inv = check(inventory(A, B))?;
        let receipt = diagnostic_admission(inv)?;
        for fails in [false, true] {
            let log = Log::default();
            let mut owner = group(inv, &log)?;
            check(owner.retain_until_power_loss())?;
            let admission = Admission::new();
            check(owner.start_once(&admission))?;
            admission.close();
            log.borrow_mut().fail = Some(Event::Join);
            while owner.phase() != Phase::JoinGroupCallbacks {
                assert_eq!(
                    owner.diagnose_parked(&receipt),
                    Err(DiagnosticError::NotParked)
                );
                check(owner.advance())?;
            }
            assert!(owner.advance().is_err());
            assert_eq!(
                owner.diagnose_parked(&receipt),
                Err(DiagnosticError::NotParked)
            );
            check(owner.advance())?;
            let foreign = diagnostic_admission(check(inventory(OLD, B))?)?;
            assert_eq!(
                owner.diagnose_parked(&foreign),
                Err(DiagnosticError::Foreign)
            );
            if fails {
                log.borrow_mut().fail = Some(Event::Diagnostic);
            }
            assert_eq!(
                owner.diagnose_parked(&receipt),
                if fails {
                    Err(DiagnosticError::Backend("injected"))
                } else {
                    Ok(())
                }
            );
            let events = log.borrow().events.clone();
            assert_eq!(events.contains(&Event::Diagnostic), !fails);
            assert_eq!(
                owner.diagnose_parked(&receipt),
                Err(DiagnosticError::Consumed)
            );
            assert_eq!(log.borrow().diagnostic_attempts, 1);
            assert_eq!(
                owner.phase(),
                Phase::GroupShutdown(GroupShutdown::HaltPoweredDma)
            );
            assert!(check(owner.advance())?.is_none());
            assert_eq!(owner.restart().err(), Some(Error::NotRetired));
            assert!(!check(owner.cancel_unbooted())?);
            assert_eq!(log.borrow().events, events);
            assert!(
                !events.iter().any(|event| matches!(
                    event,
                    Event::Physical(_) | Event::Drain | Event::Release
                ))
            );
        }
        Ok(())
    }

    #[test]
    fn live_diagnostic_joins_shared_producers_before_device_shutdown() -> Result<(), String> {
        let inv = check(inventory(A, B))?;
        let receipt = diagnostic_admission(inv)?;
        let foreign = diagnostic_admission(check(inventory(OLD, B))?)?;
        for failure in [
            None,
            Some(Event::Close),
            Some(Event::JoinProducers),
            Some(Event::LiveDiagnostic),
        ] {
            let log = Log::default();
            let mut owner = group(inv, &log)?;
            check(owner.retain_until_power_loss())?;
            assert_eq!(
                owner.prepare_live_diagnostic(&receipt),
                Err(DiagnosticError::NotParked)
            );
            let admission = Admission::new();
            check(owner.start_once(&admission))?;
            admission.close();
            assert_eq!(
                owner.prepare_live_diagnostic(&foreign),
                Err(DiagnosticError::Foreign)
            );
            log.borrow_mut().fail = failure;
            assert_eq!(
                owner.prepare_live_diagnostic(&receipt),
                if failure.is_some() {
                    Err(DiagnosticError::Backend("injected"))
                } else {
                    Ok(())
                }
            );
            assert_eq!(
                owner.prepare_live_diagnostic(&receipt),
                Err(DiagnosticError::Consumed)
            );
            assert_eq!(owner.phase(), Phase::Shutdown(Shutdown::CloseAdmission));
            while check(owner.advance())?.is_some() {}
            assert_eq!(
                owner.diagnose_parked(&receipt),
                if failure.is_some() {
                    Err(DiagnosticError::Consumed)
                } else {
                    Ok(())
                }
            );
            let events = &log.borrow().events;
            for step in [Event::Close, Event::JoinProducers] {
                assert_eq!(events.iter().filter(|event| **event == step).count(), 1);
            }
            assert_eq!(events.contains(&Event::LiveDiagnostic), failure.is_none());
            assert_eq!(events.contains(&Event::Diagnostic), failure.is_none());
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, Event::Physical(_) | Event::Drain | Event::Release))
            );
            assert_eq!(owner.restart().err(), Some(Error::NotRetired));
        }
        Ok(())
    }

    fn inputs(inventory: Inventory, log: &Log) -> ([Option<Device>; MAX_DEVICES], Shared) {
        (
            inventory.boots().map(|boot| {
                boot.map(|boot| Device {
                    boot,
                    log: log.clone(),
                })
            }),
            Shared {
                inventory,
                log: log.clone(),
            },
        )
    }

    fn group(inventory: Inventory, log: &Log) -> Result<Group, String> {
        let (devices, shared) = inputs(inventory, log);
        check(Group::new(
            &inventory,
            &mut Some(devices),
            &mut Some(shared),
        ))
    }

    #[test]
    fn exact_owners_are_transferred_only_on_valid_inventory() -> Result<(), String> {
        let inventory = check(inventory(A, B))?;
        let log = Log::default();
        let (mut devices, shared) = inputs(inventory, &log);
        devices.swap(0, 2);
        let mut devices = Some(devices);
        let mut shared = Some(shared);
        assert_eq!(
            Group::new(&inventory, &mut devices, &mut shared).err(),
            Some(OwnedError::Inventory)
        );
        assert!(devices.is_some());
        assert!(shared.is_some());
        devices.as_mut().ok_or("lost devices")?.swap(0, 2);
        let mut group = check(Group::new(&inventory, &mut devices, &mut shared))?;
        assert!(devices.is_none());
        assert!(shared.is_none());
        assert_eq!(group.restart().err(), Some(Error::NotRetired));
        assert!(group.is_private());
        assert_eq!(log.borrow().events.len(), 0);
        Ok(())
    }

    #[test]
    fn readiness_requires_each_original_member_even_with_sparse_slots() -> Result<(), String> {
        use wireless_ath12k::platform_group::BootProgress;
        let inventory = check(inventory(A, B))?;
        let mut progress = BootProgress::new(inventory);
        check(progress.ready(A))?;
        check(progress.ready(A))?;
        assert!(!progress.complete());
        assert!(progress.ready(OLD).is_err());
        assert!(!progress.complete());
        check(progress.ready(B))?;
        assert!(progress.complete());
        Ok(())
    }

    #[test]
    fn diagnostic_intent_requires_both_ready_callbacks_and_is_revoked_by_fault()
    -> Result<(), String> {
        use wireless_ath12k::platform_group::{BootProgress, Error as GroupError};
        let inv = check(inventory(A, B))?;
        let mut progress = BootProgress::new(inv);
        assert!(!progress.request_diagnostic());
        assert!(progress.diagnostic_admission().is_none());
        check(progress.ready(A))?;
        check(progress.ready(A))?;
        assert_eq!(progress.ready(OLD), Err(GroupError::Foreign));
        assert!(!progress.request_diagnostic());
        check(progress.ready(B))?;
        assert!(progress.request_diagnostic());
        assert!(progress.diagnostic_requested());
        assert!(progress.diagnostic_admission().is_some());
        assert!(progress.invalidated());
        assert!(!progress.restart_allowed());
        assert!(!progress.request_diagnostic());
        assert_eq!(progress.invalidate(OLD, false), Err(GroupError::Foreign));
        assert!(progress.diagnostic_requested());
        for recover in [true, false] {
            let mut candidate = progress.clone();
            assert!(!check(candidate.invalidate(B, recover))?);
            assert!(!candidate.diagnostic_requested());
            assert!(candidate.diagnostic_admission().is_none());
            assert!(!candidate.restart_allowed());
            assert!(!candidate.request_diagnostic());
            assert_eq!(candidate.ready(B), Err(GroupError::Closed));
        }
        let mut fault = BootProgress::new(inv);
        check(fault.ready(A))?;
        assert!(check(fault.invalidate(A, false))?);
        assert!(!fault.request_diagnostic());
        assert_eq!(fault.ready(B), Err(GroupError::Closed));
        Ok(())
    }

    #[test]
    fn terminal_fault_revokes_a_pending_successor_without_reopening_the_epoch() -> Result<(), String>
    {
        use wireless_ath12k::platform_group::{BootProgress, Error as GroupError};
        let inventory = check(inventory(A, B))?;
        let mut progress = BootProgress::new(inventory);
        check(progress.ready(A))?;
        check(progress.ready(B))?;
        assert!(check(progress.invalidate(A, true))?);
        assert!(progress.invalidated());
        assert!(progress.restart_allowed());
        // A foreign notification cannot revoke the original group's
        // recovery while its private successor is being constructed.
        assert_eq!(progress.invalidate(OLD, false), Err(GroupError::Foreign));
        assert!(progress.restart_allowed());
        // But an original member's terminal fault vetoes the commit.
        assert!(!check(progress.invalidate(B, false))?);
        assert!(!progress.restart_allowed());
        assert!(!check(progress.invalidate(A, true))?);
        assert_eq!(progress.ready(B), Err(GroupError::Closed));
        assert!(!progress.restart_allowed());
        assert!(progress.invalidated());
        Ok(())
    }

    #[test]
    fn startup_fault_cannot_be_upgraded_by_late_readiness_or_recoverable_fault()
    -> Result<(), String> {
        use wireless_ath12k::platform_group::{BootProgress, Error as GroupError};
        let inventory = check(inventory(A, B))?;
        let mut progress = BootProgress::new(inventory);
        check(progress.ready(A))?;
        assert!(check(progress.invalidate(A, true))?);
        assert_eq!(progress.ready(B), Err(GroupError::Closed));
        assert!(!check(progress.invalidate(B, true))?);
        assert!(!progress.restart_allowed());
        let mut local = BootProgress::new(inventory);
        check(local.ready(A))?;
        check(local.ready(B))?;
        local.halt();
        assert!(!check(local.invalidate(A, true))?);
        assert!(!local.restart_allowed());
        Ok(())
    }

    fn wave7_binding_fixture() -> Result<
        (
            wireless_ath12k::platform_group::Topology,
            [wireless_ath12k::platform_group::Binding; 2],
        ),
        String,
    > {
        use wireless_ath12k::{
            ce_hw::Chip,
            platform_group::{Binding, Node, NodeId, Topology},
            radio_profile::Wave7Rf,
        };
        let node_a = NodeId(A.device);
        let node_b = NodeId(B.device);
        let topology = check(Topology::new(&[
            Node {
                id: node_a,
                chip: Chip::Ipq5332,
                next: Some(node_b),
                previous: Some(node_b),
                controller: true,
            },
            Node {
                id: node_b,
                chip: Chip::Qcn6432,
                next: Some(node_a),
                previous: Some(node_a),
                controller: false,
            },
        ]))?;
        let first = Binding {
            node: node_a,
            rf: Wave7Rf::Integrated,
            boot: A,
            firmware_mlo: None,
        };
        let second = Binding {
            node: node_b,
            rf: Wave7Rf::External5,
            boot: B,
            firmware_mlo: Some(true),
        };
        Ok((topology, [first, second]))
    }

    #[test]
    fn firmware_restart_preserves_linux_leases_and_rejects_stale_boots() -> Result<(), String> {
        use wireless_ath12k::{
            platform_group::{Binding, BindingPhase, Bindings, BootProgress},
            radio_profile::Wave7Rf,
        };
        let (topology, [first, second]) = wave7_binding_fixture()?;
        let mut leases = Bindings::new(topology);
        assert!(check(leases.admit(second))?.is_none());
        let inventory = check(leases.admit(first))?.ok_or("incomplete topology")?;
        check(leases.running())?;

        let log = Log::default();
        let mut original = group(inventory, &log)?;
        check(original.start_once(&Admission::new()))?;
        leases.close();
        // Fail the real final physical barrier. No successor exists yet.
        log.borrow_mut().fail = Some(Event::Physical(GroupShutdown::StopDma));
        while original.advance().is_ok_and(|step| step.is_some()) {}
        assert_eq!(
            original.phase(),
            Phase::GroupShutdown(GroupShutdown::StopDma)
        );
        assert!(original.restart().is_err());
        assert_eq!(
            leases.detach(first),
            Err(wireless_ath12k::platform_group::Error::Closed)
        );
        while check(original.advance())?.is_some() {}
        check(leases.finish(false))?;
        let (proof, shared) = check(original.restart())?;
        assert!(Rc::ptr_eq(&shared.log, &log));
        let mut replacements = [None; MAX_DEVICES];
        let first_new = Binding {
            boot: proof.next().boots()[0].ok_or("missing first successor")?,
            ..first
        };
        let second_new = Binding {
            boot: proof.next().boots()[1].ok_or("missing second successor")?,
            ..second
        };
        replacements[0] = Some(first_new);
        replacements[1] = Some(second_new);
        let mut detached = leases.clone();
        check(detached.detach(second))?;
        assert!(detached.restart(&proof, &replacements).is_err());
        let mut wrong = replacements;
        wrong[1] = Some(Binding {
            rf: Wave7Rf::External6,
            ..second_new
        });
        assert!(leases.restart(&proof, &wrong).is_err());
        check(leases.restart(&proof, &replacements))?;
        assert_eq!(leases.phase(), BindingPhase::Starting);
        assert!(leases.contains(first) && leases.contains(second));
        assert!(!leases.contains(first_new) && !leases.contains(second_new));
        let mut next = BootProgress::new(*proof.next());
        assert!(!next.contains(A) && !next.contains(B));
        assert!(next.ready(A).is_err());
        assert!(next.ready(B).is_err());
        check(next.ready(first_new.boot))?;
        assert!(!next.complete());
        check(next.ready(second_new.boot))?;
        assert!(next.complete());

        // A previous proof cannot reopen a later retired epoch.
        check(leases.running())?;
        leases.close();
        let mut successor = group(*proof.next(), &Log::default())?;
        check(successor.start_once(&Admission::new()))?;
        while check(successor.advance())?.is_some() {}
        check(leases.finish(false))?;
        assert!(leases.restart(&proof, &replacements).is_err());
        check(leases.detach(first))?;
        check(leases.detach(second))?;
        assert!(leases.reapable());
        Ok(())
    }

    #[test]
    fn shared_barriers_preserve_original_owners_through_every_failure() -> Result<(), String> {
        let inventory = check(inventory(A, B))?;
        let log = Log::default();
        let mut group = group(inventory, &log)?;
        let mut expected = vec![Event::Close];
        for action in [Shutdown::CloseAdmission, Shutdown::MaskInterrupts] {
            expected.extend([A, B].map(|boot| local(boot, Phase::Shutdown(action))));
        }
        expected.push(Event::JoinProducers);
        expected.extend([A, B].map(|boot| local(boot, Phase::Shutdown(Shutdown::JoinCallbacks))));
        expected.push(Event::Join);
        expected.push(Event::Physical(GroupShutdown::HaltPoweredDma));
        expected.extend([A, B].map(|boot| local(boot, Phase::Shutdown(Shutdown::StopFirmware))));
        expected.push(Event::Physical(GroupShutdown::StopDma));
        expected.extend([A, B].map(|boot| local(boot, Phase::DrainOwners)));
        expected.extend([Event::Drain, Event::Release]);
        expected.extend([A, B].map(|boot| local(boot, Phase::ReleaseResources)));
        for event in [
            Event::Close,
            Event::JoinProducers,
            Event::Join,
            Event::Physical(GroupShutdown::HaltPoweredDma),
            local(B, Phase::Shutdown(Shutdown::StopFirmware)),
            Event::Physical(GroupShutdown::StopDma),
            Event::Drain,
            Event::Release,
            local(A, Phase::ReleaseResources),
        ] {
            log.borrow_mut().fail = Some(event);
            loop {
                let phase = group.phase();
                match group.advance() {
                    Err(failure) => {
                        assert_eq!(failure.reason, OwnedError::Backend("injected"));
                        assert_eq!(group.phase(), phase);
                        break;
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => return Err("failed to encounter injected barrier".into()),
                }
            }
        }
        while check(group.advance())?.is_some() {}
        assert_eq!(group.phase(), Phase::Retired);
        // Each successful barrier is executed exactly once, even when a
        // later group-wide barrier fails.
        assert_eq!(log.borrow().events, expected);
        let (restart, shared) = check(group.restart())?;
        assert_eq!(restart.old(), &inventory);
        assert_eq!(shared.inventory(), &inventory);
        assert!(Rc::ptr_eq(&shared.log, &log));
        Ok(())
    }
}

#[test]
fn owned_activity_survives_original_runtime_borrow_and_close() -> Result<(), String> {
    use std::{sync::Arc, thread};
    let barrier = Arc::new(Admission::new());
    let activity = check(Admission::enter_owned(barrier.clone()))?;
    let borrowed = check(barrier.enter())?;
    let observed = barrier.clone();
    barrier.close();
    drop(borrowed);
    assert!(!observed.drained());
    drop(barrier);
    assert_eq!(
        Admission::enter_owned(observed.clone()).err(),
        Some(AdmissionError::Closed)
    );
    thread::spawn(move || drop(activity))
        .join()
        .map_err(|_| "producer thread failed".to_owned())?;
    assert!(observed.drained());
    Ok(())
}

#[test]
fn same_boot_pause_drains_original_leases_and_terminal_close_wins() -> Result<(), String> {
    use std::sync::Arc;
    use wireless_ath12k::platform_lifecycle::PauseError;

    let owner = Arc::new(Admission::new());
    let tx = check(Admission::enter_owned(owner.clone()))?;
    let rx = check(owner.enter())?;
    let pause = check(Admission::pause_owned(owner.clone()))?;
    assert!(!owner.is_open());
    assert_eq!(owner.enter().err(), Some(AdmissionError::Closed));
    assert_eq!(
        Admission::pause_owned(owner.clone()).err(),
        Some(PauseError::AlreadyPaused)
    );
    assert!(!owner.drained());
    assert!(!pause.drained());
    let Err((error, pause)) = pause.resume() else {
        return Err("live owners must prevent resume".into());
    };
    assert_eq!(error, PauseError::Busy);
    drop(tx);
    assert!(!pause.drained());
    drop(rx);
    assert!(pause.drained());
    assert!(!owner.drained(), "software pause is not terminal close");
    check(pause.resume())?;
    assert!(owner.enter().is_ok());

    let tx = check(owner.enter())?;
    let pause = check(Admission::pause_owned(owner.clone()))?;
    owner.close();
    drop(tx);
    assert!(owner.drained());
    assert!(!pause.drained());
    assert_eq!(
        pause.resume().err().map(|(reason, _)| reason),
        Some(PauseError::Closed)
    );
    assert_eq!(
        Admission::pause_owned(owner.clone()).err(),
        Some(PauseError::Closed)
    );
    assert!(!owner.is_open());
    Ok(())
}

#[test]
fn abandoned_pause_never_reopens_admission() -> Result<(), String> {
    use std::sync::Arc;
    let owner = Arc::new(Admission::new());
    drop(check(Admission::pause_owned(owner.clone()))?);
    assert!(!owner.is_open());
    assert!(!owner.drained());
    owner.close();
    assert!(owner.drained());
    Ok(())
}

#[test]
fn notified_producer_leases_wake_only_on_last_paused_return() -> Result<(), String> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use wireless_ath12k::platform_lifecycle::DrainWake;

    #[derive(Debug, Clone)]
    struct Gate(Arc<(Admission, AtomicUsize)>);
    impl AsRef<Admission> for Gate {
        fn as_ref(&self) -> &Admission {
            &self.0.0
        }
    }
    impl core::ops::Deref for Gate {
        type Target = Admission;
        fn deref(&self) -> &Admission {
            self.as_ref()
        }
    }
    impl DrainWake for Gate {
        fn wake_drained(&self) {
            self.0.1.fetch_add(1, Ordering::Relaxed);
        }
    }

    let owner = Gate(Arc::new((Admission::new(), AtomicUsize::new(0))));
    let count = || owner.0.1.load(Ordering::Relaxed);
    drop(check(Admission::enter_notified(&owner))?);
    assert_eq!(count(), 0);
    let queued = check(Admission::enter_notified(owner.clone()))?;
    let callback = check(Admission::enter_notified(&owner))?;
    let pause = check(Admission::pause_owned(owner.clone()))?;
    assert!(!pause.drained());
    drop(callback);
    assert_eq!(count(), 0);
    drop(queued);
    assert_eq!(count(), 1);
    assert!(pause.drained());
    check(pause.resume())?;
    let queued = check(Admission::enter_notified(owner.clone()))?;
    let pause = check(Admission::pause_owned(owner.clone()))?;
    owner.close();
    drop(queued);
    assert_eq!(count(), 1);
    assert!(owner.drained());
    assert!(!pause.drained());
    assert!(pause.resume().is_err());
    Ok(())
}

#[test]
fn ordinary_runtime_remains_paused_until_original_firmware_finishes() -> Result<(), String> {
    use wireless_ath12k::platform_lifecycle::RuntimeRecovery;
    let mut runtime = RuntimeRecovery::default();
    assert!(runtime.open());
    assert!(runtime.complete().is_err());
    assert!(runtime.restored().is_err());
    for _ in 0..2 {
        check(runtime.pause())?;
        assert!(!runtime.open());
        assert!(runtime.pause().is_err());
        assert!(runtime.complete().is_err());
        check(runtime.restored())?;
        assert!(!runtime.open());
        assert!(runtime.restored().is_err());
        check(runtime.complete())?;
        assert!(runtime.open());
    }
    Ok(())
}
