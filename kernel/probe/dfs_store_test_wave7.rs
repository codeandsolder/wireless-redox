// SPDX-License-Identifier: GPL-2.0-only
//! Use the actual production physical recovery service with a synthetic
//! factory record. The original 5 GHz history survives a 6 GHz selection.

use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_group::{Binding, NodeId},
    platform_lifecycle::{Admission, Inventory, MAX_DEVICES},
    radio_profile::Wave7Rf,
    transport::BootIdentity,
};
use wireless_cfg80211::regulatory::{
    DfsSlot, DfsState,
    dfs_io::{Operation, RadioKey, Status},
};

use super::{
    dfs_store::{
        Broker, DeferredJournal, Journal, Preboot, Recovery, UnqualifiedJournal, monotonic_ms,
    },
    reboot::{self, CHANNELS, NOP, SAVED},
    wave7_dfs_identity::FactoryIdentity,
    wave7_services::{DfsHistory, PhysicalRadios, Services},
    wireless_core::Arena,
};

#[path = "dfs_store_test_wave7_transfer.rs"]
mod transfer;

struct Fixture {
    services: Arc<Services>,
    pending: UnqualifiedJournal,
    radio: NonZeroU64,
    missing: UnqualifiedJournal,
    missing_observed: (u64, u64),
    missing_radio: NonZeroU64,
    integrated: DeferredJournal,
    integrated_history: DfsHistory,
}

kernel::sync::global_lock! {
    // SAFETY: the isolated module initializes this before daemon startup.
    unsafe(uninit) static FIXTURE: Mutex<Option<Fixture>> = None;
}

fn factory() -> Result<FactoryIdentity> {
    FactoryIdentity::from_factory_record([4, 1, 2, 3, 4, 5, 8, 1, 2, 3, 4, 5]).ok_or(EINVAL)
}

fn binding(rf: Wave7Rf, device: NonZeroU64) -> Binding {
    Binding {
        rf,
        node: NodeId(device),
        boot: BootIdentity {
            device,
            generation: NonZeroU64::MIN,
        },
        firmware_mlo: None,
    }
}

fn external(rf: Wave7Rf) -> Binding {
    binding(rf, NonZeroU64::MIN.saturating_add(1))
}

fn inventory(bindings: [Option<Binding>; MAX_DEVICES]) -> Result<Inventory> {
    Inventory::new(&bindings.map(|slot| slot.map(|binding| binding.boot))).map_err(|_| EINVAL)
}

#[inline(never)]
fn persistent_group(services: &Arc<Services>) -> Result {
    let integrated = binding(Wave7Rf::Integrated, NonZeroU64::MIN);
    let external = external(Wave7Rf::External6);
    let original = [Some(integrated), None, Some(external)];
    let inv = inventory(original)?;
    let group = PhysicalRadios::new(services, &inv, original.into_iter().flatten())?;
    let admission = Arc::new(Admission::new(), GFP_KERNEL)?;
    let initial = group.bind(&inv, original.into_iter().flatten(), admission.clone())?;
    let first = initial[0].as_ref().ok_or(EINVAL)?.radio();
    let second = initial[2].as_ref().ok_or(EINVAL)?.radio();
    if first == second {
        return Err(EINVAL);
    }
    let mut next = original;
    for member in next.iter_mut().flatten() {
        member.boot.generation = member.boot.generation.saturating_add(1);
    }
    let next_inv = inventory(next)?;
    let next_gate = Arc::new(Admission::new(), GFP_KERNEL)?;
    if group
        .bind(&next_inv, next.into_iter().flatten(), next_gate.clone())
        .is_ok()
    {
        return Err(EINVAL);
    }
    admission.close();
    let incomplete = [next[0], None, None];
    if group
        .bind(
            &inventory(incomplete)?,
            incomplete.into_iter().flatten(),
            next_gate.clone(),
        )
        .is_ok()
    {
        return Err(EINVAL);
    }
    let mut foreign = next;
    foreign[2] = Some(binding(
        Wave7Rf::External6,
        NonZeroU64::MIN.saturating_add(2),
    ));
    if group
        .bind(
            &inventory(foreign)?,
            foreign.into_iter().flatten(),
            next_gate.clone(),
        )
        .is_ok()
    {
        return Err(EINVAL);
    }
    let mut wrong = next;
    wrong[2].as_mut().ok_or(EINVAL)?.rf = Wave7Rf::External5;
    if group
        .bind(&next_inv, wrong.into_iter().flatten(), next_gate.clone())
        .is_ok()
    {
        return Err(EINVAL);
    }
    wrong = next;
    wrong[2].as_mut().ok_or(EINVAL)?.node = NodeId(NonZeroU64::MIN);
    if group
        .bind(&next_inv, wrong.into_iter().flatten(), next_gate.clone())
        .is_ok()
    {
        return Err(EINVAL);
    }
    let successor = group.bind(&next_inv, next.into_iter().flatten(), next_gate.clone())?;
    if successor[0].as_ref().ok_or(EINVAL)?.radio() != first
        || successor[2].as_ref().ok_or(EINVAL)?.radio() != second
        || initial[0].as_ref().ok_or(EINVAL)?.returned().is_ok()
    {
        return Err(EINVAL);
    }
    // Both physical keys are already reserved, even though neither
    // unknown history has been initialized or qualified.
    if !matches!(services.preboot(integrated), Err(EBUSY))
        || !matches!(services.preboot(external), Err(EBUSY))
    {
        return Err(EINVAL);
    }
    next_gate.close();
    drop((initial, successor, group));
    Ok(())
}

#[inline(never)]
pub(super) fn prepare(broker: &Arc<Broker>) -> Result {
    // SAFETY: called once by the module, before any daemon callback.
    unsafe { FIXTURE.init() };
    let services = Services::new(broker.clone(), factory()?)?;
    persistent_group(&services)?;
    transfer::prepare(broker)?;
    let preboot = services.preboot(external(Wave7Rf::External6))?;
    let radio = preboot.radio();
    let Preboot::Unqualified(pending) = preboot else {
        return Err(EINVAL);
    };
    let Recovery::Deferred(integrated, integrated_history) =
        services.recover(binding(Wave7Rf::Integrated, NonZeroU64::MIN), &[], NOP)?
    else {
        return Err(EINVAL);
    };
    if integrated_history.radio() == radio
        || integrated_history.dfs().len() != 14
        || integrated_history
            .dfs()
            .iter()
            .any(|slot| slot.state().is_some())
    {
        return Err(EINVAL);
    }
    // Invalid qualification must return the original unresolved key.
    let Err((EINVAL, pending)) =
        pending.qualify(&CHANNELS, NOP - 1, |n| Arena::allocate(n, DfsSlot::empty))
    else {
        return Err(EINVAL);
    };
    // The failed qualification retains the same physical key even
    // when the second request selects a different external RF path.
    if !matches!(services.preboot(external(Wave7Rf::External5)), Err(EBUSY)) {
        return Err(EINVAL);
    }
    // A separate physical key is never written by the fixture. The
    // late daemon must confirm absence, without restarting the NOP.
    let missing_radio = NonZeroU64::new(100).ok_or(EINVAL)?;
    let before = monotonic_ms();
    let Preboot::Unqualified(missing) = Journal::preboot(
        broker.clone(),
        RadioKey([20; 16]),
        missing_radio,
        &CHANNELS,
        |n| Arena::allocate(n, DfsSlot::empty),
    )?
    else {
        return Err(EINVAL);
    };
    let after = monotonic_ms();
    *FIXTURE.lock() = Some(Fixture {
        services,
        pending,
        radio,
        missing,
        missing_observed: (before, after),
        missing_radio,
        integrated,
        integrated_history,
    });
    Ok(())
}

#[inline(never)]
pub(super) fn recover(broker: &Arc<Broker>) -> Result {
    let key = RadioKey(factory()?.qcn6432_key());
    let before = broker.transact(Operation::Load, key, &[])?;
    if before.status == Status::Missing {
        reboot::with_fresh_owner(|owner| {
            reboot::seed_history(broker, key, owner)?;
            reboot::save_with_clock(broker, key, owner, SAVED, None)
        })?;
    } else if before.status != Status::Ok {
        return Err(EIO);
    }
    let saved = broker.transact(Operation::Load, key, &[])?;
    let Fixture {
        services,
        pending,
        radio: old,
        missing,
        missing_observed,
        missing_radio,
        integrated,
        integrated_history,
    } = FIXTURE.lock().take().ok_or(EINVAL)?;
    verify_missing(missing, missing_radio, missing_observed)?;
    // A previously qualified but deferred integrated owner may now
    // acquire writable journal custody without losing its original time.
    let original = (integrated_history.radio(), integrated_history.last_time());
    let (integrated, integrated_history) = services
        .retry(integrated, integrated_history)
        .map_err(|(error, _, _)| error)?;
    if (integrated_history.radio(), integrated_history.last_time()) != original
        || integrated_history.dfs().len() != 14
        || integrated_history
            .dfs()
            .iter()
            .any(|slot| slot.state().is_some())
    {
        return Err(EINVAL);
    }
    drop((integrated, integrated_history));
    // The daemon now has the original valid journal. A failed
    // allocation must retain the original unresolved reservation.
    let Err((ENOMEM, pending)) =
        pending.qualify(&CHANNELS, NOP, |_| Err::<Arena<DfsSlot>, _>(ENOMEM))
    else {
        return Err(EINVAL);
    };
    if !matches!(services.preboot(external(Wave7Rf::External5)), Err(EBUSY)) {
        return Err(EINVAL);
    }
    // The exact preboot identity has never issued a grant or checkpoint.
    // Restore directly, with no provisional RF authority or reincarnation.
    let Recovery::Ready(journal, history) = pending
        .qualify(&CHANNELS, NOP, |n| Arena::allocate(n, DfsSlot::empty))
        .map_err(|(error, _)| error)?
    else {
        return Err(EINVAL);
    };
    if history.radio() != old || history.dfs().len() != 88
        || !history.dfs().iter().any(|slot| {
            matches!(slot.state(), Some((c, DfsState::AvailableIndefinitely { .. })) if c == CHANNELS[0])
        })
    {
        return Err(EINVAL);
    }
    if !matches!(
        services.recover(external(Wave7Rf::External5), &CHANNELS, NOP),
        Err(EBUSY)
    ) {
        return Err(EINVAL);
    }
    let next = history.radio();
    drop((journal, history));
    let Preboot::Recovered(_journal, history) = services.preboot(external(Wave7Rf::External5))?
    else {
        return Err(EINVAL);
    };
    if history.radio() <= next || history.dfs().len() != 88
        || !history.dfs().iter().any(|slot| {
            matches!(slot.state(), Some((c, DfsState::AvailableIndefinitely { .. })) if c == CHANNELS[0])
        })
    {
        return Err(EINVAL);
    }
    drop((_journal, history));
    persistent_group(&services)?;
    let after = broker.transact(Operation::Load, key, &[])?;
    if after.status != Status::Ok || after.journal() != saved.journal() {
        return Err(EIO);
    }
    transfer::recover(broker)?;
    pr_info!("DFS STORE WAVE7 PHYSICAL SWITCH PASS\n");
    pr_info!("DFS STORE WAVE7 PERSISTENT PREBOOT PASS\n");
    pr_info!("DFS STORE WAVE7 LATE JOURNAL RECOVERY PASS\n");
    Ok(())
}

/// A late authoritative missing reply preserves the original
/// preboot NOP instant, rather than starting a new interval.
#[inline(never)]
fn verify_missing(pending: UnqualifiedJournal, radio: NonZeroU64, observed: (u64, u64)) -> Result {
    let Recovery::Ready(_journal, history) = pending
        .qualify(&CHANNELS, NOP, |n| Arena::allocate(n, DfsSlot::empty))
        .map_err(|(error, _)| error)?
    else {
        return Err(EINVAL);
    };
    if history.radio() != radio
        || !(observed.0..=observed.1).contains(&history.last_time())
        || history.dfs().len() != CHANNELS.len()
        || history
            .dfs()
            .iter()
            .filter_map(|s| s.state())
            .map(|(c, _)| c)
            .ne(CHANNELS)
        || history
            .dfs()
            .iter()
            .filter_map(|s| s.state())
            .any(|(_, state)| {
                state
                    != (DfsState::NonOccupancy {
                        until_ms: history.last_time() + NOP,
                    })
            })
    {
        return Err(EINVAL);
    }
    pr_info!("DFS STORE WAVE7 LATE JOURNAL MISSING PASS\n");
    Ok(())
}

pub(super) fn clear() {
    transfer::clear();
    *FIXTURE.lock() = None;
}
