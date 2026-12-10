// SPDX-License-Identifier: GPL-2.0-only
//! Use the actual production physical recovery service with a synthetic
//! factory record. The original 5 GHz history survives a 6 GHz selection.

use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_group::{Binding, NodeId},
    platform_lifecycle::{Inventory, MAX_DEVICES},
    radio_profile::Wave7Rf,
    transport::BootIdentity,
};
use wireless_cfg80211::regulatory::{
    DfsSlot, DfsState,
    dfs_io::{Operation, RadioKey, Status},
};

use super::{
    dfs_store::{Broker, Preboot, Recovery, UnqualifiedJournal, monotonic_ms},
    reboot::{self, CHANNELS, NOP, SAVED},
    wave7_dfs_identity::FactoryIdentity,
    wave7_services::{PhysicalRadios, Services},
    wireless_core::Arena,
};

struct Fixture {
    services: Arc<Services>,
    pending: UnqualifiedJournal,
    observed: (u64, u64),
    radio: NonZeroU64,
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
fn persistent_group(services: &Services) -> Result {
    let integrated = binding(Wave7Rf::Integrated, NonZeroU64::MIN);
    let external = external(Wave7Rf::External6);
    let original = [Some(integrated), None, Some(external)];
    let inv = inventory(original)?;
    let group = PhysicalRadios::new(services, &inv, original.into_iter().flatten())?;
    let first = group.radio(&inv, integrated)?;
    let second = group.radio(&inv, external)?;
    if first == second {
        return Err(EINVAL);
    }
    let mut next = original;
    for member in next.iter_mut().flatten() {
        member.boot.generation = member.boot.generation.saturating_add(1);
    }
    let next_inv = inventory(next)?;
    if group.radio(&next_inv, next[0].ok_or(EINVAL)?)? != first
        || group.radio(&next_inv, next[2].ok_or(EINVAL)?)? != second
    {
        return Err(EINVAL);
    }
    let incomplete = inventory([next[0], None, None])?;
    if group.radio(&incomplete, next[0].ok_or(EINVAL)?).is_ok() {
        return Err(EINVAL);
    }
    let mut foreign = next;
    foreign[2] = Some(binding(
        Wave7Rf::External6,
        NonZeroU64::MIN.saturating_add(2),
    ));
    if group
        .radio(&inventory(foreign)?, next[0].ok_or(EINVAL)?)
        .is_ok()
    {
        return Err(EINVAL);
    }
    let mut wrong = next[2].ok_or(EINVAL)?;
    wrong.rf = Wave7Rf::External5;
    if group.radio(&next_inv, wrong).is_ok() {
        return Err(EINVAL);
    }
    wrong.rf = Wave7Rf::External6;
    wrong.node = NodeId(NonZeroU64::MIN);
    if group.radio(&next_inv, wrong).is_ok() {
        return Err(EINVAL);
    }
    // Both physical keys are already reserved, even though neither
    // unknown history has been initialized or qualified.
    if !matches!(services.preboot(integrated), Err(EBUSY))
        || !matches!(services.preboot(external), Err(EBUSY))
    {
        return Err(EINVAL);
    }
    // Dropping the private group releases both exact leases.
    drop(group);
    Ok(())
}

#[inline(never)]
pub(super) fn prepare(broker: &Arc<Broker>) -> Result {
    // SAFETY: called once by the module, before any daemon callback.
    unsafe { FIXTURE.init() };
    let services = Services::new(broker.clone(), factory()?)?;
    persistent_group(&services)?;
    let before = monotonic_ms();
    let preboot = services.preboot(external(Wave7Rf::External6))?;
    let after = monotonic_ms();
    let radio = preboot.radio();
    let Preboot::Unqualified(pending) = preboot else {
        return Err(EINVAL);
    };
    // Same physical key, despite different selected RF front end.
    if !matches!(services.preboot(external(Wave7Rf::External5)), Err(EBUSY)) {
        return Err(EINVAL);
    }
    let Recovery::Deferred(_integrated, integrated) =
        services.recover(binding(Wave7Rf::Integrated, NonZeroU64::MIN), &[], NOP)?
    else {
        return Err(EINVAL);
    };
    if integrated.radio() == radio
        || integrated.dfs().len() != 14
        || integrated.dfs().iter().any(|slot| slot.state().is_some())
    {
        return Err(EINVAL);
    }
    // Invalid qualification must return the original unresolved key.
    let Err((EINVAL, pending)) =
        pending.qualify(&CHANNELS, NOP - 1, |n| Arena::allocate(n, DfsSlot::empty))
    else {
        return Err(EINVAL);
    };
    if !matches!(services.preboot(external(Wave7Rf::External5)), Err(EBUSY)) {
        return Err(EINVAL);
    }
    *FIXTURE.lock() = Some(Fixture {
        services,
        pending,
        observed: (before, after),
        radio,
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
        observed,
        radio: old,
    } = FIXTURE.lock().take().ok_or(EINVAL)?;
    // The daemon is now connected, but the original preboot load was
    // unavailable. Qualification preserves its monotonic origin and
    // cannot acknowledge or overwrite the newly available disk journal.
    let Recovery::Deferred(deferred, history) = pending
        .qualify(&CHANNELS, NOP, |n| Arena::allocate(n, DfsSlot::empty))
        .map_err(|(error, _)| error)?
    else {
        return Err(EINVAL);
    };
    if history.radio() != old
        || !(observed.0..=observed.1).contains(&history.last_time())
        || history.dfs().len() != 88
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
    let (journal, history) = services
        .retry(deferred, history)
        .map_err(|(error, _, _)| error)?;
    if history.radio() == old || history.dfs().len() != 88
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
    pr_info!("DFS STORE WAVE7 PHYSICAL SWITCH PASS\n");
    pr_info!("DFS STORE WAVE7 PERSISTENT PREBOOT PASS\n");
    Ok(())
}

pub(super) fn clear() {
    *FIXTURE.lock() = None;
}
