// SPDX-License-Identifier: GPL-2.0-only
//! Use the actual production physical recovery service with a synthetic
//! factory record. The original 5 GHz history survives a 6 GHz selection.

use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_group::{Binding, NodeId},
    radio_profile::Wave7Rf,
    transport::BootIdentity,
};
use wireless_cfg80211::regulatory::{
    DfsState,
    dfs_io::{Operation, RadioKey, Status},
};

use super::{
    dfs_store::{Broker, DeferredJournal, Recovery},
    reboot::{self, CHANNELS, NOP, SAVED},
    wave7_dfs_identity::FactoryIdentity,
    wave7_services::{DfsHistory, Services},
};

struct Fixture {
    services: Arc<Services>,
    deferred: DeferredJournal,
    history: DfsHistory,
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

#[inline(never)]
pub(super) fn prepare(broker: &Arc<Broker>) -> Result {
    // SAFETY: called once by the module, before any daemon callback.
    unsafe { FIXTURE.init() };
    let services = Services::new(broker.clone(), factory()?)?;
    let Recovery::Deferred(deferred, history) =
        services.recover(external(Wave7Rf::External6), &CHANNELS, NOP)?
    else {
        return Err(EINVAL);
    };
    if history.dfs().len() != 88
        || history
            .dfs()
            .iter()
            .filter_map(|s| s.state())
            .map(|(c, _)| c)
            .ne(CHANNELS)
    {
        return Err(EINVAL);
    }
    // Same physical key, despite different selected RF front end.
    if !matches!(
        services.recover(external(Wave7Rf::External5), &CHANNELS, NOP),
        Err(EBUSY)
    ) {
        return Err(EINVAL);
    }
    let Recovery::Deferred(_integrated, integrated) =
        services.recover(binding(Wave7Rf::Integrated, NonZeroU64::MIN), &[], NOP)?
    else {
        return Err(EINVAL);
    };
    if integrated.radio() == history.radio()
        || integrated.dfs().len() != 14
        || integrated.dfs().iter().any(|slot| slot.state().is_some())
    {
        return Err(EINVAL);
    }
    let original = history.radio();
    let deadline = history.dfs()[0].state();
    let Err((ENODEV, deferred, history)) = services.retry(deferred, history) else {
        return Err(EINVAL);
    };
    if history.radio() != original || history.dfs()[0].state() != deadline {
        return Err(EINVAL);
    }
    *FIXTURE.lock() = Some(Fixture {
        services,
        deferred,
        history,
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
        deferred,
        history,
    } = FIXTURE.lock().take().ok_or(EINVAL)?;
    let old = history.radio();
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
    let Recovery::Ready(_journal, history) =
        services.recover(external(Wave7Rf::External5), &CHANNELS, NOP)?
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
    let after = broker.transact(Operation::Load, key, &[])?;
    if after.status != Status::Ok || after.journal() != saved.journal() {
        return Err(EIO);
    }
    pr_info!("DFS STORE WAVE7 PHYSICAL SWITCH PASS\n");
    Ok(())
}

pub(super) fn clear() {
    *FIXTURE.lock() = None;
}
