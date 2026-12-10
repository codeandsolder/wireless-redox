// SPDX-License-Identifier: GPL-2.0-only
//! Actual persistent-to-running RF ownership through the real broker.
//! No physical detector or transmitter is present in this isolated guest.

use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_group::Binding,
    platform_lifecycle::{Admission, MAX_DEVICES},
    radio_profile::Wave7Rf,
};
use wireless_cfg80211::regulatory::{
    DfsRegions, DfsState, Policy, RadioChannel, RadioFeatures, Restrictions, Rule, Source,
    dfs_io::{Operation, RadioKey, Status},
};
use wireless_ieee80211::channel::{Band, Channel};

use super::{
    super::{
        dfs_store::{Broker, Journal, monotonic_ms},
        reboot::{self, CHANNELS, NOP, SAVED},
        wave7_dfs_identity::FactoryIdentity,
        wave7_services::{ActiveRf, BootRadio, PhysicalRadios, Services},
    },
    binding, external, inventory,
};

const NON_DFS: Channel = Channel {
    band: Band::Ghz2,
    number: 1,
};
static NON_DFS_INVENTORY: [RadioChannel; 1] = [RadioChannel {
    channel: NON_DFS,
    features: RadioFeatures::NONE,
    radar_regions: DfsRegions::NONE,
    ..reboot::entry(NON_DFS)
}];
static NON_DFS_RULES: [Rule; 1] = [Rule {
    start_khz: 2_402_000,
    end_khz: 2_422_000,
    max_bw_khz: 20_000,
    restrictions: Restrictions::NONE,
    cac_ms: 0,
    ..reboot::RULES[0]
}];

fn non_dfs_policy() -> Policy<'static> {
    Policy {
        channels: &NON_DFS_INVENTORY,
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(
            &NON_DFS_RULES,
        )),
        firmware: Source::constraints(&NON_DFS_RULES),
        board: Source::constraints(&NON_DFS_RULES),
        ..reboot::policy()
    }
}

struct Fixture {
    services: Arc<Services>,
    group: PhysicalRadios,
    old: [Option<BootRadio>; MAX_DEVICES],
    next: [Option<Binding>; MAX_DEVICES],
    key: RadioKey,
}

kernel::sync::global_lock! {
    // SAFETY: the isolated module initializes this once before daemon startup.
    unsafe(uninit) static FIXTURE: Mutex<Option<Fixture>> = None;
}

fn start(
    radio: &BootRadio,
    policy: Policy<'static>,
    dfs: &[Channel],
) -> Result<ActiveRf<Policy<'static>>> {
    radio
        .activate(policy, dfs, NOP, (2, 1))
        .map_err(|(error, _)| error)
}

fn finish(active: ActiveRf<Policy<'static>>) -> Result {
    active.finish().map(drop).map_err(|(error, _)| error)
}

#[inline(never)]
fn deferred_non_dfs(radio: &BootRadio) -> Result {
    let mut active = start(radio, non_dfs_policy(), &[])?;
    let (journal, mut owner) = active.owner()?;
    if journal.is_some() {
        return Err(EINVAL);
    }
    let now = monotonic_ms();
    let grant = owner
        .request(reboot::ap_request(NON_DFS)?, now)
        .map_err(|_| EINVAL)?;
    owner
        .validate(grant.ticket, true, now)
        .map_err(|_| EINVAL)?;
    owner
        .release_after_drain(grant.ticket, None, now)
        .map_err(|_| EINVAL)?;
    owner.close(now).map_err(|_| EINVAL)?;
    finish(active)
}

#[inline(never)]
fn first_dfs(radio: &BootRadio) -> Result<NonZeroU64> {
    // Reject an incomplete exposure inventory without consuming the key.
    if !matches!(
        radio.activate(reboot::policy(), &[], NOP, (2, 1)),
        Err((EINVAL, _))
    ) {
        return Err(EINVAL);
    }
    // A real failed authority startup must return the original history
    // and journal reservation rather than allocate a different identity.
    if !matches!(
        radio.activate(reboot::policy(), &CHANNELS, NOP, (0, 0)),
        Err((EINVAL, _))
    ) {
        return Err(EINVAL);
    }
    radio.returned()?;
    let mut active = start(radio, reboot::policy(), &CHANNELS)?;
    if active.authority()?.radio() != radio.radio()
        || radio.returned().is_ok()
        || !matches!(
            radio.activate(reboot::policy(), &CHANNELS, NOP, (2, 1)),
            Err((EBUSY, _))
        )
    {
        return Err(EINVAL);
    }
    let Err((EBUSY, mut active)) = active.finish() else {
        return Err(EINVAL);
    };
    let (journal, mut owner) = active.owner()?;
    let now = monotonic_ms();
    if journal.is_some()
        || !matches!(
            owner.dfs_state(CHANNELS[0], now),
            Ok(DfsState::NonOccupancy { .. })
        )
    {
        return Err(EINVAL);
    }
    let grant = owner
        .request(reboot::request(CHANNELS[0])?, now)
        .map_err(|_| EINVAL)?;
    if owner.validate(grant.ticket, false, now).is_ok()
        || owner.cac_started(grant.ticket, now).is_ok()
    {
        return Err(EINVAL);
    }
    let serial = grant.context.id.serial();
    owner.close(now).map_err(|_| EINVAL)?;
    let Err((EBUSY, mut active)) = active.finish() else {
        return Err(EINVAL);
    };
    let (_, mut owner) = active.owner()?;
    owner
        .release_after_drain(grant.ticket, None, monotonic_ms())
        .map_err(|_| EINVAL)?;
    finish(active)?;
    radio.returned()?;
    Ok(serial)
}

#[inline(never)]
pub(super) fn prepare(broker: &Arc<Broker>) -> Result {
    // SAFETY: module startup invokes this once.
    unsafe { FIXTURE.init() };
    let factory =
        FactoryIdentity::from_factory_record([4, 1, 2, 3, 4, 9, 8, 1, 2, 3, 4, 9]).ok_or(EINVAL)?;
    let key = RadioKey(factory.qcn6432_key());
    let services = Services::new(broker.clone(), factory)?;
    let integrated = binding(Wave7Rf::Integrated, NonZeroU64::MIN);
    let external = external(Wave7Rf::External5);
    let original = [Some(integrated), None, Some(external)];
    let inv = inventory(original)?;
    let group = PhysicalRadios::new(&services, &inv, original.into_iter().flatten())?;
    let gate = Arc::new(Admission::new(), GFP_KERNEL)?;
    let old = group.bind(&inv, original.into_iter().flatten(), gate.clone())?;
    let integrated = old[0].as_ref().ok_or(EINVAL)?;
    let external = old[2].as_ref().ok_or(EINVAL)?;
    // The policy may describe only the connected band, even though
    // the historical journal reserves both external switch positions.
    if !matches!(
        integrated.activate(reboot::policy(), &CHANNELS, NOP, (1, 0)),
        Err((EINVAL, _))
    ) {
        return Err(EINVAL);
    }
    deferred_non_dfs(integrated)?;
    let first = first_dfs(external)?;
    let mut active = start(external, reboot::policy(), &CHANNELS)?;
    let (_, mut owner) = active.owner()?;
    let now = monotonic_ms();
    let grant = owner
        .request(reboot::request(CHANNELS[0])?, now)
        .map_err(|_| EINVAL)?;
    if grant.context.id.radio() != external.radio() || grant.context.id.serial() <= first {
        return Err(EINVAL);
    }
    owner
        .release_after_drain(grant.ticket, None, now)
        .map_err(|_| EINVAL)?;
    owner.close(now).map_err(|_| EINVAL)?;
    let mut next = original;
    for member in next.iter_mut().flatten() {
        member.boot.generation = member.boot.generation.checked_add(1).ok_or(EOVERFLOW)?;
    }
    gate.close();
    let candidate = Arc::new(Admission::new(), GFP_KERNEL)?;
    // Closed software admission is insufficient while an RF owner is
    // still checked out, even after its internal grants drained.
    if !matches!(
        group.bind(&inventory(next)?, next.into_iter().flatten(), candidate),
        Err(EBUSY)
    ) {
        return Err(EINVAL);
    }
    finish(active)?;
    if !matches!(
        external.activate(reboot::policy(), &CHANNELS, NOP, (1, 0)),
        Err((ENODEV, _))
    ) || !matches!(
        services.preboot(super::external(Wave7Rf::External6)),
        Err(EBUSY)
    ) {
        return Err(EINVAL);
    }
    *FIXTURE.lock() = Some(Fixture {
        services,
        group,
        old,
        next,
        key,
    });
    Ok(())
}

#[inline(never)]
fn checkpoint_return(radio: &BootRadio) -> Result {
    let mut active = start(radio, reboot::policy(), &CHANNELS)?;
    let now = monotonic_ms();
    let (Some(journal), mut owner) = active.owner()? else {
        return Err(EINVAL);
    };
    if !matches!(
        owner.dfs_state(CHANNELS[0], now),
        Ok(DfsState::AvailableIndefinitely { .. })
    ) {
        return Err(EINVAL);
    }
    let bytes = Journal::buffer(owner.dfs_checkpoint_capacity())?;
    let snapshot = journal.begin(&mut owner, None, bytes)?;
    owner.close(monotonic_ms()).map_err(|_| EINVAL)?;
    let Err((EBUSY, mut active)) = active.finish() else {
        return Err(EINVAL);
    };
    let completed = snapshot.write();
    let (_, mut owner) = active.owner()?;
    completed.complete(&mut owner)?;
    finish(active)?;
    radio.returned()
}

#[inline(never)]
pub(super) fn recover(broker: &Arc<Broker>) -> Result {
    let Fixture {
        services,
        group,
        old,
        next,
        key,
    } = FIXTURE.lock().take().ok_or(EINVAL)?;
    // A valid durable installation is now available. Existing captures
    // survive independent guest boots; only seed the absent fixture.
    let before = broker.transact(Operation::Load, key, &[])?;
    if before.status == Status::Missing {
        reboot::with_fresh_owner(|owner| {
            reboot::seed_history(broker, key, owner)?;
            reboot::save_with_clock(broker, key, owner, SAVED, None)
        })?;
    } else if before.status != Status::Ok {
        return Err(EIO);
    }
    let gate = Arc::new(Admission::new(), GFP_KERNEL)?;
    let successor = group.bind(&inventory(next)?, next.into_iter().flatten(), gate.clone())?;
    let integrated = successor[0].as_ref().ok_or(EINVAL)?;
    let external = successor[2].as_ref().ok_or(EINVAL)?;
    // Missing integrated journal preserves the physical ticket domain.
    // Valid external journal replaces provisional history and gets a
    // never-reused radio ID before this new boot's wiphy publication.
    if integrated.radio() != old[0].as_ref().ok_or(EINVAL)?.radio()
        || external.radio() <= old[2].as_ref().ok_or(EINVAL)?.radio()
        || old[2].as_ref().ok_or(EINVAL)?.returned().is_ok()
    {
        return Err(EINVAL);
    }
    let mut active = start(integrated, non_dfs_policy(), &[])?;
    let (journal, mut owner) = active.owner()?;
    if journal.is_none() {
        return Err(EINVAL);
    }
    owner.close(monotonic_ms()).map_err(|_| EINVAL)?;
    finish(active)?;
    checkpoint_return(external)?;
    if !matches!(
        services.preboot(super::external(Wave7Rf::External6)),
        Err(EBUSY)
    ) {
        return Err(EINVAL);
    }
    gate.close();
    drop((old, successor, group));
    let retained = services.preboot(super::external(Wave7Rf::External6))?;
    if !matches!(retained, super::Preboot::Recovered(_, _)) {
        return Err(EIO);
    }
    pr_info!("DFS STORE WAVE7 RF TRANSFER PASS\n");
    Ok(())
}

pub(super) fn clear() {
    *FIXTURE.lock() = None;
}
