// SPDX-License-Identifier: GPL-2.0-only
//! A real daemon starts after the RF owner. No physical RF is emitted.

use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::regulatory::{
    Authority, DfsSlot, DfsState, GrantSlot, History, Policy, Resources, Restrictions, Rule,
    Source,
    dfs_io::{Operation, RadioKey, Status},
};
use wireless_ieee80211::channel::{Band, Channel};

use super::{
    dfs_store::{Broker, DeferredJournal, Journal, Recovery},
    reboot::{self, CAC, CHANNELS, FIRST_RADAR, NOP, SAVED, SECOND_RADAR},
};

const KEY: RadioKey = RadioKey([12; 16]);
const NON_DFS: Channel = Channel {
    band: Band::Ghz5,
    number: 36,
};
const PHYSICAL: [Channel; 5] = [CHANNELS[0], CHANNELS[1], CHANNELS[2], CHANNELS[3], NON_DFS];
struct Slots(KVVec<DfsSlot>);
impl AsRef<[DfsSlot]> for Slots {
    fn as_ref(&self) -> &[DfsSlot] {
        self.0.as_slice()
    }
}
impl AsMut<[DfsSlot]> for Slots {
    fn as_mut(&mut self) -> &mut [DfsSlot] {
        self.0.as_mut_slice()
    }
}

static INVENTORY: [wireless_cfg80211::regulatory::RadioChannel; 5] = [
    reboot::entry(CHANNELS[0]),
    reboot::entry(CHANNELS[1]),
    reboot::entry(CHANNELS[2]),
    reboot::entry(CHANNELS[3]),
    reboot::entry(NON_DFS),
];
static RULES: [Rule; 2] = [
    Rule {
        start_khz: 5_170_000,
        end_khz: 5_190_000,
        max_bw_khz: 20_000,
        restrictions: Restrictions::NONE,
        cac_ms: 0,
        ..reboot::RULES[0]
    },
    reboot::RULES[0],
];

struct Fixture {
    deferred: DeferredJournal,
    history: History<Slots>,
}

kernel::sync::global_lock! {
    // SAFETY: one initialization by the isolated module before daemon startup.
    unsafe(uninit) static DEFERRED: Mutex<Option<[Fixture; 2]>> = None;
}

fn radio(value: u64) -> Result<NonZeroU64> {
    NonZeroU64::new(value).ok_or(EINVAL)
}

fn allocate(count: usize) -> Result<Slots> {
    if count != PHYSICAL.len() {
        return Err(EINVAL);
    }
    let mut slots = KVVec::new();
    slots.resize(count, DfsSlot::empty(), GFP_KERNEL)?;
    Ok(Slots(slots))
}

#[inline(never)]
fn drain(history: History<Slots>) -> Result<History<Slots>> {
    let policy = Policy {
        channels: &INVENTORY,
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(&RULES)),
        firmware: Source::constraints(&RULES),
        board: Source::constraints(&RULES),
        ..reboot::policy()
    };
    let mut grants = KVVec::new();
    grants.push(GrantSlot::empty(), GFP_KERNEL)?;
    let now = history.last_time();
    let mut rf = Authority::start(
        Resources {
            history,
            policy,
            grants: grants.as_mut_slice(),
            networks: [],
        },
        now,
    )
    .map_err(|_| EINVAL)?;
    let mut owner = rf.owner();
    let grant = owner
        .request(reboot::ap_request(NON_DFS)?, now)
        .map_err(|_| EINVAL)?;
    owner
        .validate(grant.ticket, true, now)
        .map_err(|_| EINVAL)?;
    owner
        .release_after_drain(grant.ticket, None, now)
        .map_err(|_| EINVAL)?;
    if owner.request(reboot::ap_request(CHANNELS[0])?, now).is_ok() {
        return Err(EINVAL);
    }
    let cac = owner
        .request(reboot::request(CHANNELS[0])?, now)
        .map_err(|_| EINVAL)?;
    if owner.validate(cac.ticket, false, now).is_ok() || owner.cac_started(cac.ticket, now).is_ok()
    {
        return Err(EINVAL);
    }
    owner
        .release_after_drain(cac.ticket, None, now)
        .map_err(|_| EINVAL)?;
    owner.close(now).map_err(|_| EINVAL)?;
    Ok(rf.into_resources().map_err(|_| EINVAL)?.history)
}

#[inline(never)]
pub(super) fn prepare(broker: &Arc<Broker>) -> Result {
    // SAFETY: this test module calls prepare once before opening the daemon.
    unsafe { DEFERRED.init() };
    let Recovery::Deferred(deferred, history) = Journal::prepare(
        broker.clone(),
        KEY,
        radio(14)?,
        &PHYSICAL,
        &CHANNELS,
        NOP,
        allocate,
    )?
    else {
        return Err(EINVAL);
    };
    let history = drain(history)?;
    // The exact physical key remains reserved even without a service.
    if !matches!(
        Journal::prepare(
            broker.clone(),
            KEY,
            radio(15)?,
            &PHYSICAL,
            &CHANNELS,
            NOP,
            allocate
        ),
        Err(EBUSY)
    ) {
        return Err(EINVAL);
    }
    // Caller inventory and allocation errors are not service unavailability.
    if !matches!(
        Journal::prepare(
            broker.clone(),
            RadioKey([13; 16]),
            radio(15)?,
            &[NON_DFS],
            &CHANNELS,
            NOP,
            allocate
        ),
        Err(EINVAL)
    ) || !matches!(
        Journal::prepare(
            broker.clone(),
            RadioKey([13; 16]),
            radio(15)?,
            &PHYSICAL,
            &CHANNELS,
            NOP,
            |_| Err::<Slots, _>(ENOMEM)
        ),
        Err(ENOMEM)
    ) {
        return Err(EINVAL);
    }
    let Err((ENODEV, deferred, history)) = deferred.retry(history, radio(15)?, allocate) else {
        return Err(EINVAL);
    };
    let Recovery::Deferred(absent, absent_history) = Journal::prepare(
        broker.clone(),
        RadioKey([13; 16]),
        radio(16)?,
        &PHYSICAL,
        &CHANNELS,
        NOP,
        allocate,
    )?
    else {
        return Err(EINVAL);
    };
    *DEFERRED.lock() = Some([
        Fixture { deferred, history },
        Fixture {
            deferred: absent,
            history: drain(absent_history)?,
        },
    ]);
    pr_info!("DFS STORE DEFERRED NON-DFS ADMISSION PASS\n");
    Ok(())
}

#[inline(never)]
pub(super) fn recover(broker: &Arc<Broker>) -> Result {
    let before = broker.transact(Operation::Load, KEY, &[])?;
    if before.status == Status::Missing {
        // Test-only fixture for an existing installation; all later module
        // lifecycles and independent boots load the actual retained file.
        reboot::with_fresh_owner(|owner| {
            reboot::seed_history(broker, KEY, owner)?;
            reboot::save_with_clock(broker, KEY, owner, SAVED, None)
        })?;
    } else if before.status != Status::Ok {
        return Err(EIO);
    }
    let committed = broker.transact(Operation::Load, KEY, &[])?;
    let [Fixture { deferred, history }, absent] = DEFERRED.lock().take().ok_or(EINVAL)?;
    recover_absent(absent)?;
    // Runtime identity cannot be reused when the original history is replaced.
    let Err((EINVAL, deferred, history)) = deferred.retry(history, radio(14)?, allocate) else {
        return Err(EINVAL);
    };
    let original = history.dfs()[0].state();
    let Err((ENOMEM, deferred, history)) = deferred.retry(history, radio(15)?, |_| Err(ENOMEM))
    else {
        return Err(EINVAL);
    };
    if history.dfs()[0].state() != original || history.radio() != radio(14)? {
        return Err(EINVAL);
    }
    let (other, _) = Journal::recover(
        broker.clone(),
        RadioKey([13; 16]),
        radio(15)?,
        &PHYSICAL,
        &CHANNELS,
        NOP,
        allocate,
    )?;
    let Err((EBUSY, deferred, history)) = deferred.retry(history, radio(15)?, allocate) else {
        return Err(EINVAL);
    };
    if history.dfs()[0].state() != original || history.radio() != radio(14)? {
        return Err(EINVAL);
    }
    if !matches!(
        Journal::recover(
            broker.clone(),
            KEY,
            radio(18)?,
            &PHYSICAL,
            &CHANNELS,
            NOP,
            allocate
        ),
        Err(EBUSY)
    ) {
        return Err(EINVAL);
    }
    drop(other);
    let (_journal, history) = deferred
        .retry(history, radio(15)?, allocate)
        .map_err(|(error, _, _)| error)?;
    let now = history.last_time();
    let expected = [
        Some((
            CHANNELS[0],
            DfsState::AvailableIndefinitely {
                observed_ms: CAC as u32,
            },
        )),
        Some((
            CHANNELS[1],
            DfsState::NonOccupancy {
                until_ms: now + NOP - (SAVED - FIRST_RADAR),
            },
        )),
        Some((
            CHANNELS[2],
            DfsState::NonOccupancy {
                until_ms: now + NOP - (SAVED - SECOND_RADAR),
            },
        )),
        None,
        None,
    ];
    if history.radio() != radio(15)? || !history.dfs().iter().map(|slot| slot.state()).eq(expected)
    {
        return Err(EIO);
    }
    let after = broker.transact(Operation::Load, KEY, &[])?;
    if after.status != Status::Ok || after.journal() != committed.journal() {
        return Err(EIO);
    }
    if !matches!(
        Journal::recover(
            broker.clone(),
            KEY,
            radio(14)?,
            &PHYSICAL,
            &CHANNELS,
            NOP,
            allocate
        ),
        Err(EBUSY)
    ) {
        return Err(EINVAL);
    }
    // The old runtime identity is no longer reserved, but the original
    // physical key remains held by the real recovered journal.
    let (_independent, _) = Journal::recover(
        broker.clone(),
        RadioKey([13; 16]),
        radio(14)?,
        &PHYSICAL,
        &CHANNELS,
        NOP,
        allocate,
    )?;
    pr_info!("DFS STORE DEFERRED RECOVERY PASS\n");
    Ok(())
}

#[inline(never)]
fn recover_absent(fixture: Fixture) -> Result {
    let before = fixture.history.dfs()[0].state();
    let now = fixture.history.last_time();
    // There is genuinely no file for this separate physical key. A late
    // service cannot reset the original NOP or runtime ticket sequence.
    let (_journal, history) = fixture
        .deferred
        .retry(fixture.history, radio(17)?, |_| Err::<Slots, _>(ENOMEM))
        .map_err(|(error, _, _)| error)?;
    if history.radio() != radio(16)?
        || history.last_time() != now
        || history.dfs()[0].state() != before
    {
        return Err(EINVAL);
    }
    pr_info!("DFS STORE DEFERRED MISSING RETAINED PASS\n");
    Ok(())
}

pub(super) fn clear() {
    *DEFERRED.lock() = None;
}
