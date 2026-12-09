// SPDX-License-Identifier: GPL-2.0-only
//! Actual daemon clock-quality and persisted deadline qualification. Only
//! the guest harness controls UTC; no production clock or RF is modified.

use core::sync::atomic::{AtomicU32, Ordering};
use kernel::{
    prelude::*,
    sync::Arc,
    time::{Delta, delay::fsleep},
};
use wireless_cfg80211::regulatory::{
    ClockBounds, DfsState, Owner, Policy,
    dfs_io::{Operation, RadioKey, Status},
};

use super::{
    dfs_store::{self, Broker, Journal},
    reboot::{
        CAC, CHANNELS, FIRST_RADAR, NOP, SAVED, SECOND_RADAR, save_with_clock, seed_history,
        with_fresh_owner, with_recovered_owner,
    },
};

const KEY: RadioKey = RadioKey([9; 16]);
const EPOCH: u64 = 1_700_000_000_000;
const OFFLINE_MS: u64 = 600_000;
const REMAINING: [u64; 2] = [NOP - (SAVED - FIRST_RADAR), NOP - (SAVED - SECOND_RADAR)];
// One test worker holds the original RF authority while the guest's
// controlling process independently establishes the Linux clock state.
static PHASE: AtomicU32 = AtomicU32::new(0);

fn clock(broker: &Broker) -> Result<Option<ClockBounds>> {
    let reply = broker.transact(Operation::Clock, RadioKey([0; 16]), &[])?;
    if reply.status != Status::Ok {
        return Err(EIO);
    }
    Ok(reply
        .clock
        .and_then(|sample| sample.at(dfs_store::monotonic_ms())))
}

fn bounded(clock: Option<ClockBounds>, epoch: u64) -> Result<ClockBounds> {
    let bounds = clock.ok_or(EINVAL)?;
    let (lo, hi) = bounds.bounds();
    // Guest adjtimex maxerror is 2,000,000 microseconds. The actual
    // interval must include this uncertainty on both sides.
    if hi - lo < 4_000 || hi - lo > 30_000 || hi < epoch || lo > epoch + 10_000 {
        return Err(EINVAL);
    }
    Ok(bounds)
}

pub(super) fn unsynchronized(broker: &Broker) -> Result {
    if clock(broker)?.is_some() {
        return Err(EINVAL);
    }
    pr_info!("DFS CLOCK UNSYNCHRONIZED REJECTED\n");
    Ok(())
}

pub(super) fn seed(broker: &Broker) -> Result {
    if broker.transact(Operation::Load, KEY, &[])?.status != Status::Missing {
        return Err(EIO);
    }
    with_fresh_owner(|owner| {
        seed_history(broker, KEY, owner)?;
        // Virtual RF time ends at SAVED. The UTC bound is the actual
        // daemon sample at the checkpoint, not a fictional RF timestamp.
        let bounds = bounded(clock(broker)?, EPOCH)?;
        save_with_clock(broker, KEY, owner, SAVED, Some(bounds))
    })?;
    pr_info!("DFS CLOCK QUALIFIED CHECKPOINT PASS\n");
    Ok(())
}

fn deadlines(owner: &mut Owner<'_, Policy<'_>>, now: u64) -> Result<[u64; 2]> {
    if owner.dfs_state(CHANNELS[0], now).map_err(|_| EINVAL)?
        != (DfsState::AvailableIndefinitely {
            observed_ms: CAC as u32,
        })
        || owner.dfs_state(CHANNELS[3], now).map_err(|_| EINVAL)? != DfsState::Usable
    {
        return Err(EINVAL);
    }
    let mut result = [0; 2];
    for (index, channel) in CHANNELS[1..3].iter().copied().enumerate() {
        let DfsState::NonOccupancy { until_ms } =
            owner.dfs_state(channel, now).map_err(|_| EINVAL)?
        else {
            return Err(EINVAL);
        };
        result[index] = until_ms;
    }
    Ok(result)
}

fn refined(deadlines: [u64; 2], now: u64) -> Result {
    for (until, remaining) in deadlines.into_iter().zip(REMAINING) {
        let nominal = remaining - OFFLINE_MS;
        let actual = until.checked_sub(now).ok_or(EINVAL)?;
        // Both actual clock bounds, rate allowance, and guest scheduling
        // contribute uncertainty. The offline interval must not be ignored.
        if !(nominal - 10_000..=nominal + 15_000).contains(&actual) {
            return Err(EINVAL);
        }
    }
    if !(29_900..=30_100).contains(&deadlines[1].saturating_sub(deadlines[0])) {
        return Err(EINVAL);
    }
    Ok(())
}

fn rendezvous(phase: u32) -> Result {
    PHASE.store(phase, Ordering::Release);
    for _ in 0..500 {
        if PHASE.load(Ordering::Acquire) == phase + 1 {
            return Ok(());
        }
        fsleep(Delta::from_millis(10));
    }
    Err(ETIMEDOUT)
}

pub(super) fn phase() -> u32 {
    PHASE.load(Ordering::Acquire)
}

pub(super) fn advance() -> Result {
    let current = phase();
    if !matches!(current, 1 | 3) {
        return Err(EINVAL);
    }
    PHASE
        .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
        .map(|_| ())
        .map_err(|_| EBUSY)
}

pub(super) fn verify(broker: Arc<Broker>) -> Result {
    if phase() != 0 {
        return Err(EBUSY);
    }
    // First recover with no qualified UTC, then synchronize while this
    // exact owner is retained. The daemon must not invent elapsed time.
    with_recovered_owner(broker.clone(), KEY, |journal, owner, now| {
        if journal.clock().is_some() || deadlines(owner, now)? != REMAINING.map(|ms| now + ms) {
            return Err(EINVAL);
        }
        rendezvous(1)?;
        let sample = journal.clock().ok_or(EINVAL)?;
        let now = dfs_store::monotonic_ms();
        let bounds = bounded(sample.at(now), EPOCH + OFFLINE_MS)?;
        owner.reconcile_dfs_clock(now, bounds).map_err(|_| EINVAL)?;
        refined(deadlines(owner, now)?, now)?;
        pr_info!("DFS CLOCK DELAYED SYNCHRONIZATION PASS\n");
        Ok(())
    })?;
    // Exercise the real load response's qualified clock path as well,
    // then step backward while the recovered authority remains live.
    with_recovered_owner(broker, KEY, |journal: &Journal, owner, now| {
        let before = deadlines(owner, now)?;
        refined(before, now)?;
        pr_info!("DFS CLOCK QUALIFIED RECOVERY PASS\n");
        rendezvous(3)?;
        let sample = journal.clock().ok_or(EINVAL)?;
        let now = dfs_store::monotonic_ms();
        let bounds = bounded(sample.at(now), EPOCH)?;
        owner.reconcile_dfs_clock(now, bounds).map_err(|_| EINVAL)?;
        if deadlines(owner, now)? != before {
            return Err(EINVAL);
        }
        pr_info!("DFS CLOCK BACKWARD STEP PASS\n");
        Ok(())
    })
}
