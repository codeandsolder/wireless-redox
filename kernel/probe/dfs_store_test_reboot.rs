// SPDX-License-Identifier: GPL-2.0-only
//! Test-only modeled RF history, persisted through the real kernel/daemon
//! transport. No physical observation or transmitter is present.

use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::regulatory::{
    Authority, CacOutcome, ChannelDef, Classes, ClockBounds, DfsRegion, DfsRegions, DfsSlot,
    DfsState, Environment, GrantSlot, History, InstallationId, Limits, Operation, Owner, Phy,
    Policy, PowerClass, PowerEvidence, RadioChannel, RadioFeatures, Request, Resources,
    Restrictions, Rule, Source, Width,
    dfs_io::{Operation as Storage, RadioKey, Status},
};
use wireless_ieee80211::channel::{Band, Channel};

use super::dfs_store::{Broker, Journal};

const KEY: RadioKey = RadioKey([7; 16]);
const CRASH_KEY: RadioKey = RadioKey([8; 16]);
pub(super) const NOP: u64 = 1_800_000;
pub(super) const CAC: u64 = 60_000;
// Use a deliberately different monotonic epoch from the guest's boot time.
const START: u64 = 10_000_000;
pub(super) const FIRST_RADAR: u64 = START + CAC + 1;
pub(super) const SECOND_RADAR: u64 = FIRST_RADAR + 30_000;
pub(super) const SAVED: u64 = SECOND_RADAR + 20_000;

pub(super) const CHANNELS: [Channel; 4] = [
    Channel {
        band: Band::Ghz5,
        number: 52,
    },
    Channel {
        band: Band::Ghz5,
        number: 56,
    },
    Channel {
        band: Band::Ghz5,
        number: 60,
    },
    Channel {
        band: Band::Ghz5,
        number: 64,
    },
];

pub(super) const fn entry(channel: Channel) -> RadioChannel {
    RadioChannel {
        channel,
        max_bw_khz: 20_000,
        ofdm_bw_khz: 20_000,
        he_bw_khz: 20_000,
        eht_bw_khz: 20_000,
        restrictions: Restrictions::NONE,
        features: RadioFeatures::RADAR,
        radar_regions: DfsRegions::one(DfsRegion::Etsi),
    }
}

static INVENTORY: [RadioChannel; 4] = [
    entry(CHANNELS[0]),
    entry(CHANNELS[1]),
    entry(CHANNELS[2]),
    entry(CHANNELS[3]),
];
pub(super) static RULES: [Rule; 1] = [Rule {
    start_khz: 5_250_000,
    end_khz: 5_330_000,
    max_bw_khz: 80_000,
    auto_bw: false,
    classes: Classes::ALL,
    restrictions: Restrictions::DFS,
    limits: Limits {
        eirp_mbm: Some(3000),
        psd_mbm_mhz: None,
        antenna_gain_mbi: Some(600),
        conducted_mbm: Some(2300),
    },
    cac_ms: 60_000,
    wmm: None,
}];

pub(super) fn policy() -> Policy<'static> {
    Policy {
        channels: &INVENTORY,
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(&RULES)),
        firmware: Source::constraints(&RULES),
        board: Source::constraints(&RULES),
        environment: Environment::Indoor,
        expires_ms: u64::MAX,
        dfs_region: DfsRegion::Etsi,
        nop_ms: NOP,
        pre_cac_ms: 0,
        afc: None,
    }
}

pub(super) fn request(channel: Channel) -> Result<Request> {
    Ok(Request {
        channel: ChannelDef::new(
            channel,
            Width::Mhz20,
            channel.frequency_khz().ok_or(EINVAL)?,
            None,
            0,
        )
        .map_err(|_| EINVAL)?,
        operation: Operation::Cac(PowerClass::Legacy),
        phy: Phy::Eht,
        power: None,
        expires_ms: u64::MAX,
    })
}

#[inline(never)]
fn save(broker: &Broker, key: RadioKey, owner: &mut Owner<'_, Policy<'_>>, now: u64) -> Result {
    save_with_clock(broker, key, owner, now, None)
}

pub(super) fn save_with_clock(
    broker: &Broker,
    key: RadioKey,
    owner: &mut Owner<'_, Policy<'_>>,
    now: u64,
    clock: Option<ClockBounds>,
) -> Result {
    let installation = InstallationId::new(key.0).ok_or(EINVAL)?;
    let mut bytes = Journal::buffer(owner.dfs_checkpoint_capacity())?;
    let snapshot = owner
        .begin_dfs_checkpoint(installation, now, clock, &mut bytes)
        .map_err(|_| EINVAL)?;
    let response = broker.transact(Storage::Save, key, &bytes[..snapshot.encoded_len()])?;
    if response.status != Status::Ok {
        return Err(EIO);
    }
    owner.confirm_dfs_checkpoint(snapshot).map_err(|_| EINVAL)
}

#[inline(never)]
fn modeled_observation(
    broker: &Broker,
    key: RadioKey,
    owner: &mut Owner<'_, Policy<'_>>,
    channel: Channel,
    start: u64,
    completed: bool,
) -> Result {
    let grant = owner
        .request(request(channel)?, start)
        .map_err(|_| EINVAL)?;
    // The test drives the model's detector transitions on virtual time, but
    // every admission checkpoint is genuinely acknowledged by the daemon.
    save(broker, key, owner, start)?;
    owner.cac_started(grant.ticket, start).map_err(|_| EINVAL)?;
    let end = if completed {
        let end = start + CAC;
        owner
            .cac_completed(grant.ticket, CacOutcome::Complete, end)
            .map_err(|_| EINVAL)?;
        end
    } else {
        let end = start + 1;
        owner.radar(grant.ticket, end).map_err(|_| EINVAL)?;
        end
    };
    owner
        .release_after_drain(grant.ticket, None, end)
        .map_err(|_| EINVAL)
}

#[inline(never)]
pub(super) fn with_fresh_owner(
    use_owner: impl FnOnce(&mut Owner<'_, Policy<'_>>) -> Result,
) -> Result {
    let mut slots = KVVec::new();
    slots.resize(CHANNELS.len(), DfsSlot::empty(), GFP_KERNEL)?;
    let history =
        History::fresh(NonZeroU64::MIN, START, slots.as_mut_slice()).map_err(|_| EINVAL)?;
    let mut grants = KVVec::new();
    grants.push(GrantSlot::empty(), GFP_KERNEL)?;
    let mut rf = Authority::start(
        Resources {
            history,
            policy: policy(),
            grants: grants.as_mut_slice(),
            networks: [],
        },
        START,
    )
    .map_err(|_| EINVAL)?;
    use_owner(&mut rf.owner())
}

pub(super) fn seed_history(
    broker: &Broker,
    key: RadioKey,
    owner: &mut Owner<'_, Policy<'_>>,
) -> Result {
    modeled_observation(broker, key, owner, CHANNELS[0], START, true)?;
    modeled_observation(broker, key, owner, CHANNELS[1], FIRST_RADAR - 1, false)?;
    modeled_observation(broker, key, owner, CHANNELS[2], SECOND_RADAR - 1, false)
}

fn seed(broker: &Broker, crash: bool) -> Result {
    with_fresh_owner(|owner| {
        if crash {
            return seed_exposure(broker, owner);
        }
        seed_history(broker, KEY, owner)?;
        save(broker, KEY, owner, SAVED)?;
        pr_info!("DFS STORE REBOOT FIXTURE COMMITTED\n");
        Ok(())
    })
}

#[inline(never)]
pub(super) fn with_recovered_owner(
    broker: Arc<Broker>,
    key: RadioKey,
    use_owner: impl FnOnce(&Journal, &mut Owner<'_, Policy<'_>>, u64) -> Result,
) -> Result {
    let radio = NonZeroU64::new(8).ok_or(EINVAL)?;
    let mut slots = KVVec::new();
    let slots = &mut slots;
    let (journal, history) = Journal::recover(
        broker,
        key,
        radio,
        &CHANNELS,
        &CHANNELS,
        NOP,
        move |capacity| {
            slots.resize(capacity, DfsSlot::empty(), GFP_KERNEL)?;
            Ok(slots.as_mut_slice())
        },
    )?;
    let now = history.last_time();
    // Assert a real new monotonic domain rather than reusing the modeled one.
    if now >= START {
        return Err(EINVAL);
    }
    let mut grants = KVVec::new();
    grants.push(GrantSlot::empty(), GFP_KERNEL)?;
    let mut rf = Authority::start(
        Resources {
            history,
            policy: policy(),
            grants: grants.as_mut_slice(),
            networks: [],
        },
        now,
    )
    .map_err(|_| EINVAL)?;
    use_owner(&journal, &mut rf.owner(), now)
}

fn verify(broker: Arc<Broker>, crash: bool) -> Result {
    let key = if crash { CRASH_KEY } else { KEY };
    with_recovered_owner(broker, key, |_, owner, now| {
        if crash {
            return verify_exposure(owner, now);
        }
        let expected = [
            DfsState::AvailableIndefinitely {
                observed_ms: 60_000,
            },
            DfsState::NonOccupancy {
                until_ms: now + NOP - (SAVED - FIRST_RADAR),
            },
            DfsState::NonOccupancy {
                until_ms: now + NOP - (SAVED - SECOND_RADAR),
            },
            DfsState::Usable,
        ];
        for (channel, state) in CHANNELS.into_iter().zip(expected) {
            if owner.dfs_state(channel, now).map_err(|_| EINVAL)? != state {
                return Err(EIO);
            }
        }
        pr_info!("DFS STORE REBOOT HISTORY RETAINED\n");
        Ok(())
    })
}

pub(super) fn exercise(broker: &Arc<Broker>) -> Result {
    let before = broker.transact(Storage::Load, KEY, &[])?;
    match before.status {
        Status::Missing => seed(broker, false),
        Status::Ok => verify(broker.clone(), false),
        _ => Err(EIO),
    }
}

// This fixture models a qualified AP on a previously available channel.
// A durable marker must exist before monitor/TX admission. After the
// modeled radar event, deliberately omit any further storage transaction.
const EXPOSED: u64 = START + 2 * CAC + 30_000;

pub(super) fn ap_request(channel: Channel) -> Result<Request> {
    Ok(Request {
        operation: Operation::Initiate(PowerClass::Legacy),
        power: Some(PowerEvidence::Measured {
            eirp_gain: 600,
            antenna_gain: 400,
            spectral_spreading: 1000,
        }),
        ..request(channel)?
    })
}

#[inline(never)]
fn seed_exposure(broker: &Broker, owner: &mut Owner<'_, Policy<'_>>) -> Result {
    modeled_observation(broker, CRASH_KEY, owner, CHANNELS[0], START, true)?;
    modeled_observation(broker, CRASH_KEY, owner, CHANNELS[1], START + CAC, true)?;
    modeled_observation(
        broker,
        CRASH_KEY,
        owner,
        CHANNELS[2],
        START + 2 * CAC,
        false,
    )?;
    save(broker, CRASH_KEY, owner, EXPOSED)?;
    let grant = owner
        .request(ap_request(CHANNELS[0])?, EXPOSED)
        .map_err(|_| EINVAL)?;
    if owner.validate(grant.ticket, true, EXPOSED).is_ok() {
        return Err(EINVAL);
    }
    save(broker, CRASH_KEY, owner, EXPOSED)?;
    owner
        .monitor_started(grant.ticket, EXPOSED)
        .map_err(|_| EINVAL)?;
    owner
        .validate(grant.ticket, true, EXPOSED)
        .map_err(|_| EINVAL)?;
    owner.radar(grant.ticket, EXPOSED + 1).map_err(|_| EINVAL)?;
    if owner.validate(grant.ticket, true, EXPOSED + 1).is_ok() || !owner.dfs_checkpoint_needed() {
        return Err(EINVAL);
    }
    pr_info!("DFS STORE CRASH EXPOSURE COMMITTED RADAR NOT SAVED\n");
    Ok(())
}

#[inline(never)]
fn verify_exposure(owner: &mut Owner<'_, Policy<'_>>, now: u64) -> Result {
    let expected = [
        DfsState::NonOccupancy {
            until_ms: now + NOP,
        },
        DfsState::AvailableIndefinitely {
            observed_ms: 60_000,
        },
        DfsState::NonOccupancy {
            until_ms: now + NOP - 29_999,
        },
        DfsState::Usable,
    ];
    for (channel, state) in CHANNELS.into_iter().zip(expected) {
        if owner.dfs_state(channel, now).map_err(|_| EINVAL)? != state {
            return Err(EIO);
        }
    }
    for channel in [CHANNELS[0], CHANNELS[2], CHANNELS[3]] {
        if owner.request(ap_request(channel)?, now)
            != Err(wireless_cfg80211::regulatory::Error::Dfs)
        {
            return Err(EINVAL);
        }
    }
    let grant = owner
        .request(ap_request(CHANNELS[1])?, now)
        .map_err(|_| EINVAL)?;
    owner
        .release_after_drain(grant.ticket, None, now)
        .map_err(|_| EINVAL)?;
    pr_info!("DFS STORE CRASH HISTORY RETAINED\n");
    Ok(())
}

pub(super) fn exercise_crash(broker: &Arc<Broker>, seed_crash: bool) -> Result {
    let before = broker.transact(Storage::Load, CRASH_KEY, &[])?;
    match (seed_crash, before.status) {
        (true, Status::Missing) => seed(broker, true),
        (false, Status::Ok) => verify(broker.clone(), true),
        _ => Err(EIO),
    }
}
