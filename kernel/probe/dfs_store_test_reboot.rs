// SPDX-License-Identifier: GPL-2.0-only
//! Test-only modeled RF history, persisted through the real kernel/daemon
//! transport. No physical observation or transmitter is present.

use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::regulatory::{
    Authority, CacOutcome, ChannelDef, Classes, DfsRegion, DfsRegions, DfsSlot, DfsState,
    Environment, GrantSlot, History, InstallationId, Limits, Operation, Owner, Phy, Policy,
    PowerClass, RadioChannel, RadioFeatures, Request, Resources, Restrictions, Rule, Source, Width,
    dfs_io::{Operation as Storage, RadioKey, Status},
};
use wireless_ieee80211::channel::{Band, Channel};

use super::dfs_store::{Broker, Journal};

const KEY: RadioKey = RadioKey([7; 16]);
const NOP: u64 = 1_800_000;
const CAC: u64 = 60_000;
// Use a deliberately different monotonic epoch from the guest's boot time.
const START: u64 = 10_000_000;
const FIRST_RADAR: u64 = START + CAC + 1;
const SECOND_RADAR: u64 = FIRST_RADAR + 30_000;
const SAVED: u64 = SECOND_RADAR + 20_000;

const CHANNELS: [Channel; 4] = [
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

const fn entry(channel: Channel) -> RadioChannel {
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
static RULES: [Rule; 1] = [Rule {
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

fn policy() -> Policy<'static> {
    Policy {
        channels: &INVENTORY,
        kernel: Source::constraints(&RULES),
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

fn request(channel: Channel) -> Result<Request> {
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
fn save(broker: &Broker, owner: &mut Owner<'_, Policy<'_>>, now: u64) -> Result {
    let installation = InstallationId::new([7; 16]).ok_or(EINVAL)?;
    let mut bytes = Journal::buffer(owner.dfs_checkpoint_capacity())?;
    let snapshot = owner
        .begin_dfs_checkpoint(installation, now, None, &mut bytes)
        .map_err(|_| EINVAL)?;
    let response = broker.transact(Storage::Save, KEY, &bytes[..snapshot.encoded_len()])?;
    if response.status != Status::Ok {
        return Err(EIO);
    }
    owner.confirm_dfs_checkpoint(snapshot).map_err(|_| EINVAL)
}

#[inline(never)]
fn modeled_observation(
    broker: &Broker,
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
    save(broker, owner, start)?;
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
fn seed(broker: &Broker) -> Result {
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
    let mut owner = rf.owner();
    modeled_observation(broker, &mut owner, CHANNELS[0], START, true)?;
    modeled_observation(broker, &mut owner, CHANNELS[1], FIRST_RADAR - 1, false)?;
    modeled_observation(broker, &mut owner, CHANNELS[2], SECOND_RADAR - 1, false)?;
    save(broker, &mut owner, SAVED)?;
    pr_info!("DFS STORE REBOOT FIXTURE COMMITTED\n");
    Ok(())
}

#[inline(never)]
fn verify(broker: Arc<Broker>) -> Result {
    let mut slots = KVVec::new();
    slots.resize(CHANNELS.len(), DfsSlot::empty(), GFP_KERNEL)?;
    let radio = NonZeroU64::new(8).ok_or(EINVAL)?;
    let (_journal, history) =
        Journal::recover(broker, KEY, radio, slots.as_mut_slice(), &CHANNELS, NOP)?;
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
    let mut owner = rf.owner();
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
}

pub(super) fn exercise(broker: &Arc<Broker>) -> Result {
    let before = broker.transact(Storage::Load, KEY, &[])?;
    match before.status {
        Status::Missing => seed(broker),
        Status::Ok => verify(broker.clone()),
        _ => Err(EIO),
    }
}
