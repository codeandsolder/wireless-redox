// SPDX-License-Identifier: GPL-2.0-only
//! Actual privileged journal transport, isolated from RF hardware.
use kernel::prelude::*;
#[path = "dfs_store_test_clock.rs"]
mod clock;
#[path = "dfs_store_test_deferred.rs"]
mod deferred;
#[path = "../adapter/dfs_store.rs"]
mod dfs_store;
#[path = "dfs_store_test_inventory.rs"]
mod inventory;
#[path = "dfs_store_test_reboot.rs"]
mod reboot;
#[path = "dfs_store_test_wave7.rs"]
mod wave7;
#[path = "../adapter/wave7_dfs_identity_key.rs"]
mod wave7_dfs_identity;
#[path = "../adapter/wave7_services.rs"]
mod wave7_services;
#[allow(
    dead_code,
    reason = "the DFS qualification uses the actual shared Arena"
)]
#[path = "../adapter/wireless_core.rs"]
mod wireless_core;
use wireless_cfg80211::regulatory::dfs_io::{Operation, RadioKey};

module! {
    type: DfsStoreTest,
    name: "wireless_dfs_store_test",
    authors: ["wireless-redox contributors"],
    description: "Isolated DFS journal transport qualification",
    license: "GPL",
}
struct DfsStoreTest {
    _registration: dfs_store::Registration,
}
impl Drop for DfsStoreTest {
    fn drop(&mut self) {
        wave7::clear();
        deferred::clear();
    }
}
impl kernel::Module for DfsStoreTest {
    fn init(_: &'static ThisModule) -> Result<Self> {
        let registration = dfs_store::Registration::register()?;
        // Before the daemon connects, all storage transactions must fail.
        let broker = registration.broker();
        if let Ok(reply) = broker.transact(Operation::Load, RadioKey([1; 16]), &[]) {
            pr_err!(
                "DFS store unexpectedly returned {:?} {:?} {}\n",
                reply.status,
                reply.clock,
                reply.journal().len()
            );
            return Err(EINVAL);
        }
        deferred::prepare(&broker)?;
        if let Err(error) = wave7::prepare(&broker) {
            deferred::clear();
            return Err(error);
        }
        Ok(Self {
            _registration: registration,
        })
    }
}

#[unsafe(no_mangle)]
extern "C" fn wireless_redox_dfs_test() -> i32 {
    run().map_or_else(|e| e.to_errno(), |()| 0)
}

fn run() -> Result {
    use wireless_cfg80211::regulatory::dfs_io::Status;
    use wireless_cfg80211::regulatory::{InstallationId, new_installation_journal};
    let broker = dfs_store::current_broker()?;
    let key = RadioKey([1; 16]);
    let mut expected = [0; 32];
    let installation = InstallationId::new([2; 16]).ok_or(EINVAL)?;
    let len = new_installation_journal(installation, &mut expected).map_err(|_| EINVAL)?;
    let before = broker.transact(Operation::Load, key, &[])?;
    match before.status {
        Status::Missing => pr_info!("DFS STORE INITIAL MISSING\n"),
        Status::Ok if before.journal() == &expected[..len] => {
            pr_info!("DFS STORE RETAINED JOURNAL\n")
        }
        _ => return Err(EIO),
    }
    let saved = broker.transact(Operation::Save, key, &expected[..len])?;
    if saved.status != Status::Ok || !saved.journal().is_empty() {
        return Err(EIO);
    }
    let loaded = broker.transact(Operation::Load, key, &[])?;
    if loaded.status != Status::Ok || loaded.journal() != &expected[..len] {
        return Err(EIO);
    }
    let bad = broker.transact(Operation::Save, key, b"broken")?;
    if bad.status != Status::Invalid {
        return Err(EIO);
    }
    let clock = broker.transact(Operation::Clock, RadioKey([0; 16]), &[])?;
    if clock.status != Status::Ok {
        return Err(EIO);
    }
    wave7::recover(&broker)?;
    deferred::recover(&broker)?;
    recovery_roundtrip(&broker)?;
    reboot::exercise(&broker)?;
    inventory::exercise(&broker)?;
    pr_info!("DFS STORE PASS clock={:?}\n", clock.clock);
    Ok(())
}

#[inline(never)]
fn recovery_roundtrip(broker: &kernel::sync::Arc<dfs_store::Broker>) -> Result {
    use core::num::NonZeroU64;
    use wireless_cfg80211::regulatory::{DfsSlot, DfsState};
    use wireless_ieee80211::channel::{Band, Channel};
    let key = RadioKey([3; 16]);
    let channel = Channel::from_frequency_khz(Band::Ghz5, 5_260_000).ok_or(EINVAL)?;
    let dfs_store::Recovery::Ready(journal, history) = dfs_store::Journal::prepare(
        broker.clone(),
        key,
        NonZeroU64::MIN,
        &[channel],
        &[channel],
        1_800_000,
        |_| Ok([DfsSlot::empty(); 1]),
    )?
    else {
        return Err(EINVAL);
    };
    if !matches!(history.dfs()[0].state(), Some((c, DfsState::NonOccupancy { .. })) if c == channel)
    {
        return Err(EINVAL);
    }
    use wireless_cfg80211::regulatory::{
        Authority, Classes, DfsRegion, DfsRegions, Environment, GrantSlot, Limits, Policy,
        RadioChannel, RadioFeatures, Resources, Restrictions, Rule, Source,
    };
    let channels = [RadioChannel {
        channel,
        max_bw_khz: 20_000,
        ofdm_bw_khz: 20_000,
        he_bw_khz: 20_000,
        eht_bw_khz: 20_000,
        restrictions: Restrictions::NONE,
        features: RadioFeatures::RADAR,
        radar_regions: DfsRegions::one(DfsRegion::Etsi),
    }];
    let rules = [Rule {
        start_khz: 5_250_000,
        end_khz: 5_270_000,
        max_bw_khz: 20_000,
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
    let now = history.last_time();
    let mut grants = KVVec::new();
    grants.push(GrantSlot::empty(), GFP_KERNEL)?;
    let mut rf = Authority::start(
        Resources {
            history,
            policy: Policy {
                channels: &channels,
                kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(
                    &rules,
                )),
                firmware: Source::constraints(&rules),
                board: Source::constraints(&rules),
                environment: Environment::Indoor,
                expires_ms: u64::MAX,
                dfs_region: DfsRegion::Etsi,
                nop_ms: 1_800_000,
                pre_cac_ms: 0,
                afc: None,
            },
            grants: grants.as_mut_slice(),
            networks: [],
        },
        now,
    )
    .map_err(|_| EINVAL)?;
    checkpoint_roundtrip(journal, broker, &mut rf.owner(), channel, now)
}

#[inline(never)]
fn checkpoint_roundtrip(
    journal: dfs_store::Journal,
    broker: &kernel::sync::Arc<dfs_store::Broker>,
    owner: &mut wireless_cfg80211::regulatory::Owner<'_, wireless_cfg80211::regulatory::Policy<'_>>,
    channel: wireless_ieee80211::channel::Channel,
    now: u64,
) -> Result {
    use wireless_cfg80211::regulatory::{
        ChannelDef, Operation as RfOperation, Phy, PowerClass, PowerEvidence, Request, Width,
    };
    let grant = owner
        .request(
            Request {
                channel: ChannelDef::new(channel, Width::Mhz20, 5_260_000, None, 0)
                    .map_err(|_| EINVAL)?,
                operation: RfOperation::Cac(PowerClass::Legacy),
                phy: Phy::Eht,
                power: Some(PowerEvidence::Measured {
                    eirp_gain: 600,
                    antenna_gain: 400,
                    spectral_spreading: 1000,
                }),
                expires_ms: u64::MAX,
            },
            now,
        )
        .map_err(|_| EINVAL)?;
    if owner.validate(grant.ticket, false, now).is_ok() {
        return Err(EINVAL);
    }
    // Real durable write and exact acknowledgement, no physical detector.
    let bytes = dfs_store::Journal::buffer(owner.dfs_checkpoint_capacity())?;
    let clock = journal.clock();
    journal
        .begin(owner, clock, bytes)?
        .write()
        .complete(owner)?;
    // The test only exercises authorization to start observation. It never
    // reports a successful CAC or fabricates a physical radar event.
    owner
        .validate(grant.ticket, false, dfs_store::monotonic_ms())
        .map_err(|_| EINVAL)?;
    owner
        .release_after_drain(grant.ticket, None, dfs_store::monotonic_ms())
        .map_err(|_| EINVAL)?;
    let bytes = dfs_store::Journal::buffer(owner.dfs_checkpoint_capacity())?;
    let pending = journal.begin(owner, journal.clock(), bytes)?;
    let key = RadioKey([3; 16]);
    check_exclusive(broker, key, channel)?;
    drop(journal);
    check_exclusive(broker, key, channel)?;
    let complete = pending.write();
    check_exclusive(broker, key, channel)?;
    complete.complete(owner)?;
    // The final snapshot has retired and the original journal is gone.
    let (_journal, _) = dfs_store::Journal::recover(
        broker.clone(),
        key,
        core::num::NonZeroU64::MIN,
        &[channel],
        &[channel],
        1_800_000,
        |_| Ok([wireless_cfg80211::regulatory::DfsSlot::empty(); 1]),
    )?;
    pr_info!("DFS STORE EXCLUSIVE JOURNAL PASS\n");
    Ok(())
}

fn check_exclusive(
    broker: &kernel::sync::Arc<dfs_store::Broker>,
    key: RadioKey,
    channel: wireless_ieee80211::channel::Channel,
) -> Result {
    use core::num::NonZeroU64;
    use wireless_cfg80211::regulatory::DfsSlot;
    for (key, radio) in [
        (key, NonZeroU64::new(2).ok_or(EINVAL)?),
        (RadioKey([4; 16]), NonZeroU64::MIN),
    ] {
        match dfs_store::Journal::recover(
            broker.clone(),
            key,
            radio,
            &[channel],
            &[channel],
            1_800_000,
            |_| Ok([DfsSlot::empty(); 1]),
        ) {
            Err(EBUSY) => (),
            _ => return Err(EINVAL),
        }
    }
    Ok(())
}

#[unsafe(no_mangle)]
extern "C" fn wireless_redox_dfs_test_concurrent(index: u32) -> i32 {
    let result = match index {
        12 => return clock::phase() as i32,
        13 => clock::advance(),
        9 => dfs_store::current_broker().and_then(|broker| clock::unsynchronized(&broker)),
        10 => dfs_store::current_broker().and_then(|broker| clock::seed(&broker)),
        11 => dfs_store::current_broker().and_then(clock::verify),
        7 | 8 => dfs_store::current_broker()
            .and_then(|broker| reboot::exercise_crash(&broker, index == 7)),
        _ => concurrent(index),
    };
    result.map_or_else(|e| e.to_errno(), |()| 0)
}

fn concurrent(index: u32) -> Result {
    use core::num::NonZeroU64;
    use wireless_cfg80211::regulatory::{DfsSlot, DfsState};
    use wireless_ieee80211::channel::{Band, Channel};
    let index = u8::try_from(index).map_err(|_| EINVAL)?;
    if !(5..=6).contains(&index) {
        return Err(EINVAL);
    }
    let broker = dfs_store::current_broker()?;
    let channel = Channel::from_frequency_khz(Band::Ghz5, 5_260_000).ok_or(EINVAL)?;
    let (_journal, history) = dfs_store::Journal::recover(
        broker,
        RadioKey([index; 16]),
        NonZeroU64::new(u64::from(index)).ok_or(EINVAL)?,
        &[channel],
        &[channel],
        1_800_000,
        |_| Ok([DfsSlot::empty(); 1]),
    )?;
    if !matches!(history.dfs()[0].state(), Some((c, DfsState::NonOccupancy { .. })) if c == channel)
    {
        return Err(EINVAL);
    }
    pr_info!("DFS STORE CONCURRENT RECOVERY PASS {}\n", index);
    Ok(())
}
