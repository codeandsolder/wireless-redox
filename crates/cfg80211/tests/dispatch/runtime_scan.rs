// SPDX-License-Identifier: GPL-2.0-only
//! Native scan submission and RF/notification ownership.

use super::*;
use wireless_cfg80211::{
    regulatory as rf,
    runtime::{
        connection::Transport,
        scan::{Plan, Runtime, Slot},
    },
};
use wireless_ieee80211::channel::{Band, Channel};

type Scan = Runtime<Vec<u8>, Vec<u32>, Vec<Slot>>;
type ScanPlan = Plan<Vec<u8>, Vec<u32>>;
type Rf =
    rf::Authority<rf::Policy<'static>, [rf::DfsSlot; 3], [rf::GrantSlot; 4], [rf::NetworkSlot; 1]>;
const CHANNEL: rf::RadioChannel = rf::RadioChannel {
    channel: Channel {
        band: Band::Ghz5,
        number: 36,
    },
    max_bw_khz: 20_000,
    ofdm_bw_khz: 20_000,
    he_bw_khz: 20_000,
    eht_bw_khz: 20_000,
    restrictions: rf::Restrictions::NONE,
    features: rf::RadioFeatures::RADAR,
    radar_regions: rf::DfsRegions::one(rf::DfsRegion::Etsi),
};
const CHANNELS: [rf::RadioChannel; 3] = [
    CHANNEL,
    rf::RadioChannel {
        channel: Channel {
            band: Band::Ghz2,
            number: 1,
        },
        ..CHANNEL
    },
    rf::RadioChannel {
        channel: Channel {
            band: Band::Ghz5,
            number: 44,
        },
        ..CHANNEL
    },
];
const RULE: rf::Rule = rf::Rule {
    start_khz: 5_150_000,
    end_khz: 5_250_000,
    max_bw_khz: 20_000,
    auto_bw: false,
    classes: rf::Classes::ALL,
    restrictions: rf::Restrictions::NONE,
    limits: rf::Limits {
        eirp_mbm: Some(2000),
        conducted_mbm: Some(1800),
        psd_mbm_mhz: None,
        antenna_gain_mbi: Some(600),
    },
    cac_ms: 0,
    wmm: None,
};
const RULES: [rf::Rule; 2] = [
    RULE,
    rf::Rule {
        start_khz: 2_400_000,
        end_khz: 2_500_000,
        ..RULE
    },
];
fn radio(id: NonZeroU64) -> TestResult<Rf> {
    let history = checked(rf::History::fresh(id, 0, [rf::DfsSlot::empty(); 3]))?;
    checked(rf::Authority::start(
        rf::Resources {
            history,
            policy: rf::Policy {
                channels: &CHANNELS,
                kernel: rf::Source::constraints(&RULES),
                firmware: rf::Source::constraints(&RULES),
                board: rf::Source::constraints(&RULES),
                environment: rf::Environment::Indoor,
                expires_ms: 1000,
                dfs_region: rf::DfsRegion::Etsi,
                nop_ms: 1_800_000,
                pre_cac_ms: 1000,
                afc: None,
            },
            grants: [rf::GrantSlot::empty(); 4],
            networks: [rf::NetworkSlot::empty(); 1],
        },
        0,
    ))
}
fn request(ch: Channel, active: bool) -> TestResult<rf::Request> {
    Ok(rf::Request {
        channel: checked(rf::ChannelDef::new(
            ch,
            rf::Width::Mhz20,
            ch.frequency_khz().ok_or("freq")?,
            None,
            0,
        ))?,
        operation: if active {
            rf::Operation::Initiate(rf::PowerClass::Legacy)
        } else {
            rf::Operation::Listen(rf::PowerClass::Legacy)
        },
        phy: rf::Phy::Ofdm,
        power: active.then_some(rf::PowerEvidence {
            eirp_gain: 300,
            antenna_gain: 200,
            spectral_spreading: 1000,
        }),
        expires_ms: 100,
    })
}
fn input(active: bool) -> TestResult<Vec<u8>> {
    message(u::NL80211_CMD_TRIGGER_SCAN, |attrs| {
        index(attrs)?;
        if active {
            attrs.nest(u::NL80211_ATTR_SCAN_SSIDS, |list| {
                list.push(1, b"")?;
                list.push(2, b"network")
            })?;
        }
        attrs.push(u::NL80211_ATTR_IE, &[0xdd, 1, 0])
    })
}
fn transport() -> Transport {
    Transport {
        context: context(),
        features: Features::default(),
        flags: 0,
    }
}
fn plan(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
    active: bool,
) -> TestResult<Plan<Vec<u8>, Vec<u32>>> {
    let mut resources = Some((input(active)?, vec![0; 3]));
    checked(Plan::accept(
        &mut resources,
        transport(),
        reg,
        frontend,
        &mut [0; INDEX_LEN],
    ))
}

fn busy_plan(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
    lane: &mut Scan,
) -> TestResult {
    let unrequested = message(u::NL80211_CMD_TRIGGER_SCAN, |attrs| {
        index(attrs)?;
        attrs.nest(u::NL80211_ATTR_SCAN_FREQUENCIES, |list| list.u32(1, 5180))
    })?;
    let mut one = Some((unrequested, vec![0; 1]));
    let other = checked(Plan::accept(
        &mut one,
        transport(),
        reg,
        frontend,
        &mut [0; INDEX_LEN],
    ))?;
    assert_eq!(other.frequencies(), [5_180_000]);
    let mut slot = Some(other);
    assert_eq!(lane.begin(reg, &mut slot), Err(Error::BUSY));
    assert!(slot.is_some());
    Ok(())
}

fn insufficient_then_accepted(
    reg: &Registry<'_, Profile<'static>>,
    frontend: &Frontend,
) -> TestResult<(ScanPlan, *const u8)> {
    let mut resources = Some((input(true)?, vec![0; 1]));
    let pointer = resources.as_ref().ok_or("resources")?.0.as_ptr();
    assert!(matches!(
        Plan::accept(
            &mut resources,
            transport(),
            reg,
            frontend,
            &mut [0; INDEX_LEN]
        ),
        Err(Error::NO_SPACE)
    ));
    assert_eq!(resources.as_ref().ok_or("resources")?.0.as_ptr(), pointer);
    resources.as_mut().ok_or("resources")?.1.resize(3, 0);
    let plan = checked(Plan::accept(
        &mut resources,
        transport(),
        reg,
        frontend,
        &mut [0; INDEX_LEN],
    ))?;
    assert!(resources.is_none());
    assert_eq!(plan.frequencies(), [2_412_000, 5_180_000]);
    Ok((plan, pointer))
}

#[test]
fn original_plan_survives_abort_and_pending_notification() -> TestResult {
    let mut inventory = authority()?;
    let mut reg = inventory.registry();
    let target = setup(&mut reg, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let (plan, pointer) = insufficient_then_accepted(&reg, &frontend)?;
    let mut lane: Scan = checked(Runtime::new(
        target.id().wiphy(),
        vec![Slot::default(), Slot::default()],
    ))?;
    let ticket = checked(lane.begin(&reg, &mut Some(plan)))?;
    let mut physical = radio(NS)?;
    let mut owner = physical.owner();
    let tx = request(CHANNEL.channel, true)?;
    assert_eq!(
        lane.reserve(&reg, &mut owner, ticket, tx, 1),
        Err(Error::STALE)
    );
    checked(lane.submitted(ticket))?;
    assert!(lane.reject(ticket).is_err());
    let mut foreign = radio(NonZeroU64::new(2).ok_or("radio")?)?;
    assert_eq!(
        lane.reserve(&reg, &mut foreign.owner(), ticket, tx, 1),
        Err(Error::STALE)
    );
    busy_plan(&reg, &frontend, &mut lane)?;
    let permit = checked(lane.reserve(&reg, &mut owner, ticket, tx, 2))?;
    checked(lane.validate(&reg, &mut owner, permit, true, 3))?;
    let listen = checked(lane.reserve(
        &reg,
        &mut owner,
        ticket,
        request(CHANNEL.channel, false)?,
        3,
    ))?;
    assert!(lane.validate(&reg, &mut owner, listen, true, 3).is_err());
    checked(lane.validate(&reg, &mut owner, listen, false, 3))?;
    assert_eq!(
        lane.reserve(&reg, &mut owner, ticket, tx, 4),
        Err(Error::NO_SPACE)
    );
    let mut wire = [0; 512];
    let event = checked(lane.started(
        ticket,
        &mut [0; INDEX_LEN],
        &mut [&[][..]; 2],
        replies::Encoding::new(&mut wire, 0, false),
    ))?;
    assert_eq!(wire[0], u::NL80211_CMD_TRIGGER_SCAN);
    assert_eq!(
        event.destination,
        replies::Destination::Multicast(NS, Multicast::Scan)
    );
    assert_eq!(checked(lane.abort(target))?, Some(ticket));
    assert_eq!(
        lane.validate(&reg, &mut owner, permit, true, 4),
        Err(Error::STALE)
    );
    assert_eq!(lane.complete(ticket, false), Err(Error::BUSY));
    checked(lane.release_after_drain(&mut owner, permit, None, 5))?;
    assert_eq!(lane.complete(ticket, false), Err(Error::BUSY));
    checked(lane.release_after_drain(&mut owner, listen, None, 5))?;
    assert!(owner.drained());
    checked(lane.complete(ticket, false))?;
    assert!(lane.busy());
    assert!(
        lane.terminal(
            ticket,
            &mut [0; INDEX_LEN],
            &mut [&[][..]; 2],
            replies::Encoding::new(&mut [0; 4], 0, false)
        )
        .is_err()
    );
    let event = checked(lane.terminal(
        ticket,
        &mut [0; INDEX_LEN],
        &mut [&[][..]; 2],
        replies::Encoding::new(&mut wire, 0, false),
    ))?;
    assert_eq!(wire[0], u::NL80211_CMD_SCAN_ABORTED);
    assert_eq!(
        event.destination,
        replies::Destination::Multicast(NS, Multicast::Scan)
    );
    let terminal = checked(lane.notified(ticket))?;
    assert!(terminal.aborted);
    let (original, frequencies) = terminal.request.into_resources();
    assert_eq!(original.as_ptr(), pointer);
    assert_eq!(frequencies[..2], [2_412_000, 5_180_000]);
    assert!(!lane.busy());
    assert_eq!(lane.complete(ticket, false), Err(Error::STALE));
    Ok(())
}

#[test]
fn passive_and_unrequested_channels_and_closed_activation_cannot_emit() -> TestResult {
    let mut inventory = authority()?;
    let mut reg = inventory.registry();
    let target = setup(&mut reg, Role::Station)?;
    let frontend = Frontend::new(target.id().wiphy());
    let mut lane: Scan = checked(Runtime::new(target.id().wiphy(), vec![Slot::default()]))?;
    let ticket = checked(lane.begin(&reg, &mut Some(plan(&reg, &frontend, false)?)))?;
    checked(lane.submitted(ticket))?;
    let mut physical = radio(NS)?;
    let mut owner = physical.owner();
    assert_eq!(
        lane.reserve(&reg, &mut owner, ticket, request(CHANNEL.channel, true)?, 1),
        Err(Error::PERMISSION)
    );
    let unrequested = Channel {
        band: Band::Ghz5,
        number: 44,
    };
    assert_eq!(
        lane.reserve(&reg, &mut owner, ticket, request(unrequested, false)?, 1),
        Err(Error::PERMISSION)
    );
    let permit = checked(lane.reserve(
        &reg,
        &mut owner,
        ticket,
        request(CHANNEL.channel, false)?,
        2,
    ))?;
    checked(lane.validate(&reg, &mut owner, permit, false, 2))?;
    checked(reg.stop(target.activation.ok_or("activation")?))?;
    assert!(lane.validate(&reg, &mut owner, permit, false, 3).is_err());
    checked(lane.release_after_drain(&mut owner, permit, None, 4))?;
    checked(lane.complete(ticket, true))?;
    checked(lane.notified(ticket))?;
    Ok(())
}
