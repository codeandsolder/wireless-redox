// SPDX-License-Identifier: GPL-2.0-only
//! Physical context transition keeps prospective grants non-admissible.
use super::*;
use wireless_cfg80211::regulatory::Owner;

const CHANNELS: [RadioChannel; 2] = [entry(ch(Band::Ghz5, 36)), entry(ch(Band::Ghz5, 44))];
const RULES: [Rule; 1] = [rule(5_150_000, 5_250_000, 80_000)];
const AP: Operation = Operation::Initiate(PowerClass::Legacy);
const RX: Operation = Operation::Listen(PowerClass::Legacy);
type Radio = Authority<Policy<'static>, [DfsSlot; 2], [GrantSlot; 4], [NetworkSlot; 1]>;

fn radio() -> Result<Radio, Error> {
    authority(
        policy(&CHANNELS, &RULES),
        [DfsSlot::empty(); 2],
        [GrantSlot::empty(); 4],
        [NetworkSlot::empty(); 1],
    )
}
fn old() -> Result<Request, Error> {
    Ok(tx(def(Band::Ghz5, 36)?, AP, DAY))
}
fn new() -> Result<Request, Error> {
    Ok(tx(def(Band::Ghz5, 44)?, AP, DAY))
}

#[test]
fn incompatible_contexts_never_share_admission_and_all_original_owners_drain() -> Result<(), Error>
{
    let mut radio = radio()?;
    let mut owner = radio.owner();
    let a = owner.request(old()?, 1)?;
    let b = owner.request(
        Request {
            operation: RX,
            ..old()?
        },
        1,
    )?;
    assert_eq!(owner.request(new()?, 2), Err(Error::Busy));
    let (change, c) = owner.begin_retune(new()?, 2)?;
    let d = owner.stage_retune(
        change,
        Request {
            operation: RX,
            ..new()?
        },
        2,
    )?;
    assert_ne!(a.context, c.context);
    assert_eq!(c.context, d.context);
    assert_eq!(owner.request(old()?, 2), Err(Error::Busy));
    assert_eq!(owner.stage_retune(change, old()?, 2), Err(Error::Busy));
    assert_eq!(owner.prospective_grant(change, c.ticket, 2), Ok(&c));
    assert_eq!(
        owner.prospective_grant(change, a.ticket, 2),
        Err(Error::Stale)
    );
    assert_eq!(owner.validate(a.ticket, true, 2), Ok(&a));
    assert_eq!(owner.validate(b.ticket, false, 2), Ok(&b));
    assert_eq!(owner.validate(c.ticket, false, 2), Err(Error::Stale));
    assert_eq!(owner.validate(d.ticket, false, 2), Err(Error::Stale));
    assert_eq!(owner.commit_retune(change, 2), Err(Error::Busy));
    owner.arm_retune(change, 3)?;
    let retiring = owner.retiring(3)?.collect::<Vec<_>>();
    assert_eq!(retiring.len(), 2);
    assert!(retiring.contains(&a.ticket) && retiring.contains(&b.ticket));
    assert_eq!(owner.validate(a.ticket, true, 3), Err(Error::Stale));
    assert_eq!(owner.validate(b.ticket, false, 3), Err(Error::Stale));
    assert_eq!(owner.cancel_retune(change, 3), Err(Error::Busy));
    assert_eq!(owner.prepare_retune(change, 3), Err(Error::Busy));
    owner.release_after_drain(a.ticket, None, 4)?;
    assert_eq!(owner.retiring(4)?.collect::<Vec<_>>(), [b.ticket]);
    assert_eq!(owner.prepare_retune(change, 4), Err(Error::Busy));
    owner.release_after_drain(b.ticket, None, 5)?;
    owner.prepare_retune(change, 5)?;
    assert_eq!(owner.validate(c.ticket, true, 5), Err(Error::Stale));
    assert_eq!(owner.validate(d.ticket, false, 5), Err(Error::Stale));
    owner.commit_retune(change, 6)?;
    assert_eq!(owner.validate(c.ticket, true, 6), Ok(&c));
    assert_eq!(owner.validate(d.ticket, false, 6), Ok(&d));
    assert_eq!(owner.validate(a.ticket, true, 6), Err(Error::Stale));
    assert_eq!(owner.commit_retune(change, 6), Err(Error::Stale));
    Ok(())
}

#[test]
fn cancel_is_pre_arm_only_and_uncertain_retune_cannot_reopen_old_grant() -> Result<(), Error> {
    let mut radio = radio()?;
    let mut owner = radio.owner();
    let a = owner.request(old()?, 1)?;
    let (cancelled, c) = owner.begin_retune(new()?, 2)?;
    owner.cancel_retune(cancelled, 3)?;
    assert_eq!(owner.validate(a.ticket, true, 3), Ok(&a));
    assert_eq!(owner.validate(c.ticket, false, 3), Err(Error::Stale));
    let (change, d) = owner.begin_retune(new()?, 4)?;
    assert_ne!(cancelled, change);
    assert_ne!(c.ticket, d.ticket);
    owner.arm_retune(change, 4)?;
    assert_eq!(owner.abandon_retune_fenced(change, 4), Err(Error::Busy));
    owner.release_after_drain(a.ticket, None, 5)?;
    owner.prepare_retune(change, 5)?;
    owner.revoke(d.ticket, 6)?;
    assert_eq!(owner.commit_retune(change, 6), Err(Error::Stale));
    assert_eq!(owner.request(old()?, 6), Err(Error::Busy));
    owner.abandon_retune_fenced(change, 7)?;
    assert!(owner.drained());
    let restarted = owner.request(old()?, 8)?;
    assert_ne!(restarted.context.id, a.context.id);
    assert_eq!(owner.validate(d.ticket, false, 8), Err(Error::Stale));
    Ok(())
}

#[test]
fn prospective_expiry_and_policy_replacement_cannot_commit() -> Result<(), Error> {
    let mut radio = radio()?;
    let mut owner = radio.owner();
    let a = owner.request(old()?, 1)?;
    let (change, c) = owner.begin_retune(
        Request {
            expires_ms: 10,
            ..new()?
        },
        2,
    )?;
    owner.arm_retune(change, 3)?;
    owner.release_after_drain(a.ticket, None, 4)?;
    owner.prepare_retune(change, 4)?;
    assert_eq!(owner.next_deadline(), Some(10));
    assert_eq!(owner.commit_retune(change, 10), Err(Error::Stale));
    assert_eq!(owner.retiring(10)?.collect::<Vec<_>>(), [c.ticket]);
    owner.abandon_retune_fenced(change, 11)?;
    let old = owner.request(old()?, 12)?;
    let (change, _) = owner.begin_retune(new()?, 13)?;
    owner
        .replace_policy(policy(&CHANNELS, &RULES), 14)
        .map_err(|(err, _)| err)?;
    assert_eq!(owner.arm_retune(change, 14), Err(Error::Stale));
    owner.cancel_retune(change, 15)?;
    assert_eq!(owner.validate(old.ticket, true, 15), Err(Error::Stale));
    owner.release_after_drain(old.ticket, None, 16)?;
    assert!(owner.drained());
    Ok(())
}

fn pre_cac(owner: &mut Owner<'_, Policy<'_>>, target: ChannelDef) -> Result<(), Error> {
    let cac = owner.request(tx(target, Operation::Cac(PowerClass::Legacy), DAY), 1)?;
    checkpoint(owner, 2, None)?;
    owner.cac_started(cac.ticket, 2)?;
    owner.cac_completed(cac.ticket, CacOutcome::Complete, 2 + u64::from(CAC))?;
    owner.release_after_drain(cac.ticket, None, 3 + u64::from(CAC))
}

#[test]
fn prospective_dfs_requires_fresh_cac_and_actual_target_detector() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz5, 36)), entry(ch(Band::Ghz5, 52))];
    let rules = [
        rule(5_150_000, 5_250_000, 80_000),
        dfs_rule(5_250_000, 5_350_000, 80_000),
    ];
    let mut radio = authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 2],
        [GrantSlot::empty(); 4],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = radio.owner();
    let target = def(Band::Ghz5, 52)?;
    pre_cac(&mut owner, target)?;
    let now = u64::from(CAC) + 10;
    let a = owner.request(old()?, now)?;
    let (change, c) = owner.begin_retune(tx(target, AP, DAY), now)?;
    assert_eq!(owner.monitor_started(c.ticket, now), Err(Error::Stale));
    assert_eq!(owner.radar(c.ticket, now), Err(Error::Stale));
    owner.arm_retune(change, now)?;
    owner.release_after_drain(a.ticket, None, now)?;
    owner.prepare_retune(change, now)?;
    owner.commit_retune(change, now)?;
    assert_eq!(owner.validate(c.ticket, true, now), Err(Error::Dfs));
    checkpoint(&mut owner, now, None)?;
    owner.monitor_started(c.ticket, now)?;
    assert_eq!(owner.validate(c.ticket, true, now), Ok(&c));
    owner.radar(c.ticket, now + 1)?;
    assert_eq!(owner.validate(c.ticket, true, now + 1), Err(Error::Stale));
    Ok(())
}
