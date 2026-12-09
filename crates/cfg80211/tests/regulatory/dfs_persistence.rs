// SPDX-License-Identifier: GPL-2.0-only
//! DFS lifecycle, crash-consistent exposure and bounded cross-boot time.
use super::*;
use wireless_cfg80211::regulatory::Owner;

const CHANNELS: [RadioChannel; 5] = [
    entry(ch(Band::Ghz5, 52)),
    entry(ch(Band::Ghz5, 56)),
    entry(ch(Band::Ghz5, 60)),
    entry(ch(Band::Ghz5, 64)),
    entry(ch(Band::Ghz5, 100)),
];
const RULES: [Rule; 2] = [
    dfs_rule(5_250_000, 5_330_000, 80_000),
    dfs_rule(5_490_000, 5_710_000, 160_000),
];
const UTC: u64 = 1_800_000_000_000;
type Radio = Authority<Policy<'static>, [DfsSlot; 12], [GrantSlot; 4], [NetworkSlot; 0]>;

fn radio() -> Result<Radio, Error> {
    authority(
        policy(&CHANNELS, &RULES),
        [DfsSlot::empty(); 12],
        [GrantSlot::empty(); 4],
        [],
    )
}
fn restore(bytes: &[u8], now: u64, clock: Option<ClockBounds>) -> Result<Radio, Error> {
    let history = History::restore(
        NonZeroU64::new(2).ok_or(Error::Time)?,
        installation()?,
        now,
        clock,
        [DfsSlot::empty(); 12],
        bytes,
    )
    .map_err(|(error, _)| error)?;
    Authority::start(
        Resources {
            history,
            policy: policy(&CHANNELS, &RULES),
            grants: [GrantSlot::empty(); 4],
            networks: [],
        },
        now,
    )
    .map_err(|(error, _)| error)
}
fn cac(owner: &mut Owner<'_, Policy<'_>>, channel: ChannelDef, start: u64) -> Result<u64, Error> {
    let grant = owner.request(tx(channel, Operation::Cac(PowerClass::Legacy), DAY), start)?;
    checkpoint(owner, start, None)?;
    owner.cac_started(grant.ticket, start)?;
    let end = start + u64::from(grant.admission.cac_ms);
    owner.cac_completed(grant.ticket, CacOutcome::Complete, end)?;
    owner.release_after_drain(grant.ticket, None, end)?;
    Ok(end)
}
const fn ap(channel: ChannelDef) -> Request {
    tx(channel, Operation::Initiate(PowerClass::Legacy), DAY)
}
fn radar(owner: &mut Owner<'_, Policy<'_>>, channel: ChannelDef, at: u64) -> Result<(), Error> {
    let grant = owner.request(tx(channel, Operation::Cac(PowerClass::Legacy), DAY), at)?;
    checkpoint(owner, at, None)?;
    owner.cac_started(grant.ticket, at)?;
    owner.radar(grant.ticket, at + 1)?;
    owner.release_after_drain(grant.ticket, None, at + 1)
}

#[test]
fn clean_recovery_and_equivalent_policy_keep_wide_cac_without_a_clock() -> Result<(), Error> {
    let mut rf = radio()?;
    let wide = ChannelDef::new(CHANNELS[0].channel, Width::Mhz80, 5_290_000, None, 0)?;
    let end = cac(&mut rf.owner(), wide, 0)?;
    let later = end + 5_000_000;
    rf.owner()
        .replace_policy(policy(&CHANNELS, &RULES), later)
        .map_err(|(error, _)| error)?;
    let narrow = ap(def(Band::Ghz5, 56)?);
    let grant = rf.owner().request(narrow, later)?;
    checkpoint(&mut rf.owner(), later, None)?;
    rf.owner().monitor_started(grant.ticket, later)?;
    rf.owner().close(later + 1)?;
    rf.owner()
        .release_after_drain(grant.ticket, Some(later + 1), later + 1)?;
    let bytes = checkpoint(&mut rf.owner(), later + 1, None)?;
    let resources = rf.into_resources().map_err(|_| Error::Busy)?;
    let mut restarted = Authority::start(resources, later + 2).map_err(|(error, _)| error)?;
    assert!(restarted.owner().request(narrow, later + 2).is_ok());
    let mut reboot = restore(&bytes, 10, None)?;
    for channel in &CHANNELS[..4] {
        assert_eq!(
            reboot.owner().dfs_state(channel.channel, 10)?,
            DfsState::AvailableIndefinitely { observed_ms: CAC }
        );
    }
    assert_eq!(
        reboot.owner().request(ap(def(Band::Ghz5, 100)?), 10),
        Err(Error::Dfs)
    );
    let grant = reboot.owner().request(narrow, 10)?;
    assert_eq!(
        reboot.owner().validate(grant.ticket, true, 10),
        Err(Error::Dfs)
    );
    checkpoint(&mut reboot.owner(), 10, None)?;
    reboot.owner().monitor_started(grant.ticket, 10)?;
    assert_eq!(
        reboot.owner().validate(grant.ticket, true, 10)?.ticket,
        grant.ticket
    );
    Ok(())
}

#[test]
fn distinct_radar_deadlines_and_unaffected_channels_survive_reboot() -> Result<(), Error> {
    let mut rf = radio()?;
    let end = cac(&mut rf.owner(), def(Band::Ghz5, 56)?, 0)?;
    radar(&mut rf.owner(), def(Band::Ghz5, 52)?, end)?;
    radar(&mut rf.owner(), def(Band::Ghz5, 100)?, end + 300_000)?;
    let saved_at = end + 300_001;
    let bytes = checkpoint(
        &mut rf.owner(),
        saved_at,
        ClockBounds::new(UTC + saved_at - 10, UTC + saved_at + 10),
    )?;
    let mut boot = restore(&bytes, 100, None)?;
    let first_remaining = NOP - 300_000;
    assert_eq!(
        boot.owner().dfs_state(CHANNELS[0].channel, 100)?,
        DfsState::NonOccupancy {
            until_ms: 100 + first_remaining
        }
    );
    assert_eq!(
        boot.owner().dfs_state(CHANNELS[4].channel, 100)?,
        DfsState::NonOccupancy {
            until_ms: 100 + NOP
        }
    );
    let unaffected = boot.owner().request(ap(def(Band::Ghz5, 56)?), 100)?;
    boot.owner()
        .release_after_drain(unaffected.ticket, None, 100)?;
    let earliest = UTC + saved_at + 500_000;
    boot.owner().reconcile_dfs_clock(
        100,
        ClockBounds::new(earliest, earliest + 200).ok_or(Error::Time)?,
    )?;
    let DfsState::NonOccupancy {
        until_ms: first_end,
    } = boot.owner().dfs_state(CHANNELS[0].channel, 100)?
    else {
        return Err(Error::Dfs);
    };
    let DfsState::NonOccupancy {
        until_ms: second_end,
    } = boot.owner().dfs_state(CHANNELS[4].channel, 100)?
    else {
        return Err(Error::Dfs);
    };
    // Never expire before the latest possible UTC deadline. Clock-rate
    // uncertainty is bounded and does not restart the full NOP.
    let first_min = 100 + first_remaining - 500_000 + 10;
    let second_min = 100 + NOP - 500_000 + 10;
    assert!((first_min..first_min + 2000).contains(&first_end));
    assert!((second_min..second_min + 2000).contains(&second_end));
    // A subsequently stepped-back realtime clock cannot extend or restore NOP.
    boot.owner()
        .reconcile_dfs_clock(200, ClockBounds::new(UTC, UTC + 200).ok_or(Error::Time)?)?;
    assert_eq!(
        boot.owner().dfs_state(CHANNELS[0].channel, first_end)?,
        DfsState::Usable
    );
    assert_eq!(
        boot.owner().request(ap(def(Band::Ghz5, 52)?), first_end),
        Err(Error::Dfs)
    );
    assert!(matches!(
        boot.owner().dfs_state(CHANNELS[4].channel, first_end)?,
        DfsState::NonOccupancy { .. }
    ));
    Ok(())
}

#[test]
fn crash_before_radar_commit_invalidates_only_exposed_coverage() -> Result<(), Error> {
    let mut rf = radio()?;
    let end = cac(&mut rf.owner(), def(Band::Ghz5, 52)?, 0)?;
    let end = cac(&mut rf.owner(), def(Band::Ghz5, 100)?, end)?;
    let clean = checkpoint(&mut rf.owner(), end, None)?;
    let grant = rf.owner().request(ap(def(Band::Ghz5, 52)?), end)?;
    let exposed = checkpoint(&mut rf.owner(), end, None)?;
    rf.owner().monitor_started(grant.ticket, end)?;
    rf.owner().radar(grant.ticket, end + 1)?;
    assert!(rf.owner().dfs_checkpoint_needed());
    // The disk still contains the original durably acknowledged exposure.
    let mut crashed = restore(&exposed, 0, ClockBounds::new(UTC + DAY, UTC + DAY + 10))?;
    assert_eq!(
        crashed.owner().dfs_state(CHANNELS[0].channel, 0)?,
        DfsState::NonOccupancy { until_ms: NOP }
    );
    assert_eq!(
        crashed.owner().dfs_state(CHANNELS[4].channel, 0)?,
        DfsState::AvailableIndefinitely { observed_ms: CAC }
    );
    assert!(
        crashed
            .owner()
            .request(ap(def(Band::Ghz5, 100)?), 0)
            .is_ok()
    );
    let mut clean = restore(&clean, 0, None)?;
    assert!(clean.owner().request(ap(def(Band::Ghz5, 52)?), 0).is_ok());
    Ok(())
}

#[test]
fn an_old_write_cannot_arm_a_later_reservation_and_failed_writes_never_arm() -> Result<(), Error> {
    let mut rf = radio()?;
    let end = cac(&mut rf.owner(), def(Band::Ghz5, 52)?, 0)?;
    let mut owner = rf.owner();
    let mut bytes = vec![0; owner.dfs_checkpoint_capacity()];
    let old = owner.begin_dfs_checkpoint(installation()?, end, None, &mut bytes)?;
    let grant = owner.request(ap(def(Band::Ghz5, 52)?), end)?;
    assert_eq!(
        owner.begin_dfs_checkpoint(installation()?, end, None, &mut bytes),
        Err(Error::Busy)
    );
    owner.confirm_dfs_checkpoint(old)?;
    assert!(owner.dfs_checkpoint_needed());
    assert_eq!(owner.monitor_started(grant.ticket, end), Err(Error::Dfs));
    let failed = owner.begin_dfs_checkpoint(installation()?, end, None, &mut bytes)?;
    owner.abort_dfs_checkpoint(failed)?;
    assert_eq!(owner.confirm_dfs_checkpoint(failed), Err(Error::Stale));
    assert_eq!(owner.validate(grant.ticket, false, end), Err(Error::Dfs));
    checkpoint(&mut owner, end, None)?;
    owner.monitor_started(grant.ticket, end)?;
    assert!(owner.validate(grant.ticket, true, end).is_ok());
    Ok(())
}

#[test]
fn wrong_installation_and_corrupt_history_never_create_positive_credit() -> Result<(), Error> {
    let mut rf = radio()?;
    let end = cac(&mut rf.owner(), def(Band::Ghz5, 52)?, 0)?;
    let bytes = checkpoint(&mut rf.owner(), end, None)?;
    let other = InstallationId::new([2; 16]).ok_or(Error::Evidence)?;
    let (error, slots) = History::restore(
        NonZeroU64::MIN,
        other,
        0,
        None,
        [DfsSlot::empty(); 12],
        &bytes,
    )
    .err()
    .ok_or(Error::Evidence)?;
    assert_eq!(error, Error::Evidence);
    assert!(slots.iter().all(|slot| slot.state().is_none()));
    let mut damaged = bytes;
    damaged[32] ^= 1;
    let (error, slots) =
        History::restore(NonZeroU64::MIN, installation()?, 0, None, slots, &damaged)
            .err()
            .ok_or(Error::Evidence)?;
    assert_eq!(error, Error::Evidence);
    assert!(slots.iter().all(|slot| slot.state().is_none()));
    assert!(restore(&damaged[..32], 0, None).is_err());
    Ok(())
}

#[test]
fn cac_stopped_before_nop_expiry_cannot_later_claim_continuous_observation() -> Result<(), Error> {
    let mut rf = radio()?;
    let channel = def(Band::Ghz5, 52)?;
    radar(&mut rf.owner(), channel, 0)?;
    let end = NOP + 1;
    let start = end - u64::from(CAC) - 1;
    let mut owner = rf.owner();
    let grant = owner.request(tx(channel, Operation::Cac(PowerClass::Legacy), DAY), start)?;
    checkpoint(&mut owner, start, None)?;
    owner.cac_started(grant.ticket, start)?;
    assert_eq!(
        owner.cac_completed(grant.ticket, CacOutcome::Complete, end - 1),
        Err(Error::Dfs)
    );
    assert_eq!(
        owner.cac_completed(grant.ticket, CacOutcome::Complete, end),
        Err(Error::Stale)
    );
    owner.release_after_drain(grant.ticket, None, end)?;
    assert_eq!(owner.request(ap(channel), end), Err(Error::Dfs));
    Ok(())
}

#[test]
fn etsi_weather_cac_uses_nominal_width_and_exact_interval_edges() -> Result<(), Error> {
    let channels = [116, 120, 124, 128, 132, 136, 140, 144].map(|n| entry(ch(Band::Ghz5, n)));
    let rules = [dfs_rule(5_490_000, 5_730_000, 160_000)];
    let mut rf = authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 8],
        [GrantSlot::empty(); 1],
        [],
    )?;
    let mut owner = rf.owner();
    for (number, expected) in [(116, CAC), (120, 600_000), (128, 600_000), (132, CAC)] {
        let grant = owner.request(
            tx(
                def(Band::Ghz5, number)?,
                Operation::Cac(PowerClass::Legacy),
                DAY,
            ),
            0,
        )?;
        assert_eq!(grant.admission.cac_ms, expected);
        owner.release_after_drain(grant.ticket, None, 0)?;
    }
    let wide = ChannelDef::new(ch(Band::Ghz5, 116), Width::Mhz80, 5_610_000, None, 0)?;
    let grant = owner.request(tx(wide, Operation::Cac(PowerClass::Legacy), DAY), 0)?;
    assert_eq!(grant.admission.cac_ms, 600_000);
    Ok(())
}

#[test]
fn unknown_history_is_not_a_new_installation() -> Result<(), Error> {
    let now = 1234;
    let history = History::recover_unknown(
        NonZeroU64::MIN,
        installation()?,
        now,
        NOP,
        [DfsSlot::empty(); 3],
        &[CHANNELS[0].channel, CHANNELS[4].channel],
    )
    .map_err(|(error, _)| error)?;
    assert_eq!(
        history.dfs()[0].state(),
        Some((
            CHANNELS[0].channel,
            DfsState::NonOccupancy {
                until_ms: now + NOP
            }
        ))
    );
    assert_eq!(
        history.dfs()[1].state(),
        Some((
            CHANNELS[4].channel,
            DfsState::NonOccupancy {
                until_ms: now + NOP
            }
        ))
    );
    assert_eq!(history.dfs()[2].state(), None);
    assert!(
        History::recover_unknown(
            NonZeroU64::MIN,
            installation()?,
            now,
            NOP,
            [DfsSlot::empty(); 2],
            &[CHANNELS[0].channel, CHANNELS[0].channel],
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn fenced_detector_loss_preserves_exclusion_even_after_a_clean_checkpoint() -> Result<(), Error> {
    let mut rf = radio()?;
    let wide = ChannelDef::new(CHANNELS[0].channel, Width::Mhz80, 5_290_000, None, 0)?;
    let end = cac(&mut rf.owner(), wide, 0)?;
    let end = cac(&mut rf.owner(), def(Band::Ghz5, 100)?, end)?;
    let mut owner = rf.owner();
    let grant = owner.request(ap(wide), end)?;
    checkpoint(&mut owner, end, None)?;
    owner.monitor_started(grant.ticket, end)?;
    let narrow = owner.request(ap(def(Band::Ghz5, 52)?), end)?;
    checkpoint(&mut owner, end, None)?;
    let mut stale = vec![0; owner.dfs_checkpoint_capacity()];
    let pending = owner.begin_dfs_checkpoint(installation()?, end, None, &mut stale)?;
    let fenced_at = end + 100;
    owner.release_after_uncertain_drain(grant.ticket, fenced_at)?;
    assert!(owner.validate(narrow.ticket, true, fenced_at).is_err());
    owner.release_after_drain(narrow.ticket, None, fenced_at)?;
    owner.confirm_dfs_checkpoint(pending)?;
    assert!(owner.dfs_checkpoint_needed());
    let committed = checkpoint(&mut owner, fenced_at, None)?;
    for channel in &CHANNELS[..4] {
        assert_eq!(
            owner.dfs_state(channel.channel, fenced_at)?,
            DfsState::NonOccupancy {
                until_ms: fenced_at + NOP
            }
        );
    }
    assert_eq!(
        owner.dfs_state(CHANNELS[4].channel, fenced_at)?,
        DfsState::AvailableIndefinitely { observed_ms: CAC }
    );
    let mut boot = restore(&committed, 0, None)?;
    for channel in &CHANNELS[..4] {
        assert_eq!(
            boot.owner().dfs_state(channel.channel, 0)?,
            DfsState::NonOccupancy { until_ms: NOP }
        );
    }
    assert!(boot.owner().request(ap(def(Band::Ghz5, 100)?), 0).is_ok());
    Ok(())
}

#[test]
fn lost_start_receipt_is_not_clean_retirement_but_unarmed_reservation_is() -> Result<(), Error> {
    let mut rf = radio()?;
    let channel = def(Band::Ghz5, 52)?;
    let end = cac(&mut rf.owner(), channel, 0)?;
    let mut owner = rf.owner();
    let reserved = owner.request(ap(channel), end)?;
    owner.release_after_uncertain_drain(reserved.ticket, end)?;
    assert_eq!(
        owner.dfs_state(channel.primary(), end)?,
        DfsState::AvailableIndefinitely { observed_ms: CAC }
    );
    let exposed = owner.request(ap(channel), end)?;
    checkpoint(&mut owner, end, None)?;
    // The hardware command could have reached the detector before the crash,
    // even though monitor_started was never delivered.
    owner.release_after_uncertain_drain(exposed.ticket, end + 1)?;
    assert_eq!(
        owner.dfs_state(channel.primary(), end + 1)?,
        DfsState::NonOccupancy {
            until_ms: end + 1 + NOP
        }
    );
    assert_eq!(
        owner.release_after_uncertain_drain(exposed.ticket, end + 2),
        Err(Error::Stale)
    );
    assert_eq!(
        owner.dfs_state(channel.primary(), end + 2)?,
        DfsState::NonOccupancy {
            until_ms: end + 1 + NOP
        }
    );
    Ok(())
}

#[test]
fn recovery_capacity_is_union_of_retained_history_and_physical_inventory() -> Result<(), Error> {
    type H = History<[DfsSlot; 12]>;
    let mut rf = radio()?;
    let end = cac(&mut rf.owner(), def(Band::Ghz5, 52)?, 0)?;
    radar(&mut rf.owner(), def(Band::Ghz5, 100)?, end)?;
    let bytes = checkpoint(&mut rf.owner(), end + 1, None)?;
    let physical = [ch(Band::Ghz6, 1), ch(Band::Ghz6, 5), ch(Band::Ghz5, 52)];
    assert_eq!(H::recovery_capacity(&physical, Some(&bytes))?, 4);
    assert_eq!(H::recovery_capacity(&physical, None)?, 3);
    assert_eq!(H::recovery_capacity(&[], Some(&bytes))?, 2);
    assert_eq!(
        H::recovery_capacity(&[physical[0], physical[0]], Some(&bytes)),
        Err(Error::Evidence)
    );
    assert_eq!(
        H::recovery_capacity(&physical, Some(&bytes[..bytes.len() - 1])),
        Err(Error::Evidence)
    );
    Ok(())
}

#[test]
fn band_switch_preserves_radar_and_cac_without_blocking_new_band() -> Result<(), Error> {
    let mut rf = radio()?;
    let end = cac(&mut rf.owner(), def(Band::Ghz5, 52)?, 0)?;
    radar(&mut rf.owner(), def(Band::Ghz5, 100)?, end)?;
    let bytes = checkpoint(&mut rf.owner(), end + 1, None)?;
    let new = [entry(ch(Band::Ghz6, 1)), entry(ch(Band::Ghz6, 5))];
    let new_rules = [rule(5_945_000, 5_985_000, 40_000)];
    let old = [CHANNELS[0], CHANNELS[4]];
    let physical = new.map(|entry| entry.channel);
    let capacity = History::<Vec<DfsSlot>>::recovery_capacity(&physical, Some(&bytes))?;
    let history = History::restore(
        NonZeroU64::MIN,
        installation()?,
        0,
        None,
        vec![DfsSlot::empty(); capacity],
        &bytes,
    )
    .map_err(|(error, _)| error)?;
    let mut rf = Authority::start(
        Resources {
            history,
            policy: policy(&new, &new_rules),
            grants: [GrantSlot::empty(); 1],
            networks: [],
        },
        0,
    )
    .map_err(|(error, _)| error)?;
    let mut owner = rf.owner();
    let request = tx(
        def(Band::Ghz6, 1)?,
        Operation::Initiate(PowerClass::Lpi),
        DAY,
    );
    let grant = owner.request(request, 0)?;
    assert!(owner.validate(grant.ticket, true, 0).is_ok());
    owner.release_after_drain(grant.ticket, None, 0)?;
    let switched = checkpoint(&mut owner, 0, None)?;
    // A cold return to the original band must retain the old qualified CAC
    // and radar deadline, even though neither was in the intervening policy.
    let physical = old.map(|entry| entry.channel);
    let capacity = History::<Vec<DfsSlot>>::recovery_capacity(&physical, Some(&switched))?;
    let history = History::restore(
        NonZeroU64::new(2).ok_or(Error::Time)?,
        installation()?,
        100,
        None,
        vec![DfsSlot::empty(); capacity],
        &switched,
    )
    .map_err(|(error, _)| error)?;
    let mut restored = Authority::start(
        Resources {
            history,
            policy: policy(&old, &RULES),
            grants: [GrantSlot::empty(); 1],
            networks: [],
        },
        100,
    )
    .map_err(|(error, _)| error)?;
    let mut owner = restored.owner();
    assert!(owner.request(ap(def(Band::Ghz5, 52)?), 100).is_ok());
    assert_eq!(
        owner.dfs_state(CHANNELS[4].channel, 100)?,
        DfsState::NonOccupancy {
            until_ms: NOP + 100
        }
    );
    Ok(())
}
