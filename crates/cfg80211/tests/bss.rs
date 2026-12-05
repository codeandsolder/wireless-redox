// SPDX-License-Identifier: GPL-2.0-only
#[path = "bss/fixture.rs"]
mod fixture;

use fixture::{FREQ, OTHER, PEER, TestResult, cache, checked, frame, meta, wiphys};
use wireless_cfg80211::dispatch::{Error, bss, station::BssSelection};

const fn selection(ssid: &[u8]) -> BssSelection<'_> {
    BssSelection {
        ssid,
        bssid: Some(PEER),
        bssid_hint: None,
        frequency_khz: Some(FREQ),
        frequency_hint_khz: None,
        mld: None,
        link: None,
        links: None,
    }
}

#[test]
fn shared_hidden_beacon_both_arrival_orders() -> TestResult {
    let [wiphy, _] = wiphys()?;
    for beacon_first in [false, true] {
        let mut cache = cache(wiphy, 3)?;
        let beacon = frame(PEER, Some(b""), false, 10)?;
        let ie_ptr = beacon.as_ptr().wrapping_add(36);
        let mut records = [None; 3];
        let order = if beacon_first { [0, 1, 2] } else { [1, 2, 0] };
        let mut beacon = Some(beacon);
        for n in order {
            let owner = match n {
                0 => beacon.take().ok_or("beacon")?,
                1 => frame(PEER, Some(b"first"), true, 11)?,
                _ => frame(PEER, Some(b"second"), true, 12)?,
            };
            records[n] = Some(
                checked(cache.inform(
                    owner,
                    meta(20 + u64::try_from(n).map_err(|e| e.to_string())?, FREQ),
                ))?
                .id,
            );
        }
        let [Some(root), Some(first), Some(second)] = records else {
            return Err("records".into());
        };
        assert_ne!(root, first);
        assert_ne!(first, second);
        for id in [first, second] {
            let view = cache.view(id, 23).ok_or("view")?;
            assert_eq!(view.hidden_beacon, Some(root));
            assert_eq!(view.beacon.ok_or("hidden beacon")?.ies.as_ptr(), ie_ptr);
        }
        let hold = checked(cache.select(selection(b"second"), 23, |v| v.id == second))?;
        let root_update = frame(PEER, Some(b""), false, 40)?;
        let replacement_ptr = root_update.as_ptr().wrapping_add(36);
        let replaced = checked(cache.inform(root_update, meta(40, FREQ)))?;
        assert_eq!(replaced.id, root);
        let retired = replaced.retired.first.ok_or("old beacon")?;
        assert_eq!(retired.as_ptr().wrapping_add(36), ie_ptr);
        assert_eq!(
            cache
                .view(first, 40)
                .ok_or("first")?
                .beacon
                .ok_or("beacon")?
                .ies
                .as_ptr(),
            replacement_ptr
        );
        let second_view = cache.view(second, 40).ok_or("second")?;
        assert_eq!(second_view.metadata.seen_ms, 22);
        assert_eq!(second_view.preferred.timestamp, 12);
        assert_eq!(second_view.beacon.ok_or("beacon")?.timestamp, 40);
        cache.close();
        assert!(cache.hold(second, 40).is_err());
        assert_eq!(
            cache.drain().ok_or("first retired")?.second,
            Some(frame(PEER, Some(b"first"), true, 11)?)
        );
        assert!(cache.drain().is_none());
        assert!(!cache.drained());
        checked(cache.release(hold))?;
        assert!(cache.drain().is_some());
        assert!(cache.drain().is_some());
        assert!(cache.drained());
    }
    Ok(())
}

#[test]
fn hidden_length_identity_and_parent_stability() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut cache = cache(wiphy, 10)?;
    let fixed = checked(cache.inform(frame(PEER, Some(&[0; 4]), false, 1)?, meta(1, FREQ)))?.id;
    let first = checked(cache.inform(frame(PEER, Some(b"name"), true, 2)?, meta(2, FREQ)))?.id;
    let long = checked(cache.inform(frame(PEER, Some(b"longer"), true, 3)?, meta(3, FREQ)))?.id;
    let missing = checked(cache.inform(frame(PEER, None, true, 4)?, meta(4, FREQ)))?.id;
    assert_eq!(
        cache.view(first, 4).ok_or("first")?.hidden_beacon,
        Some(fixed)
    );
    assert_eq!(cache.view(long, 4).ok_or("long")?.hidden_beacon, None);
    let zero = checked(cache.inform(frame(PEER, Some(b""), false, 5)?, meta(5, FREQ)))?.id;
    assert_eq!(
        cache.view(first, 5).ok_or("first")?.hidden_beacon,
        Some(fixed)
    );
    assert_eq!(cache.view(long, 5).ok_or("long")?.hidden_beacon, Some(zero));
    assert_eq!(cache.view(missing, 5).ok_or("missing")?.hidden_beacon, None);
    let new = checked(cache.inform(frame(PEER, Some(b"else"), true, 6)?, meta(6, FREQ)))?.id;
    assert_eq!(cache.view(new, 6).ok_or("new")?.hidden_beacon, Some(zero));
    let other = checked(cache.inform(frame(OTHER, Some(b"name"), true, 7)?, meta(7, FREQ)))?.id;
    let channel =
        checked(cache.inform(frame(PEER, Some(b"name"), true, 8)?, meta(8, 2_437_000)))?.id;
    for id in [other, channel] {
        assert_eq!(
            cache.view(id, 8).ok_or("foreign record")?.hidden_beacon,
            None
        );
    }
    let generation = cache.generation();
    let rejected = frame(PEER, Some(b"name"), false, 9)?;
    let ptr = rejected.as_ptr();
    let (error, owner) = cache
        .inform(rejected, meta(9, FREQ))
        .err()
        .ok_or("named beacon should not replace linked probe")?;
    assert_eq!(error, Error::INVALID);
    assert_eq!(owner.as_ptr(), ptr);
    assert_eq!(cache.generation(), generation);
    Ok(())
}

#[test]
fn full_cache_never_evicts_parent_or_held_child() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut tiny = cache(wiphy, 1)?;
    let root = checked(tiny.inform(frame(PEER, Some(b""), false, 1)?, meta(1, FREQ)))?.id;
    let candidate = frame(PEER, Some(b"name"), true, 2)?;
    let ptr = candidate.as_ptr();
    let (err, owner) = tiny.inform(candidate, meta(2, FREQ)).err().ok_or("full")?;
    assert_eq!(err, Error::NO_SPACE);
    assert_eq!(owner.as_ptr(), ptr);
    assert!(tiny.view(root, 2).is_some());
    let mut cache = cache(wiphy, 3)?;
    let root = checked(cache.inform(frame(PEER, Some(b""), false, 1)?, meta(1, FREQ)))?.id;
    let older = checked(cache.inform(frame(PEER, Some(b"older"), true, 2)?, meta(2, FREQ)))?.id;
    let protected = checked(cache.inform(frame(PEER, Some(b"held"), true, 3)?, meta(3, FREQ)))?.id;
    let hold = checked(cache.hold(protected, 3))?;
    let new = checked(cache.inform(frame(OTHER, Some(b"new"), false, 4)?, meta(4, FREQ)))?;
    assert_eq!(
        new.retired.second,
        Some(frame(PEER, Some(b"older"), true, 2)?)
    );
    assert!(cache.view(older, 4).is_none());
    assert_eq!(
        cache.view(protected, 4).ok_or("held")?.hidden_beacon,
        Some(root)
    );
    let other_hold = checked(cache.hold(new.id, 4))?;
    let generation = cache.generation();
    assert_eq!(
        cache
            .inform(frame(OTHER, Some(b"full"), true, 5)?, meta(5, FREQ))
            .err()
            .map(|(e, _)| e),
        Some(Error::NO_SPACE)
    );
    assert_eq!(cache.generation(), generation);
    assert!(cache.expire(100_000, None).is_none());
    checked(cache.release(hold))?;
    assert!(cache.expire(100_000, None).is_some());
    assert!(cache.expire(100_000, None).is_some());
    assert!(cache.expire(100_000, None).is_none());
    checked(cache.release(other_hold))?;
    assert!(cache.expire(100_000, None).is_some());
    assert!(cache.drained());
    Ok(())
}

#[test]
fn exact_slot_incarnation_and_owned_storage_recovery() -> TestResult {
    let [wiphy, foreign] = wiphys()?;
    let mut cache = cache(wiphy, 1)?;
    let mut other = fixture::cache(foreign, 1)?;
    let first = checked(cache.inform(frame(PEER, Some(b"first"), true, 1)?, meta(1, FREQ)))?.id;
    let hold = checked(cache.hold(first, 1))?;
    let second = checked(other.inform(frame(PEER, Some(b"first"), true, 1)?, meta(1, FREQ)))?.id;
    assert_ne!(first, second);
    let (error, hold) = other.release(hold).err().ok_or("foreign hold")?;
    assert_eq!(error, Error::STALE);
    cache.close();
    assert!(cache.drain().is_none());
    let mut cache = cache
        .into_empty()
        .err()
        .ok_or("held cache cannot dismantle")?;
    checked(cache.release(hold))?;
    assert!(cache.drain().is_some());
    let generation = cache.generation();
    let (counters, slots) = checked(cache.into_empty())?;
    let (error, counters, _empty) = bss::Cache::<Vec<u8>, _>::resume(counters, [])
        .err()
        .ok_or("zero sized")?;
    assert_eq!(error, Error::INVALID);
    let mut cache = checked(bss::Cache::resume(counters, slots))?;
    assert_eq!(cache.generation(), generation);
    let new = checked(cache.inform(frame(PEER, Some(b"new"), true, 2)?, meta(2, FREQ)))?.id;
    assert!(new.serial() > first.serial());
    assert!(cache.view(first, 2).is_none());
    assert!(cache.hold(first, 2).is_err());
    assert!(cache.view(second, 2).is_none());
    assert_eq!(cache.next(Some(first.serial().get()), 2), Some(new));
    Ok(())
}

#[test]
fn wrap_expiry_flush_and_stale_observation() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut cache = cache(wiphy, 2)?;
    let seen = u64::MAX - 5;
    let first = checked(cache.inform(frame(PEER, Some(b"name"), true, 10)?, meta(seen, FREQ)))?.id;
    let boundary = seen.wrapping_add(bss::MAX_AGE_MS);
    assert!(cache.view(first, boundary).is_some());
    assert!(cache.expire(boundary, None).is_none());
    let generation = cache.generation();
    let stale = frame(PEER, Some(b"name"), true, 9)?;
    let ptr = stale.as_ptr();
    let (error, owner) = cache
        .inform(stale, meta(seen - 1, FREQ))
        .err()
        .ok_or("stale")?;
    assert_eq!(error, Error::STALE);
    assert_eq!(owner.as_ptr(), ptr);
    assert_eq!(cache.generation(), generation);
    assert!(cache.expire(boundary, Some(seen)).is_none());
    assert!(cache.expire(boundary, Some(seen.wrapping_add(1))).is_some());
    assert!(cache.view(first, boundary).is_none());
    let second = checked(cache.inform(frame(PEER, Some(b"name"), true, 11)?, meta(seen, FREQ)))?.id;
    assert!(cache.expire(boundary.wrapping_add(1), None).is_some());
    assert!(cache.view(second, boundary.wrapping_add(1)).is_none());
    Ok(())
}

#[test]
fn preferred_probe_and_latest_fixed_fields_are_independent() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut cache = cache(wiphy, 1)?;
    let probe = frame(PEER, Some(b"name"), true, 1)?;
    let first = checked(cache.inform(probe, meta(10, FREQ)))?.id;
    let mut beacon = frame(PEER, Some(b"name"), false, 2)?;
    beacon[32..34].copy_from_slice(&200u16.to_le_bytes());
    beacon[34..36].copy_from_slice(&2u16.to_le_bytes());
    let second = checked(cache.inform(beacon, meta(20, FREQ)))?.id;
    assert_eq!(first, second);
    let view = cache.view(first, 20).ok_or("view")?;
    assert_eq!(view.preferred.timestamp, 1);
    assert_eq!(view.preferred.capability, 1);
    assert_eq!(view.capability, 2);
    assert_eq!(view.interval_tu, 200);
    assert_eq!(view.metadata.seen_ms, 20);
    assert!(cache.select(selection(b"name"), 20, |_| true).is_err());
    let delayed = frame(PEER, Some(b"name"), true, 3)?;
    assert_eq!(checked(cache.inform(delayed, meta(15, FREQ)))?.id, first);
    let view = cache.view(first, 20).ok_or("view")?;
    assert_eq!(view.preferred.timestamp, 3);
    assert_eq!(view.capability, 2);
    assert_eq!(view.metadata.seen_ms, 20);
    Ok(())
}
