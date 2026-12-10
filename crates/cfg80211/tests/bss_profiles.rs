// SPDX-License-Identifier: GPL-2.0-only
#[path = "bss/fixture.rs"]
mod fixture;

use fixture::{FREQ, OTHER, PEER, TestResult, cache, checked, frame, meta, wiphys};
use wireless_cfg80211::dispatch::{Error, bss, station::BssSelection};
use wireless_ieee80211::discovery::{Kind, Ssid, mbssid::Support};

type Cache = bss::Cache<Vec<u8>, Vec<bss::Slot<Vec<u8>>>>;

fn advertised(
    source: [u8; 6],
    source_name: &[u8],
    probe: bool,
    timestamp: u64,
    index: u8,
    profile_name: &[u8],
) -> TestResult<Vec<u8>> {
    let mut bytes = frame(source, Some(source_name), probe, timestamp)?;
    bytes.extend([1, 1, 0x82]);
    let mut profile = vec![
        83,
        2,
        1,
        0,
        85,
        1,
        index,
        0,
        checked(u8::try_from(profile_name.len()))?,
    ];
    profile.extend_from_slice(profile_name);
    let len = checked(u8::try_from(profile.len()))?;
    bytes.extend([71, len + 3, 2, 0, len]);
    bytes.extend(profile);
    Ok(bytes)
}

fn token(cache: &Cache, source: bss::Id, probe: bool) -> TestResult<bss::ProfileToken> {
    let kind = if probe {
        Kind::ProbeResponse
    } else {
        Kind::Beacon
    };
    let mut profiles = checked(cache.profiles(source, kind, Support::Enabled))?;
    let token = checked(profiles.next().ok_or("missing profile")?)?;
    assert!(profiles.next().is_none());
    assert_eq!(token.source(), source);
    Ok(token)
}

fn publish(cache: &mut Cache, token: bss::ProfileToken) -> TestResult<bss::Update<Vec<u8>>> {
    checked(cache.inform_profile(token, vec![0; 256], &mut [0; 256]))
}

const fn selection(bssid: [u8; 6], ssid: &[u8]) -> BssSelection<'_> {
    BssSelection {
        ssid,
        bssid: Some(bssid),
        bssid_hint: None,
        frequency_khz: Some(FREQ),
        frequency_hint_khz: None,
        mld: None,
        link: None,
        links: None,
    }
}

#[test]
fn exact_profile_owner_metadata_revision_and_direct_replacement() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut cache = cache(wiphy, 3)?;
    let source = checked(cache.inform(
        advertised(PEER, b"tx", false, 10, 1, b"profile")?,
        meta(20, FREQ),
    ))?
    .id;
    let original = cache.view(source, 20).ok_or("source")?;
    let bss::Provenance::Transmitted { revision } = original.preferred.provenance else {
        return Err("direct provenance".into());
    };
    let original_ptr = original.preferred.ies.as_ptr();
    let token = token(&cache, source, false)?;
    let owner = vec![0; 256];
    let ptr = owner.as_ptr();
    let profile = checked(cache.inform_profile(token, owner, &mut [0; 256]))?.id;
    let view = cache.view(profile, 20).ok_or("profile")?;
    assert_eq!(view.preferred.ies.as_ptr(), ptr);
    assert_eq!(view.preferred.bssid, OTHER);
    assert_eq!(view.preferred.transmitter, PEER);
    assert_eq!(view.preferred.ssid, Ssid::Named(b"profile"));
    assert_eq!(view.preferred.metadata, meta(20, FREQ));
    assert_eq!(view.metadata, meta(20, FREQ));
    assert_eq!(view.preferred.timestamp, 10);
    assert_eq!(view.capability, 1);
    let bss::Provenance::Nontransmitted {
        source: origin,
        revision: saved,
        profile: identity,
    } = view.preferred.provenance
    else {
        return Err("derived provenance".into());
    };
    assert_eq!(origin, source);
    assert_eq!(saved, revision);
    assert_eq!(identity.transmitted, PEER);
    assert_eq!(identity.bssid, OTHER);
    assert_eq!(identity.index, 1);
    assert!(
        cache
            .profiles(profile, Kind::Beacon, Support::Enabled)
            .is_err()
    );
    // A replacement even at the same host timestamp invalidates old tokens.
    let replacement = checked(cache.inform(
        advertised(PEER, b"tx", false, 11, 1, b"profile")?,
        meta(20, FREQ),
    ))?;
    assert_eq!(replacement.id, source);
    assert_eq!(
        replacement
            .retired
            .first
            .as_ref()
            .ok_or("original")?
            .as_ptr()
            .wrapping_add(36),
        original_ptr
    );
    assert_eq!(
        cache
            .view(profile, 20)
            .ok_or("profile")?
            .preferred
            .timestamp,
        10
    );
    let generation = cache.generation();
    let rejected = vec![0; 256];
    let rejected_ptr = rejected.as_ptr();
    let (error, owner) = cache
        .inform_profile(token, rejected, &mut [0; 256])
        .err()
        .ok_or("old token accepted")?;
    assert_eq!(error, Error::STALE);
    assert_eq!(owner.as_ptr(), rejected_ptr);
    assert_eq!(cache.generation(), generation);
    let current = checked(cache.profiles(source, Kind::Beacon, Support::Enabled))?
        .next()
        .ok_or("new profile")?;
    let current = checked(current)?;
    let refreshed = publish(&mut cache, current)?;
    assert_eq!(refreshed.id, profile);
    assert_eq!(
        refreshed
            .retired
            .first
            .as_ref()
            .ok_or("old derived allocation")?
            .as_ptr(),
        ptr
    );
    assert_eq!(
        cache
            .view(profile, 20)
            .ok_or("profile")?
            .preferred
            .timestamp,
        11
    );
    Ok(())
}

#[test]
fn direct_replacement_preserves_identity_and_releases_source() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut cache = cache(wiphy, 2)?;
    let source = checked(cache.inform(
        advertised(PEER, b"tx", false, 11, 1, b"profile")?,
        meta(20, FREQ),
    ))?
    .id;
    let current = token(&cache, source, false)?;
    let profile = publish(&mut cache, current)?.id;
    let hold = checked(cache.select(selection(OTHER, b"profile"), 20, |v| v.id == profile))?;
    let direct = frame(OTHER, Some(b"profile"), false, 12)?;
    let direct_ptr = direct.as_ptr();
    let result = checked(cache.inform(direct, meta(20, FREQ)))?;
    assert_eq!(result.id, profile);
    let view = cache.view(profile, 20).ok_or("direct replacement")?;
    assert_eq!(view.preferred.ies.as_ptr(), direct_ptr.wrapping_add(36));
    assert!(matches!(
        view.preferred.provenance,
        bss::Provenance::Transmitted { .. }
    ));
    // Equal-timestamp reconstructed data cannot displace actual direct data.
    assert_eq!(
        cache
            .inform_profile(current, vec![0; 256], &mut [0; 256])
            .err()
            .map(|(e, _)| e),
        Some(Error::STALE)
    );
    // Replacing the sole derived advertisement releases the source slot.
    assert!(cache.expire(31_000, None).is_some());
    assert!(cache.view(profile, 31_000).is_some());
    checked(cache.release(hold))?;
    Ok(())
}

#[test]
fn source_storage_cannot_be_evicted_while_profile_is_held() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut tiny = cache(wiphy, 1)?;
    let source =
        checked(tiny.inform(advertised(PEER, b"tx", false, 1, 1, b"p")?, meta(1, FREQ)))?.id;
    let profile_token = token(&tiny, source, false)?;
    assert_eq!(
        tiny.inform_profile(profile_token, vec![0; 256], &mut [0; 256])
            .err()
            .map(|(e, _)| e),
        Some(Error::NO_SPACE)
    );
    let mut cache = cache(wiphy, 2)?;
    let source =
        checked(cache.inform(advertised(PEER, b"tx", false, 1, 1, b"p")?, meta(1, FREQ)))?.id;
    let profile_token = token(&cache, source, false)?;
    let profile = publish(&mut cache, profile_token)?.id;
    let hold = checked(cache.hold(profile, 1))?;
    let generation = cache.generation();
    assert_eq!(
        cache
            .inform(
                frame([2, 0, 0, 0, 0, 4], Some(b"other"), false, 2)?,
                meta(2, FREQ)
            )
            .err()
            .map(|(e, _)| e),
        Some(Error::NO_SPACE)
    );
    assert_eq!(cache.generation(), generation);
    // Expired source storage stays retained, but is no longer a visible BSS.
    assert!(cache.view(source, 31_000).is_none());
    assert_eq!(cache.next(None, 31_000), Some(profile));
    assert!(cache.expire(31_000, None).is_none());
    cache.close();
    assert!(cache.drain().is_none());
    checked(cache.release(hold))?;
    assert!(cache.drain().is_some());
    assert!(cache.drain().is_some());
    assert!(cache.drained());
    Ok(())
}

#[test]
fn separate_hidden_and_transmitted_relationships_both_arrival_orders() -> TestResult {
    let [wiphy, _] = wiphys()?;
    for beacon_first in [true, false] {
        let mut cache = cache(wiphy, 4)?;
        let mut sources = [None; 2];
        let mut profiles = [None; 2];
        for probe in if beacon_first {
            [false, true]
        } else {
            [true, false]
        } {
            let i = usize::from(probe);
            let name = if probe { &b"tx"[..] } else { &b""[..] };
            let profile_name = if probe { &b"p"[..] } else { &b""[..] };
            let source = checked(cache.inform(
                advertised(PEER, name, probe, 10 + u64::from(probe), 1, profile_name)?,
                meta(20, FREQ),
            ))?
            .id;
            let profile_token = token(&cache, source, probe)?;
            let profile = publish(&mut cache, profile_token)?.id;
            sources[i] = Some(source);
            profiles[i] = Some(profile);
        }
        let [Some(root), Some(probe)] = sources else {
            return Err("sources".into());
        };
        let [Some(hidden), Some(named)] = profiles else {
            return Err("profiles".into());
        };
        assert_eq!(
            cache.view(probe, 20).ok_or("source probe")?.hidden_beacon,
            Some(root)
        );
        let view = cache.view(named, 20).ok_or("derived probe")?;
        assert_eq!(view.hidden_beacon, Some(hidden));
        assert_eq!(view.preferred.ssid, Ssid::Named(b"p"));
        assert!(
            matches!(view.preferred.provenance,bss::Provenance::Nontransmitted{source,..} if source==probe)
        );
        assert!(
            matches!(view.beacon.ok_or("derived hidden beacon")?.provenance,bss::Provenance::Nontransmitted{source,..} if source==root)
        );
        let hold = checked(cache.hold(named, 20))?;
        cache.close();
        assert!(cache.drain().is_none());
        checked(cache.release(hold))?;
        for _ in 0..4 {
            assert!(cache.drain().is_some());
        }
        assert!(cache.drained());
    }
    Ok(())
}

#[test]
fn cross_source_collision_and_dependency_cycle_are_rejected() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut cache = cache(wiphy, 5)?;
    let source =
        checked(cache.inform(advertised(PEER, b"a", false, 1, 1, b"b")?, meta(1, FREQ)))?.id;
    let from_a = token(&cache, source, false)?;
    let b = publish(&mut cache, from_a)?.id;
    let c = checked(cache.inform(
        advertised([2, 0, 0, 0, 0, 3], b"c", false, 2, 3, b"b")?,
        meta(2, FREQ),
    ))?
    .id;
    let from_c = token(&cache, c, false)?;
    let generation = cache.generation();
    assert_eq!(
        cache
            .inform_profile(from_c, vec![0; 256], &mut [0; 256])
            .err()
            .map(|(e, _)| e),
        Some(Error::INVALID)
    );
    assert_eq!(cache.generation(), generation);
    // B retains its derived beacon from A, but has a real probe response
    // containing a profile for A. Publishing that profile would form A->B->A.
    let real_b =
        checked(cache.inform(advertised(OTHER, b"b", true, 3, 3, b"a")?, meta(3, FREQ)))?.id;
    assert_eq!(real_b, b);
    let from_b = token(&cache, b, true)?;
    let generation = cache.generation();
    assert_eq!(
        cache
            .inform_profile(from_b, vec![0; 256], &mut [0; 256])
            .err()
            .map(|(e, _)| e),
        Some(Error::INVALID)
    );
    assert_eq!(cache.generation(), generation);
    cache.close();
    for _ in 0..3 {
        assert!(cache.drain().is_some());
    }
    assert!(cache.drained());
    Ok(())
}

#[test]
fn foreign_stale_and_insufficient_storage_return_original_owner() -> TestResult {
    let [wiphy, foreign] = wiphys()?;
    let mut first = cache(wiphy, 2)?;
    let mut other = cache(foreign, 2)?;
    let source =
        checked(first.inform(advertised(PEER, b"tx", false, 1, 1, b"p")?, meta(1, FREQ)))?.id;
    assert_eq!(
        checked(first.profiles(source, Kind::Beacon, Support::Disabled))?.count(),
        0
    );
    assert_eq!(
        checked(first.profiles(source, Kind::Beacon, Support::HeOnly))?.count(),
        0
    );
    let profile_token = token(&first, source, false)?;
    checked(other.inform(advertised(PEER, b"tx", false, 1, 1, b"p")?, meta(1, FREQ)))?;
    assert_eq!(
        other
            .inform_profile(profile_token, vec![0; 256], &mut [0; 256])
            .err()
            .map(|(e, _)| e),
        Some(Error::STALE)
    );
    let generation = first.generation();
    for (out, scratch) in [(0, 256), (256, 0)] {
        let owner = vec![0; out];
        let ptr = owner.as_ptr();
        let (error, owner) = first
            .inform_profile(profile_token, owner, &mut vec![0; scratch])
            .err()
            .ok_or("capacity accepted")?;
        assert_eq!(error, Error::NO_SPACE);
        assert_eq!(owner.as_ptr(), ptr);
        assert_eq!(first.generation(), generation);
    }
    assert!(first.expire(31_000, None).is_some());
    let new = checked(first.inform(
        advertised(PEER, b"tx", false, 2, 1, b"p")?,
        meta(31_000, FREQ),
    ))?
    .id;
    assert_ne!(source, new);
    assert_eq!(
        first
            .inform_profile(profile_token, vec![0; 256], &mut [0; 256])
            .err()
            .map(|(e, _)| e),
        Some(Error::STALE)
    );
    let current = token(&first, new, false)?;
    first.close();
    assert_eq!(
        first
            .inform_profile(current, vec![0; 256], &mut [0; 256])
            .err()
            .map(|(e, _)| e),
        Some(Error::NO_DEVICE)
    );
    Ok(())
}
