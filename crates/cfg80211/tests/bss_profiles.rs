// SPDX-License-Identifier: GPL-2.0-only
#[path = "bss/fixture.rs"]
mod fixture;

use fixture::{FREQ, OTHER, PEER, TestResult, cache, checked, frame, meta, wiphys};
use wireless_cfg80211::dispatch::{Error, bss, station::BssSelection};
use wireless_ieee80211::discovery::{Kind, Ssid, mbssid::Support};

type Store = bss::Cache<Vec<u8>, Vec<bss::Slot<Vec<u8>>>>;

fn tlv(dest: &mut Vec<u8>, tag: u8, value: &[u8]) -> TestResult {
    dest.extend([tag, checked(u8::try_from(value.len()))?]);
    dest.extend(value);
    Ok(())
}

fn source_frame(
    bssid: [u8; 6],
    name: &[u8],
    probe: bool,
    tsf: u64,
    profiles: &[(u8, &[u8])],
) -> TestResult<Vec<u8>> {
    let mut bytes = frame(bssid, Some(name), probe, tsf)?;
    tlv(&mut bytes, 1, &[0x82])?;
    let mut multiple = vec![3];
    for (index, ssid) in profiles {
        let mut profile = vec![83, 2, 1, 0, 85, 1, *index];
        tlv(&mut profile, 0, ssid)?;
        tlv(&mut multiple, 0, &profile)?;
    }
    tlv(&mut bytes, 71, &multiple)?;
    Ok(bytes)
}

fn offset(store: &Store, source: bss::Source, index: usize) -> TestResult<usize> {
    let profile = checked(store.profiles(source, Support::Enabled))?
        .nth(index)
        .ok_or("profile missing")?;
    Ok(checked(profile)?.offset())
}

fn add_profile(
    store: &mut Store,
    source: bss::Source,
    index: usize,
) -> TestResult<bss::Update<Vec<u8>>> {
    let offset = offset(store, source, index)?;
    checked(store.inform_profile(
        source,
        offset,
        Support::Enabled,
        vec![0; 256],
        &mut [0; 512],
    ))
}

fn provenance(view: &bss::Advertisement<'_>) -> TestResult<bss::Provenance> {
    match view.origin {
        bss::Origin::Reconstructed { provenance, .. } => Ok(provenance),
        bss::Origin::Transmitted(_) => Err("expected reconstructed advertisement".into()),
    }
}

fn original<'a>(
    view: &bss::Advertisement<'a>,
) -> TestResult<wireless_ieee80211::discovery::Observation<'a>> {
    match view.origin {
        bss::Origin::Reconstructed { observation, .. } => Ok(observation),
        bss::Origin::Transmitted(_) => Err("expected reconstructed advertisement".into()),
    }
}

const fn selection(ssid: &[u8], bssid: [u8; 6]) -> BssSelection<'_> {
    BssSelection {
        ssid,
        bssid: Some(bssid),
        frequency_khz: Some(FREQ),
        bssid_hint: None,
        frequency_hint_khz: None,
        mld: None,
        link: None,
        links: None,
    }
}

fn stale_and_foreign(
    store: &mut Store,
    foreign: wireless_cfg80211::inventory::WiphyId,
    source: bss::Source,
    latest: bss::Source,
    first_offset: usize,
) -> TestResult {
    assert_eq!(
        store.profiles(source, Support::Enabled).err(),
        Some(Error::STALE)
    );
    let own = vec![0x55; 256];
    let own_ptr = own.as_ptr();
    let (error, returned) = store
        .inform_profile(source, first_offset, Support::Enabled, own, &mut [0; 512])
        .err()
        .ok_or("stale accepted")?;
    assert_eq!(error, Error::STALE);
    assert_eq!(returned.as_ptr(), own_ptr);
    let mut other_store = cache(foreign, 2)?;
    assert_eq!(
        other_store
            .inform_profile(
                latest,
                first_offset,
                Support::Enabled,
                returned,
                &mut [0; 512]
            )
            .err()
            .ok_or("foreign accepted")?
            .0,
        Error::STALE
    );
    Ok(())
}

#[test]
fn exact_source_revision_survives_refresh_and_retains_independent_ie_owners() -> TestResult {
    let [wiphy, foreign] = wiphys()?;
    let mut store = cache(wiphy, 5)?;
    let source_bytes = source_frame(PEER, b"root", false, 11, &[(1, b"child"), (2, b"other")])?;
    let original_ies = source_bytes[36..].as_ptr();
    let original_owner = source_bytes.as_ptr();
    let root = checked(store.inform(source_bytes, meta(10, FREQ)))?.id;
    let source = store.source(root, Kind::Beacon).ok_or("source")?;
    let first_offset = offset(&store, source, 0)?;
    // Source IE layout: six-byte SSID, three-byte rates, MBSSID
    // header and indicator. The first subelement starts at byte 12.
    assert_eq!(first_offset, 12);
    assert_eq!(offset(&store, source, 1)?, 28);
    let own = vec![0; 256];
    let child_owner = own.as_ptr();
    let child =
        checked(store.inform_profile(source, first_offset, Support::Enabled, own, &mut [0; 512]))?
            .id;
    let sibling = add_profile(&mut store, source, 1)?.id;
    let view = store.view(child, 10).ok_or("child")?;
    assert_eq!(view.metadata, meta(10, FREQ));
    assert_eq!(view.transmitted_bss, Some(root));
    assert_eq!(view.preferred.bssid, OTHER);
    assert_eq!(view.preferred.ssid, Ssid::Named(b"child"));
    assert_eq!(view.preferred.capability, 1);
    assert_eq!(view.preferred.timestamp, 11);
    assert_eq!(*view.preferred.metadata, meta(10, FREQ));
    assert_eq!(view.preferred.source(), source);
    assert_eq!(view.preferred.ies.as_ptr(), child_owner);
    assert_eq!(original(&view.preferred)?.ies.as_ptr(), original_ies);
    assert_eq!(provenance(&view.preferred)?.source, source);
    assert_eq!(provenance(&view.preferred)?.identity.offset, first_offset);
    assert!(store.source(child, Kind::Beacon).is_none());
    let (hold, ()) = checked(store.select(selection(b"child", OTHER), 10, |v| {
        (v.preferred.ies.as_ptr() == child_owner).then_some(())
    }))?;
    assert_eq!(hold.id(), child);

    // Same host timestamp is legal; only the monotonic revision establishes
    // identity, not TSF/host time, BSSID or the storage slot.
    let replacement = source_frame(PEER, b"root", false, 12, &[(1, b"child"), (2, b"other")])?;
    let updated = checked(store.inform(replacement, meta(10, FREQ)))?;
    assert_eq!(updated.id, root);
    assert!(updated.retired.first.is_none() && updated.retired.second.is_none());
    let latest = store.source(root, Kind::Beacon).ok_or("new source")?;
    assert_ne!(source.revision(), latest.revision());
    stale_and_foreign(&mut store, foreign, source, latest, first_offset)?;

    let child_view = store.view(child, 10).ok_or("old child")?;
    assert_eq!(original(&child_view.preferred)?.ies.as_ptr(), original_ies);
    assert_eq!(child_view.preferred.timestamp, 11);
    assert!(store.reclaim_source().is_none());
    let mut cursor = None;
    for id in [root, child, sibling] {
        cursor = store.next(cursor, 10);
        assert_eq!(cursor, Some(id));
    }
    assert_eq!(store.next(cursor, 10), None);

    let updated = add_profile(&mut store, latest, 0)?;
    assert_eq!(updated.id, child);
    let retired_ie = updated.retired.first.ok_or("original IE owner")?;
    assert_eq!(retired_ie.as_ptr(), child_owner);
    assert_eq!(
        store
            .view(child, 10)
            .ok_or("updated child")?
            .preferred
            .timestamp,
        12
    );
    assert_eq!(
        store
            .view(sibling, 10)
            .ok_or("sibling")?
            .preferred
            .timestamp,
        11
    );
    assert!(store.reclaim_source().is_none());
    let updated = add_profile(&mut store, latest, 1)?;
    assert_eq!(updated.id, sibling);
    let retired_source = store
        .reclaim_source()
        .and_then(|r| r.first)
        .ok_or("archived source")?;
    assert_eq!(retired_source.as_ptr(), original_owner);
    checked(store.release(hold))?;
    store.close();
    while store.drain().is_some() {}
    assert!(store.drained());
    let (counters, slots) = checked(store.into_empty())?;
    let mut resumed = checked(bss::Cache::resume(counters, slots))?;
    let next_root = checked(resumed.inform(
        source_frame(PEER, b"root", false, 13, &[(1, b"child")])?,
        meta(11, FREQ),
    ))?
    .id;
    let resumed_source = resumed
        .source(next_root, Kind::Beacon)
        .ok_or("resumed source")?;
    assert!(resumed_source.revision() > latest.revision());
    assert_ne!(next_root, root);
    Ok(())
}

#[test]
fn full_cache_pressure_is_transactional_and_never_evicts_held_source() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut store = cache(wiphy, 2)?;
    let first = source_frame(PEER, b"root", false, 1, &[(1, b"child")])?;
    let first_ptr = first.as_ptr();
    let root = checked(store.inform(first, meta(1, FREQ)))?.id;
    let source = store.source(root, Kind::Beacon).ok_or("source")?;
    let child = add_profile(&mut store, source, 0)?.id;
    let hold = checked(store.hold(child, 1))?;
    let generation = store.generation();
    let next = source_frame(PEER, b"root", false, 2, &[(1, b"child")])?;
    let next_ptr = next.as_ptr();
    let (error, next) = store
        .inform(next, meta(2, FREQ))
        .err()
        .ok_or("evicted held owner")?;
    assert_eq!(error, Error::NO_SPACE);
    assert_eq!(next.as_ptr(), next_ptr);
    assert_eq!(store.generation(), generation);
    assert_eq!(store.source(root, Kind::Beacon), Some(source));
    assert_eq!(store.view(child, 2).ok_or("held")?.preferred.timestamp, 1);
    assert!(store.expire(100_000, None).is_none());
    assert!(store.view(root, 100_000).is_some());
    checked(store.release(hold))?;
    let replaced = checked(store.inform(next, meta(2, FREQ)))?;
    assert_eq!(replaced.id, root);
    assert!(replaced.retired.first.is_some());
    assert!(store.view(child, 2).is_none());
    let latest = store.source(root, Kind::Beacon).ok_or("latest")?;
    let new_child = add_profile(&mut store, latest, 0)?;
    // The orphan historical source is reclaimed under pressure, not leaked.
    let retired_source = new_child.retired.first.ok_or("old original")?;
    assert_eq!(retired_source.as_ptr(), first_ptr);
    assert_ne!(new_child.id, child);
    assert!(store.hold(child, 2).is_err());
    Ok(())
}

#[test]
fn cross_source_and_duplicate_locator_collisions_do_not_mutate_cache() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut store = cache(wiphy, 6)?;
    let root = checked(store.inform(
        source_frame(PEER, b"root", false, 1, &[(1, b"child"), (1, b"child")])?,
        meta(1, FREQ),
    ))?
    .id;
    let source = store.source(root, Kind::Beacon).ok_or("source")?;
    let child = add_profile(&mut store, source, 0)?.id;
    let original = provenance(&store.view(child, 1).ok_or("child")?.preferred)?;
    let generation = store.generation();
    let duplicate = offset(&store, source, 1)?;
    assert_eq!(
        store
            .inform_profile(
                source,
                duplicate,
                Support::Enabled,
                vec![0; 256],
                &mut [0; 512]
            )
            .err()
            .ok_or("duplicate accepted")?
            .0,
        Error::INVALID
    );
    assert_eq!(store.generation(), generation);

    let competing = [2, 0, 0, 0, 0, 0];
    let rival = checked(store.inform(
        source_frame(competing, b"rival", true, 2, &[(2, b"child")])?,
        meta(2, FREQ),
    ))?
    .id;
    let rival_source = store.source(rival, Kind::ProbeResponse).ok_or("rival")?;
    let rival_offset = offset(&store, rival_source, 0)?;
    let generation = store.generation();
    assert_eq!(
        store
            .inform_profile(
                rival_source,
                rival_offset,
                Support::Enabled,
                vec![0; 256],
                &mut [0; 512]
            )
            .err()
            .ok_or("collision accepted")?
            .0,
        Error::INVALID
    );
    assert_eq!(store.generation(), generation);
    assert_eq!(
        provenance(&store.view(child, 2).ok_or("child")?.preferred)?,
        original
    );
    assert!(store.view(child, 2).ok_or("child")?.beacon.is_some());
    Ok(())
}

#[test]
fn direct_refresh_and_hidden_beacon_are_independent_dependencies() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut store = cache(wiphy, 6)?;
    let root = checked(store.inform(
        source_frame(PEER, b"root", false, 1, &[(1, b"")])?,
        meta(1, FREQ),
    ))?
    .id;
    let beacon = store.source(root, Kind::Beacon).ok_or("beacon")?;
    let hidden = add_profile(&mut store, beacon, 0)?.id;
    let root_probe = checked(store.inform(
        source_frame(PEER, b"root", true, 2, &[(1, b"child")])?,
        meta(2, FREQ),
    ))?
    .id;
    assert_eq!(root, root_probe);
    let probe = store.source(root, Kind::ProbeResponse).ok_or("probe")?;
    let named = add_profile(&mut store, probe, 0)?.id;
    let view = store.view(named, 2).ok_or("named")?;
    assert_eq!(view.hidden_beacon, Some(hidden));
    assert_eq!(view.transmitted_bss, Some(root));
    assert_eq!(provenance(&view.preferred)?.source, probe);
    assert_eq!(
        provenance(&view.beacon.ok_or("hidden beacon")?)?.source,
        beacon
    );
    let (hold, ()) = checked(store.select(selection(b"child", OTHER), 2, |_| Some(())))?;
    let direct = frame(OTHER, Some(b"child"), true, 3)?;
    let direct_ptr = direct[36..].as_ptr();
    let update = checked(store.inform(direct, meta(3, FREQ)))?;
    assert_eq!(update.id, named);
    assert!(update.retired.first.is_some());
    let view = store.view(named, 3).ok_or("named")?;
    assert_eq!(view.hidden_beacon, Some(hidden));
    assert_eq!(view.transmitted_bss, Some(root));
    assert!(matches!(view.preferred.origin, bss::Origin::Transmitted(_)));
    assert_eq!(view.preferred.ies.as_ptr(), direct_ptr);
    assert_eq!(
        provenance(&view.beacon.ok_or("hidden beacon")?)?.source,
        beacon
    );
    assert!(store.expire(100_000, None).is_none());
    assert!(store.drain().is_none());
    checked(store.release(hold))?;
    for _ in 0..3 {
        assert!(store.drain().is_some());
    }
    assert!(store.drained());
    Ok(())
}

#[test]
fn direct_source_chain_cannot_become_cyclic() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut store = cache(wiphy, 5)?;
    let a = checked(store.inform(
        source_frame(PEER, b"a", false, 1, &[(1, b"b")])?,
        meta(1, FREQ),
    ))?
    .id;
    let b = checked(store.inform(
        source_frame(OTHER, b"b", true, 2, &[(7, b"a")])?,
        meta(2, FREQ),
    ))?
    .id;
    let a_source = store.source(a, Kind::Beacon).ok_or("a")?;
    let b_source = store.source(b, Kind::ProbeResponse).ok_or("b")?;
    let child = add_profile(&mut store, a_source, 0)?;
    assert_eq!(child.id, b);
    assert_eq!(store.source(b, Kind::ProbeResponse), Some(b_source));
    let b_offset = offset(&store, b_source, 0)?;
    let generation = store.generation();
    assert_eq!(
        store
            .inform_profile(
                b_source,
                b_offset,
                Support::Enabled,
                vec![0; 256],
                &mut [0; 512]
            )
            .err()
            .ok_or("cycle accepted")?
            .0,
        Error::INVALID
    );
    assert_eq!(store.generation(), generation);
    assert_eq!(store.source(a, Kind::Beacon), Some(a_source));
    assert_eq!(
        provenance(&store.view(b, 2).ok_or("b")?.beacon.ok_or("b beacon")?)?.source,
        a_source
    );
    store.close();
    while store.drain().is_some() {}
    assert!(store.drained());
    Ok(())
}

#[test]
fn disabled_support_short_scratch_and_invalid_locator_return_owner() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut store = cache(wiphy, 3)?;
    let root = checked(store.inform(
        source_frame(PEER, b"root", false, 1, &[(1, b"child")])?,
        meta(1, FREQ),
    ))?
    .id;
    let source = store.source(root, Kind::Beacon).ok_or("source")?;
    let offset = offset(&store, source, 0)?;
    let generation = store.generation();
    let owner = vec![0; 256];
    let pointer = owner.as_ptr();
    let (error, owner) = store
        .inform_profile(source, offset, Support::Disabled, owner, &mut [0; 512])
        .err()
        .ok_or("disabled")?;
    assert_eq!(error, Error::NO_ENTRY);
    let (error, owner) = store
        .inform_profile(source, offset, Support::HeOnly, owner, &mut [0; 512])
        .err()
        .ok_or("missing HE")?;
    assert_eq!(error, Error::NO_ENTRY);
    let (error, owner) = store
        .inform_profile(source, offset + 1, Support::Enabled, owner, &mut [0; 512])
        .err()
        .ok_or("bad locator")?;
    assert_eq!(error, Error::NO_ENTRY);
    let (error, owner) = store
        .inform_profile(source, offset, Support::Enabled, owner, &mut [])
        .err()
        .ok_or("short scratch")?;
    assert_eq!(error, Error::NO_SPACE);
    assert_eq!(owner.as_ptr(), pointer);
    assert_eq!(store.generation(), generation);
    assert_eq!(store.next(Some(root), 1), None);
    store.close();
    assert_eq!(
        store
            .inform_profile(source, offset, Support::Enabled, owner, &mut [0; 512])
            .err()
            .ok_or("closed")?
            .0,
        Error::NO_DEVICE
    );
    Ok(())
}

fn station_interface() -> TestResult<wireless_cfg80211::inventory::InterfaceView> {
    use core::num::{NonZeroU32, NonZeroU64};
    use wireless_cfg80211::inventory::{
        Authority, FrequencyRange, Generations, InterfaceRegistration, Profile, Radio, Selector,
        capability::{Common, Role},
    };
    const NS: NonZeroU64 = NonZeroU64::MIN;
    let radios = [Radio {
        id: NS,
        common: Common {
            roles: Role::Station.bit(),
            features: 0,
            extended: [0; 4],
            mlo_roles: 0,
            max_links: 1,
            netns: true,
        },
        frequencies: &[FrequencyRange {
            low: 2_400_000,
            high: 2_500_000,
        }],
        combinations: &[],
    }];
    let profile = Profile {
        radios: &radios,
        software_roles: 0,
        combinations: &[],
    };
    let mut authority = checked(Authority::new(
        Generations::default(),
        [None],
        [None],
        [None],
    ))?;
    let mut registry = authority.registry();
    let wiphy = checked(registry.reserve_wiphy(NS, profile))?;
    checked(registry.publish_wiphy(wiphy))?;
    let interface = checked(registry.reserve_interface(
        wiphy,
        InterfaceRegistration {
            role: Role::Station,
            address: [2, 1, 0, 0, 0, 1],
            radio: NS,
        },
    ))?;
    checked(registry.bind_ifindex(NS, interface, NonZeroU32::MIN))?;
    checked(registry.publish_interface(interface))?;
    checked(registry.resolve(
        NS,
        Selector {
            wdev: Some(interface.wire().get()),
            ..Selector::default()
        },
    ))
}

fn nla(data: &[u8], id: u16) -> TestResult<&[u8]> {
    let mut data = data;
    while let Some(header) = data.first_chunk::<4>() {
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let kind = u16::from_ne_bytes([header[2], header[3]]) & 0x3fff;
        let payload = data.get(4..length).ok_or("bad nla length")?;
        if kind == id {
            return Ok(payload);
        }
        data = data
            .get(length.next_multiple_of(4)..)
            .ok_or("bad padding")?;
    }
    Err(format!("attribute {id} absent"))
}

#[test]
fn scan_dump_uses_reconstructed_bssid_ies_and_original_timestamps() -> TestResult {
    use wireless_cfg80211::{
        dispatch::replies::{Encoding, ScanResult},
        nl80211::uapi as u,
    };
    let interface = station_interface()?;
    let mut store = cache(interface.id.wiphy(), 5)?;
    let root = checked(store.inform(
        source_frame(PEER, b"root", false, 42, &[(1, b"child")])?,
        meta(10, FREQ),
    ))?
    .id;
    let source = store.source(root, Kind::Beacon).ok_or("beacon")?;
    let child = add_profile(&mut store, source, 0)?.id;
    checked(store.inform(
        source_frame(PEER, b"root", true, 84, &[(1, b"child")])?,
        meta(11, FREQ),
    ))?;
    let probe = store.source(root, Kind::ProbeResponse).ok_or("probe")?;
    assert_eq!(add_profile(&mut store, probe, 0)?.id, child);
    let view = store.view(child, 12).ok_or("child")?;
    let expected = [0, 5, b'c', b'h', b'i', b'l', b'd', 1, 1, 0x82, 85, 1, 1];
    assert_eq!(view.preferred.ies, expected);
    assert_eq!(view.beacon.ok_or("beacon")?.ies, expected);
    let mut output = [0; 512];
    let report = ScanResult {
        interface,
        generation: store.generation(),
        bss: view,
        now_ms: 12,
        status: None,
        use_for: 1,
        cannot_use: 0,
    };
    let len = checked(report.encode(Encoding::new(&mut output, 0, false)))?;
    assert_eq!(output[0], u::NL80211_CMD_NEW_SCAN_RESULTS);
    let attrs = nla(&output[4..len], u::NL80211_ATTR_BSS)?;
    assert_eq!(nla(attrs, u::NL80211_BSS_BSSID)?, OTHER);
    assert_eq!(nla(attrs, u::NL80211_BSS_TSF)?, 84u64.to_ne_bytes());
    assert_eq!(nla(attrs, u::NL80211_BSS_BEACON_TSF)?, 42u64.to_ne_bytes());
    assert_eq!(nla(attrs, u::NL80211_BSS_INFORMATION_ELEMENTS)?, expected);
    assert_eq!(nla(attrs, u::NL80211_BSS_BEACON_IES)?, expected);
    assert_eq!(nla(attrs, u::NL80211_BSS_SEEN_MS_AGO)?, 1u32.to_ne_bytes());
    assert_eq!(nla(attrs, u::NL80211_BSS_CAPABILITY)?, 1u16.to_ne_bytes());
    assert_eq!(nla(attrs, u::NL80211_BSS_PRESP_DATA)?, []);
    let (hold, ()) = checked(store.select(selection(b"child", OTHER), 12, |v| {
        v.has_probe.then_some(())
    }))?;
    assert_eq!(hold.id(), child);
    checked(store.release(hold))?;
    Ok(())
}

#[test]
fn original_membership_survives_direct_refresh_and_blocks_reparenting() -> TestResult {
    let [wiphy, _] = wiphys()?;
    let mut store = cache(wiphy, 5)?;
    let root = checked(store.inform(
        source_frame(PEER, b"root", false, 1, &[(1, b"child")])?,
        meta(1, FREQ),
    ))?
    .id;
    let original = store.source(root, Kind::Beacon).ok_or("source")?;
    let child = add_profile(&mut store, original, 0)?.id;
    // The old exact source owner need not stay archived after direct
    // replacement, but membership remains bound to the same BSS.
    let update = checked(store.inform(frame(OTHER, Some(b"child"), false, 2)?, meta(2, FREQ)))?;
    assert_eq!(update.id, child);
    assert!(update.retired.first.is_some());
    let view = store.view(child, 2).ok_or("direct")?;
    assert_eq!(view.transmitted_bss, Some(root));
    assert!(matches!(view.preferred.origin, bss::Origin::Transmitted(_)));
    let replacement = checked(store.inform(
        source_frame(PEER, b"root", false, 3, &[(1, b"child")])?,
        meta(3, FREQ),
    ))?;
    assert!(replacement.retired.first.is_some());
    let competing = [2, 0, 0, 0, 0, 0];
    let rival = checked(store.inform(
        source_frame(competing, b"rival", true, 4, &[(2, b"child")])?,
        meta(4, FREQ),
    ))?
    .id;
    let source = store.source(rival, Kind::ProbeResponse).ok_or("rival")?;
    let offset = offset(&store, source, 0)?;
    let generation = store.generation();
    assert_eq!(
        store
            .inform_profile(
                source,
                offset,
                Support::Enabled,
                vec![0; 256],
                &mut [0; 512]
            )
            .err()
            .ok_or("reparented")?
            .0,
        Error::INVALID
    );
    assert_eq!(store.generation(), generation);
    let hold = checked(store.hold(child, 4))?;
    assert!(store.view(root, 100_000).is_some());
    assert!(store.expire(100_000, None).is_some()); // unrelated rival
    assert!(store.expire(100_000, None).is_none());
    checked(store.release(hold))?;
    assert!(store.expire(100_000, None).is_some()); // child
    assert!(store.expire(100_000, None).is_some()); // root
    assert!(store.drained());
    Ok(())
}
