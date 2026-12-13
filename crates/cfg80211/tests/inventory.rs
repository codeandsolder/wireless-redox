// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::inventory::{
    Activity, Authority, ChannelConfig, ChannelUse, Error, FrequencyRange, Generations, Interface,
    InterfaceId, InterfaceSpec, Link, LinkNumber, LinkSpec, Profile, ProfileSource, Radio,
    Registry, Selector, Wiphy, WiphyId,
    capability::{Combination, Common, Limit, Limits, ROLE_COUNT, Role, Usage},
};

const NS: NonZeroU64 = NonZeroU64::MIN;
const RADIO: NonZeroU64 = NonZeroU64::MIN;
const FREQUENCIES: [FrequencyRange; 2] = [
    FrequencyRange {
        low: 2_400_000,
        high: 2_500_000,
    },
    FrequencyRange {
        low: 5_000_000,
        high: 5_900_000,
    },
];
const ROLES: u16 =
    Role::Station.bit() | Role::Ap.bit() | Role::Monitor.bit() | Role::P2pDevice.bit();

fn nz(n: u64) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(n).ok_or(Error::Invalid)
}

const fn common() -> Common {
    Common {
        roles: ROLES,
        features: 0xff,
        extended: [u64::MAX; 4],
        mlo_roles: Role::Station.bit() | Role::Ap.bit(),
        max_links: 15,
        netns: true,
    }
}

fn combo(max: u16, channels: u32) -> Result<Combination, Error> {
    Ok(Combination {
        limits: Limits::new(&[Limit {
            roles: Role::Station.bit() | Role::Ap.bit(),
            max,
        }])
        .ok_or(Error::Invalid)?,
        max_interfaces: max,
        max_channels: channels,
        radar_widths: 0,
        radar_regions: 0,
        beacon_min_gcd: 0,
        beacon_infra_match: false,
    })
}

const fn radio(id: NonZeroU64, combinations: &[Combination]) -> Radio<'_> {
    Radio {
        id,
        common: common(),
        frequencies: &FREQUENCIES,
        combinations,
    }
}

const fn profile<'a>(radios: &'a [Radio<'a>], combinations: &'a [Combination]) -> Profile<'a> {
    Profile {
        radios,
        software_roles: Role::Monitor.bit(),
        combinations,
    }
}

type TestAuthority<'a> = Authority<
    Profile<'a>,
    Vec<Option<Wiphy<Profile<'a>>>>,
    Vec<Option<Interface>>,
    Vec<Option<Link>>,
>;

fn authority<'a>() -> Result<TestAuthority<'a>, Error> {
    Authority::new(
        Generations::default(),
        (0..4).map(|_| None).collect(),
        (0..16).map(|_| None).collect(),
        (0..40).map(|_| None).collect(),
    )
}

fn register<'p>(
    r: &mut Registry<'_, Profile<'p>>,
    ns: NonZeroU64,
    p: Profile<'p>,
) -> Result<WiphyId, Error> {
    let w = r.reserve_wiphy(ns, p).map_err(|(e, _)| e)?;
    r.publish_wiphy(w)?;
    Ok(w)
}

fn spec(n: u8, role: Role) -> InterfaceSpec {
    InterfaceSpec {
        role,
        ifindex: NonZeroU32::new(u32::from(n)),
        address: [2, 0, 0, 0, 0, n],
        radio: RADIO,
    }
}

fn iface(
    r: &mut Registry<'_, Profile<'_>>,
    ns: NonZeroU64,
    w: WiphyId,
    s: InterfaceSpec,
) -> Result<InterfaceId, Error> {
    let i = r.reserve_interface(w, s.registration())?;
    if let Some(index) = s.ifindex {
        r.bind_ifindex(ns, i, index)?;
    }
    r.publish_interface(i)?;
    Ok(i)
}

const fn selector(i: InterfaceId) -> Selector {
    Selector {
        wiphy: Some(i.wiphy().index()),
        wdev: Some(i.wire().get()),
        ifindex: None,
    }
}

fn channel(id: u64, low: u32) -> Result<ChannelUse, Error> {
    Ok(ChannelUse {
        context: nz(id)?,
        first: FrequencyRange {
            low,
            high: low + 20_000,
        },
        second: None,
        radar_width: 0,
        radar_region: 0,
    })
}

const fn link(n: LinkNumber, mac: u8, c: Option<ChannelUse>) -> LinkSpec {
    LinkSpec {
        number: n,
        radio: RADIO,
        address: [2, 1, 0, 0, 0, mac],
        channel: c,
        beacon_interval: None,
    }
}

#[test]
fn registration_and_physical_reservations_survive_teardown() -> Result<(), Error> {
    let radios = [radio(RADIO, &[])];
    let snapshot = profile(&radios, &[]);
    let mut owner = authority()?;
    let old;
    {
        let mut registry = owner.registry();
        let hidden = registry.reserve_wiphy(NS, snapshot).map_err(|(e, _)| e)?;
        assert_eq!(registry.visible_wiphys(NS).count(), 0);
        assert!(matches!(
            registry.reserve_wiphy(nz(2)?, snapshot),
            Err((Error::Busy, _))
        ));
        let returned = registry.cancel_wiphy(hidden)?;
        assert_eq!(returned.common(), snapshot.common());
        old = register(&mut registry, NS, returned)?;
        assert_ne!(hidden, old);
        let pending = registry.reserve_interface(old, spec(1, Role::Station).registration())?;
        assert_eq!(registry.publish_interface(pending), Err(Error::Invalid));
        assert_eq!(
            registry.bind_ifindex(nz(2)?, pending, NonZeroU32::MIN),
            Err(Error::NotFound)
        );
        registry.bind_ifindex(NS, pending, NonZeroU32::MIN)?;
        assert_eq!(
            registry.bind_ifindex(NS, pending, NonZeroU32::MIN),
            Err(Error::State)
        );
        assert_eq!(
            registry.resolve(NS, selector(pending)),
            Err(Error::NotFound)
        );
        let competing = registry.reserve_interface(old, spec(1, Role::Ap).registration())?;
        assert_eq!(
            registry.bind_ifindex(NS, competing, NonZeroU32::MIN),
            Err(Error::Busy)
        );
        registry.cancel_interface(competing)?;
        registry.cancel_interface(pending)?;
        assert_eq!(
            registry.bind_ifindex(NS, pending, NonZeroU32::MIN),
            Err(Error::Stale)
        );
        let live = iface(&mut registry, NS, old, spec(1, Role::Ap))?;
        assert_ne!(pending, live);
        assert_eq!(live.wire().get() >> 32, u64::from(old.index()));
        assert_eq!(registry.resolve(NS, selector(live))?.spec.role, Role::Ap);
        assert_eq!(
            registry.resolve(nz(2)?, selector(live)),
            Err(Error::NotFound)
        );
        assert_eq!(
            registry.resolve(
                NS,
                Selector {
                    ifindex: NonZeroU32::new(2),
                    ..selector(live)
                }
            ),
            Err(Error::NotFound)
        );
        registry.close_wiphy(old)?;
        assert_eq!(registry.visible_interfaces(NS).count(), 0);
        assert!(matches!(
            registry.retire_wiphy_drained(old),
            Err(Error::Busy)
        ));
        assert!(matches!(
            registry.reserve_wiphy(NS, snapshot),
            Err((Error::Busy, _))
        ));
        registry.close_interface(live)?;
        registry.retire_interface_drained(live)?;
        registry.retire_wiphy_drained(old)?;
    }
    let (generations, wiphy, first, first_link) = owner.into_empty().map_err(|_| Error::Busy)?;
    let mut owner = Authority::new(generations, wiphy, first, first_link)?;
    let mut registry = owner.registry();
    let replacement = register(&mut registry, NS, snapshot)?;
    assert!(replacement.index() > old.index());
    assert_eq!(registry.publish_wiphy(old), Err(Error::Stale));
    Ok(())
}

#[test]
fn activation_link_and_completion_incarnations() -> Result<(), Error> {
    let radios = [radio(RADIO, &[])];
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, profile(&radios, &[]))?;
    let first = iface(&mut registry, NS, wiphy, spec(1, Role::Station))?;
    let second_iface = iface(&mut registry, NS, wiphy, spec(2, Role::Station))?;
    let act = registry.start(first)?;
    assert_eq!(registry.start(second_iface), Err(Error::Busy));
    assert_eq!(registry.running(first), Err(Error::State));
    let pending = registry.reserve_link(act, link(LinkNumber::Legacy, 1, None))?;
    registry.stop(act)?;
    assert_eq!(registry.publish_start(act), Err(Error::State));
    assert_eq!(registry.publish_link(pending), Err(Error::State));
    assert_eq!(registry.stopped_drained(act), Err(Error::Busy));
    registry.cancel_link(pending)?;
    registry.stopped_drained(act)?;
    let next = registry.start(first)?;
    assert_ne!(act, next);
    assert_eq!(registry.stop(act), Err(Error::Stale));
    registry.publish_start(next)?;
    let first_link = registry.reserve_link(next, link(LinkNumber::Legacy, 1, None))?;
    registry.publish_link(first_link)?;
    assert_eq!(
        registry.resolve_link(first, LinkNumber::Legacy)?,
        first_link
    );
    registry.close_link(first_link)?;
    assert_eq!(registry.live_link(first_link), Err(Error::State));
    assert_eq!(
        registry.reserve_link(next, link(LinkNumber::Legacy, 1, None)),
        Err(Error::Busy)
    );
    registry.retire_link_drained(first_link)?;
    let replacement = registry.reserve_link(next, link(LinkNumber::Legacy, 1, None))?;
    assert_ne!(first_link, replacement);
    assert_eq!(registry.retire_link_drained(first_link), Err(Error::Stale));
    registry.close_interface(first)?;
    assert_eq!(registry.retire_interface_drained(first), Err(Error::Busy));
    assert_eq!(registry.start(second_iface), Err(Error::Busy));
    registry.cancel_link(replacement)?;
    registry.stopped_drained(next)?;
    registry.retire_interface_drained(first)?;
    registry.start(second_iface)?;
    Ok(())
}

#[test]
fn whole_wiphy_fence_retires_only_original_closed_interface_tree() -> Result<(), Error> {
    let radios = [radio(RADIO, &[])];
    let other_radios = [radio(nz(2)?, &[])];
    let snapshot = profile(&radios, &[]);
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, snapshot)?;
    let other = register(&mut registry, NS, profile(&other_radios, &[]))?;
    let id = iface(&mut registry, NS, wiphy, spec(1, Role::Station))?;
    let second = iface(&mut registry, NS, wiphy, spec(2, Role::Station))?;
    let mut unrelated_spec = spec(3, Role::Station);
    unrelated_spec.radio = nz(2)?;
    let unrelated = iface(&mut registry, NS, other, unrelated_spec)?;
    let act = registry.start(id)?;
    registry.publish_start(act)?;
    let original = registry.reserve_link(act, link(LinkNumber::Legacy, 1, None))?;
    registry.publish_link(original)?;
    let mut other_link = link(LinkNumber::Legacy, 3, None);
    other_link.radio = nz(2)?;
    let other_act = registry.start(unrelated)?;
    registry.publish_start(other_act)?;
    let unrelated_link = registry.reserve_link(other_act, other_link)?;
    registry.publish_link(unrelated_link)?;

    registry.close_interface(id)?;
    assert_eq!(registry.retire_interface_drained(id), Err(Error::Busy));
    assert_eq!(
        registry.retire_interface_after_wiphy_fence(id),
        Err(Error::State)
    );
    registry.close_wiphy(wiphy)?;
    assert_eq!(
        registry.retire_interface_after_wiphy_fence(second),
        Err(Error::State)
    );
    registry.retire_interface_after_wiphy_fence(id)?;
    assert_eq!(registry.retire_link_drained(original), Err(Error::Stale));
    assert_eq!(
        registry.retire_interface_after_wiphy_fence(id),
        Err(Error::Stale)
    );
    assert_eq!(registry.running(unrelated)?, other_act);
    assert_eq!(
        registry.resolve_link(unrelated, LinkNumber::Legacy)?,
        unrelated_link
    );
    registry.close_interface(second)?;
    registry.retire_interface_after_wiphy_fence(second)?;
    registry.retire_wiphy_drained(wiphy)?;
    let replacement = register(&mut registry, NS, snapshot)?;
    let new_id = iface(&mut registry, NS, replacement, spec(1, Role::Station))?;
    let new_act = registry.start(new_id)?;
    registry.publish_start(new_act)?;
    let new_link = registry.reserve_link(new_act, link(LinkNumber::Legacy, 1, None))?;
    registry.publish_link(new_link)?;
    assert_ne!(original, new_link);
    assert_eq!(
        registry.retire_interface_after_wiphy_fence(id),
        Err(Error::Stale)
    );
    assert_eq!(registry.resolve_link(new_id, LinkNumber::Legacy)?, new_link);
    Ok(())
}

#[test]
fn mld_link_domain_and_capability_intersection() -> Result<(), Error> {
    let mut second = radio(nz(2)?, &[]);
    second.common.features = 0x55;
    second.common.extended[2] = 0x102;
    second.common.max_links = 15;
    second.common.netns = false;
    let radios = [radio(RADIO, &[]), second];
    let snapshot = profile(&radios, &[]);
    let combination = snapshot.common().ok_or(Error::Invalid)?;
    assert_eq!(combination.features, 0x55);
    assert_eq!(combination.extended[2], 0x102);
    assert!(!combination.netns);
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, snapshot)?;
    assert_eq!(registry.begin_move(wiphy, nz(3)?), Err(Error::Unsupported));
    let first = iface(&mut registry, NS, wiphy, spec(1, Role::Station))?;
    let act = registry.start(first)?;
    registry.publish_start(act)?;
    for n in 0..15 {
        let first_link = registry.reserve_link(act, link(LinkNumber::Mld(n), n, None))?;
        registry.publish_link(first_link)?;
    }
    assert_eq!(registry.resolve(NS, selector(first))?.valid_links, 0x7fff);
    assert_eq!(registry.live_links(first)?.count(), 15);
    assert_eq!(
        registry.reserve_link(act, link(LinkNumber::Mld(15), 16, None)),
        Err(Error::Invalid)
    );
    assert_eq!(
        registry.reserve_link(act, link(LinkNumber::Legacy, 17, None)),
        Err(Error::Busy)
    );
    let old = registry.resolve_link(first, LinkNumber::Mld(0))?;
    registry.close_link(old)?;
    assert_eq!(registry.resolve(NS, selector(first))?.valid_links, 0x7ffe);
    assert_eq!(
        registry.reserve_link(act, link(LinkNumber::Mld(0), 0, None)),
        Err(Error::Busy)
    );
    registry.retire_link_drained(old)?;
    let replacement = registry.reserve_link(act, link(LinkNumber::Mld(0), 0, None))?;
    assert_ne!(replacement, old);
    assert_eq!(registry.publish_link(old), Err(Error::Stale));
    Ok(())
}

#[test]
fn namespace_move_reserves_both_namespaces_until_commit_or_rollback() -> Result<(), Error> {
    let radios = [radio(RADIO, &[])];
    let other_id = nz(2)?;
    let other_radios = [radio(other_id, &[])];
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, profile(&radios, &[]))?;
    let ns2 = nz(2)?;
    let other = register(&mut registry, ns2, profile(&other_radios, &[]))?;
    let first = iface(&mut registry, NS, wiphy, spec(1, Role::Station))?;
    let management = iface(
        &mut registry,
        NS,
        wiphy,
        InterfaceSpec {
            ifindex: None,
            ..spec(9, Role::P2pDevice)
        },
    )?;
    iface(
        &mut registry,
        ns2,
        other,
        InterfaceSpec {
            radio: other_id,
            ..spec(2, Role::Ap)
        },
    )?;
    let mv = registry.begin_move(wiphy, ns2)?;
    assert_eq!(registry.visible_wiphys(NS).count(), 0);
    assert_eq!(registry.commit_move(mv), Err(Error::Busy));
    assert_eq!(
        registry.stage_index(mv, first, NonZeroU32::new(2).ok_or(Error::Invalid)?),
        Err(Error::Busy)
    );
    assert_eq!(
        registry.stage_index(mv, management, NonZeroU32::MIN),
        Err(Error::Invalid)
    );
    let idx = NonZeroU32::new(3).ok_or(Error::Invalid)?;
    registry.stage_index(mv, first, idx)?;
    let competing = registry.reserve_interface(
        other,
        InterfaceSpec {
            radio: other_id,
            ..spec(3, Role::Ap)
        }
        .registration(),
    )?;
    assert_eq!(registry.bind_ifindex(ns2, competing, idx), Err(Error::Busy));
    registry.cancel_interface(competing)?;
    registry.rollback_move_restored(mv)?;
    assert_eq!(
        registry.resolve(NS, selector(first))?.spec.ifindex,
        Some(NonZeroU32::MIN)
    );
    let next = registry.begin_move(wiphy, ns2)?;
    assert_eq!(registry.commit_move(mv), Err(Error::Stale));
    registry.stage_index(next, first, idx)?;
    registry.commit_move(next)?;
    assert_eq!(registry.resolve(NS, selector(first)), Err(Error::NotFound));
    assert_eq!(
        registry.resolve(ns2, selector(first))?.spec.ifindex,
        Some(idx)
    );
    assert_eq!(
        registry.resolve(ns2, selector(management))?.spec.ifindex,
        None
    );
    let failed = registry.begin_move(wiphy, NS)?;
    registry.fence_failed_move(failed)?;
    assert_eq!(registry.resolve(ns2, selector(first)), Err(Error::NotFound));
    registry.close_interface(first)?;
    registry.retire_interface_drained(first)?;
    registry.close_interface(management)?;
    registry.retire_interface_drained(management)?;
    registry.retire_wiphy_drained(wiphy)?;
    Ok(())
}

#[test]
fn channel_change_is_atomic_and_rechecks_lifetimes() -> Result<(), Error> {
    let combos = [combo(2, 1)?];
    let radios = [radio(RADIO, &combos)];
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, profile(&radios, &combos))?;
    let first = iface(&mut registry, NS, wiphy, spec(1, Role::Station))?;
    let second_iface = iface(&mut registry, NS, wiphy, spec(2, Role::Ap))?;
    let third = iface(&mut registry, NS, wiphy, spec(3, Role::Station))?;
    let old = channel(1, 5_180_000)?;
    let new = channel(2, 5_220_000)?;
    let ai = registry.start(first)?;
    let aj = registry.start(second_iface)?;
    registry.publish_start(ai)?;
    registry.publish_start(aj)?;
    let first_link = registry.reserve_link(ai, link(LinkNumber::Legacy, 1, Some(old)))?;
    let second_link = registry.reserve_link(aj, link(LinkNumber::Legacy, 2, Some(old)))?;
    registry.publish_link(first_link)?;
    registry.publish_link(second_link)?;
    let cfg = ChannelConfig {
        channel: Some(new),
        beacon_interval: Some(100),
    };
    let transaction = registry.begin_change(wiphy)?;
    registry.stage_change(transaction, first_link, cfg)?;
    assert_eq!(registry.prepare_change(transaction), Err(Error::Busy));
    registry.stage_change(transaction, second_link, cfg)?;
    registry.prepare_change(transaction)?;
    assert_eq!(registry.prepared_change(transaction, second_link)?, cfg);
    assert_eq!(registry.live_link(first_link)?.channel, Some(old));
    assert_eq!(registry.start(third), Err(Error::Busy));
    registry.commit_change(transaction)?;
    assert_eq!(registry.live_link(first_link)?.channel, Some(new));
    assert_eq!(registry.live_link(second_link)?.channel, Some(new));
    assert_eq!(registry.commit_change(transaction), Err(Error::Stale));
    let transaction = registry.begin_change(wiphy)?;
    registry.stage_change(transaction, first_link, cfg)?;
    registry.prepare_change(transaction)?;
    registry.close_interface(first)?;
    assert_eq!(registry.commit_change(transaction), Err(Error::State));
    registry.rollback_change_restored(transaction)?;
    assert_eq!(
        registry.resolve(NS, selector(second_iface))?.activity,
        Activity::Running
    );
    Ok(())
}

#[test]
fn combination_budgets_are_shared_not_per_role() -> Result<(), Error> {
    let combination = combo(3, 2)?;
    assert!(combination.valid(ROLES, Role::Monitor.bit(), false));
    for sta in 0..=4 {
        for ap in 0..=4 {
            for monitor in 0..=4 {
                for channels in 0..=3 {
                    let mut counts = [0; ROLE_COUNT];
                    counts[Role::Station as usize] = sta;
                    counts[Role::Ap as usize] = ap;
                    counts[Role::Monitor as usize] = monitor;
                    let usage = Usage {
                        counts,
                        channels,
                        ..Usage::default()
                    };
                    assert_eq!(
                        combination.allows(&usage, Role::Monitor.bit()),
                        sta + ap + monitor <= 3 && channels <= 2
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn interface_change_keeps_old_registration_until_external_commit() -> Result<(), Error> {
    let radios = [radio(RADIO, &[])];
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, profile(&radios, &[]))?;
    let original = spec(1, Role::Station);
    let id = iface(&mut registry, NS, wiphy, original)?;
    let replacement = InterfaceSpec {
        role: Role::Ap,
        address: [2, 3, 4, 5, 6, 7],
        ..original
    };
    let activation = registry.start(id)?;
    assert_eq!(
        registry.begin_interface_change(id, replacement),
        Err(Error::Busy)
    );
    registry.stop(activation)?;
    registry.stopped_drained(activation)?;
    assert_eq!(
        registry.begin_interface_change(
            id,
            InterfaceSpec {
                ifindex: None,
                ..replacement
            }
        ),
        Err(Error::Invalid)
    );
    let ticket = registry.begin_interface_change(id, replacement)?;
    assert_eq!(registry.proposed_interface(ticket)?, replacement);
    assert_eq!(registry.resolve(NS, selector(id))?.spec, original);
    assert_eq!(registry.start(id), Err(Error::Busy));
    assert_eq!(registry.begin_move(wiphy, nz(2)?), Err(Error::Busy));
    registry.rollback_interface_restored(ticket)?;
    let next = registry.begin_interface_change(id, replacement)?;
    assert_ne!(ticket, next);
    assert_eq!(registry.commit_interface_change(ticket), Err(Error::Stale));
    registry.commit_interface_change(next)?;
    assert_eq!(registry.resolve(NS, selector(id))?.spec, replacement);
    let failure = registry.begin_interface_change(id, original)?;
    registry.fence_failed_interface_change(failure)?;
    assert_eq!(registry.resolve(NS, selector(id)), Err(Error::NotFound));
    registry.retire_interface_drained(id)?;
    Ok(())
}

#[test]
fn role_values_and_mlo_qualification_are_explicit() -> Result<(), Error> {
    let roles = [
        (1, Role::Adhoc),
        (2, Role::Station),
        (3, Role::Ap),
        (4, Role::ApVlan),
        (6, Role::Monitor),
        (7, Role::Mesh),
        (8, Role::P2pClient),
        (9, Role::P2pGo),
        (10, Role::P2pDevice),
        (11, Role::Ocb),
        (12, Role::Nan),
        (13, Role::NanData),
        (14, Role::Pd),
    ];
    for (number, role) in roles {
        assert_eq!(Role::from_uapi(number), Some(role));
        assert_eq!(role as u32, number);
        assert_eq!(role.bit(), 1 << number);
    }
    for number in [0, 5, 15, 16, 255, 256, u32::MAX] {
        assert_eq!(Role::from_uapi(number), None);
    }
    let mut member = radio(RADIO, &[]);
    member.common.mlo_roles = Role::Ap.bit();
    let radios = [member];
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, profile(&radios, &[]))?;
    let station = iface(&mut registry, NS, wiphy, spec(1, Role::Station))?;
    let activation = registry.start(station)?;
    registry.publish_start(activation)?;
    assert_eq!(
        registry.reserve_link(activation, link(LinkNumber::Mld(0), 1, None)),
        Err(Error::Unsupported)
    );
    let legacy = registry.reserve_link(activation, link(LinkNumber::Legacy, 1, None))?;
    registry.publish_link(legacy)?;
    Ok(())
}

#[test]
fn actual_ifindex_binding_is_hidden_exact_and_retained_until_drain() -> Result<(), Error> {
    let radios = [radio(RADIO, &[])];
    let other_radio = nz(2)?;
    let other_radios = [radio(other_radio, &[])];
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, profile(&radios, &[]))?;
    let ns2 = nz(2)?;
    let foreign = register(&mut registry, ns2, profile(&other_radios, &[]))?;
    let registration = spec(5, Role::Station).registration();
    let first = registry.reserve_interface(wiphy, registration)?;
    let index = NonZeroU32::new(5).ok_or(Error::Invalid)?;
    let before = registry.discovery_revision();
    assert_eq!(registry.reserved_interface(NS, first)?, registration);
    assert_eq!(
        registry.reserved_interface(ns2, first),
        Err(Error::NotFound)
    );
    assert_eq!(registry.start(first), Err(Error::State));
    assert_eq!(registry.publish_interface(first), Err(Error::Invalid));
    assert_eq!(
        registry.bind_ifindex(NS, first, NonZeroU32::MAX),
        Err(Error::Invalid)
    );
    registry.bind_ifindex(NS, first, index)?;
    assert_eq!(registry.discovery_revision(), before);
    assert_eq!(registry.resolve(NS, selector(first)), Err(Error::NotFound));
    registry.publish_interface(first)?;
    assert_eq!(registry.reserved_interface(NS, first), Err(Error::State));
    assert_eq!(
        registry.resolve(NS, selector(first))?.spec.ifindex,
        Some(index)
    );
    let active = registry.start(first)?;
    registry.publish_start(active)?;
    registry.close_interface(first)?;
    let replacement = registry.reserve_interface(wiphy, registration)?;
    assert_eq!(
        registry.bind_ifindex(NS, replacement, index),
        Err(Error::Busy)
    );
    // Linux index is namespace-local, even with an old closing owner.
    let other = registry.reserve_interface(
        foreign,
        wireless_cfg80211::inventory::InterfaceRegistration {
            radio: other_radio,
            ..registration
        },
    )?;
    registry.bind_ifindex(ns2, other, index)?;
    registry.publish_interface(other)?;
    assert_eq!(registry.retire_interface_drained(first), Err(Error::Busy));
    registry.stopped_drained(active)?;
    registry.retire_interface_drained(first)?;
    registry.bind_ifindex(NS, replacement, index)?;
    registry.publish_interface(replacement)?;
    assert_ne!(first, replacement);
    assert_eq!(registry.bind_ifindex(NS, first, index), Err(Error::Stale));
    let management = registry.reserve_interface(wiphy, spec(6, Role::P2pDevice).registration())?;
    assert_eq!(
        registry.bind_ifindex(NS, management, index),
        Err(Error::Invalid)
    );
    registry.publish_interface(management)?;
    assert_eq!(
        registry.resolve(NS, selector(management))?.spec.ifindex,
        None
    );
    Ok(())
}

#[test]
fn wiphy_rename_reserves_both_names_and_fences_retirement() -> Result<(), Error> {
    let c = combo(2, 1)?;
    let combos = [c];
    let radios_a = [radio(RADIO, &combos)];
    let radios_b = [radio(nz(2)?, &combos)];
    let mut authority = authority()?;
    let mut r = authority.registry();
    let a = register(&mut r, NS, profile(&radios_a, &combos))?;
    let b = register(&mut r, nz(2)?, profile(&radios_b, &combos))?;
    assert_eq!(r.wiphy_name(a)?.bytes(), b"phy0");
    assert_eq!(r.wiphy_name(b)?.bytes(), b"phy1");
    assert_eq!(r.begin_rename(a, b"phy0"), Ok(None));
    let before = r.discovery_revision();
    for invalid in [
        b"phy1".as_slice(),
        b"phy99",
        b"",
        b".",
        b"..",
        b"a/b",
        b"a\0b",
        b"a\nb",
        &[b'x'; 65],
    ] {
        assert_eq!(r.begin_rename(a, invalid), Err(Error::Invalid));
    }
    assert_eq!(r.discovery_revision(), before);
    let first = r.begin_rename(a, b"radio-main")?.ok_or(Error::State)?;
    assert_eq!(first.original().c_bytes(), b"phy0\0");
    assert_eq!(first.target().c_bytes(), b"radio-main\0");
    assert_eq!(r.wiphy_name(a), Err(Error::Busy));
    assert_eq!(r.begin_rename(a, b"other"), Err(Error::Busy));
    assert_eq!(r.begin_rename(b, b"radio-main"), Err(Error::Invalid));
    assert_eq!(r.begin_rename(b, b"phy0"), Err(Error::Invalid));
    assert_eq!(r.close_wiphy(a), Err(Error::Busy));
    assert_eq!(r.begin_move(a, nz(3)?), Err(Error::Busy));
    r.finish_rename(first, false)?;
    assert_eq!(r.wiphy_name(a)?.bytes(), b"phy0");
    let second = r.begin_rename(a, b"radio-main")?.ok_or(Error::State)?;
    assert_ne!(first, second);
    assert_eq!(r.finish_rename(first, true), Err(Error::Stale));
    r.finish_rename(second, true)?;
    assert_eq!(r.begin_rename(a, b"other"), Err(Error::Busy));
    assert_eq!(r.close_wiphy(a), Err(Error::Busy));
    assert_eq!(r.finish_rename(second, true), Err(Error::Stale));
    r.complete_rename_notification(second)?;
    assert_eq!(r.wiphy_name(a)?.bytes(), b"radio-main");
    assert_eq!(r.begin_rename(b, b"radio-main"), Err(Error::Invalid));
    let third = r.begin_rename(a, b"phy00")?.ok_or(Error::State)?;
    r.finish_rename(third, true)?;
    assert_eq!(r.begin_rename(b, b"radio-main"), Err(Error::Invalid));
    r.complete_rename_notification(third)?;
    let fourth = r.begin_rename(b, b"radio-main")?.ok_or(Error::State)?;
    r.finish_rename(fourth, true)?;
    r.complete_rename_notification(fourth)?;
    assert_eq!(r.wiphy_name(b)?.bytes(), b"radio-main");
    r.close_wiphy(a)?;
    assert_eq!(r.begin_rename(a, b"retired"), Err(Error::State));
    let _ = r.retire_wiphy_drained(a)?;
    assert_eq!(r.wiphy_name(a), Err(Error::Stale));
    Ok(())
}

#[test]
fn reserved_wiphy_name_is_global_and_survives_cancel() -> Result<(), Error> {
    let c = combo(2, 1)?;
    let combos = [c];
    let radios_a = [radio(RADIO, &combos)];
    let radios_b = [radio(nz(2)?, &combos)];
    let mut authority = authority()?;
    let mut r = authority.registry();
    let a = r
        .reserve_wiphy(NS, profile(&radios_a, &combos))
        .map_err(|(e, _)| e)?;
    let b = r
        .reserve_wiphy(nz(2)?, profile(&radios_b, &combos))
        .map_err(|(e, _)| e)?;
    let name = [b'x'; 64];
    r.name_reserved_wiphy(a, &name)?;
    assert_eq!(r.wiphy_name(a)?.bytes(), name);
    assert_eq!(r.name_reserved_wiphy(b, &name), Err(Error::Invalid));
    let _ = r.cancel_wiphy(a)?;
    r.name_reserved_wiphy(b, &name)?;
    r.publish_wiphy(b)?;
    assert_eq!(r.name_reserved_wiphy(b, b"new"), Err(Error::State));
    Ok(())
}

#[test]
fn drained_channel_release_preserves_link_and_rejects_replacement_context() -> Result<(), Error> {
    let combos = [combo(2, 1)?];
    let radios = [radio(RADIO, &combos)];
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, profile(&radios, &combos))?;
    let id = iface(&mut registry, NS, wiphy, spec(1, Role::Station))?;
    let activation = registry.start(id)?;
    registry.publish_start(activation)?;
    let link = registry.reserve_link(activation, link(LinkNumber::Legacy, 1, None))?;
    registry.publish_link(link)?;
    let old = ChannelConfig {
        channel: Some(channel(1, 5_180_000)?),
        beacon_interval: Some(100),
    };
    let next = ChannelConfig {
        channel: Some(channel(2, 5_220_000)?),
        beacon_interval: Some(200),
    };
    let stage = registry.begin_change(wiphy)?;
    registry.stage_change(stage, link, old)?;
    registry.prepare_change(stage)?;
    assert_eq!(registry.live_link(link)?.channel, None);
    registry.commit_change(stage)?;
    let stage = registry.begin_change(wiphy)?;
    registry.stage_change(stage, link, next)?;
    registry.prepare_change(stage)?;
    assert_eq!(
        registry.release_channel_drained(link, old, || Ok::<(), Error>(())),
        Err(Error::Busy)
    );
    registry.commit_change(stage)?;
    assert_eq!(
        registry.release_channel_drained(link, old, || Ok::<(), Error>(())),
        Err(Error::Stale)
    );
    assert_eq!(registry.live_link(link)?.channel, next.channel);
    assert_eq!(
        registry.release_channel_drained(link, next, || Err::<(), _>(Error::Busy)),
        Err(Error::Busy)
    );
    assert_eq!(registry.live_link(link)?.channel, next.channel);
    registry.release_channel_drained(link, next, || Ok::<(), Error>(()))?;
    assert_eq!(registry.live_link(link)?.channel, None);
    assert_eq!(registry.live_link(link)?.beacon_interval, None);
    assert_eq!(registry.resolve_link(id, LinkNumber::Legacy)?, link);
    let stage = registry.begin_change(wiphy)?;
    registry.stage_change(stage, link, old)?;
    registry.prepare_change(stage)?;
    registry.commit_change(stage)?;
    registry.close_interface(id)?;
    registry.close_wiphy(wiphy)?;
    registry.release_channel_drained(link, old, || Ok::<(), Error>(()))?;
    registry.close_link(link)?;
    registry.retire_link_drained(link)?;
    registry.stopped_drained(activation)?;
    registry.retire_interface_drained(id)?;
    registry.retire_wiphy_drained(wiphy)?;
    Ok(())
}

#[test]
fn staged_channel_can_join_after_wiphy_closes() -> Result<(), Error> {
    let combos = [combo(2, 1)?];
    let radios = [radio(RADIO, &combos)];
    let mut owner = authority()?;
    let mut registry = owner.registry();
    let wiphy = register(&mut registry, NS, profile(&radios, &combos))?;
    let id = iface(&mut registry, NS, wiphy, spec(1, Role::Station))?;
    let activation = registry.start(id)?;
    registry.publish_start(activation)?;
    let link = registry.reserve_link(activation, link(LinkNumber::Legacy, 1, None))?;
    registry.publish_link(link)?;
    let cfg = ChannelConfig {
        channel: Some(channel(1, 5_180_000)?),
        beacon_interval: Some(100),
    };
    let stage = registry.begin_change(wiphy)?;
    registry.stage_change(stage, link, cfg)?;
    registry.prepare_change(stage)?;
    registry.close_wiphy(wiphy)?;
    assert_eq!(registry.commit_change(stage), Err(Error::State));
    registry.rollback_change_restored(stage)?;
    assert_eq!(registry.rollback_change_restored(stage), Err(Error::Stale));
    registry.close_interface(id)?;
    registry.close_link(link)?;
    registry.retire_link_drained(link)?;
    registry.stopped_drained(activation)?;
    registry.retire_interface_drained(id)?;
    registry.retire_wiphy_drained(wiphy)?;
    Ok(())
}

#[test]
fn discovery_only_radio_has_no_creatable_interface_roles() -> Result<(), Error> {
    let radios = [Radio {
        id: RADIO,
        common: Common {
            roles: 0,
            features: 0,
            extended: [0; 4],
            mlo_roles: 0,
            max_links: 1,
            netns: false,
        },
        frequencies: &FREQUENCIES,
        combinations: &[],
    }];
    let profile = Profile {
        radios: &radios,
        combinations: &[],
        software_roles: 0,
    };
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let wiphy = register(&mut registry, NS, profile)?;
    assert_eq!(registry.resolve_wiphy(NS, wiphy.index()), Ok(wiphy));
    assert_eq!(
        registry.profile(NS, wiphy)?.common().map(|c| c.roles),
        Some(0)
    );
    for role in [Role::Station, Role::Ap, Role::Monitor, Role::P2pDevice] {
        assert_eq!(
            registry.reserve_interface(wiphy, spec(1, role).registration()),
            Err(Error::Unsupported)
        );
    }
    registry.close_wiphy(wiphy)?;
    registry.retire_wiphy_drained(wiphy)?;
    Ok(())
}
