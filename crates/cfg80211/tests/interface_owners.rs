// SPDX-License-Identifier: GPL-2.0-only
//! Exercise exact work/registration lifetime across unlocked platform calls.

use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::{
    dispatch::{Error, Socket},
    inventory::{
        Authority, FrequencyRange, Generations, Interface, InterfaceId, InterfaceRegistration,
        Link, LinkNumber, LinkSpec, Profile, Radio, Registry, Selector, Wiphy, WiphyId,
        capability::{Common, Role},
    },
    runtime::interface::{Admin, Owners, Record, Resource},
};

type Test<T = ()> = Result<T, Error>;
const NS: NonZeroU64 = NonZeroU64::MIN;
const RADIO: NonZeroU64 = NonZeroU64::MIN;
const RADIOS: [Radio<'static>; 1] = [Radio {
    id: RADIO,
    common: Common {
        roles: Role::Station.bit(),
        features: 0,
        extended: [0; 4],
        mlo_roles: 0,
        max_links: 1,
        netns: false,
    },
    frequencies: &[FrequencyRange {
        low: 2_400_000,
        high: 2_500_000,
    }],
    combinations: &[],
}];
const PROFILE: Profile<'static> = Profile {
    radios: &RADIOS,
    combinations: &[],
    software_roles: 0,
};
type Inventory = Authority<
    Profile<'static>,
    [Option<Wiphy<Profile<'static>>>; 2],
    [Option<Interface>; 4],
    [Option<Link>; 4],
>;
type Table = Owners<u32, Box<u64>, Box<u64>, [Option<Record<u32, Box<u64>, Box<u64>>>; 1]>;

fn init() -> Test<(Inventory, WiphyId, Table)> {
    let mut inventory = Authority::new(
        Generations::default(),
        [const { None }; 2],
        [const { None }; 4],
        [const { None }; 4],
    )?;
    let wiphy = {
        let mut r = inventory.registry();
        let id = r
            .reserve_wiphy(NS, PROFILE)
            .map_err(|(error, _)| Error::from(error))?;
        r.publish_wiphy(id)?;
        id
    };
    Ok((inventory, wiphy, Owners::new([None])?))
}

fn reserve(registry: &mut Registry<'_, Profile<'static>>, id: WiphyId) -> Test<InterfaceId> {
    Ok(registry.reserve_interface(
        id,
        InterfaceRegistration {
            role: Role::Station,
            radio: RADIO,
            address: [2, 0, 0, 0, 0, 1],
        },
    )?)
}

fn resolve(registry: &Registry<'_, Profile<'static>>, id: InterfaceId) -> bool {
    registry
        .resolve(
            NS,
            Selector {
                wdev: Some(id.wire().get()),
                ..Selector::default()
            },
        )
        .is_ok()
}

const fn socket(incarnation: NonZeroU64) -> Socket {
    Socket {
        namespace: NS,
        incarnation,
        port: NonZeroU32::MIN,
    }
}

#[test]
fn socket_close_while_create_is_unlocked_retains_original_private_owner() -> Test {
    let (mut inventory, wiphy, mut table) = init()?;
    let mut registry = inventory.registry();
    let id = reserve(&mut registry, wiphy)?;
    let owner = Box::new(42);
    let allocation = core::ptr::from_ref(owner.as_ref());
    let sender = socket(NonZeroU64::MIN);
    let mut work = Some(
        table
            .reserve(id, Some(sender), 7, owner)
            .map_err(|(e, _, _)| e)?,
    );
    assert!(!resolve(&registry, id));
    table.close_socket(socket(NonZeroU64::MIN.saturating_add(1)));
    assert!(!table.get(id)?.closing());
    table.close_socket(sender);
    assert!(table.get(id)?.closing());
    assert_eq!(table.check_capacity(), Err(Error::NO_SPACE));
    assert_eq!(table.next_cleanup(), None);
    assert!(table.take_cleanup(id).is_err());
    let mut published = false;
    assert_eq!(
        table.join_create(&mut work, Ok(()), |_, _| {
            published = true;
            Err(Error::PROTOCOL)
        }),
        Err(Error::NO_DEVICE)
    );
    assert!(!published);
    assert!(work.is_none());
    assert!(!resolve(&registry, id));
    assert_eq!(table.next_cleanup(), Some(id));
    let mut cleanup = Some(table.take_cleanup(id)?);
    assert!(table.take_cleanup(id).is_err());
    let resource = cleanup.as_ref().ok_or(Error::STALE)?.resource();
    let Resource::Private(owner) = resource else {
        return Err(Error::PROTOCOL);
    };
    assert_eq!(core::ptr::from_ref(owner.as_ref()), allocation);
    // An ambiguous physical prefix is still retained; no cancellation or
    // slot reuse is permitted until its real fence has been established.
    assert_eq!(
        table.finish_cleanup(&mut cleanup, |_, _| Err(Error::BUSY)),
        Err(Error::BUSY)
    );
    assert!(cleanup.is_none());
    assert_eq!(table.check_capacity(), Err(Error::NO_SPACE));
    let mut cleanup = Some(table.take_cleanup(id)?);
    assert_eq!(
        table.finish_cleanup(&mut cleanup, |_, owner| {
            let Resource::Private(owner) = owner else {
                return Err(Error::PROTOCOL);
            };
            assert_eq!(core::ptr::from_ref(owner.as_ref()), allocation);
            registry.cancel_interface(id)?;
            Ok(())
        })?,
        7
    );
    assert!(cleanup.is_some());
    assert!(table.drained());
    table.check_capacity()?;
    let replacement = reserve(&mut registry, wiphy)?;
    assert_ne!(replacement, id);
    assert!(table.get(id).is_err());
    registry.cancel_interface(replacement)?;
    Ok(())
}

#[test]
fn live_removal_preserves_metadata_and_original_netdev_until_actual_join() -> Test {
    let (mut inventory, wiphy, mut table) = init()?;
    let mut registry = inventory.registry();
    let id = reserve(&mut registry, wiphy)?;
    let mut create = Some(
        table
            .reserve(id, None, 0, Box::new(1))
            .map_err(|(e, _, _)| e)?,
    );
    table.join_create(&mut create, Ok(()), |metadata, _| {
        registry.bind_ifindex(NS, id, NonZeroU32::MIN)?;
        registry.publish_interface(id)?;
        *metadata = 1;
        Ok(Box::new(99))
    })?;
    assert!(create.is_some());
    assert!(resolve(&registry, id));
    assert_eq!(table.get(id)?.live().map(|owner| **owner), Some(99));
    let active = registry.start(id)?;
    registry.publish_start(active)?;
    table.close_all();
    assert_eq!(table.check_capacity(), Err(Error::NO_DEVICE));
    registry.close_interface(id)?;
    assert!(!resolve(&registry, id));
    assert!(table.get(id)?.live().is_none());
    let mut cleanup = Some(table.take_cleanup(id)?);
    assert!(table.get(id)?.published());
    assert!(table.get(id)?.in_flight());
    table.get_mut(id)?.metadata = 2;
    assert!(registry.terminal_interface(NS, id).is_ok());
    // Host-only cleanup cannot release a still-stopping activation.
    assert_eq!(
        table.finish_cleanup(&mut cleanup, |_, _| {
            registry.retire_interface_drained(id)?;
            Ok(())
        }),
        Err(Error::BUSY)
    );
    assert!(cleanup.is_none());
    assert_eq!(
        table.get(id)?.retained_live().map(|owner| **owner),
        Some(99)
    );
    assert!(!table.drained());
    registry.stopped_drained(active)?;
    let mut cleanup = Some(table.take_cleanup(id)?);
    assert_eq!(
        table.finish_cleanup(&mut cleanup, |metadata, resource| {
            assert_eq!(*metadata, 2);
            let Resource::Live(owner) = resource else {
                return Err(Error::PROTOCOL);
            };
            assert_eq!(**owner, 99);
            registry.retire_interface_drained(id)?;
            Ok(())
        })?,
        2
    );
    assert!(table.drained());
    assert!(registry.terminal_interface(NS, id).is_err());
    assert!(cleanup.is_some());
    Ok(())
}

#[test]
fn failed_creation_and_foreign_receipts_do_not_discard_ownership() -> Test {
    let (mut inventory, wiphy, mut table) = init()?;
    let mut registry = inventory.registry();
    let id = reserve(&mut registry, wiphy)?;
    let foreign = reserve(&mut registry, wiphy)?;
    let mut other = Table::new([None])?;
    let mut work = Some(
        table
            .reserve(id, None, 0, Box::new(123))
            .map_err(|(e, _, _)| e)?,
    );
    let mut different = Some(
        other
            .reserve(foreign, None, 0, Box::new(456))
            .map_err(|(e, _, _)| e)?,
    );
    assert_eq!(
        table.join_create(&mut different, Ok(()), |_, _| Err(Error::PROTOCOL)),
        Err(Error::STALE)
    );
    assert!(different.is_some());
    assert_eq!(
        table.join_create(&mut work, Err(Error::NO_MEMORY), |_, _| Err(
            Error::PROTOCOL
        )),
        Err(Error::NO_MEMORY)
    );
    assert!(work.is_none());
    let mut cleanup = Some(table.take_cleanup(id)?);
    assert_eq!(other.return_cleanup(&mut cleanup), Err(Error::STALE));
    assert!(cleanup.is_some());
    table.finish_cleanup(&mut cleanup, |_, owner| {
        let Resource::Private(owner) = owner else {
            return Err(Error::PROTOCOL);
        };
        assert_eq!(**owner, 123);
        registry.cancel_interface(id)?;
        Ok(())
    })?;
    other.close_all();
    assert_eq!(
        other.join_create(&mut different, Ok(()), |_, _| Err(Error::PROTOCOL)),
        Err(Error::NO_DEVICE)
    );
    let mut cleanup = Some(other.take_cleanup(foreign)?);
    other.finish_cleanup(&mut cleanup, |_, _| {
        registry.cancel_interface(foreign)?;
        Ok(())
    })?;
    assert!(other.drained());
    assert!(table.drained());
    Ok(())
}

#[test]
fn independent_addresses_remain_owned_through_creation_change_and_retirement() -> Test {
    let (mut inventory, wiphy, _) = init()?;
    let mut registry = inventory.registry();
    let permanent = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff];
    let local = [0x02, 0xff, 0xff, 0xff, 0xff, 0xff];
    let wrapped = [0x02, 0, 0, 0, 0, 0];
    let reserve = |registry: &mut Registry<'_, Profile<'static>>, requested| -> Test<InterfaceId> {
        let address = registry.unique_interface_address(wiphy, permanent, requested)?;
        Ok(registry.reserve_interface(
            wiphy,
            InterfaceRegistration {
                role: Role::Station,
                radio: RADIO,
                address,
            },
        )?)
    };
    let original = reserve(&mut registry, None)?;
    assert_eq!(
        registry.reserved_interface(NS, original)?.address,
        permanent
    );
    assert_eq!(reserve(&mut registry, Some(permanent)), Err(Error::BUSY));
    let second = reserve(&mut registry, None)?;
    assert_eq!(registry.reserved_interface(NS, second)?.address, local);
    let third = reserve(&mut registry, None)?;
    assert_eq!(registry.reserved_interface(NS, third)?.address, wrapped);
    assert_eq!(
        reserve(&mut registry, Some([1, 0, 0, 0, 0, 0])),
        Err(Error::INVALID)
    );
    registry.cancel_interface(third)?;
    registry.bind_ifindex(NS, original, NonZeroU32::MIN)?;
    registry.publish_interface(original)?;
    let spec = registry
        .resolve(
            NS,
            Selector {
                wdev: Some(original.wire().get()),
                ..Selector::default()
            },
        )?
        .spec;
    let change = registry.begin_interface_change(
        original,
        wireless_cfg80211::inventory::InterfaceSpec {
            address: wrapped,
            ..spec
        },
    )?;
    assert_eq!(reserve(&mut registry, Some(wrapped)), Err(Error::BUSY));
    registry.fence_failed_interface_change(change)?;
    assert_eq!(reserve(&mut registry, Some(permanent)), Err(Error::BUSY));
    assert_eq!(reserve(&mut registry, Some(wrapped)), Err(Error::BUSY));
    registry.retire_interface_drained(original)?;
    let replacement = reserve(&mut registry, None)?;
    assert_eq!(
        registry.reserved_interface(NS, replacement)?.address,
        permanent
    );
    let reuse = reserve(&mut registry, Some(wrapped))?;
    assert_eq!(registry.reserved_interface(NS, reuse)?.address, wrapped);
    registry.cancel_interface(replacement)?;
    registry.cancel_interface(second)?;
    registry.cancel_interface(reuse)?;
    Ok(())
}

#[test]
fn station_activation_publishes_one_unassigned_link_until_drained() -> Test {
    let (mut inventory, wiphy, _) = init()?;
    let mut registry = inventory.registry();
    let id = reserve(&mut registry, wiphy)?;
    registry.bind_ifindex(NS, id, NonZeroU32::MIN)?;
    registry.publish_interface(id)?;
    let mut admin = Admin::new(id);
    admin.start_legacy(&mut registry, NS)?;
    assert!(registry.resolve_link(id, LinkNumber::Legacy).is_err());
    admin.publish(&mut registry)?;
    let first = registry.resolve_link(id, LinkNumber::Legacy)?;
    let link = registry.live_link(first)?;
    assert_eq!(link.address, [2, 0, 0, 0, 0, 1]);
    assert_eq!(link.radio, RADIO);
    assert_eq!((link.channel, link.beacon_interval), (None, None));

    admin.stop(&mut registry)?;
    admin.stop(&mut registry)?;
    assert!(registry.resolve_link(id, LinkNumber::Legacy).is_err());
    assert!(admin.legacy_closing());
    assert!(!admin.finish(&mut registry, true)?);
    admin.joined();
    assert!(!admin.finish(&mut registry, false)?);
    assert_eq!(admin.start_legacy(&mut registry, NS), Err(Error::BUSY));
    assert!(admin.finish(&mut registry, true)?);

    admin.start_legacy(&mut registry, NS)?;
    admin.publish(&mut registry)?;
    let next = registry.resolve_link(id, LinkNumber::Legacy)?;
    assert_ne!(first.lifetime(), next.lifetime());
    assert!(registry.live_link(first).is_err());
    admin.close(&mut registry)?;
    admin.close(&mut registry)?;
    assert!(registry.resolve_link(id, LinkNumber::Legacy).is_err());
    assert!(!admin.finish(&mut registry, true)?);
    admin.joined();
    assert!(admin.finish(&mut registry, true)?);
    registry.retire_interface_drained(id)?;
    Ok(())
}

#[test]
fn unexposed_single_link_start_can_roll_back_before_host_publication() -> Test {
    let (mut inventory, wiphy, _) = init()?;
    let mut registry = inventory.registry();
    let id = reserve(&mut registry, wiphy)?;
    registry.bind_ifindex(NS, id, NonZeroU32::MIN)?;
    registry.publish_interface(id)?;
    let mut admin = Admin::new(id);
    admin.start_legacy(&mut registry, NS)?;
    admin.stop(&mut registry)?;
    assert!(admin.finish(&mut registry, true)?);
    admin.start_legacy(&mut registry, NS)?;
    admin.publish(&mut registry)?;
    assert!(registry.resolve_link(id, LinkNumber::Legacy).is_ok());
    admin.close(&mut registry)?;
    admin.joined();
    assert!(admin.finish(&mut registry, true)?);
    registry.retire_interface_drained(id)?;
    Ok(())
}

#[test]
fn administrative_host_join_does_not_release_original_link_or_physical_capacity() -> Test {
    let (mut inventory, wiphy, _) = init()?;
    let mut registry = inventory.registry();
    let id = reserve(&mut registry, wiphy)?;
    registry.bind_ifindex(NS, id, NonZeroU32::MIN)?;
    registry.publish_interface(id)?;
    let mut admin = Admin::new(id);

    let active = admin.start(&mut registry)?;
    let link = registry.reserve_link(
        active,
        LinkSpec {
            number: LinkNumber::Legacy,
            radio: RADIO,
            address: [2, 0, 0, 0, 0, 1],
            channel: None,
            beacon_interval: None,
        },
    )?;
    registry.publish_link(link)?;
    admin.publish(&mut registry)?;
    assert_eq!(registry.running(id)?, active);
    assert!(!admin.host_joined());
    assert_eq!(admin.start(&mut registry), Err(Error::BUSY));

    admin.stop(&mut registry)?;
    admin.stop(&mut registry)?;
    registry.close_link(link)?;
    assert!(!admin.finish(&mut registry, true)?);
    admin.joined();
    assert!(admin.can_finish());
    assert!(!admin.finish(&mut registry, false)?);
    assert!(!admin.finish(&mut registry, true)?);
    assert_eq!(admin.activation(), Some(active));
    assert_eq!(admin.start(&mut registry), Err(Error::BUSY));

    registry.retire_link_drained(link)?;
    assert!(!admin.finish(&mut registry, false)?);
    assert!(admin.finish(&mut registry, true)?);
    let next = admin.start(&mut registry)?;
    assert_ne!(next, active);
    // Unpublished rollback does not require a fictitious host join.
    admin.stop(&mut registry)?;
    assert!(admin.finish(&mut registry, true)?);
    admin.close(&mut registry)?;
    admin.close(&mut registry)?;
    assert_eq!(admin.start(&mut registry), Err(Error::NO_DEVICE));
    registry.retire_interface_drained(id)?;
    Ok(())
}

#[test]
fn interface_close_during_active_host_retains_original_activation_until_join() -> Test {
    let (mut inventory, wiphy, _) = init()?;
    let mut registry = inventory.registry();
    let id = reserve(&mut registry, wiphy)?;
    registry.bind_ifindex(NS, id, NonZeroU32::MIN)?;
    registry.publish_interface(id)?;
    let mut admin = Admin::new(id);
    let active = admin.start(&mut registry)?;
    admin.publish(&mut registry)?;
    admin.close(&mut registry)?;
    assert!(!resolve(&registry, id));
    assert!(admin.closed());
    assert_eq!(admin.activation(), Some(active));
    assert!(!admin.finish(&mut registry, true)?);
    admin.joined();
    assert!(!admin.finish(&mut registry, false)?);
    assert!(admin.finish(&mut registry, true)?);
    assert_eq!(admin.start(&mut registry), Err(Error::NO_DEVICE));
    registry.retire_interface_drained(id)?;
    Ok(())
}
