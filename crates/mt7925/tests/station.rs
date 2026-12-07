// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mt7925::{
    session::Epoch,
    station::{Error, Kind, Operation, Outcome, Phase, Registry},
    status::Station,
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

fn activate(registry: &mut Registry, station: Station) -> Result<(), Error> {
    let ticket = registry.begin(station, Operation::Install)?;
    registry.complete(ticket, Outcome::Accepted)?;
    registry.activate(station)
}

#[test]
fn exact_inventory_and_distinct_mlo_incarnations() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let global = registry.reserve_global()?;
    assert_eq!(global.wlan, 0);
    activate(&mut registry, global)?;
    assert_eq!(registry.reserve_global(), Err(Error::Full));
    let mut interfaces = Vec::new();
    for bss in 0..4 {
        let interface = registry.reserve_interface()?;
        assert_eq!(interface.wlan, 19 - u16::from(bss));
        assert_eq!(registry.record(interface)?.kind, Kind::Interface { bss });
        activate(&mut registry, interface)?;
        interfaces.push(interface);
    }
    assert_eq!(registry.reserve_interface(), Err(Error::Full));
    assert_eq!(
        registry.reserve_peer(interfaces[0], NonZeroU64::MIN, 15, NonZeroU64::MIN),
        Err(Error::Geometry)
    );
    for wlan in 1..14 {
        let link = u8::try_from(wlan - 1).map_err(|_| Error::Geometry)?;
        let interface = interfaces[usize::from(link) % interfaces.len()];
        let peer = registry.reserve_peer(
            interface,
            NonZeroU64::MIN,
            link,
            NonZeroU64::MIN.saturating_add(100 + u64::from(link)),
        )?;
        assert_eq!(peer.wlan, wlan);
        assert_ne!(peer.incarnation, interface.incarnation);
        activate(&mut registry, peer)?;
        assert_eq!(registry.active(EPOCH, wlan), Some(registry.record(peer)?));
        // A different peer/IEEE link cannot claim the same shared link
        // lifetime while the original native owner is retained.
        assert_eq!(
            registry.reserve_peer(
                interface,
                NonZeroU64::MIN.saturating_add(1),
                link,
                NonZeroU64::MIN.saturating_add(100 + u64::from(link))
            ),
            Err(Error::Duplicate)
        );
    }
    assert_eq!(
        registry.reserve_peer(
            interfaces[0],
            NonZeroU64::MIN,
            0,
            NonZeroU64::MIN.saturating_add(100)
        ),
        Err(Error::Duplicate)
    );
    assert_eq!(
        registry.reserve_peer(
            interfaces[0],
            NonZeroU64::MIN,
            13,
            NonZeroU64::MIN.saturating_add(113)
        ),
        Err(Error::Full)
    );
    assert!(registry.active(EPOCH, 14).is_none());
    assert!(registry.active(EPOCH, 15).is_none());
    assert!(
        registry
            .active(
                Epoch {
                    generation: NonZeroU64::MIN.saturating_add(1),
                    ..EPOCH
                },
                1
            )
            .is_none()
    );
    Ok(())
}

#[test]
fn failure_retirement_and_stale_tickets() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let interface = registry.reserve_interface()?;
    activate(&mut registry, interface)?;
    let peer = registry.reserve_peer(
        interface,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(100),
    )?;
    let first = registry.begin(peer, Operation::Install)?;
    registry.complete(first, Outcome::Unpublished)?;
    let second = registry.begin(peer, Operation::Install)?;
    assert_ne!(first, second);
    assert_eq!(
        registry.complete(first, Outcome::Accepted),
        Err(Error::Stale)
    );
    registry.complete(second, Outcome::Accepted)?;
    assert!(registry.active(EPOCH, peer.wlan).is_none());
    registry.activate(peer)?;
    assert_eq!(registry.close(interface), Err(Error::Dependents));
    registry.close(peer)?;
    let remove = registry.begin(peer, Operation::Remove)?;
    assert_eq!(registry.release_after_fence(peer), Err(Error::Phase));
    registry.complete(remove, Outcome::Accepted)?;
    assert_eq!(registry.record(peer)?.phase, Phase::Retired);
    assert!(registry.active(EPOCH, peer.wlan).is_none());
    assert_eq!(
        registry.reserve_peer(
            interface,
            NonZeroU64::MIN,
            0,
            NonZeroU64::MIN.saturating_add(100)
        ),
        Err(Error::Duplicate)
    );
    registry.release_after_fence(peer)?;
    let replacement = registry.reserve_peer(
        interface,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(101),
    )?;
    assert_eq!(replacement.wlan, peer.wlan);
    assert_ne!(replacement.incarnation, peer.incarnation);
    assert_eq!(registry.record(peer), Err(Error::Stale));
    let failure = registry.begin(replacement, Operation::Install)?;
    registry.complete(failure, Outcome::Failed)?;
    assert_eq!(registry.record(replacement)?.phase, Phase::Faulted);
    assert_eq!(registry.cancel(replacement), Err(Error::Phase));
    assert_eq!(registry.release_after_fence(replacement), Err(Error::Phase));
    Ok(())
}

#[test]
fn close_parent_before_update_and_reopen_in_dependency_order() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let interface = registry.reserve_interface()?;
    activate(&mut registry, interface)?;
    let peer = registry.reserve_peer(
        interface,
        NonZeroU64::MIN,
        0,
        NonZeroU64::MIN.saturating_add(100),
    )?;
    activate(&mut registry, peer)?;
    registry.close(peer)?;
    registry.close(interface)?;
    assert_eq!(
        registry.begin(interface, Operation::Remove),
        Err(Error::Dependents)
    );
    assert_eq!(registry.begin(peer, Operation::Update), Err(Error::Phase));
    registry.cancel_close(peer)?;
    assert_eq!(registry.check_activation(peer), Err(Error::Phase));
    let update = registry.begin(interface, Operation::Update)?;
    registry.complete(update, Outcome::Accepted)?;
    registry.activate(interface)?;
    registry.activate(peer)?;
    assert_eq!(
        registry.active(EPOCH, peer.wlan),
        Some(registry.record(peer)?)
    );
    Ok(())
}

#[test]
fn ambiguous_broadcast_alias_routes_fault_the_parent() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let interface = registry.reserve_interface()?;
    activate(&mut registry, interface)?;
    let alias = registry.reserve_broadcast(interface)?;
    assert_eq!(registry.reserve_broadcast(interface), Err(Error::Duplicate));
    registry.close(interface)?;
    let ticket = registry.begin(alias, Operation::Install)?;
    registry.complete(ticket, Outcome::Failed)?;
    assert_eq!(registry.record(alias)?.phase, Phase::Faulted);
    assert_eq!(registry.record(interface)?.phase, Phase::Faulted);
    assert_eq!(registry.cancel_close(interface), Err(Error::Dependents));
    assert_eq!(registry.release_after_fence(alias), Err(Error::Phase));
    Ok(())
}
