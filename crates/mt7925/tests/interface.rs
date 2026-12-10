// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mt7925::{
    control::{self, Bss, BssState, Connection, Plan},
    interface::{Config, Error, Routes},
    session::Epoch,
    station::{Operation, Outcome, Phase, Registry},
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];

fn lifecycle_requests<'a>(
    config: Config,
    registry: &Registry,
    target: wireless_mt7925::station::Target,
    first: &'a mut [u8; 36],
    second: &'a mut [u8; 36],
) -> Result<[wireless_mt7925::control::Request<'a>; 2], wireless_mt7925::control::Error> {
    let records = config.records(registry, target)?;
    Ok([
        records.request(registry, 0, first)?,
        records.request(registry, 1, second)?,
    ])
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn configure(registry: &mut Registry, connection: Connection) -> Result<Config, String> {
    let station = check(registry.reserve_interface())?;
    let config = check(Config::new(registry, station, MAC, connection))?;
    let ticket = check(registry.begin(station, Operation::Install))?;
    let mut dev = [0; 36];
    let mut basic = [0; 36];
    let requests = check(lifecycle_requests(
        config,
        registry,
        check(registry.target(ticket))?,
        &mut dev,
        &mut basic,
    ))?;
    assert_eq!(requests[0].command(), control::DEVICE);
    assert_eq!(requests[1].command(), control::BSS);
    let plan = check(Plan::new(registry, ticket, &requests))?;
    assert!(plan.requires_rf_admission());
    check(plan.complete(registry, Outcome::Accepted))?;
    check(registry.activate(station))?;
    Ok(config)
}

fn remove(registry: &mut Registry, config: Config) -> Result<(), String> {
    let station = config.station();
    check(registry.close(station))?;
    let ticket = check(registry.begin(station, Operation::Remove))?;
    let mut dev = [0; 36];
    let mut basic = [0; 36];
    let requests = check(lifecycle_requests(
        config,
        registry,
        check(registry.target(ticket))?,
        &mut dev,
        &mut basic,
    ))?;
    assert_eq!(requests[0].command(), control::BSS);
    assert_eq!(requests[0].bytes()[8], 0);
    assert_eq!(requests[0].bytes()[35], 0);
    assert_eq!(requests[1].command(), control::DEVICE);
    assert_eq!(requests[1].bytes()[8], 0);
    let plan = check(Plan::new(registry, ticket, &requests))?;
    assert!(!plan.requires_rf_admission());
    check(plan.complete(registry, Outcome::Accepted))?;
    Ok(())
}

#[test]
fn native_interface_lifecycle_uses_distinct_bss_and_link_indices() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    for bss in 0..4 {
        let config = configure(&mut registry, Connection::InfrastructureStation)?;
        let station = config.station();
        assert_eq!(config.selectors().own_mac, bss);
        assert_eq!(config.selectors().wmm, bss);
        assert_eq!(config.selectors().radio, None);
        assert_eq!(config.selectors().firmware_link, 0);
        let record = check(registry.record(station))?;
        assert_eq!(record.phase, Phase::Active);
        assert_eq!(
            record.bss_profile().ok_or("profile")?.state,
            BssState::Disconnected
        );
        let tx = check(registry.tx_bss(station))?.ok_or("tx")?;
        assert_eq!(tx.selectors, config.selectors());
        assert!(tx.channel.is_none());
        assert!(tx.membership.is_none());
        remove(&mut registry, config)?;
        assert_eq!(check(registry.record(station))?.phase, Phase::Retired);
        assert!(check(registry.tx_bss(station))?.is_none());
    }
    assert!(registry.reserve_interface().is_err());
    Ok(())
}

#[test]
fn pointer_and_wcid_reuse_do_not_rebind_deferred_requests() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let mut routes = Routes::new(EPOCH);
    let first = configure(&mut registry, Connection::InfrastructureStation)?;
    let second = configure(&mut registry, Connection::InfrastructureAp)?;
    let old = check(routes.attach(&registry, 0x1000, first.station()))?;
    let other = check(routes.attach(&registry, 0x2000, second.station()))?;
    assert_eq!(routes.capture(0x1000), Some(old));
    let binding = check(routes.scan_binding(&registry, old))?;
    assert_eq!(binding.target(100).station, first.station());
    assert_eq!(binding.target(100).radio, 1);
    assert_eq!(
        routes.attach(&registry, 0x1000, second.station()),
        Err(Error::Duplicate)
    );
    assert_eq!(
        routes.attach(&registry, 0x3000, first.station()),
        Err(Error::Duplicate)
    );
    assert_eq!(routes.detach(old), Err(Error::Stale));
    check(routes.close(old))?;
    assert_eq!(routes.capture(0x1000), None);
    assert_eq!(routes.scan_binding(&registry, old), Err(Error::Stale));
    assert!(routes.current(other));
    assert_eq!(
        routes.attach(&registry, 0x1000, first.station()),
        Err(Error::Duplicate)
    );
    check(routes.detach(old))?;
    remove(&mut registry, first)?;
    check(registry.release_after_fence(first.station()))?;
    let third = configure(&mut registry, Connection::InfrastructureStation)?;
    assert_eq!(third.station().wlan, first.station().wlan);
    assert_ne!(third.station(), first.station());
    let new = check(routes.attach(&registry, 0x1000, third.station()))?;
    assert_ne!(new, old);
    assert_eq!(routes.close(old), Err(Error::Stale));
    assert_eq!(routes.capture(0x1000), Some(new));
    assert_eq!(routes.scan_binding(&registry, old), Err(Error::Stale));
    routes.seal();
    assert!(!routes.current(new));
    assert!(!routes.current(other));
    assert_eq!(
        routes.attach(&registry, 0x3000, third.station()),
        Err(Error::Closed)
    );
    Ok(())
}

#[test]
fn scan_binding_changes_on_native_update_even_without_wcid_change() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let config = configure(&mut registry, Connection::InfrastructureStation)?;
    let station = config.station();
    let mut routes = Routes::new(EPOCH);
    let route = check(routes.attach(&registry, 42, station))?;
    let before = check(routes.scan_binding(&registry, route))?;
    check(registry.close(station))?;
    assert_eq!(routes.scan_binding(&registry, route), Err(Error::Native));
    let ticket = check(registry.begin(station, Operation::Update))?;
    let mut output = [0; 64];
    let mut bss = check(Bss::new(
        check(registry.target(ticket))?,
        config.selectors(),
        &mut output,
    ))?;
    check(bss.qos(true))?;
    let requests = [check(bss.finish())?];
    check(
        check(Plan::new(&registry, ticket, &requests))?.complete(&mut registry, Outcome::Accepted),
    )?;
    check(registry.activate(station))?;
    let after = check(routes.scan_binding(&registry, route))?;
    assert_eq!(before.target(100).station, after.target(100).station);
    assert_ne!(before, after);
    Ok(())
}

#[test]
fn unacknowledged_or_foreign_station_cannot_attach() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let station = check(registry.reserve_interface())?;
    let mut routes = Routes::new(EPOCH);
    assert_eq!(routes.attach(&registry, 42, station), Err(Error::Native));
    let ticket = check(registry.begin(station, Operation::Install))?;
    check(registry.complete(ticket, Outcome::Accepted))?;
    check(registry.activate(station))?;
    assert_eq!(routes.attach(&registry, 42, station), Err(Error::Native));
    let foreign = Epoch {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..EPOCH
    };
    let mut foreign_registry = Registry::new(foreign);
    let config = configure(&mut foreign_registry, Connection::InfrastructureStation)?;
    assert_eq!(
        routes.attach(&foreign_registry, 42, config.station()),
        Err(Error::Native)
    );
    Ok(())
}

fn check_failed_install(
    registry: &mut Registry,
    station: wireless_mt7925::status::Station,
    alias: wireless_mt7925::status::Station,
    outcome: Outcome,
) -> Result<(), String> {
    use wireless_mt7925::station::Error as StationError;
    match outcome {
        Outcome::Unpublished => {
            // Definite pre-publication rollback permits reuse,
            // but the replacement is a different incarnation.
            check(registry.cancel(alias))?;
            check(registry.cancel(station))?;
            let replacement = check(registry.reserve_interface())?;
            assert_eq!(replacement.wlan, station.wlan);
            assert_ne!(replacement, station);
            assert_eq!(registry.record(station), Err(StationError::Stale));
            Ok(())
        }
        Outcome::Failed => {
            // An acknowledged/ambiguous prefix still owns the
            // original WCIDs. Neither cancellation nor a fictitious
            // host-only fence may recycle them.
            assert_eq!(registry.cancel(station), Err(StationError::Phase));
            assert_eq!(registry.cancel(alias), Err(StationError::Phase));
            assert_eq!(
                registry.release_after_fence(station),
                Err(StationError::Phase)
            );
            assert_eq!(
                registry.release_after_fence(alias),
                Err(StationError::Phase)
            );
            let replacement = check(registry.reserve_interface())?;
            assert_ne!(replacement.wlan, station.wlan);
            assert_ne!(replacement.wlan, alias.wlan);
            Ok(())
        }
        Outcome::Accepted => Err("expected a failed installation".into()),
    }
}

#[test]
fn grouped_broadcast_install_and_remove_share_one_outcome() -> Result<(), String> {
    use wireless_mt7925::station::Error as StationError;
    for install in [Outcome::Unpublished, Outcome::Failed, Outcome::Accepted] {
        for remove in [Outcome::Unpublished, Outcome::Failed, Outcome::Accepted] {
            let mut registry = Registry::new(EPOCH);
            let station = check(registry.reserve_interface())?;
            let config = check(Config::new(
                &registry,
                station,
                MAC,
                Connection::InfrastructureStation,
            ))?;
            let alias = check(registry.reserve_broadcast(station))?;
            assert_eq!(registry.cancel(station), Err(StationError::Dependents));
            assert_eq!(
                registry.begin(station, Operation::Install),
                Err(StationError::Dependents)
            );
            let ticket = check(registry.begin_interface(station, Operation::Install, Some(alias)))?;
            assert_eq!(check(registry.grouped_broadcast(ticket))?, Some(alias));
            assert_eq!(check(registry.record(alias))?.phase, Phase::Programming);
            assert!(registry.cancel(alias).is_err());
            let mut dev = [0; 36];
            let mut bss = [0; 36];
            let target = check(registry.target(ticket))?;
            let requests = check(lifecycle_requests(
                config, &registry, target, &mut dev, &mut bss,
            ))?;
            assert_eq!(&requests[1].bytes()[24..26], &alias.wlan.to_le_bytes());
            check(
                check(Plan::new(&registry, ticket, &requests))?.complete(&mut registry, install),
            )?;
            let phase = match install {
                Outcome::Accepted => Phase::Prepared,
                Outcome::Unpublished => Phase::Reserved,
                Outcome::Failed => Phase::Faulted,
            };
            assert_eq!(check(registry.record(station))?.phase, phase);
            assert_eq!(check(registry.record(alias))?.phase, phase);
            if install != Outcome::Accepted {
                check_failed_install(&mut registry, station, alias, install)?;
                continue;
            }
            assert!(registry.activate(alias).is_err());
            check(registry.activate(station))?;
            check(registry.activate(alias))?;
            assert_eq!(
                check(registry.tx_bss(station))?.ok_or("bss")?.broadcast,
                alias
            );
            check(registry.close(alias))?;
            check(registry.close(station))?;
            assert_eq!(
                registry.begin(station, Operation::Remove),
                Err(StationError::Dependents)
            );
            let ticket = check(registry.begin_interface(station, Operation::Remove, Some(alias)))?;
            let requests = check(lifecycle_requests(
                config,
                &registry,
                check(registry.target(ticket))?,
                &mut dev,
                &mut bss,
            ))?;
            assert_eq!(&requests[0].bytes()[24..26], &alias.wlan.to_le_bytes());
            check(check(Plan::new(&registry, ticket, &requests))?.complete(&mut registry, remove))?;
            let phase = match remove {
                Outcome::Accepted => Phase::Retired,
                Outcome::Unpublished => Phase::Closing,
                Outcome::Failed => Phase::Faulted,
            };
            assert_eq!(check(registry.record(station))?.phase, phase);
            assert_eq!(check(registry.record(alias))?.phase, phase);
            assert_group_removal(&mut registry, station, alias, ticket, remove)?;
        }
    }
    Ok(())
}

fn assert_group_removal(
    registry: &mut Registry,
    station: wireless_mt7925::status::Station,
    alias: wireless_mt7925::status::Station,
    ticket: wireless_mt7925::station::Ticket,
    remove: Outcome,
) -> Result<(), String> {
    use wireless_mt7925::station::Error as StationError;
    if remove == Outcome::Accepted {
        let receipt = check(registry.removed(ticket))?;
        assert_eq!(check(registry.removed_for(alias))?, receipt);
        assert_eq!(check(registry.removed_for(station))?, receipt);
        let members: Vec<_> = check(registry.removed_members(receipt))?.collect();
        assert_eq!(members.len(), 2);
        assert!(members.contains(&station) && members.contains(&alias));
        assert_eq!(
            registry.release_removed_after_fence(receipt, station),
            Err(StationError::Dependents)
        );
        check(registry.release_removed_after_fence(receipt, alias))?;
        check(registry.release_removed_after_fence(receipt, station))?;
        assert!(registry.removed_members(receipt).is_err());
        let replacement = configure(registry, Connection::InfrastructureStation)?;
        assert_eq!(replacement.station().wlan, station.wlan);
        assert!(
            registry
                .release_removed_after_fence(receipt, replacement.station())
                .is_err()
        );
    } else {
        assert!(registry.removed(ticket).is_err());
        assert!(registry.removed_for(alias).is_err());
        assert!(registry.removed_for(station).is_err());
    }
    Ok(())
}
