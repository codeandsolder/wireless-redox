// SPDX-License-Identifier: GPL-2.0-only
use super::*;

struct Original {
    interface: Station,
    broadcast: Station,
    wire: [u8; 36],
}

fn install(registry: &mut Registry, separate_bmc: bool) -> Result<Original, Error> {
    let interface = registry.reserve_interface()?;
    let alias = if separate_bmc {
        Some(registry.reserve_broadcast(interface)?)
    } else {
        None
    };
    let broadcast = alias.unwrap_or(interface);
    let ticket = registry.begin_interface(interface, Operation::Install, alias)?;
    let target = registry.target(ticket)?;
    let mut device = [0; 16];
    let mut wire = [0; 36];
    let selectors = Selectors {
        radio: None,
        ..SELECTORS
    };
    let requests = [
        control::device(target, selectors, [2, 0, 0, 0, 0, 9], true, &mut device)?,
        control::interface_basic(
            registry,
            target,
            selectors,
            Connection::InfrastructureStation,
            broadcast,
            &mut wire,
        )?,
    ];
    Plan::new(registry, ticket, &requests)?.complete(registry, Outcome::Accepted)?;
    registry.activate(interface)?;
    if let Some(alias) = alias {
        registry.activate(alias)?;
    }
    Ok(Original {
        interface,
        broadcast,
        wire,
    })
}

fn retire(
    registry: &mut Registry,
    original: &Original,
    connected: bool,
    multi: bool,
) -> Result<(Station, wireless_mt7925::station::Removed), Error> {
    let peer = unassociated_peer_on(registry, original.interface)?;
    if connected {
        associate_for_disconnect(registry, peer)?;
    }
    if multi {
        // BSS programming requires the original dependent owners to be closed.
        registry.close(peer)?;
        if original.broadcast != original.interface {
            registry.close(original.broadcast)?;
        }
        let selectors = registry
            .tx_bss(original.interface)?
            .ok_or(Error::Target)?
            .selectors;
        registry.close(original.interface)?;
        let ticket = registry.begin(original.interface, Operation::Update)?;
        let mut bytes = [0; 64];
        let mut writer = Bss::new(registry.target(ticket)?, selectors, &mut bytes)?;
        writer.mld(
            registry,
            control::BssMembership {
                mode: control::BssMode::Multi {
                    primary: original.interface,
                    link: 0,
                    eml: false,
                },
                mac: [2, 0, 0, 0, 0, 9],
            },
        )?;
        let requests = [writer.finish()?];
        Plan::new(registry, ticket, &requests)?.complete(registry, Outcome::Accepted)?;
        registry.activate(original.interface)?;
        registry.cancel_close(peer)?;
        registry.activate(peer)?;
        if original.broadcast != original.interface {
            registry.cancel_close(original.broadcast)?;
            registry.activate(original.broadcast)?;
        }
    }
    registry.close(peer)?;
    if original.broadcast != original.interface {
        registry.close(original.broadcast)?;
    }
    registry.close(original.interface)?;
    let ticket = registry.begin(original.interface, Operation::Update)?;
    let mut bytes = [0; 36];
    let request = control::deactivate_client(registry, ticket, peer, &mut bytes)?;
    Plan::new(registry, ticket, &[request])?.complete(registry, Outcome::Accepted)?;
    assert!(registry.begin_restore_client(original.interface).is_err());
    let removal = registry.begin(peer, Operation::Remove)?;
    let mut bytes = [0; 20];
    let request = Sta::peer_removal(registry, removal, &mut bytes)?;
    Plan::new(registry, removal, &[request])?.complete(registry, Outcome::Accepted)?;
    assert!(registry.begin_restore_client(original.interface).is_err());
    Ok((peer, registry.removed(removal)?))
}

fn execute(plan: &Plan<'_>, mode: ResultMode, wire: &[u8]) -> Outcome {
    let mut mock = Mock {
        ingress: mcu_rx::Fixture::default(),
        mode,
        attempts: Vec::new(),
        response: [0; 52],
    };
    let mut session = Session::new(EPOCH);
    let mut scratch = [0; 64];
    let mut transport = SessionTransport::new(&mut session, &mut mock, &mut scratch);
    let outcome = plan
        .execute(&mut transport)
        .map_or_else(|failure| failure.outcome, |()| Outcome::Accepted);
    assert_eq!(mock.attempts, [(2, wire.to_vec())]);
    outcome
}

#[test]
fn restores_exact_original_disconnected_basic_and_activates_both_owners() -> Result<(), Error> {
    for separate_bmc in [false, true] {
        for (connected, multi) in [(false, false), (true, false), (true, true)] {
            let mut registry = Registry::new(EPOCH);
            let original = install(&mut registry, separate_bmc)?;
            let previous = registry.record(original.interface)?.activation();
            let previous_bmc = registry.record(original.broadcast)?.activation();
            let (peer, removed) = retire(&mut registry, &original, connected, multi)?;
            let old = registry.tx_bss(original.interface)?.ok_or(Error::Target)?;
            assert_eq!(old.basic_station(), peer);
            let mode = if multi {
                control::BssMode::Multi {
                    primary: original.interface,
                    link: 0,
                    eml: false,
                }
            } else {
                control::BssMode::Single
            };
            assert_eq!(
                old.membership,
                Some(control::BssMembership { mode, mac: LOCAL })
            );
            assert!(old.channel.is_some());
            assert!(old.edca.is_some());
            registry.release_removed_after_fence(removed, peer)?;
            let restore = registry.begin_restore_client(original.interface)?;
            let mut wire = [0; 36];
            let request = control::restore_client(&registry, restore, &mut wire)?;
            assert_eq!(request.bytes(), original.wire);
            let requests = [request];
            let plan = Plan::new(&registry, restore, &requests)?;
            assert!(plan.requires_rf_admission());
            assert!(plan.changes_bss());
            assert_eq!(
                execute(&plan, ResultMode::Success, &original.wire),
                Outcome::Accepted
            );
            plan.complete(&mut registry, Outcome::Accepted)?;
            let current = registry.tx_bss(original.interface)?.ok_or(Error::Target)?;
            assert_eq!(current.basic_station(), original.interface);
            assert_eq!(current.broadcast, original.broadcast);
            assert_eq!(current.selectors.radio, None);
            assert_eq!(current.phy_mode, [0; 2]);
            assert_eq!(current.channel, None);
            assert_eq!(current.edca, None);
            assert_eq!(current.security, None);
            assert_eq!(current.membership, None);
            assert_eq!(
                registry
                    .record(original.interface)?
                    .bss_profile()
                    .ok_or(Error::Target)?
                    .state,
                BssState::Disconnected
            );
            assert!(registry.active(EPOCH, original.interface.wlan).is_none());
            assert!(registry.activate(original.interface).is_err());
            if separate_bmc {
                assert!(registry.active(EPOCH, original.broadcast.wlan).is_none());
            }
            registry.activate_restored_client(restore)?;
            assert_ne!(registry.record(original.interface)?.activation(), previous);
            assert_ne!(
                registry.record(original.broadcast)?.activation(),
                previous_bmc
            );
            assert!(registry.active(EPOCH, original.interface.wlan).is_some());
            assert!(registry.active(EPOCH, original.broadcast.wlan).is_some());
            assert!(registry.activate_restored_client(restore).is_err());
            // A later ordinary close/cancel does not revive the consumed receipt.
            if separate_bmc {
                registry.close(original.broadcast)?;
            }
            registry.close(original.interface)?;
            registry.cancel_close(original.interface)?;
            assert!(registry.activate_restored_client(restore).is_err());
            registry.activate(original.interface)?;
            if separate_bmc {
                registry.cancel_close(original.broadcast)?;
                registry.activate(original.broadcast)?;
            }
            // A second association may reuse a numeric WCID, but not the old incarnation.
            let next = unassociated_peer_on(&mut registry, original.interface)?;
            assert_eq!(next.wlan, peer.wlan);
            assert_ne!(next, peer);
            assert!(registry.release_removed_after_fence(removed, next).is_err());
        }
    }
    Ok(())
}

#[test]
fn repeated_restoration_without_a_device_fence_never_reuses_a_wire_identity() -> Result<(), Error> {
    use wireless_mt7925::station::{Error as StationError, PEER_END};
    for separate_bmc in [false, true] {
        let mut registry = Registry::new(EPOCH);
        let original = install(&mut registry, separate_bmc)?;
        let mut retired = Vec::new();
        let mut previous = None;
        for _ in 1..PEER_END - u16::from(separate_bmc) {
            let (peer, _) = retire(&mut registry, &original, true, false)?;
            let removal = registry.removed_peer(original.interface, NonZeroU64::MIN)?;
            if let Some(old) = previous {
                assert!(registry.retire_peer_wcid(old, peer).is_err());
            }
            assert!(
                registry
                    .retire_peer_wcid(removal, original.broadcast)
                    .is_err()
            );
            assert!(!retired.contains(&peer.wlan));
            registry.retire_peer_wcid(removal, peer)?;
            retired.push(peer.wlan);
            previous = Some(removal);
            let ticket = registry.begin_restore_client(original.interface)?;
            let mut wire = [0; 36];
            let request = control::restore_client(&registry, ticket, &mut wire)?;
            assert_eq!(request.bytes(), original.wire);
            Plan::new(&registry, ticket, &[request])?.complete(&mut registry, Outcome::Accepted)?;
            registry.activate_restored_client(ticket)?;
            for &wlan in &retired {
                assert!(registry.active(EPOCH, wlan).is_none());
            }
        }
        assert_eq!(
            registry.reserve_peer(original.interface, NonZeroU64::MIN, 0, NonZeroU64::MIN),
            Err(StationError::Full)
        );
        let another = registry.reserve_interface()?;
        assert_eq!(registry.reserve_broadcast(another), Err(StationError::Full));
    }
    Ok(())
}

#[test]
fn drained_single_client_rotates_across_four_association_cycles() -> Result<(), Error> {
    use wireless_mt7925::station::PEER_END;
    for separate_bmc in [false, true] {
        let mut registry = Registry::new(EPOCH);
        let original = install(&mut registry, separate_bmc)?;
        let count = usize::from(PEER_END - 1 - u16::from(separate_bmc));
        let mut first: Vec<Station> = Vec::new();
        for step in 0..4 * count {
            let (peer, _) = retire(&mut registry, &original, step % 2 == 0, false)?;
            let receipt = registry.removed_peer(original.interface, NonZeroU64::MIN)?;
            if step < count {
                assert!(!registry.inherits_client_pool(peer));
                assert!(!first.iter().any(|id| id.wlan == peer.wlan));
                first.push(peer);
            } else {
                let old = first[step % count];
                assert_eq!(peer.wlan, old.wlan);
                assert_ne!(peer, old);
                assert!(registry.record(old).is_err());
                assert!(registry.inherits_client_pool(peer));
                assert!(registry.retire_drained_client(receipt, old).is_err());
            }
            assert_ne!(peer.wlan, original.broadcast.wlan);
            registry.retire_drained_client(receipt, peer)?;
            assert!(registry.active(EPOCH, peer.wlan).is_none());
            let ticket = registry.begin_restore_client(original.interface)?;
            let mut wire = [0; 36];
            let request = control::restore_client(&registry, ticket, &mut wire)?;
            assert_eq!(request.bytes(), original.wire);
            Plan::new(&registry, ticket, &[request])?.complete(&mut registry, Outcome::Accepted)?;
            registry.activate_restored_client(ticket)?;
        }
        let other = registry.reserve_interface()?;
        assert!(registry.reserve_broadcast(other).is_err());
        let (last, removed) = retire(&mut registry, &original, true, false)?;
        assert!(registry.inherits_client_pool(last));
        registry.release_removed_after_fence(removed, last)?;
        let available = registry.reserve_broadcast(other)?;
        assert_eq!(available.wlan, last.wlan);
        assert!(!registry.inherits_client_pool(available));
    }
    Ok(())
}

#[test]
fn multi_link_membership_cannot_enter_the_single_client_rotation() -> Result<(), Error> {
    let mut registry = Registry::new(EPOCH);
    let original = install(&mut registry, true)?;
    let (peer, _) = retire(&mut registry, &original, true, true)?;
    let receipt = registry.removed_peer(original.interface, NonZeroU64::MIN)?;
    assert!(registry.retire_drained_client(receipt, peer).is_err());
    assert!(!registry.inherits_client_pool(peer));
    Ok(())
}

#[test]
fn unpublished_restoration_retries_and_uncertain_restoration_stays_closed() -> Result<(), Error> {
    for mode in [ResultMode::Ambiguous, ResultMode::Rejected] {
        let mut registry = Registry::new(EPOCH);
        let original = install(&mut registry, true)?;
        let (peer, removed) = retire(&mut registry, &original, true, false)?;
        registry.release_removed_after_fence(removed, peer)?;
        let first = registry.begin_restore_client(original.interface)?;
        let mut bytes = [0; 36];
        let request = control::restore_client(&registry, first, &mut bytes)?;
        let requests = [request];
        let plan = Plan::new(&registry, first, &requests)?;
        assert_eq!(
            execute(&plan, ResultMode::Unpublished, &original.wire),
            Outcome::Unpublished
        );
        plan.complete(&mut registry, Outcome::Unpublished)?;
        assert_eq!(
            registry.record(original.interface)?.phase,
            Phase::Reconfigured
        );
        assert!(registry.activate_restored_client(first).is_err());
        let next = registry.begin_restore_client(original.interface)?;
        assert_ne!(first, next);
        assert!(control::restore_client(&registry, first, &mut bytes).is_err());
        let request = control::restore_client(&registry, next, &mut bytes)?;
        let requests = [request];
        let plan = Plan::new(&registry, next, &requests)?;
        assert_eq!(execute(&plan, mode, &original.wire), Outcome::Failed);
        plan.complete(&mut registry, Outcome::Failed)?;
        assert_eq!(registry.record(original.interface)?.phase, Phase::Faulted);
        assert!(registry.tx_bss(original.interface)?.is_none());
        assert_eq!(registry.record(original.broadcast)?.phase, Phase::Closing);
        assert!(registry.begin_restore_client(original.interface).is_err());
        assert!(registry.activate_restored_client(next).is_err());
    }
    Ok(())
}
