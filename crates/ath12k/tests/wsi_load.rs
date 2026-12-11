// SPDX-License-Identifier: GPL-2.0-only

use core::{fmt::Debug, num::NonZeroU64};
use wireless_ath12k::{
    htt::{MloPeerMap, PeerMap},
    peer::{
        Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, Resolved, StationSlot,
        WireEvent,
    },
    platform_lifecycle::{self as platform, Inventory, Recovery},
    primary_migration as migration,
    transport::{BootIdentity, Radio, VifTarget},
    wmi::{Message, Services},
    wmi_assoc::{Association, LinkFlags, MAX_BYTES, Mlo},
    wmi_peer::{Address, Event, Kind},
    wsi_load::{BYTES, Error, Load, Member, Outcome, Owner, Peer, Profile, Ticket},
};

type Test<T = ()> = Result<T, String>;
fn checked<T, E: Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}
const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(number) => number,
        None => NonZeroU64::MIN,
    }
}
const fn boot(index: u8) -> BootIdentity {
    BootIdentity {
        device: nz(100 + index as u64),
        generation: nz(7),
    }
}
const fn radio(index: u8, pdev: u32) -> Radio {
    Radio {
        boot: boot(index),
        firmware_pdev: pdev,
    }
}
const A: Radio = radio(0, 0);
const B: Radio = radio(1, 0);
const B_SECOND: Radio = radio(1, 1);
const C: Radio = radio(2, 0);
const BOOTS: [Option<BootIdentity>; 3] = [Some(A.boot), Some(B.boot), Some(C.boot)];
const RADIOS: [Radio; 4] = [A, B, B_SECOND, C];
const ZERO: Load = Load {
    ingress: 0,
    egress: 0,
};

fn services() -> Test<Services> {
    // Service-available extension starts at ID 256. ID 388 is bit 4 of
    // word 4; deliberately no bit for stock host enum 285.
    let bytes = [
        3, 0, 0, 0, 20, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0,
    ];
    let mut map = Services::default();
    checked(map.service_available(checked(Message::parse(&bytes))?))?;
    assert!(map.contains(388));
    assert!(!map.contains(285));
    Ok(map)
}

fn members(map: &Services) -> [Member<'_>; 3] {
    [
        Member {
            boot: C.boot,
            radios: &RADIOS[3..],
            services: map,
            profile: Profile::Stock067,
        },
        Member {
            boot: A.boot,
            radios: &RADIOS[..1],
            services: map,
            profile: Profile::Stock067,
        },
        Member {
            boot: B.boot,
            radios: &RADIOS[1..3],
            services: map,
            profile: Profile::Stock067,
        },
    ]
}

fn with_registry(test: impl FnOnce(&mut Registry<'_>) -> Test) -> Test {
    with_inventory(BOOTS, test)
}

fn with_inventory(
    boots: [Option<BootIdentity>; 3],
    test: impl FnOnce(&mut Registry<'_>) -> Test,
) -> Test {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 8];
    let mut links = [LinkSlot::default(); 32];
    let mut by_link = vec![None; boots.iter().flatten().count() * 256];
    let mut by_mld = [None; MLD_COUNT];
    let mut registry = checked(Registry::new(
        &mut generations,
        boots,
        256,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    test(&mut registry)
}

fn add_peer(
    registry: &mut Registry<'_>,
    number: u8,
    routes: &[(u8, u8, u8)],
    primary_hw: u8,
) -> Test<Peer> {
    let address = [2, 1, 0, 0, number, 255];
    let station = checked(registry.create_station(address, Mode::FirmwareMld))?;
    let mut primary: Option<Resolved> = None;
    let mut participating = 0u16;
    for &(device, pdev, hardware) in routes {
        let peer_mac = [2, 2, 0, 0, number, hardware];
        let vif = VifTarget {
            radio: radio(device, u32::from(pdev)),
            vdev: u32::from(2 * device + pdev),
            incarnation: nz(40 + u64::from(hardware)),
        };
        let spec = LinkSpec {
            device,
            pdev,
            hardware_link: hardware,
            logical_link: hardware,
            ieee_link: hardware,
            vif,
            address: peer_mac,
        };
        let peer = u16::from(number) * 16 + u16::from(hardware);
        let id = checked(registry.create_link(station, spec))?;
        let prepared = checked(registry.prepare_create(id, Kind::Default, &mut [0; 36]))?;
        checked(registry.publication(prepared.ticket()))?.commit();
        checked(registry.map_link(
            device,
            vif.radio.boot,
            PeerMap {
                vdev: vif.vdev.to_le_bytes()[0],
                peer,
                address: peer_mac,
                hardware: None,
            },
        ))?;
        // First original link receives the firmware MLD mapping.
        let association = participating == 0;
        let params = Association {
            nss: 1,
            new_assoc: true,
            mlo: Some(Mlo {
                address,
                flags: LinkFlags {
                    association,
                    ..LinkFlags::default()
                },
                peer_id: None,
                ieee_link: u32::from(hardware),
                eml_cap: 0,
                partners: &[],
            }),
            ..Association::default()
        };
        let prepared = checked(registry.prepare_associate(id, &params, &mut [0; MAX_BYTES]))?;
        checked(registry.publication(prepared.ticket()))?.commit();
        checked(registry.receive(
            vif.radio.boot,
            WireEvent::Wmi(Event::Associated(Address {
                vdev: vif.vdev,
                peer: peer_mac,
            })),
        ))?;
        if association {
            checked(registry.map_mld(
                device,
                vif.radio.boot,
                MloPeerMap {
                    firmware_id: u16::from(number),
                    address,
                },
            ))?;
        }
        checked(registry.activate(id))?;
        participating |= 1 << hardware;
        if hardware == primary_hw {
            primary = Some(checked(registry.live_link(id))?);
        }
    }
    let primary = primary.ok_or("no primary")?;
    let _ = checked(migration::Owner::new(registry, primary))?;
    Ok(Peer {
        primary,
        participating: participating & !(1 << primary_hw),
    })
}

fn remove_peer(registry: &mut Registry<'_>, peer: Peer) -> Test {
    let mut routes = Vec::new();
    checked(registry.visit_live_links(peer.primary.station, |route| routes.push(route)))?;
    checked(registry.begin_station_delete(peer.primary.station))?;
    for route in routes {
        checked(registry.begin_delete(route.link))?;
        let prepared = checked(registry.prepare_delete(route.link, &mut [0; 20]))?;
        checked(registry.publication(prepared.ticket()))?.commit();
        checked(registry.receive(
            route.boot,
            WireEvent::Wmi(Event::Deleted(Address {
                vdev: route.spec.vif.vdev,
                peer: route.spec.address,
            })),
        ))?;
        checked(registry.receive(route.boot, WireEvent::Unmap(route.peer.peer)))?;
        checked(registry.retire_link_drained(route.link))?;
    }
    checked(registry.retire_station_quiesced(peer.primary.station))
}

fn migrate_primary(registry: &mut Registry<'_>, old: Resolved, new: Resolved) -> Test {
    use migration::{Binding, Completion, FenceReceipt, Indication, Producer};
    use wireless_mac80211::telemetry::{Clock, Stamp};
    let clock = Clock {
        domain: nz(1),
        hz: nz(1_000_000_000),
    };
    let stamp = |ticks| Stamp { clock, ticks };
    let mut routes = Vec::new();
    checked(registry.visit_live_links(old.station, |route| routes.push(route)))?;
    let mut owner = checked(migration::Owner::new(registry, old))?;
    let indication = Indication {
        destination_chip: new.spec.device,
        selector: 0,
        vdev: checked(u16::try_from(new.spec.vif.vdev))?,
        peer: new.peer.peer,
        mld: new.mld.ok_or("MLD")?,
    };
    let binding = Binding {
        completion: old.spec.vif,
        htt_boot: new.boot,
        indication,
    };
    let ticket = checked(owner.begin(registry, new, binding, stamp(1), nz(1000)))?;
    checked(owner.published(ticket, registry, stamp(2)))?;
    let mut event = Some(checked(indication.capture(registry, new.boot, stamp(3)))?);
    checked(owner.deliver(registry, &mut event))?;
    for &route in &routes {
        for producer in [
            Producer::Tx,
            Producer::Rx,
            Producer::Reo,
            Producer::Tqm,
            Producer::Ppe,
            Producer::Crypto,
            Producer::Routing,
        ] {
            checked(owner.fenced(
                registry,
                FenceReceipt {
                    ticket,
                    route,
                    producer,
                },
            ))?;
        }
    }
    let mut response = Some(checked(owner.response(ticket, registry, None, stamp(4)))?);
    checked(owner.response_published(&mut response))?;
    let mut bytes = [0; 24];
    for (word, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip([
        0x48009u32,
        0x04a5_0004,
        old.spec.vif.vdev,
        0x0012_0008,
        0x04a6_0004,
        u32::from(indication.mld),
    ]) {
        *word = value.to_le_bytes();
    }
    let completion = checked(Completion::parse(checked(Message::parse(&bytes))?))?;
    let mut event = None;
    completion.capture(registry, old.spec.vif, stamp(5), |result| {
        event = Some(result);
    });
    let mut event = Some(checked(event.ok_or("completion")?)?);
    checked(owner.deliver(registry, &mut event))?;
    for route in routes {
        checked(owner.fenced(
            registry,
            FenceReceipt {
                ticket,
                route,
                producer: Producer::Events,
            },
        ))?;
    }
    assert_eq!(
        checked(owner.commit(ticket, registry, stamp(6), |_| Ok(())))?,
        new
    );
    Ok(())
}

fn make_owner(id: u64) -> Test<Owner> {
    let map = services()?;
    checked(Owner::new(
        nz(id),
        checked(Inventory::new(&BOOTS))?,
        &members(&map),
    ))
}
fn prepare(owner: &mut Owner, radio: Radio) -> Test<Ticket> {
    checked(owner.prepare(radio, BYTES, &mut [0; BYTES]))?
        .ok_or_else(|| "expected dirty radio".into())
}
fn submit_all(owner: &mut Owner) -> Test {
    for radio in RADIOS {
        if let Some(ticket) = checked(owner.prepare(radio, BYTES, &mut [0; BYTES]))? {
            checked(owner.validate(ticket))?;
            checked(owner.finish(ticket, Outcome::Submitted))?;
        }
    }
    Ok(())
}

#[test]
fn exact_stock_command_and_profile_predicate() {
    let load = Load {
        ingress: 0x1234_5678,
        egress: 0x9abc_def0,
    };
    let mut out = [0xa5; 21];
    assert_eq!(load.encode(1, 20, &mut out), Ok(20));
    assert_eq!(
        out,
        [
            0x51, 0x40, 0, 0, 12, 0, 0xb1, 4, 1, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0xf0, 0xde, 0xbc,
            0x9a, 0xa5,
        ]
    );
    for capacity in 0..BYTES {
        let mut sentinel = [0x55; BYTES];
        assert_eq!(
            load.encode(1, BYTES, &mut sentinel[..capacity]),
            Err(Error::Length)
        );
        assert_eq!(sentinel, [0x55; BYTES]);
    }
    let old = out;
    assert_eq!(load.encode(0, 19, &mut out), Err(Error::Length));
    assert_eq!(load.encode(2, 20, &mut out), Err(Error::Topology));
    assert_eq!(out, old);
    for (profile, active) in [(Profile::Stock067, 1), (Profile::Wbe14, 2)] {
        assert_eq!(profile.requested_word(ZERO), 0);
        assert_eq!(
            profile.requested_word(Load {
                ingress: 2,
                egress: 0
            }),
            0
        );
        assert_eq!(
            profile.requested_word(Load {
                ingress: 0,
                egress: 99
            }),
            0
        );
        assert_eq!(profile.requested_word(load), active);
    }
}

#[test]
fn complete_group_capability_intersection_and_radio_inventory() -> Test {
    let map = services()?;
    let disabled = Services::default();
    let inventory = checked(Inventory::new(&BOOTS))?;
    let good = members(&map);
    assert!(Owner::new(nz(1), inventory, &good).is_ok());
    let mut bad = good;
    bad[2].services = &disabled;
    assert!(matches!(
        Owner::new(nz(1), inventory, &bad),
        Err(Error::Unsupported)
    ));
    assert!(matches!(
        Owner::new(nz(1), inventory, &good[..2]),
        Err(Error::Topology)
    ));
    bad = good;
    bad[1] = good[0];
    assert!(matches!(
        Owner::new(nz(1), inventory, &bad),
        Err(Error::Topology)
    ));
    bad = good;
    let duplicate_radios = [B, B];
    bad[2].radios = &duplicate_radios;
    assert!(matches!(
        Owner::new(nz(1), inventory, &bad),
        Err(Error::Topology)
    ));
    bad[2].radios = &RADIOS[..1];
    assert!(matches!(
        Owner::new(nz(1), inventory, &bad),
        Err(Error::Topology)
    ));
    bad[2].radios = &[];
    assert!(matches!(
        Owner::new(nz(1), inventory, &bad),
        Err(Error::Topology)
    ));
    let stale = BootIdentity {
        generation: nz(99),
        ..C.boot
    };
    bad = good;
    bad[0].boot = stale;
    assert!(matches!(
        Owner::new(nz(1), inventory, &bad),
        Err(Error::Topology)
    ));
    Ok(())
}

#[test]
fn association_topology_counts_once_per_mld_and_intermediate_chip() -> Test {
    with_registry(|registry| {
        let far = add_peer(registry, 1, &[(0, 0, 0), (2, 0, 2)], 0)?;
        let near = add_peer(registry, 2, &[(1, 0, 1), (2, 0, 2)], 1)?;
        let many = add_peer(
            registry,
            3,
            &[(2, 0, 2), (1, 0, 1), (1, 1, 3), (0, 0, 0)],
            2,
        )?;
        let mut owner = make_owner(5)?;
        checked(owner.observe(nz(1), registry, &[far, near, many]))?;
        assert_eq!(
            owner.desired(A.boot),
            Some(Load {
                ingress: 1,
                egress: 1
            })
        );
        assert_eq!(
            owner.desired(B.boot),
            Some(Load {
                ingress: 1,
                egress: 1
            })
        );
        assert_eq!(
            owner.desired(C.boot),
            Some(Load {
                ingress: 0,
                egress: 1
            })
        );
        // Both B radios publish the same chip-level count independently.
        let mut out = [0; BYTES];
        let first = checked(owner.prepare(B, BYTES, &mut out))?.ok_or("B")?;
        assert_eq!(
            out,
            [
                0x51, 0x40, 0, 0, 12, 0, 0xb1, 4, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0
            ]
        );
        let second = checked(owner.prepare(B_SECOND, BYTES, &mut out))?.ok_or("B second radio")?;
        assert_eq!(out[8..], [1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        checked(owner.finish(first, Outcome::Submitted))?;
        assert_eq!(owner.submitted_revision(), None);
        checked(owner.finish(second, Outcome::Submitted))?;
        submit_all(&mut owner)?;
        assert_eq!(owner.submitted_revision(), Some(nz(1)));
        // A complete deletion clears prior ingress and egress, not deltas.
        for peer in [far, near, many] {
            remove_peer(registry, peer)?;
        }
        checked(owner.observe(nz(2), registry, &[]))?;
        for route in RADIOS {
            assert_eq!(owner.desired(route.boot), Some(ZERO));
            let clear = prepare(&mut owner, route)?;
            assert_eq!(clear.load, ZERO);
            checked(owner.finish(clear, Outcome::Submitted))?;
        }
        assert_eq!(owner.submitted_revision(), Some(nz(2)));
        Ok(())
    })
}

#[test]
fn reconfiguration_primary_migration_and_link_exclusion() -> Test {
    with_registry(|registry| {
        let peer = add_peer(registry, 1, &[(0, 0, 0), (1, 0, 1), (2, 0, 2)], 0)?;
        let mut owner = make_owner(5)?;
        checked(owner.observe(nz(1), registry, &[peer]))?;
        assert_eq!(
            owner.desired(B.boot),
            Some(Load {
                ingress: 1,
                egress: 0
            })
        );
        submit_all(&mut owner)?;
        // Actual committed migration owner supplies the new resolved primary.
        let mut new_primary = None;
        checked(registry.visit_live_links(peer.primary.station, |route| {
            if route.spec.device == 1 {
                new_primary = Some(route);
            }
        }))?;
        let migrated = Peer {
            primary: new_primary.ok_or("B primary")?,
            participating: 0b101,
        };
        checked(owner.block())?;
        checked(owner.block())?;
        assert_eq!(
            owner.observe(nz(2), registry, &[migrated]),
            Err(Error::Association)
        );
        migrate_primary(registry, peer.primary, migrated.primary)?;
        assert_eq!(
            owner.observe(nz(2), registry, &[peer]),
            Err(Error::Association)
        );
        assert_eq!(owner.allow(), Ok(()));
        assert_eq!(owner.allow(), Err(Error::Busy));
        assert_eq!(
            owner.observe(nz(1), registry, &[migrated]),
            Err(Error::Identity)
        );
        checked(owner.observe(nz(2), registry, &[migrated]))?;
        assert_eq!(owner.prepare(B, BYTES, &mut [0; BYTES]), Err(Error::Busy));
        checked(owner.allow())?;
        assert_eq!(owner.desired(A.boot), Some(ZERO));
        assert_eq!(
            owner.desired(B.boot),
            Some(Load {
                ingress: 0,
                egress: 1
            })
        );
        assert_eq!(
            owner.desired(C.boot),
            Some(Load {
                ingress: 1,
                egress: 0
            })
        );
        submit_all(&mut owner)?;
        // Remove the far participating link from the committed eligible set.
        checked(owner.observe(
            nz(3),
            registry,
            &[Peer {
                participating: 0b100,
                ..migrated
            }],
        ))?;
        assert_eq!(
            owner.desired(B.boot),
            Some(Load {
                ingress: 0,
                egress: 1
            })
        );
        assert_eq!(owner.desired(C.boot), Some(ZERO));
        let clear = prepare(&mut owner, C)?;
        assert_eq!(clear.load, ZERO);
        checked(owner.finish(clear, Outcome::Submitted))?;
        assert_eq!(owner.submitted_revision(), Some(nz(3)));
        checked(owner.observe(
            nz(4),
            registry,
            &[Peer {
                participating: 0,
                ..migrated
            }],
        ))?;
        assert_eq!(owner.desired(B.boot), Some(ZERO));
        Ok(())
    })
}

#[test]
fn invalid_snapshots_are_atomic_and_qualified_against_live_registry() -> Test {
    with_registry(|registry| {
        let peer = add_peer(registry, 1, &[(0, 0, 0), (2, 0, 2)], 0)?;
        let mut owner = make_owner(5)?;
        checked(owner.observe(nz(1), registry, &[peer]))?;
        submit_all(&mut owner)?;
        assert_eq!(
            owner.observe(nz(2), registry, &[peer, peer]),
            Err(Error::Duplicate)
        );
        assert_eq!(
            owner.observe(
                nz(2),
                registry,
                &[Peer {
                    participating: u16::MAX,
                    ..peer
                }]
            ),
            Err(Error::Association)
        );
        let mut changed = peer;
        changed.primary.boot.generation = nz(80);
        assert!(owner.observe(nz(2), registry, &[changed]).is_err());
        assert_eq!(owner.submitted_revision(), Some(nz(1)));
        // Omitting a committed MLD cannot silently clear its contribution.
        assert_eq!(owner.observe(nz(2), registry, &[]), Err(Error::Association));
        assert_eq!(owner.submitted_revision(), Some(nz(1)));
        remove_peer(registry, peer)?;
        assert!(owner.observe(nz(2), registry, &[peer]).is_err());
        checked(owner.observe(nz(2), registry, &[]))?;
        assert_eq!(owner.desired(A.boot), Some(ZERO));
        Ok(())
    })
}

#[test]
fn live_registry_change_invalidates_reserved_snapshot_before_publication() -> Test {
    with_registry(|registry| {
        let peer = add_peer(registry, 1, &[(0, 0, 0), (2, 0, 2)], 0)?;
        let mut owner = make_owner(5)?;
        checked(owner.observe(nz(1), registry, &[peer]))?;
        let ticket = prepare(&mut owner, A)?;
        checked(owner.validate_snapshot(ticket, registry, &[peer]))?;
        // A terminal link/station removal can happen after reservation and
        // before the CE lane is writable. Never publish its old load.
        remove_peer(registry, peer)?;
        assert!(owner.validate_snapshot(ticket, registry, &[peer]).is_err());
        assert_eq!(
            owner.validate_snapshot(ticket, registry, &[]),
            Err(Error::Identity)
        );
        assert_eq!(owner.submitted(A), None);
        checked(owner.finish(ticket, Outcome::NotSubmitted))?;
        checked(owner.observe(nz(2), registry, &[]))?;
        let current = prepare(&mut owner, A)?;
        checked(owner.validate_snapshot(current, registry, &[]))?;
        assert_eq!(current.load, ZERO);
        Ok(())
    })
}

#[test]
fn absolute_updates_recover_known_partial_failure_without_replaying_other_radios() -> Test {
    with_registry(|registry| {
        let mut owner = make_owner(5)?;
        checked(owner.observe(nz(1), registry, &[]))?;
        submit_all(&mut owner)?;
        let peer = add_peer(registry, 1, &[(0, 0, 0), (2, 0, 2)], 0)?;
        checked(owner.observe(nz(2), registry, &[peer]))?;
        let first = prepare(&mut owner, A)?;
        let second = prepare(&mut owner, B)?;
        checked(owner.validate(first))?;
        checked(owner.finish(first, Outcome::Submitted))?;
        checked(owner.finish(second, Outcome::NotSubmitted))?;
        assert_eq!(
            owner.finish(second, Outcome::Submitted),
            Err(Error::Identity)
        );
        assert_eq!(owner.submitted(B), Some(ZERO));
        assert_eq!(owner.submitted_revision(), None);
        let mut bytes = [0x55; BYTES];
        assert_eq!(owner.prepare(A, BYTES, &mut bytes), Ok(None));
        assert_eq!(bytes, [0x55; BYTES]);
        assert_eq!(owner.prepare(B, BYTES - 1, &mut bytes), Err(Error::Length));
        assert_eq!(bytes, [0x55; BYTES]);
        let retry = prepare(&mut owner, B)?;
        assert_ne!(retry, second);
        checked(owner.finish(retry, Outcome::Submitted))?;
        let final_radio = prepare(&mut owner, B_SECOND)?;
        checked(owner.finish(final_radio, Outcome::Submitted))?;
        assert_eq!(owner.submitted_revision(), Some(nz(2)));
        checked(owner.observe(nz(3), registry, &[peer]))?;
        assert_eq!(owner.submitted_revision(), Some(nz(3)));
        Ok(())
    })
}

#[test]
fn stale_and_unknown_publications_never_confirm_a_new_topology() -> Test {
    with_registry(|registry| {
        let peer = add_peer(registry, 1, &[(0, 0, 0), (2, 0, 2)], 0)?;
        let mut owner = make_owner(5)?;
        checked(owner.observe(nz(1), registry, &[peer]))?;
        let old = prepare(&mut owner, A)?;
        checked(owner.validate(old))?;
        assert_eq!(owner.prepare(A, BYTES, &mut [0; BYTES]), Err(Error::Busy));
        checked(owner.observe(
            nz(2),
            registry,
            &[Peer {
                participating: 0,
                ..peer
            }],
        ))?;
        assert_eq!(owner.validate(old), Err(Error::Busy));
        checked(owner.finish(old, Outcome::Submitted))?;
        assert_eq!(
            owner.submitted(A),
            Some(Load {
                ingress: 0,
                egress: 1
            })
        );
        let newer = prepare(&mut owner, A)?;
        assert_eq!(newer.revision, nz(2));
        assert_eq!(newer.load, ZERO);
        let mut other = make_owner(6)?;
        checked(other.observe(
            nz(2),
            registry,
            &[Peer {
                participating: 0,
                ..peer
            }],
        ))?;
        let other_ticket = prepare(&mut other, A)?;
        assert_eq!(
            owner.finish(other_ticket, Outcome::Submitted),
            Err(Error::Identity)
        );
        assert_eq!(owner.finish(old, Outcome::Submitted), Err(Error::Identity));
        let stale_radio = Radio {
            boot: BootIdentity {
                generation: nz(9),
                ..A.boot
            },
            ..A
        };
        assert_eq!(
            owner.prepare(stale_radio, BYTES, &mut [0; BYTES]),
            Err(Error::Identity)
        );
        checked(owner.finish(newer, Outcome::Unknown))?;
        assert_eq!(owner.submitted(A), None);
        assert_eq!(owner.submitted_revision(), None);
        assert_eq!(owner.prepare(B, BYTES, &mut [0; BYTES]), Err(Error::Busy));
        assert_eq!(owner.observe(nz(3), registry, &[peer]), Err(Error::Busy));
        Ok(())
    })
}

#[derive(Default)]
struct FenceOps;
impl platform::Ops for FenceOps {
    type Error = ();
    fn shutdown(&mut self, _: BootIdentity, _: platform::Shutdown) -> Result<(), Self::Error> {
        Ok(())
    }
    fn drain(&mut self, _: BootIdentity, _: &platform::Quiesced) -> Result<(), Self::Error> {
        Ok(())
    }
    fn drain_group(&mut self, _: &platform::DevicesDrained<'_>) -> Result<(), Self::Error> {
        Ok(())
    }
    fn release(
        &mut self,
        _: BootIdentity,
        _: &platform::GroupDrained<'_>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}
fn proof(inventory: &Inventory) -> Test<Recovery> {
    let mut recovery = Recovery::new(inventory);
    let mut ops = FenceOps;
    while recovery.quiesced().is_none() {
        checked(recovery.advance(&mut ops))?;
    }
    Ok(recovery)
}
#[test]
fn only_original_group_fence_retires_outstanding_commands() -> Test {
    with_registry(|registry| {
        let mut owner = make_owner(5)?;
        checked(owner.observe(nz(1), registry, &[]))?;
        let pending = prepare(&mut owner, A)?;
        owner.close();
        assert_eq!(owner.prepare(B, BYTES, &mut [0; BYTES]), Err(Error::Busy));
        let wrong = checked(Inventory::new(&[Some(A.boot), None, Some(C.boot)]))?;
        let unrelated = proof(&wrong)?;
        assert_eq!(
            owner.fenced(unrelated.quiesced().ok_or("fence")?),
            Err(Error::Identity)
        );
        let original = proof(&checked(Inventory::new(&BOOTS))?)?;
        checked(owner.fenced(original.quiesced().ok_or("fence")?))?;
        assert_eq!(
            owner.finish(pending, Outcome::Submitted),
            Err(Error::Identity)
        );
        assert_eq!(owner.submitted_revision(), None);
        assert_eq!(owner.observe(nz(2), registry, &[]), Err(Error::Busy));
        Ok(())
    })
}

#[test]
fn sparse_two_chip_and_single_chip_groups_do_not_invent_transit_load() -> Test {
    let map = services()?;
    let inventory = [Some(A.boot), None, Some(C.boot)];
    with_inventory(inventory, |registry| {
        let peer = add_peer(registry, 1, &[(2, 0, 2), (0, 0, 0)], 2)?;
        let all = members(&map);
        let mut owner = checked(Owner::new(
            nz(7),
            checked(Inventory::new(&inventory))?,
            &all[..2],
        ))?;
        checked(owner.observe(nz(1), registry, &[peer]))?;
        assert_eq!(owner.desired(A.boot), Some(ZERO));
        assert_eq!(owner.desired(B.boot), None);
        assert_eq!(
            owner.desired(C.boot),
            Some(Load {
                ingress: 0,
                egress: 1
            })
        );
        for radio in [A, C] {
            let ticket = prepare(&mut owner, radio)?;
            checked(owner.finish(ticket, Outcome::Submitted))?;
        }
        assert_eq!(owner.submitted_revision(), Some(nz(1)));
        assert_eq!(
            owner.prepare(B, BYTES, &mut [0; BYTES]),
            Err(Error::Identity)
        );
        Ok(())
    })?;
    let inventory = [None, Some(B.boot), None];
    with_inventory(inventory, |registry| {
        let peer = add_peer(registry, 1, &[(1, 0, 1), (1, 1, 3)], 1)?;
        let all = members(&map);
        let mut owner = checked(Owner::new(
            nz(8),
            checked(Inventory::new(&inventory))?,
            &all[2..],
        ))?;
        checked(owner.observe(nz(1), registry, &[peer]))?;
        assert_eq!(
            owner.desired(B.boot),
            Some(Load {
                ingress: 0,
                egress: 1
            })
        );
        for radio in [B, B_SECOND] {
            let ticket = prepare(&mut owner, radio)?;
            checked(owner.finish(ticket, Outcome::Submitted))?;
        }
        assert_eq!(owner.submitted_revision(), Some(nz(1)));
        Ok(())
    })
}

#[test]
fn primary_mark_is_excluded_and_sparse_hardware_link_ids_are_preserved() -> Test {
    with_registry(|registry| {
        let single = add_peer(registry, 1, &[(0, 0, 15)], 15)?;
        let mut owner = make_owner(5)?;
        checked(owner.observe(nz(1), registry, &[single]))?;
        assert_eq!(owner.desired(A.boot), Some(ZERO));
        assert_eq!(
            owner.observe(
                nz(2),
                registry,
                &[Peer {
                    participating: 1 << 15,
                    ..single
                }]
            ),
            Err(Error::Association)
        );
        assert_eq!(owner.desired(A.boot), Some(ZERO));

        // A non-primary record on the primary chip counts once, without
        // any invented transit load. IDs 8 and 15 are real registry links.
        let same_chip = add_peer(registry, 2, &[(1, 0, 15), (1, 1, 8)], 15)?;
        checked(owner.observe(nz(2), registry, &[single, same_chip]))?;
        assert_eq!(
            owner.desired(B.boot),
            Some(Load {
                ingress: 0,
                egress: 1
            })
        );

        // A distant hardware link in the upper half of the 16-bit space
        // contributes to the intermediate chip regardless of its ID.
        let far = add_peer(registry, 3, &[(0, 0, 0), (2, 0, 15)], 0)?;
        checked(owner.observe(nz(3), registry, &[single, same_chip, far]))?;
        assert_eq!(
            owner.desired(A.boot),
            Some(Load {
                ingress: 0,
                egress: 1
            })
        );
        assert_eq!(
            owner.desired(B.boot),
            Some(Load {
                ingress: 1,
                egress: 1
            })
        );
        assert_eq!(owner.desired(C.boot), Some(ZERO));
        Ok(())
    })
}

#[test]
fn each_firmware_profile_preserves_its_distinct_conditional_selector() -> Test {
    with_registry(|registry| {
        let map = services()?;
        let mut all = members(&map);
        all[2].profile = Profile::Wbe14;
        let mut owner = checked(Owner::new(nz(7), checked(Inventory::new(&BOOTS))?, &all))?;
        let a_to_c = add_peer(registry, 1, &[(0, 0, 0), (2, 0, 2)], 0)?;
        let b_to_a = add_peer(registry, 2, &[(1, 0, 1), (0, 0, 0)], 1)?;
        let c_to_b = add_peer(registry, 3, &[(2, 0, 2), (1, 1, 3)], 2)?;
        assert_eq!(owner.desired_profile_word(A.boot), None);
        checked(owner.observe(nz(1), registry, &[a_to_c, b_to_a, c_to_b]))?;
        assert_eq!(owner.desired_profile_word(A.boot), Some(1));
        assert_eq!(owner.desired_profile_word(B.boot), Some(2));
        assert_eq!(owner.desired_profile_word(C.boot), Some(1));
        // Identical count words on either profile, despite distinct selector.
        assert_eq!(prepare(&mut owner, A)?.load, prepare(&mut owner, B)?.load);
        Ok(())
    })
}
