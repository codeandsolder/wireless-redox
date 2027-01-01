// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    platform_group::{Assembly, Binding, Error, Node, NodeId, Topology},
    qmi_group,
    radio_profile::Wave7Rf,
    transport::BootIdentity,
};

const A: NodeId = NodeId(NonZeroU64::MIN);
const B: NodeId = NodeId(NonZeroU64::MIN.saturating_add(1));
const C: NodeId = NodeId(NonZeroU64::MIN.saturating_add(2));
const N0: Node = Node {
    id: A,
    chip: Chip::Ipq5332,
    next: Some(B),
    previous: Some(C),
    controller: true,
};
const N1: Node = Node {
    id: B,
    chip: Chip::Qcn6432,
    next: Some(C),
    previous: Some(A),
    controller: false,
};
const N2: Node = Node {
    id: C,
    chip: Chip::Qcn6432,
    next: Some(A),
    previous: Some(B),
    controller: false,
};
const WAVE0: Node = Node {
    previous: Some(B),
    ..N0
};
const WAVE1: Node = Node {
    next: Some(A),
    ..N1
};

const fn binding(node: Node, device: NonZeroU64, mlo: Option<bool>) -> Binding {
    Binding {
        node: node.id,
        rf: match node.chip {
            Chip::Ipq5332 => Wave7Rf::Integrated,
            Chip::Qcn6432 => Wave7Rf::External5,
        },
        boot: BootIdentity {
            device,
            generation: NonZeroU64::MIN,
        },
        firmware_mlo: mlo,
    }
}

#[test]
fn actual_wave7_ring_is_independent_of_probe_order() -> Result<(), Error> {
    let order = Topology::new(&[WAVE1, WAVE0])?;
    assert_eq!(order, Topology::new(&[WAVE0, WAVE1])?);
    let mut group = Assembly::new(order);
    let first = binding(WAVE0, NonZeroU64::MIN.saturating_add(7), None);
    let second = binding(WAVE1, NonZeroU64::MIN, Some(true));
    group.admit(second, &mut Some(()))?;
    assert_eq!(group.plan().err(), Some(Error::Incomplete));
    assert_eq!(group.admit(second, &mut Some(())), Err(Error::Occupied));
    assert_eq!(
        group.admit(
            Binding {
                boot: second.boot,
                ..first
            },
            &mut Some(())
        ),
        Err(Error::Occupied)
    );
    group.admit(first, &mut Some(()))?;
    let plan = group.plan()?;
    assert_eq!(plan.inventory().device_index(first.boot), Some(0));
    assert_eq!(plan.inventory().device_index(second.boot), Some(1));
    let members: Vec<_> = plan.members().collect();
    assert_eq!(
        members
            .iter()
            .map(|m| (
                m.chip_id,
                m.wsi_index,
                m.default_radios.get(),
                m.max_peers,
                m.firmware_mlo
            ))
            .collect::<Vec<_>>(),
        vec![(0, 0, 1, 256, None), (1, 1, 1, 256, Some(true))]
    );
    assert!(qmi_group::Group::new(0, plan.inventory(), &members, false).is_ok());
    assert_eq!(
        group.withdraw(Binding {
            firmware_mlo: Some(false),
            ..first
        }),
        Err(Error::Foreign)
    );
    group.withdraw(first)?;
    assert_eq!(group.plan().err(), Some(Error::Incomplete));
    Ok(())
}

#[test]
fn wave7_physical_backend_accepts_only_its_original_qualified_ring() -> Result<(), Error> {
    assert!(Topology::new(&[WAVE0, WAVE1])?.wave7_pair());
    assert!(Topology::new(&[WAVE1, WAVE0])?.wave7_pair());
    assert!(
        !Topology::new(&[Node {
            next: None,
            previous: None,
            ..WAVE0
        }])?
        .wave7_pair()
    );
    assert!(!Topology::new(&[N0, N1, N2])?.wave7_pair());
    // Valid generic ring, but the wrong controller for this board.
    assert!(
        !Topology::new(&[
            Node {
                controller: false,
                ..WAVE0
            },
            Node {
                controller: true,
                ..WAVE1
            },
        ])?
        .wave7_pair()
    );
    // Valid generic ring with two devices of the same chip family.
    assert!(
        !Topology::new(&[
            WAVE0,
            Node {
                chip: Chip::Ipq5332,
                ..WAVE1
            }
        ])?
        .wave7_pair()
    );
    Ok(())
}

#[test]
fn every_three_node_permutation_has_identical_slots() -> Result<(), Error> {
    let canonical = Topology::new(&[N0, N1, N2])?;
    for nodes in [
        [N0, N2, N1],
        [N1, N0, N2],
        [N1, N2, N0],
        [N2, N0, N1],
        [N2, N1, N0],
    ] {
        assert_eq!(Topology::new(&nodes)?, canonical);
    }
    assert_eq!(canonical.nodes().collect::<Vec<_>>(), vec![N0, N1, N2]);
    Ok(())
}

#[test]
fn malformed_explicit_topology_never_falls_back_to_singleton() {
    assert_eq!(Topology::new(&[]), Err(Error::Count));
    assert_eq!(Topology::new(&[N0, N0]), Err(Error::Duplicate));
    assert_eq!(Topology::new(&[WAVE0]), Err(Error::Edge));
    assert_eq!(
        Topology::new(&[
            WAVE0,
            Node {
                controller: true,
                ..WAVE1
            }
        ]),
        Err(Error::Controller)
    );
    assert_eq!(
        Topology::new(&[
            Node {
                controller: false,
                ..WAVE0
            },
            WAVE1
        ]),
        Err(Error::Controller)
    );
    assert_eq!(
        Topology::new(&[
            WAVE0,
            Node {
                previous: Some(C),
                ..WAVE1
            }
        ]),
        Err(Error::Edge)
    );
    assert_eq!(Topology::new(&[WAVE0, WAVE1, N2]), Err(Error::Edge));
    assert_eq!(
        Topology::new(&[
            Node {
                next: Some(A),
                previous: Some(A),
                ..N0
            },
            WAVE1
        ]),
        Err(Error::Edge)
    );
    assert!(
        Topology::new(&[Node {
            next: None,
            previous: None,
            controller: false,
            ..N0
        }])
        .is_ok()
    );
}

#[test]
fn seal_transfers_exact_resources_in_physical_order() -> Result<(), Error> {
    let order = Topology::new(&[WAVE1, WAVE0])?;
    let first = binding(WAVE0, NonZeroU64::MIN.saturating_add(7), None);
    let second = binding(WAVE1, NonZeroU64::MIN, Some(true));
    let mut group = Assembly::new(order);
    let mut a = Some(String::from("IPQ5332 owner"));
    let mut b = Some(String::from("QCN6432 owner"));
    let a_address = a.as_ref().map(|owner| owner.as_ptr());
    let b_address = b.as_ref().map(|owner| owner.as_ptr());

    assert_eq!(group.seal().err(), Some(Error::Incomplete));
    group.admit(second, &mut b)?;
    assert!(b.is_none());
    assert_eq!(group.seal().err(), Some(Error::Incomplete));
    assert_eq!(group.owners().map(|owner| owner.as_ptr()).next(), b_address);
    assert_eq!(group.admit(second, &mut a), Err(Error::Occupied));
    assert_eq!(a.as_ref().map(|owner| owner.as_ptr()), a_address);
    assert_eq!(
        group.admit(
            Binding {
                rf: Wave7Rf::External5,
                ..first
            },
            &mut a
        ),
        Err(Error::Foreign)
    );
    assert_eq!(a.as_ref().map(|owner| owner.as_ptr()), a_address);
    assert_eq!(group.admit(first, &mut None), Err(Error::MissingOwner));

    group.admit(first, &mut a)?;
    assert!(a.is_none());
    assert_eq!(
        group
            .owners()
            .map(|owner| owner.as_ptr())
            .collect::<Vec<_>>(),
        [
            a_address.ok_or(Error::MissingOwner)?,
            b_address.ok_or(Error::MissingOwner)?
        ]
    );
    for owner in group.owners_mut() {
        owner.make_ascii_uppercase();
    }
    let (plan, owners) = group.seal()?;
    assert_eq!(plan.inventory().device_index(first.boot), Some(0));
    assert_eq!(plan.inventory().device_index(second.boot), Some(1));
    assert_eq!(owners[0].as_ref().map(|owner| owner.as_ptr()), a_address);
    assert_eq!(owners[1].as_ref().map(|owner| owner.as_ptr()), b_address);
    assert_eq!(owners[0].as_deref(), Some("IPQ5332 OWNER"));
    assert_eq!(owners[1].as_deref(), Some("QCN6432 OWNER"));
    assert!(owners[2..].iter().all(Option::is_none));
    assert_eq!(group.owners().count(), 0);
    assert_eq!(group.seal().err(), Some(Error::Incomplete));
    Ok(())
}

#[test]
fn stale_withdraw_cannot_retire_replacement_owner() -> Result<(), Error> {
    let order = Topology::new(&[WAVE0, WAVE1])?;
    let first = binding(WAVE0, NonZeroU64::MIN, None);
    let replacement = Binding {
        boot: BootIdentity {
            generation: first.boot.generation.saturating_add(1),
            ..first.boot
        },
        ..first
    };
    let second = binding(WAVE1, NonZeroU64::MIN.saturating_add(1), None);
    let mut group = Assembly::new(order);
    group.admit(first, &mut Some(String::from("old")))?;
    group.admit(second, &mut Some(String::from("peer")))?;
    assert_eq!(group.withdraw(first)?, "old");
    group.admit(replacement, &mut Some(String::from("new")))?;
    assert_eq!(group.withdraw(first), Err(Error::Foreign));
    let (plan, owners) = group.seal()?;
    assert_eq!(plan.inventory().device_index(first.boot), None);
    assert_eq!(plan.inventory().device_index(replacement.boot), Some(0));
    assert_eq!(owners[0].as_deref(), Some("new"));
    assert_eq!(owners[1].as_deref(), Some("peer"));
    Ok(())
}

#[test]
fn callback_inventory_precedes_linux_bind_commit() -> Result<(), Error> {
    use wireless_ath12k::platform_group::{Bindings, ProbeState::*};
    let mut group = Bindings::new(Topology::new(&[WAVE1, WAVE0])?);
    group.admit(binding(WAVE1, NonZeroU64::MIN, Some(true)))?;
    assert_eq!(group.probes_complete(|_| Bound), Err(Error::Closed));
    group.admit(binding(WAVE0, NonZeroU64::MIN.saturating_add(1), None))?;
    let mut seen = Vec::new();
    assert!(!group.probes_complete(|slot| {
        seen.push(slot);
        if slot == 1 { Busy } else { Bound }
    })?);
    assert_eq!(seen, [0, 1]);
    assert!(!group.probes_complete(|slot| if slot == 0 { Busy } else { Bound })?);
    assert_eq!(
        group.probes_complete(|slot| if slot == 0 { Busy } else { Detached }),
        Err(Error::MissingOwner)
    );
    assert!(group.probes_complete(|_| Bound)?);
    group.close();
    assert_eq!(group.probes_complete(|_| Bound), Err(Error::Closed));
    Ok(())
}

#[test]
fn callback_leases_survive_the_hardware_owner() -> Result<(), Error> {
    use wireless_ath12k::platform_group::{BindingPhase, Bindings};
    let topology = Topology::new(&[WAVE1, WAVE0])?;
    let first = binding(WAVE0, NonZeroU64::MIN, None);
    let second = binding(WAVE1, NonZeroU64::MIN.saturating_add(1), Some(true));
    let mut callbacks = Bindings::new(topology);
    assert_eq!(callbacks.admit(second)?, None);
    assert_eq!(callbacks.running(), Err(Error::Closed));
    assert_eq!(callbacks.admit(second), Err(Error::Occupied));
    let inventory = callbacks.admit(first)?.ok_or(Error::Incomplete)?;
    assert_eq!(inventory.device_index(first.boot), Some(0));
    assert_eq!(inventory.device_index(second.boot), Some(1));
    callbacks.running()?;
    callbacks.close();
    assert_eq!(callbacks.phase(), BindingPhase::Closing);
    assert_eq!(callbacks.detach(first), Err(Error::Closed));
    callbacks.finish(false)?;
    callbacks.detach(second)?;
    assert!(!callbacks.reapable());
    assert_eq!(callbacks.admit(second), Err(Error::Closed));
    assert_eq!(callbacks.detach(second), Err(Error::Foreign));
    callbacks.detach(first)?;
    assert!(callbacks.reapable());
    Ok(())
}

#[test]
fn incomplete_remove_and_failed_unbind_never_reopen() -> Result<(), Error> {
    use wireless_ath12k::platform_group::{BindingPhase, Bindings};
    let topology = Topology::new(&[WAVE0, WAVE1])?;
    let first = binding(WAVE0, NonZeroU64::MIN, None);
    let second = binding(WAVE1, NonZeroU64::MIN.saturating_add(1), None);
    for quarantine in [false, true] {
        let mut callbacks = Bindings::new(topology);
        callbacks.admit(first)?;
        callbacks.close();
        assert_eq!(callbacks.admit(second), Err(Error::Closed));
        callbacks.finish(quarantine)?;
        callbacks.close();
        assert_eq!(callbacks.finish(false), Err(Error::Closed));
        assert_eq!(
            callbacks.phase(),
            if quarantine {
                BindingPhase::Quarantined
            } else {
                BindingPhase::Retired
            }
        );
        callbacks.detach(first)?;
        assert_eq!(callbacks.reapable(), !quarantine);
    }
    Ok(())
}

#[test]
fn rf_selection_is_part_of_the_original_boot_binding() -> Result<(), Error> {
    use wireless_ath12k::platform_group::Bindings;

    let order = Topology::new(&[WAVE0, WAVE1])?;
    let integrated = binding(WAVE0, NonZeroU64::MIN, None);
    let five = binding(WAVE1, NonZeroU64::MIN.saturating_add(1), None);
    let six = Binding {
        rf: Wave7Rf::External6,
        ..five
    };
    let mut group = Assembly::new(order);
    let mut callbacks = Bindings::new(order);
    group.admit(integrated, &mut Some(0))?;
    group.admit(five, &mut Some(1))?;
    callbacks.admit(integrated)?;
    callbacks.admit(five)?;
    assert!(!callbacks.contains(six));
    assert_eq!(group.withdraw(six), Err(Error::Foreign));
    assert_eq!(group.withdraw(five)?, 1);
    let replacement = Binding {
        boot: BootIdentity {
            generation: five.boot.generation.saturating_add(1),
            ..five.boot
        },
        ..six
    };
    group.admit(replacement, &mut Some(2))?;
    let (plan, owners) = group.seal()?;
    assert_eq!(plan.inventory().device_index(five.boot), None);
    assert_eq!(plan.inventory().device_index(replacement.boot), Some(1));
    assert_eq!(owners[1], Some(2));
    Ok(())
}
