// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    platform_group::{Assembly, Binding, Error, Node, NodeId, Topology},
    qmi_group,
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
        chip: node.chip,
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
    group.admit(second)?;
    assert_eq!(group.plan().err(), Some(Error::Incomplete));
    assert_eq!(group.admit(second), Err(Error::Occupied));
    assert_eq!(
        group.admit(Binding {
            boot: second.boot,
            ..first
        }),
        Err(Error::Occupied)
    );
    group.admit(first)?;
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
