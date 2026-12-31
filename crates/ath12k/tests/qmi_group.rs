// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ath12k::{
    platform_lifecycle::{Inventory, MAX_DEVICES, Recovery},
    qmi::FirmwareResult,
    qmi_boot::{PhyResponse, RegistrationResponse},
    qmi_group::{Error, Group, Member, RadioSource, Status},
    qmi_host,
    qmi_session::{Endpoint, Identity},
    transport::BootIdentity,
};

const GOOD: FirmwareResult = FirmwareResult {
    result: 0,
    error: 0,
};
const REGISTERED: RegistrationResponse = RegistrationResponse {
    result: GOOD,
    firmware_status: None,
};
const PHY: PhyResponse = PhyResponse {
    result: GOOD,
    radios: Some(1),
    board_id: Some(0x1234),
    single_chip_mlo: Some(1),
};

const fn member(device: NonZeroU64, chip_id: u8, wsi_index: u8) -> Member {
    Member {
        boot: BootIdentity {
            device,
            generation: NonZeroU64::MIN,
        },
        chip_id,
        wsi_index,
        default_radios: NonZeroU8::MIN,
        firmware_mlo: Some(true),
        max_peers: 256,
    }
}

const fn origin(member: Member) -> Identity {
    Identity {
        boot: member.boot,
        endpoint: Endpoint {
            node: 1,
            port: member.chip_id as u32,
        },
        incarnation: NonZeroU64::MIN,
    }
}

fn connected_group(
    id: u8,
    physical: &Inventory,
    members: &[Member],
    test_mode: bool,
) -> Result<Group, Error> {
    let mut group = Group::new(id, physical, members, test_mode)?;
    for &member in members {
        group.connect(origin(member))?;
    }
    Ok(group)
}

const A: Member = member(NonZeroU64::MIN, 5, 1);
const B: Member = member(NonZeroU64::MIN.saturating_add(1), 7, 0);

fn physical(both: bool) -> Result<Inventory, Error> {
    let mut slots = [None; MAX_DEVICES];
    slots[if both { usize::from(A.wsi_index) } else { 0 }] = Some(A.boot);
    if both {
        slots[usize::from(B.wsi_index)] = Some(B.boot);
    }
    Inventory::new(&slots).map_err(|_| Error::InventoryMismatch)
}

#[test]
fn all_current_services_must_register_before_advertisement() -> Result<(), Error> {
    let mut group = connected_group(0, &physical(true)?, &[A, B], false)?;
    assert_eq!(group.status(), Status::Collecting);
    assert_eq!(group.seal(), Err(Error::Incomplete));
    assert_eq!(
        group.mlo_member(origin(A)),
        Err(Error::Inactive(Status::Collecting))
    );
    let observation = group.observe(origin(A), PHY, REGISTERED)?;
    assert_eq!(observation.source, RadioSource::Firmware);
    assert_eq!(observation.board_id, Some(0x1234));
    assert_eq!(group.observe(origin(A), PHY, REGISTERED), Ok(observation));
    assert_eq!(
        group.observe(
            origin(A),
            PhyResponse {
                radios: Some(2),
                ..PHY
            },
            REGISTERED
        ),
        Err(Error::ConflictingObservation)
    );
    assert_eq!(group.seal(), Err(Error::Incomplete));
    let stale = Identity {
        incarnation: origin(B).incarnation.saturating_add(1),
        ..origin(B)
    };
    assert_eq!(
        group.observe(stale, PHY, REGISTERED),
        Err(Error::UnknownService)
    );
    let rejected = RegistrationResponse {
        result: FirmwareResult {
            result: 1,
            error: 2,
        },
        ..REGISTERED
    };
    assert_eq!(
        group.observe(origin(B), PHY, rejected),
        Err(Error::RegistrationRejected(rejected.result))
    );
    group.observe(origin(B), PHY, REGISTERED)?;
    group.seal()?;
    assert_eq!(group.status(), Status::Ready);
    assert!(group.mlo_member(origin(A))?.is_some());
    assert!(group.mlo_member(origin(B))?.is_some());
    assert_eq!(group.service_lost(stale), Err(Error::UnknownService));
    group.service_lost(origin(A))?;
    assert_eq!(group.status(), Status::Invalidated);
    assert_eq!(
        group.mlo_member(origin(B)),
        Err(Error::Inactive(Status::Invalidated))
    );
    assert_eq!(group.seal(), Err(Error::Inactive(Status::Invalidated)));
    Ok(())
}

#[test]
fn profile_fallback_and_image_feature_precedence() -> Result<(), Error> {
    let mut group = connected_group(
        0,
        &physical(false)?,
        &[Member {
            wsi_index: 0,
            firmware_mlo: None,
            ..A
        }],
        false,
    )?;
    let missing = PhyResponse {
        radios: None,
        ..PHY
    };
    let observation = group.observe(origin(A), missing, REGISTERED)?;
    assert_eq!(observation.source, RadioSource::ProfileMissing);
    assert!(observation.single_chip_mlo);
    group.seal()?;
    assert!(group.mlo_member(origin(A))?.is_some());

    let mut group = connected_group(
        0,
        &physical(false)?,
        &[Member {
            wsi_index: 0,
            firmware_mlo: Some(false),
            ..A
        }],
        false,
    )?;
    let failure = PhyResponse {
        result: FirmwareResult {
            result: 1,
            error: 94,
        },
        ..PHY
    };
    let observation = group.observe(origin(A), failure, REGISTERED)?;
    assert_eq!(
        observation.source,
        RadioSource::ProfileRejected(failure.result)
    );
    assert!(!observation.single_chip_mlo);
    assert_eq!(observation.board_id, None);
    group.seal()?;
    assert_eq!(group.mlo_member(origin(A)), Ok(None));
    Ok(())
}

#[test]
fn multi_chip_absent_manifest_is_neutral_but_explicit_veto_and_geometry_matter() -> Result<(), Error>
{
    for test_mode in [false, true] {
        let mut group = connected_group(
            0,
            &physical(true)?,
            &[
                A,
                Member {
                    firmware_mlo: None,
                    ..B
                },
            ],
            test_mode,
        )?;
        group.observe(origin(A), PHY, REGISTERED)?;
        group.observe(origin(B), PHY, REGISTERED)?;
        group.seal()?;
        assert_eq!(group.mlo_member(origin(A))?.is_some(), !test_mode);
    }
    let mut group = connected_group(
        0,
        &physical(true)?,
        &[
            A,
            Member {
                firmware_mlo: Some(false),
                ..B
            },
        ],
        false,
    )?;
    group.observe(origin(A), PHY, REGISTERED)?;
    group.observe(origin(B), PHY, REGISTERED)?;
    group.seal()?;
    assert_eq!(group.mlo_member(origin(A)), Ok(None));
    let mut group = connected_group(0, &physical(true)?, &[A, B], false)?;
    group.observe(
        origin(A),
        PhyResponse {
            radios: Some(3),
            ..PHY
        },
        REGISTERED,
    )?;
    group.observe(origin(B), PHY, REGISTERED)?;
    assert_eq!(
        group.seal(),
        Err(Error::Topology(qmi_host::Error::InvalidRadioCount(3)))
    );
    assert_eq!(group.status(), Status::Collecting);
    Ok(())
}

#[test]
fn inventory_rejects_duplicate_devices_and_zero_phy() -> Result<(), Error> {
    assert_eq!(
        Group::new(
            0,
            &physical(true)?,
            &[A, Member { boot: A.boot, ..B }],
            false
        )
        .err(),
        Some(Error::InventoryMismatch)
    );
    assert_eq!(
        Group::new(
            0,
            &physical(true)?,
            &[
                A,
                Member {
                    chip_id: A.chip_id,
                    ..B
                }
            ],
            false
        )
        .err(),
        Some(Error::Topology(qmi_host::Error::DuplicateChip(5)))
    );
    assert_eq!(
        Group::new(
            0,
            &physical(true)?,
            &[
                A,
                Member {
                    wsi_index: A.wsi_index,
                    ..B
                }
            ],
            false
        )
        .err(),
        Some(Error::Topology(qmi_host::Error::DuplicateWsi(1)))
    );
    let mut group = connected_group(0, &physical(false)?, &[Member { wsi_index: 0, ..A }], true)?;
    assert_eq!(
        group.observe(
            origin(A),
            PhyResponse {
                radios: Some(0),
                ..PHY
            },
            REGISTERED
        ),
        Err(Error::ZeroRadios)
    );
    assert_eq!(group.seal(), Err(Error::Incomplete));
    group.observe(origin(A), PHY, REGISTERED)?;
    group.seal()?;
    assert_eq!(group.mlo_member(origin(A)), Ok(None));
    Ok(())
}

#[test]
fn discovery_and_recovery_share_the_complete_wsi_inventory() -> Result<(), Error> {
    let physical = physical(true)?;
    let missing = Member { wsi_index: 0, ..A };
    assert_eq!(
        Group::new(0, &physical, &[missing], false).err(),
        Some(Error::InventoryMismatch)
    );
    let stale = Member {
        boot: BootIdentity {
            generation: NonZeroU64::MIN.saturating_add(1),
            ..B.boot
        },
        ..B
    };
    assert_eq!(
        Group::new(0, &physical, &[A, stale], false).err(),
        Some(Error::InventoryMismatch)
    );
    let swapped = Member { boot: A.boot, ..B };
    assert_eq!(
        Group::new(
            0,
            &physical,
            &[Member { boot: B.boot, ..A }, swapped],
            false
        )
        .err(),
        Some(Error::InventoryMismatch)
    );
    let invalid = Member {
        wsi_index: u8::MAX,
        ..B
    };
    assert_eq!(
        Group::new(0, &physical, &[A, invalid], false).err(),
        Some(Error::Topology(qmi_host::Error::InvalidWsi(u8::MAX)))
    );
    let mut group = connected_group(0, &physical, &[B, A], false)?;
    assert_eq!(group.inventory(), &physical);
    group.service_lost(origin(B))?;
    let recovery: Recovery = group.begin_recovery();
    assert_eq!(recovery.inventory(), &physical);
    assert_eq!(recovery.inventory().device_index(A.boot), Some(A.wsi_index));
    assert_eq!(recovery.inventory().device_index(B.boot), Some(B.wsi_index));
    Ok(())
}

#[test]
fn discovery_can_arrive_in_any_order_but_never_replace_a_service() -> Result<(), Error> {
    let physical = physical(true)?;
    let mut group = Group::new(0, &physical, &[A, B], false)?;
    assert_eq!(
        group.observe(origin(A), PHY, REGISTERED),
        Err(Error::UnknownService)
    );
    group.connect(origin(B))?;
    group.observe(origin(B), PHY, REGISTERED)?;
    assert_eq!(group.seal(), Err(Error::Incomplete));
    let replacement = Identity {
        incarnation: NonZeroU64::MIN.saturating_add(1),
        ..origin(B)
    };
    assert_eq!(group.connect(replacement), Err(Error::ConflictingService));
    assert_eq!(group.service_lost(replacement), Err(Error::UnknownService));
    group.connect(origin(A))?;
    group.observe(origin(A), PHY, REGISTERED)?;
    group.seal()?;
    assert_eq!(
        group.connect(origin(A)),
        Err(Error::Inactive(Status::Ready))
    );
    Ok(())
}

#[test]
fn physical_failure_before_discovery_invalidates_entire_group_once() -> Result<(), Error> {
    let mut group = Group::new(0, &physical(true)?, &[A, B], false)?;
    group.connect(origin(A))?;
    assert_eq!(group.invalidate(B.boot), Ok(true));
    assert_eq!(group.invalidate(A.boot), Ok(false));
    assert_eq!(
        group.connect(origin(B)),
        Err(Error::Inactive(Status::Invalidated))
    );
    assert_eq!(group.seal(), Err(Error::Inactive(Status::Invalidated)));
    let stale = BootIdentity {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..A.boot
    };
    assert_eq!(group.invalidate(stale), Err(Error::UnknownService));
    Ok(())
}

#[test]
fn wave7_stock_group_advertises_mlo_without_api2_manifest() -> Result<(), Error> {
    let a = Member {
        firmware_mlo: None,
        ..A
    };
    let b = Member {
        firmware_mlo: None,
        ..B
    };
    let mut group = Group::new(0, &physical(true)?, &[a, b], false)?;
    assert_eq!(group.check_image(a.boot, None), Ok(()));
    assert_eq!(
        group.check_image(b.boot, Some(false)),
        Err(Error::ConflictingObservation)
    );
    group.connect(origin(a))?;
    group.connect(origin(b))?;
    group.observe(origin(a), PHY, REGISTERED)?;
    group.observe(origin(b), PHY, REGISTERED)?;
    group.seal()?;
    assert!(group.mlo_member(origin(a))?.is_some());
    assert!(group.mlo_member(origin(b))?.is_some());
    Ok(())
}

#[test]
fn hardware_setup_uses_sealed_qmi_link_inventory_and_mode() -> Result<(), String> {
    use wireless_ath12k::{transport::Radio, wmi_mlo_setup::Phase};
    for test_mode in [false, true] {
        let map_err = |error| format!("{error:?}");
        let physical = physical(true).map_err(map_err)?;
        let mut group = connected_group(7, &physical, &[A, B], test_mode).map_err(map_err)?;
        assert!(group.mlo_startup().is_err());
        group.observe(origin(A), PHY, REGISTERED).map_err(map_err)?;
        group.observe(origin(B), PHY, REGISTERED).map_err(map_err)?;
        group.seal().map_err(map_err)?;
        let setup = group.mlo_startup().map_err(map_err)?;
        if test_mode {
            assert!(setup.is_none());
            continue;
        }
        let mut setup = setup.ok_or("MLO cohort")?;
        let radio_a = Radio {
            boot: A.boot,
            firmware_pdev: 42,
        };
        let radio_b = Radio {
            boot: B.boot,
            firmware_pdev: 21,
        };
        assert_eq!(setup.phase(), Phase::Discover);
        assert!(setup.observe(radio_a, 0).is_err());
        setup.observe(radio_a, 1).map_err(|e| format!("{e:?}"))?;
        assert!(setup.command(A.boot).is_err());
        setup.observe(radio_b, 0).map_err(|e| format!("{e:?}"))?;
        let mut output = [0; 32];
        let command = setup.command(A.boot).map_err(|e| format!("{e:?}"))?;
        let len = command.encode(&mut output);
        assert_eq!(
            &output[..len],
            &[
                2, 128, 4, 0, 8, 0, 201, 3, 7, 0, 0, 0, 42, 0, 0, 0, 4, 0, 16, 0, 0, 0, 0, 0
            ]
        );
        assert_eq!(setup.phase(), Phase::Setup);
        assert!(setup.ready(A.boot).is_err());
    }
    Ok(())
}

#[test]
fn multi_chip_hardware_setup_rejects_unsupported_radio_geometry() -> Result<(), Error> {
    let physical = physical(true)?;
    let mut group = connected_group(7, &physical, &[A, B], false)?;
    group.observe(
        origin(A),
        PhyResponse {
            radios: Some(2),
            ..PHY
        },
        REGISTERED,
    )?;
    group.observe(origin(B), PHY, REGISTERED)?;
    group.seal()?;
    // The QMI advertisement can represent this geometry, but a driver
    // selecting one radio per physical device cannot mint a partial
    // MLO setup group or silently treat it as disabled.
    assert!(matches!(group.mlo_startup(), Err(Error::InventoryMismatch)));
    assert!(matches!(group.mlo_startup(), Err(Error::InventoryMismatch)));

    let mut disabled = connected_group(7, &physical, &[A, B], true)?;
    disabled.observe(
        origin(A),
        PhyResponse {
            radios: Some(2),
            ..PHY
        },
        REGISTERED,
    )?;
    disabled.observe(origin(B), PHY, REGISTERED)?;
    disabled.seal()?;
    assert!(disabled.mlo_startup()?.is_none());
    Ok(())
}
