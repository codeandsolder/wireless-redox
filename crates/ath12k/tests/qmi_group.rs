// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ath12k::{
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
        origin: Identity {
            boot: BootIdentity {
                device,
                generation: NonZeroU64::MIN,
            },
            endpoint: Endpoint {
                node: 1,
                port: chip_id as u32,
            },
            incarnation: NonZeroU64::MIN,
        },
        chip_id,
        wsi_index,
        default_radios: NonZeroU8::MIN,
        firmware_mlo: Some(true),
        max_peers: 256,
    }
}

const A: Member = member(NonZeroU64::MIN, 5, 1);
const B: Member = member(NonZeroU64::MIN.saturating_add(1), 7, 0);

#[test]
fn all_current_services_must_register_before_advertisement() -> Result<(), Error> {
    let mut group = Group::new(0, &[A, B], false)?;
    assert_eq!(group.status(), Status::Collecting);
    assert_eq!(group.seal(), Err(Error::Incomplete));
    assert_eq!(
        group.mlo_member(A.origin),
        Err(Error::Inactive(Status::Collecting))
    );
    let observation = group.observe(A.origin, PHY, REGISTERED)?;
    assert_eq!(observation.source, RadioSource::Firmware);
    assert_eq!(observation.board_id, Some(0x1234));
    assert_eq!(group.observe(A.origin, PHY, REGISTERED), Ok(observation));
    assert_eq!(
        group.observe(
            A.origin,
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
        incarnation: B.origin.incarnation.saturating_add(1),
        ..B.origin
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
        group.observe(B.origin, PHY, rejected),
        Err(Error::RegistrationRejected(rejected.result))
    );
    group.observe(B.origin, PHY, REGISTERED)?;
    group.seal()?;
    assert_eq!(group.status(), Status::Ready);
    assert!(group.mlo_member(A.origin)?.is_some());
    assert!(group.mlo_member(B.origin)?.is_some());
    assert_eq!(group.service_lost(stale), Err(Error::UnknownService));
    group.service_lost(A.origin)?;
    assert_eq!(group.status(), Status::Invalidated);
    assert_eq!(
        group.mlo_member(B.origin),
        Err(Error::Inactive(Status::Invalidated))
    );
    assert_eq!(group.seal(), Err(Error::Inactive(Status::Invalidated)));
    Ok(())
}

#[test]
fn profile_fallback_and_image_feature_precedence() -> Result<(), Error> {
    let mut group = Group::new(
        0,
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
    let observation = group.observe(A.origin, missing, REGISTERED)?;
    assert_eq!(observation.source, RadioSource::ProfileMissing);
    assert!(observation.single_chip_mlo);
    group.seal()?;
    assert!(group.mlo_member(A.origin)?.is_some());

    let mut group = Group::new(
        0,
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
    let observation = group.observe(A.origin, failure, REGISTERED)?;
    assert_eq!(
        observation.source,
        RadioSource::ProfileRejected(failure.result)
    );
    assert!(!observation.single_chip_mlo);
    assert_eq!(observation.board_id, None);
    group.seal()?;
    assert_eq!(group.mlo_member(A.origin), Ok(None));
    Ok(())
}

#[test]
fn multi_chip_requires_all_image_features_and_valid_geometry() -> Result<(), Error> {
    for test_mode in [false, true] {
        let mut group = Group::new(
            0,
            &[
                A,
                Member {
                    firmware_mlo: None,
                    ..B
                },
            ],
            test_mode,
        )?;
        group.observe(A.origin, PHY, REGISTERED)?;
        group.observe(B.origin, PHY, REGISTERED)?;
        group.seal()?;
        assert_eq!(group.mlo_member(A.origin), Ok(None));
    }
    let mut group = Group::new(0, &[A, B], false)?;
    group.observe(
        A.origin,
        PhyResponse {
            radios: Some(3),
            ..PHY
        },
        REGISTERED,
    )?;
    group.observe(B.origin, PHY, REGISTERED)?;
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
            &[
                A,
                Member {
                    origin: A.origin,
                    ..B
                }
            ],
            false
        )
        .err(),
        Some(Error::DuplicateDevice)
    );
    assert_eq!(
        Group::new(
            0,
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
    let mut group = Group::new(0, &[Member { wsi_index: 0, ..A }], true)?;
    assert_eq!(
        group.observe(
            A.origin,
            PhyResponse {
                radios: Some(0),
                ..PHY
            },
            REGISTERED
        ),
        Err(Error::ZeroRadios)
    );
    assert_eq!(group.seal(), Err(Error::Incomplete));
    group.observe(A.origin, PHY, REGISTERED)?;
    group.seal()?;
    assert_eq!(group.mlo_member(A.origin), Ok(None));
    Ok(())
}
