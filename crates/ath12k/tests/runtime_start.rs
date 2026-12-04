// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    platform_lifecycle::Inventory,
    runtime_start::{Barrier, Error, Stage},
    transport::BootIdentity,
};

const A: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const B: BootIdentity = BootIdentity {
    device: NonZeroU64::MAX,
    generation: NonZeroU64::MIN,
};
const OLD: BootIdentity = BootIdentity {
    generation: NonZeroU64::MAX,
    ..A
};

#[test]
fn group_requires_all_original_workers_before_publication_and_enablement() -> Result<(), String> {
    let inventory =
        Inventory::new(&[Some(A), None, Some(B)]).map_err(|error| format!("{error:?}"))?;
    let mut cursor = Barrier::new(&inventory);
    assert_eq!(cursor.stage(), Stage::Primed);
    assert_eq!(cursor.observe(OLD, Stage::Bound), Err(Error::UnknownBoot));
    assert_eq!(cursor.observe(B, Stage::Enabled), Err(Error::Stage));
    assert_eq!(cursor.observe(B, Stage::Bound), Ok(false));
    assert_eq!(cursor.observe(B, Stage::Bound), Err(Error::Stage));
    assert_eq!(cursor.observe(B, Stage::Published), Err(Error::Stage));
    assert_eq!(cursor.stage(), Stage::Primed);
    assert_eq!(cursor.observe(A, Stage::Bound), Ok(true));
    assert_eq!(cursor.stage(), Stage::Bound);
    assert_eq!(cursor.observe(A, Stage::Published), Ok(false));
    assert_eq!(cursor.observe(A, Stage::Enabled), Err(Error::Stage));
    assert_eq!(cursor.observe(B, Stage::Published), Ok(true));
    assert_eq!(cursor.stage(), Stage::Published);
    assert_eq!(cursor.observe(B, Stage::Enabled), Ok(false));
    assert_eq!(cursor.observe(A, Stage::Enabled), Ok(true));
    assert_eq!(cursor.stage(), Stage::Enabled);
    assert_eq!(cursor.observe(A, Stage::Enabled), Err(Error::Stage));
    Ok(())
}

#[test]
fn a_single_sparse_device_has_no_fictitious_partners() -> Result<(), String> {
    let inventory = Inventory::new(&[None, None, Some(B)]).map_err(|error| format!("{error:?}"))?;
    let mut cursor = Barrier::new(&inventory);
    assert_eq!(cursor.observe(A, Stage::Bound), Err(Error::UnknownBoot));
    for stage in [Stage::Bound, Stage::Published, Stage::Enabled] {
        assert_eq!(cursor.observe(B, stage), Ok(true));
        assert_eq!(cursor.stage(), stage);
    }
    Ok(())
}
