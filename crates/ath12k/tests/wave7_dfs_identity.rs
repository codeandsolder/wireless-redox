// SPDX-License-Identifier: GPL-2.0-only
//! Portable behavior tests for the actual kernel adapter's factory key parser.

#[expect(
    clippy::redundant_pub_crate,
    reason = "shared kernel adapter requires restricted visibility under unreachable_pub"
)]
#[path = "../../../kernel/adapter/wave7_dfs_identity_key.rs"]
mod identity;

use identity::FactoryIdentity;

const BOARD: [u8; 12] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x11, 0x22, 0x33, 0x44, 0x56,
];

#[test]
fn factory_record_maps_distinct_physical_radios_without_runtime_inputs() -> Result<(), &'static str>
{
    let identity = FactoryIdentity::from_factory_record(BOARD).ok_or("factory record")?;
    assert_eq!(
        identity.ipq5332_key(),
        [
            0x57, 0x37, 1, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0x11, 0x22, 0x33, 0x44, 0x56
        ]
    );
    assert_eq!(
        identity.qcn6432_key(),
        [
            0x57, 0x37, 1, 1, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0x11, 0x22, 0x33, 0x44, 0x56
        ]
    );
    let mut other = BOARD;
    other[11] = 0x57;
    let other = FactoryIdentity::from_factory_record(other).ok_or("second board")?;
    assert_ne!(other.ipq5332_key(), identity.ipq5332_key());
    assert_ne!(other.qcn6432_key(), identity.qcn6432_key());
    Ok(())
}

#[test]
fn damaged_or_nonunique_factory_records_do_not_create_identity() {
    for index in [0, 6] {
        let mut bad = BOARD;
        bad[index] = 1;
        assert!(FactoryIdentity::from_factory_record(bad).is_none());
        bad[index] = 2;
        assert!(FactoryIdentity::from_factory_record(bad).is_none());
        bad[index..index + 6].fill(0);
        assert!(FactoryIdentity::from_factory_record(bad).is_none());
        bad[index..index + 6].fill(0xff);
        assert!(FactoryIdentity::from_factory_record(bad).is_none());
    }
    let mut duplicate = BOARD;
    duplicate[..6].copy_from_slice(&BOARD[6..]);
    assert!(FactoryIdentity::from_factory_record(duplicate).is_none());
    assert!(FactoryIdentity::from_factory_record([0; 12]).is_none());
}
