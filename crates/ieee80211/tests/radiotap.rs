// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::radiotap::{Ampdu, Channel, Eht, Extent, Fields, Phy};

#[test]
fn ht_alignment_and_exact_prefix() -> Result<(), String> {
    let fields = Fields {
        tsft: Some(0x0123_4567_89ab_cdef),
        flags: Some(0x50),
        channel: Some(Channel {
            mhz: 2412,
            flags: 0x480,
        }),
        signal_dbm: Some(-42),
        ampdu: Some(Ampdu {
            reference: 0x1234_5678,
            flags: 0x20,
            crc: 0xa5,
        }),
        phy: Phy::Ht([0x17, 0x15, 15]),
    };
    let mut buffer = [0xaa; 64];
    let expected = [
        0, 0, 36, 0, 0x2b, 0, 0x18, 0, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0x50, 0,
        0x6c, 0x09, 0x80, 0x04, 0xd6, 0x17, 0x15, 15, 0, 0, 0x78, 0x56, 0x34, 0x12, 0x20, 0, 0xa5,
        0,
    ];
    // A deliberately misaligned output pointer must produce identical bytes.
    assert_eq!(
        fields
            .encode(&mut buffer[1..])
            .map_err(|e| format!("{e:?}"))?,
        expected
    );
    assert_eq!(buffer[0], 0xaa);
    assert_eq!(buffer[37], 0xaa);
    for length in 0..expected.len() {
        assert_eq!(fields.encode(&mut buffer[..length]), Err(Extent));
    }
    Ok(())
}

#[test]
fn vht_and_he_field_order() -> Result<(), String> {
    let mut bytes = [0xcc; 48];
    let vht = Fields {
        flags: Some(0),
        ampdu: Some(Ampdu {
            reference: 1,
            flags: 0,
            crc: 0,
        }),
        phy: Phy::Vht {
            known: 0x45,
            flags: 5,
            bandwidth: 11,
            mcs_nss: [0x92, 0, 0, 0],
            coding: 1,
            group: 0,
            aid: 0,
        },
        ..Fields::default()
    };
    assert_eq!(
        vht.encode(&mut bytes).map_err(|e| format!("{e:?}"))?,
        [
            0, 0, 32, 0, 2, 0, 0x30, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x45, 0, 5, 11, 0x92,
            0, 0, 0, 1, 0, 0, 0,
        ]
    );
    let he = Fields {
        signal_dbm: Some(-1),
        phy: Phy::He {
            data: [1, 2, 3, 4, 5, 6],
            mu: Some([0x5a; 12]),
        },
        ..Fields::default()
    };
    assert_eq!(
        he.encode(&mut bytes).map_err(|e| format!("{e:?}"))?,
        [
            0, 0, 34, 0, 0x20, 0, 0x80, 1, 0xff, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0, 0x5a, 0x5a,
            0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a, 0x5a
        ]
    );
    Ok(())
}

#[test]
fn variable_eht_users_and_tlv_alignment() -> Result<(), String> {
    let mut bytes = [0xff; 128];
    let fields = Fields {
        flags: Some(0),
        phy: Phy::Eht {
            usig: Some([0x1234, 0xabcd, u32::MAX]),
            eht: Some(Eht {
                known: 0x14,
                data: [0x1122_3344; 9],
                users: &[0x1122, 0x3344, 0x5566],
            }),
        },
        ..Fields::default()
    };
    let result = fields.encode(&mut bytes).map_err(|e| format!("{e:?}"))?;
    assert_eq!(result.len(), 84);
    assert_eq!(result[..12], [0, 0, 84, 0, 2, 0, 0, 0x10, 0, 0, 0, 0]);
    assert_eq!(
        result[12..28],
        [
            33, 0, 12, 0, 0x34, 0x12, 0, 0, 0xcd, 0xab, 0, 0, 0xff, 0xff, 0xff, 0xff
        ]
    );
    assert_eq!(result[28..36], [34, 0, 52, 0, 0x14, 0, 0, 0]);
    assert_eq!(result[36..40], [0x44, 0x33, 0x22, 0x11]);
    assert_eq!(
        result[72..],
        [0x22, 0x11, 0, 0, 0x44, 0x33, 0, 0, 0x66, 0x55, 0, 0]
    );
    let users = vec![0; 16_384];
    let overlong = Fields {
        phy: Phy::Eht {
            usig: None,
            eht: Some(Eht {
                known: 0,
                data: [0; 9],
                users: &users,
            }),
        },
        ..Fields::default()
    };
    let mut large = vec![0; 70_000];
    assert_eq!(overlong.encode(&mut large), Err(Extent));
    Ok(())
}
