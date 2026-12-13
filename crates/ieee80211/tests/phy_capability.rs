// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::phy::capability::{Eht, He};

const HE: He = He {
    mac: [0; 6],
    phy: [0; 11],
    mcs: [0; 12],
    ppe: [0; 25],
    six_ghz: [0; 2],
};
const EHT: Eht = Eht {
    mac: [0; 2],
    phy: [0; 9],
    mcs: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99],
    ppe: [0; 32],
};

#[test]
fn eht_mcs_advertisement_has_role_and_channel_specific_wire_extent() {
    assert_eq!(EHT.mcs_bytes(&HE, true), &[0x11, 0x22, 0x33]);
    assert_eq!(EHT.mcs_bytes(&HE, false), &[0x11, 0x22, 0x33, 0x44]);

    let mut he = HE;
    for width_bits in [2, 4] {
        he.phy[0] = width_bits;
        assert_eq!(EHT.mcs_bytes(&he, false), &[0x11, 0x22, 0x33]);
    }
    he.phy[0] = 0x0c;
    assert_eq!(
        EHT.mcs_bytes(&he, true),
        &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
    );
    let mut eht = EHT;
    eht.phy[0] = 2;
    assert_eq!(
        eht.mcs_bytes(&he, false),
        &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99]
    );
}

#[test]
fn eht_ppe_advertisement_excludes_storage_padding_and_rejects_truncation() {
    let mut eht = EHT;
    // Two spatial streams, two RU indices, four packed threshold pairs.
    eht.ppe[..5].copy_from_slice(&[0x51, 0x80, 0x23, 0x45, 0x01]);
    assert_eq!(eht.ppe_bytes(), Some(&[][..]));
    eht.phy[5] = 8;
    assert_eq!(eht.ppe_bytes(), Some(&[0x51, 0x80, 0x23, 0x45, 0x01][..]));

    // Eight streams, five RU indices: 249 bits, exactly 32 storage bytes.
    eht.ppe[..2].copy_from_slice(&[0xf7, 0x01]);
    assert_eq!(eht.ppe_bytes().map(<[u8]>::len), Some(32));
    // Nine streams and all five RU indices cannot fit.
    eht.ppe[0] = 0xf8;
    assert_eq!(eht.ppe_bytes(), None);
}
