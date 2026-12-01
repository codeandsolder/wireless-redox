// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::rx_compact::{DESCRIPTOR_BYTES, Error, Metadata};

#[test]
fn every_prefix_truncation_and_missing_done_are_rejected() -> Result<(), String> {
    let first = [0; DESCRIPTOR_BYTES];
    let mut last = first;
    assert_eq!(Metadata::decode(&first, &last), Err(Error::Incomplete));
    last[47] = 128;
    for len in 0..DESCRIPTOR_BYTES {
        assert_eq!(
            Metadata::decode(&first[..len], &last),
            Err(Error::Truncated)
        );
        assert_eq!(
            Metadata::decode(&first, &last[..len]),
            Err(Error::Truncated)
        );
    }
    let decoded = Metadata::decode(&first, &last).map_err(|error| format!("{error:?}"))?;
    assert_eq!(decoded.mpdu.encryption(), 7);
    assert_eq!(decoded.msdu.end(false).length, 0);
    Ok(())
}

#[test]
fn header_crypto_validity_and_individual_receive_errors() -> Result<(), String> {
    let mut first = [0; DESCRIPTOR_BYTES];
    let mut last = first;
    last[47] = 128;
    first[52..68].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    first[84..88]
        .copy_from_slice(&((1234u32 << 20) | (1 << 9) | (1 << 6) | (1 << 3) | 1).to_le_bytes());
    first[68..72].copy_from_slice(&(9u32 << 2).to_le_bytes());
    first[106..112].copy_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
    for (index, bit) in [31, 29, 28, 12, 16, 17, 27].into_iter().enumerate() {
        last[40..44].copy_from_slice(&(1u32 << bit).to_le_bytes());
        let meta = Metadata::decode(&first, &last).map_err(|error| format!("{error:?}"))?;
        assert_eq!(meta.msdu.error_bitmap(), 1 << index);
        assert_eq!(meta.mpdu.encryption(), 9);
        assert_eq!(meta.mpdu.sequence(), 1234);
        assert!(meta.mpdu.sequence_valid());
        assert!(meta.mpdu.frame_control_valid());
        assert!(meta.mpdu.address2_valid());
        assert_eq!(meta.mpdu.addresses[1], [1, 2, 3, 4, 5, 6]);
        assert_eq!(
            meta.mpdu.packet_number,
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
    }
    Ok(())
}
