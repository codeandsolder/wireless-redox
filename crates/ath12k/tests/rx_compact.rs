// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::rx_compact::{DESCRIPTOR_BYTES, Error, Metadata, RateSample};
use wireless_ieee80211::phy::Guard;

fn rate_sample(word: u32) -> Result<RateSample, Error> {
    let first = [0; DESCRIPTOR_BYTES];
    let mut last = first;
    last[24..28].copy_from_slice(&word.to_le_bytes());
    last[47] = 128; // completed MSDU
    Ok(Metadata::decode(&first, &last)?.msdu.rate_sample())
}

#[test]
fn only_qualified_compact_rates_are_reported() {
    let rx_rate = |word| rate_sample(word).map(RateSample::bitrate);
    assert_eq!(rx_rate(0), Ok(None));
    assert_eq!(rx_rate(0x28 | (3 << 14)), Ok(Some(60))); // OFDM 6 Mbps
    assert_eq!(rx_rate(0x28 | (1 << 8) | (5 << 14)), Ok(Some(55))); // Short CCK 5.5 Mbps
    assert_eq!(rx_rate(0x28 | (1 << 8) | (7 << 14)), Ok(None)); // Reserved CCK rate
    let ht = (2 << 8) | (1 << 12) | (7 << 14) | (3 << 24); // HT20, MCS 15, SGI
    assert_eq!(rx_rate(ht), Ok(Some(1444)));
    assert_eq!(rx_rate(ht | (2 << 18)), Ok(None)); // HT80 is invalid
    assert_eq!(rx_rate(ht & !(3 << 24)), Ok(None)); // Missing stream bitmap
    assert_eq!(rx_rate(ht | (2 << 21)), Ok(None)); // Multiple users
    let vht = (3 << 8) | (1 << 12) | (9 << 14) | (2 << 18) | (3 << 24);
    assert_eq!(rx_rate(vht), Ok(Some(8667))); // VHT80, MCS 9, 2 NSS, SGI
    let he = (4 << 8) | (7 << 14) | (3 << 24);
    assert_eq!(rx_rate(he), Ok(None)); // Missing RU/DCM information
}

#[test]
fn compact_he20_reports_only_observed_single_user_mcs_and_guard() -> Result<(), Error> {
    let he = 4 << 8;
    for (sgi, mcs, guard) in [
        (0u8, 0u8, Guard::Ns800),
        (2, 7, Guard::Ns1600),
        (3, 11, Guard::Ns3200),
    ] {
        // Even a populated bitmap is unqualified as single-user NSS.
        let word = he | (u32::from(sgi) << 12) | (u32::from(mcs) << 14) | (3 << 24);
        let sample = rate_sample(word)?;
        assert_eq!(sample.he20_mcs_gi(), Some((mcs, guard)));
        assert_eq!(sample.bitrate(), None);
    }
    for word in [
        0,
        6 << 8,
        he | (12 << 14),
        he | (1 << 12),
        he | (1 << 18),
        he | (5 << 21),
    ] {
        assert_eq!(rate_sample(word)?.he20_mcs_gi(), None);
    }
    Ok(())
}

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
