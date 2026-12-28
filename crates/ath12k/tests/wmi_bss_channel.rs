// SPDX-License-Identifier: GPL-2.0-only
//! Declaration-derived byte vectors, not hardware captures.
use wireless_ath12k::wmi_bss_channel::{Error, Report};

// WMI_PDEV_BSS_CHAN_INFO_EVENTID = 0x4019, WMI_TAG_PDEV_BSS_CHAN_INFO_EVENT = 663.
// Layout from Linux 6.18.64 drivers/net/wireless/ath/ath12k/wmi.h. wmi.c's
// ath12k_pdev_bss_chan_info_event combines each high/low pair before conversion.
const VECTOR: [u8; 60] = [
    0x19, 0x40, 0, 0, 52, 0, 0x97, 2, 0x3c, 0x14, 0, 0, 0xa1, 0xff, 0xff, 0xff, 1, 2, 3, 4, 5, 6,
    7, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 1, 0, 0, 0, 0xf0, 0x0d, 0xba,
    0xbe, 0, 0, 0, 0, 0xd, 0xc, 0xb, 0xa, 0xef, 0xbe, 0xad, 0xde, 42, 0, 0, 0,
];

#[test]
fn signed_noise_and_all_five_counters_use_distinct_little_endian_word_pairs() {
    assert_eq!(
        Report::parse(&VECTOR),
        Ok(Report {
            freq_mhz: 5180,
            noise_dbm: -95,
            rx_clear: 0x0807_0605_0403_0201,
            cycles: u64::MAX,
            tx_cycles: 1 << 32,
            rx_cycles: 0xbeba_0df0,
            rx_bss_cycles: 0xdead_beef_0a0b_0c0d,
            pdev: 42,
        })
    );
}

#[test]
fn unknown_records_and_extended_fixed_record_preserve_the_original_sample() {
    let mut extended = VECTOR[..4].to_vec();
    extended.extend([4, 0, 0xee, 0xee, 1, 2, 3, 4]);
    extended.extend_from_slice(&VECTOR[4..]);
    extended[12] = 56;
    extended.extend([0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0xef, 0xee]);
    assert_eq!(Report::parse(&extended), Report::parse(&VECTOR));
}

#[test]
fn wrong_event_truncation_duplicate_or_malformed_tail_is_never_an_observation() {
    let mut wrong = VECTOR;
    wrong[0] = 0x18;
    assert_eq!(Report::parse(&wrong), Err(Error::WrongEvent));
    for n in 0..VECTOR.len() {
        assert!(Report::parse(&VECTOR[..n]).is_err());
    }
    let mut short = VECTOR[..VECTOR.len() - 1].to_vec();
    short[4] = 51;
    assert_eq!(Report::parse(&short), Err(Error::Record));
    let mut dup = VECTOR.to_vec();
    dup.extend_from_slice(&VECTOR[4..]);
    assert_eq!(Report::parse(&dup), Err(Error::Record));
    let mut tail = VECTOR.to_vec();
    tail.extend([8, 0, 2, 0, 0]);
    assert!(matches!(Report::parse(&tail), Err(Error::Wire(_))));
}
