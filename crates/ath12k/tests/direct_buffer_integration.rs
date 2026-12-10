// SPDX-License-Identifier: GPL-2.0-only
//! Independent Gen3 report vectors reconstructed from the OEM host.
use wireless_ath12k::{
    ce_hw::Chip,
    direct_buffer::{
        Error,
        spectral::{Layout, Report, Wave7Report},
    },
};

// Summary's declared three dwords underreport its physical 16-byte body.
// Search body is six dwords: 16-byte header body + 8 bytes of raw bins.
const COMPACT: [u8; 60] = [
    0x78, 0x56, 0x34, 0x12, 3, 0, 2, 0xfa, 0x42, 0, 0, 0x40, 0xef, 0xcd, 0xab, 0x90, 0, 0, 0, 0x40,
    0x11, 0x22, 0x33, 0x44, 0x80, 0x56, 0x34, 0x12, 6, 0, 3, 0xfa, 0xb6, 0x79, 0xf7, 0x5f, 0xff,
    0xff, 1, 0, 0x88, 0xff, 0xff, 0xfe, 0x55, 0x66, 0x77, 0x88, 1, 2, 3, 4, 5, 6, 7, 8, 0xef, 0xbe,
    0xad, 0xde,
];

// OEM Wave7 format one: padded 40-byte physical summary, search header
// always 24 bytes; body length eight dwords less 24-byte overhead = two
// dword bin codes. Retain the remaining eight bytes of declared extent.
const EXTENDED: [u8; 84] = [
    0xff, 0xff, 0xff, 0xff, 6, 0, 2, 0xfa, 0x12, 0x34, 0x56, 0x20, 1, 2, 3, 4, 0, 0, 0, 0x40, 0, 0,
    1, 0, 0xaf, 0xbe, 0xde, 0xc0, 9, 8, 7, 6, 0xaa, 0xbb, 0xcc, 0xdd, 0xef, 0xbe, 0xad, 0xde, 0, 0,
    0, 0, 8, 0, 3, 0xfa, 0xfd, 0xff, 0x07, 0x20, 0xff, 0xff, 0x0f, 0, 0x7f, 0x00, 0x02, 0x02, 0xaa,
    0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04, 0xff, 0xff, 0xff, 0xff, 0xde, 0xad, 0xbe, 0xef, 0x10,
    0x20, 0x30, 0x40, 0xef, 0xbe, 0xad, 0xde,
];

#[test]
fn compact_fixed_summary_stride_and_exact_bitfields() -> Result<(), Error> {
    let report = Report::parse(Layout::Compact, &COMPACT)?;
    assert_eq!(report.summary.timestamp, 0x1234_5678);
    assert_eq!(report.summary.detector, 2);
    assert!(report.summary.gain_change);
    assert_eq!(report.summary.raw, &COMPACT[..24]);
    let search = report.search;
    assert_eq!(search.timestamp, 0x1234_5680);
    assert_eq!(search.detector, 2);
    assert_eq!(search.fft_count, 5);
    assert_eq!(search.radar_check, 0xbcd);
    assert_eq!(search.peak_index, -5);
    assert_eq!(search.chain, 5);
    assert_eq!(search.base_power, 511);
    assert_eq!(search.total_gain, 255);
    assert_eq!(search.strong_bins, 136);
    assert_eq!(search.peak_magnitude, -1);
    assert_eq!(search.average_power, 63);
    assert_eq!(search.relative_power, 127);
    assert_eq!(report.bin_area, &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(report.search_extension.is_empty());
    assert_eq!(report.remainder, &[0xef, 0xbe, 0xad, 0xde]);
    Ok(())
}

#[test]
fn both_wave7_profiles_select_extended_without_guessing() -> Result<(), Error> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let captured = Wave7Report::parse(chip, &EXTENDED)?;
        assert_eq!(captured.chip(), chip);
        let report = captured.report();
        assert_eq!(report.layout, Layout::Extended);
        assert_eq!(report.summary.timestamp, u32::MAX);
        assert_eq!(report.summary.detector, 1);
        assert!(report.summary.gain_change);
        assert_eq!(report.summary.raw, &EXTENDED[..40]);
        assert_eq!(report.search.timestamp, 0);
        assert_eq!(report.search.detector, 1);
        assert_eq!(report.search.fft_count, 7);
        assert_eq!(report.search.radar_check, 16383);
        assert_eq!(report.search.peak_index, -1024);
        assert_eq!(report.search.chain, 7);
        assert_eq!(report.search.base_power, 511);
        assert_eq!(report.search.total_gain, 255);
        assert_eq!(report.search.strong_bins, 127);
        assert_eq!(report.search.peak_magnitude, -512);
        assert_eq!(report.search.average_power, 0);
        assert_eq!(report.search.relative_power, 1);
        assert_eq!(
            captured.bin_words().collect::<Vec<_>>(),
            [0x0403_0201, u32::MAX]
        );
        assert_eq!(report.search_extension, &EXTENDED[72..80]);
        assert_eq!(report.remainder, &EXTENDED[80..]);
        assert!(Wave7Report::parse(chip, &COMPACT).is_err());
    }
    assert!(Report::parse(Layout::Compact, &EXTENDED).is_err());
    Ok(())
}

#[test]
fn all_truncated_extent_and_malformed_signatures_are_rejected() -> Result<(), Error> {
    for (layout, bytes, summary, extent) in [
        (Layout::Compact, &COMPACT[..], 24, 56),
        (Layout::Extended, &EXTENDED[..], 40, 80),
    ] {
        for len in 0..extent {
            assert!(
                Report::parse(layout, &bytes[..len]).is_err(),
                "{layout:?} length {len}"
            );
        }
        let decoded = Report::parse(layout, &bytes[..extent])?;
        assert!(decoded.remainder.is_empty());
        // Both signatures and both record tags matter independently.
        for index in [6, 7, summary + 6, summary + 7] {
            let mut corrupted = bytes.to_vec();
            corrupted[index] ^= 0x80;
            assert_eq!(Report::parse(layout, &corrupted), Err(Error::Wire));
        }
        let mut bad = bytes.to_vec();
        bad[4..6].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(Report::parse(layout, &bad), Err(Error::Geometry));
        bad.copy_from_slice(bytes);
        bad[summary + 4..summary + 6].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(Report::parse(layout, &bad), Err(Error::Geometry));
        bad[summary + 4..summary + 6].copy_from_slice(&3_u16.to_le_bytes());
        assert_eq!(Report::parse(layout, &bad), Err(Error::Geometry));
        bad.copy_from_slice(bytes);
        bad[summary + 8] ^= 1;
        assert_eq!(Report::parse(layout, &bad), Err(Error::Wire));
        bad.copy_from_slice(bytes);
        bad[11] |= 0x60;
        assert_eq!(Report::parse(layout, &bad), Err(Error::Wire));
    }
    Ok(())
}

#[test]
fn zero_bin_report_and_dma_padding_are_not_conflated() -> Result<(), Error> {
    let mut bytes = EXTENDED;
    bytes[44..46].copy_from_slice(&6_u16.to_le_bytes());
    let captured = Wave7Report::parse(Chip::Ipq5332, &bytes)?;
    assert_eq!(captured.bin_words().len(), 0);
    assert_eq!(captured.report().search_extension, &bytes[64..72]);
    assert_eq!(captured.report().remainder, &bytes[72..]);
    Ok(())
}
