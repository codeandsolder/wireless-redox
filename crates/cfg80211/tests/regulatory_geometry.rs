// SPDX-License-Identifier: GPL-2.0-only
//! RF geometry contracts: frequencies and occupied spectrum, not legacy output.

use wireless_cfg80211::regulatory::{ChannelDef, Error, SpectralRange, Width, valid_puncturing};
use wireless_ieee80211::channel::{Band, Channel};

const fn ch(band: Band, number: u16) -> Channel {
    Channel { band, number }
}

fn centers(def: ChannelDef) -> Vec<u32> {
    def.subchannels().map(|sub| sub.center_khz).collect()
}

fn nominal(def: ChannelDef) -> Vec<u32> {
    def.nominal_subchannels()
        .map(|sub| sub.center_khz)
        .collect()
}

fn check_primary(def: ChannelDef, center: u32) {
    assert_eq!(
        def.subchannels()
            .filter(|sub| sub.primary)
            .map(|sub| sub.center_khz)
            .collect::<Vec<_>>(),
        [center]
    );
}

#[test]
fn absolute_centers_and_occupied_edges() -> Result<(), Error> {
    // All values are explicit RF coordinates, independent of channel conversion.
    for (band, number, width, center, primary, low, high, occupied) in [
        (
            Band::Ghz2,
            1,
            Width::Mhz20,
            2_412_000,
            2_412_000,
            2_402_000,
            2_422_000,
            &[2_412_000][..],
        ),
        (
            Band::Ghz2,
            14,
            Width::Legacy20,
            2_484_000,
            2_484_000,
            2_474_000,
            2_494_000,
            &[2_484_000][..],
        ),
        (
            Band::Ghz2,
            1,
            Width::Mhz40,
            2_422_000,
            2_412_000,
            2_402_000,
            2_442_000,
            &[2_412_000, 2_432_000][..],
        ),
        (
            Band::Ghz2,
            13,
            Width::Mhz40,
            2_462_000,
            2_472_000,
            2_442_000,
            2_482_000,
            &[2_452_000, 2_472_000][..],
        ),
        (
            Band::Ghz5,
            182,
            Width::Mhz20,
            4_910_000,
            4_910_000,
            4_900_000,
            4_920_000,
            &[4_910_000][..],
        ),
        (
            Band::Ghz5,
            48,
            Width::Mhz80,
            5_210_000,
            5_240_000,
            5_170_000,
            5_250_000,
            &[5_180_000, 5_200_000, 5_220_000, 5_240_000][..],
        ),
        (
            Band::Ghz6,
            2,
            Width::Mhz20,
            5_935_000,
            5_935_000,
            5_925_000,
            5_945_000,
            &[5_935_000][..],
        ),
        (
            Band::Ghz6,
            233,
            Width::Mhz20,
            7_115_000,
            7_115_000,
            7_105_000,
            7_125_000,
            &[7_115_000][..],
        ),
    ] {
        let def = ChannelDef::new(ch(band, number), width, center, None, 0)?;
        assert_eq!(nominal(def), occupied);
        assert_eq!(centers(def), occupied);
        assert_eq!(def.segments(), (SpectralRange { low, high }, None));
        check_primary(def, primary);
    }
    Ok(())
}

#[test]
fn both_320_mhz_channel_grids_preserve_absolute_punctures() -> Result<(), Error> {
    // The overlapping 320 MHz placements start 160 MHz apart.
    let first = ChannelDef::new(ch(Band::Ghz6, 33), Width::Mhz320, 6_105_000, None, 0xc000)?;
    assert_eq!(
        first.segments(),
        (
            SpectralRange {
                low: 5_945_000,
                high: 6_265_000
            },
            None
        )
    );
    assert_eq!(
        nominal(first),
        [
            5_955_000, 5_975_000, 5_995_000, 6_015_000, 6_035_000, 6_055_000, 6_075_000, 6_095_000,
            6_115_000, 6_135_000, 6_155_000, 6_175_000, 6_195_000, 6_215_000, 6_235_000, 6_255_000,
        ]
    );
    assert_eq!(
        centers(first),
        [
            5_955_000, 5_975_000, 5_995_000, 6_015_000, 6_035_000, 6_055_000, 6_075_000, 6_095_000,
            6_115_000, 6_135_000, 6_155_000, 6_175_000, 6_195_000, 6_215_000,
        ]
    );
    let second = ChannelDef::new(ch(Band::Ghz6, 33), Width::Mhz320, 6_265_000, None, 0x3000)?;
    assert_eq!(
        second.segments(),
        (
            SpectralRange {
                low: 6_105_000,
                high: 6_425_000
            },
            None
        )
    );
    assert_eq!(
        centers(second),
        [
            6_115_000, 6_135_000, 6_155_000, 6_175_000, 6_195_000, 6_215_000, 6_235_000, 6_255_000,
            6_275_000, 6_295_000, 6_315_000, 6_335_000, 6_395_000, 6_415_000,
        ]
    );
    check_primary(first, 6_115_000);
    check_primary(second, 6_115_000);
    assert_eq!(first.compatible(second), None);
    assert_eq!(second.compatible(first), None);
    Ok(())
}

#[test]
fn noncontiguous_segments_follow_the_control_segment_not_frequency_sort() -> Result<(), Error> {
    let split = ChannelDef::new(
        ch(Band::Ghz5, 112),
        Width::Mhz80P80,
        5_530_000,
        Some(5_210_000),
        0,
    )?;
    assert_eq!(
        split.segments(),
        (
            SpectralRange {
                low: 5_490_000,
                high: 5_570_000
            },
            Some(SpectralRange {
                low: 5_170_000,
                high: 5_250_000
            }),
        )
    );
    assert_eq!(
        centers(split),
        [
            5_500_000, 5_520_000, 5_540_000, 5_560_000, 5_180_000, 5_200_000, 5_220_000, 5_240_000,
        ]
    );
    check_primary(split, 5_560_000);
    assert_eq!(nominal(split), centers(split));
    Ok(())
}

#[test]
fn malformed_geometry_never_becomes_a_tuning_definition() {
    for (primary, width, center, second, mask) in [
        (ch(Band::Ghz2, 0), Width::Mhz20, 2_407_000, None, 0),
        (ch(Band::Ghz2, 14), Width::Mhz20, 2_484_000, None, 0),
        (ch(Band::Ghz2, 13), Width::Mhz40, 2_477_000, None, 0),
        (ch(Band::Ghz2, 1), Width::Mhz80, 2_442_000, None, 0),
        (ch(Band::Ghz5, 36), Width::Mhz80, 5_215_000, None, 0),
        (ch(Band::Ghz5, 36), Width::Mhz320, 5_330_000, None, 0),
        (
            ch(Band::Ghz5, 36),
            Width::Mhz80,
            5_210_000,
            Some(5_530_000),
            0,
        ),
        (ch(Band::Ghz5, 36), Width::Mhz80P80, 5_210_000, None, 0),
        (
            ch(Band::Ghz5, 36),
            Width::Mhz80P80,
            5_210_000,
            Some(5_250_000),
            0,
        ),
        (
            ch(Band::Ghz5, 36),
            Width::Mhz80P80,
            5_210_000,
            Some(5_290_000),
            0,
        ),
        (
            ch(Band::Ghz5, 36),
            Width::Mhz80P80,
            5_210_000,
            Some(5_530_000),
            2,
        ),
        (ch(Band::Ghz6, 1), Width::Legacy20, 5_955_000, None, 0),
        (ch(Band::Ghz6, 2), Width::Mhz40, 5_965_000, None, 0),
        (ch(Band::Ghz6, 3), Width::Mhz20, 5_965_000, None, 0),
        (ch(Band::Ghz6, 1), Width::Mhz80, 5_965_000, None, 0),
        (ch(Band::Ghz6, 1), Width::Mhz320, 6_125_000, None, 0),
        (ch(Band::Ghz6, 1), Width::Mhz320, 6_105_000, None, 1),
        (ch(Band::Ghz6, 5), Width::Mhz80, 5_985_000, None, 0x10),
        (ch(Band::Ghz6, 1), Width::Mhz20, u32::MAX, None, 0),
        (ch(Band::Ghz6, 1), Width::Mhz20, 0, None, 0),
        (ch(Band::Ghz60, 1), Width::Mhz20, 58_320_000, None, 0),
    ] {
        assert_eq!(
            ChannelDef::new(primary, width, center, second, mask),
            Err(Error::Geometry),
            "{primary:?} {width:?} {center} {second:?} {mask:#x}"
        );
    }
}

#[test]
fn puncturing_preserves_control_and_never_uses_bits_outside_segment() {
    for (width, count) in [
        (Width::Legacy20, 1),
        (Width::Mhz20, 1),
        (Width::Mhz40, 2),
        (Width::Mhz80, 4),
        (Width::Mhz80P80, 4),
        (Width::Mhz160, 8),
        (Width::Mhz320, 16),
    ] {
        assert!(!valid_puncturing(width, count, 0));
        assert!(!valid_puncturing(width, u32::MAX, 0));
        for primary in 0..count {
            assert!(valid_puncturing(width, primary, 0));
            let primary_bit = 1u16 << primary;
            for extra in [0, 0x000f, 0x0030, 0x00c0, 0x0f00, 0xf000, u16::MAX] {
                assert!(!valid_puncturing(width, primary, primary_bit | extra));
            }
            for outside in count..16 {
                assert!(!valid_puncturing(width, primary, 1 << outside));
            }
        }
    }
    for (width, primary, mask, accepted) in [
        (Width::Mhz40, 0, 2, false),
        (Width::Mhz80, 0, 2, true),
        (Width::Mhz80, 0, 6, false),
        (Width::Mhz80P80, 0, 2, false),
        (Width::Mhz160, 7, 0x03, true),
        (Width::Mhz160, 7, 0x06, false),
        (Width::Mhz320, 8, 0x000f, true),
        (Width::Mhz320, 8, 0xc00f, true),
        (Width::Mhz320, 8, 0x0001, false),
        (Width::Mhz320, 8, 0x5555, false),
    ] {
        assert_eq!(valid_puncturing(width, primary, mask), accepted);
    }
}

#[test]
fn common_tuning_requires_same_control_and_matching_occupied_primary_segment() -> Result<(), Error>
{
    let primary = ch(Band::Ghz6, 13);
    let twenty = ChannelDef::new(primary, Width::Mhz20, 6_015_000, None, 0)?;
    let forty = ChannelDef::new(primary, Width::Mhz40, 6_005_000, None, 0)?;
    let eighty = ChannelDef::new(primary, Width::Mhz80, 5_985_000, None, 2)?;
    let full_eighty = ChannelDef::new(primary, Width::Mhz80, 5_985_000, None, 0)?;
    let one_sixty = ChannelDef::new(primary, Width::Mhz160, 6_025_000, None, 2)?;
    let wide_other_puncture = ChannelDef::new(primary, Width::Mhz160, 6_025_000, None, 0xc0)?;
    let other_control = ChannelDef::new(ch(Band::Ghz6, 9), Width::Mhz80, 5_985_000, None, 2)?;
    let split = ChannelDef::new(primary, Width::Mhz80P80, 5_985_000, Some(6_145_000), 0)?;
    for (a, b, expected) in [
        (twenty, forty, Some(forty)),
        (twenty, eighty, Some(eighty)),
        (forty, eighty, Some(eighty)),
        (eighty, one_sixty, Some(one_sixty)),
        (eighty, wide_other_puncture, None),
        (full_eighty, wide_other_puncture, Some(wide_other_puncture)),
        (full_eighty, eighty, None),
        (eighty, other_control, None),
        (full_eighty, split, Some(split)),
        (split, one_sixty, None),
    ] {
        assert_eq!(a.compatible(b), expected, "{a:?} {b:?}");
        assert_eq!(b.compatible(a), expected, "{b:?} {a:?}");
    }
    for def in [twenty, forty, eighty, full_eighty, one_sixty, split] {
        assert_eq!(def.compatible(def), Some(def));
    }
    Ok(())
}

#[test]
fn shared_320_mhz_tuning_requires_the_correct_absolute_160_mhz_puncture_positions()
-> Result<(), Error> {
    let primary = ch(Band::Ghz6, 33);
    // The control channel is at 6115 MHz. It is in the upper half of the
    // first 320 MHz placement, but in the lower half of the second.
    let first = ChannelDef::new(primary, Width::Mhz320, 6_105_000, None, 0xc000)?;
    let second = ChannelDef::new(primary, Width::Mhz320, 6_265_000, None, 0x0030)?;
    let upper_edge = ChannelDef::new(primary, Width::Mhz160, 6_185_000, None, 0xc0)?;
    let middle = ChannelDef::new(primary, Width::Mhz160, 6_185_000, None, 0x30)?;
    let full = ChannelDef::new(primary, Width::Mhz160, 6_185_000, None, 0)?;
    let eighty = ChannelDef::new(primary, Width::Mhz80, 6_145_000, None, 0)?;
    for (a, b, expected) in [
        (first, upper_edge, Some(first)),
        (first, middle, None),
        (first, full, None),
        (second, middle, Some(second)),
        (second, upper_edge, None),
        (second, full, None),
        (first, eighty, Some(first)),
        (second, eighty, Some(second)),
    ] {
        assert_eq!(a.compatible(b), expected, "{a:?} {b:?}");
        assert_eq!(b.compatible(a), expected, "{b:?} {a:?}");
    }
    Ok(())
}
