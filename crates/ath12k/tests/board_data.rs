use std::num::NonZeroU16;

use wireless_ath12k::{
    board_data::{Error, Image, MAX_BYTES, MergeRange, Metadata, Profile, Region, Source},
    ce_hw::Chip,
};
use wireless_ieee80211::channel::Band;

const BANDS: [Band; 3] = [Band::Ghz2, Band::Ghz5, Band::Ghz6];

fn seal(bytes: &mut [u8]) {
    bytes[12..14].fill(0);
    let checksum = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .fold(u16::MAX, |acc, &pair| acc ^ u16::from_le_bytes(pair));
    bytes[12..14].copy_from_slice(&checksum.to_le_bytes());
}

fn fixture(mask: u8, length: u32) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; usize::try_from(length).map_err(|_| Error::Length)?];
    bytes[8..12].copy_from_slice(&length.to_le_bytes());
    bytes[0x192] = mask;
    seal(&mut bytes);
    Ok(bytes)
}

#[test]
fn all_packed_section_geometries() -> Result<(), Error> {
    let cases = [
        (1, 0xf800, [Some(0xa000), None, None]),
        (2, 0x18800, [None, Some(0xa000), None]),
        (3, 0x1e000, [Some(0xa000), Some(0xf800), None]),
        (4, 0x1ac00, [None, None, Some(0xa000)]),
        (5, 0x20400, [Some(0xa000), None, Some(0xf800)]),
        (6, 0x29400, [None, Some(0xa000), Some(0x18800)]),
        (7, 0x2ec00, [Some(0xa000), Some(0xf800), Some(0x1e000)]),
    ];
    for (mask, length, offsets) in cases {
        let bytes = fixture(mask, length)?;
        let image = Image::parse(&bytes)?;
        assert_eq!(image.band_mask(), mask);
        assert!(std::ptr::eq(image.bytes(), bytes.as_slice()));
        assert_eq!(image.common().offset(), 0);
        assert!(std::ptr::eq(
            image.common().bytes(),
            &raw const bytes[..0xa000]
        ));
        for ((band, offset), extent) in BANDS
            .into_iter()
            .zip(offsets)
            .zip([0x5800, 0xe800, 0x10c00])
        {
            assert_eq!(
                image
                    .band(band)
                    .map(|section| (section.offset(), section.bytes().len())),
                offset.map(|start| (start, extent))
            );
            if let Some(start) = offset {
                let section = image.band(band).ok_or(Error::BandMask)?;
                assert!(std::ptr::eq(
                    section.bytes(),
                    &raw const bytes[start..start + extent]
                ));
            }
        }
    }
    assert_eq!(MAX_BYTES, 0x2ec00);
    Ok(())
}

#[test]
fn reject_malformed_complete_files() -> Result<(), Error> {
    let bytes = fixture(1, 0xf800)?;
    assert_eq!(&bytes[12..14], &[0xfe, 0x07]);
    for length in 0..0x193 {
        assert_eq!(Image::parse(&bytes[..length]), Err(Error::Truncated));
    }
    for mask in (0..=u8::MAX).filter(|mask| !(1..=7).contains(mask)) {
        let mut bad = bytes.clone();
        bad[0x192] = mask;
        assert_eq!(Image::parse(&bad), Err(Error::BandMask));
    }
    for length in [0x193, 0xa000, 0xf7fe, 0xf7ff] {
        assert_eq!(Image::parse(&bytes[..length]), Err(Error::Length));
    }
    let mut bad = bytes.clone();
    bad.push(0);
    assert_eq!(Image::parse(&bad), Err(Error::Length));
    bad.push(0);
    assert_eq!(Image::parse(&bad), Err(Error::Length));
    let mut bad = bytes.clone();
    bad[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    seal(&mut bad);
    // Header length is opaque provenance, not a second file extent.
    // Even a checksum-consistent different header cannot extend a
    // slice or authorize a different packed section.
    assert_eq!(Image::parse(&bad)?.header_length(), u32::MAX);
    assert_eq!(Image::parse(&bad)?.bytes().len(), bytes.len());
    for offset in [0, 0x159, 0x9fff, 0xa000, 0xf7ff] {
        let mut bad = bytes.clone();
        bad[offset] ^= 1;
        assert_eq!(Image::parse(&bad), Err(Error::Checksum));
    }
    Ok(())
}

#[test]
fn metadata_and_exact_artifact_identity() -> Result<(), Error> {
    let mut bytes = fixture(1, 0xf800)?;
    bytes[0x15d..0x15f].copy_from_slice(&[0x34, 0x12]);
    bytes[0x3e..0x42].copy_from_slice(&[0x56, 0x78, 0xbc, 0x9a]);
    bytes[0x11] = 0xde;
    bytes[0x159..0x15b].copy_from_slice(&[0x34, 0x12]);
    seal(&mut bytes);
    let board = Image::parse(&bytes)?;
    assert_eq!(
        board.metadata(),
        Metadata {
            format_version: 0x1234,
            reference_design: 0x56,
            customer: 0x78,
            project: 0x9abc,
            revision: 0xde,
            calibration_version: NonZeroU16::new(0x1234),
        }
    );
    let clone = bytes.clone();
    let mut collision = bytes.clone();
    collision[0xa000] ^= 0x80;
    collision[0xa002] ^= 0x80;
    assert_eq!(&bytes[12..14], &collision[12..14]);
    let changed = Image::parse(&collision)?;
    assert_eq!(board.metadata(), changed.metadata());
    assert_ne!(board, changed);
    assert_eq!(board, Image::parse(&clone)?);
    let profile = Profile::new(Chip::Ipq5332, board, Some(board))?;
    assert_eq!(
        profile,
        Profile::new(Chip::Ipq5332, Image::parse(&clone)?, Some(board))?
    );
    assert_ne!(profile, Profile::new(Chip::Ipq5332, board, Some(changed))?);
    assert_ne!(profile, Profile::new(Chip::Qcn6432, board, Some(board))?);
    assert_ne!(profile, Profile::new(Chip::Ipq5332, board, None)?);
    Ok(())
}

fn assert_range(
    range: MergeRange<'_>,
    region: Region,
    source: Source,
    bytes: &[u8],
    offset: usize,
    length: usize,
) {
    assert_eq!(range.region, region);
    assert_eq!(range.source, source);
    assert_eq!(range.section.offset(), offset);
    assert!(std::ptr::eq(
        range.section.bytes(),
        &raw const bytes[offset..offset + length]
    ));
}

#[test]
fn merge_ranges_retain_selected_original_bytes() -> Result<(), Error> {
    let board_bytes = fixture(7, 0x2ec00)?;
    let board = Image::parse(&board_bytes)?;
    let mut cal = board_bytes.clone();
    cal[0x159] = 1;
    let ranges = [
        (Region::TxPower, 0xa290, 0x1170, 0x82_u32),
        (Region::RxGain, 0xbacc, 0xf0, 0x2000),
        (Region::AngleOfArrival, 0xd104, 0x190, 0x0200_0000),
        (Region::TxPower, 0xfe32, 0x2a00, 0x41),
        (Region::RxGain, 0x13be2, 0x168, 0x1000),
        (Region::AngleOfArrival, 0x193ae, 0x4b0, 0x0100_0000),
        (Region::TxPower, 0x1e5e6, 0x4544, 0x104),
        (Region::RxGain, 0x23f1e, 0x168, 0x4000),
        (Region::AngleOfArrival, 0x2a65e, 0x578, 0x0400_0000),
    ];
    for (left, right) in [(0, 0), (u32::MAX, 0), (0, u32::MAX), (u32::MAX, u32::MAX)]
        .into_iter()
        .chain((0..32).map(|bit| (1 << bit, 1 << bit)))
    {
        cal[0x185..0x189].copy_from_slice(&left.to_le_bytes());
        cal[0x189..0x18d].copy_from_slice(&right.to_le_bytes());
        seal(&mut cal);
        let policy = Profile::new(Chip::Qcn6432, board, Some(Image::parse(&cal)?))?
            .merge_policy()
            .ok_or(Error::BandMismatch)?;
        let common: Vec<_> = policy.common_metadata().collect();
        let expected = [
            (0x16, 0x24),
            (0x3a, 4),
            (0x3f, 1),
            (0x11, 1),
            (0x42, 1),
            (0x164, 0x14),
            (0x180, 1),
            (0x159, 2),
            (0x190, 1),
            (0x191, 1),
            (0x18d, 2),
            (0x185, 4),
            (0x189, 4),
        ];
        assert_eq!(common.len(), expected.len());
        for (range, (offset, len)) in common.into_iter().zip(expected) {
            assert_range(
                range,
                Region::CommonMetadata,
                Source::Calibration,
                &cal,
                offset,
                len,
            );
        }
        let source = if left & right & 0x8000_0000 == 0 {
            Source::Calibration
        } else {
            Source::Board
        };
        assert_range(
            policy.crystal(),
            Region::Crystal,
            source,
            if source == Source::Board {
                &board_bytes
            } else {
                &cal
            },
            0x66bc,
            0xe8,
        );
        for (band, expected) in BANDS.into_iter().zip(ranges.as_chunks::<3>().0) {
            let actual = policy.band(band).ok_or(Error::BandMask)?;
            for (range, &(region, offset, len, flag)) in actual.into_iter().zip(expected) {
                let source = if left & right & flag == 0 {
                    Source::Calibration
                } else {
                    Source::Board
                };
                assert_range(
                    range,
                    region,
                    source,
                    if source == Source::Board {
                        &board_bytes
                    } else {
                        &cal
                    },
                    offset,
                    len,
                );
            }
        }
    }
    Ok(())
}

#[test]
fn absent_zero_version_and_reference_words() -> Result<(), Error> {
    let mut bytes = fixture(2, 0x18800)?;
    bytes[0x3a..0x3e].copy_from_slice(&[0x34, 0x12, 0x78, 0x56]);
    seal(&mut bytes);
    let board = Image::parse(&bytes)?;
    assert!(
        Profile::new(Chip::Qcn6432, board, None)?
            .merge_policy()
            .is_none()
    );
    assert!(
        Profile::new(Chip::Qcn6432, board, Some(board))?
            .merge_policy()
            .is_none()
    );
    let other = fixture(1, 0xf800)?;
    assert_eq!(
        Profile::new(Chip::Qcn6432, board, Some(Image::parse(&other)?)),
        Err(Error::BandMismatch)
    );
    for (words, mismatch) in [
        ([0, 0, 0, 0], false),
        ([0x34, 0x12, 0x78, 0x56], false),
        ([0x35, 0x12, 0, 0], true),
        ([0, 0, 0x79, 0x56], true),
    ] {
        let mut cal = bytes.clone();
        cal[0x159] = 1;
        cal[0x3a..0x3e].copy_from_slice(&words);
        seal(&mut cal);
        let policy = Profile::new(Chip::Qcn6432, board, Some(Image::parse(&cal)?))?
            .merge_policy()
            .ok_or(Error::BandMismatch)?;
        assert_eq!(policy.reference_mismatch(), mismatch);
        assert!(policy.band(Band::Ghz2).is_none());
        assert!(policy.band(Band::Ghz6).is_none());
        assert_eq!(
            policy.band(Band::Ghz5).ok_or(Error::BandMask)?[0]
                .section
                .offset(),
            0xa632
        );
    }
    Ok(())
}

#[test]
fn six_ghz_donor_preserves_preceding_template_header_length() -> Result<(), Error> {
    let mut board = fixture(4, 0x1ac00)?;
    board[8..12].copy_from_slice(&0x18800_u32.to_le_bytes());
    seal(&mut board);
    let mut calibration = board.clone();
    calibration[0x159] = 1;
    calibration[0x1abff] = 0x42;
    seal(&mut calibration);
    let profile = Profile::new(
        Chip::Qcn6432,
        Image::parse(&board)?,
        Some(Image::parse(&calibration)?),
    )?;
    assert_eq!(profile.board().header_length(), 0x18800);
    assert_eq!(
        profile
            .board()
            .band(Band::Ghz6)
            .ok_or(Error::BandMask)?
            .bytes()
            .len(),
        0x10c00
    );
    assert!(profile.board().band(Band::Ghz5).is_none());
    assert_eq!(
        profile.calibration().ok_or(Error::BandMask)?.bytes()[0x1abff],
        0x42
    );
    // The advertised preceding length must not authorize truncation.
    assert_eq!(Image::parse(&board[..0x18800]), Err(Error::Length));
    Ok(())
}
