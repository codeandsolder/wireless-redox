// SPDX-License-Identifier: GPL-2.0-only
//! Independent hardware ABI fixtures, not a Linux execution transcript.

use core::num::NonZeroU16;
use wireless_ath12k::{
    ce_wire::{Error as CeError, Status, Window},
    qmi::{
        Datagram, Error, MemoryGrant, MemoryRequest, MemoryType, Subregion, encode_memory_grants,
    },
    radio_profile::{BandProfile, Rate},
};
use wireless_ieee80211::channel::Band;

#[path = "support/radio_profile.rs"]
mod fixture;
use fixture::{check, inventory};

#[test]
fn memory_request_with_distinct_segment_shapes_and_exact_grants() -> Result<(), String> {
    // QMI 0x35 indication, transaction 0x1234, one TLV containing
    // DDR without subregions followed by a vendor-defined signed type.
    // The second segment has a 64-bit offset and a non-boolean flag.
    let wire = [
        4, 0x34, 0x12, 0x35, 0, 35, 0, 1, 32, 0, 2, 0, 0x10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0xf9,
        0xff, 0xff, 0xff, 1, 0, 0x20, 0, 0, 1, 0, 0, 0, 0, 0x10, 0, 0, 0x80,
    ];
    let request = check(MemoryRequest::parse(check(Datagram::parse(&wire))?))?;
    assert_eq!(request.count(), 2);
    let mut segments = request.segments();
    let first = segments.next().ok_or("missing DDR")?;
    assert_eq!((first.size, first.kind), (4096, MemoryType(1)));
    assert_eq!(first.subregions().len(), 0);
    let second = segments.next().ok_or("missing vendor segment")?;
    assert_eq!((second.size, second.kind), (0x0200_0000, MemoryType(-7)));
    assert!(second.subregions().eq([Subregion {
        offset: 0x1_0000_2000,
        size: 4096,
        secure_flag: 0x80,
    }]));
    assert_eq!(segments.next(), None);
    for end in 0..wire.len() {
        assert!(
            Datagram::parse(&wire[..end])
                .and_then(MemoryRequest::parse)
                .is_err()
        );
    }
    // A fully framed request with a truncated second record must fail
    // before the caller can obtain even the first segment.
    let mut short = wire[..wire.len() - 1].to_vec();
    short[5] -= 1;
    short[8] -= 1;
    assert_eq!(
        MemoryRequest::parse(check(Datagram::parse(&short))?),
        Err(Error::Truncated)
    );
    let mut trailing = wire.to_vec();
    trailing.push(0);
    trailing[5] += 1;
    trailing[8] += 1;
    assert_eq!(
        MemoryRequest::parse(check(Datagram::parse(&trailing))?),
        Err(Error::LengthMismatch)
    );
    let grants = [
        MemoryGrant {
            address: 0x1_2345_6000,
            size: 4096,
            kind: MemoryType(1),
            restore: 0,
        },
        MemoryGrant {
            address: 0x2_abcdef00,
            size: 0x0200_0000,
            kind: MemoryType(-7),
            restore: 1,
        },
    ];
    let expected = [
        0, 0x34, 0x12, 0x36, 0, 38, 0, 1, 35, 0, 2, 0, 0x60, 0x45, 0x23, 1, 0, 0, 0, 0, 0x10, 0, 0,
        1, 0, 0, 0, 0, 0, 0xef, 0xcd, 0xab, 2, 0, 0, 0, 0, 0, 0, 2, 0xf9, 0xff, 0xff, 0xff, 1,
    ];
    let mut out = [0xa5; 64];
    for size in 0..expected.len() {
        assert_eq!(
            encode_memory_grants(0x1234, &grants, &mut out[..size]),
            Err(Error::BufferTooShort)
        );
        assert_eq!(out, [0xa5; 64]);
    }
    assert_eq!(
        check(encode_memory_grants(0x1234, &grants, &mut out))?,
        expected.len()
    );
    assert_eq!(&out[..expected.len()], &expected);
    assert!(out[expected.len()..].iter().all(|&b| b == 0xa5));
    Ok(())
}

#[test]
fn copy_engine_final_address_and_maximal_transfer() -> Result<(), String> {
    // The last 65,535 bytes of the 40-bit bus aperture.
    let len = NonZeroU16::MAX;
    let window = check(Window::new(0xff_ffff_0001, len))?;
    assert_eq!(
        window.source(0xffff, false),
        [1, 0, 0xff, 0xff, 0xff, 0, 0xff, 0xff, 0xff, 0xff, 0, 0]
    );
    assert_eq!(window.destination(), [1, 0, 0xff, 0xff, 0xff, 0, 0, 0]);
    assert_eq!(
        Window::new(0xff_ffff_0002, len),
        Err(CeError::InvalidExtent)
    );
    assert_eq!(
        Window::new(u64::MAX, NonZeroU16::MIN),
        Err(CeError::InvalidExtent)
    );
    let final_byte = check(Window::new(0xff_ffff_ffff, NonZeroU16::MIN))?;
    assert_eq!(
        final_byte.source(0, true),
        [0xff, 0xff, 0xff, 0xff, 0xff, 2, 1, 0, 0, 0, 0, 0]
    );
    for (length, descriptor) in [
        (
            0,
            [
                0xa5, 0x5a, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4,
            ],
        ),
        (
            65535,
            [
                0xa5, 0x5a, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4,
            ],
        ),
    ] {
        let status = Status::decode(descriptor);
        assert_eq!(status.length(), length);
        assert_eq!(status.cleared_flags(), [0xa5, 0x5a, 0, 0]);
        assert_eq!(status.hash, [0, u32::MAX]);
        assert_eq!(status.metadata, 0x0403_0201);
    }
    Ok(())
}

#[test]
fn channel_inventory_has_real_band_edges_and_legacy_rate_selectors() -> Result<(), String> {
    let caps = inventory(0, true)?;
    let low = check(BandProfile::new(&caps, Band::Ghz2, true))?.ok_or("2 GHz")?;
    let mid = check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("5 GHz")?;
    let high = check(BandProfile::new(&caps, Band::Ghz6, true))?.ok_or("6 GHz")?;
    let channels = |profile: &BandProfile| {
        profile
            .channels()
            .map(|ch| (ch.number, ch.frequency_khz()))
            .collect::<Vec<_>>()
    };
    let low_channels = channels(&low);
    assert_eq!(
        low_channels.iter().map(|ch| ch.1).collect::<Vec<_>>(),
        [
            2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472, 2484,
        ]
        .map(|mhz| Some(mhz * 1000))
    );
    let mid_channels = channels(&mid);
    assert_eq!(
        mid_channels.iter().map(|ch| ch.0).collect::<Vec<_>>(),
        [
            36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140,
            144, 149, 153, 157, 161, 165, 169, 173, 177,
        ]
    );
    assert_eq!(mid_channels[20], (149, Some(5_745_000)));
    assert_eq!(mid_channels[27], (177, Some(5_885_000)));
    let high_channels = channels(&high);
    assert_eq!(high_channels[0], (2, Some(5_935_000)));
    assert_eq!(high_channels[1], (1, Some(5_955_000)));
    assert_eq!(high_channels.last(), Some(&(233, Some(7_115_000))));
    assert_eq!(high_channels.len(), 60);
    assert!(high_channels[1..].windows(2).all(
        |pair| matches!(pair, [(a, Some(f)), (b, Some(g))] if *b == a + 4 && *g == f + 20_000)
    ));
    // Published 100 kbit/s rate values, CCK preamble selectors and OFDM
    // hardware codes, as specified by ath12k's hardware ABI.
    let rates = |profile: &BandProfile| {
        profile
            .rates()
            .iter()
            .map(
                |Rate {
                     bitrate,
                     value,
                     short,
                     flags,
                 }| (*bitrate, *value, *short, *flags),
            )
            .collect::<Vec<_>>()
    };
    let expected = [
        (10, 3, 0, 0),
        (20, 2, 6, 1),
        (55, 1, 5, 1),
        (110, 0, 4, 1),
        (60, 3, 0, 2),
        (90, 7, 0, 2),
        (120, 2, 0, 2),
        (180, 6, 0, 2),
        (240, 1, 0, 2),
        (360, 5, 0, 2),
        (480, 0, 0, 2),
        (540, 4, 0, 2),
    ];
    assert_eq!(rates(&low), expected);
    assert_eq!(rates(&mid), expected[4..]);
    assert_eq!(rates(&high), expected[4..]);
    Ok(())
}

#[test]
fn sparse_ppe_resource_unit_bitmaps_cross_octets_in_stream_order() -> Result<(), String> {
    let mut caps = inventory(0, true)?;
    // Two spatial streams, HE RUs 0 and 2, EHT RUs 0 and 4.
    // Selected six-bit threshold pairs are 11, 52, 23, 41;
    // unselected slots deliberately carry nonzero unrelated thresholds.
    caps.phy.he_phy[0][1] |= 0x80 << 16;
    caps.phy.he_ppe[0] = [
        1,
        5,
        0x0b | (0x3f << 6) | (0x34 << 12),
        0x17 | (0x3f << 6) | (0x29 << 12),
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let mut eht = caps.eht.ok_or("EHT")?;
    eht.phy_5g[1] |= 8 << 8;
    eht.ppe_5g = [
        1,
        0x11,
        0x0b | (0x3f << 6) | (0x34 << 24),
        0x17 | (0x3f << 18) | (0x29 << 24),
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    caps.eht = Some(eht);
    let low = check(BandProfile::new(&caps, Band::Ghz2, true))?.ok_or("2 GHz")?;
    let high = check(BandProfile::new(&caps, Band::Ghz6, true))?.ok_or("6 GHz")?;
    let he = low.he.ok_or("HE")?.ppe;
    let eht = high.eht.ok_or("EHT")?.ppe;
    // Fixed bitstream calculation: HE 7-bit header, MSB-first 3-bit
    // thresholds; EHT 9-bit header, LSB-first 3-bit thresholds.
    assert_eq!(&he[..4], &[0x29, 0x33, 0xbb, 0x58]);
    assert!(he[4..].iter().all(|&byte| byte == 0));
    assert_eq!(&eht[..5], &[0x11, 0x17, 0xfa, 0x4a, 0x01]);
    assert!(eht[5..].iter().all(|&byte| byte == 0));
    Ok(())
}
