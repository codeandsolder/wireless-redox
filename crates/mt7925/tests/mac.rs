// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::{channel::Band, scatter::Span};
use wireless_mt7925::{
    descriptor::Buffer,
    mac_rx::{self, Aggregate, Error as RxError, Mode, Payload, Phy, Width},
    mac_tx::{self, Descriptor, Flags, Format, Link, Protection, Queue, Request, Timing},
    mac_txs::{Reports, Status},
};

const REQUEST: Request = Request {
    wlan: 0x321,
    link: Some(Link {
        own_mac: 7,
        wmm: 2,
        band: Some(1),
        mld: true,
        basic_rate: 14,
        multicast_rate: Some(19),
        beacon_rate: Some(23),
    }),
    queue: Queue::Access(1),
    format: Format::Native,
    tid: 5,
    pid: 0,
    report_format: wireless_mt7925::mac_txs::ReportFormat::Packet,
    protection: Protection::None,
    flags: Flags::NONE,
    timing: Timing::Normal,
};

fn native(fc: u16, len: usize, multicast: bool) -> Vec<u8> {
    let mut packet = vec![0; len];
    packet[..2].copy_from_slice(&fc.to_le_bytes());
    packet[4] = u8::from(multicast);
    if len >= 24 {
        packet[22..24].copy_from_slice(&0xabcd_u16.to_le_bytes());
    }
    packet
}

#[test]
fn native_qos_mlo_and_injected_sequence() -> Result<(), mac_tx::Error> {
    let packet = native(0x8388, 36, false);
    let request = Request {
        flags: Flags::AMSDU.with(Flags::NO_ACK),
        protection: Protection::Encrypt,
        ..REQUEST
    };
    let expected = [
        0x44 | (10 << 25),
        0x321 | (7 << 25) | (1 << 12) | (2 << 14) | (18 << 16) | (5 << 21),
        0x28,
        (15 << 11) | 0x23,
        0,
        0,
        0x14,
        0,
    ];
    for split in 0..=packet.len() {
        let slices = [&packet[..split], &packet[split..]];
        let span = Span::new(&slices).map_err(|_| mac_tx::Error::Header)?;
        assert_eq!(Descriptor::encode(span, request)?.0, expected);
    }
    let injected = Descriptor::encode(
        Span::linear(&packet),
        Request {
            pid: 3,
            flags: request.flags.with(Flags::INJECTED),
            ..request
        },
    )?
    .0;
    assert_eq!(
        injected[3],
        (1 << 31) | (1 << 28) | (0xabc << 16) | (15 << 11) | 3
    );
    assert_eq!(injected[5], 0x403);
    Ok(())
}

#[test]
fn management_beacon_bip_and_bar() -> Result<(), mac_tx::Error> {
    let beacon = native(0x0080, 36, true);
    let words = Descriptor::encode(
        Span::linear(&beacon),
        Request {
            queue: Queue::Beacon,
            ..REQUEST
        },
    )?
    .0;
    assert_eq!(words[0], 0x44 | (3 << 23) | (0x12 << 25));
    assert_eq!(words[1] >> 31, 1);
    assert_eq!(words[3], (1 << 28) | (0x1f << 11) | 0x10);
    assert_eq!(words[6], (23 << 16) | 0x1c);
    let mut action = native(0x00d0, 26, true);
    action[24..].copy_from_slice(&[3, 0]);
    let words = Descriptor::encode(
        Span::linear(&action),
        Request {
            queue: Queue::Alternate,
            protection: Protection::BipCmac,
            ..REQUEST
        },
    )?
    .0;
    assert_eq!((words[1] >> 21) & 0xf, 10); // ADDBA TID plus BIP
    assert_eq!(words[3] & 2, 0);
    action[24] = 4;
    assert_eq!(
        Descriptor::encode(
            Span::linear(&action),
            Request {
                protection: Protection::BipCmac,
                ..REQUEST
            }
        ),
        Err(mac_tx::Error::Policy)
    );
    let mut bar = native(0x0084, 20, false);
    bar[18..].copy_from_slice(&0x3450_u16.to_le_bytes());
    let words = Descriptor::encode(
        Span::linear(&bar),
        Request {
            flags: Flags::INJECTED,
            ..REQUEST
        },
    )?
    .0;
    assert_eq!((words[3] >> 16) & 0xfff, 0x345);
    assert_eq!(
        Descriptor::encode(
            Span::linear(&bar[..19]),
            Request {
                flags: Flags::INJECTED,
                ..REQUEST
            }
        ),
        Err(mac_tx::Error::Header)
    );
    Ok(())
}

#[test]
fn ethernet_pointer_geometry_and_template_separation() -> Result<(), String> {
    let mut packet = [0; 100];
    packet[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
    let request = Request {
        format: Format::Ethernet { qos: true },
        ..REQUEST
    };
    let span = Span::linear(&packet);
    let check = |error| format!("{error:?}");
    let a = Buffer::new(0x1000, 40).map_err(|error| format!("{error:?}"))?;
    let b = Buffer::new(0x2000, 60).map_err(|error| format!("{error:?}"))?;
    let metadata = mac_tx::metadata(span, request, 8191, &[a, b]).map_err(check)?;
    let txd = Descriptor::encode(span, request).map_err(check)?;
    assert_eq!(&metadata[..32], &txd.bytes());
    assert_eq!(txd.0[1] & (1 << 20), 1 << 20);
    assert_eq!(txd.0[2], 0x28);
    assert_eq!(
        mac_tx::metadata(span, request, 0, &[a]),
        Err(mac_tx::Error::Mapping)
    );
    assert_eq!(
        mac_tx::metadata(
            span,
            Request {
                queue: Queue::Beacon,
                ..request
            },
            0,
            &[a, b]
        ),
        Err(mac_tx::Error::Template)
    );
    assert_eq!(
        Descriptor::encode(Span::linear(&packet[..13]), request),
        Err(mac_tx::Error::Header)
    );
    for field in [
        Request {
            wlan: 4096,
            ..request
        },
        Request { tid: 16, ..request },
        Request {
            queue: Queue::Access(4),
            ..request
        },
    ] {
        assert_eq!(Descriptor::encode(span, field), Err(mac_tx::Error::Field));
    }
    Ok(())
}

#[test]
fn p2p_lifetime_and_retry_fields() -> Result<(), mac_tx::Error> {
    let frame = native(0x0050, 36, false);
    for (ms, expected) in [(0, 1), (1, 1), (65, 1), (132, 2), (u32::MAX, 127)] {
        let words = Descriptor::encode(
            Span::linear(&frame),
            Request {
                timing: Timing::OffChannel(ms),
                ..REQUEST
            },
        )?
        .0;
        assert_eq!((words[2] >> 16) & 0x3ff, expected);
    }
    let words = Descriptor::encode(
        Span::linear(&frame),
        Request {
            timing: Timing::ProbeResponse {
                lifetime_ms: 200,
                retry_limit: 2,
            },
            ..REQUEST
        },
    )?
    .0;
    assert_eq!((words[3] >> 11) & 0x1f, 2);
    assert_eq!(words[6] & ((1 << 28) | (1 << 15)), (1 << 28) | (1 << 15));
    Ok(())
}

fn rx_frame(groups: u32, flags: u32, amsdu: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut put = |words: &[u32]| {
        for word in words {
            bytes.extend(word.to_le_bytes());
        }
    };
    put(&[
        2 << 27,
        groups << 16 | 0x321 | (2 << 21),
        flags,
        (181 << 8) | (1 << 16) | (3 << 26),
        amsdu,
        0,
        0,
        0,
    ]);
    if groups & 8 != 0 {
        put(&[0x0088, 0, 0x7654_abc0, 0x1234_5678]);
    }
    if groups & 1 != 0 {
        put(&[0x0403_0201, 0x0000_0605, 0, 0]);
    }
    if groups & 2 != 0 {
        put(&[0xfeed_beef, 0, 0, 0]);
    }
    if groups & 4 != 0 {
        put(&[0xd | (1 << 7), 0, (13 << 11) | (2 << 3) | 4, 0x8070_6050]);
        if groups & 0x10 != 0 {
            put(&[0x1234; 24]);
        }
    }
    bytes.resize(bytes.len() + (((flags >> 13) & 7) * 2) as usize, 0);
    bytes.extend(payload);
    bytes
}

#[test]
fn rx_all_group_combinations_and_every_fragment_boundary() -> Result<(), RxError> {
    let packet = native(0x0088, 32, false);
    for groups in 0..32_u32 {
        let bytes = rx_frame(groups, (4 << 16) | (3 << 13), 0, &packet);
        let parsed = mac_rx::parse(core::iter::once(bytes.as_slice()));
        if groups & 0x10 != 0 && groups & 4 == 0 {
            assert_eq!(parsed, Err(RxError::Groups));
            continue;
        }
        let expected = parsed?;
        assert_eq!(expected.offset + expected.length, bytes.len());
        assert_eq!(expected.length, packet.len());
        assert_eq!(expected.channel.band, Band::Ghz6);
        assert_eq!(expected.channel.number, 1);
        assert!(expected.unicast());
        assert!(expected.checksum_valid(0));
        assert!(!expected.checksum_valid(4));
        assert_eq!(
            expected.security.pn,
            (groups & 1 != 0).then_some([6, 5, 4, 3, 2, 1])
        );
        assert_eq!(expected.timestamp, (groups & 2 != 0).then_some(0xfeed_beef));
        assert_eq!(
            expected
                .phy
                .map(|phy| (phy.mode, phy.rate, phy.streams, phy.width)),
            (groups & 4 != 0).then_some((Mode::EhtSu, 13, 2, Width::Mhz320))
        );
        assert_eq!(expected.header.is_some(), groups & 8 != 0);
        assert_eq!(expected.channel_vector.is_some(), groups & 0x10 != 0);
        for split in 0..=bytes.len() {
            assert_eq!(
                mac_rx::parse([&bytes[..split], &bytes[split..]].into_iter())?,
                expected
            );
        }
        assert_eq!(mac_rx::parse(bytes.chunks(1))?, expected);
        for length in 0..expected.offset + 26 {
            assert!(mac_rx::parse(core::iter::once(&bytes[..length])).is_err());
        }
    }
    Ok(())
}

#[test]
fn rx_normalization_and_error_flags() -> Result<(), RxError> {
    let frame = native(0x0088, 28, false);
    let bytes = rx_frame(1, (4 << 16) | (1 << 27), 3, &frame);
    let parsed = mac_rx::parse(bytes.chunks(3))?;
    assert_eq!(parsed.aggregate, Aggregate::First);
    assert_eq!(
        parsed.payload,
        Payload::Native {
            pad: Some(26),
            ccmp_iv: true
        }
    );
    let mut frame = [0; 20];
    frame[12..14].copy_from_slice(&0x8100_u16.to_be_bytes());
    let bytes = rx_frame(0, (1 << 7) | (1 << 25), 0, &frame);
    assert_eq!(
        mac_rx::parse(bytes.chunks(3))?.payload,
        Payload::Ethernet { pad: Some(16) }
    );
    let bytes = rx_frame(0, 1 << 23, 0, &frame);
    assert_eq!(mac_rx::parse(bytes.chunks(3)), Err(RxError::Hardware));
    Ok(())
}

#[test]
fn receive_vectors_keep_gi_allocation_and_chain_validity() -> Result<(), RxError> {
    use wireless_ieee80211::phy::{Allocation, Bandwidth};
    use wireless_mac80211::rate_quality::{Format as Ppdu, Index};

    // Two-stream HE20, GI 0.8 us, MCS 11. The second reported chain is
    // unavailable and the last two are outside this board's antenna mask.
    let vector = Phy::decode([0x008b, 0, 0x4000, 0xdcd8_ff49])?;
    let rate = vector.quality_rate(Band::Ghz5)?;
    assert_eq!(rate.format, Some(Ppdu::HeSu));
    assert_eq!(rate.index, Index::Mcs(11));
    assert_eq!(rate.nss.map(core::num::NonZeroU32::get), Some(2));
    assert_eq!(rate.gi_ns.map(core::num::NonZeroU32::get), Some(800));
    assert_eq!(rate.allocation, Some(Allocation::Full(Bandwidth::M20)));
    let mut chains = [None; 8];
    chains[0] = Some(-74);
    assert_eq!(vector.received_power(3), Some((-7350, chains)));
    assert_eq!(vector.received_power(2), None);

    let reserved = Phy::decode([0x008b, 0, 0x4018, 0])?.quality_rate(Band::Ghz5)?;
    assert_eq!(reserved.gi_ns, None);
    let multi_user = Phy::decode([0x0007, 0, 0x5808, 0])?.quality_rate(Band::Ghz5)?;
    assert_eq!(multi_user.format, Some(Ppdu::HeMu));
    assert_eq!(multi_user.allocation, None);
    assert_eq!(multi_user.gi_ns.map(core::num::NonZeroU32::get), Some(1600));
    Ok(())
}

#[test]
fn rx_rate_domains() {
    for mode in 0..16_u32 {
        for rate in 0..128_u32 {
            for width in 0..8_u32 {
                let result = Phy::decode([rate, 0, (mode << 11) | width, 0]);
                let valid = matches!(mode,0..=4 | 8..=11 | 0xd..=15)
                    && width <= 5
                    && (!matches!(mode, 2 | 3) || rate <= 31)
                    && (mode != 4 || rate <= 11);
                assert_eq!(result.is_ok(), valid);
            }
        }
    }
}

#[test]
fn status_identity_ack_and_partial_records() -> Result<(), RxError> {
    let mut words = [0; 12];
    words[0] = (13 << 6) | (2 << 10) | (4 << 29) | (1 << 15) | 0xd;
    words[2] = (0x321 << 16) | (1 << 28);
    words[3] = 7 << 24;
    let status = Status::decode(words);
    assert_eq!(status.acknowledged(), Some(true));
    assert_eq!((status.wlan, status.pid, status.band), (0x321, 7, 1));
    let rate = status.rate()?;
    assert_eq!(
        (rate.mode, rate.index, rate.streams, rate.width),
        (Mode::EhtSu, 13, 3, Width::Mhz320)
    );
    words[0] |= 1 << 16;
    let failed = Status::decode(words);
    assert_eq!(failed.acknowledged(), Some(false));
    let mut bytes = vec![0; 16];
    for status in [status, failed] {
        for word in status.raw {
            bytes.extend(word.to_le_bytes());
        }
    }
    bytes[..4].copy_from_slice(&0x0001_0070_u32.to_le_bytes());
    for split in 0..=bytes.len() {
        assert_eq!(
            Reports::parse([&bytes[..split], &bytes[split..]].into_iter())?.collect::<Vec<_>>(),
            [status, failed]
        );
    }
    for len in 1..48 {
        assert_eq!(
            Reports::parse(bytes[..16 + len].chunks(3)).err(),
            Some(RxError::Truncated)
        );
    }
    Ok(())
}
