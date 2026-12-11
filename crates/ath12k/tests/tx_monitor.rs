// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 TX monitor wire behavior, with synthetic hardware TLV vectors.
use core::num::NonZeroU16;
use wireless_ath12k::{
    htt::{Direction, RingId, Route},
    tx_monitor::{Config, Error, Filter, Obss, Record, Reuse, Schedule, Tlv},
};

fn config(filter: Filter) -> Config {
    Config {
        route: Route {
            id: RingId::TxMonitorHostDestination,
            direction: Direction::HardwareToSoftware,
            pdev: 1,
        },
        buffer_bytes: NonZeroU16::new(2048).unwrap_or(NonZeroU16::MIN),
        filter,
    }
}

#[test]
fn metadata_capture_is_full_width_and_has_no_packet_logging() -> Result<(), Error> {
    let c = config(Filter::PowerEvidence);
    // HTT header 0x1b, local PDEV 1, destination ring 10,
    // enable, buffer 2048; neither packet capture nor compaction.
    let enabled = c.encode()?;
    assert_eq!(
        enabled,
        [
            0x1b, 1, 10, 4, 0, 8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x38, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0,
            0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0,
        ]
    );
    let disabled = config(Filter::Disabled).encode()?;
    assert_eq!(&disabled[..8], &[0x1b, 1, 10, 0, 0, 8, 0, 0]);
    assert!(disabled[8..].iter().all(|byte| *byte == 0));
    for route in [
        Route {
            id: RingId::RxMonitorHostDestination,
            ..c.route
        },
        Route {
            id: RingId::TxMonitorHostBuffer,
            ..c.route
        },
        Route {
            direction: Direction::SoftwareToHardware,
            ..c.route
        },
        Route { pdev: 0, ..c.route },
        Route { pdev: 4, ..c.route },
    ] {
        assert_eq!(Config { route, ..c }.encode(), Err(Error::Route));
    }
    for size in [8, 88, 95, 97, 4096, u16::MAX] {
        assert_eq!(
            Config {
                buffer_bytes: NonZeroU16::new(size).unwrap_or(NonZeroU16::MIN),
                ..c
            }
            .encode(),
            Err(Error::Buffer)
        );
    }
    Ok(())
}

fn wire(tag: u16, value: &[u8]) -> Vec<u8> {
    let len = u64::try_from(value.len()).unwrap_or_default();
    let mut bytes = (u64::from(tag) << 1 | len << 10 | 17 << 26 | 0xabc0 << 32)
        .to_le_bytes()
        .to_vec();
    bytes.extend_from_slice(value);
    bytes.resize(bytes.len().next_multiple_of(8), 0x55);
    bytes
}

#[test]
fn preserves_unknown_records_and_rejects_all_truncations() -> Result<(), Error> {
    let unknown = wire(511, &[5, 6, 7]);
    let setup = wire(157, &[0; 40]);
    let stream = [unknown.clone(), setup.clone()].concat();
    let (tlv, rest) = Tlv::split(&stream)?;
    assert_eq!(tlv.tag(), 511);
    assert_eq!(tlv.user(), 17);
    assert_eq!(tlv.header() >> 32, 0xabc0);
    assert_eq!(tlv.value(), &[5, 6, 7]);
    assert_eq!(tlv.decode(), Ok(Record::Other(tlv)));
    assert_eq!(rest, setup);
    let (tlv, rest) = Tlv::split(rest)?;
    assert_eq!(rest, []);
    assert!(matches!(tlv.decode(), Ok(Record::Setup(_))));
    for size in 0..unknown.len() {
        assert!(Tlv::split(&unknown[..size]).is_err());
    }
    for (tag, len) in [(72, 16), (157, 40), (182, 16), (185, 88), (237, 16)] {
        for size in [0, len - 1, len + 1] {
            let bytes = wire(tag, &vec![0; size]);
            let (tlv, _) = Tlv::split(&bytes)?;
            assert_eq!(tlv.decode(), Err(Error::Length(tag)));
        }
    }
    Ok(())
}

#[test]
fn setup_and_start_preserve_scheduler_namespace() -> Result<(), Error> {
    let mut setup = [0; 40];
    setup[..7].copy_from_slice(&[0x78, 0x56, 0x34, 0x12, 0, 0x74, 0xea]);
    let bytes = wire(157, &setup);
    let (tlv, _) = Tlv::split(&bytes)?;
    let Record::Setup(s) = tlv.decode()? else {
        return Err(Error::Length(157));
    };
    assert_eq!(s.raw(), &setup);
    assert_eq!(
        s.schedule(),
        Schedule {
            id: 0x1234_5678,
            ring: 10
        }
    );
    assert_eq!(
        s.reuse(),
        Reuse {
            alternate_power: true,
            static_two_power: false,
            obss: Some(Obss::NonSrg),
            srp: true,
        }
    );
    let mut start = [0; 16];
    start[..7].copy_from_slice(&[0x78, 0x56, 0x34, 0x12, 0, 0xfd, 0xea]);
    let bytes = wire(182, &start);
    let (tlv, _) = Tlv::split(&bytes)?;
    let Record::Start(r) = tlv.decode()? else {
        return Err(Error::Length(182));
    };
    assert_eq!(r.schedule(), s.schedule());
    assert_eq!(r.reason(), 5);
    Ok(())
}

#[test]
fn terminal_power_is_signed_and_class_depends_on_obss_flag() -> Result<(), Error> {
    let mut end = [0; 88];
    end[1] = 0xa0;
    end[2] = 1;
    end[7] = 0x98;
    end[8..16].copy_from_slice(&[0xf8, 0xff, 0xff, 0xff, 0x08, 0, 0, 0]);
    end[48..56].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    end[78] = 0x80;
    end[79] = 0x7f;
    // An independently set SRG selector is not a class when OBSS-PD is off.
    for (status, high, class, srp) in [
        (0x80, 0, None, false),
        (0x80, 1, None, true),
        (0x20, 2, Some(Obss::Srg), false),
        (0xe0, 3, Some(Obss::NonSrg), true),
    ] {
        end[62] = status;
        end[63] = high;
        let bytes = wire(185, &end);
        let (tlv, _) = Tlv::split(&bytes)?;
        let Record::End(r) = tlv.decode()? else {
            return Err(Error::Length(185));
        };
        assert_eq!(r.raw(), &end);
        assert_eq!(r.reuse().obss, class);
        assert_eq!(r.reuse().srp, srp);
        assert_eq!(r.reuse().alternate_power, status & 0x20 != 0);
        assert_eq!(r.reuse().static_two_power, status & 0x40 != 0);
        assert_eq!(r.result(), 13); // preserve unrecognized result codes.
        assert!(r.phy_abort_valid());
        assert!(r.only_null_delimiters());
        assert_eq!(r.timestamps(), (0xffff_fff8, 8));
        assert_eq!(r.phy_info(), Some(0x0807_0605_0403_0201));
        assert_eq!(r.commanded_power().shared.mbm(), -3200);
        assert_eq!(r.commanded_power().unshared.mbm(), 3175);
    }
    end[7] = 0;
    let bytes = wire(185, &end);
    let (tlv, _) = Tlv::split(&bytes)?;
    let Record::End(r) = tlv.decode()? else {
        return Err(Error::Length(185));
    };
    assert_eq!(r.phy_info(), None);
    Ok(())
}

#[test]
fn phy_programmed_and_coexistence_granted_are_distinct() -> Result<(), Error> {
    let mut ppdu = [0; 16];
    ppdu.copy_from_slice(&[
        1, 2, 3, 4, 5, 6, 7, 8, 0x55, 0xaa, 0xd0, 0x52, 0xf9, 0x21, 0x80, 0,
    ]);
    let bytes = wire(237, &ppdu);
    let (tlv, _) = Tlv::split(&bytes)?;
    let Record::Ppdu(p) = tlv.decode()? else {
        return Err(Error::Length(237));
    };
    assert_eq!(p.timestamp(), 0x0807_0605_0403_0201);
    assert_eq!(p.subbands(), 0xaa55);
    assert_eq!(p.bandwidth(), 5);
    assert_eq!(p.antennas(), 0xa5);
    assert!(p.alternate_grant());
    assert_eq!(p.granted_power().shared.quarter_dbm(), -7);
    assert_eq!(p.granted_power().unshared.quarter_dbm(), 33);

    let mut phy = [0; 16];
    // PHY descriptor carries power across byte boundaries.
    phy[5..8].copy_from_slice(&[0xf2, 0x43, 0x02]);
    let bytes = wire(72, &phy);
    let (tlv, _) = Tlv::split(&bytes)?;
    let Record::Phy(p) = tlv.decode()? else {
        return Err(Error::Length(72));
    };
    assert_eq!(p.programmed_power().shared.quarter_dbm(), -7);
    assert_eq!(p.programmed_power().unshared.quarter_dbm(), 33);
    assert!(p.measurement_latch());
    Ok(())
}

#[test]
fn destination_never_aliases_response_and_schedule_or_drops_and_cookies() {
    use wireless_ath12k::tx_monitor::{Completion, Destination, EndReason, WindowId};
    // Full 64-bit cookie is intentionally larger than the RX monitor pool ID.
    let bytes = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x78, 0x56, 0x34, 0x12, 0xff, 0x07, 0x96,
        0xa2,
    ];
    let entry = Destination::new(bytes);
    assert_eq!(entry.raw(), bytes);
    assert_eq!(entry.window(), WindowId::Initiator(0x1234_5678));
    assert_eq!(entry.ring(), 0x29);
    assert_eq!(entry.loops(), 10);
    assert_eq!(
        entry.completion(),
        Completion::Buffer {
            cookie: 0x8877_6655_4433_2211,
            end_offset: 2047,
            reason: EndReason::Terminal,
        }
    );
    let mut response = bytes;
    response[14] = 0x92;
    assert_eq!(
        Destination::new(response).window(),
        WindowId::Response(0x1234_5678)
    );
    for (flags, reason) in [
        (0, EndReason::Full),
        (1, EndReason::Flush),
        (2, EndReason::Terminal),
        (3, EndReason::Truncated),
    ] {
        let mut b = bytes;
        b[14] = (b[14] & !3) | flags;
        assert!(
            matches!(Destination::new(b).completion(), Completion::Buffer { reason: r, .. } if r == reason)
        );
    }

    let mut loss = bytes;
    // 1023 dropped PPDUs, 257 MPDUs, 514 TLVs, terminal seen.
    loss[..4].copy_from_slice(&[0xff, 0x07, 0x24, 0x60]);
    loss[14] |= 8;
    assert_eq!(
        Destination::new(loss).completion(),
        Completion::Drop {
            ppdus: 1023,
            mpdus: 257,
            tlvs: 514,
            terminal_seen: Some(true),
        }
    );
    loss[..4].copy_from_slice(&[0x01, 0, 0, 0x40]);
    assert_eq!(
        Destination::new(loss).completion(),
        Completion::Drop {
            ppdus: 1,
            mpdus: 0,
            tlvs: 0,
            terminal_seen: None,
        }
    );
}

#[test]
fn unexpected_packet_references_retain_full_cookie_and_exact_dma_length() -> Result<(), Error> {
    let mut packet = [0; 16];
    packet[..8].copy_from_slice(&0xfedc_ba98_7654_3210_u64.to_le_bytes());
    for (length, flags, expected, continuation, truncated) in [
        (0_u16, 0, 1, false, false),
        (2047, 1, 2048, true, false),
        (4095, 2, 4096, false, true),
        (4095, 3, 4096, true, true),
    ] {
        packet[8..10].copy_from_slice(&length.to_le_bytes());
        packet[10] = flags;
        let bytes = wire(442, &packet);
        let (tlv, rest) = Tlv::split(&bytes)?;
        assert_eq!(rest, []);
        let Record::Packet(reference) = tlv.decode()? else {
            return Err(Error::Length(442));
        };
        assert_eq!(reference.raw(), &packet);
        assert_eq!(reference.cookie(), 0xfedc_ba98_7654_3210);
        assert_eq!(reference.dma_bytes(), expected);
        assert_eq!(reference.continuation(), continuation);
        assert_eq!(reference.truncated(), truncated);
        assert!(!reference.has_reserved_bits());
    }
    for (index, bit) in [(9, 0x10), (10, 4), (11, 1), (12, 1), (15, 0x80)] {
        let mut malformed = packet;
        malformed[index] |= bit;
        let bytes = wire(442, &malformed);
        let Record::Packet(reference) = Tlv::split(&bytes)?.0.decode()? else {
            return Err(Error::Length(442));
        };
        assert!(reference.has_reserved_bits());
        assert_eq!(reference.cookie(), 0xfedc_ba98_7654_3210);
        assert_eq!(reference.dma_bytes(), 4096);
    }
    for len in [8, 12, 15, 17] {
        let bytes = wire(442, &vec![0; len]);
        assert_eq!(Tlv::split(&bytes)?.0.decode(), Err(Error::Length(442)));
    }
    Ok(())
}
