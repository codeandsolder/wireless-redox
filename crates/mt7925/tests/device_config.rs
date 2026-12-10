// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::{
    capability::{Capabilities, Error as CapabilityError},
    clc::{Clc, Country, Environment, Error as ClcError, VerifiedRules},
    eeprom::{self, Block, Encapsulation},
    firmware::Ram,
    mcu::Response,
    session::{Epoch, Error, Ingress, Reply, Session},
    tlv,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, Box<dyn std::error::Error>> {
    r.map_err(|e| format!("{e:?}").into())
}

fn append_tlv(bytes: &mut Vec<u8>, tag: u16, body: &[u8]) -> TestResult {
    let start = bytes.len();
    bytes.resize(start + body.len() + 4, 0);
    checked(tlv::encode(tag, body, &mut bytes[start..]))?;
    Ok(())
}

#[test]
fn capability_count_and_optional_records() -> TestResult {
    let mut bytes = vec![6, 0, 0, 0];
    append_tlv(&mut bytes, 7, &[2, 1, 2, 3, 4, 5])?;
    append_tlv(&mut bytes, 8, &[1, 1, 1, 3, 2, 0, 1, 1, 1, 1, 3, 1, 1])?;
    append_tlv(&mut bytes, 24, &[1])?;
    append_tlv(&mut bytes, 0x20, &0x320u64.to_le_bytes())?;
    append_tlv(&mut bytes, 0x22, &[0, 0, 0, 2, 0x34, 0x12])?;
    append_tlv(&mut bytes, 0x9999, &[1, 2, 3])?;
    let caps = checked(Capabilities::parse(&bytes))?;
    assert_eq!(caps.phy.antenna_mask(), 3);
    assert_eq!(caps.phy.eht, Some(1));
    assert_eq!(caps.unicast_mac(), Some([2, 1, 2, 3, 4, 5]));
    assert_eq!(
        caps.eml.map(|e| (e.flags, e.third_link_band_limit)),
        Some((0x1234, 2))
    );
    assert!(caps.firmware_regulatory());
    for end in 0..bytes.len() {
        assert!(Capabilities::parse(&bytes[..end]).is_err());
    }
    append_tlv(&mut bytes, 7, &[2; 6])?;
    bytes[0] = 7;
    assert_eq!(
        Capabilities::parse(&bytes),
        Err(CapabilityError::Duplicate(7))
    );
    let mut short = vec![1, 0, 0, 0];
    append_tlv(&mut short, 8, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
    assert_eq!(
        Capabilities::parse(&short),
        Err(CapabilityError::Streams(0))
    );
    Ok(())
}

#[test]
fn eeprom_request_and_address_identity() -> TestResult {
    let request = eeprom::read_request(0xa71);
    assert_eq!(&request[..12], &[0, 0, 0, 0, 1, 0, 28, 0, 0x70, 0x0a, 0, 0]);
    assert!(request[12..].iter().all(|&b| b == 0));
    // Exact 80-byte payload from physical Wyse, firmware build
    // 20260813113118, RX event 0x48, seq 13, 2026-12-08.
    let response: [u8; 80] = [
        0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x4c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x0a, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let block = checked(Block::parse(&response, 0xa71))?;
    assert_eq!(block.byte(0xa70), Some(0x82));
    assert_eq!(block.byte(0xa71), Some(0));
    assert_eq!(block.byte(0xa80), None);
    assert_eq!(Block::parse(&response, 0xa80), Err(eeprom::Error::Address));
    for len in 0..response.len() {
        assert_eq!(
            Block::parse(&response[..len], 0xa71),
            Err(eeprom::Error::Geometry)
        );
    }
    let mut invalid = response;
    invalid[16] = 0;
    assert_eq!(Block::parse(&invalid, 0xa71), Err(eeprom::Error::Invalid));
    invalid = response;
    invalid[4] = 1; // request tag, not a response
    assert_eq!(Block::parse(&invalid, 0xa71), Err(eeprom::Error::Geometry));
    Ok(())
}

fn clc_record(bytes: &mut Vec<u8>, index: u8, board: u8, data: &[u8]) -> TestResult {
    let mut header = [0; 16];
    header[..4].copy_from_slice(&u32::try_from(data.len() + 16)?.to_le_bytes());
    header[4] = index;
    header[5] = 2;
    if index < 2 {
        header[6] = 255;
        header[7] = board;
        header[8] = 1;
    } else {
        header[6] = board;
    }
    bytes.extend(header);
    bytes.extend(data);
    Ok(())
}

fn power_data() -> Vec<u8> {
    let mut data = vec![0; 32];
    data[0] = 1;
    data[4..8].copy_from_slice(&32u32.to_le_bytes());
    data[8..12].copy_from_slice(&3u32.to_le_bytes());
    data[16..24].copy_from_slice(b"PLAB\x01\x12\0\0");
    data[24..32].copy_from_slice(b"00CD\x01\x34\0\0");
    data.extend([1, 2, 3]);
    data
}

fn reg_data() -> Vec<u8> {
    let mut data = vec![0; 16 + 20 + 32];
    data[..2].copy_from_slice(b"PL");
    data[2] = 1;
    data[4] = 1;
    data[8] = 1;
    for (i, b) in data[16..].iter_mut().enumerate() {
        *b = i.to_le_bytes()[0];
    }
    data.extend([8, 7, 6, 5]);
    data
}

#[test]
fn board_specific_tables_and_requests() -> TestResult {
    let mut bytes = Vec::new();
    clc_record(&mut bytes, 0, 0, &power_data())?;
    clc_record(&mut bytes, 1, 1, &power_data())?;
    let mut be = [0; 16];
    be[0] = 1;
    be[4..6].copy_from_slice(b"PL");
    clc_record(&mut bytes, 2, 1, &be)?;
    clc_record(&mut bytes, 3, 1, &reg_data())?;
    let board = Encapsulation::from_hardware_type(0x81);
    let clc = checked(Clc::parse(&bytes, board))?;
    assert!(clc.power.is_none());
    let table = clc.extended.ok_or("missing extended")?;
    let pl = checked(Country::new(*b"PL"))?;
    let de = checked(Country::new(*b"DE"))?;
    assert_eq!(table.rule_count(), 2);
    assert_eq!(table.segment_count(), 1);
    assert_eq!(
        table.selection(de, Environment::Outdoor, false),
        Err(ClcError::Country)
    );
    assert_eq!(
        checked(table.selection(de, Environment::Outdoor, true))?,
        (Country::WORLD, Environment::Indoor)
    );
    let rule = table.rules(pl).next().ok_or("missing power")?;
    let mut output = [0xaa; 256];
    assert_eq!(checked(rule.encode(Environment::Indoor, &mut output))?, 87);
    assert_eq!(
        &output[..20],
        &[
            0, 0, 0, 0, 3, 0, 83, 0, 2, 0, 3, 0, 1, 1, 0, 0, b'P', b'L', b'A', b'B'
        ]
    );
    assert_eq!(&output[84..88], &[1, 2, 3, 0xaa]);
    assert_eq!(rule.channel_flags(), 0x12);
    assert!(clc.eht.ok_or("missing EHT")?.blocks_eht(pl));
    let db = clc.regulatory.ok_or("missing regulatory")?;
    assert_eq!(db.trailing_metadata(), [8, 7, 6, 5]);
    let entry = checked(db.entry(pl))?;
    assert_eq!(checked(entry.encode(&mut output))?, 140);
    assert_eq!(
        &output[..24],
        &[
            0, 0, 0, 0, 6, 0, 136, 0, 1, 1, 0, 0, 52, 0, 0, 0, b'P', b'L', 0, 0, 1, 0, 0, 0
        ]
    );
    assert_eq!(&output[88..140], entry.data());
    assert!(Clc::parse(&bytes, Encapsulation::from_hardware_type(3)).is_err());
    clc_record(&mut bytes, 1, 1, &power_data())?;
    assert!(matches!(
        Clc::parse(&bytes, board),
        Err(ClcError::Duplicate)
    ));
    Ok(())
}

#[test]
fn malformed_segments() -> TestResult {
    let mut power = power_data();
    power[20] = 2;
    let mut bytes = Vec::new();
    clc_record(&mut bytes, 0, 0, &power)?;
    assert!(matches!(
        Clc::parse(&bytes, Encapsulation::from_hardware_type(0)),
        Err(ClcError::Segment)
    ));
    Ok(())
}

#[test]
fn captured_signed_regulatory_reply() -> TestResult {
    // Actual Wyse firmware event 0x98, 20260813113118, PL.
    let event: [u8; 220] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x06, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x09,
        0x00, 0x00, 0xb2, 0x09, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x32, 0x14, 0x00, 0x00, 0x82, 0x14, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x82, 0x14, 0x00, 0x00, 0xd2, 0x14, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x90, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x72, 0x15, 0x00, 0x00, 0x4e, 0x16, 0x00, 0x00, 0xa0, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x90, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x67, 0x16, 0x00, 0x00, 0xcb, 0x16, 0x00, 0x00, 0x50,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x39, 0x17, 0x00, 0x00, 0x19, 0x19, 0x00,
        0x00, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x08, 0x04, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let rules = checked(VerifiedRules::parse(&event))?;
    assert_eq!(rules.dfs_region, 2);
    assert_eq!(
        rules
            .rules()
            .map(|r| (r.start_khz, r.end_khz, r.bandwidth_khz, r.eirp, r.flags))
            .collect::<Vec<_>>(),
        [
            (2_402_000, 2_482_000, 40_000, 0, 0x40800),
            (5_170_000, 5_250_000, 80_000, 0, 0x40800),
            (5_250_000, 5_330_000, 80_000, 0, 0x40890),
            (5_490_000, 5_710_000, 160_000, 0, 0x40890),
            (5_735_000, 5_835_000, 80_000, 0, 0x40800),
            (5_945_000, 6_425_000, 160_000, 0, 0x40880),
        ]
    );
    for len in 0..event.len() {
        assert!(VerifiedRules::parse(&event[..len]).is_err());
    }
    for (offset, value) in [(4, 6), (6, 216), (8, 5), (36, 0)] {
        let mut bad = event;
        bad[offset] = value;
        assert!(VerifiedRules::parse(&bad).is_err());
    }
    let mut bad = event.to_vec();
    bad.push(0);
    assert!(VerifiedRules::parse(&bad).is_err());
    Ok(())
}

#[test]
fn unified_result_requires_event_and_command_identity() -> TestResult {
    let epoch = Epoch {
        device: core::num::NonZeroU64::MIN,
        generation: core::num::NonZeroU64::MIN,
    };
    let mut session = Session::new(epoch);
    let mut header = [0; 64];
    assert_eq!(
        session.prepare(eeprom::READ, Reply::UnifiedResult, 0, &mut header),
        Err(Error::ReplyPolicy)
    );
    let ticket = checked(session.prepare(eeprom::SELECT, Reply::UnifiedResult, 12, &mut header))?;
    checked(session.published(ticket))?;
    let mut frame = [0; 52];
    frame[37] = ticket.sequence().get();
    frame[38] = 2;
    frame[36] = 2;
    frame[44] = 0x2d;
    assert_eq!(
        checked(session.receive(epoch, wireless_mt7925::pci::RingKind::RxMcu, &frame))?,
        Ingress::Unmatched
    );
    frame[36] = 1;
    frame[44] = 0x2c;
    assert_eq!(
        checked(session.receive(epoch, wireless_mt7925::pci::RingKind::RxMcu, &frame))?,
        Ingress::Unmatched
    );
    frame[44] = 0x2d;
    frame[48] = 9;
    assert_eq!(
        checked(session.receive(epoch, wireless_mt7925::pci::RingKind::RxMcu, &frame))?,
        Ingress::Completed {
            ticket,
            response: Response::Status(9)
        }
    );
    assert!(session.is_idle());
    Ok(())
}

#[test]
#[ignore = "requires installed vendor firmware fixture"]
fn installed_vendor_clc() -> TestResult {
    let bytes = std::fs::read("tests/fixtures/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin")?;
    let ram = checked(Ram::parse(&bytes))?;
    let pl = checked(Country::new(*b"PL"))?;
    for (board, expected_rules, tail) in [(0, 1217, 0), (1, 1236, 8)] {
        let clc = checked(Clc::from_ram(ram, Encapsulation::from_hardware_type(board)))?
            .ok_or("missing CLC")?;
        let power = clc.power.ok_or("missing power")?;
        assert_eq!(power.rule_count(), expected_rules);
        assert_eq!(power.rules(pl).count(), 3);
        assert_eq!(clc.extended.ok_or("missing extended")?.rules(pl).count(), 3);
        assert!(clc.eht.is_some());
        let db = clc.regulatory.ok_or("missing database")?;
        assert_eq!(db.entries().count(), 250);
        assert_eq!(db.trailing_metadata().len(), tail);
        let entry = checked(db.entry(pl))?;
        let mut output = vec![0; 4096];
        let count = checked(entry.encode(&mut output))?;
        assert_eq!(&output[88..count], entry.data());
        println!(
            "board {board}: {} power rules, {} signed records",
            power.rule_count(),
            db.entries().count()
        );
    }
    Ok(())
}
