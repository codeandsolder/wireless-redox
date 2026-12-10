// SPDX-License-Identifier: GPL-2.0-only
//! Original observer stream validation, independent of firmware TLV decoding.
use wireless_ath12k::{
    ce_hw::Chip,
    ppdu_telemetry::{
        Profile,
        capture::{Capture, Error, MAX_BYTES},
    },
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn envelope(count: u64, losses: [u64; 4]) -> Vec<u8> {
    let mut bytes = b"WRPPDU1\0".to_vec();
    bytes.extend_from_slice(&count.to_le_bytes());
    for loss in losses {
        bytes.extend_from_slice(&loss.to_le_bytes());
    }
    bytes
}

fn append(bytes: &mut Vec<u8>, member: u32, time: u64, message: &[u8]) -> Test {
    bytes.extend_from_slice(&time.to_le_bytes());
    bytes.extend_from_slice(&member.to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(message.len())?.to_le_bytes());
    bytes.extend_from_slice(message);
    Ok(())
}

// The first fragment has one unknown tag, plus original transport suffix.
const FIRST: &[u8] = &[
    0x1d, 0x05, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0, 0x77, 0x10,
    0, 0, 0xaa, 0xbb,
];
const SECOND: &[u8] = &[
    0x1d, 0x05, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0,
];

#[test]
fn original_physical_members_are_distinct_even_with_identical_wire_ids() -> Test {
    let mut bytes = envelope(2, [0; 4]);
    append(&mut bytes, 0, 100, FIRST)?;
    append(&mut bytes, 1, 100, SECOND)?;
    let capture = Capture::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    assert!(capture.stats().lossless());
    let records: Vec<_> = capture.iter().collect();
    let [first, second] = records.as_slice() else {
        return Err("wrong record count".into());
    };
    assert_eq!(first.chip, Chip::Ipq5332);
    assert_eq!(second.chip, Chip::Qcn6432);
    assert_eq!(first.bytes, FIRST);
    assert_eq!(second.bytes, SECOND);
    let first = first
        .report(Profile::Backports)
        .map_err(|error| format!("{error:?}"))?;
    let second = second
        .report(Profile::Backports)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(first.header().ppdu, second.header().ppdu);
    assert_eq!(first.trailing(), &[0xbb]);
    assert_eq!(first.iter().count(), 1);
    Ok(())
}

#[test]
fn no_partial_envelope_or_forged_source_is_accepted() -> Test {
    let mut bytes = envelope(2, [0; 4]);
    append(&mut bytes, 0, 100, FIRST)?;
    append(&mut bytes, 1, 101, SECOND)?;
    for cut in 0..bytes.len() {
        assert!(Capture::parse(&bytes[..cut]).is_err(), "accepted cut {cut}");
    }
    bytes.push(0);
    assert_eq!(Capture::parse(&bytes), Err(Error::Extent));
    let mut bytes = envelope(1, [0; 4]);
    append(&mut bytes, 2, 100, FIRST)?;
    assert_eq!(Capture::parse(&bytes), Err(Error::Member));
    let mut bytes = envelope(2, [0; 4]);
    append(&mut bytes, 0, 100, FIRST)?;
    append(&mut bytes, 1, 99, SECOND)?;
    assert_eq!(Capture::parse(&bytes), Err(Error::Clock));
    let mut bytes = envelope(1, [0; 4]);
    append(&mut bytes, 0, 100, &[0; 16])?;
    assert_eq!(Capture::parse(&bytes), Err(Error::Message));
    assert_eq!(
        Capture::parse(&vec![0; MAX_BYTES + 1]),
        Err(Error::Capacity)
    );
    Ok(())
}

#[test]
fn losses_and_firmware_decode_failure_remain_independent() -> Test {
    let mut bytes = envelope(1, [1, 2, 3, 1]);
    let mut malformed = FIRST.to_vec();
    if let Some(len) = malformed.get_mut(2) {
        *len = 99;
    }
    append(&mut bytes, 1, 10, &malformed)?;
    let capture = Capture::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    let stats = capture.stats();
    assert!(!stats.lossless());
    assert_eq!(stats.unknown_source, 1);
    assert_eq!(stats.rejected, 2);
    assert_eq!(stats.capacity_dropped, 3);
    assert_eq!(stats.binding_changed, 1);
    let record = capture.iter().next().ok_or("missing original report")?;
    assert_eq!(record.bytes, malformed);
    assert!(record.report(Profile::Backports).is_err());
    Ok(())
}

#[test]
fn raw_framing_preserves_unknown_and_undersized_records_for_qualification() -> Test {
    use wireless_ath12k::ppdu_telemetry::{Framing, Report, Tlv};

    // The known rate tag is too short. Its extent is nevertheless valid,
    // and the subsequent unknown record must still be observable.
    let bytes = [
        0x1d, 0x05, 0x0d, 0x00, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x40, 0, 0, 1,
        2, 3, 4, 0x77, 0x10, 0, 0, 0xaa, 0xbb, 0xcc,
    ];
    let framing = Framing::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    assert_eq!(framing.header.ppdu, 0x1234_5678);
    assert_eq!(framing.trailing, &[0xbb, 0xcc]);
    assert!(Report::parse(Profile::Backports, &bytes).is_err());
    let (rate, rest) = Tlv::parse_prefix(framing.payload).map_err(|error| format!("{error:?}"))?;
    assert_eq!((rate.tag(), rate.value), (2, &[1, 2, 3, 4][..]));
    let (unknown, rest) = Tlv::parse_prefix(rest).map_err(|error| format!("{error:?}"))?;
    assert_eq!((unknown.tag(), unknown.value), (0x77, &[0xaa][..]));
    assert_eq!(rest, []);
    assert!(Tlv::parse_prefix(&[2, 0x40, 0, 0, 1]).is_err());
    // A raw zero-length record is not an implicit lifetime boundary.
    let (zero, rest) =
        Tlv::parse_prefix(&[0x77, 0, 0, 0, 0xff]).map_err(|error| format!("{error:?}"))?;
    assert_eq!(zero.tag(), 0x77);
    assert_eq!(zero.value, []);
    assert_eq!(rest, &[0xff]);
    assert!(Framing::parse(&bytes[..28]).is_err());
    Ok(())
}
