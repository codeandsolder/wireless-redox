// SPDX-License-Identifier: GPL-2.0-only
//! Real returned descriptor fields and bounded 64-bit status records.

use wireless_ath12k::tx_monitor::{
    self, Destination, Record,
    owner::BUFFER_BYTES,
    status::{DIAGNOSTIC_SEED, Error, Raw, Unit},
    tag,
};

const SIZE: usize = BUFFER_BYTES as usize;

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn descriptor(offset: u16, flags: u32) -> Destination {
    let mut bytes = [0; 16];
    bytes[..8].copy_from_slice(&0x1234_5678_89ab_cdef_u64.to_le_bytes());
    bytes[8..12].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
    bytes[12..].copy_from_slice(&(flags | u32::from(offset)).to_le_bytes());
    Destination::new(bytes)
}

#[test]
fn raw_capture_requires_the_original_fixed_mapping_and_buffer_completion() -> Result<(), String> {
    let bytes = [DIAGNOSTIC_SEED; SIZE];
    for size in [0, SIZE - 1] {
        assert_eq!(
            Raw::new(descriptor(0, 0), &bytes[..size]).err(),
            Some(Error::Mapping)
        );
    }
    let oversized = [DIAGNOSTIC_SEED; SIZE + 1];
    assert_eq!(
        Raw::new(descriptor(0, 0), &oversized).err(),
        Some(Error::Mapping)
    );
    assert_eq!(
        Raw::new(descriptor(0, 1 << 19), &bytes).err(),
        Some(Error::Loss)
    );

    for reason in 0..4 {
        let wire = descriptor(39, reason << 16 | 1 << 18 | 0x7f << 20 | 0xf << 28);
        let raw = check(Raw::new(wire, &bytes))?;
        assert_eq!(raw.descriptor(), wire);
        assert!(core::ptr::eq(raw.bytes(), &bytes));
        assert_eq!(raw.modified_lower_bound(DIAGNOSTIC_SEED), 0);
    }
    Ok(())
}

#[test]
fn inclusive_units_never_overflow_or_automatically_choose_the_other_candidate() -> Result<(), String>
{
    let bytes = [DIAGNOSTIC_SEED; SIZE];
    for offset in 0..4096_u16 {
        let wire = descriptor(offset, 2 << 16);
        let raw = check(Raw::new(wire, &bytes))?;
        for (unit, stride) in [(Unit::Byte, 1), (Unit::Dword, 4)] {
            let length = (usize::from(offset) + 1) * stride;
            if length <= SIZE {
                let extent = check(raw.extent(unit))?;
                assert_eq!(extent.bytes(), &bytes[..length]);
                assert_eq!(extent.descriptor(), wire);
                assert_eq!(extent.unit(), unit);
            } else {
                assert_eq!(
                    raw.extent(unit).err(),
                    Some(Error::Extent { unit, raw: offset })
                );
            }
        }
    }
    Ok(())
}

#[test]
fn seeded_suffix_is_a_lower_bound_not_an_extent() -> Result<(), String> {
    let mut bytes = [DIAGNOSTIC_SEED; SIZE];
    bytes[31] = 0;
    bytes[100] = 1;
    let raw = check(Raw::new(descriptor(31, 2 << 16), &bytes))?;
    assert_eq!(raw.modified_lower_bound(DIAGNOSTIC_SEED), 101);
    assert_eq!(check(raw.extent(Unit::Byte))?.bytes().len(), 32);
    assert_eq!(check(raw.extent(Unit::Dword))?.bytes().len(), 128);
    // Even contradictory bytes must not silently change the caller's unit.
    assert_eq!(raw.descriptor(), descriptor(31, 2 << 16));
    Ok(())
}

fn append(bytes: &mut Vec<u8>, tag: u16, value: &[u8]) -> Result<(), String> {
    let len = u64::try_from(value.len()).map_err(|error| error.to_string())?;
    bytes.extend_from_slice(&((u64::from(tag) << 1) | (len << 10)).to_le_bytes());
    bytes.extend_from_slice(value);
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    Ok(())
}

#[test]
fn record_iteration_preserves_unknown_and_packet_records_and_excludes_seeded_suffix()
-> Result<(), String> {
    let mut encoded = Vec::new();
    append(&mut encoded, tag::PHY_DESC, &[0; 16])?;
    append(&mut encoded, 19, &[1, 2, 3])?;
    let cookie = 0x8877_6655_4433_2211_u64;
    let mut reference = [0; 16];
    reference[..8].copy_from_slice(&cookie.to_le_bytes());
    reference[8] = 63;
    append(&mut encoded, tag::PACKET_REFERENCE, &reference)?;
    let mut bytes = [DIAGNOSTIC_SEED; SIZE];
    bytes[..encoded.len()].copy_from_slice(&encoded);
    let offset = u16::try_from(encoded.len() - 1).map_err(|error| error.to_string())?;
    let extent = check(check(Raw::new(descriptor(offset, 2 << 16), &bytes))?.extent(Unit::Byte))?;
    let mut records = extent.records();
    assert!(matches!(records.next(), Some(Ok(Record::Phy(_)))));
    assert!(
        matches!(records.next(), Some(Ok(Record::Other(tlv))) if tlv.tag() == 19 && tlv.value() == [1,2,3])
    );
    assert!(
        matches!(records.next(), Some(Ok(Record::Packet(packet))) if packet.cookie() == cookie && packet.dma_bytes() == 64)
    );
    assert_eq!(records.next(), None);
    assert_eq!(records.next(), None);
    let offset = u16::try_from(encoded.len() / 4 - 1).map_err(|error| error.to_string())?;
    let extent = check(check(Raw::new(descriptor(offset, 2 << 16), &bytes))?.extent(Unit::Dword))?;
    assert_eq!(extent.records().count(), 3);
    Ok(())
}

#[test]
fn malformed_known_length_keeps_next_boundary_but_truncated_framing_ends_iteration()
-> Result<(), String> {
    let mut encoded = Vec::new();
    append(&mut encoded, tag::PHY_DESC, &[0; 8])?;
    append(&mut encoded, tag::PACKET_REFERENCE, &[0; 16])?;
    let complete = encoded.len();
    // A terminal partial header must not look like a record from old data.
    encoded.extend_from_slice(&[0x42; 4]);
    let mut bytes = [DIAGNOSTIC_SEED; SIZE];
    bytes[..encoded.len()].copy_from_slice(&encoded);
    let offset = u16::try_from(encoded.len() - 1).map_err(|error| error.to_string())?;
    let extent = check(check(Raw::new(descriptor(offset, 3 << 16), &bytes))?.extent(Unit::Byte))?;
    let mut records = extent.records();
    assert_eq!(
        records.next(),
        Some(Err(tx_monitor::Error::Length(tag::PHY_DESC)))
    );
    assert!(matches!(records.next(), Some(Ok(Record::Packet(_)))));
    assert_eq!(records.next(), Some(Err(tx_monitor::Error::Header)));
    assert_eq!(records.next(), None);
    assert_eq!(records.next(), None);

    let offset = u16::try_from(complete - 1 - 4).map_err(|error| error.to_string())?;
    let extent = check(check(Raw::new(descriptor(offset, 1 << 16), &bytes))?.extent(Unit::Byte))?;
    let mut records = extent.records();
    assert_eq!(
        records.next(),
        Some(Err(tx_monitor::Error::Length(tag::PHY_DESC)))
    );
    assert_eq!(records.next(), Some(Err(tx_monitor::Error::Extent)));
    assert_eq!(records.next(), None);
    Ok(())
}
