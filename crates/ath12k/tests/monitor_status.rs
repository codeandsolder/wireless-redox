// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    monitor::{End, Record},
    monitor_status::{
        BUFFER_ADDRESS, Cursor, DOT11_OFFSET, DUMMY, Discard, Error, Event, Fragment, PPDU_END,
        STATUS_DONE, VisitError,
    },
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn tlv(tag: u16, len: u16, user: u8, value: &[u8]) -> Vec<u8> {
    let header = (u64::from(tag) << 1)
        | (u64::from(len) << 10)
        | (u64::from(user) << 26)
        | (0x1234_5678_u64 << 32);
    let mut bytes = header.to_le_bytes().to_vec();
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(8), 0x5a);
    bytes
}

fn reference(id: u64, length: u16) -> Vec<u8> {
    let mut value = id.to_le_bytes().to_vec();
    value.extend(length.to_le_bytes());
    value.extend([1, 0, 0, 0, 0, 0]);
    tlv(BUFFER_ADDRESS, 16, 5, &value)
}

fn record(ppdu: u32, end: End, bytes: &[u8]) -> Result<Record, String> {
    Ok(Record {
        id: 0,
        ppdu,
        end,
        bytes: check(u16::try_from(bytes.len()))?,
        initiator: true,
        ring: 184,
        loops: 1,
    })
}

#[test]
fn classification_overview_does_not_consume_nested_phy_records() -> Result<(), String> {
    let mut bytes = tlv(PPDU_END, 2047, 63, &[1, 2, 3, 4]);
    bytes.extend(tlv(100, 8, 17, &[5; 8]));
    bytes.extend(reference(0x1234_5678_ffff_0123, 2043));
    bytes.extend(tlv(STATUS_DONE, 0, 0, &[]));
    // Unused trailing DMA bytes are not additional records.
    bytes.extend([0xff; 19]);
    let fragment = check(Fragment::parse(&bytes))?;
    assert!(fragment.done());
    let records: Vec<_> = fragment.iter().collect();
    assert_eq!(records.len(), 4);
    let overview = records.first().ok_or("overview")?;
    assert_eq!(overview.tag, PPDU_END);
    assert_eq!(overview.declared, 2047);
    assert_eq!(overview.user, 63);
    assert_eq!(overview.value, [1, 2, 3, 4]);
    let phy = records.get(1).ok_or("phy")?;
    assert_eq!(phy.tag, 100);
    assert_eq!(phy.user, 17);
    assert_eq!(phy.value, [5; 8]);
    assert_eq!(phy.header >> 32, 0x1234_5678);
    let address = check(records.get(2).ok_or("address")?.packet())?.ok_or("packet")?;
    assert_eq!(address.cookie(), 0x1234_5678_ffff_0123);
    assert_eq!(address.id(), 0x3_0123);
    assert_eq!(address.dma_length(), 2043);
    assert_eq!(address.extent(), 2048);
    Ok(())
}

#[test]
fn all_tag_length_and_user_fields_decode_without_casts() -> Result<(), String> {
    for tag in 1..512 {
        if matches!(tag, PPDU_END | BUFFER_ADDRESS) {
            continue;
        }
        for user in [0, 1, 31, 63] {
            for length in [0_u16, 1, 7, 8, 9, 255, 4095] {
                let bytes = tlv(tag, length, user, &vec![0; usize::from(length)]);
                let fragment = check(Fragment::parse(&bytes))?;
                let record = fragment.iter().next().ok_or("record")?;
                assert_eq!(
                    (record.tag, record.declared, record.user),
                    (tag, length, user)
                );
                assert_eq!(
                    record.value.len(),
                    if matches!(tag, DUMMY | STATUS_DONE) {
                        0
                    } else {
                        usize::from(length)
                    }
                );
            }
        }
    }
    Ok(())
}

#[test]
fn terminal_markers_do_not_require_their_advertised_value() -> Result<(), String> {
    // The fourth physical boot rejected STATUS_DONE in a 95-byte record.
    // Reconstruct that extent, not the unavailable original payload.
    // Header at offset 80, seven unused bytes, arbitrary advertised length.
    for tag in [0, DUMMY, STATUS_DONE] {
        for length in 0..=4095 {
            let mut bytes = tlv(100, 72, 0, &[0; 72]);
            bytes.extend(tlv(tag, length, 63, &[]));
            bytes.extend([0xff; 7]);
            assert_eq!(bytes.len(), 95);
            let fragment = check(Fragment::parse(&bytes))?;
            let records: Vec<_> = fragment.iter().collect();
            assert_eq!(records.len(), 2);
            let marker = records.last().ok_or("marker")?;
            assert_eq!(
                (marker.tag, marker.declared, marker.user),
                (tag, length, 63)
            );
            assert!(marker.value.is_empty());
            assert_eq!(fragment.done(), tag != DUMMY);
        }
    }
    Ok(())
}

#[test]
fn link_qualified_headers_do_not_count_link_ids_as_length() -> Result<(), String> {
    for source in 0..8_u64 {
        for destination in 0..8_u64 {
            for length in [0_u16, 1, 7, 8, 511] {
                let mut bytes = tlv(100, length, 63, &vec![0; usize::from(length)]);
                let raw = u64::from_le_bytes(*bytes.first_chunk::<8>().ok_or("header")?)
                    | (1 << 25)
                    | (source << 22)
                    | (destination << 19);
                bytes[..8].copy_from_slice(&raw.to_le_bytes());
                bytes.extend(tlv(STATUS_DONE, 4095, 0, &[]));
                let fragment = check(Fragment::parse(&bytes))?;
                let records: Vec<_> = fragment.iter().collect();
                assert_eq!(records.len(), 2);
                let first = records.first().ok_or("first")?;
                assert_eq!(first.header, raw);
                assert_eq!((first.tag, first.declared, first.user), (100, length, 63));
                assert_eq!(first.value.len(), usize::from(length));
                assert!(fragment.done());
            }
        }
    }
    Ok(())
}

#[test]
fn malformed_header_value_and_capture_are_rejected_before_visiting() -> Result<(), String> {
    for length in 1..8 {
        assert_eq!(Fragment::parse(&vec![0; length]), Err(Error::Header));
    }
    let bytes = tlv(12, 16, 0, &[0; 8]);
    assert_eq!(
        Fragment::parse(&bytes),
        Err(Error::Value {
            header: u64::from_le_bytes(*bytes.first_chunk::<8>().ok_or("header")?),
            available: 8
        })
    );
    let bytes = tlv(PPDU_END, 2047, 0, &[]);
    assert_eq!(
        Fragment::parse(&bytes),
        Err(Error::Value {
            header: u64::from_le_bytes(*bytes.first_chunk::<8>().ok_or("header")?),
            available: 0
        })
    );
    let bytes = tlv(BUFFER_ADDRESS, 8, 0, &[0; 8]);
    assert_eq!(Fragment::parse(&bytes), Err(Error::Address));
    let bytes = reference(2, 2044);
    assert_eq!(Fragment::parse(&bytes), Err(Error::CaptureExtent(2044)));

    let mut bytes = tlv(12, 8, 0, &[0; 8]);
    bytes.extend(reference(2, u16::MAX));
    let mut cursor = Cursor::default();
    let mut visited = 0;
    let result = cursor.visit(record(1, End::Ppdu, &bytes)?, &bytes, |_| {
        visited += 1;
        Ok::<(), ()>(())
    });
    assert_eq!(
        result,
        Err(VisitError::Wire(Error::CaptureExtent(u16::MAX)))
    );
    assert_eq!(visited, 0);
    assert_eq!(
        cursor.visit(record(1, End::Full, &bytes)?, &[], |_| Ok::<(), ()>(())),
        Err(VisitError::Wire(Error::Inactive))
    );
    let mut cursor = Cursor::default();
    assert_eq!(
        cursor.visit(record(1, End::Full, &bytes)?, &[], |_| Ok::<(), ()>(())),
        Err(VisitError::Wire(Error::StatusExtent))
    );
    Ok(())
}

#[test]
fn final_value_may_end_before_alignment_padding() -> Result<(), String> {
    let mut bytes = tlv(77, 3, 0, &[1, 2, 3]);
    bytes.truncate(11);
    let fragment = check(Fragment::parse(&bytes))?;
    assert_eq!(fragment.iter().next().ok_or("record")?.value, [1, 2, 3]);
    bytes.truncate(10);
    assert_eq!(
        Fragment::parse(&bytes),
        Err(Error::Value {
            header: u64::from_le_bytes(*bytes.first_chunk::<8>().ok_or("header")?),
            available: 2
        })
    );
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
enum Seen {
    Begin(u32),
    Tag(u32, u16),
    Complete(u32),
    Discard(u32, Discard),
}

const fn observe(event: Event<'_>) -> Seen {
    match event {
        Event::Begin(id) => Seen::Begin(id),
        Event::Tlv { ppdu, tlv } => Seen::Tag(ppdu, tlv.tag),
        Event::Complete(id) => Seen::Complete(id),
        Event::Discard { ppdu, reason } => Seen::Discard(ppdu, reason),
    }
}

#[test]
fn ppdu_continuation_replacement_flush_and_completion_across_polls() -> Result<(), String> {
    let mut cursor = Cursor::default();
    let mut first = tlv(192, 8, 0, &[1; 8]);
    first.extend(tlv(DUMMY, 0, 0, &[]));
    first.extend([0xff; 17]);
    let second = reference(1, DOT11_OFFSET);
    let last = tlv(STATUS_DONE, 4095, 0, &[]);
    let mut seen = Vec::new();
    for (ppdu, end, bytes) in [
        (10, End::Full, first.as_slice()),
        (10, End::Full, second.as_slice()),
        (10, End::Full, last.as_slice()),
        (11, End::Full, second.as_slice()),
        (12, End::Full, second.as_slice()),
        (12, End::Flush, &[]),
        (13, End::Truncated, &[]),
        (14, End::Ppdu, second.as_slice()),
    ] {
        check(cursor.visit(record(ppdu, end, bytes)?, bytes, |event| {
            seen.push(observe(event));
            Ok::<(), ()>(())
        }))?;
    }
    assert_eq!(
        seen,
        [
            Seen::Begin(10),
            Seen::Tag(10, 192),
            Seen::Tag(10, DUMMY),
            Seen::Tag(10, BUFFER_ADDRESS),
            Seen::Tag(10, STATUS_DONE),
            Seen::Complete(10),
            Seen::Begin(11),
            Seen::Tag(11, BUFFER_ADDRESS),
            Seen::Discard(11, Discard::Replaced),
            Seen::Begin(12),
            Seen::Tag(12, BUFFER_ADDRESS),
            Seen::Discard(12, Discard::Flush),
            Seen::Discard(13, Discard::Truncated),
            Seen::Begin(14),
            Seen::Tag(14, BUFFER_ADDRESS),
            Seen::Complete(14),
        ]
    );
    Ok(())
}

#[test]
fn consumer_fault_stops_remaining_records() -> Result<(), String> {
    let mut cursor = Cursor::default();
    let mut bytes = reference(1, 10);
    bytes.extend(reference(2, 10));
    let mut seen = Vec::new();
    let result = cursor.visit(record(4, End::Ppdu, &bytes)?, &bytes, |event| {
        seen.push(observe(event));
        if matches!(event, Event::Tlv { .. }) {
            Err(7)
        } else {
            Ok(())
        }
    });
    assert_eq!(result, Err(VisitError::Consume(7)));
    assert_eq!(seen, [Seen::Begin(4), Seen::Tag(4, BUFFER_ADDRESS)]);
    Ok(())
}
