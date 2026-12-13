// SPDX-License-Identifier: GPL-2.0-only
//! Wire-level, boundary and exhaustive finite-domain tests.

use wireless_ieee80211::{
    channel::{Band, Channel},
    element::{Element, ElementError, ElementId, Elements, RawTlv, WriteError, write_element},
    frame::{Addresses, Frame, FrameControl, FrameType, HeaderError},
    sequence::{Sequence, SequenceControl},
};

#[test]
fn frame_lengths_and_truncation() -> Result<(), HeaderError> {
    // Representative valid frame layouts with independently specified MAC
    // header sizes. Flags not affecting geometry must not move the body.
    for (fc, length) in [
        ([0x80, 0x00], 24), // Beacon
        ([0xd0, 0x80], 28), // Action with HT Control
        ([0x08, 0x00], 24), // Data
        ([0x08, 0x01], 24),
        ([0x08, 0x02], 24),
        ([0x08, 0x03], 30), // Four addresses
        ([0x08, 0x80], 24), // Non-QoS Order is not HT Control
        ([0x88, 0x00], 26), // QoS Data
        ([0x88, 0x01], 26),
        ([0x88, 0x02], 26),
        ([0x88, 0x03], 32),
        ([0x88, 0x80], 30),
        ([0x88, 0x81], 30),
        ([0x88, 0x82], 30),
        ([0x88, 0x83], 36),
        ([0xc4, 0x00], 10), // CTS
        ([0xd4, 0x00], 10), // ACK
        ([0xb4, 0x00], 16), // RTS
        ([0x84, 0x00], 16), // Block Ack Request fixed prefix
        ([0x94, 0x00], 16), // Block Ack fixed prefix
        ([0x0c, 0x00], 4),  // Extension fixed prefix
    ] {
        for unrelated in [0, 4, 8, 16, 32, 64, 0x7c] {
            let mut bytes = [0; 40];
            bytes[..2].copy_from_slice(&[fc[0], fc[1] | unrelated]);
            bytes[length..length + 4].copy_from_slice(b"body");
            let control = FrameControl::from_wire([bytes[0], bytes[1]]);
            assert_eq!(control.to_wire(), [bytes[0], bytes[1]]);
            assert_eq!(control.fixed_header_len(), length);
            let parsed = Frame::parse(&bytes[..length + 4])?;
            assert_eq!(parsed.header(), &bytes[..length]);
            assert_eq!(parsed.body(), b"body");
            assert_eq!(Frame::parse(&bytes[..length])?.body(), []);
            for truncated in 0..length {
                assert_eq!(
                    Frame::parse(&bytes[..truncated]).err(),
                    Some(HeaderError::Truncated)
                );
            }
            for version in 1..=3 {
                bytes[0] = fc[0] | version;
                assert_eq!(
                    Frame::parse(&bytes).err(),
                    Some(HeaderError::UnsupportedVersion(version))
                );
            }
        }
    }
    Ok(())
}

#[test]
fn address_roles_and_qos() -> Result<(), HeaderError> {
    let a = [1; 6];
    let b = [2; 6];
    let c = [3; 6];
    let d = [4; 6];
    for (flags, destination, source, bssid) in [
        (0, a, b, Some(c)),
        (1, c, b, Some(a)),
        (2, a, c, Some(b)),
        (3, c, d, None),
    ] {
        let mut bytes = [0; 40];
        bytes[0] = 0x88;
        bytes[1] = flags | 0x80;
        bytes[4..10].copy_from_slice(&a);
        bytes[10..16].copy_from_slice(&b);
        bytes[16..22].copy_from_slice(&c);
        bytes[22..24].copy_from_slice(&0xabc7_u16.to_le_bytes());
        let offset = if flags == 3 {
            bytes[24..30].copy_from_slice(&d);
            30
        } else {
            24
        };
        bytes[offset..offset + 2].copy_from_slice(&0x120e_u16.to_le_bytes());
        let frame = Frame::parse(&bytes)?;
        assert_eq!(frame.control().frame_type(), FrameType::Data);
        assert_eq!(
            frame.addresses(),
            Some(Addresses {
                receiver: a,
                transmitter: b,
                destination,
                source,
                bssid
            })
        );
        assert_eq!(
            frame.qos_control(),
            Some(wireless_ieee80211::qos::QosControl::from_wire([0x0e, 0x12]))
        );
        assert_eq!(frame.tid(), wireless_ieee80211::qos::Tid::new(14));
        assert_eq!(
            frame.sequence_control(),
            SequenceControl::new(Sequence::new(0xabc), 7)
        );
        assert_eq!(frame.header().len(), offset + 6);
    }
    Ok(())
}

#[test]
fn non_data_fixed_headers() -> Result<(), HeaderError> {
    for (fc, kind, length) in [
        ([0x80, 0x80], FrameType::Management, 28),
        ([0xd4, 0], FrameType::Control, 10),
        ([0xc4, 0], FrameType::Control, 10),
        ([0xb4, 0], FrameType::Control, 16),
        ([0x0c, 0], FrameType::Extension, 4),
    ] {
        let mut bytes = [0; 40];
        bytes[..2].copy_from_slice(&fc);
        let frame = Frame::parse(&bytes)?;
        assert_eq!(frame.control().frame_type(), kind);
        assert_eq!(frame.header().len(), length);
        assert_eq!(frame.qos_control(), None);
        if kind != FrameType::Management {
            assert_eq!(frame.addresses(), None);
            assert_eq!(frame.sequence_control(), None);
        }
    }
    Ok(())
}

#[test]
fn sequence_space_and_control() {
    for raw in 0..=u16::MAX {
        let sc = SequenceControl::from_wire(raw.to_le_bytes());
        assert_eq!(sc.to_wire(), raw.to_le_bytes());
        assert_eq!(SequenceControl::new(sc.sequence(), sc.fragment()), Some(sc));
        assert_eq!(sc.sequence().get(), raw >> 4);
        assert_eq!(u16::from(sc.fragment()), raw & 15);
    }
    // The full 4096 x 4096 Cartesian product is redundant for serial
    // arithmetic. Cover every origin near ordering/wrap boundaries and
    // every displacement at origins spanning both sides of wrap.
    assert_eq!(Sequence::MODULUS, 4096);
    assert_eq!(Sequence::HALF_RANGE, 2048);
    let check = |origin: u16, distance: u16| {
        let start = Sequence::new(origin);
        let destination = (origin + distance) % 4096;
        let other = Sequence::new(destination);
        assert_eq!(start.advance(distance).get(), destination);
        assert_eq!(start.distance_to(other), distance);
        assert_eq!(start.precedes(other), (1..2048).contains(&distance));
        assert_eq!(start.precedes_or_equal(other), distance <= 2048);
        assert_eq!(other.precedes(start), (2049..4096).contains(&distance));
    };
    for origin in 0..4096 {
        for distance in [0, 1, 2, 2047, 2048, 2049, 4094, 4095] {
            check(origin, distance);
        }
        assert_eq!(Sequence::new(origin).advance(4096).get(), origin);
        assert_eq!(
            Sequence::new(origin).advance(u16::MAX).get(),
            (origin + 4095) % 4096
        );
    }
    for origin in [0, 1, 2047, 2048, 4094, 4095] {
        for distance in 0..4096 {
            check(origin, distance);
        }
    }
    assert_eq!(SequenceControl::new(Sequence::new(0), 16), None);
}

#[test]
fn all_element_lengths_and_discriminators() -> Result<(), WriteError> {
    let mut payload = [0; 255];
    for (value, byte) in (0..=254).zip(&mut payload) {
        *byte = value;
    }
    let mut buffer = [0; 257];
    for tag in 0..=255_u8 {
        for (id, max) in [
            (ElementId::Standard(tag), 255),
            (ElementId::Extension(tag), 254),
        ] {
            if id == ElementId::Standard(255) {
                assert_eq!(
                    write_element(id, &[], &mut buffer),
                    Err(WriteError::InvalidId)
                );
                continue;
            }
            for len in 0..=max {
                let input = &payload[..len];
                let wire_len =
                    u8::try_from(len + usize::from(matches!(id, ElementId::Extension(_))))
                        .map_err(|_| WriteError::PayloadTooLong)?;
                let mut wire = [0; 257];
                let offset = match id {
                    ElementId::Standard(value) => {
                        wire[..2].copy_from_slice(&[value, wire_len]);
                        2
                    }
                    ElementId::Extension(value) => {
                        wire[..3].copy_from_slice(&[255, wire_len, value]);
                        3
                    }
                };
                wire[offset..offset + len].copy_from_slice(input);
                let expected = &wire[..offset + len];
                assert_eq!(write_element(id, input, &mut buffer)?, expected);
                let mut elements = Elements::new(expected);
                assert_eq!(elements.next(), Some(Ok(Element { id, payload: input })));
                assert_eq!(elements.next(), None);
                assert_eq!(elements.next(), None);
                let mut truncated = Elements::new(&expected[..expected.len() - 1]);
                assert!(matches!(truncated.next(), Some(Err(_))));
                assert_eq!(truncated.next(), None);
            }
        }
    }
    assert_eq!(
        write_element(ElementId::Extension(1), &payload, &mut buffer),
        Err(WriteError::PayloadTooLong)
    );
    assert_eq!(
        write_element(ElementId::Standard(1), &payload, &mut buffer[..256]),
        Err(WriteError::BufferTooShort)
    );
    Ok(())
}

#[test]
fn malformed_and_multiple_elements() {
    let raw = [0, 2, 1, 2, 255, 1, 42, 242, 0, 1];
    let mut elements = Elements::new(&raw);
    assert_eq!(
        elements.next(),
        Some(Ok(Element {
            id: ElementId::Standard(0),
            payload: &[1, 2]
        }))
    );
    assert_eq!(
        elements.next(),
        Some(Ok(Element {
            id: ElementId::Extension(42),
            payload: &[]
        }))
    );
    assert_eq!(
        elements.next(),
        Some(Ok(Element {
            id: ElementId::Standard(242),
            payload: &[]
        }))
    );
    assert_eq!(elements.next(), Some(Err(ElementError::TruncatedHeader)));
    assert_eq!(elements.next(), None);
    assert_eq!(
        Elements::new(&[255, 0]).next(),
        Some(Err(ElementError::MissingExtensionId))
    );
    assert_eq!(
        Elements::new(&[1, 2, 3]).next(),
        Some(Err(ElementError::TruncatedPayload))
    );
}

#[test]
fn channel_roundtrip_and_special_cases() {
    for band in [
        Band::Ghz2,
        Band::Ghz5,
        Band::Ghz6,
        Band::Ghz60,
        Band::S1G,
        Band::LightCommunication,
    ] {
        for number in 0..=u16::MAX {
            let channel = Channel { band, number };
            if let Some(frequency) = channel.frequency_khz() {
                assert_eq!(Channel::from_frequency_khz(band, frequency), Some(channel));
                assert_eq!(Channel::from_frequency_khz(band, frequency + 1), None);
            }
        }
    }
    for (band, number, expected) in [
        (Band::Ghz2, 14, 2_484_000),
        (Band::Ghz5, 182, 4_910_000),
        (Band::Ghz5, 36, 5_180_000),
        (Band::Ghz6, 2, 5_935_000),
        (Band::Ghz6, 233, 7_115_000),
        (Band::Ghz6, 253, 7_215_000),
        (Band::Ghz60, 6, 69_120_000),
        (Band::S1G, 1, 902_500),
    ] {
        assert_eq!((Channel { band, number }).frequency_khz(), Some(expected));
    }
}

#[test]
fn raw_and_interpreted_element_cursors_preserve_exact_remainder() -> Result<(), ElementError> {
    let wire = [0, 0, 255, 2, 222, 42, 242, 0, 255, 0, 3, 1, 7];
    let mut rest = wire.as_slice();
    assert_eq!(
        Element::read(&mut rest)?,
        Some(Element {
            id: ElementId::Standard(0),
            payload: &[]
        })
    );
    assert_eq!(rest, &wire[2..]);
    assert_eq!(
        Element::read(&mut rest)?,
        Some(Element {
            id: ElementId::Extension(222),
            payload: &[42]
        })
    );
    assert_eq!(rest, &wire[6..]);
    assert_eq!(
        Element::read(&mut rest)?,
        Some(Element {
            id: ElementId::Standard(242),
            payload: &[]
        })
    );
    let original = rest;
    assert_eq!(
        Element::read(&mut rest),
        Err(ElementError::MissingExtensionId)
    );
    assert_eq!(rest, original);
    assert_eq!(
        RawTlv::read(&mut rest)?,
        Some(RawTlv {
            tag: 255,
            bytes: &[255, 0],
            payload: &[]
        })
    );
    assert_eq!(
        Element::read(&mut rest)?,
        Some(Element {
            id: ElementId::Standard(3),
            payload: &[7]
        })
    );
    assert_eq!(Element::read(&mut rest)?, None);
    assert_eq!(RawTlv::read(&mut rest)?, None);

    for (malformed, expected) in [
        (&[9][..], ElementError::TruncatedHeader),
        (&[9, 2, 1][..], ElementError::TruncatedPayload),
        (&[255, 2, 1][..], ElementError::TruncatedPayload),
    ] {
        let mut rest = malformed;
        assert_eq!(RawTlv::read(&mut rest), Err(expected));
        assert_eq!(rest, malformed);
        assert_eq!(Element::read(&mut rest), Err(expected));
        assert_eq!(rest, malformed);
    }
    Ok(())
}

#[test]
fn element_write_failures_and_unused_suffix_never_modify_storage() -> Result<(), WriteError> {
    let payload = [0x73; 256];
    for (id, max, header_len) in [
        (ElementId::Standard(0), 255, 2),
        (ElementId::Extension(255), 254, 3),
    ] {
        for len in [0, 1, max] {
            let mut storage = [0xa5; 258];
            for short in 0..len + header_len {
                assert_eq!(
                    write_element(id, &payload[..len], &mut storage[..short]),
                    Err(WriteError::BufferTooShort)
                );
                assert_eq!(storage, [0xa5; 258]);
            }
            assert_eq!(
                write_element(id, &payload[..len], &mut storage)?.len(),
                len + header_len
            );
            assert!(storage[len + header_len..].iter().all(|byte| *byte == 0xa5));
        }
        let mut storage = [0xa5; 258];
        assert_eq!(
            write_element(id, &payload[..max + 1], &mut storage),
            Err(WriteError::PayloadTooLong)
        );
        assert_eq!(storage, [0xa5; 258]);
    }
    let mut storage = [0xa5; 258];
    assert_eq!(
        write_element(ElementId::Standard(255), &[], &mut storage),
        Err(WriteError::InvalidId)
    );
    assert_eq!(storage, [0xa5; 258]);
    Ok(())
}
