// SPDX-License-Identifier: GPL-2.0-only
//! Wire-level, boundary and exhaustive finite-domain tests.

use wireless_ieee80211::{
    channel::{Band, Channel},
    element::{Element, ElementError, ElementId, Elements, WriteError, write_element},
    frame::{Addresses, Frame, FrameControl, FrameType, HeaderError},
    sequence::{Sequence, SequenceControl},
};

#[test]
fn frame_lengths_and_truncation() -> Result<(), HeaderError> {
    for bits in 0..=u16::MAX {
        let control = FrameControl::from_wire(bits.to_le_bytes());
        assert_eq!(control.to_wire(), bits.to_le_bytes());
        let mut bytes = [0; 40];
        bytes[..2].copy_from_slice(&bits.to_le_bytes());
        if control.version() != 0 {
            assert_eq!(
                Frame::parse(&bytes).err(),
                Some(HeaderError::UnsupportedVersion(control.version()))
            );
            continue;
        }
        let length = control.fixed_header_len();
        assert_eq!(Frame::parse(&bytes[..length])?.header().len(), length);
        assert_eq!(Frame::parse(&bytes[..length])?.body(), []);
        for truncated in 0..length {
            assert_eq!(
                Frame::parse(&bytes[..truncated]).err(),
                Some(HeaderError::Truncated)
            );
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
    for a in 0..Sequence::MODULUS {
        let start = Sequence::new(a);
        for distance in 0..Sequence::MODULUS {
            let other = start.advance(distance);
            assert_eq!(start.distance_to(other), distance);
            assert_eq!(
                start.precedes(other),
                distance > 0 && distance < Sequence::HALF_RANGE
            );
            assert_eq!(
                start.precedes_or_equal(other),
                distance <= Sequence::HALF_RANGE
            );
            assert_eq!(other.precedes(start), distance > Sequence::HALF_RANGE);
        }
    }
    assert_eq!(SequenceControl::new(Sequence::new(0), 16), None);
}

#[test]
fn all_element_lengths_and_discriminators() -> Result<(), WriteError> {
    let payload = [0x5a; 255];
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
                let encoded = write_element(id, input, &mut buffer)?;
                let mut elements = Elements::new(encoded);
                assert_eq!(elements.next(), Some(Ok(Element { id, payload: input })));
                assert_eq!(elements.next(), None);
                assert_eq!(elements.next(), None);
                let mut truncated = Elements::new(&encoded[..encoded.len() - 1]);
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
