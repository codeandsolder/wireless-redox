// SPDX-License-Identifier: GPL-2.0-only
//! Complete aggregate validation, length conventions and borrowed payloads.

use wireless_ieee80211::msdu::{
    Aggregate, Error, Ethernet, Layout, MeshAddresses, MeshControl, MeshLength, RFC1042, tunnel,
};
use wireless_ieee80211::scatter::Span;

const DA: [u8; 6] = [2, 1, 2, 3, 4, 5];
const SA: [u8; 6] = [4, 5, 6, 7, 8, 9];
const SNAP: [u8; 11] = [0xaa, 0xaa, 3, 0, 0, 0, 0x08, 0x00, 1, 2, 3];

fn subframe(
    destination: [u8; 6],
    source: [u8; 6],
    length: [u8; 2],
    payload: &[u8],
    pad: bool,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&destination);
    bytes.extend_from_slice(&source);
    bytes.extend_from_slice(&length);
    bytes.extend_from_slice(payload);
    if pad {
        bytes.resize(bytes.len().next_multiple_of(4), 0xab);
    }
    bytes
}

#[test]
fn exhaustive_snap_protocols() -> Result<(), Error> {
    for (prefix, bridge) in [
        ([0xaa, 0xaa, 3, 0, 0, 0], false),
        ([0xaa, 0xaa, 3, 0, 0, 0xf8], true),
    ] {
        let mut bytes = [0; 11];
        bytes[..6].copy_from_slice(&prefix);
        bytes[8..].copy_from_slice(&[1, 2, 3]);
        for raw in 0..=u16::MAX {
            bytes[6..8].copy_from_slice(&raw.to_be_bytes());
            let should_strip = bridge || !matches!(raw, 0x80f3 | 0x8137);
            let decoded = Ethernet::from_msdu(DA, SA, Span::linear(&bytes))?;
            assert_eq!(decoded.header.destination, DA);
            assert_eq!(decoded.header.source, SA);
            assert_eq!(decoded.header.protocol, if should_strip { raw } else { 11 });
            assert_eq!(
                decoded.payload.contiguous(),
                Some(if should_strip { &bytes[8..] } else { &bytes })
            );
            if should_strip {
                assert_eq!(
                    tunnel(Span::linear(&bytes)),
                    Some((raw, Span::linear(&bytes[8..])))
                );
            } else {
                assert_eq!(tunnel(Span::linear(&bytes)), None);
            }
        }
        for len in 0..8 {
            assert_eq!(tunnel(Span::linear(&bytes[..len])), None);
        }
    }
    assert_eq!(
        Ethernet::from_msdu(DA, SA, Span::linear(&vec![0; 65536])),
        Err(Error::LengthOverflow)
    );
    let decoded = Ethernet::from_msdu(DA, SA, Span::linear(&SNAP))?;
    assert_eq!(
        decoded.header.to_wire(),
        [2, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 0]
    );
    assert_eq!(decoded.payload.contiguous(), Some([1, 2, 3].as_slice()));
    Ok(())
}

#[test]
fn complete_aggregate_validation_and_padding() -> Result<(), Error> {
    for first_len in 0u16..20 {
        for second_len in 0u16..20 {
            let first = vec![0x11; usize::from(first_len)];
            let second = vec![0x22; usize::from(second_len)];
            let mut bytes = subframe(DA, SA, first_len.to_be_bytes(), &first, true);
            let second_offset = bytes.len();
            bytes.extend(subframe(DA, SA, second_len.to_be_bytes(), &second, false));
            let aggregate = Aggregate::parse(Span::linear(&bytes), Layout::Plain)?;
            assert_eq!(aggregate.len(), 2);
            let frames: Vec<_> = aggregate.subframes().collect();
            assert_eq!(frames.len(), 2);
            assert_eq!(frames[0].payload.contiguous(), Some(first.as_slice()));
            assert_eq!(frames[1].payload.contiguous(), Some(second.as_slice()));
            if first_len != 0 {
                assert_eq!(
                    frames[0]
                        .payload
                        .contiguous()
                        .ok_or(Error::TruncatedSubframe)?
                        .as_ptr(),
                    bytes.as_ptr().wrapping_add(14)
                );
            }
            if second_len != 0 {
                assert_eq!(
                    frames[1]
                        .payload
                        .contiguous()
                        .ok_or(Error::TruncatedSubframe)?
                        .as_ptr(),
                    bytes.as_ptr().wrapping_add(second_offset + 14)
                );
            }
            // An invalid final payload must reject the entire aggregate.
            if second_len != 0 {
                assert_eq!(
                    Aggregate::parse(Span::linear(&bytes[..bytes.len() - 1]), Layout::Plain),
                    Err(Error::TruncatedSubframe)
                );
            }
            // Up to alignment padding at the end is tolerated, not delivered.
            let padding = (4 - (bytes.len() & 3)) & 3;
            bytes.resize(bytes.len() + padding, 0xde);
            let padded = Aggregate::parse(Span::linear(&bytes), Layout::Plain)?;
            assert_eq!(padded.len(), 2);
            assert_eq!(
                padded
                    .subframes()
                    .last()
                    .and_then(|frame| frame.payload.contiguous()),
                Some(second.as_slice())
            );
        }
    }
    assert_eq!(
        Aggregate::parse(Span::linear(&[]), Layout::Plain),
        Err(Error::EmptyAggregate)
    );
    assert_eq!(
        Aggregate::parse(Span::linear(&[0; 13]), Layout::Plain),
        Err(Error::TruncatedSubframeHeader)
    );
    Ok(())
}

#[test]
fn mesh_control_modes_flags_and_truncation() -> Result<(), Error> {
    let mut bytes = [0u8; 20];
    bytes[1] = 7;
    bytes[2..6].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
    bytes[6..12].copy_from_slice(&DA);
    bytes[12..18].copy_from_slice(&SA);
    for flags in 0..=u8::MAX {
        bytes[0] = flags;
        let (length, addresses) = match flags & 3 {
            0 => (6, MeshAddresses::None),
            1 => (12, MeshAddresses::Source(DA)),
            2 => (
                18,
                MeshAddresses::DestinationAndSource {
                    destination: DA,
                    source: SA,
                },
            ),
            _ => {
                assert_eq!(
                    MeshControl::parse(Span::linear(&bytes)),
                    Err(Error::ReservedMeshAddressMode)
                );
                continue;
            }
        };
        let (mesh, payload) = MeshControl::parse(Span::linear(&bytes))?;
        assert_eq!(mesh.flags, flags);
        assert_eq!(mesh.ttl, 7);
        assert_eq!(mesh.sequence, 0x1234_5678);
        assert_eq!(mesh.addresses, addresses);
        assert_eq!(mesh.header_len(), length);
        assert_eq!(payload.contiguous(), Some(&bytes[length..]));
        for truncated in 0..length {
            assert_eq!(
                MeshControl::parse(Span::linear(&bytes[..truncated])),
                Err(Error::TruncatedMeshControl)
            );
        }
    }
    Ok(())
}

#[test]
fn all_mesh_length_conventions_and_address_roles() -> Result<(), Error> {
    for mode in 0..3 {
        let mut msdu = vec![mode, 9, 1, 0, 0, 0];
        if mode >= 1 {
            msdu.extend_from_slice(&[8; 6]);
        }
        if mode == 2 {
            msdu.extend_from_slice(&[10; 6]);
        }
        msdu.extend_from_slice(&SNAP);
        let mesh_len = 6 + usize::from(mode) * 6;
        for layout in [
            MeshLength::Included,
            MeshLength::ExcludedBigEndian,
            MeshLength::ExcludedLittleEndian,
        ] {
            let length = match layout {
                MeshLength::Included => u16::try_from(msdu.len())
                    .map_err(|_| Error::LengthOverflow)?
                    .to_be_bytes(),
                MeshLength::ExcludedBigEndian => 11u16.to_be_bytes(),
                MeshLength::ExcludedLittleEndian => 11u16.to_le_bytes(),
            };
            let bytes = subframe(DA, SA, length, &msdu, false);
            let aggregate = Aggregate::parse(Span::linear(&bytes), Layout::Mesh(layout))?;
            assert_eq!(aggregate.len(), 1);
            let frame = aggregate.subframes().next().ok_or(Error::EmptyAggregate)?;
            assert_eq!(frame.payload.contiguous(), Some(SNAP.as_slice()));
            assert_eq!(
                frame
                    .payload
                    .contiguous()
                    .ok_or(Error::TruncatedSubframe)?
                    .as_ptr(),
                bytes.as_ptr().wrapping_add(14 + mesh_len)
            );
            let ethernet = frame.ethernet()?;
            assert_eq!(ethernet.payload.contiguous(), Some([1, 2, 3].as_slice()));
            assert_eq!(ethernet.header.protocol, 0x0800);
            let (destination, source) = match mode {
                0 => (DA, SA),
                1 => (DA, [8; 6]),
                _ => ([8; 6], [10; 6]),
            };
            assert_eq!(ethernet.header.destination, destination);
            assert_eq!(ethernet.header.source, source);
            assert_eq!(
                Aggregate::detect_mesh(Span::linear(&bytes))?.layout(),
                Layout::Mesh(layout)
            );
        }
    }
    // Zero length is indistinguishable between both excluded-length byte orders.
    let bytes = subframe(DA, SA, [0, 0], &[0, 1, 0, 0, 0, 0], false);
    assert_eq!(
        Aggregate::detect_mesh(Span::linear(&bytes)),
        Err(Error::AmbiguousMeshLayout)
    );
    Ok(())
}

#[test]
fn aggregation_injection_rejected_before_yielding_any_frame() {
    let bytes = subframe(RFC1042, SA, [0, 3], &[1, 2, 3], false);
    assert_eq!(
        Aggregate::parse(Span::linear(&bytes), Layout::Plain),
        Err(Error::AggregationInjection)
    );
    for (flags, offset) in [(0, 6), (1, 12), (2, 18), (3, 6)] {
        let mut bytes = [0u8; 32];
        bytes[0] = flags;
        bytes[offset..offset + 6].copy_from_slice(&RFC1042);
        for layout in [
            MeshLength::Included,
            MeshLength::ExcludedBigEndian,
            MeshLength::ExcludedLittleEndian,
        ] {
            assert_eq!(
                Aggregate::parse(Span::linear(&bytes), Layout::Mesh(layout)),
                Err(Error::AggregationInjection)
            );
        }
        assert_eq!(
            Aggregate::detect_mesh(Span::linear(&bytes)),
            Err(Error::AggregationInjection)
        );
    }
}

#[test]
fn arbitrary_length_words_never_expose_out_of_bounds_payloads() {
    let mut bytes = [0u8; 80];
    bytes[..6].copy_from_slice(&DA);
    bytes[6..12].copy_from_slice(&SA);
    for raw in 0..=u16::MAX {
        bytes[12..14].copy_from_slice(&raw.to_be_bytes());
        for layout in [
            Layout::Plain,
            Layout::Mesh(MeshLength::Included),
            Layout::Mesh(MeshLength::ExcludedBigEndian),
            Layout::Mesh(MeshLength::ExcludedLittleEndian),
        ] {
            if let Ok(aggregate) = Aggregate::parse(Span::linear(&bytes), layout) {
                let mut iter = aggregate.subframes();
                let count = iter.len();
                assert_eq!(count, aggregate.len());
                let mut yielded = 0;
                for frame in iter.by_ref() {
                    yielded += 1;
                    for chunk in frame.payload.chunks() {
                        let offset = chunk.as_ptr() as usize - bytes.as_ptr() as usize;
                        assert!(offset + chunk.len() <= bytes.len());
                    }
                }
                assert_eq!(yielded, count);
                assert_eq!(iter.len(), 0);
                assert_eq!(iter.next(), None);
            }
        }
    }
}

#[test]
fn mesh_length_extension_does_not_wrap() -> Result<(), Error> {
    let mut payload = vec![0; usize::from(u16::MAX) + 18];
    payload[0] = 2;
    let bytes = subframe(DA, SA, u16::MAX.to_be_bytes(), &payload, false);
    let aggregate = Aggregate::parse(
        Span::linear(&bytes),
        Layout::Mesh(MeshLength::ExcludedBigEndian),
    )?;
    let frame = aggregate.subframes().next().ok_or(Error::EmptyAggregate)?;
    assert_eq!(frame.payload.len(), usize::from(u16::MAX));
    let truncated = &bytes[..bytes.len() - 1];
    assert_eq!(
        Aggregate::parse(
            Span::linear(truncated),
            Layout::Mesh(MeshLength::ExcludedBigEndian)
        ),
        Err(Error::TruncatedSubframe)
    );
    Ok(())
}

fn check_scatter(
    bytes: &[u8],
    layout: Layout,
    expected_count: Result<usize, Error>,
) -> Result<(), Error> {
    let linear = Aggregate::parse(Span::linear(bytes), layout);
    assert_eq!(linear.map(Aggregate::len), expected_count);
    for split in 0..=bytes.len() {
        let slices = [&bytes[..split], &[][..], &bytes[split..]];
        let span = Span::new(&slices).map_err(|_| Error::LengthOverflow)?;
        let scattered = Aggregate::parse(span, layout);
        match (linear, scattered) {
            (Ok(expected), Ok(actual)) => {
                assert_eq!(actual.subframes().count(), expected_count?);
                assert_eq!(expected.subframes().count(), expected_count?);
                for (left, right) in expected.subframes().zip(actual.subframes()) {
                    assert_eq!(left.destination, right.destination);
                    assert_eq!(left.source, right.source);
                    assert_eq!(left.mesh, right.mesh);
                    assert!(
                        left.payload
                            .chunks()
                            .flatten()
                            .eq(right.payload.chunks().flatten())
                    );
                    let left = left.ethernet()?;
                    let right = right.ethernet()?;
                    assert_eq!(left.header, right.header);
                    assert!(
                        left.payload
                            .chunks()
                            .flatten()
                            .eq(right.payload.chunks().flatten())
                    );
                    for chunk in right.payload.chunks() {
                        let offset = chunk.as_ptr() as usize - bytes.as_ptr() as usize;
                        assert!(offset + chunk.len() <= bytes.len());
                    }
                }
            }
            (Err(expected), Err(actual)) => assert_eq!(expected, actual),
            (expected, actual) => assert_eq!(expected.is_ok(), actual.is_ok()),
        }
    }
    Ok(())
}

#[test]
fn scattered_aggregate_headers_padding_and_mesh_extensions() -> Result<(), Error> {
    for layout in [
        Layout::Plain,
        Layout::Mesh(MeshLength::Included),
        Layout::Mesh(MeshLength::ExcludedBigEndian),
        Layout::Mesh(MeshLength::ExcludedLittleEndian),
    ] {
        let mut bytes = Vec::new();
        for mode in 0..3 {
            let mut payload = Vec::new();
            if matches!(layout, Layout::Mesh(_)) {
                payload.extend_from_slice(&[mode, 9, 1, 2, 3, 4]);
                payload.resize(6 + usize::from(mode) * 6, 2);
            }
            let mesh_bytes = payload.len();
            payload.extend_from_slice(&SNAP);
            payload.resize(payload.len() + usize::from(mode), 0x5a);
            let length = match layout {
                Layout::Plain | Layout::Mesh(MeshLength::Included) => u16::try_from(payload.len())
                    .map_err(|_| Error::LengthOverflow)?
                    .to_be_bytes(),
                Layout::Mesh(MeshLength::ExcludedBigEndian) => {
                    u16::try_from(payload.len() - mesh_bytes)
                        .map_err(|_| Error::LengthOverflow)?
                        .to_be_bytes()
                }
                Layout::Mesh(MeshLength::ExcludedLittleEndian) => {
                    u16::try_from(payload.len() - mesh_bytes)
                        .map_err(|_| Error::LengthOverflow)?
                        .to_le_bytes()
                }
            };
            bytes.extend(subframe(DA, SA, length, &payload, mode != 2));
        }
        check_scatter(&bytes, layout, Ok(3))?;
        check_scatter(
            &bytes[..bytes.len() - 1],
            layout,
            Err(Error::TruncatedSubframe),
        )?;
        let chunks: Vec<_> = bytes.chunks(1).collect();
        let aggregate = Aggregate::parse(
            Span::new(&chunks).map_err(|_| Error::LengthOverflow)?,
            layout,
        )?;
        assert_eq!(aggregate.len(), 3);
        let frames: Vec<_> = aggregate.subframes().collect();
        assert_eq!(frames.len(), 3);
        for (mode, frame) in (0..3).zip(frames) {
            let ethernet = frame.ethernet()?;
            assert_eq!(ethernet.header.protocol, 0x0800);
            let mut expected = vec![1, 2, 3];
            expected.resize(3 + mode, 0x5a);
            assert!(ethernet.payload.chunks().flatten().copied().eq(expected));
        }
    }
    let mut injected = subframe(RFC1042, SA, 11u16.to_be_bytes(), &SNAP, false);
    check_scatter(&injected, Layout::Plain, Err(Error::AggregationInjection))?;
    injected[..6].copy_from_slice(&DA);
    injected[6..12].copy_from_slice(&RFC1042);
    // AE=2 in the first octet means the injection marker belongs at 18,
    // not at the source-address offset of six.
    check_scatter(
        &injected,
        Layout::Mesh(MeshLength::Included),
        Err(Error::TruncatedMeshControl),
    )?;
    let mut mesh_injected = [0; 32];
    mesh_injected[0] = 2;
    mesh_injected[18..24].copy_from_slice(&SNAP[..6]);
    check_scatter(
        &mesh_injected,
        Layout::Mesh(MeshLength::Included),
        Err(Error::AggregationInjection),
    )?;
    Ok(())
}

#[test]
fn in_place_linear_ethernet_keeps_payload_at_original_address() -> Result<(), String> {
    use wireless_ieee80211::{
        msdu::{Ethernet, EthernetHeader, LinearError, LinearEthernet},
        scatter::Span,
    };
    const HEADER: EthernetHeader = EthernetHeader {
        destination: [2, 1, 2, 3, 4, 5],
        source: [2, 6, 7, 8, 9, 10],
        protocol: 0x0800,
    };
    for offset in 14..=128 {
        let mut bytes = [0x5a; 256];
        let plan = LinearEthernet::new(
            Ethernet {
                header: HEADER,
                payload: Span::linear(&bytes[offset..offset + 64]),
            },
            &bytes,
        )
        .map_err(|error| format!("{error:?}"))?;
        assert_eq!(plan.range(), offset - 14..offset + 64);
        plan.apply(&mut bytes)
            .map_err(|error| format!("{error:?}"))?;
        assert_eq!(
            &bytes[offset - 14..offset],
            &[2, 1, 2, 3, 4, 5, 2, 6, 7, 8, 9, 10, 8, 0]
        );
        assert_eq!(&bytes[offset..offset + 64], &[0x5a; 64]);
        assert!(bytes[..offset - 14].iter().all(|byte| *byte == 0x5a));
        assert!(bytes[offset + 64..].iter().all(|byte| *byte == 0x5a));
    }
    let bytes = [0; 64];
    let other = [0; 64];
    let frame = |payload| Ethernet {
        header: HEADER,
        payload,
    };
    assert_eq!(
        LinearEthernet::new(frame(Span::linear(&other)), &bytes),
        Err(LinearError::UnrelatedPayload)
    );
    assert_eq!(
        LinearEthernet::new(frame(Span::linear(&bytes[13..14])), &bytes),
        Err(LinearError::Headroom)
    );
    let slices = [&bytes[14..20], &bytes[30..40]];
    let span = Span::new(&slices).map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        LinearEthernet::new(frame(span), &bytes),
        Err(LinearError::Scattered)
    );
    let plan = LinearEthernet::new(frame(Span::linear(&bytes[20..40])), &bytes)
        .map_err(|error| format!("{error:?}"))?;
    let mut short = [0; 39];
    assert_eq!(plan.apply(&mut short), Err(LinearError::Extent));
    assert_eq!(short, [0; 39]);
    let plan = LinearEthernet::new(frame(Span::linear(&[])), &bytes)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(plan.range(), 50..64);
    Ok(())
}
