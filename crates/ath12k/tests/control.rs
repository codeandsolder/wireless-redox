// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{htc, wmi};

#[test]
fn htc_tx_and_receive_header_domain() -> Result<(), htc::Error> {
    for eid in 0..htc::ENDPOINT_COUNT {
        let endpoint = htc::Endpoint::new(eid).ok_or(htc::Error::InvalidEndpoint(eid))?;
        for len in 0..=htc::MAX_PAYLOAD {
            for flow in [false, true] {
                let header = htc::Header::tx(endpoint, len, 0x82, flow)?;
                assert_eq!(htc::Header::from_wire(header.to_wire())?, header);
                let [lo, hi] = u16::try_from(len)
                    .map_err(|_| htc::Error::FrameTooLong)?
                    .to_le_bytes();
                assert_eq!(
                    header.to_wire(),
                    [eid, u8::from(flow), lo, hi, 0, 0x82, 0, 0]
                );
            }
        }
        assert_eq!(
            htc::Header::tx(endpoint, htc::MAX_PAYLOAD + 1, 0, false),
            Err(htc::Error::FrameTooLong)
        );
    }
    for eid in htc::ENDPOINT_COUNT..=u8::MAX {
        assert_eq!(
            htc::Header::from_wire([eid, 0, 0, 0, 0, 0, 0, 0]),
            Err(htc::Error::InvalidEndpoint(eid))
        );
    }
    Ok(())
}

#[test]
fn htc_credit_only_and_payload_bounds() -> Result<(), htc::Error> {
    let bytes = [
        2, 2, 15, 0, 12, 9, 0, 0, 0xab, 0xcd, 0xef, 1, 8, 0, 0, 1, 7, 0, 0, 8, 2, 0, 0, 0xde, 0xad,
    ];
    let frame = htc::Frame::parse(&bytes)?;
    assert_eq!(frame.payload, [0xab, 0xcd, 0xef]);
    assert_eq!(frame.remainder, [0xde, 0xad]);
    assert_eq!(
        frame
            .trailer
            .credits()
            .map(|credit| (credit.endpoint.get(), credit.count))
            .collect::<Vec<_>>(),
        [(1, 7), (8, 2)]
    );
    for n in 0..23 {
        assert!(htc::Frame::parse(&bytes[..n]).is_err());
    }
    let credit_only = [0, 2, 8, 0, 8, 0, 0, 0, 1, 4, 0, 0, 1, 1, 0, 0];
    assert_eq!(htc::Frame::parse(&credit_only)?.payload, []);
    let unknown = [99, 2, 0x11, 0x22, 3, 4];
    let trailer = htc::Trailer::parse(&unknown)?;
    assert_eq!(trailer.records().count(), 1);
    assert_eq!(trailer.credits().count(), 0);
    for invalid in [
        &[1, 4, 0, 0, 9, 1, 0, 0][..],
        &[1, 0, 0, 0],
        &[1, 5, 0, 0, 1, 1, 0, 0, 0],
        &[1, 4, 0, 0, 1, 1, 0],
        &[1, 4, 0, 0, 1, 1, 0, 0, 9, 2, 0, 0, 1],
    ] {
        assert!(htc::Trailer::parse(invalid).is_err());
    }
    for length in 0..=u8::MAX {
        let mut frame = credit_only;
        frame[4] = length;
        if matches!(length, 5 | 8) {
            assert!(htc::Frame::parse(&frame).is_ok());
        } else {
            assert!(htc::Frame::parse(&frame).is_err());
        }
    }
    Ok(())
}

#[test]
fn htc_control_messages_and_validation() -> Result<(), htc::Error> {
    let base = [1, 0, 0x80, 0, 0, 2, 9, 0];
    assert_eq!(
        htc::Control::parse(&base)?,
        htc::Control::Ready(htc::Ready {
            credits: 128,
            credit_size: 512,
            max_endpoints: 9,
            extended: None
        })
    );
    let mut extended = base.to_vec();
    extended.extend([1, 4, 0, 0]);
    assert_eq!(
        htc::Control::parse(&extended)?,
        htc::Control::Ready(htc::Ready {
            credits: 128,
            credit_size: 512,
            max_endpoints: 9,
            extended: Some(htc::ReadyExtension {
                version: 1,
                max_bundle: 4
            })
        })
    );
    for n in 0..base.len() {
        assert!(htc::Control::parse(&base[..n]).is_err());
    }
    for n in 9..12 {
        assert!(htc::Control::parse(&extended[..n]).is_err());
    }
    let mut invalid = base;
    invalid[2] = 0;
    assert_eq!(htc::Control::parse(&invalid), Err(htc::Error::InvalidReady));
    let mut out = [0xaa; 256];
    for service in [
        htc::Service::WMI,
        htc::Service::WMI_MAC1,
        htc::Service::WMI_MAC2,
        htc::Service::HTT,
    ] {
        let [lo, hi] = service.0.to_le_bytes();
        for credits in 0..=u8::MAX {
            let request = htc::ConnectRequest::for_service(service, credits);
            assert_eq!(
                request.write(&mut out)?,
                [
                    2,
                    0,
                    lo,
                    hi,
                    if service.credit_flow() { 0 } else { 8 },
                    credits,
                    0,
                    0
                ]
            );
        }
    }
    let response = [3, 0, 0, 1, 0, 4, 0, 8, 2, 0, 0, 0, 0xaa, 0xbb];
    let htc::Control::Connect(connected) = htc::Control::parse(&response)? else {
        return Err(htc::Error::InvalidConnect);
    };
    assert_eq!(connected.metadata, [0xaa, 0xbb]);
    assert_eq!(connected.accepted(htc::Service::WMI)?.get(), 4);
    assert_eq!(
        connected.accepted(htc::Service::HTT),
        Err(htc::Error::WrongService)
    );
    for n in 0..response.len() {
        assert!(htc::Control::parse(&response[..n]).is_err());
    }
    for status in 1..=u8::MAX {
        assert_eq!(
            htc::ConnectResponse {
                status,
                ..connected
            }
            .accepted(htc::Service::WMI),
            Err(htc::Error::InvalidConnect)
        );
    }
    let mut short = [0xaa; 7];
    assert_eq!(
        htc::ConnectRequest::for_service(htc::Service::WMI, 1).write(&mut short),
        Err(htc::Error::BufferTooShort)
    );
    assert_eq!(short, [0xaa; 7]);
    Ok(())
}

fn append_tlv(bytes: &mut Vec<u8>, tag: wmi::Tag, value: &[u8]) -> Result<(), wmi::Error> {
    let start = bytes.len();
    bytes.resize(start + 4 + value.len(), 0);
    wmi::Tlv { tag, value }.write(&mut bytes[start..])?;
    Ok(())
}

#[test]
fn wmi_tlv_all_tags_and_lengths() -> Result<(), wmi::Error> {
    let payload = vec![0xab; usize::from(u16::MAX)];
    let mut buffer = vec![0; 4 + payload.len()];
    for raw in 0..=u16::MAX {
        let tag = wmi::Tag(raw);
        let len = usize::from(raw);
        let record = wmi::Tlv {
            tag,
            value: &payload[..len],
        };
        let bytes = record.write(&mut buffer)?;
        assert_eq!(wmi::Tlvs::parse(bytes)?.iter().next(), Some(record));
        if len > 0 {
            assert!(wmi::Tlvs::parse(&bytes[..bytes.len() - 1]).is_err());
        }
    }
    let mut nested = Vec::new();
    append_tlv(&mut nested, wmi::Tag(0xfedc), &[1, 2, 3])?;
    append_tlv(&mut nested, wmi::Tag::ARRAY_BYTE, &[])?;
    let outer = wmi::Tlv {
        tag: wmi::Tag::ARRAY_STRUCT,
        value: &nested,
    };
    assert_eq!(outer.nested()?.iter().count(), 2);
    assert_eq!(outer.words().err(), Some(wmi::Error::UnalignedArray));
    assert!(wmi::Tlvs::parse(&nested[..nested.len() - 1]).is_err());
    let mut dst = [0x55; 6];
    assert_eq!(
        wmi::Tlv {
            tag: wmi::Tag(1),
            value: &[1, 2, 3]
        }
        .write(&mut dst),
        Err(wmi::Error::BufferTooShort)
    );
    assert_eq!(dst, [0x55; 6]);
    Ok(())
}

#[test]
fn wmi_base_bitmap_all_positions() -> Result<(), wmi::Error> {
    let mut bytes = [0u8; 128];
    for service in 0u16..128 {
        bytes.fill(0xf0);
        bytes[usize::from(service / 4) * 4] |= 1 << (service % 4);
        let mut map = wmi::Services::default();
        map.add_base(&bytes)?;
        assert_eq!(map.iter().collect::<Vec<_>>(), [service]);
    }
    let mut map = wmi::Services::default();
    assert_eq!(
        map.add_base(&bytes[..127]),
        Err(wmi::Error::ShortBaseBitmap)
    );
    assert_eq!(map, wmi::Services::default());
    Ok(())
}

fn available(offset: u32, words: [u32; 4]) -> Result<Vec<u8>, wmi::Error> {
    let mut bytes = vec![3, 0, 0, 0];
    let mut value = offset.to_le_bytes().to_vec();
    for word in words {
        value.extend(word.to_le_bytes());
    }
    append_tlv(&mut bytes, wmi::Tag::SERVICE_AVAILABLE, &value)?;
    Ok(bytes)
}

#[test]
fn wmi_segments_all_offsets_and_bits() -> Result<(), wmi::Error> {
    for offset in 128..=u32::from(wmi::SERVICE_LIMIT) + 1 {
        for bit in 0..128 {
            let mut words = [0; 4];
            words[bit / 32] = 1 << (bit % 32);
            let bytes = available(offset, words)?;
            let mut map = wmi::Services::default();
            map.service_available(wmi::Message::parse(&bytes)?)?;
            let expected =
                u16::try_from(offset + u32::try_from(bit).map_err(|_| wmi::Error::ValueTooLong)?)
                    .map_err(|_| wmi::Error::ValueTooLong)?;
            let values = map.iter().collect::<Vec<_>>();
            if expected < wmi::SERVICE_LIMIT {
                assert_eq!(values, [expected]);
            } else {
                assert_eq!(values, []);
            }
        }
    }
    let bytes = available(u32::MAX, [u32::MAX; 4])?;
    let mut map = wmi::Services::default();
    map.service_available(wmi::Message::parse(&bytes)?)?;
    assert_eq!(map, wmi::Services::default());
    Ok(())
}

#[test]
fn wmi_transactional_extensions_and_intersection() -> Result<(), wmi::Error> {
    let mut bytes = available(460, [u32::MAX; 4])?;
    append_tlv(&mut bytes, wmi::Tag(12345), &[1, 2, 3])?;
    append_tlv(&mut bytes, wmi::Tag::ARRAY_U32, &[1, 0, 0, 0])?;
    append_tlv(&mut bytes, wmi::Tag::ARRAY_U32, &[])?;
    let mut map = wmi::Services::default();
    map.service_available(wmi::Message::parse(&bytes)?)?;
    assert_eq!(map.iter().collect::<Vec<_>>(), [256, 460, 461]);
    let original = map;
    append_tlv(&mut bytes, wmi::Tag::ARRAY_U32, &[0xff])?;
    assert_eq!(
        map.service_available(wmi::Message::parse(&bytes)?),
        Err(wmi::Error::UnalignedArray)
    );
    assert_eq!(map, original);
    let mut fresh = wmi::Services::default();
    assert_eq!(
        fresh.service_available(wmi::Message::parse(&bytes)?),
        Err(wmi::Error::UnalignedArray)
    );
    assert_eq!(fresh, wmi::Services::default());
    let invalid = available(127, [1, 0, 0, 0])?;
    assert_eq!(
        fresh.service_available(wmi::Message::parse(&invalid)?),
        Err(wmi::Error::InvalidSegmentOffset(127))
    );
    let second = available(461, [1, 0, 0, 0])?;
    fresh.service_available(wmi::Message::parse(&second)?)?;
    assert_eq!(
        wmi::Services::common(&[map, fresh])
            .iter()
            .collect::<Vec<_>>(),
        [wmi::ETH_OFFLOAD]
    );
    assert_eq!(
        wmi::Services::common(&[map, wmi::Services::default()]),
        wmi::Services::default()
    );
    assert_eq!(wmi::Services::common(&[]), wmi::Services::default());
    Ok(())
}

#[test]
fn original_base_bitmap_evidence_preserves_uninterpreted_bytes() -> Result<(), wmi::Error> {
    let mut bytes = wmi::Header {
        id: wmi::MessageId::SERVICE_READY,
        upper: 0x8d,
    }
    .to_wire()
    .to_vec();
    append_tlv(&mut bytes, wmi::Tag(12345), &[1, 2, 3])?;
    // The base bitmap includes non-service high bits and a trailing byte.
    let mut value = vec![0; 129];
    value[120..124].copy_from_slice(&[0xa4, 0x12, 0x34, 0x56]);
    value[128] = 0xff;
    append_tlv(&mut bytes, wmi::Tag::ARRAY_U32, &value)?;
    append_tlv(&mut bytes, wmi::Tag::ARRAY_U32, &[0xff; 128])?;

    let message = wmi::Message::parse(&bytes)?;
    let mut evidence = Vec::new();
    message.visit_service_bitmaps(|record| evidence.push(record))?;
    assert_eq!(evidence.len(), 1);
    let record = evidence[0];
    assert_eq!(record.offset, 0);
    assert_eq!(record.original.tag, wmi::Tag::ARRAY_U32);
    assert_eq!(record.original.value, value);
    assert_eq!(record.words().len(), 32);
    assert_eq!(record.words()[30], [0xa4, 0x12, 0x34, 0x56]);
    // The witness is a borrow of the actual first bitmap, not normalized
    // or regenerated bytes. The unrelated second array must be ignored.
    assert!(core::ptr::eq(
        record.original.value.as_ptr(),
        bytes[15..].as_ptr()
    ));
    let mut services = wmi::Services::default();
    services.service_ready(message)?;
    assert_eq!(services.iter().collect::<Vec<_>>(), [122]);
    Ok(())
}

#[test]
fn original_extended_bitmap_evidence_keeps_offsets_and_all_wire_records() -> Result<(), wmi::Error>
{
    let mut bytes = available(128, [0, 4, 0, 1 << 25])?;
    let mut shifted = 161u32.to_le_bytes().to_vec();
    shifted.extend([2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    shifted.extend([0xaa, 0xbb]);
    append_tlv(&mut bytes, wmi::Tag::SERVICE_AVAILABLE, &shifted)?;
    append_tlv(&mut bytes, wmi::Tag(12345), &[1, 2, 3])?;
    append_tlv(&mut bytes, wmi::Tag::ARRAY_U32, &[1, 0, 0, 0])?;
    append_tlv(&mut bytes, wmi::Tag::ARRAY_U32, &[])?;
    let message = wmi::Message::parse(&bytes)?;
    let mut evidence = Vec::new();
    message.visit_service_bitmaps(|record| evidence.push(record))?;
    assert_eq!(evidence.len(), 4);
    assert_eq!(
        evidence
            .iter()
            .map(|record| (
                record.original.tag,
                record.offset,
                record.original.value.len()
            ))
            .collect::<Vec<_>>(),
        [
            (wmi::Tag::SERVICE_AVAILABLE, 128, 20),
            (wmi::Tag::SERVICE_AVAILABLE, 161, 22),
            (wmi::Tag::ARRAY_U32, 256, 4),
            (wmi::Tag::ARRAY_U32, 256, 0),
        ],
    );
    assert_eq!(evidence[0].original.value, &bytes[8..28]);
    assert_eq!(evidence[1].original.value, shifted);
    assert_eq!(evidence[1].words().len(), 4);
    assert_eq!(evidence[3].words(), &[] as &[[u8; 4]]);
    let mut services = wmi::Services::default();
    services.service_available(message)?;
    assert_eq!(services.iter().collect::<Vec<_>>(), [162, 249, 256]);

    // A later malformed array cannot partially commit any advertisement.
    drop(evidence);
    append_tlv(&mut bytes, wmi::Tag::ARRAY_U32, &[0xff])?;
    let malformed = wmi::Message::parse(&bytes)?;
    let mut fresh = wmi::Services::default();
    assert_eq!(
        fresh.service_available(malformed),
        Err(wmi::Error::UnalignedArray)
    );
    assert_eq!(fresh, wmi::Services::default());
    Ok(())
}
