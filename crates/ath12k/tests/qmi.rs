// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::qmi::{
    Datagram, Error, FirmwareResult, Header, Kind, MemoryGrant, MemoryRequest, MemoryType,
    MessageId, Subregion, encode_memory_grants,
};

const fn indication(payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Indication,
            transaction: 0x1234,
            message: MessageId::REQUEST_MEMORY,
        },
        payload,
    }
}

fn one_segment(subregions: u8) -> Vec<u8> {
    let mut value = vec![1];
    value.extend(0x0200_0000u32.to_le_bytes());
    value.extend(8i32.to_le_bytes());
    value.push(subregions);
    for index in 0..subregions {
        value.extend((0x1_0000_0000u64 + u64::from(index) * 4096).to_le_bytes());
        value.extend(4096u32.to_le_bytes());
        value.push(index);
    }
    let [l0, l1] = (10 + 13 * u16::from(subregions)).to_le_bytes();
    let mut payload = vec![1, l0, l1];
    payload.extend(value);
    payload
}

#[test]
fn memory_request_retains_nested_subregions_and_opaque_types() -> Result<(), Error> {
    let mut payload = one_segment(2);
    payload.extend([0x99, 2, 0, 0x55, 0x66]);
    {
        let req = MemoryRequest::parse(indication(&payload))?;
        assert_eq!(req.count(), 1);
        let mut segments = req.segments();
        let seg = segments.next().ok_or(Error::MissingField(1))?;
        assert_eq!(seg.size, 0x0200_0000);
        assert_eq!(seg.kind, MemoryType::MLO_GLOBAL);
        assert_eq!(
            seg.subregions().collect::<Vec<_>>(),
            [
                Subregion {
                    offset: 0x1_0000_0000,
                    size: 4096,
                    secure_flag: 0
                },
                Subregion {
                    offset: 0x1_0000_1000,
                    size: 4096,
                    secure_flag: 1
                },
            ]
        );
        assert_eq!(segments.next(), None);
    }
    payload[8..12].copy_from_slice(&(-7i32).to_le_bytes());
    let req = MemoryRequest::parse(indication(&payload))?;
    assert_eq!(req.segments().next().map(|s| s.kind), Some(MemoryType(-7)));
    Ok(())
}

#[test]
fn malformed_memory_requests_never_expose_partial_allocations() {
    let valid = one_segment(2);
    for len in 0..valid.len() {
        assert!(MemoryRequest::parse(indication(&valid[..len])).is_err());
    }
    let mut bad = valid.clone();
    bad[3] = 53;
    assert_eq!(
        MemoryRequest::parse(indication(&bad)),
        Err(Error::CountOutOfRange)
    );
    bad[3] = 0;
    assert_eq!(
        MemoryRequest::parse(indication(&bad)),
        Err(Error::CountOutOfRange)
    );
    let bad = one_segment(3);
    assert_eq!(
        MemoryRequest::parse(indication(&bad)),
        Err(Error::CountOutOfRange)
    );
    let mut bad = valid.clone();
    bad.extend(&valid);
    assert_eq!(
        MemoryRequest::parse(indication(&bad)),
        Err(Error::DuplicateField(1))
    );
    let mut bad = valid.clone();
    bad.extend([3, 0, 0]);
    assert_eq!(
        MemoryRequest::parse(indication(&bad)),
        Err(Error::UnknownMandatory(3))
    );
    let mut bad = valid.clone();
    bad.extend([0x80, 2, 0, 1]);
    assert_eq!(
        MemoryRequest::parse(indication(&bad)),
        Err(Error::Truncated)
    );
    let mut bad = valid;
    bad[1] += 1;
    bad.push(0);
    assert_eq!(
        MemoryRequest::parse(indication(&bad)),
        Err(Error::LengthMismatch)
    );
}

#[test]
fn grants_are_exact_and_transactional() -> Result<(), Error> {
    let grant = MemoryGrant {
        address: 0x0102_0304_0506_0708,
        size: 0x1122_3344,
        kind: MemoryType::MLO_GLOBAL,
        restore: 1,
    };
    let mut bytes = [0xaa; 896];
    let len = encode_memory_grants(0x1234, &[grant], &mut bytes)?;
    assert_eq!(len, 28);
    assert_eq!(
        &bytes[..len],
        &[
            0, 0x34, 0x12, 0x36, 0, 21, 0, 1, 18, 0, 1, 8, 7, 6, 5, 4, 3, 2, 1, 0x44, 0x33, 0x22,
            0x11, 8, 0, 0, 0, 1,
        ]
    );
    assert!(bytes[len..].iter().all(|&b| b == 0xaa));
    let mut short = [0x55; 27];
    assert_eq!(
        encode_memory_grants(0, &[grant], &mut short),
        Err(Error::BufferTooShort)
    );
    assert_eq!(short, [0x55; 27]);
    assert_eq!(
        encode_memory_grants(0, &[grant; 53], &mut bytes),
        Err(Error::CountOutOfRange)
    );
    assert_eq!(encode_memory_grants(0, &[grant; 52], &mut bytes), Ok(895));
    assert_eq!(encode_memory_grants(3, &[], &mut bytes), Ok(11));
    assert_eq!(&bytes[..11], &[0, 3, 0, 0x36, 0, 4, 0, 1, 1, 0, 0]);
    Ok(())
}

#[test]
fn datagram_length_and_firmware_result_are_checked() -> Result<(), Error> {
    let bytes = [2, 3, 0, 0x36, 0, 7, 0, 2, 4, 0, 1, 0, 2, 0];
    let d = Datagram::parse(&bytes)?;
    assert_eq!(d.header.transaction, 3);
    assert_eq!(
        FirmwareResult::response(d, MessageId::RESPOND_MEMORY)?,
        FirmwareResult {
            result: 1,
            error: 2
        }
    );
    assert_eq!(d.header.encode(d.payload.len())?, bytes[..7]);
    for len in 0..bytes.len() {
        assert!(Datagram::parse(&bytes[..len]).is_err());
    }
    let mut invalid = bytes;
    invalid[0] = 1;
    assert_eq!(Datagram::parse(&invalid), Err(Error::InvalidKind(1)));
    invalid[0] = 4;
    assert_eq!(
        FirmwareResult::response(Datagram::parse(&invalid)?, MessageId::RESPOND_MEMORY),
        Err(Error::WrongMessage)
    );
    Ok(())
}
