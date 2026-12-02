// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::tlv::{self, Error, Record};

#[test]
fn record_roundtrip() -> Result<(), Error> {
    let mut buffer = [0xff; 12];
    let first = tlv::encode(0xabcd, &[1, 2, 3], &mut buffer)?;
    assert_eq!(first, 7);
    let second = tlv::encode(4, &[], &mut buffer[first..])?;
    assert_eq!(second, 4);
    assert_eq!(buffer, [0xcd, 0xab, 7, 0, 1, 2, 3, 4, 0, 4, 0, 0xff]);
    let stream = &buffer[..first + second];
    tlv::validate(stream)?;
    let (a, rest) = tlv::split(stream)?;
    assert_eq!(
        a,
        Record {
            tag: 0xabcd,
            body: &[1, 2, 3]
        }
    );
    let (b, rest) = tlv::split(rest)?;
    assert_eq!(b, Record { tag: 4, body: &[] });
    assert_eq!(rest, []);
    assert_eq!(tlv::validate(&buffer), Err(Error::TruncatedHeader));
    Ok(())
}

#[test]
fn every_wire_length() -> Result<(), Error> {
    let mut buffer = vec![0; usize::from(u16::MAX)];
    for len in 0..=u16::MAX {
        buffer[2..4].copy_from_slice(&len.to_le_bytes());
        let parsed = tlv::split(&buffer);
        if len < 4 {
            assert_eq!(parsed, Err(Error::InvalidLength));
        } else {
            let (record, rest) = parsed?;
            assert_eq!(record.body.len(), usize::from(len) - 4);
            assert_eq!(rest.len(), buffer.len() - usize::from(len));
            assert_eq!(
                tlv::split(&buffer[..usize::from(len) - 1]),
                if len == 4 {
                    Err(Error::TruncatedHeader)
                } else {
                    Err(Error::TruncatedRecord)
                }
            );
        }
    }
    Ok(())
}

#[test]
fn failures_preserve_storage() {
    let mut out = [0xff; 6];
    assert_eq!(
        tlv::encode(1, &[1, 2, 3], &mut out),
        Err(Error::BufferTooShort)
    );
    assert_eq!(out, [0xff; 6]);
    assert_eq!(
        tlv::encode(1, &vec![0; 65532], &mut out),
        Err(Error::InvalidLength)
    );
    assert_eq!(out, [0xff; 6]);
}
