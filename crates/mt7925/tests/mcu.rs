// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU8;
use wireless_mt7925::mcu::{
    Command, Destination, Error, LegacyKind, Operation, Response, Sequence,
};

#[test]
fn sequence_domain() -> Result<(), &'static str> {
    for value in 0..=u8::MAX {
        assert_eq!(Sequence::new(value).is_some(), (1..=15).contains(&value));
    }
    let mut seq = Sequence::new(1).ok_or("sequence")?;
    for value in 1..=15 {
        assert_eq!(seq.get(), value);
        seq = seq.next();
    }
    assert_eq!(seq.get(), 1);
    Ok(())
}

#[test]
fn unified_wire() -> Result<(), Error> {
    let seq = Sequence::new(15).ok_or(Error::WrongSequence)?;
    for id in 0..=u8::MAX {
        for operation in [Operation::Query, Operation::Set] {
            let cmd = Command::Unified { id, operation };
            let mut out = [0xff; 64];
            assert_eq!(cmd.encode_header(seq, 16, &mut out)?, 48);
            let mut expected = [0; 48];
            expected[..8].copy_from_slice(&[64, 0, 0, 0x41, 0, 0x40, 0, 0]);
            expected[32..40].copy_from_slice(&[32, 0, id, 0, 0, 0xa0, 0, 15]);
            expected[43] = match (id, operation) {
                (0x32 | 0x46, Operation::Query) => 2,
                (0x07 | 0x0e | 0x32 | 0x46, Operation::Set) => 6,
                (_, Operation::Query) => 3,
                (_, Operation::Set) => 7,
            };
            assert_eq!(out[..48], expected);
            assert_eq!(out[48..], [0xff; 16]);
        }
    }
    Ok(())
}

#[test]
fn legacy_wire() -> Result<(), Error> {
    let seq = Sequence::new(1).ok_or(Error::WrongSequence)?;
    let ext = NonZeroU8::new(0xab).ok_or(Error::WrongCommand)?;
    for destination in [Destination::Network, Destination::Accelerator] {
        for (kind, set_query, ext_id, ack) in [
            (LegacyKind::Basic, 3, 0, 0),
            (LegacyKind::Ce(Operation::Query), 0, 0, 0),
            (LegacyKind::Ce(Operation::Set), 1, 0, 0),
            (
                LegacyKind::Extended {
                    id: ext,
                    operation: Operation::Query,
                },
                0,
                0xab,
                1,
            ),
            (
                LegacyKind::Extended {
                    id: ext,
                    operation: Operation::Set,
                },
                1,
                0xab,
                1,
            ),
        ] {
            let mut out = [0xff; 64];
            let cmd = Command::Legacy {
                id: 0xed,
                kind,
                destination,
            };
            assert_eq!(cmd.encode_header(seq, 0, &mut out)?, 64);
            let mut expected = [0; 64];
            expected[..8].copy_from_slice(&[64, 0, 0, 0x41, 0, 0x40, 0, 0]);
            expected[32..44].copy_from_slice(&[
                32,
                0,
                0,
                0x80,
                0xed,
                0xa0,
                set_query,
                1,
                0,
                ext_id,
                if destination == Destination::Network {
                    0
                } else {
                    2
                },
                ack,
            ]);
            assert_eq!(out, expected);
        }
    }
    Ok(())
}

#[test]
fn boundary_and_scatter() -> Result<(), Error> {
    let seq = Sequence::new(1).ok_or(Error::WrongSequence)?;
    let cmd = Command::Unified {
        id: 3,
        operation: Operation::Set,
    };
    let mut out = [0xff; 48];
    assert_eq!(
        cmd.encode_header(seq, usize::MAX, &mut out),
        Err(Error::FrameTooLong)
    );
    assert_eq!(out, [0xff; 48]);
    assert_eq!(
        cmd.encode_header(seq, 0, &mut out[..47]),
        Err(Error::BufferTooShort)
    );
    assert_eq!(out, [0xff; 48]);
    assert_eq!(cmd.encode_header(seq, 65535 - 48, &mut out)?, 48);
    assert_eq!(out[..2], [0xff; 2]);
    assert_eq!(
        cmd.encode_header(seq, 65536 - 48, &mut out),
        Err(Error::FrameTooLong)
    );
    assert_eq!(
        Command::FirmwareScatter.encode_header(seq, 1024, &mut [])?,
        0
    );
    assert_eq!(
        Command::FirmwareScatter.response(seq, &[]),
        Err(Error::ScatterHasNoResponse)
    );
    Ok(())
}

#[test]
fn responses() -> Result<(), Error> {
    let seq = Sequence::new(7).ok_or(Error::WrongSequence)?;
    let mut packet = [0; 52];
    packet[37] = 7;
    packet[40] = 2;
    packet[44] = 3;
    packet[48..52].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
    let patch = Command::Legacy {
        id: 0x10,
        kind: LegacyKind::Basic,
        destination: Destination::Network,
    };
    assert_eq!(
        patch.response(seq, &packet[..41])?,
        Response::PatchStatus(2)
    );
    assert_eq!(
        patch.response(seq, &packet[..40]),
        Err(Error::TruncatedResponse)
    );
    let cmd = Command::Unified {
        id: 3,
        operation: Operation::Set,
    };
    assert_eq!(cmd.response(seq, &packet), Err(Error::WrongCommand));
    packet[38] = 2;
    assert_eq!(patch.response(seq, &packet[..41]), Err(Error::WrongCommand));
    for len in 0..52 {
        assert_eq!(
            cmd.response(seq, &packet[..len]),
            Err(Error::TruncatedResponse)
        );
    }
    assert_eq!(cmd.response(seq, &packet)?, Response::Status(0x1234_5678));
    let data = Command::Unified {
        id: 3,
        operation: Operation::Query,
    };
    assert_eq!(data.response(seq, &packet)?, Response::Data(&packet[44..]));
    packet[44] = 2;
    assert_eq!(cmd.response(seq, &packet), Err(Error::WrongCommand));
    packet[38] = 4;
    assert_eq!(cmd.response(seq, &packet), Err(Error::Unsolicited));
    packet[37] = 8;
    assert_eq!(cmd.response(seq, &packet), Err(Error::WrongSequence));
    Ok(())
}

#[test]
fn raw_scatter_has_one_representation() {
    let alias = Command::Legacy {
        id: 0xee,
        kind: LegacyKind::Basic,
        destination: Destination::Network,
    };
    let mut buffer = [0xff; 64];
    assert_eq!(
        alias.encode_header(Sequence::FIRST, 0, &mut buffer),
        Err(Error::ScatterAlias)
    );
    assert_eq!(buffer, [0xff; 64]);
    assert_eq!(
        alias.response(Sequence::FIRST, &[]),
        Err(Error::ScatterAlias)
    );
}

#[test]
fn register_query_geometry_matches_physical_batch_capacity() -> Result<(), Error> {
    use wireless_mt7925::mcu::RegisterQuery;
    let mut storage = vec![0xff; RegisterQuery::MAX_REQUEST_LEN + 1];
    let addresses: Vec<_> = (0..124).map(|i| 0x820d_8000 + i * 4).collect();
    for count in [1, 2, 20, 123, 124] {
        let query = RegisterQuery::encode(&addresses[..count], &mut storage)?;
        assert_eq!(query.request().len(), 4 + 12 * count);
        let mut response = query.request().to_vec();
        let values: Vec<_> = (0..count)
            .map(|i| if i % 2 == 0 { u32::MAX } else { 0x7eff })
            .collect();
        for (entry, value) in response[4..]
            .as_chunks_mut::<12>()
            .0
            .iter_mut()
            .zip(&values)
        {
            entry[8..].copy_from_slice(&value.to_le_bytes());
        }
        assert_eq!(query.decode(&response)?.iter().collect::<Vec<_>>(), values);
    }
    for addresses in [
        &[][..],
        &[0x820d_811d][..],
        &[0x0221_bfbc][..],
        &[0x9900_0000][..],
    ] {
        assert_eq!(
            RegisterQuery::encode(addresses, &mut storage),
            Err(Error::InvalidRegisterRequest)
        );
    }
    assert_eq!(RegisterQuery::request_len(125), None);
    assert_eq!(
        RegisterQuery::encode(&addresses[..2], &mut storage[..27]),
        Err(Error::BufferTooShort)
    );
    Ok(())
}
