// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::qmi::{
    Datagram, Error, FirmwareResult, Header, Kind, MessageId,
    diagnostic::{ReadResult, RegisterWord},
};

const fn response(payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Response,
            transaction: 1,
            message: MessageId::ATHDIAG_READ,
        },
        payload,
    }
}

#[test]
fn standard_word_request_has_exact_wire_and_does_not_alias() -> Result<(), Error> {
    let reg = RegisterWord::new(0x0094_27f8).ok_or(Error::LengthMismatch)?;
    let mut output = [0; 28];
    assert_eq!(reg.encode(0x1234, &mut output)?, 28);
    assert_eq!(
        output,
        [
            0, 0x34, 0x12, 0x30, 0, 21, 0, 1, 4, 0, 0xf8, 0x27, 0x94, 0, 2, 4, 0, 0, 0, 0, 0, 3, 4,
            0, 4, 0, 0, 0,
        ]
    );
    let mut short = [0xa5; 27];
    assert_eq!(reg.encode(1, &mut short), Err(Error::BufferTooShort));
    assert_eq!(short, [0xa5; 27]);
    assert!(RegisterWord::new(0x0094_27f9).is_none());
    assert!(RegisterWord::new(0x0194_27f8).is_none());
    assert!(RegisterWord::new(0x00ff_fffc).is_some());
    Ok(())
}

#[test]
fn word_response_distinguishes_refusal_and_unavailable_registers() -> Result<(), Error> {
    let mut payload = [
        2, 4, 0, 0, 0, 0, 0, 0x10, 6, 0, 4, 0, 0xc0, 0xe0, 0x0d, 0x4e,
    ];
    assert_eq!(
        ReadResult::response(response(&payload))?,
        ReadResult::Word(0x4e0d_e0c0)
    );
    for sentinel in [u32::MAX, 0xdead_c0de] {
        payload[12..].copy_from_slice(&sentinel.to_le_bytes());
        assert_eq!(
            ReadResult::response(response(&payload))?,
            ReadResult::Unavailable(sentinel)
        );
    }
    assert_eq!(
        ReadResult::response(response(&[2, 4, 0, 1, 0, 0x11, 0]))?,
        ReadResult::Rejected(FirmwareResult {
            result: 1,
            error: 0x11
        })
    );
    assert_eq!(
        ReadResult::response(response(&[2, 4, 0, 0, 0, 0, 0])),
        Err(Error::MissingField(0x10))
    );
    Ok(())
}

#[test]
fn malformed_or_wrong_message_never_yields_a_word() {
    let valid = [2, 4, 0, 0, 0, 0, 0, 0x10, 6, 0, 4, 0, 1, 0, 0, 0];
    for len in 0..valid.len() {
        assert!(ReadResult::response(response(&valid[..len])).is_err());
    }
    let mut bad = valid;
    bad[10] = 3;
    assert_eq!(
        ReadResult::response(response(&bad)),
        Err(Error::LengthMismatch)
    );
    let mut duplicate = valid.to_vec();
    duplicate.extend_from_slice(&valid[7..]);
    assert_eq!(
        ReadResult::response(response(&duplicate)),
        Err(Error::DuplicateField(0x10))
    );
    let mut wrong = response(&valid);
    wrong.header.message = MessageId::DEVICE_INFO;
    assert_eq!(ReadResult::response(wrong), Err(Error::WrongMessage));
    let mut unknown = valid.to_vec();
    unknown.extend([3, 0, 0]);
    assert_eq!(
        ReadResult::response(response(&unknown)),
        Err(Error::UnknownMandatory(3))
    );
}
