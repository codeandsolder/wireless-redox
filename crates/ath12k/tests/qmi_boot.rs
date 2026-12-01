// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    qmi::{Datagram, Error, FirmwareResult, Header, Kind, MessageId},
    qmi_boot::{PhyResponse, Ready, RegistrationResponse, query_phy, register_indications},
};

const fn response(message: MessageId, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Response,
            transaction: 4,
            message,
        },
        payload,
    }
}

#[test]
fn discovery_and_subscription_requests_match_wlfw_schema() -> Result<(), Error> {
    let mut buffer = [0xaa; 64];
    assert_eq!(query_phy(0x1234, &mut buffer)?, 7);
    assert_eq!(&buffer[..7], &[0, 0x34, 0x12, 0x57, 0, 0, 0]);
    assert!(buffer[7..].iter().all(|&b| b == 0xaa));
    let expected = [
        0, 0x34, 0x12, 0x20, 0, 27, 0, 0x10, 1, 0, 1, 0x15, 4, 0, 0x4c, 0x45, 0x4e, 0x4b, 0x16, 1,
        0, 1, 0x17, 1, 0, 1, 0x18, 1, 0, 1, 0x1b, 1, 0, 1,
    ];
    let length = register_indications(0x1234, &mut buffer)?;
    assert_eq!(length, expected.len());
    assert_eq!(&buffer[..length], &expected);
    for size in 0..length {
        let mut short = [0x55; 34];
        assert_eq!(
            register_indications(1, &mut short[..size]),
            Err(Error::BufferTooShort)
        );
        assert_eq!(short, [0x55; 34]);
    }
    Ok(())
}

#[test]
fn physical_capability_retains_presence_and_full_board_id() -> Result<(), Error> {
    let payload = [
        0x13, 1, 0, 1, 0x99, 2, 0, 0x11, 0x22, 2, 4, 0, 0, 0, 0, 0, 0x11, 4, 0, 0x78, 0x56, 0x34,
        0x12, 0x10, 1, 0, 2,
    ];
    let result = PhyResponse::parse(response(MessageId::PHY_CAPABILITY, &payload))?;
    assert_eq!(
        result,
        PhyResponse {
            result: FirmwareResult {
                result: 0,
                error: 0
            },
            radios: Some(2),
            board_id: Some(0x1234_5678),
            single_chip_mlo: Some(1),
        }
    );
    let missing = [2, 4, 0, 1, 0, 94, 0];
    let result = PhyResponse::parse(response(MessageId::PHY_CAPABILITY, &missing))?;
    assert_eq!(result.radios, None);
    assert_eq!(result.single_chip_mlo, None);
    assert_eq!(
        result.result,
        FirmwareResult {
            result: 1,
            error: 94
        }
    );
    Ok(())
}

#[test]
fn rejects_duplicate_known_optional_and_malformed_fields() {
    let common = [2, 4, 0, 0, 0, 0, 0];
    let mut payload = common.to_vec();
    payload.extend([0x10, 1, 0, 2, 0x10, 1, 0, 1]);
    assert_eq!(
        PhyResponse::parse(response(MessageId::PHY_CAPABILITY, &payload)),
        Err(Error::DuplicateField(0x10))
    );
    let mut payload = common.to_vec();
    payload.extend([0x11, 1, 0, 1]);
    assert_eq!(
        PhyResponse::parse(response(MessageId::PHY_CAPABILITY, &payload)),
        Err(Error::LengthMismatch)
    );
    let mut payload = common.to_vec();
    payload.extend([3, 0, 0]);
    assert_eq!(
        PhyResponse::parse(response(MessageId::PHY_CAPABILITY, &payload)),
        Err(Error::UnknownMandatory(3))
    );
    let mut payload = common.to_vec();
    payload.extend([0x99, 3, 0, 1]);
    assert_eq!(
        PhyResponse::parse(response(MessageId::PHY_CAPABILITY, &payload)),
        Err(Error::Truncated)
    );
    assert_eq!(
        PhyResponse::parse(response(MessageId::HOST_CAPABILITY, &common)),
        Err(Error::WrongMessage)
    );
    assert_eq!(
        PhyResponse::parse(response(MessageId::PHY_CAPABILITY, &[])),
        Err(Error::MissingField(2))
    );
}

#[test]
fn firmware_status_and_readiness_indications_are_distinct() -> Result<(), Error> {
    let payload = [2, 4, 0, 0, 0, 0, 0, 0x10, 8, 0, 8, 7, 6, 5, 4, 3, 2, 1];
    let result = RegistrationResponse::parse(response(MessageId::INDICATION_REGISTER, &payload))?;
    assert_eq!(result.firmware_status, Some(0x0102_0304_0506_0708));
    let mut d = Datagram {
        header: Header {
            kind: Kind::Indication,
            transaction: 0,
            message: MessageId::MEMORY_READY,
        },
        payload: &[],
    };
    assert_eq!(Ready::parse(d), Ok(Ready::Memory));
    d.header.message = MessageId::FIRMWARE_READY;
    assert_eq!(Ready::parse(d), Ok(Ready::Firmware));
    d.payload = &[0x80, 1, 0, 7];
    assert_eq!(Ready::parse(d), Ok(Ready::Firmware));
    d.payload = &[1, 0, 0];
    assert_eq!(Ready::parse(d), Err(Error::UnknownMandatory(1)));
    d.payload = &[];
    d.header.kind = Kind::Response;
    assert_eq!(Ready::parse(d), Err(Error::WrongMessage));
    Ok(())
}
