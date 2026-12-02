// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    firmware_memory::Span,
    qmi::{Datagram, Error, FirmwareResult, Header, Kind, MessageId},
    qmi_target::{Chip, DEFAULT_BOARD_ID, DeviceMemory, Image, TargetResponse, Version, query},
};

const fn target(payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Response,
            transaction: 1,
            message: MessageId::TARGET_CAPABILITY,
        },
        payload,
    }
}

const GOOD: &[u8] = &[2, 4, 0, 0, 0, 0, 0];

fn field(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), Error> {
    out.push(tag);
    out.extend(
        u16::try_from(value.len())
            .map_err(|_| Error::PayloadTooLong)?
            .to_le_bytes(),
    );
    out.extend(value);
    Ok(())
}

#[test]
fn target_decodes_all_known_fields_and_binary_strings() -> Result<(), Error> {
    let mut payload = GOOD.to_vec();
    field(&mut payload, 0x10, &[1, 0, 0, 0, 2, 0, 0, 0])?;
    field(&mut payload, 0x11, &0x8765_4321u32.to_le_bytes())?;
    field(&mut payload, 0x12, &17u32.to_le_bytes())?;
    field(&mut payload, 0x13, &[0x78, 0x56, 0x34, 0x12, 2, 0xff, b'X'])?;
    field(&mut payload, 0x14, b"fw-test")?;
    field(&mut payload, 0x15, &[2])?;
    for (tag, value) in [
        (0x16, 3300u32),
        (0x17, 26_000_000),
        (0x18, 12),
        (0x19, 1000),
        (0x1b, u32::MAX),
    ] {
        field(&mut payload, tag, &value.to_le_bytes())?;
    }
    field(&mut payload, 0x1a, &0x8000_0000_0000_0001u64.to_le_bytes())?;
    let regions = [
        DeviceMemory {
            start: 0x1_2345_0000,
            size: 0x10000,
        },
        DeviceMemory { start: 1, size: 2 },
        DeviceMemory { start: 0, size: 0 },
        DeviceMemory { start: 3, size: 4 },
    ];
    let mut wire_regions = Vec::new();
    for region in regions {
        wire_regions.extend(region.start.to_le_bytes());
        wire_regions.extend(region.size.to_le_bytes());
    }
    field(&mut payload, 0x1c, &wire_regions)?;
    field(&mut payload, 0x99, &[9])?;
    let response = TargetResponse::parse(target(&payload))?;
    assert_eq!(
        response,
        TargetResponse {
            result: FirmwareResult {
                result: 0,
                error: 0
            },
            chip: Some(Chip { id: 1, family: 2 }),
            board_id: Some(0x8765_4321),
            soc_id: Some(17),
            version: Some(Version {
                number: 0x1234_5678,
                timestamp: &[0xff, b'X']
            }),
            build_id: Some(b"fw-test"),
            num_macs: Some(2),
            voltage_mv: Some(3300),
            time_freq_hz: Some(26_000_000),
            otp_version: Some(12),
            eeprom_timeout: Some(1000),
            features: Some(0x8000_0000_0000_0001),
            chain_capability: Some(u32::MAX),
            device_memory: Some(regions),
        }
    );
    assert!(response.reads_eeprom());
    assert_eq!(response.resolved_board_id(), 0x8765_4321);
    Ok(())
}

#[test]
fn target_rejects_bad_nested_lengths_and_duplicate_fields() -> Result<(), Error> {
    let default = TargetResponse::parse(target(GOOD))?;
    assert_eq!(default.resolved_board_id(), DEFAULT_BOARD_ID);
    assert!(!default.reads_eeprom());
    for (tag, value) in [
        (0x10, vec![0; 7]),
        (0x13, vec![0, 0, 0, 0, 2, 1]),
        (0x14, vec![0; 129]),
        (0x1c, vec![0; 63]),
        (0x1c, vec![0; 65]),
    ] {
        let mut payload = GOOD.to_vec();
        field(&mut payload, tag, &value)?;
        assert_eq!(
            TargetResponse::parse(target(&payload)),
            Err(Error::LengthMismatch)
        );
    }
    let mut payload = GOOD.to_vec();
    field(&mut payload, 0x11, &[0; 4])?;
    field(&mut payload, 0x11, &[0; 4])?;
    assert_eq!(
        TargetResponse::parse(target(&payload)),
        Err(Error::DuplicateField(0x11))
    );
    Ok(())
}

#[test]
fn image_advertisements_distinguish_remoteproc_from_mapped_images() -> Result<(), Error> {
    let mut out = [0xaa; 25];
    assert_eq!(query(1, &mut out)?, 7);
    assert_eq!(&out[..7], &[0, 1, 0, 0x24, 0, 0, 0]);
    assert_eq!(Image::RemoteprocM3.encode(2, &mut out)?, 25);
    assert_eq!(
        out,
        [
            0, 2, 0, 0x3c, 0, 18, 0, 1, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 4, 0, 0, 0, 0, 0
        ]
    );
    let span = Span {
        address: NonZeroU64::new(0x1_1234_0000).ok_or(Error::LengthMismatch)?,
        size: NonZeroU32::new(4096).ok_or(Error::LengthMismatch)?,
    };
    assert_eq!(Image::Auxiliary(span).encode(3, &mut out)?, 25);
    assert_eq!(&out[..7], &[0, 3, 0, 0x5a, 0, 18, 0]);
    assert_eq!(&out[10..18], &span.address.get().to_le_bytes());
    assert_eq!(&out[21..25], &span.size.get().to_le_bytes());
    let bad = Image::DriverM3(Span {
        address: NonZeroU64::MAX,
        ..span
    });
    let old = out;
    assert_eq!(bad.encode(4, &mut out), Err(Error::LengthMismatch));
    assert_eq!(out, old);
    Ok(())
}

// The BAR is firmware-provided; the profile requires an exact bounded extent.
#[test]
fn internal_pci_bar_checks_presence_size_and_address_overflow() -> Result<(), Error> {
    use wireless_ath12k::qmi_target::{DeviceResponse, query_device};
    let expected = NonZeroU32::new(0x20_0000).ok_or(Error::LengthMismatch)?;
    let mut out = [0; 7];
    assert_eq!(query_device(3, &mut out)?, 7);
    assert_eq!(out, [0, 3, 0, 0x4c, 0, 0, 0]);
    let mut payload = GOOD.to_vec();
    field(&mut payload, 0x10, &0x1_8000_0000u64.to_le_bytes())?;
    field(&mut payload, 0x11, &expected.get().to_le_bytes())?;
    let mut d = target(&payload);
    d.header.message = MessageId::DEVICE_INFO;
    let response = DeviceResponse::parse(d)?;
    assert_eq!(response.bar(expected)?.address.get(), 0x1_8000_0000);
    assert_eq!(response.bar(NonZeroU32::MIN), Err(Error::LengthMismatch));
    for address in [None, Some(0), Some(u64::MAX)] {
        assert_eq!(
            DeviceResponse {
                bar_address: address,
                ..response
            }
            .bar(expected),
            Err(Error::LengthMismatch)
        );
    }
    assert_eq!(
        DeviceResponse {
            bar_size: None,
            ..response
        }
        .bar(expected),
        Err(Error::LengthMismatch)
    );
    Ok(())
}
