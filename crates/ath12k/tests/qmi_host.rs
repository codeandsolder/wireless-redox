// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    qmi::{Datagram, Error as WireError, Kind, MessageId},
    qmi_host::{Chip, Error, HostCapabilities, Topology},
};

const CHIPS: [Chip; 3] = [
    Chip {
        id: 5,
        wsi_index: 2,
        radios: 2,
    },
    Chip {
        id: 7,
        wsi_index: 0,
        radios: 1,
    },
    Chip {
        id: 9,
        wsi_index: 1,
        radios: 2,
    },
];

#[test]
fn hardware_links_follow_wsi_order_not_probe_order() -> Result<(), Error> {
    let group = Topology::new(&CHIPS)?;
    assert_eq!(group.hardware_links(5), Some(&[3, 4][..]));
    assert_eq!(group.hardware_links(7), Some(&[0][..]));
    assert_eq!(group.hardware_links(9), Some(&[1, 2][..]));
    assert_eq!(group.hardware_links(8), None);
    let reversed = Topology::new(&[CHIPS[2], CHIPS[1], CHIPS[0]])?;
    for chip in CHIPS {
        assert_eq!(
            group.hardware_links(chip.id),
            reversed.hardware_links(chip.id)
        );
    }
    assert_eq!(group.member(8, 0, 256), Err(Error::UnknownLocalChip(8)));
    Ok(())
}

#[test]
fn rejects_partial_or_ambiguous_topology() {
    assert_eq!(Topology::new(&[]), Err(Error::ChipCount));
    assert_eq!(Topology::new(&[CHIPS[0]; 4]), Err(Error::ChipCount));
    let first = Chip {
        id: 3,
        wsi_index: 0,
        radios: 1,
    };
    for radios in [0, 3, u8::MAX] {
        assert_eq!(
            Topology::new(&[Chip { radios, ..first }]),
            Err(Error::InvalidRadioCount(radios))
        );
    }
    assert_eq!(
        Topology::new(&[Chip {
            id: u8::MAX,
            ..first
        }]),
        Err(Error::InvalidChip(u8::MAX))
    );
    assert_eq!(
        Topology::new(&[Chip {
            wsi_index: 1,
            ..first
        }]),
        Err(Error::InvalidWsi(1))
    );
    assert_eq!(
        Topology::new(&[
            first,
            Chip {
                wsi_index: 1,
                ..first
            }
        ]),
        Err(Error::DuplicateChip(3))
    );
    assert_eq!(
        Topology::new(&[first, Chip { id: 4, ..first }]),
        Err(Error::DuplicateWsi(0))
    );
}

#[test]
fn absent_optional_fields_and_short_output_are_exact() -> Result<(), WireError> {
    let caps = HostCapabilities {
        memory_mode: 2,
        calibration_done: 0,
        host_loads_m3: false,
        internal_sleep_clock: false,
        features: None,
        platform_name: None,
        mlo: None,
    };
    let expected = [
        0, 0x34, 0x12, 0x34, 0, 19, 0, 0x10, 4, 0, 1, 0, 0, 0, 0x14, 1, 0, 1, 0x1a, 1, 0, 0, 0x1c,
        1, 0, 2,
    ];
    let mut buffer = [0xaa; 100];
    let length = caps.encode(0x1234, &mut buffer)?;
    assert_eq!(length, expected.len());
    assert_eq!(&buffer[..length], &expected);
    assert!(buffer[length..].iter().all(|&b| b == 0xaa));
    for size in 0..length {
        let mut short = [0x55; 26];
        assert_eq!(
            caps.encode(0, &mut short[..size]),
            Err(WireError::BufferTooShort)
        );
        assert_eq!(short, [0x55; 26]);
    }
    Ok(())
}

#[test]
fn advertised_mlo_table_has_fixed_slots_and_zero_padding() -> Result<(), Box<dyn std::error::Error>>
{
    let chips = [
        Chip {
            id: 5,
            wsi_index: 1,
            radios: 2,
        },
        Chip {
            id: 7,
            wsi_index: 0,
            radios: 1,
        },
    ];
    let topology = Topology::new(&chips).map_err(|e| format!("{e:?}"))?;
    let caps = HostCapabilities {
        memory_mode: 2,
        calibration_done: 1,
        host_loads_m3: true,
        internal_sleep_clock: true,
        features: NonZeroU64::new(0x8000_0000_0000_0008),
        platform_name: None,
        mlo: Some(topology.member(7, 42, 256).map_err(|e| format!("{e:?}"))?),
    };
    let mut bytes = [0; 100];
    let length = caps.encode(1, &mut bytes).map_err(|e| format!("{e:?}"))?;
    let d = Datagram::parse(&bytes[..length]).map_err(|e| format!("{e:?}"))?;
    assert_eq!(d.header.kind, Kind::Request);
    assert_eq!(d.header.message, MessageId::HOST_CAPABILITY);
    let expected = [
        0x10, 4, 0, 1, 0, 0, 0, 0x13, 1, 0, 0x0e, 0x14, 1, 0, 1, 0x16, 1, 0, 1, 0x17, 1, 0, 1,
        0x1a, 1, 0, 1, 0x1c, 1, 0, 2, 0x21, 1, 0, 1, 0x22, 2, 0, 7, 0, 0x23, 1, 0, 42, 0x24, 2, 0,
        0, 1, 0x25, 1, 0, 2, 0x26, 18, 0, 5, 2, 1, 2, 1, 1, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        0x27, 8, 0, 8, 0, 0, 0, 0, 0, 0, 0x80,
    ];
    assert_eq!(d.payload, expected);
    Ok(())
}

// Patch 701 adds the DT model as a top-level QMI string.
#[test]
fn platform_model_has_exact_wire_length_and_no_terminator() -> Result<(), WireError> {
    let caps = HostCapabilities {
        memory_mode: 2,
        calibration_done: 0,
        host_loads_m3: false,
        internal_sleep_clock: false,
        features: None,
        mlo: None,
        platform_name: Some(b"Acer Wave 7"),
    };
    let mut out = [0; 128];
    let length = caps.encode(0, &mut out)?;
    assert_eq!(&out[26..length], b"\x1e\x0b\x00Acer Wave 7");
    let previous = out;
    assert_eq!(
        HostCapabilities {
            platform_name: Some(&[b'a'; 65]),
            ..caps
        }
        .encode(0, &mut out),
        Err(WireError::LengthMismatch)
    );
    assert_eq!(
        HostCapabilities {
            platform_name: Some(b"a\0b"),
            ..caps
        }
        .encode(0, &mut out),
        Err(WireError::LengthMismatch)
    );
    assert_eq!(out, previous);
    Ok(())
}

#[test]
fn wave7_host_advertisement_selects_actual_chip_policy() -> Result<(), WireError> {
    use core::num::NonZeroU64;
    use wireless_ath12k::{
        platform_group::{Binding, NodeId},
        radio_profile::Wave7Rf,
        transport::BootIdentity,
    };
    let binding = |rf| Binding {
        node: NodeId(NonZeroU64::MIN),
        rf,
        boot: BootIdentity {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        firmware_mlo: None,
    };
    let model = [b'x'; 80];
    for (chip, model, expected) in [
        (
            Wave7Rf::Integrated,
            Some(model.as_slice()),
            &b"\x27\x08\x00\x08\x00\x00\x00\x00\x00\x00\x00"[..],
        ),
        (
            Wave7Rf::External5,
            Some(&b"Acer Wave 7"[..]),
            &b"\x1e\x0b\x00Acer Wave 7"[..],
        ),
        (Wave7Rf::External5, None, &b""[..]),
    ] {
        let settings = binding(chip).host_settings(2, 0, model);
        let caps = HostCapabilities {
            memory_mode: settings.memory_mode,
            calibration_done: settings.calibration_done,
            host_loads_m3: false,
            internal_sleep_clock: settings.internal_sleep_clock,
            features: settings.features,
            platform_name: settings.platform_name,
            mlo: None,
        };
        let mut bytes = [0; 128];
        let length = caps.encode(0x1234, &mut bytes)?;
        assert_eq!(&bytes[26..length], expected);
        assert_eq!(&bytes[22..26], &[0x1c, 1, 0, 2]);
    }
    let long = binding(Wave7Rf::External6).host_settings(1, 1, Some(&model));
    assert_eq!(long.platform_name, Some(&model[..64]));
    assert_eq!((long.memory_mode, long.calibration_done), (1, 1));
    Ok(())
}
