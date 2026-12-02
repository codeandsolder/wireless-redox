// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU32;
use wireless_ath12k::{
    tcl::{
        Checksums, Classification, CommandBuffer, Encapsulation, Encryption, ExtensionMode,
        Mapping, Search,
    },
    tx_packet::{Admission, Error, Payload, Policy},
};

fn mapping(address: u64, length: u32) -> Result<Mapping, String> {
    Mapping::new(address, NonZeroU32::new(length).ok_or("zero length")?)
        .map_err(|error| format!("{error:?}"))
}

const POLICY: Policy = Policy {
    bank: 4,
    metadata: 0x1234,
    checksums: Checksums::ALL,
    to_firmware: false,
    classification: Classification {
        tid: 0,
        overwrite_tid: false,
        flow: None,
        pmac: 0,
        color: 0,
        vdev: 7,
    },
    search: Search {
        index: 0,
        hash: 0,
        override_lookup: false,
    },
};

#[test]
fn every_scatter_count_and_zero_head_uses_exact_descriptor_extents() -> Result<(), String> {
    for head in [0, 1, 1500] {
        for fragments in 0..=7 {
            let lengths = vec![256; fragments];
            let total = head + 256 * u32::try_from(fragments).map_err(|e| format!("{e:?}"))?;
            let result = Admission::new(head, &lengths, total);
            let pieces = fragments + usize::from(head != 0);
            if !(1..=6).contains(&pieces) {
                assert_eq!(result.err(), Some(Error::Geometry));
                continue;
            }
            let admission = result.map_err(|e| format!("{e:?}"))?;
            let maps = admission
                .pieces()
                .map(|(index, length)| {
                    mapping(
                        0x10000 + u64::try_from(index).map_err(|e| format!("{e:?}"))? * 0x1000,
                        length.get(),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            for mode in [
                ExtensionMode::InheritBank,
                ExtensionMode::Override {
                    encapsulation: Encapsulation::Raw,
                    encryption: Encryption::Open,
                },
            ] {
                let payload = admission
                    .mapped(&maps, mode)
                    .map_err(|e| format!("{e:?}"))?;
                let buffer = match payload {
                    Payload::Direct(buffer) => {
                        assert_eq!(pieces, 1);
                        assert_eq!(mode, ExtensionMode::InheritBank);
                        assert_eq!(
                            buffer,
                            CommandBuffer::Direct {
                                mapping: maps[0],
                                packet_offset: 0,
                                data_length: admission.total()
                            }
                        );
                        payload.buffer(None)
                    }
                    Payload::Extension(bytes) => {
                        for (index, record) in bytes[24..].as_chunks::<8>().0.iter().enumerate() {
                            if let Some(map) = maps.get(index) {
                                let length = u16::from_le_bytes([record[6], record[7]]);
                                assert_eq!(u32::from(length), map.length());
                            } else {
                                assert_eq!(*record, [0; 8]);
                            }
                        }
                        assert_eq!(payload.buffer(None), Err(Error::MappingMismatch));
                        payload.buffer(Some(mapping(0x90000, 72)?))
                    }
                }
                .map_err(|e| format!("{e:?}"))?;
                for ring in 0..4 {
                    let command = POLICY.command(ring, buffer).map_err(|e| format!("{e:?}"))?;
                    assert_eq!(command.return_manager, 5 + ring);
                }
                assert!(POLICY.command(4, buffer).is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn admission_and_mapping_failures_are_detected_before_publication() -> Result<(), String> {
    for (head, fragments, total) in [
        (0, &[][..], 0),
        (1, &[0][..], 1),
        (65535, &[1][..], 65536),
        (u32::MAX, &[1][..], 0),
        (100, &[50][..], 149),
    ] {
        assert_eq!(
            Admission::new(head, fragments, total).err(),
            Some(Error::Geometry)
        );
    }
    let admission = Admission::new(100, &[50], 150).map_err(|e| format!("{e:?}"))?;
    let a = mapping(0x1000, 100)?;
    let b = mapping(0x2000, 50)?;
    for invalid in [&[][..], &[a][..], &[a, a][..], &[b, a][..], &[a, b, b][..]] {
        assert_eq!(
            admission.mapped(invalid, ExtensionMode::InheritBank),
            Err(Error::MappingMismatch)
        );
    }
    let payload = admission
        .mapped(&[a, b], ExtensionMode::InheritBank)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        payload.buffer(Some(mapping(0x3000, 71)?)),
        Err(Error::MappingMismatch)
    );
    assert_eq!(
        payload.buffer(Some(mapping(0x3000, 73)?)),
        Err(Error::MappingMismatch)
    );
    Ok(())
}
