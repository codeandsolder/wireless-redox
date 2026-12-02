// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32};
use std::fmt::Debug;
use wireless_ath12k::{
    tcl::{self, Buffer, Ip, Mapping},
    tso_admission::{Admission, Error, Limits, Metadata, Mode, PartialChecksum, Shape},
};

fn check<T, E: Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
fn nz(value: u16) -> Result<NonZeroU16, String> {
    NonZeroU16::new(value).ok_or_else(|| "zero".to_owned())
}
fn map(address: u64, length: u32) -> Result<Mapping, String> {
    check(Mapping::new(
        address,
        NonZeroU32::new(length).ok_or_else(|| "zero".to_owned())?,
    ))
}
fn header_map(length: u16) -> Result<Buffer, String> {
    let address = 0x10000 + u64::from((8 - length % 8) % 8);
    check(map(address, u32::from(length))?.buffer(0, nz(length)?))
}
const LIMITS: Limits = Limits {
    ring_entries: 256,
    header_capacity: 256,
};

fn ipv4(
    vlans: usize,
    ip_words: u8,
    tcp_words: u8,
    payload: usize,
) -> Result<(Vec<u8>, Metadata), String> {
    let network = 14 + 4 * vlans;
    let transport = network + usize::from(ip_words) * 4;
    let end = transport + usize::from(tcp_words) * 4;
    let mut head = vec![0; end + payload];
    head[0] = 2;
    let mut protocol_offset = 12;
    for index in 0..vlans {
        let proto = if index == 0 { 0x88a8u16 } else { 0x8100 };
        head[protocol_offset..protocol_offset + 2].copy_from_slice(&proto.to_be_bytes());
        protocol_offset += 4;
    }
    head[protocol_offset..protocol_offset + 2].copy_from_slice(&0x0800u16.to_be_bytes());
    head[network] = 0x40 | ip_words;
    head[network + 4..network + 6].copy_from_slice(&0xffffu16.to_be_bytes());
    head[network + 6..network + 8].copy_from_slice(&0x4000u16.to_be_bytes());
    head[network + 9] = 6;
    head[transport + 4..transport + 8].copy_from_slice(&(u32::MAX - 10).to_be_bytes());
    head[transport + 12] = (tcp_words << 4) | 1;
    head[transport + 13] = 0xff;
    let network = u16::try_from(network).map_err(|error| format!("{error:?}"))?;
    let transport = u16::try_from(transport).map_err(|error| format!("{error:?}"))?;
    Ok((
        head,
        Metadata {
            mode: Mode::Tcp4 {
                fixed_id: false,
                accecn: false,
            },
            shape: Shape::Ethernet,
            checksum: Some(PartialChecksum {
                start: transport,
                offset: 16,
            }),
            network,
            transport,
            mss: nz(100)?,
            segments: nz(3)?,
        },
    ))
}
fn ipv6() -> Result<(Vec<u8>, Metadata), String> {
    let mut head = vec![0; 74];
    head[0] = 2;
    head[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    head[14] = 0x60;
    head[20] = 6;
    head[58..62].copy_from_slice(&1234u32.to_be_bytes());
    head[66] = 0x51;
    head[67] = 0x18;
    Ok((
        head,
        Metadata {
            mode: Mode::Tcp6 { accecn: true },
            shape: Shape::Ethernet,
            checksum: Some(PartialChecksum {
                start: 54,
                offset: 16,
            }),
            network: 14,
            transport: 54,
            mss: nz(100)?,
            segments: nz(2)?,
        },
    ))
}
fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect()
}

#[test]
fn actual_ethernet_vlan_ip_and_tcp_headers_bind_exact_dma_lengths() -> Result<(), String> {
    for vlans in 0..=4 {
        for ip_words in 5..=15 {
            for tcp_words in 5..=15 {
                let (head, metadata) = ipv4(vlans, ip_words, tcp_words, 25)?;
                let fragments = [60, 75, 90];
                let admission = check(Admission::new(&head, &fragments, metadata, LIMITS))?;
                let headers = admission.headers();
                assert_eq!(headers.network, metadata.network);
                assert_eq!(headers.transport, metadata.transport);
                assert_eq!(headers.end, metadata.transport + u16::from(tcp_words) * 4);
                assert_eq!(headers.sequence, u32::MAX - 10);
                assert_eq!(headers.tcp_flags, 0x1ff);
                assert_eq!(
                    headers.ip,
                    Ip::V4 {
                        identification: u16::MAX,
                        fixed_id: false
                    }
                );
                let head_length =
                    u32::try_from(head.len()).map_err(|error| format!("{error:?}"))?;
                let mappings = [
                    map(0x20000, head_length)?,
                    map(0x30000, 60)?,
                    map(0x40000, 75)?,
                    map(0x50000, 90)?,
                ];
                let plan = check(admission.mapped_plan(&mappings, header_map(headers.end)?))?;
                let segments = check(plan.segments().collect::<Result<Vec<_>, _>>())?;
                assert_eq!(
                    segments
                        .iter()
                        .map(|segment| segment.payload_length)
                        .collect::<Vec<_>>(),
                    [100, 100, 50]
                );
                let first = words(&segments[0].descriptor);
                let last = words(&segments[2].descriptor);
                assert_eq!(first[1] & 0xffff, u32::from(metadata.network));
                assert_eq!(first[3], 65535);
                assert_eq!(last[3], 1);
                assert_eq!(last[2], 189);
                assert_eq!(last[0] >> 7 & 0x1ff, 0x17f);
                let wrong = [
                    mappings[0],
                    map(0x30000, 61)?,
                    map(0x40000, 74)?,
                    mappings[3],
                ];
                assert!(matches!(
                    admission.mapped_plan(&wrong, header_map(headers.end)?),
                    Err(Error::MappingMismatch)
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn ipv6_no_extension_and_pre_mapping_scatter_limits() -> Result<(), String> {
    let (head, metadata) = ipv6()?;
    let fragments = [20, 20, 20, 20, 20, 100];
    let admission = check(Admission::new(&head, &fragments, metadata, LIMITS))?;
    assert_eq!(admission.headers().ip, Ip::V6);
    assert_eq!(admission.headers().sequence, 1234);
    assert_eq!(admission.headers().tcp_flags, 0x118);
    assert_eq!(admission.segments(), 2);
    let six = [10, 10, 10, 10, 10, 50, 100];
    assert!(matches!(
        Admission::new(&head, &six, metadata, LIMITS),
        Err(Error::Geometry(tcl::Error::TooManyBuffers))
    ));
    let zero = [100, 0, 100];
    assert!(matches!(
        Admission::new(&head, &zero, metadata, LIMITS),
        Err(Error::Geometry(tcl::Error::InvalidScatterGeometry))
    ));
    let mut invalid = head.clone();
    invalid[20] = 0; // IPv6 hop-by-hop extension is not eligible.
    assert!(matches!(
        Admission::new(&invalid, &fragments, metadata, LIMITS),
        Err(Error::InvalidNetwork)
    ));
    assert!(matches!(
        Admission::new(
            &head,
            &fragments,
            metadata,
            Limits {
                ring_entries: 2,
                ..LIMITS
            }
        ),
        Err(Error::RingCapacity)
    ));
    assert!(matches!(
        Admission::new(
            &head,
            &fragments,
            metadata,
            Limits {
                header_capacity: 79,
                ..LIMITS
            }
        ),
        Err(Error::HeaderCapacity)
    ));
    Ok(())
}

#[test]
fn unsupported_shapes_offsets_checksums_and_malformed_headers() -> Result<(), String> {
    let (head, metadata) = ipv4(2, 5, 5, 25)?;
    let fragments = [225];
    for shape in [
        Shape::Encapsulated,
        Shape::FragmentList,
        Shape::AcceleratedVlan,
    ] {
        assert!(matches!(
            Admission::new(&head, &fragments, Metadata { shape, ..metadata }, LIMITS),
            Err(Error::UnsupportedShape)
        ));
    }
    for checksum in [
        None,
        Some(PartialChecksum {
            start: metadata.transport - 1,
            offset: 16,
        }),
        Some(PartialChecksum {
            start: metadata.transport,
            offset: 15,
        }),
    ] {
        assert!(matches!(
            Admission::new(
                &head,
                &fragments,
                Metadata {
                    checksum,
                    ..metadata
                },
                LIMITS
            ),
            Err(Error::InvalidChecksum)
        ));
    }
    let network = usize::from(metadata.network);
    let transport = usize::from(metadata.transport);
    for (offset, value, expected) in [
        (0, 3, Error::InvalidEthernet),
        (16, 0, Error::InvalidEthernet),
        (network, 0x44, Error::InvalidNetwork),
        (network + 6, 0x20, Error::InvalidNetwork),
        (network + 7, 1, Error::InvalidNetwork),
        (network + 9, 17, Error::InvalidNetwork),
        (transport + 12, 0x41, Error::InvalidTcp),
        (transport + 12, 0xf1, Error::InvalidTcp),
    ] {
        let mut malformed = head.clone();
        malformed[offset] = value;
        assert!(
            matches!(Admission::new(&malformed,&fragments,metadata,LIMITS),Err(error) if error==expected)
        );
    }
    for length in 0..transport + 20 {
        assert!(Admission::new(&head[..length], &fragments, metadata, LIMITS).is_err());
    }
    assert!(matches!(
        Admission::new(
            &head,
            &fragments,
            Metadata {
                segments: nz(2)?,
                ..metadata
            },
            LIMITS
        ),
        Err(Error::Geometry(tcl::Error::InvalidSegmentCount))
    ));
    Ok(())
}

#[test]
fn linux_gso_flags_and_signed_offsets_are_checked() -> Result<(), String> {
    use wireless_ath12k::tso_admission::{LinuxGso, Metadata, Mode, Shape};
    let base = LinuxGso {
        flags: 1,
        shape: Shape::Ethernet,
        partial: true,
        network: 14,
        transport: 34,
        checksum_start: 34,
        checksum_offset: 16,
        mss: 1460,
        segments: 3,
    };
    for tcp in [1, 16] {
        for options in 0u32..16 {
            let flags = tcp
                | ((options & 1) << 2)
                | ((options & 2) << 2)
                | ((options & 4) << 17)
                | ((options & 8) << 27);
            let meta = Metadata::try_from(LinuxGso { flags, ..base })
                .map_err(|error| format!("{error:?}"))?;
            let accecn = options & 4 != 0;
            assert_eq!(
                meta.mode,
                if tcp == 1 {
                    Mode::Tcp4 {
                        fixed_id: options & 0b1010 != 0,
                        accecn,
                    }
                } else {
                    Mode::Tcp6 { accecn }
                }
            );
            for bit in 0..32 {
                if (1u32 << bit) & (1 | 4 | 8 | 16 | (1 << 19) | (1 << 30)) == 0 {
                    assert!(
                        Metadata::try_from(LinuxGso {
                            flags: flags | (1 << bit),
                            ..base
                        })
                        .is_err()
                    );
                }
            }
        }
    }
    for bad in [
        LinuxGso { flags: 0, ..base },
        LinuxGso { flags: 17, ..base },
        LinuxGso {
            network: -1,
            ..base
        },
        LinuxGso {
            transport: 65536,
            ..base
        },
        LinuxGso {
            checksum_start: -1,
            ..base
        },
        LinuxGso {
            partial: false,
            ..base
        },
        LinuxGso { mss: 0, ..base },
        LinuxGso {
            segments: 0,
            ..base
        },
        LinuxGso {
            shape: Shape::AcceleratedVlan,
            ..base
        },
    ] {
        assert!(Metadata::try_from(bad).is_err());
    }
    Ok(())
}
