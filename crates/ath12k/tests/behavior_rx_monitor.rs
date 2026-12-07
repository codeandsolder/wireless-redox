// SPDX-License-Identifier: GPL-2.0-only
//! Independent, documented firmware-wire and DMA ownership contracts.

use core::fmt::Debug;
use wireless_ath12k::{
    htt::{CompactMasks, Role, Route, RxFilter, RxOffsets, Swaps},
    monitor_status::{Error as StatusError, Fragment},
    rx_compact::{self, Error, Metadata},
    rx_msdu::End,
    rx_wire::{LinkMetadata, MetadataVersion, PeerMetadata},
};

type Test<T = ()> = Result<T, String>;

fn checked<T, E: Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

// QCN9274 compact wire fields: backports 7.2 wifi7/hal_rx_desc.h,
// packed MSDU-end (48 bytes) followed by MPDU-start (80 bytes).
// Keep opposite descriptor halves deliberately poisoned: intermediate DMA
// buffers do not carry authoritative completion or original header evidence.
fn first_prefix() -> [u8; 128] {
    let mut bytes = [0xff; 128];
    bytes[48..].fill(0);
    bytes[52..68].copy_from_slice(&[
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ]);
    bytes[68..72].copy_from_slice(&[0x24, 0, 0, 0]); // GCMP-128
    bytes[72..76].copy_from_slice(&[0x21, 0x43, 0x65, 0x87]);
    bytes[78..84].copy_from_slice(&[0xef, 0xcd, 0x57, 0x13, 0x68, 0x24]);
    bytes[84..88].copy_from_slice(&[0xcd, 0x02, 0xc0, 0xab]);
    bytes[88..92].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    bytes[96..128].copy_from_slice(&[
        0x88, 0x43, 0x34, 0x12, // frame control, duration
        0x02, 0x11, 0x12, 0x13, 0x14, 0x15, // receiver
        0x02, 0x21, 0x22, 0x23, 0x24, 0x25, // transmitter
        0x02, 0x31, 0x32, 0x33, 0x34, 0x35, // address 3
        0xc3, 0xab, // sequence control
        0x02, 0x41, 0x42, 0x43, 0x44, 0x45, // address 4
        0x07, 0x80, // QoS control
    ]);
    bytes
}

fn final_prefix() -> [u8; 128] {
    let mut bytes = [0xee; 128];
    bytes[..48].fill(0);
    bytes[0..4].copy_from_slice(&[0, 0, 0x40, 0x01]); // source link 5
    bytes[8..16].copy_from_slice(&[0x34, 0x12, 0x3c, 0x6a, 0x78, 0x56, 0xbc, 0x9a]);
    bytes[16..20].copy_from_slice(&[0x34, 0x52, 0x15, 0x2a]); // length 0x1234, offsets, STBC
    bytes[20..24].copy_from_slice(&[0x23, 0x03, 0x40, 0x11]); // Ethernet decap and mesh
    bytes[24..28].copy_from_slice(&[0xa6, 0xe9, 0x16, 0x49]); // PHY selectors, streams 0/3/6
    bytes[28..32].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    bytes[32..36].copy_from_slice(&[0x89, 0xab, 0xcd, 0xef]);
    bytes[36..40].copy_from_slice(&[0x13, 0x57, 0x9b, 0xdf]);
    bytes[40..44].copy_from_slice(&[0, 0x10, 0x08, 0x90]); // IP checksum, aggregate, MIC, FCS
    bytes[44..48].copy_from_slice(&[0, 0x14, 0, 0x80]); // decrypt status 5, done
    bytes
}

#[test]
fn compact_rx_uses_original_header_and_only_terminal_completion() -> Test {
    let first = first_prefix();
    let last = final_prefix();
    let metadata = checked(Metadata::decode(&first, &last))?;
    let header = metadata.mpdu;
    assert_eq!(
        header.packet_number,
        [
            0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ]
    );
    assert_eq!(header.peer_metadata, 0x8765_4321);
    assert_eq!(
        (header.ppdu_id, header.ast_index, header.peer_id),
        (0xcdef, 0x1357, 0x2468)
    );
    assert_eq!(
        (
            header.frame_control,
            header.duration,
            header.sequence_control,
            header.qos_control
        ),
        (0x4388, 0x1234, 0xabc3, 0x8007)
    );
    assert_eq!(
        header.addresses,
        [
            [2, 0x11, 0x12, 0x13, 0x14, 0x15],
            [2, 0x21, 0x22, 0x23, 0x24, 0x25],
            [2, 0x31, 0x32, 0x33, 0x34, 0x35],
            [2, 0x41, 0x42, 0x43, 0x44, 0x45],
        ]
    );
    assert!(header.sequence_valid() && header.address2_valid() && header.frame_control_valid());
    assert_eq!((header.sequence(), header.encryption()), (0xabc, 9));
    assert_eq!(header.info5(), 0x4433_2211);
    let msdu = metadata.msdu;
    assert_eq!(
        msdu.end(true),
        End {
            length: 0x1234,
            l3_padding: 2,
            done: true,
            hardware_link: Some(5)
        }
    );
    assert_eq!(msdu.end(false).hardware_link, None);
    assert_eq!(
        (
            msdu.source_peer,
            msdu.source_index,
            msdu.destination_index_or_peer
        ),
        (0x1234, 0x5678, 0x9abc)
    );
    assert_eq!(
        (msdu.flow_hash, msdu.timestamp_high, msdu.phy_metadata),
        (0x7856_3412, 0xefcd_ab89, 0xdf9b_5713)
    );
    assert_eq!(msdu.length_offsets(), 0x2a15_5234);
    assert!(
        msdu.last() && !msdu.first() && msdu.is_from_ds() && msdu.is_to_ds() && msdu.multicast()
    );
    assert_eq!((msdu.tid(), msdu.decap(), msdu.mesh()), (7, 3, true));
    assert_eq!(
        (
            msdu.packet_type(),
            msdu.guard_interval(),
            msdu.mcs(),
            msdu.bandwidth(),
            msdu.spatial_streams()
        ),
        (9, 2, 11, 5, 3)
    );
    assert!(msdu.ip_checksum_failed() && !msdu.l4_checksum_failed());
    assert_eq!(msdu.error_bitmap(), 0b1101);
    assert_eq!(msdu.decrypt_status(), 5);
    assert!(!msdu.decrypted());

    // Terminal header bytes and first-buffer end metadata must have no
    // influence, even if they contain plausible complete stale data.
    let mut other_first = first;
    let mut other_last = last;
    other_first[..48].fill(0);
    other_last[48..].fill(0);
    assert_eq!(Metadata::decode(&other_first, &other_last), Ok(metadata));
    other_last[47] &= 0x7f;
    assert_eq!(
        Metadata::decode(&first, &other_last),
        Err(Error::Incomplete)
    );
    other_last[47] |= 0x80;
    other_first[85] &= !2;
    let invalid_crypto = checked(Metadata::decode(&other_first, &other_last))?;
    assert_eq!(invalid_crypto.mpdu.encryption(), 7);
    assert_eq!(invalid_crypto.msdu, metadata.msdu);
    Ok(())
}

#[test]
fn reassembly_length_publication_preserves_nonlength_metadata_and_rejects_bad_inputs_atomically()
-> Test {
    let mut original = final_prefix().to_vec();
    original.extend([0x55; 32]);
    for (length, expected) in [
        (1, [1, 0x40, 0x15, 0x2a]),
        (0x3fff, [0xff, 0x7f, 0x15, 0x2a]),
    ] {
        let mut bytes = original.clone();
        checked(rx_compact::set_reassembled_length(&mut bytes, length))?;
        let mut full_expected = original.clone();
        full_expected[16..20].copy_from_slice(&expected);
        assert_eq!(bytes, full_expected);
        assert_eq!(
            checked(Metadata::decode(&first_prefix(), &bytes))?
                .msdu
                .end(false)
                .length,
            length
        );
    }
    for (length, error) in [
        (0, Error::InvalidLength),
        (0x4000, Error::InvalidLength),
        (u16::MAX, Error::InvalidLength),
    ] {
        let mut bytes = original.clone();
        assert_eq!(
            rx_compact::set_reassembled_length(&mut bytes, length),
            Err(error)
        );
        assert_eq!(bytes, original);
    }
    for n in 0..128 {
        let mut truncated = original[..n].to_vec();
        assert_eq!(
            rx_compact::set_reassembled_length(&mut truncated, 1),
            Err(Error::Truncated)
        );
        assert_eq!(truncated, original[..n]);
    }
    original[47] = 0;
    let mut incomplete = original.clone();
    assert_eq!(
        rx_compact::set_reassembled_length(&mut incomplete, 1),
        Err(Error::Incomplete)
    );
    assert_eq!(incomplete, original);
    Ok(())
}

#[test]
fn htt_rx_command_has_independent_byte_lanes_and_clears_disabled_options() -> Test {
    // dp_htt.h: packed 17 words with independent option validity flags.
    let filter = RxFilter {
        route: checked(Route::lmac(Role::RxDestination, 2))?,
        swaps: Swaps {
            msi: true,
            tlv: false,
            host_firmware: true,
        },
        buffer_bytes: 2048,
        capture_lengths: [1, 2, 3],
        packet_flags: [0x0102_0304, 0x1122_3344, 0x5566_7788, 0x99aa_bbcc],
        tlvs: 0x0d,
        offsets: Some(RxOffsets {
            packet: 128,
            header: 0x1234,
            mpdu_end: 0x5678,
            mpdu_start: 48,
            msdu_end: 0x9abc,
            msdu_start: 0xdef0,
            attention: 0x1122,
        }),
        compact: Some(CompactMasks {
            mpdu_start: 0x0ffc,
            mpdu_end: 5,
            msdu_end: 0x0001_3441,
        }),
        drop_threshold: Some(0x155),
        logs: [true, false, true],
        packet_tlv_offset: Some(0x1234),
        monitor_enabled: true,
    };
    let expected = [
        0x0c, 3, 7, 0x1d, 0, 8, 0xd1, 0, // identity and capture extents
        4, 3, 2, 1, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0xcc, 0xbb, 0xaa, 0x99, 0x0d,
        0, 0, 0, 0x80, 0, 0x34, 0x12, 0x78, 0x56, 0x30, 0, 0xbc, 0x9a, 0xf0, 0xde, 0x22, 0x11, 0,
        0, 0x55, 1, 0x8a, 0, // threshold, management/data logs, compact-valid
        0, 0, 0, 0, 0, 0, 0, 0, 0xfc, 0x0f, 5, 0, 0x41, 0x34, 1, 0, 0x69, 0x24, 0, 0,
    ];
    assert_eq!(checked(filter.encode())?, expected);
    let disabled = RxFilter {
        offsets: None,
        compact: None,
        drop_threshold: None,
        packet_tlv_offset: None,
        logs: [false; 3],
        monitor_enabled: false,
        ..filter
    };
    let mut expected = expected;
    expected[3] = 1;
    expected[28..].fill(0);
    assert_eq!(checked(disabled.encode())?, expected);
    Ok(())
}

#[test]
fn peer_metadata_requires_the_negotiated_layout_not_a_guessed_link() {
    // Same physical word, incompatible semantic versions. Device bits 26-28
    // are 5, high nibble reserved; V0 does not report any link/device.
    let raw = 0xf6d9_a123;
    for (version, expected) in [
        (
            MetadataVersion::V0,
            PeerMetadata {
                peer: 0xa123,
                vdev: 0xd9,
                link: None,
                lmac: None,
                device: None,
            },
        ),
        (
            MetadataVersion::V1,
            PeerMetadata {
                peer: 0x2123,
                vdev: 0xd9,
                link: Some(LinkMetadata::Logical(2)),
                lmac: Some(2),
                device: Some(5),
            },
        ),
        (
            MetadataVersion::V1A,
            PeerMetadata {
                peer: 0x2123,
                vdev: 0x66,
                link: Some(LinkMetadata::Logical(11)),
                lmac: None,
                device: Some(5),
            },
        ),
        (
            MetadataVersion::V1B,
            PeerMetadata {
                peer: 0x2123,
                vdev: 0x66,
                link: Some(LinkMetadata::Hardware(11)),
                lmac: None,
                device: Some(5),
            },
        ),
    ] {
        assert_eq!(version.decode(raw), expected);
    }
}

#[test]
fn monitor_capture_exposes_only_qualified_dma_extent_and_preserves_flags() -> Test {
    // HAL_MON_BUF_ADDR 442, length 16, user 17. Cookie low 18 bits
    // are the pool ID, not a physical address or a normal REO cookie.
    let wire = [
        0x74, 0x43, 0, 0x44, 0x55, 0x66, 0x77, 0x88, 0x34, 0x12, 0xfd, 0xab, 0x78, 0x56, 0x34,
        0x12, 0xfb, 7, 1, 1, 0, 0, 0, 0,
    ];
    let fragment = checked(Fragment::parse(&wire))?;
    let tlv = fragment.iter().next().ok_or("capture record")?;
    assert_eq!((tlv.tag, tlv.declared, tlv.user), (442, 16, 17));
    let address = checked(tlv.packet())?.ok_or("capture address")?;
    assert_eq!(
        (
            address.cookie(),
            address.id(),
            address.dma_length(),
            address.extent()
        ),
        (0x1234_5678_abfd_1234, 0x1_1234, 2043, 2048)
    );
    assert!(address.continuation() && address.truncated());
    let mut dma = [0x55; 2050];
    dma[..8].fill(0x11);
    dma[2048..].fill(0xff);
    let payload = address.payload(&dma).ok_or("payload")?;
    assert_eq!(payload, &[0x55; 2040]);
    assert_eq!(payload.as_ptr(), dma[8..].as_ptr());
    assert_eq!(address.payload(&dma[..2047]), None);
    let mut invalid = wire;
    invalid[16] = 0xfc;
    assert_eq!(
        Fragment::parse(&invalid),
        Err(StatusError::CaptureExtent(2044))
    );
    Ok(())
}
