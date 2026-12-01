// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32};
use std::fmt::Debug;
use wireless_ath12k::{
    cookie::Cookie,
    srng::{self, Geometry, RemoteIo, Source, SourceIo},
    tcl::{
        self, Buffer, Checksums, Classification, Command, CommandBuffer, Encapsulation, Encryption,
        ExtensionMode, FlowOverride, Headers, Ip, Mapping, Search, TsoPlan,
    },
};

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
fn nz(value: u16) -> Result<NonZeroU16, String> {
    NonZeroU16::new(value).ok_or_else(|| "zero length".to_owned())
}
fn mapping(address: u64, length: u32) -> Result<Mapping, String> {
    check(Mapping::new(
        address,
        NonZeroU32::new(length).ok_or_else(|| "zero length".to_owned())?,
    ))
}
fn buffer(address: u64, length: u16) -> Result<Buffer, String> {
    check(mapping(address, u32::from(length))?.buffer(0, nz(length)?))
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
const fn base_command(buffer: CommandBuffer) -> Command {
    Command {
        buffer,
        return_manager: 13,
        bank: 42,
        metadata: 0x7abc,
        checksums: Checksums::ALL,
        to_firmware: true,
        classification: Classification {
            tid: 9,
            overwrite_tid: true,
            flow: Some(FlowOverride { pair: 3, udp: true }),
            pmac: 2,
            color: 3,
            vdev: 0xab,
        },
        search: Search {
            index: 0x12345,
            hash: 0xd,
            override_lookup: true,
        },
    }
}

#[test]
fn command_fields_and_full_mapping_bounds() -> Result<(), String> {
    let direct = CommandBuffer::Direct {
        mapping: mapping(0xab_1234_5678, 1510)?,
        packet_offset: 10,
        data_length: nz(1500)?,
    };
    let command = base_command(direct);
    let cookie = check(Cookie::from_raw(0xabcde))?;
    assert_eq!(
        words(&check(command.encode(cookie))?),
        [
            0x1234_5678,
            0xabcd_edab,
            42 << 2,
            0x7abc_0000,
            0x05dc | (0x3f << 16) | (10 << 23),
            0xab00_1d9f,
            0x01d1_2345,
            0,
        ]
    );
    let mut invalid = command;
    invalid.bank = 64;
    assert_eq!(invalid.encode(cookie), Err(tcl::Error::InvalidField));
    invalid = command;
    invalid.buffer = CommandBuffer::Direct {
        mapping: mapping(0x1000, 1500)?,
        packet_offset: 1,
        data_length: nz(1500)?,
    };
    assert_eq!(invalid.encode(cookie), Err(tcl::Error::BufferLength));
    invalid.buffer = CommandBuffer::Extension(buffer(0x1000, 71)?);
    assert_eq!(invalid.encode(cookie), Err(tcl::Error::BufferLength));
    let extended = base_command(CommandBuffer::Extension(buffer(0x1000, 88)?));
    let encoded = words(&check(extended.encode(cookie))?);
    assert_eq!(encoded[2], (42 << 2) | 2);
    assert_eq!(encoded[4] & 0xffff, 88);
    assert!(mapping((1 << 40) - 1, 1).is_ok());
    assert!(mapping((1 << 40) - 1, 2).is_err());
    assert!(mapping(1 << 40, 1).is_err());
    Ok(())
}

#[test]
fn six_buffer_extension_and_override() -> Result<(), String> {
    let buffers = [
        buffer(0x12_3456_7800, 1536)?,
        buffer(0x13_0000_0000, 7)?,
        buffer(0x14_0000_0000, 8)?,
        buffer(0x15_0000_0000, 9)?,
        buffer(0x16_0000_0000, 10)?,
        buffer(0x17_0000_0000, 11)?,
    ];
    let encoded = words(&check(tcl::extension(
        &buffers,
        ExtensionMode::InheritBank,
    ))?);
    assert_eq!(&encoded[..6], &[0; 6]);
    assert_eq!(
        &encoded[6..],
        &[
            0x3456_7800,
            0x0600_0012,
            0,
            0x0007_0013,
            0,
            0x0008_0014,
            0,
            0x0009_0015,
            0,
            0x000a_0016,
            0,
            0x000b_0017
        ]
    );
    let overridden = words(&check(tcl::extension(
        &buffers[..1],
        ExtensionMode::Override {
            encapsulation: Encapsulation::NativeWifi,
            encryption: Encryption::Ccmp128,
        },
    ))?);
    assert_eq!(overridden[7], encoded[7] | (1 << 8) | (1 << 9) | (6 << 11));
    assert_eq!(&overridden[8..], &[0; 10]);
    assert_eq!(
        tcl::extension(&[], ExtensionMode::InheritBank),
        Err(tcl::Error::TooManyBuffers)
    );
    assert_eq!(
        tcl::extension(&[buffers[0]; 7], ExtensionMode::InheritBank),
        Err(tcl::Error::TooManyBuffers)
    );
    Ok(())
}

const fn headers(ip: Ip) -> Headers {
    let transport = match ip {
        Ip::V4 { .. } => 34,
        Ip::V6 => 54,
    };
    Headers {
        network: 14,
        transport,
        end: transport + 20,
        sequence: u32::MAX - 99,
        tcp_flags: 0x1ff,
        accecn: false,
        ip,
    }
}

#[test]
fn tso_scatter_slices_and_sequence_flags_id_wrap() -> Result<(), String> {
    let header = headers(Ip::V4 {
        identification: 65535,
        fixed_id: false,
    });
    // 54-byte header followed by 100 payload bytes in head, then 350 and 100.
    let mappings = [
        mapping(0x1000, 154)?,
        mapping(0x2000, 350)?,
        mapping(0x3000, 100)?,
    ];
    let header_dma = buffer(0x4002, 54)?;
    let plan = check(TsoPlan::new(
        &mappings,
        header,
        header_dma,
        nz(200)?,
        nz(3)?,
    ))?;
    let segments = check(plan.segments().collect::<Result<Vec<_>, _>>())?;
    assert_eq!(
        segments
            .iter()
            .map(|segment| segment.payload_length)
            .collect::<Vec<_>>(),
        [200, 200, 150]
    );
    for (index, segment) in segments.iter().enumerate() {
        let wire = words(&segment.descriptor);
        let flags = (wire[0] >> 7) & 0x1ff;
        let expected = match index {
            0 => 0x1f6,
            1 => 0x176,
            _ => 0x17f,
        };
        assert_eq!(flags, expected);
        assert_eq!(wire[1] >> 16, 40 + u32::from(segment.payload_length));
        assert_eq!(
            wire[2],
            header.sequence.wrapping_add(segment.payload_offset)
        );
        assert_eq!(wire[3], [65535, 0, 1][index]);
        assert_eq!(&wire[6..8], &[0x4002, 54 << 16]);
    }
    assert_eq!(
        &words(&segments[0].descriptor)[8..12],
        &[0x1036, 100 << 16, 0x2000, 100 << 16]
    );
    assert_eq!(
        &words(&segments[1].descriptor)[8..12],
        &[0x2064, 200 << 16, 0, 0]
    );
    assert_eq!(
        &words(&segments[2].descriptor)[8..12],
        &[0x212c, 50 << 16, 0x3000, 100 << 16]
    );
    Ok(())
}

#[test]
fn tso_ipv6_accecn_and_complete_preflight() -> Result<(), String> {
    let mut header = headers(Ip::V6);
    header.accecn = true;
    let mappings = [mapping(0x1000, 474)?];
    let aligned = buffer(0x2006, 74)?;
    let plan = check(TsoPlan::new(&mappings, header, aligned, nz(200)?, nz(2)?))?;
    let segments = check(plan.segments().collect::<Result<Vec<_>, _>>())?;
    let last = words(&segments[1].descriptor);
    assert_eq!((last[0] >> 7) & 0x1ff, 0x1ff);
    assert_eq!(last[1] >> 16, 220);
    assert_eq!(last[3], 0);
    assert!(matches!(
        TsoPlan::new(&mappings, header, aligned, nz(200)?, nz(3)?),
        Err(tcl::Error::InvalidSegmentCount)
    ));
    assert!(matches!(
        TsoPlan::new(&mappings, header, buffer(0x2000, 74)?, nz(200)?, nz(2)?),
        Err(tcl::Error::InvalidHeader)
    ));
    let too_many = [
        mapping(0x1000, 75)?,
        mapping(0x2000, 1)?,
        mapping(0x3000, 1)?,
        mapping(0x4000, 1)?,
        mapping(0x5000, 1)?,
        mapping(0x6000, 1)?,
    ];
    assert!(matches!(
        TsoPlan::new(&too_many, header, aligned, nz(6)?, nz(1)?),
        Err(tcl::Error::TooManyBuffers)
    ));
    Ok(())
}

#[derive(Debug, Default)]
struct Ring {
    entries: [u32; 8],
    published: u32,
}
impl RemoteIo for Ring {
    fn read_remote(&mut self) -> u32 {
        0
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Ring {
    fn publish_head(&mut self, offset_words: u32) {
        self.published = offset_words;
    }
}

#[test]
fn staging_batch_failure_does_not_expose_partial_tcp_aggregate() -> Result<(), String> {
    let mut ring = Source::new(check(Geometry::new(8, 32))?, Ring::default());
    assert!(check(ring.stage::<srng::Error>(|backend, slot| {
        backend.entries[slot.index() as usize] = 77;
        Ok(())
    }))?);
    let failed = ring.stage_batch(4, |backend, slot, index| {
        if index == 2 {
            return Err(tcl::Error::TooManyBuffers);
        }
        backend.entries[slot.index() as usize] = index;
        Ok(())
    });
    assert_eq!(failed, Err(tcl::Error::TooManyBuffers));
    assert_eq!(ring.staged(), 1);
    assert_eq!(ring.free(), 6);
    assert!(!check(ring.stage_batch::<tcl::Error>(7, |_, _, _| Err(
        tcl::Error::InvalidField
    )))?);
    assert!(check(ring.stage_batch::<tcl::Error>(
        4,
        |backend, slot, index| {
            backend.entries[slot.index() as usize] = index + 1;
            Ok(())
        }
    ))?);
    assert_eq!(ring.publish(), 5);
    assert_eq!(ring.staged(), 0);
    Ok(())
}
