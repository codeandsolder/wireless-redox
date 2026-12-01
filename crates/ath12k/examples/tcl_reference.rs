// SPDX-License-Identifier: GPL-2.0-only
//! Replay pinned TCL, scatter/gather and TSO descriptor encoders.
use core::num::{NonZeroU16, NonZeroU32};
use std::io::{self, Write};
use wireless_ath12k::{
    cookie::Cookie,
    tcl::{
        self, Buffer, Checksums, Classification, Command, CommandBuffer, Encapsulation, Encryption,
        ExtensionMode, FlowOverride, Headers, Ip, Mapping, Search, TsoPlan,
    },
};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}
fn nz(value: u32) -> io::Result<NonZeroU16> {
    u16::try_from(value)
        .ok()
        .and_then(NonZeroU16::new)
        .ok_or_else(|| error(value))
}
fn mapping(address: u64, length: u32) -> io::Result<Mapping> {
    Mapping::new(
        address,
        NonZeroU32::new(length).ok_or_else(|| error(length))?,
    )
    .map_err(error)
}
fn buffer(address: u64, length: u32) -> io::Result<Buffer> {
    mapping(address, length)?
        .buffer(0, nz(length)?)
        .map_err(error)
}
fn commands(out: &mut impl Write) -> io::Result<()> {
    for index in 0..65536_u32 {
        let address = (u64::from(index & 255) << 32) | u64::from(index * 4096 + 128);
        let length = 72 + index % 2048;
        let offset = (index >> 1) & 511;
        let b = if index & 1 != 0 {
            CommandBuffer::Extension(buffer(address, length)?)
        } else {
            CommandBuffer::Direct {
                mapping: mapping(address, length + offset)?,
                packet_offset: u16::try_from(offset).map_err(error)?,
                data_length: nz(length)?,
            }
        };
        let mut checksums = Checksums::default();
        for (bit, flag) in [
            Checksums::IPV4,
            Checksums::UDP4,
            Checksums::UDP6,
            Checksums::TCP4,
            Checksums::TCP6,
        ]
        .into_iter()
        .enumerate()
        {
            if index & (1 << (bit + 3)) != 0 {
                checksums = checksums.union(flag);
            }
        }
        let command = Command {
            buffer: b,
            return_manager: (index & 15) as u8,
            bank: ((index >> 2) & 63) as u8,
            metadata: u16::try_from(index).map_err(error)?,
            checksums,
            to_firmware: index & (1 << 8) != 0,
            classification: Classification {
                tid: ((index >> 3) & 15) as u8,
                overwrite_tid: true,
                flow: Some(FlowOverride {
                    pair: ((index >> 4) & 3) as u8,
                    udp: index & (1 << 6) != 0,
                }),
                pmac: ((index >> 5) & 3) as u8,
                color: ((index >> 7) & 3) as u8,
                vdev: ((index >> 8) & 255) as u8,
            },
            search: Search {
                index,
                hash: ((index >> 5) & 15) as u8,
                override_lookup: index & 2 != 0,
            },
        };
        out.write_all(
            &command
                .encode(Cookie::from_raw((index * 17) & 0x000f_ffff).map_err(error)?)
                .map_err(error)?,
        )?;
    }
    Ok(())
}
fn extensions(out: &mut impl Write) -> io::Result<()> {
    let encapsulations = [
        Encapsulation::Raw,
        Encapsulation::NativeWifi,
        Encapsulation::Ethernet,
        Encapsulation::Ieee8023,
    ];
    let encryptions = [
        Encryption::Wep40,
        Encryption::Wep104,
        Encryption::TkipNoMic,
        Encryption::Wep128,
        Encryption::TkipMic,
        Encryption::Wapi,
        Encryption::Ccmp128,
        Encryption::Open,
        Encryption::Ccmp256,
        Encryption::Gcmp128,
        Encryption::Gcmp256,
        Encryption::WapiGcmSm4,
    ];
    for index in 0..8192_u32 {
        let mut buffers = Vec::new();
        for part in 0..=index % 6 {
            buffers.push(buffer(
                (u64::from((index + part) & 255) << 32) | u64::from(index * 4096 + part * 256),
                1 + (index + part) % 65535,
            )?);
        }
        let mode = if index & 1 != 0 {
            ExtensionMode::Override {
                encapsulation: encapsulations[((index >> 1) & 3) as usize],
                encryption: encryptions[((index >> 3) % 12) as usize],
            }
        } else {
            ExtensionMode::InheritBank
        };
        out.write_all(&tcl::extension(&buffers, mode).map_err(error)?)?;
    }
    Ok(())
}
fn tso(out: &mut impl Write) -> io::Result<()> {
    for index in 0..8192_u16 {
        let v6 = index & 1 != 0;
        let network = 14 + 4 * ((index >> 3) & 3);
        let transport = network + if v6 { 40 } else { 20 + 4 * ((index >> 5) & 3) };
        let end = transport + 20 + 4 * ((index >> 7) & 3);
        let mss = 64 + index % 1400;
        let headers = Headers {
            network,
            transport,
            end,
            sequence: u32::MAX - u32::from(index),
            tcp_flags: index & 511,
            accecn: index & 4 != 0,
            ip: if v6 {
                Ip::V6
            } else {
                Ip::V4 {
                    identification: u16::MAX - index,
                    fixed_id: index & 2 != 0,
                }
            },
        };
        let mappings = [mapping(0x20_0000, u32::from(end) + 3 * u32::from(mss) - 1)?];
        let header = buffer(0x10_0000 + u64::from((8 - end % 8) % 8), u32::from(end))?;
        let plan =
            TsoPlan::new(&mappings, headers, header, nz(u32::from(mss))?, nz(3)?).map_err(error)?;
        for segment in plan.segments() {
            out.write_all(&segment.map_err(error)?.descriptor)?;
        }
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    commands(&mut out)?;
    extensions(&mut out)?;
    tso(&mut out)?;
    out.flush()
}
