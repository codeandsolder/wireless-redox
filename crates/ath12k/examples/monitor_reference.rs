// SPDX-License-Identifier: GPL-2.0-only
//! Compare monitor wire fields against original C HAL definitions.

use std::io::{self, Write};
use wireless_ath12k::{
    monitor::{self, Completion, End},
    monitor_status::{BUFFER_ADDRESS, Fragment, PPDU_END},
    rx_wire::Window,
};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

fn sources(out: &mut impl Write) -> io::Result<()> {
    for n in 0..4096_u32 {
        let address = 0x12_3456_0000 + u64::from(n) * 0x800;
        let id = (n * 97) & 0x3_ffff;
        for byte in monitor::source(Window::new(address).map_err(error)?, id).map_err(error)? {
            write!(out, "{byte:02x}")?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn destinations(out: &mut impl Write) -> io::Result<()> {
    for n in 0..65_536_u32 {
        let info =
            (n & 0x7ff) | (((n >> 11) & 0xf) << 16) | ((n & 0xff) << 20) | (((n >> 8) & 0xf) << 28);
        let mut bytes = [0; monitor::BYTES];
        bytes[..4].copy_from_slice(&((n * 97) | 0xfffc_0000).to_le_bytes());
        bytes[8..12].copy_from_slice(&(n * 257).to_le_bytes());
        bytes[12..].copy_from_slice(&info.to_le_bytes());
        match monitor::destination(bytes).map_err(error)? {
            Completion::Empty => writeln!(out, "empty")?,
            Completion::Buffer(record) => {
                let reason = match record.end {
                    End::Full => 0,
                    End::Flush => 1,
                    End::Ppdu => 2,
                    End::Truncated => 3,
                };
                writeln!(
                    out,
                    "{} {} {} {} {} {} {}",
                    record.id,
                    record.ppdu,
                    record.bytes,
                    reason,
                    u8::from(record.initiator),
                    record.ring,
                    record.loops,
                )?;
            }
        }
    }
    Ok(())
}

fn status(out: &mut impl Write) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(4104);
    for tag in 0..512_u16 {
        for n in 0..64_u16 {
            let length = if tag == BUFFER_ADDRESS {
                16
            } else {
                (tag * 13 + n * 31) & 0xfff
            };
            let header = (u64::from(tag) << 1)
                | (u64::from(length) << 10)
                | (u64::from(n) << 26)
                | 0x9876_5432_0000_0000;
            bytes.clear();
            bytes.extend(header.to_le_bytes());
            if tag == BUFFER_ADDRESS {
                bytes.extend((0x1234_5678_fffc_0000_u64 | (u64::from(n) * 97)).to_le_bytes());
                bytes.extend((n * 31).to_le_bytes());
            }
            let physical = if tag == PPDU_END {
                4
            } else {
                usize::from(length)
            };
            bytes.resize((8 + physical).next_multiple_of(8), 0);
            let record = Fragment::parse(&bytes)
                .map_err(error)?
                .iter()
                .next()
                .ok_or_else(|| error("missing record"))?;
            writeln!(
                out,
                "{} {} {} {}",
                record.tag,
                record.declared,
                record.user,
                record.value.len()
            )?;
            if let Some(address) = record.packet().map_err(error)? {
                writeln!(
                    out,
                    "{} {} {} {}",
                    address.cookie(),
                    address.id(),
                    address.dma_length(),
                    address.extent()
                )?;
            }
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    sources(&mut out)?;
    destinations(&mut out)?;
    status(&mut out)?;
    out.flush()
}
