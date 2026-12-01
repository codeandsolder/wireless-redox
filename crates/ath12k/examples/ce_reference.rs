// SPDX-License-Identifier: GPL-2.0-only
//! Replay the original Wi-Fi 7 copy-engine descriptor helpers.
use core::num::NonZeroU16;
use std::io::{self, Write};
use wireless_ath12k::ce_wire::{Status, Window};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for index in 0..131_072_u32 {
        let length = NonZeroU16::new(u16::try_from(1 + index % 65535).map_err(error)?)
            .ok_or_else(|| error(index))?;
        let address = if index & 256 != 0 {
            (1_u64 << 40) - u64::from(length.get()) - u64::from(index & 127)
        } else {
            (u64::from(index & 255) << 32) | u64::from(index.wrapping_mul(65521))
        };
        let window = Window::new(address, length).map_err(error)?;
        out.write_all(&window.source(
            u16::try_from(index & 65535).map_err(error)?,
            index >> 16 != 0,
        ))?;
        out.write_all(&[0xa5; 4])?;
        out.write_all(&window.destination())?;
        let mut bytes = [0; 16];
        bytes[..4].copy_from_slice(&index.wrapping_mul(0x9e37_79b9).to_le_bytes());
        bytes[4..8].copy_from_slice(&(index ^ 0x1234_5678).to_le_bytes());
        bytes[8..12].copy_from_slice(&(!index).to_le_bytes());
        bytes[12..].copy_from_slice(&(index * 17).to_le_bytes());
        let status = Status::decode(bytes);
        out.write_all(&u32::from(status.length()).to_le_bytes())?;
        out.write_all(&status.cleared_flags())?;
        for hash in status.hash {
            out.write_all(&hash.to_le_bytes())?;
        }
        out.write_all(&status.metadata.to_le_bytes())?;
    }
    out.flush()
}
