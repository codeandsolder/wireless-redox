// SPDX-License-Identifier: GPL-2.0-only
//! Binary parity stream for the pinned WFDMA C oracle.
use std::io::{self, Write};
use wireless_mt7925::{
    descriptor::{self, Buffer, RawDescriptor},
    pci::TX_TOKEN_COUNT,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for token in 0..TX_TOKEN_COUNT {
        let mut segments = [Buffer::new(0, 1).map_err(|error| format!("{error:?}"))?; 4];
        for (index, segment) in segments.iter_mut().enumerate() {
            let index = u32::try_from(index)?;
            let address = 0x1234_0000 + index * 0x1000_0000 + u32::from(token);
            let len = (u32::from(token) + 1031 * index) % 4095 + 1;
            *segment = Buffer::new(u64::from(address), usize::try_from(len)?)
                .map_err(|error| format!("{error:?}"))?;
        }
        for count in 1..=segments.len() {
            let txp = descriptor::tx_pointer(token, &segments[..count])
                .map_err(|error| format!("{error:?}"))?;
            out.write_all(&txp)?;
        }
    }
    let buffer = Buffer::new(0, 2048).map_err(|error| format!("{error:?}"))?;
    for flags in 0..16_u32 {
        for reason in 0..16_u32 {
            for frag in 0..2_u32 {
                let ctrl = (1 << 31) | (512 << 16) | ((flags & 1) << 7) | ((flags & 0xe) << 11);
                let raw = RawDescriptor([0, ctrl, reason << 12, frag << 9]);
                let done = raw
                    .rx_completion(buffer)
                    .map_err(|error| format!("{error:?}"))?
                    .ok_or("missing completion")?;
                out.write_all(&[u8::from(done.drop)])?;
            }
        }
    }
    out.flush()?;
    Ok(())
}
