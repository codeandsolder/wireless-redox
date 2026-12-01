// SPDX-License-Identifier: GPL-2.0-only
//! Emit the complete well-defined Linux tunnel and mesh length domains.

use std::io::{self, Write};
use wireless_ieee80211::msdu::{
    Aggregate, BRIDGE_TUNNEL, Layout, MeshControl, MeshLength, RFC1042, tunnel,
};
use wireless_ieee80211::scatter::Span;

fn invalid(error: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for prefix in [RFC1042, BRIDGE_TUNNEL, [0xaa, 0xaa, 3, 0, 0, 1]] {
        let mut bytes = [0; 8];
        bytes[..6].copy_from_slice(&prefix);
        for proto in 0..=u16::MAX {
            bytes[6..8].copy_from_slice(&proto.to_be_bytes());
            if let Some((protocol, _)) = tunnel(Span::linear(&bytes)) {
                writeln!(out, "1 {protocol}")?;
            } else {
                writeln!(out, "0 0")?;
            }
        }
    }
    for flags in 0..=u8::MAX {
        if flags & 3 != 3 {
            let mut bytes = [0; 18];
            bytes[0] = flags;
            let (mesh, _) = MeshControl::parse(Span::linear(&bytes)).map_err(invalid)?;
            writeln!(out, "{}", mesh.header_len())?;
        }
    }
    let mut bytes = vec![0; 14 + usize::from(u16::MAX) + 18];
    for layout in [
        MeshLength::Included,
        MeshLength::ExcludedBigEndian,
        MeshLength::ExcludedLittleEndian,
    ] {
        for flags in 0..3 {
            bytes[14] = flags;
            let mesh = 6 + u16::from(flags) * 6;
            let (start, end) = if layout == MeshLength::Included {
                (mesh, u16::MAX)
            } else {
                (0, u16::MAX - mesh)
            };
            for raw in start..=end {
                let field = if layout == MeshLength::ExcludedLittleEndian {
                    raw.to_le_bytes()
                } else {
                    raw.to_be_bytes()
                };
                bytes[12..14].copy_from_slice(&field);
                let length = usize::from(raw)
                    + if layout == MeshLength::Included {
                        0
                    } else {
                        usize::from(mesh)
                    };
                let aggregate =
                    Aggregate::parse(Span::linear(&bytes[..14 + length]), Layout::Mesh(layout))
                        .map_err(invalid)?;
                let frame = aggregate
                    .subframes()
                    .next()
                    .ok_or_else(|| invalid("missing subframe"))?;
                let header = frame.mesh.ok_or_else(|| invalid("missing mesh control"))?;
                writeln!(out, "{}", header.header_len() + frame.payload.len())?;
            }
        }
    }
    out.flush()
}
