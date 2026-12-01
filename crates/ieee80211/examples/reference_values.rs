// SPDX-License-Identifier: GPL-2.0-only
//! Emit the complete finite forward-map domain for comparison with Linux C.

use std::io::{self, Write};
use wireless_ieee80211::{
    channel::{Band, Channel},
    frame::FrameControl,
    sequence::Sequence,
};

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for raw in 0..=u16::MAX {
        writeln!(
            out,
            "{}",
            FrameControl::from_wire(raw.to_le_bytes()).fixed_header_len()
        )?;
    }
    for band in [
        Band::Ghz2,
        Band::Ghz5,
        Band::Ghz6,
        Band::Ghz60,
        Band::S1G,
        Band::LightCommunication,
    ] {
        for number in 0..=u16::MAX {
            writeln!(
                out,
                "{}",
                (Channel { band, number }).frequency_khz().unwrap_or(0)
            )?;
        }
    }
    for raw in 0..Sequence::MODULUS {
        let a = Sequence::new(raw);
        for other in 0..Sequence::MODULUS {
            let b = Sequence::new(other);
            out.write_all(&[u8::from(a.precedes(b)) | (u8::from(a.precedes_or_equal(b)) << 1)])?;
        }
    }
    out.flush()
}
