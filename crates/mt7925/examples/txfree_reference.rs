// SPDX-License-Identifier: GPL-2.0-only
//! Compare complete TX-free notification semantics with the pinned mt76 decoder.
use std::io::{self, Write};
use wireless_mt7925::txfree::{Notification, Record};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for id in 0..32767_u32 {
        let a = id % 4096;
        let b = (id + 1) % 4096;
        let attempts = id % 16;
        let status = (id / 16) % 4;
        let other = (id + 1) % 32767;
        let third = (id + 2) % 32767;
        let words = [
            (6 << 27) | (3 << 16) | 32,
            (4 + id % 12) << 16,
            (3 << 30) | (a << 12),
            (1 << 30) | (attempts << 24) | (status << 28),
            id | (other << 15),
            (1 << 31) | (b << 12),
            (1 << 30) | ((15 - attempts) << 24) | ((3 - status) << 28),
            if id & 1 != 0 {
                (third << 15) | 32767
            } else {
                third | (32767 << 15)
            },
        ];
        let bytes = words.map(u32::to_le_bytes);
        let note = Notification::parse(bytes.iter().map(<[u8; 4]>::as_slice))
            .map_err(|error| format!("{error:?}"))?;
        let mut totals = [(0_u8, 0_u8); 2];
        for record in note.records() {
            match record {
                Record::Pair { wlan } => write!(out, "P{wlan} ")?,
                Record::Header {
                    wlan: Some(wlan),
                    attempts,
                    status,
                } => {
                    let slot = &mut totals[usize::from(u32::from(wlan) == b)];
                    slot.0 += attempts.saturating_sub(1);
                    slot.1 += u8::from(status != 0);
                }
                _ => {
                    for release in record.releases() {
                        write!(out, "R{}:{} ", release.id, release.wlan.unwrap_or(u16::MAX))?;
                    }
                }
            }
        }
        writeln!(
            out,
            "S{a}:{}:{} S{b}:{}:{}",
            totals[0].0, totals[0].1, totals[1].0, totals[1].1
        )?;
    }
    out.flush()?;
    Ok(())
}
