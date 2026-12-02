// SPDX-License-Identifier: GPL-2.0-only
//! Byte-for-byte oracle stream for the pinned C reference.
use core::num::NonZeroU8;
use std::io::{self, Write};
use wireless_mt7925::mcu::{Command, Destination, LegacyKind, Operation, Sequence};

fn command(id: u8, mode: u8) -> Option<Command> {
    if mode < 2 {
        return Some(Command::Unified {
            id,
            operation: if mode == 0 {
                Operation::Query
            } else {
                Operation::Set
            },
        });
    }
    if id == 0xee && mode == 2 {
        return Some(Command::FirmwareScatter);
    }
    let kind = match (mode - 2) % 5 {
        0 => LegacyKind::Basic,
        1 => LegacyKind::Ce(Operation::Query),
        2 => LegacyKind::Ce(Operation::Set),
        kind => LegacyKind::Extended {
            id: NonZeroU8::new(id % 255 + 1)?,
            operation: if kind == 3 {
                Operation::Query
            } else {
                Operation::Set
            },
        },
    };
    Some(Command::Legacy {
        id,
        kind,
        destination: if mode >= 7 {
            Destination::Accelerator
        } else {
            Destination::Network
        },
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for id in 0..=u8::MAX {
        for initial in 0..16 {
            let sequence = Sequence::new(initial).map_or(Sequence::FIRST, Sequence::next);
            for mode in 0..12 {
                let cmd = command(id, mode).ok_or("command")?;
                let limit = if mode < 2 { 65535 - 48 } else { 65535 - 64 };
                for payload in [0, 17, limit] {
                    let mut header = [0; 64];
                    let len = cmd
                        .encode_header(sequence, payload, &mut header)
                        .map_err(|error| format!("{error:?}"))?;
                    out.write_all(&[sequence.get(), u8::try_from(len)?])?;
                    out.write_all(&header[..len])?;
                }
            }
        }
    }
    out.flush()?;
    Ok(())
}
