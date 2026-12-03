// SPDX-License-Identifier: GPL-2.0-only
use std::io::{self, Read, Write};
use wireless_ath12k::firmware_files::{
    BoardIdentity, FirmwareInfo, Match, Namespace, select_board,
};

fn word(input: &mut impl Read) -> io::Result<u32> {
    let mut bytes = [0; 4];
    input.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn blob(input: &mut impl Read) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let length = usize::try_from(word(input)?)?;
    if length > 2048 {
        return Err("invalid C fixture size".into());
    }
    let mut data = vec![0; length];
    input.read_exact(&mut data)?;
    Ok(data)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = io::stdin().lock();
    let mut output = io::BufWriter::new(io::stdout().lock());
    for _ in 0..4096 {
        let identity = BoardIdentity {
            chip: word(&mut input)?,
            board: word(&mut input)?,
        };
        let namespace = match word(&mut input)? {
            0 => Namespace::Board,
            1 => Namespace::Regulatory,
            _ => return Err("invalid C namespace".into()),
        };
        let variant = blob(&mut input)?;
        let exact = identity
            .exact(core::str::from_utf8(&variant)?)
            .map_err(|e| format!("{e:?}"))?;
        let default = identity.default_name().map_err(|e| format!("{e:?}"))?;
        let bytes = blob(&mut input)?;
        let selection = select_board(&bytes, namespace, exact.bytes(), default.bytes())
            .map_err(|e| format!("{e:?}"))?;
        let (matched, start, length) = selection.map_or((0, 0, 0), |selection| {
            (
                match selection.matched {
                    Match::Exact => 1,
                    Match::Default => 2,
                },
                selection.range.start,
                selection.range.len(),
            )
        });
        writeln!(
            output,
            "{}|{}|{matched} {start} {length}",
            core::str::from_utf8(exact.bytes())?,
            core::str::from_utf8(default.bytes())?
        )?;
    }
    for _ in 0..2048 {
        let bytes = blob(&mut input)?;
        let info = FirmwareInfo::parse(&bytes).map_err(|e| format!("{e:?}"))?;
        write!(
            output,
            "{} {}",
            u8::from(info.features.is_some()),
            info.features.unwrap_or(0)
        )?;
        for range in [info.amss, info.m3, info.dualmac, info.auxiliary] {
            let (start, length) = range.map_or((0, 0), |range| (range.start, range.len()));
            write!(output, " {start} {length}")?;
        }
        writeln!(output)?;
    }
    if input.read(&mut [0])? != 0 {
        return Err("unexpected trailing C fixtures".into());
    }
    drop(input);
    output.flush()?;
    Ok(())
}
