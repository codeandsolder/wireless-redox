// SPDX-License-Identifier: GPL-2.0-only
//! Compare the Rust FTM decoder against original pinned Linux C fixtures.

use std::io::{self, BufRead};
use wireless_ieee80211::{frame::Frame, ranging::Ftm};

fn compare(line: &str) -> Result<(), String> {
    let mut fields = line.split_whitespace();
    let len = fields
        .next()
        .ok_or("missing length")?
        .parse::<usize>()
        .map_err(|e| e.to_string())?;
    let hex = fields.next().ok_or("missing frame")?;
    let bytes = if len == 0 {
        Vec::new()
    } else {
        (0..hex.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(hex.get(i..i + 2).ok_or("short hex")?, 16)
                    .map_err(|_| "invalid hex")
            })
            .collect::<Result<Vec<_>, _>>()?
    };
    let accepted = fields.next().ok_or("missing predicate")? == "1";
    let actual = Frame::parse(&bytes)
        .ok()
        .and_then(|frame| Ftm::parse(frame).ok());
    if bytes.len() != len || actual.is_some() != accepted {
        return Err(format!("predicate mismatch: {line}"));
    }
    if let Some(frame) = actual {
        let expected = fields
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let feedback = frame.feedback().ok_or("missing follow-up")?;
        let decoded = [
            u64::from(frame.dialog().map_or(0, core::num::NonZeroU8::get)),
            u64::from(feedback.token.get()),
            feedback.tod.ticks(),
            feedback.toa.ticks(),
            u64::from(u16::from_le_bytes(feedback.tod.error().to_wire())),
            u64::from(u16::from_le_bytes(feedback.toa.error().to_wire())),
        ];
        if decoded != expected.as_slice() {
            return Err(format!("field mismatch: {line}"));
        }
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let mut count = 0;
    for line in io::stdin().lock().lines() {
        compare(&line.map_err(|e| e.to_string())?)?;
        count += 1;
    }
    println!("{count} original C FTM layout/predicate vectors matched");
    Ok(())
}
