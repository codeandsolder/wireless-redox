// SPDX-License-Identifier: GPL-2.0-only
//! Differential reference output for Wi-Fi 7 WBM TX releases.
use std::io::{self, Write};
use wireless_ath12k::{
    cookie::{Cookie, Reference},
    wbm::{Completion, Source, Statistics},
};

fn parse(words: [u32; 8]) -> io::Result<Completion> {
    let mut bytes = [0; 32];
    for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *out = word.to_le_bytes();
    }
    Completion::parse(&bytes).map_err(|error| io::Error::other(format!("{error:?}")))
}

const fn next_word(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

fn predicates(out: &mut impl Write) -> io::Result<()> {
    let mut statistics = Statistics::default();
    for source in 0..8 {
        for status in 0..16 {
            let completion = parse([0, 0, source | (status << 13), 0, 0, 0, 0, 0])?;
            statistics.observe(completion);
            writeln!(out, "{}", u8::from(completion.release().is_some()))?;
        }
    }
    for count in statistics
        .sources
        .into_iter()
        .chain(statistics.tqm_reasons)
        .chain(statistics.firmware_statuses)
    {
        writeln!(out, "{count}")?;
    }
    Ok(())
}

fn cookies(out: &mut impl Write) -> io::Result<()> {
    for page in 0..2048 {
        for entry in 0..512 {
            let cookie =
                Cookie::new(page, entry).map_err(|error| io::Error::other(format!("{error:?}")))?;
            let completion = parse([0, (cookie.raw() << 12) | 0xabc, 0, 0, 0, 0, 0, 0])?;
            let Reference::Unconverted(decoded) = completion.reference() else {
                return Err(io::Error::other("unexpected conversion"));
            };
            for value in [
                decoded.raw(),
                u32::from(decoded.page()),
                u32::from(decoded.entry()),
            ] {
                out.write_all(&value.to_le_bytes())?;
            }
        }
    }
    Ok(())
}

fn completions(out: &mut impl Write) -> io::Result<()> {
    let mut random = 0xc36a_984d;
    for _ in 0..8192 {
        let completion = parse(core::array::from_fn(|_| next_word(&mut random)))?;
        let source = match completion.source() {
            Source::Tqm => 0,
            Source::Rxdma => 1,
            Source::Reo => 2,
            Source::Firmware => 3,
            Source::Software => 4,
            Source::Unknown(value) => value,
        };
        let (converted, upper, lower) = match completion.reference() {
            Reference::Unconverted(cookie) => (0, 0, cookie.raw()),
            Reference::Converted(address) => {
                let [low0, low1, low2, low3, high0, high1, high2, high3] = address.to_le_bytes();
                (
                    1,
                    u32::from_le_bytes([high0, high1, high2, high3]),
                    u32::from_le_bytes([low0, low1, low2, low3]),
                )
            }
        };
        write!(
            out,
            "{source} {} {converted} {} {} {upper} {lower} ",
            completion.reason(),
            completion.overlay_cookie().raw(),
            u8::from(completion.internal_error())
        )?;
        if let Some(status) = completion.tqm() {
            write!(
                out,
                "{} {} {} {} {} {} {} {} {} {} {} ",
                status.ppdu,
                status.transmit_count,
                u8::from(status.details_valid),
                status.ack_rssi,
                u8::from(status.first_msdu),
                u8::from(status.last_msdu),
                status.notification,
                status.timestamp,
                status.peer,
                status.tid,
                u8::from(status.rate.is_some())
            )?;
            if let Some(rate) = status.rate {
                write!(
                    out,
                    "{} {} {} {} {} {} {} {} {} ",
                    rate.bandwidth,
                    rate.packet_type,
                    u8::from(rate.stbc),
                    u8::from(rate.ldpc),
                    rate.guard_interval,
                    rate.mcs,
                    u8::from(rate.ofdma),
                    rate.tones,
                    rate.tsf
                )?;
            }
        } else if let Some(status) = completion.firmware() {
            write!(
                out,
                "{} {} {} {} ",
                status.reinject_reason,
                u8::from(status.exception_frame),
                status.ack_rssi,
                status.peer
            )?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    predicates(&mut out)?;
    cookies(&mut out)?;
    completions(&mut out)?;
    out.flush()
}
