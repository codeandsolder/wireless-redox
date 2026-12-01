// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic reference vectors for original Linux Michael MIC.
use std::{
    env,
    fs::File,
    io::{self, BufWriter, Write},
};
use wireless_ieee80211::frame::Frame;
use wireless_mac80211::rx_fragments::raw::michael_mic;

const fn random(state: &mut u64) -> u8 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    state.to_le_bytes()[0]
}
fn main() -> io::Result<()> {
    let path = env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("missing input path"))?;
    let mut input = BufWriter::new(File::create(path)?);
    let mut output = BufWriter::new(io::stdout().lock());
    let mut state = 0x9e37_79b9_7f4a_7c15;
    for case in 0u16..16384 {
        let key = std::array::from_fn(|_| random(&mut state));
        let mut header: [u8; 36] = std::array::from_fn(|_| random(&mut state));
        let fc = 8u16 | ((case & 3) << 8) | ((case & 4) << 5) | ((case & 8) << 12);
        header[..2].copy_from_slice(&fc.to_le_bytes());
        let length = case / 16;
        let mut payload = [0; 1024];
        let payload = &mut payload[..usize::from(length)];
        for byte in payload.iter_mut() {
            *byte = random(&mut state);
        }
        input.write_all(&key)?;
        input.write_all(&header)?;
        input.write_all(&length.to_le_bytes())?;
        input.write_all(payload)?;
        let frame =
            Frame::parse(&header).map_err(|error| io::Error::other(format!("{error:?}")))?;
        output.write_all(
            &michael_mic(
                key,
                frame,
                wireless_ieee80211::scatter::Span::linear(payload),
            )
            .map_err(|error| io::Error::other(format!("{error:?}")))?,
        )?;
    }
    input.flush()?;
    output.flush()
}
