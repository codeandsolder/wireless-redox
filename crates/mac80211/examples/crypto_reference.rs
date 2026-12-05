// SPDX-License-Identifier: GPL-2.0-only
//! Byte-exact inputs and outputs for the pinned Linux AEAD and TKIP oracle.
use std::{
    env,
    fs::File,
    io::{self, BufWriter, Write},
};
use wireless_ieee80211::frame::Frame;
use wireless_mac80211::{
    crypto::{aead, tkip},
    rx_fragments::PacketNumber,
    rx_security::Algorithm,
};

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
    for case in 0u32..32768 {
        let mut header: [u8; 36] = std::array::from_fn(|_| random(&mut state));
        let key: [u8; 16] = std::array::from_fn(|_| random(&mut state));
        let link: [[u8; 6]; 3] =
            std::array::from_fn(|_| std::array::from_fn(|_| random(&mut state)));
        let management = case & 1 != 0;
        let spp = case & 2 != 0;
        let translated = management && case & 4 != 0;
        let fc = if management {
            u16::from(header[0] & 0xf0) | (u16::from(header[1] & 0xfc) << 8)
        } else {
            u16::from(header[0] & 0xf0) | 8 | (u16::from(header[1]) << 8)
        };
        header[..2].copy_from_slice(&fc.to_le_bytes());
        if translated {
            header[4] &= !1;
        }
        let pn = match case & 15 {
            0 => [0; 6],
            1 => [0xff; 6],
            2 => [0, 0, 0, 0, 0xff, 0xff],
            3 => [0, 0, 0, 1, 0, 0],
            _ => std::array::from_fn(|_| random(&mut state)),
        };
        let number = PacketNumber::from_be_octets(pn);
        input.write_all(&[u8::from(spp), u8::from(translated)])?;
        input.write_all(&pn)?;
        input.write_all(&key)?;
        for address in &link {
            input.write_all(address)?;
        }
        input.write_all(&header)?;
        let frame =
            Frame::parse(&header).map_err(|error| io::Error::other(format!("{error:?}")))?;
        for algorithm in [Algorithm::Ccmp128, Algorithm::Gcmp256] {
            let result = aead::input(algorithm, frame, number, spp, translated.then_some(link))
                .map_err(|error| io::Error::other(format!("{error:?}")))?;
            output.write_all(&[u8::try_from(result.aad().len()).map_err(io::Error::other)?])?;
            output.write_all(result.aad())?;
            output.write_all(result.nonce.bytes())?;
        }
        let transmitter: [u8; 6] = header[10..16].try_into().map_err(io::Error::other)?;
        let mut seed = [0; 16];
        tkip::seed(&key, transmitter, number, &mut seed);
        output.write_all(&seed)?;
    }
    input.flush()?;
    output.flush()
}
