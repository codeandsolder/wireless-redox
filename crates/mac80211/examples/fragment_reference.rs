// SPDX-License-Identifier: GPL-2.0-only
//! Exercise all valid four-address/QoS/HT header shapes and CCMP/GCMP PN chains.

use std::{
    env,
    fs::File,
    io::{self, BufWriter, Write},
    num::NonZeroU64,
};
use wireless_ieee80211::frame::Frame;
use wireless_mac80211::rx_fragments::{
    Domain, FRAGMENTS, Fragment, PacketNumber, Protection, Set, Stored,
};

fn invalid(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

const fn next_random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn chain(
    case: u32,
    random: &mut u64,
    input: &mut impl Write,
    output: &mut impl Write,
) -> io::Result<()> {
    let count = 2 + u8::try_from(case % 15).map_err(invalid)?;
    let shape = u16::try_from((case >> 4) & 3).map_err(invalid)? << 8
        | u16::try_from((case >> 6) & 1).map_err(invalid)? << 15;
    let cipher = (case >> 7) & 3;
    let base = next_random(random) & ((1u64 << 48) - 32);
    let mut storage: [Option<Stored<()>>; FRAGMENTS] = std::array::from_fn(|_| None);
    let mut set = Set::new(&mut storage, 4096, NonZeroU64::MIN).map_err(invalid)?;
    let domain = Domain {
        peer: NonZeroU64::MIN,
        link: 0,
    };
    write!(input, "{shape} {count} {cipher}")?;
    let mut accepted = true;
    for number in 0..count {
        let pn = base + u64::from(number) + u64::from(case & 1 != 0 && number == count / 2);
        write!(input, " {pn}")?;
        let octets = pn.to_le_bytes();
        let iv = [
            octets[0], octets[1], 0, 0x20, octets[2], octets[3], octets[4], octets[5],
        ];
        let parsed = PacketNumber::from_ext_iv(&iv).map_err(invalid)?;
        write!(output, "{} ", parsed.get())?;
        let mut bytes = [0u8; 36];
        let fc = 0x4088 | shape | if number + 1 < count { 0x0400 } else { 0 };
        bytes[..2].copy_from_slice(&fc.to_le_bytes());
        bytes[22..24].copy_from_slice(&u16::from(number).to_le_bytes());
        let frame = Frame::parse(&bytes).map_err(invalid)?;
        let fragment = Fragment::parse(
            domain,
            frame,
            Protection::Consecutive {
                key: NonZeroU64::MIN,
                pn: parsed,
            },
        )
        .map_err(invalid)?;
        if accepted
            && set
                .push(
                    0,
                    Stored {
                        fragment,
                        owner: (),
                    },
                )
                .is_err()
        {
            accepted = false;
        }
    }
    writeln!(input)?;
    writeln!(output, "{}", u8::from(accepted && set.complete()))
}

fn main() -> io::Result<()> {
    let path = env::args_os()
        .nth(1)
        .ok_or_else(|| invalid("missing trace path"))?;
    let mut input = BufWriter::new(File::create(path)?);
    let mut output = BufWriter::new(io::stdout().lock());
    let mut random = 0x9e37_79b9_7f4a_7c15;
    for case in 0..65_536 {
        chain(case, &mut random, &mut input, &mut output)?;
    }
    input.flush()?;
    output.flush()
}
