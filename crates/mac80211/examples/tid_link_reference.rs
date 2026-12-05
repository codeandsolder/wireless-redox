// SPDX-License-Identifier: GPL-2.0-only
//! Compare the wire codec with original Linux TTLM parsing and timer work.
//! Linux's advertised parser accepts only uniform bidirectional maps;
//! its zero-switch sentinel and 100 ms preparation lead are normalized
//! explicitly here, not imported into the native publication authority.

use std::{
    env,
    fs::File,
    io::{self, BufWriter, Write},
    num::{NonZeroU16, NonZeroU64},
};
use wireless_mac80211::{
    telemetry::{Clock, Stamp},
    tid_link::{
        Authority, BssTime, Direction, Element, LINK_MASK, Link, MAX_LEN, Mapping, TIDS, Width,
    },
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> io::Result<T> {
    r.map_err(|e| io::Error::other(format!("{e:?}")))
}

fn emit(output: &mut impl Write, op: char, bytes: &[u8]) -> io::Result<()> {
    write!(output, "{op} {}", bytes.len())?;
    for byte in bytes {
        write!(output, " {byte}")?;
    }
    Ok(())
}

fn decoded(element: Element, output: &mut impl Write) -> io::Result<()> {
    let direction = element.direction();
    let map = match element.mapping() {
        Mapping::Default => [LINK_MASK; TIDS],
        Mapping::Explicit(maps) => maps.map(|map| map.map_or(0, NonZeroU16::get)),
    };
    let default = element.mapping() == Mapping::Default;
    let untimed = element.switch().is_none() && element.duration().is_none();
    write!(output, "1 {}", u8::from(untimed))?;
    if untimed {
        let wire_direction = if default || direction == Direction::Both {
            2
        } else {
            u8::from(direction == Direction::Uplink)
        };
        write!(output, " {wire_direction}")?;
        for included in [
            default || direction.downlink(),
            default || direction.uplink(),
        ] {
            for mask in map {
                write!(output, " {}", if included { mask } else { 0 })?;
            }
        }
    }
    let uniform = map[0] != 0 && map.iter().all(|&mask| mask == map[0]);
    let advertised = direction == Direction::Both && uniform;
    write!(output, " {}", u8::from(advertised))?;
    if advertised {
        // Linux uses 0xffff as a default sentinel and 1 for a present
        // zero switch field. Native state retains the original zero.
        write!(
            output,
            " {} {} {}",
            if default { u16::MAX } else { map[0] },
            element.switch().map_or(0, |time| time.max(1)),
            element.duration().unwrap_or(0)
        )?;
    }
    writeln!(output)
}

fn wire(cases: &mut impl Write, output: &mut impl Write, element: Element) -> io::Result<()> {
    let mut buffer = [0; MAX_LEN];
    let length = check(element.encode(&mut buffer))?;
    for end in 0..=length {
        let bytes = &buffer[..end];
        emit(cases, 'W', bytes)?;
        writeln!(cases)?;
        if end == length {
            let actual = check(Element::decode(bytes))?;
            if actual != element {
                return Err(io::Error::other("codec roundtrip mismatch"));
            }
            decoded(actual, output)?;
        } else {
            if Element::decode(bytes).is_ok() {
                return Err(io::Error::other("truncated element accepted"));
            }
            writeln!(output, "0")?;
        }
    }
    Ok(())
}

fn make_cases(cases: &mut impl Write, output: &mut impl Write) -> io::Result<()> {
    for direction in [Direction::Downlink, Direction::Uplink, Direction::Both] {
        for width in [Width::One, Width::Two] {
            for switch in [None, Some(0), Some(65535)] {
                for duration in [None, Some(0), Some(0xff_ffff)] {
                    wire(
                        cases,
                        output,
                        check(Element::new(
                            direction,
                            Mapping::Default,
                            width,
                            switch,
                            duration,
                        ))?,
                    )?;
                    for presence in 0..=u8::MAX {
                        for uniform in [false, true] {
                            let maps = core::array::from_fn(|tid| {
                                if presence & (1 << tid) == 0 {
                                    None
                                } else if uniform {
                                    NonZeroU16::new(1)
                                } else {
                                    NonZeroU16::new(
                                        (1 << tid) | if width == Width::Two { 0x4000 } else { 0 },
                                    )
                                }
                            });
                            wire(
                                cases,
                                output,
                                check(Element::new(
                                    direction,
                                    Mapping::Explicit(maps),
                                    width,
                                    switch,
                                    duration,
                                ))?,
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn schedule(cases: &mut impl Write, output: &mut impl Write) -> io::Result<()> {
    let clock = Clock {
        domain: NonZeroU64::MIN,
        hz: NonZeroU64::new(1_000_000).ok_or_else(|| io::Error::other("TSF rate"))?,
    };
    let link = Link {
        incarnation: NonZeroU64::MIN,
        clock,
    };
    let mut links = [None; 15];
    links[0] = Some(link);
    for base in [
        0u64,
        1,
        0x1234,
        0xff00,
        0xfffe,
        0xffff,
        0x10000,
        u64::MAX >> 10,
    ] {
        for delta in [
            0u16, 1, 2, 97, 98, 99, 100, 256, 4096, 0xff00, 0xff01, 0xffff,
        ] {
            let ts = base << 10;
            let low = base.to_le_bytes();
            let partial = u16::from_le_bytes([low[0], low[1]]).wrapping_add(delta);
            if partial == 0 {
                // Linux's zero sentinel is deliberately different.
                continue;
            }
            let element = check(Element::new(
                Direction::Both,
                Mapping::Default,
                Width::One,
                Some(partial),
                Some(10),
            ))?;
            let mut bytes = [0; MAX_LEN];
            let length = check(element.encode(&mut bytes))?;
            emit(cases, 'S', &bytes[..length])?;
            writeln!(cases, " {ts}")?;
            let mut authority = check(Authority::new(NonZeroU64::MIN, &links))?;
            let now = BssTime {
                id: 0,
                incarnation: link.incarnation,
                stamp: Stamp { clock, ticks: ts },
            };
            let result = authority.advertise(now, &[element]);
            if result.is_ok() {
                let deadline = authority.deadlines()[0]
                    .ok_or_else(|| io::Error::other("missing future deadline"))?;
                let delay = deadline
                    .at
                    .stamp
                    .ticks
                    .wrapping_sub(ts)
                    .saturating_sub(100_000);
                write!(output, "1 {delay}")?;
            } else {
                write!(output, "0")?;
            }
            check(authority.advertise(now, &[]))?;
            writeln!(output, " {}", u8::from(authority.deadlines()[0].is_none()))?;
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let path = env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("fixture output path"))?;
    let mut cases = BufWriter::new(File::create(path)?);
    let mut output = BufWriter::new(io::stdout().lock());
    make_cases(&mut cases, &mut output)?;
    schedule(&mut cases, &mut output)?;
    cases.flush()?;
    output.flush()
}
