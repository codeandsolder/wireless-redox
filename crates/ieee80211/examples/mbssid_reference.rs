// SPDX-License-Identifier: GPL-2.0-only
//! Generate complete advertisement transcripts for the original C scan parser.

use std::{
    fs::File,
    io::{self, BufWriter, Write},
};
use wireless_ieee80211::discovery::{
    Observation,
    mbssid::{Error, Profiles, Support},
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

struct Rng(u64);
impl Rng {
    const fn byte(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.to_le_bytes()[0]
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }
}

fn element(output: &mut Vec<u8>, tag: u8, payload: &[u8]) -> Result {
    output.extend([tag, u8::try_from(payload.len())?]);
    output.extend(payload);
    Ok(())
}

fn multiple(output: &mut Vec<u8>, indicator: u8, sub: &[&[u8]]) -> Result {
    let mut body = vec![indicator];
    for bytes in sub {
        element(&mut body, 0, bytes)?;
    }
    element(output, 71, &body)
}

fn mle(rng: &mut Rng, index: u8) -> Vec<u8> {
    let flags = u16::from(rng.byte() & 0x3f) << 4;
    let flags = flags | 0x0200 | if rng.byte() & 1 != 0 { 0x0400 } else { 0 };
    let mut common = vec![0, 2, 1, 2, 3, 4, 5];
    for (flag, len) in [(0x10, 1), (0x20, 1), (0x40, 2), (0x80, 2), (0x100, 2)] {
        if flags & flag != 0 {
            common.extend(rng.bytes(len));
        }
    }
    common.push(index);
    if flags & 0x0400 != 0 {
        common.extend(rng.bytes(2));
    }
    // Bounded by construction.
    common[0] = common.len().to_le_bytes()[0];
    if rng.byte() % 7 == 0 {
        common[0] = 1;
    }
    let mut payload = vec![107];
    payload.extend(flags.to_le_bytes());
    payload.extend(common);
    payload
}

fn profile(rng: &mut Rng, index: u8) -> Result<Vec<u8>> {
    let mut bytes = vec![83, 2, rng.byte(), rng.byte(), 85, 1, index];
    let len = usize::from(rng.byte() % 16);
    element(&mut bytes, 0, &rng.bytes(len))?;
    for _ in 0..rng.byte() % 8 {
        let tag = [1, 3, 48, 50, 127, 221, 255][usize::from(rng.byte() % 7)];
        let len = usize::from(rng.byte() % 12);
        let mut payload = rng.bytes(len);
        if tag == 255 {
            payload.insert(0, [35, 42, 108][usize::from(rng.byte() % 3)]);
        }
        element(&mut bytes, tag, &payload)?;
    }
    if rng.byte() & 1 != 0 {
        let ordinary = [1, 3, 48, 50, 127, 221];
        let extensions = [35, 42, 108];
        let mut exclusions = vec![56];
        let count = rng.byte() % 7;
        exclusions.push(count);
        exclusions.extend(&ordinary[..usize::from(count)]);
        let count = rng.byte() % 4;
        exclusions.push(count);
        exclusions.extend(&extensions[..usize::from(count)]);
        element(&mut bytes, 255, &exclusions)?;
    }
    Ok(bytes)
}

fn advertisement(rng: &mut Rng, indicator: u8, index: u8) -> Result<Vec<u8>> {
    let mut ies = vec![0, 2, b't', b'x'];
    for _ in 0..rng.byte() % 12 {
        let tag = [1, 3, 48, 50, 127, 221, 255][usize::from(rng.byte() % 7)];
        let len = usize::from(rng.byte() % 24);
        let mut payload = rng.bytes(len);
        if tag == 255 {
            payload.insert(0, [35, 42, 108][usize::from(rng.byte() % 3)]);
        }
        element(&mut ies, tag, &payload)?;
    }
    if rng.byte() & 1 != 0 {
        element(&mut ies, 255, &[35, 0x55])?;
    }
    if rng.byte() & 1 != 0 {
        element(&mut ies, 255, &mle(rng, index))?;
    }
    if rng.byte() & 1 != 0 {
        element(&mut ies, 255, &mle(rng, index.wrapping_add(1)))?;
    }
    if rng.byte() % 4 == 0 {
        element(&mut ies, 221, &rng.bytes(255))?;
        let len = usize::from(rng.byte() % 48);
        element(&mut ies, 242, &rng.bytes(len))?;
        // A short final fragment terminates the run.
        element(&mut ies, 242, &[1, 2, 3])?;
    }
    let child = profile(rng, index)?;
    let cut = 4 + usize::from(rng.byte()) % (child.len() - 3);
    if cut < child.len() - 1 && child[cut] != 83 && rng.byte() & 1 != 0 {
        multiple(&mut ies, indicator, &[&child[..cut]])?;
        element(&mut ies, 50, &[1, 2])?;
        multiple(&mut ies, indicator, &[&child[cut..]])?;
    } else {
        multiple(&mut ies, indicator, &[&child])?;
    }
    if rng.byte() & 1 != 0 {
        let second = profile(rng, index.wrapping_add(1))?;
        multiple(&mut ies, indicator, &[&second])?;
    }
    Ok(ies)
}

fn replay(input: &mut impl Write, output: &mut impl Write, rng: &mut Rng) -> Result {
    let support = rng.byte() % 3;
    let indicator = 1 + rng.byte() % 8;
    let index = if rng.byte().trailing_zeros() >= 2 {
        rng.byte()
    } else {
        1 + rng.byte() % 46
    };
    let ies = advertisement(rng, indicator, index)?;
    let address = [
        2,
        rng.byte(),
        rng.byte(),
        rng.byte(),
        rng.byte(),
        rng.byte(),
    ];
    input.write_all(&[support])?;
    input.write_all(&address)?;
    input.write_all(&u16::try_from(ies.len())?.to_le_bytes())?;
    input.write_all(&ies)?;
    let mut frame = vec![0; 36];
    frame[0] = 0x50;
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&address);
    frame[16..22].copy_from_slice(&address);
    frame[24..32].copy_from_slice(&42u64.to_le_bytes());
    frame[32..34].copy_from_slice(&100u16.to_le_bytes());
    frame.extend(&ies);
    let source = Observation::parse(&frame).map_err(|e| format!("{e:?}"))?;
    let support = match support {
        0 => Support::Disabled,
        1 => Support::HeOnly,
        _ => Support::Enabled,
    };
    let mut scratch = vec![0; ies.len()];
    let mut derived_bytes = vec![0; 2304];
    for candidate in Profiles::new(source, support) {
        let candidate = candidate.map_err(|e| format!("{e:?}"))?;
        let candidate = candidate
            .locator()
            .resolve(source)
            .map_err(|e| format!("{e:?}"))?;
        let derived = match candidate.materialize(&mut scratch, &mut derived_bytes) {
            Ok(derived) => derived,
            Err(Error::Index) => continue,
            Err(e) => return Err(format!("unexpected profile failure: {e:?}").into()),
        };
        output.write_all(&[1])?;
        output.write_all(&derived.identity.bssid)?;
        output.write_all(&[derived.identity.index, derived.identity.indicator])?;
        output.write_all(&derived.capability.to_le_bytes())?;
        output.write_all(&u16::try_from(derived.ies.len())?.to_le_bytes())?;
        output.write_all(derived.ies)?;
    }
    output.write_all(&[0])?;
    Ok(())
}

fn main() -> Result {
    let filename = std::env::args_os().nth(1).ok_or("input file required")?;
    let mut input = BufWriter::new(File::create(filename)?);
    let mut output = BufWriter::new(io::stdout().lock());
    let mut rng = Rng(0x891c_3212_721a_329b);
    for _ in 0..16_384 {
        replay(&mut input, &mut output, &mut rng)?;
    }
    input.flush()?;
    output.flush()?;
    Ok(())
}
