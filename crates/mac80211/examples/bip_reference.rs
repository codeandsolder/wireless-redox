// SPDX-License-Identifier: GPL-2.0-only
//! Emit deterministic frame inputs and the native BIP authentication transcript.
use std::{
    fs::File,
    io::{self, Write},
    num::NonZeroU64,
};
use wireless_mac80211::{
    bip::{self, Binding, Crypto, Input},
    rx_fragments::PacketNumber,
    rx_security::{BipAlgorithm, BipKeys, Install, Outcome, Scope},
};
const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];
const SCOPE: Scope = Scope::Group {
    peer: NonZeroU64::MIN,
    link: NonZeroU64::MIN,
};
const BINDING: Binding = Binding {
    scope: SCOPE,
    transmitter: ADDRESS,
    bssid: ADDRESS,
};
struct Transcript<W>(W);
impl<W: Write> Crypto<Vec<u8>> for Transcript<W> {
    type Error = io::Error;
    fn tag(&mut self, _: BipAlgorithm, _: &Vec<u8>, input: Input<'_>) -> io::Result<[u8; 16]> {
        if let Some(nonce) = input.nonce {
            self.0.write_all(&nonce)?;
        }
        for span in input.spans() {
            self.0.write_all(span)?;
        }
        Ok([0; 16])
    }
}
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> io::Result<T> {
    r.map_err(|e| io::Error::other(format!("{e:?}")))
}
fn main() -> io::Result<()> {
    let mut cases = File::create(
        std::env::args_os()
            .nth(1)
            .ok_or_else(|| io::Error::other("input path"))?,
    )?;
    let mut out = Transcript(io::BufWriter::new(io::stdout().lock()));
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    for (id, algorithm) in [
        BipAlgorithm::Cmac128,
        BipAlgorithm::Cmac256,
        BipAlgorithm::Gmac128,
        BipAlgorithm::Gmac256,
    ]
    .into_iter()
    .enumerate()
    {
        for n in 0u16..4096 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let number = (seed & ((1u64 << 48) - 1)).max(1);
            let beacon = n & 1 != 0;
            let index = if beacon { 6 } else { 4 } + u8::from(n & 2 != 0);
            let mut keys = check(BipKeys::new_management(SCOPE, false))?;
            let mut material = Some(vec![0; algorithm.key_bytes()]);
            let mut retired = None;
            let floor = PacketNumber::new(number - 1).ok_or_else(|| io::Error::other("IPN"))?;
            let Install::Program(op) =
                check(keys.stage(index, algorithm, Some(floor), &mut material, &mut retired))?
            else {
                return Err(io::Error::other("stage"));
            };
            check(keys.finish_install(op, Outcome::Accepted))?;
            let length = 24 + if beacon { 12 } else { 2 } + usize::from(n % 257);
            let mut bytes = vec![0; length + 26];
            for (i, b) in bytes[..length].iter_mut().enumerate() {
                *b = seed
                    .rotate_left(u32::try_from(i % 64).map_err(io::Error::other)?)
                    .to_le_bytes()[0];
            }
            bytes[0] = if beacon { 0x80 } else { 0xc0 };
            bytes[1] = seed.to_le_bytes()[1] & 0x38;
            bytes[4..10].fill(0xff);
            bytes[10..16].copy_from_slice(&ADDRESS);
            bytes[16..22].copy_from_slice(&ADDRESS);
            bytes[22] &= 0xf0;
            cases.write_all(&[u8::try_from(id).map_err(io::Error::other)?, index])?;
            cases.write_all(
                &u16::try_from(length)
                    .map_err(io::Error::other)?
                    .to_le_bytes(),
            )?;
            cases.write_all(&number.to_le_bytes())?;
            cases.write_all(&bytes[..length])?;
            let total = check(bip::protect(
                &mut keys,
                BINDING,
                op.identity(),
                &mut bytes,
                length,
                &mut out,
            ))?;
            out.0.write_all(&bytes[length..total])?;
        }
    }
    out.0.flush()
}
