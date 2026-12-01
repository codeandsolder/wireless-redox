// SPDX-License-Identifier: GPL-2.0-only
//! Compare firmware wire layout and service maps to original C helpers.

use std::io::{self, Write};
use wireless_ath12k::{htc, wmi};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

fn print_map(out: &mut impl Write, map: &wmi::Services) -> io::Result<()> {
    for service in map.iter() {
        write!(out, "{service},")?;
    }
    writeln!(out)
}

fn segment(offset: u32, words: [u32; 4]) -> io::Result<wmi::Services> {
    let mut bytes = [0u8; 28];
    bytes[0] = 3;
    let mut payload = [0u8; 20];
    payload[..4].copy_from_slice(&offset.to_le_bytes());
    for (slot, word) in payload[4..].as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *slot = word.to_le_bytes();
    }
    wmi::Tlv {
        tag: wmi::Tag::SERVICE_AVAILABLE,
        value: &payload,
    }
    .write(&mut bytes[4..])
    .map_err(error)?;
    let mut map = wmi::Services::default();
    map.service_available(wmi::Message::parse(&bytes).map_err(error)?)
        .map_err(error)?;
    Ok(map)
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    writeln!(
        out,
        "{} {} {} 128 256 {} {}",
        wmi::Tag::ARRAY_U32.0,
        wmi::Tag::SERVICE_READY.0,
        wmi::Tag::SERVICE_AVAILABLE.0,
        wmi::SERVICE_LIMIT,
        wmi::ETH_OFFLOAD
    )?;
    for eid in 0..htc::ENDPOINT_COUNT {
        let endpoint = htc::Endpoint::new(eid).ok_or_else(|| error(eid))?;
        for len in 0..=htc::MAX_PAYLOAD {
            for flow in [false, true] {
                let [h0, h1, h2, h3, c0, c1, c2, c3] = htc::Header::tx(endpoint, len, 0x82, flow)
                    .map_err(error)?
                    .to_wire();
                writeln!(
                    out,
                    "{:08x} {:08x}",
                    u32::from_le_bytes([h0, h1, h2, h3]),
                    u32::from_le_bytes([c0, c1, c2, c3])
                )?;
            }
        }
    }
    let payload = vec![0; usize::from(u16::MAX)];
    let mut buffer = vec![0; 4 + payload.len()];
    for raw in 0..=u16::MAX {
        let len = u16::MAX - raw;
        let bytes = wmi::Tlv {
            tag: wmi::Tag(raw),
            value: &payload[..usize::from(len)],
        }
        .write(&mut buffer)
        .map_err(error)?;
        let header = *bytes.first_chunk::<4>().ok_or_else(|| error("header"))?;
        let decoded = wmi::Tlvs::parse(bytes)
            .map_err(error)?
            .iter()
            .next()
            .ok_or_else(|| error("TLV"))?;
        writeln!(
            out,
            "{:08x} {} {}",
            u32::from_le_bytes(header),
            decoded.tag.0,
            decoded.value.len()
        )?;
    }
    for service in 0u16..128 {
        let mut bytes = [0xff; 128];
        for word in bytes.as_chunks_mut::<4>().0 {
            word[0] = 0xf0;
        }
        bytes[usize::from(service / 4) * 4] |= 1 << (service % 4);
        let mut map = wmi::Services::default();
        map.add_base(&bytes).map_err(error)?;
        print_map(&mut out, &map)?;
    }
    for offset in 128..=u32::from(wmi::SERVICE_LIMIT) + 1 {
        for bit in 0..128 {
            let mut words = [0; 4];
            words[bit / 32] = 1 << (bit % 32);
            print_map(&mut out, &segment(offset, words)?)?;
        }
        print_map(
            &mut out,
            &segment(offset, [0xaabb_ccdd, 0x0123_4567, 0xfedc_ba98, u32::MAX])?,
        )?;
    }
    out.flush()
}
