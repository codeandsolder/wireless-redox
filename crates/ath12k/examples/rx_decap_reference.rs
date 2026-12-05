// SPDX-License-Identifier: GPL-2.0-only
//! Compare the complete Ethernet output after original RX normalization.
use std::{
    env,
    fs::File,
    io::{self, BufWriter, Write},
};
use wireless_ath12k::{
    rx_compact::{self, Metadata},
    rx_decap::{self, Admission},
};
use wireless_ieee80211::{
    frame::{Frame, FrameControl},
    msdu::{BRIDGE_TUNNEL, RFC1042},
    scatter::Span,
};
use wireless_mac80211::{rx_data::Role, rx_fragments::raw::Cipher};

fn invalid(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}
const fn random(state: &mut u64) -> u8 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    state.to_le_bytes()[0]
}

fn header_bytes(fc: u16, ds: u16, state: &mut u64) -> io::Result<([u8; 36], usize)> {
    let mut header = [0u8; 36];
    header[..2].copy_from_slice(&fc.to_le_bytes());
    for (index, address) in header[4..22].as_chunks_mut::<6>().0.iter_mut().enumerate() {
        address[0] = 2;
        address[1] = u8::try_from(index).map_err(invalid)? + 1;
        for byte in &mut address[2..] {
            *byte = random(state);
        }
    }
    header[22..24].copy_from_slice(&0x1230u16.to_le_bytes());
    if ds == 3 {
        header[24..30].copy_from_slice(&[2, 4, 5, 6, 7, 8]);
    }
    let qos_offset = if ds == 3 { 30 } else { 24 };
    header[qos_offset] = 7;
    Ok((header, qos_offset))
}

fn trace(
    case: u16,
    state: &mut u64,
    input: &mut impl Write,
    output: &mut impl Write,
) -> io::Result<()> {
    let format = case.to_le_bytes()[0] & 1;
    let ds = (case >> 1) & 3;
    let cipher_code = [7, 2, 4, 6, 8, 9, 10][usize::from((case >> 3) % 7)];
    let cipher = rx_compact::cipher(cipher_code).ok_or_else(|| invalid("cipher"))?;
    let fc = 0x0088 | (ds << 8) | (u16::from(cipher != Cipher::Open) << 14) | ((case & 64) << 9);
    let (header, qos_offset) = header_bytes(fc, ds, state)?;
    let header_len = FrameControl::from_wire(fc.to_le_bytes()).fixed_header_len();
    let role = if ds == 1 {
        Role::AccessPoint
    } else {
        Role::Station
    };
    let frame = Frame::parse(&header[..header_len]).map_err(invalid)?;
    let addresses = frame.addresses().ok_or_else(|| invalid("addresses"))?;
    let mut raw = Vec::new();
    if format == 0 {
        raw.extend_from_slice(&header[..header_len]);
        raw.resize(raw.len() + cipher.iv(), 0xa5);
    } else {
        let mut native = header;
        native[0] &= !0x80;
        native[1] &= !0x80;
        raw.extend_from_slice(&native[..qos_offset]);
    }
    let prefix = match (case >> 7) % 4 {
        1 => BRIDGE_TUNNEL,
        2 => [0xaa, 0xaa, 3, 0, 0, 1],
        _ => RFC1042,
    };
    let protocol = [0x0800u16, 0x86dd, 0x80f3, 0x8137, 0x888e][usize::from((case >> 9) % 5)];
    raw.extend_from_slice(&prefix);
    raw.extend_from_slice(&protocol.to_be_bytes());
    let payload_length = usize::from(case >> 5) % 1024;
    for _ in 0..payload_length {
        raw.push(random(state));
    }
    if format == 0 {
        raw.resize(
            raw.len() + cipher.trailer() + if cipher == Cipher::TkipMichael { 8 } else { 0 },
            0x5a,
        );
    }
    let length = u16::try_from(raw.len()).map_err(invalid)?;
    input.write_all(&[format, cipher_code])?;
    input.write_all(&length.to_le_bytes())?;
    input.write_all(&raw)?;
    let mut desc = [0u8; 128];
    let flags = (7u16 << 3) | (3 << 12) | ((ds & 1) << 2) | ((ds & 2) << 13);
    desc[10..12].copy_from_slice(&flags.to_le_bytes());
    desc[16..20].copy_from_slice(&u32::from(length).to_le_bytes());
    desc[20..24].copy_from_slice(&(u32::from(format) << 8).to_le_bytes());
    desc[47] = 128;
    desc[68..72].copy_from_slice(&(u32::from(cipher_code) << 2).to_le_bytes());
    desc[82..84].copy_from_slice(&123u16.to_le_bytes());
    desc[84..88].copy_from_slice(&((0x123u32 << 20) | 0x2ff).to_le_bytes());
    desc[96..120].copy_from_slice(&header[..24]);
    if ds == 3 {
        desc[120..126].copy_from_slice(&header[24..30]);
    }
    desc[126..128].copy_from_slice(&header[qos_offset..qos_offset + 2]);
    let metadata = Metadata::decode(&desc, &desc).map_err(invalid)?;
    let admission = Admission {
        peer_id: 123,
        transmitter: addresses.transmitter,
        role,
        local: [2, 0, 0, 0, 0, 0],
        four_address: ds == 3,
        direct_link_peer: false,
        port: wireless_mac80211::rx_data::Port {
            authorized: true,
            protocol: 0x888e,
        },
        verified_cipher: cipher,
    };
    let split = usize::from(case) % (raw.len() + 1);
    let slices = [&raw[..split], &raw[split..]];
    let span = Span::new(&slices).map_err(invalid)?;
    let mut frames = rx_decap::normalize_verified(metadata, span, admission)
        .map_err(invalid)?
        .deliveries(wireless_mac80211::rx_data::AggregateFormat::Plain)
        .map_err(invalid)?;
    let wireless_mac80211::rx_data::DeliveryFrame::Ethernet(frame) = frames
        .next()
        .ok_or_else(|| invalid("missing Ethernet"))?
        .map_err(invalid)?
    else {
        return Err(invalid("unexpected mesh"));
    };
    let ethernet = frame.header;
    let body = frame.payload;
    output.write_all(
        &u16::try_from(14 + body.len())
            .map_err(invalid)?
            .to_le_bytes(),
    )?;
    output.write_all(&ethernet.to_wire())?;
    for chunk in body.chunks() {
        output.write_all(chunk)?;
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let path = env::args_os().nth(1).ok_or_else(|| invalid("input path"))?;
    let mut input = BufWriter::new(File::create(path)?);
    let mut output = BufWriter::new(io::stdout().lock());
    let mut state = 0x9e37_79b9_7f4a_7c15;
    for case in 0..32768 {
        trace(case, &mut state, &mut input, &mut output)?;
    }
    input.flush()?;
    output.flush()
}
