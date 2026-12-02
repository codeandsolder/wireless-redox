// SPDX-License-Identifier: GPL-2.0-only
//! Differential stream for original MT7925 reverse translation and IV restore.
use std::io::{self, Write};
use wireless_mt7925::{
    mac_rx,
    rx_normalize::{Context, Plan},
};

const CONTEXT: Context = Context {
    local: [2, 1, 2, 3, 4, 5],
    peer: [4, 6, 7, 8, 9, 10],
    bssid: [6, 11, 12, 13, 14, 15],
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for id in 0..4096_u16 {
        let key = (id >> 7) & 3;
        let iv = id & (1 << 9) != 0;
        let pad = (id >> 10) & 3;
        let body = 8 + pad * 7;
        let control = [0x0008_u16, 0x0088, 0x8088, 0x8098][usize::from((id >> 2) & 3)]
            | ((id & 3) << 8)
            | 0x0400
            | if iv { 0x4000 } else { 0 };
        let protocol = [
            0x0800_u16, 0x86dd, 0x80f3, 0x8137, 0x88a8, 0x05ff, 0, 0x0600,
        ][usize::from((id >> 4) & 7)];
        let sequence = ((u32::from(id) * 17) & 4095) << 4;
        let qos = id ^ 0x7654;
        let ht = 0x1234_5678 ^ u32::from(id);
        let mut bytes = Vec::new();
        let base = [
            2_u32 << 27,
            (1 << 19) | (u32::from(iv) << 16) | (u32::from(key) << 21),
            (1 << 7) | ((u32::from(iv) * 4) << 16) | (u32::from(iv) << 27) | (u32::from(pad) << 13),
            (1 << 16) | (36 << 8),
            0,
            0,
            0,
            0,
            u32::from(control),
            0,
            sequence | (u32::from(qos) << 16),
            ht,
        ];
        bytes.extend(base.into_iter().flat_map(u32::to_le_bytes));
        if iv {
            for n in 1..=6 {
                bytes.push(id.wrapping_add(n).to_le_bytes()[0]);
            }
            bytes.extend([0; 10]);
        }
        bytes.resize(bytes.len() + usize::from(2 * pad), 0);
        bytes.extend([8, 21, 22, 23, 24, 25, 10, 31, 32, 33, 34, 35]);
        bytes.extend(protocol.to_be_bytes());
        for n in 0..body {
            bytes.push(id.wrapping_add(n).to_le_bytes()[0]);
        }
        let fragments = bytes.chunks(usize::from(id % 23 + 1));
        let metadata =
            mac_rx::parse(fragments.clone()).map_err(|error| format!("{id}: {error:?}"))?;
        let plan = Plan::build(&metadata, fragments.clone(), Some(CONTEXT))
            .map_err(|error| format!("{id}: {error:?}"))?;
        out.write_all(&u16::try_from(plan.len())?.to_le_bytes())?;
        for chunk in plan
            .chunks(fragments)
            .map_err(|error| format!("{id}: {error:?}"))?
        {
            out.write_all(chunk)?;
        }
    }
    out.flush()?;
    Ok(())
}
