// SPDX-License-Identifier: GPL-2.0-only
//! Differential stream for the pinned native `PCIe` MAC descriptor encoder.
use std::io::{self, Write};
use wireless_ieee80211::scatter::Span;
use wireless_mt7925::mac_tx::{
    Descriptor, Flags, Format, Link, Protection, Queue, Request, Timing,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for id in 0..=u16::MAX {
        let kind = id & 7;
        let ac = ((id >> 3) & 3) as u8;
        let tid = ((id >> 5) & 0xf) as u8;
        let policy = (id >> 9) & 0xf;
        let group = id & (1 << 13) != 0;
        let special = id & (1 << 15) != 0;
        let ethernet = kind < 2;
        let mut bytes = [0; 64];
        let mut len = 40;
        if ethernet {
            bytes[12] = if kind == 0 { 8 } else { 0 };
            bytes[13] = if kind == 0 { 0 } else { 100 };
        } else {
            let fc = [0_u16, 0, 0x0008, 0x8388, 0x0080, 0x00d0, 0x00c0, 0x0084][usize::from(kind)];
            bytes[..2].copy_from_slice(&fc.to_le_bytes());
            bytes[4] = u8::from(group);
            bytes[22..24].copy_from_slice(&0xabcd_u16.to_le_bytes());
            if kind == 5 {
                bytes[24] = 3;
            }
            if kind == 7 {
                bytes[18..20].copy_from_slice(&0x3450_u16.to_le_bytes());
                len = 20;
            }
        }
        let mut flags = Flags::NONE;
        for (enabled, flag) in [
            (policy & 1 != 0, Flags::AMSDU),
            (policy & 2 != 0, Flags::NO_ACK),
            (policy & 4 != 0, Flags::MIN_RATE),
            (policy & 8 != 0 && !ethernet, Flags::INJECTED),
        ] {
            if enabled {
                flags = flags.with(flag);
            }
        }
        let request = Request {
            wlan: id & 0xfff,
            link: (id & (1 << 14) != 0).then_some(Link {
                own_mac: ((id >> 4) & 0x3f) as u8,
                wmm: ((id >> 6) & 3) as u8,
                band: match (id >> 8) & 3 {
                    3 => None,
                    band => Some(u8::try_from(band)?),
                },
                mld: id & 8 != 0,
                basic_rate: 14,
                multicast_rate: Some(19),
                beacon_rate: Some(23),
            }),
            queue: match (special, kind) {
                (true, 4) => Queue::Beacon,
                (true, 5) => Queue::Discovery,
                (true, _) => Queue::Alternate,
                _ => Queue::Access(ac),
            },
            format: if ethernet {
                Format::Ethernet { qos: kind == 0 }
            } else {
                Format::Native
            },
            tid,
            pid: ((id >> 7) & 0xff) as u8,
            protection: if policy & 4 == 0 {
                Protection::None
            } else if group && matches!(kind, 5 | 6) {
                Protection::BipCmac
            } else {
                Protection::Encrypt
            },
            flags,
            timing: Timing::Normal,
        };
        let txd = Descriptor::encode(Span::linear(&bytes[..len]), request)
            .map_err(|error| format!("{id}: {error:?}"))?;
        out.write_all(&txd.bytes())?;
    }
    out.flush()?;
    Ok(())
}
