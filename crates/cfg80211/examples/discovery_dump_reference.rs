// SPDX-License-Identifier: GPL-2.0-only
//! Native decoder and registry selection transcript compared with original C.
#[path = "../tests/discovery_dump/fixture.rs"]
mod fixture;

use fixture::{NS, NS2, Selectors, Test, inventory, prepare};
use std::io::{self, Write};
use wireless_cfg80211::{
    dispatch::{DumpFilter, Operation},
    inventory::{Namespace, Profile, Registry},
    nl80211::uapi as u,
};

const PHY: [u32; 11] = [
    0,
    1,
    2,
    3,
    4,
    7,
    42,
    i32::MAX as u32 - 1,
    i32::MAX as u32,
    0x8000_0000,
    u32::MAX,
];
const IFINDEX: [u32; 10] = [0, 1, 10, 11, 12, 13, 14, 15, 99, u32::MAX];
const LOW: [u32; 3] = [0, 1, u32::MAX];

fn selected(
    reg: &Registry<'_, Profile<'static>>,
    ns: Namespace,
    filter: DumpFilter,
    interface: bool,
) -> Vec<u32> {
    if interface {
        reg.visible_interfaces(ns)
            .filter(|v| filter.matches(v.id.wiphy().index()))
            .map(|v| u32::from(v.spec.address[5]))
            .collect()
    } else {
        reg.visible_wiphys(ns)
            .filter(|id| filter.matches(id.index()))
            .map(wireless_cfg80211::inventory::WiphyId::index)
            .collect()
    }
}

fn records(out: &mut impl Write, error: i32, records: &[u32]) -> io::Result<()> {
    write!(out, " {error}:{}:", records.len())?;
    for (i, id) in records.iter().enumerate() {
        if i != 0 {
            write!(out, ",")?;
        }
        write!(out, "{id}")?;
    }
    Ok(())
}

fn line(
    out: &mut impl Write,
    reg: &Registry<'_, Profile<'static>>,
    ns: Namespace,
    selectors: Selectors,
) -> Test {
    let bytes = selectors.message(u::NL80211_CMD_GET_WIPHY)?;
    let (error, split, phy) = match prepare(reg, ns, &bytes, true) {
        Ok(cmd) => {
            let Operation::DumpWiphy { filter, split } = cmd.operation else {
                return Err("unexpected PHY operation".into());
            };
            (0, split, selected(reg, ns, filter, false))
        }
        Err(e) => (e.linux(), false, Vec::new()),
    };
    write!(out, "{error} {}", u8::from(split)).map_err(|e| e.to_string())?;
    records(out, error, &phy).map_err(|e| e.to_string())?;
    let bytes = selectors.message(u::NL80211_CMD_GET_INTERFACE)?;
    let (error, interfaces) = match prepare(reg, ns, &bytes, true) {
        Ok(cmd) => {
            let Operation::DumpInterfaces(filter) = cmd.operation else {
                return Err("unexpected interface operation".into());
            };
            (0, selected(reg, ns, filter, true))
        }
        Err(e) => (e.linux(), Vec::new()),
    };
    // The C oracle exercises three independent page capacities. Every
    // complete traversal must expose the same selected inventory.
    for _ in 1..=3 {
        records(out, error, &interfaces).map_err(|e| e.to_string())?;
    }
    writeln!(out).map_err(|e| e.to_string())
}

fn main() -> Test {
    let mut authority = inventory()?;
    let reg = authority.registry();
    let mut out = io::BufWriter::new(io::stdout().lock());
    for (n, ns) in [NS, NS2].into_iter().enumerate() {
        for (p, wiphy) in core::iter::once(None)
            .chain(PHY.into_iter().map(Some))
            .enumerate()
        {
            for (w, wdev_phy) in core::iter::once(None)
                .chain(PHY.into_iter().map(Some))
                .enumerate()
            {
                let lows = if wdev_phy.is_some() {
                    LOW.as_slice()
                } else {
                    &LOW[..1]
                };
                for (l, low) in lows.iter().enumerate() {
                    let wdev = wdev_phy.map(|high| (u64::from(high) << 32) | u64::from(*low));
                    for (i, ifindex) in core::iter::once(None)
                        .chain(IFINDEX.into_iter().map(Some))
                        .enumerate()
                    {
                        for split in [false, true] {
                            for malformed in [false, true] {
                                write!(
                                    out,
                                    "{n} {p} {w} {l} {i} {} {} ",
                                    u8::from(split),
                                    u8::from(malformed)
                                )
                                .map_err(|e| e.to_string())?;
                                line(
                                    &mut out,
                                    &reg,
                                    ns,
                                    Selectors {
                                        wiphy,
                                        wdev,
                                        ifindex,
                                        split,
                                        malformed,
                                    },
                                )?;
                            }
                        }
                    }
                }
            }
        }
    }
    out.flush().map_err(|e| e.to_string())
}
