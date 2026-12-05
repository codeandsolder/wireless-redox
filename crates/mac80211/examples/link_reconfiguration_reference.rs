// SPDX-License-Identifier: GPL-2.0-only
//! Compare exact geometry and mask checks against extracted original C.
use std::io::{BufWriter, Write, stdout};
use wireless_mac80211::{
    link_reconfiguration::wire::{self, change_masks_ok, common_size_ok, profile_size_ok},
    mlme::topology::LINK_COUNT,
};

fn geometry(out: &mut impl Write) -> std::io::Result<()> {
    for control in 0..=u16::MAX {
        let mut data = [0; 18];
        data[..2].copy_from_slice(&control.to_le_bytes());
        write!(out, "G {control}")?;
        for len in 0..=data.len() {
            let mut common = 0_u32;
            let mut profile = 0_u32;
            for info in 0_u8..=18 {
                data[2] = info;
                common |= u32::from(common_size_ok(&data[..len])) << info;
                profile |= u32::from(profile_size_ok(&data[..len])) << info;
            }
            write!(out, " {common:05x}:{profile:05x}")?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let mut out = BufWriter::new(stdout().lock());
    writeln!(
        out,
        "U {} {} {} {} {} {}",
        wire::NL80211_ASSOC_MLO_RECONF,
        wire::CATEGORY,
        wire::REQUEST,
        wire::RESPONSE,
        wire::EXTENSION,
        LINK_COUNT
    )?;
    geometry(&mut out)?;
    for valid in 0..32 {
        for add in 0..32 {
            for remove in 0..32 {
                writeln!(
                    out,
                    "M {valid} {add} {remove} {}",
                    u8::from(change_masks_ok(valid, add, remove))
                )?;
            }
        }
    }
    out.flush()
}
