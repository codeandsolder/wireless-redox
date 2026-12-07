// SPDX-License-Identifier: GPL-2.0-only
//! Read-only inspection of the original Wyse RAM firmware's CLC records.
use wireless_mt7925::{
    clc::{Clc, Country},
    eeprom::Encapsulation,
    firmware::{Patch, Ram},
};

fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn main() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let ram =
        std::fs::read(args.next().ok_or("RAM image path")?).map_err(|error| error.to_string())?;
    let patch =
        std::fs::read(args.next().ok_or("patch image path")?).map_err(|error| error.to_string())?;
    if args.next().is_some() {
        return Err("expected exactly two paths".into());
    }
    let ram = checked(Ram::parse(&ram))?;
    let _patch = checked(Patch::parse(&patch))?;
    let pl = checked(Country::new(*b"PL"))?;
    for selector in [0, 1] {
        let clc = checked(Clc::from_ram(
            ram,
            Encapsulation::from_hardware_type(selector),
        ))?
        .ok_or("CLC absent")?;
        for (index, table) in [clc.power, clc.extended].into_iter().enumerate() {
            let masks: Vec<_> = table
                .ok_or("power table absent")?
                .rules(pl)
                .map(wireless_mt7925::clc::PowerRule::channel_flags)
                .collect();
            println!("selector {selector}, table {index}, PL masks: {masks:?}");
            if masks != [2; 3] {
                return Err("unexpected PL power inventory".into());
            }
        }
        let blocked = clc.eht.ok_or("EHT table absent")?.blocks_eht(pl);
        let entry = checked(
            clc.regulatory
                .ok_or("signed country table absent")?
                .entry(pl),
        )?;
        println!(
            "selector {selector}: PL EHT blocked {blocked}, signed rules {}",
            entry.rules
        );
        if blocked || entry.rules != 6 {
            return Err("unexpected PL regulatory inventory".into());
        }
    }
    Ok(())
}
