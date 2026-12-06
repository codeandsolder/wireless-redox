//! Differential comparison with the extracted original Linux PHY reporting
//! and frame-duration functions. Exact rational rates are not Linux's rounded
//! or truncated reporting approximation.
use std::io::{self, BufRead};
use wireless_ieee80211::phy::{
    Allocation, Bandwidth, Cck, CckPreamble, Coding, DataField, Format, Guard, Ltf, Ofdm,
    PacketExtension, Preamble, Rate, Ru, ShortGi,
};

const WIDTHS: [Bandwidth; 5] = [
    Bandwidth::M20,
    Bandwidth::M40,
    Bandwidth::M80,
    Bandwidth::M160,
    Bandwidth::M320,
];
const HE_RUS: [Ru; 7] = [
    Ru::R26,
    Ru::R52,
    Ru::R106,
    Ru::R242,
    Ru::R484,
    Ru::R996,
    Ru::Two996,
];
const EHT_RUS: [Ru; 16] = [
    Ru::R26,
    Ru::R52,
    Ru::R52Plus26,
    Ru::R106,
    Ru::R106Plus26,
    Ru::R242,
    Ru::R484,
    Ru::R484Plus242,
    Ru::R996,
    Ru::R996Plus484,
    Ru::R996Plus484Plus242,
    Ru::Two996,
    Ru::Two996Plus484,
    Ru::Three996,
    Ru::Three996Plus484,
    Ru::Four996,
];
const GUARDS: [Guard; 3] = [Guard::Ns800, Guard::Ns1600, Guard::Ns3200];
const LEGACY: [Rate; 12] = [
    Rate::Cck(Cck::M1),
    Rate::Cck(Cck::M2),
    Rate::Cck(Cck::M5_5),
    Rate::Cck(Cck::M11),
    Rate::Ofdm(Ofdm::M6),
    Rate::Ofdm(Ofdm::M9),
    Rate::Ofdm(Ofdm::M12),
    Rate::Ofdm(Ofdm::M18),
    Rate::Ofdm(Ofdm::M24),
    Rate::Ofdm(Ofdm::M36),
    Rate::Ofdm(Ofdm::M48),
    Rate::Ofdm(Ofdm::M54),
];

fn get<T: Copy>(values: &[T], index: u32) -> Result<T, String> {
    values
        .get(index as usize)
        .copied()
        .ok_or_else(|| format!("bad index {index}"))
}

fn allocation(family: u32, width: u32, ru: u32) -> Result<Allocation, String> {
    if width == 5 {
        let rus: &[Ru] = if family == 2 { &HE_RUS } else { &EHT_RUS };
        Ok(Allocation::Ru(get(rus, ru)?))
    } else {
        Ok(Allocation::Full(get(&WIDTHS, width)?))
    }
}

fn decode(values: [u32; 7]) -> Result<Rate, String> {
    let [family, width, ru, mcs, nss, gi, dcm] = values;
    let mcs = u8::try_from(mcs).map_err(|e| e.to_string())?;
    let nss = u8::try_from(nss).map_err(|e| e.to_string())?;
    let short = if gi == 0 {
        ShortGi::Normal
    } else {
        ShortGi::Short
    };
    match family {
        0 => Ok(Rate::Ht {
            mcs,
            bandwidth: get(&WIDTHS, width)?,
            gi: short,
        }),
        1 => Ok(Rate::Vht {
            mcs,
            nss,
            bandwidth: get(&WIDTHS, width)?,
            gi: short,
        }),
        2 => Ok(Rate::He {
            mcs,
            nss,
            allocation: allocation(family, width, ru)?,
            gi: get(&GUARDS, gi)?,
            dcm: dcm != 0,
        }),
        3 => Ok(Rate::Eht {
            mcs,
            nss,
            allocation: allocation(family, width, ru)?,
            gi: get(&GUARDS, gi)?,
        }),
        _ => Err("unknown family".into()),
    }
}

#[derive(Default)]
struct Counts {
    checked: u32,
    different: u32,
    rejected: u32,
    c_accepted_rejected: u32,
    overflow: u32,
    small_ru: u32,
    maximum_delta: u32,
}

fn compare_rate(values: [u32; 8], counts: &mut [Counts; 4]) -> Result<(), String> {
    let [family, width, ru, mcs, nss, gi, dcm, linux] = values;
    let rate = decode([family, width, ru, mcs, nss, gi, dcm])?;
    let stats = counts.get_mut(family as usize).ok_or("bad family")?;
    let Ok(exact) = rate.kbps() else {
        stats.rejected += 1;
        if linux != 0 {
            stats.c_accepted_rejected += 1;
        }
        return Ok(());
    };
    let rounded = exact.round();
    if let Rate::Vht {
        mcs,
        nss,
        bandwidth,
        gi,
    } = rate
    {
        // Derive the original per-stream 100 kbps rounded report from
        // exact arithmetic, then check the original C's u32 operations.
        let long = Rate::Vht {
            mcs,
            nss,
            bandwidth,
            gi: ShortGi::Normal,
        }
        .kbps()
        .map_err(|e| format!("{e:?}"))?;
        let denominator = u64::from(long.denominator()) * u64::from(nss) * 100;
        let base = ((u64::from(long.numerator()) + denominator / 2) / denominator) * 100_000;
        let wide = base * u64::from(nss);
        let bits = u32::try_from(wide & u64::from(u32::MAX)).map_err(|e| e.to_string())?;
        let (reported, overflow) = if gi == ShortGi::Short {
            (
                (bits / 9).wrapping_mul(10),
                (u64::from(bits / 9) * 10) > u64::from(u32::MAX),
            )
        } else {
            (bits, false)
        };
        let report = reported.wrapping_add(50_000) / 100_000 * 100;
        if report != linux {
            return Err(format!(
                "{values:?}: expected original rounded VHT arithmetic {report}"
            ));
        }
        if overflow || wide > u64::from(u32::MAX) || reported > u32::MAX - 50_000 {
            stats.overflow += 1;
            return Ok(());
        }
    }
    let small_ru = matches!(
        rate,
        Rate::He {
            allocation: Allocation::Ru(Ru::R26 | Ru::R52 | Ru::R106),
            ..
        } | Rate::Eht {
            allocation: Allocation::Ru(
                Ru::R26 | Ru::R52 | Ru::R106 | Ru::R52Plus26 | Ru::R106Plus26
            ),
            ..
        }
    );
    // The pinned C 26/52/106-tone base tables use about 4/5 of the
    // standard's rate. This is a reporting discrepancy, not an instruction
    // to reduce the physical tone count or a real throughput estimate.
    let reference = if small_ru {
        stats.small_ru += 1;
        rounded * 4 / 5
    } else {
        rounded
    };
    let delta = rounded.abs_diff(linux);
    // HT is rounded to 100 kbps once; VHT rounds each spatial stream before
    // scaling and rounds again. HE/EHT use approximate fixed-point divisors
    // and rounded tone-group rates, then truncate to 100 kbps.
    let bound = match family {
        0 => 50,
        1 => 50 + 56 * nss,
        _ => 100 + rounded.div_ceil(1000),
    };
    if reference.abs_diff(linux) > bound || linux == 0 {
        return Err(format!(
            "{values:?}: {rate:?} exact {exact:?}, Linux {linux}, bound {bound}"
        ));
    }
    stats.checked += 1;
    stats.different += u32::from(delta != 0);
    stats.maximum_delta = stats.maximum_delta.max(delta);
    Ok(())
}

fn compare_duration(values: [u32; 4]) -> Result<(), String> {
    let [index, option, bytes, linux] = values;
    let rate = get(&LEGACY, index)?;
    let cck = matches!(rate, Rate::Cck(_));
    let format = if cck {
        Format::Cck(if option == 0 {
            CckPreamble::Long
        } else {
            CckPreamble::Short
        })
    } else {
        Format::Legacy
    };
    let preamble = Preamble {
        format,
        ltf: Ltf::None,
        signal_extension: !cck && option != 0,
        packet_extension: PacketExtension::None,
    };
    let field = DataField {
        coding: if cck { Coding::Uncoded } else { Coding::Bcc(1) },
        stbc: false,
        qualified_symbols: None,
    };
    let timing = rate
        .duration(bytes + 4, preamble, field)
        .map_err(|e| format!("{values:?}: {e:?}"))?;
    let sifs = if cck || option != 0 { 10 } else { 16 };
    if timing.total_ns().div_ceil(1000) + sifs != linux {
        return Err(format!("{values:?}: {timing:?}"));
    }
    Ok(())
}

fn linux_reference() -> Result<(), String> {
    let mut counts = [
        Counts::default(),
        Counts::default(),
        Counts::default(),
        Counts::default(),
    ];
    let mut durations = 0;
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let (kind, fields) = line.split_once(' ').ok_or("malformed oracle record")?;
        let values = fields
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        match kind {
            "R" => compare_rate(
                values.try_into().map_err(|_| "bad rate record")?,
                &mut counts,
            )?,
            "D" => {
                compare_duration(values.try_into().map_err(|_| "bad duration record")?)?;
                durations += 1;
            }
            _ => return Err("unknown record".into()),
        }
    }
    for ((name, total), stat) in [("HT", 128), ("VHT", 768), ("HE", 7392), ("EHT", 8064)]
        .into_iter()
        .zip(counts)
    {
        println!(
            "{name}: {} compared, {} rounded differences, max {} kbps, {} invalid ({} C accepted), {} Linux overflow cases, {} small-RU discrepancies",
            stat.checked,
            stat.different,
            stat.maximum_delta,
            stat.rejected,
            stat.c_accepted_rejected,
            stat.overflow,
            stat.small_ru
        );
        if stat.checked + stat.rejected + stat.overflow != total {
            return Err(format!("incomplete {name} rate corpus"));
        }
    }
    if durations != 23 * 4092 {
        return Err(format!("incomplete duration corpus: {durations}"));
    }
    println!("Matched {durations} original C legacy frame durations exactly.");
    Ok(())
}

const FIRMWARE_EHT_PD2: [Allocation; 11] = [
    Allocation::Full(Bandwidth::M20),
    Allocation::Full(Bandwidth::M40),
    Allocation::Ru(Ru::R484Plus242),
    Allocation::Full(Bandwidth::M80),
    Allocation::Ru(Ru::R996Plus484),
    Allocation::Ru(Ru::R996Plus484Plus242),
    Allocation::Full(Bandwidth::M160),
    Allocation::Ru(Ru::Two996Plus484),
    Allocation::Ru(Ru::Three996),
    Allocation::Ru(Ru::Three996Plus484),
    Allocation::Full(Bandwidth::M320),
];

const FIRMWARE_EHT_PD1: [Allocation; 5] = [
    Allocation::Full(Bandwidth::M20),
    Allocation::Full(Bandwidth::M40),
    Allocation::Full(Bandwidth::M80),
    Allocation::Full(Bandwidth::M160),
    Allocation::Full(Bandwidth::M320),
];

fn firmware_rate(group: u32, code: u32, guard: u32, eht: &[Allocation]) -> Result<Rate, String> {
    let nss = u8::try_from((code >> 5 & 7) + 1).map_err(|e| e.to_string())?;
    let mcs = u8::try_from(code & 31).map_err(|e| e.to_string())?;
    let short = if guard == 0 {
        ShortGi::Normal
    } else {
        ShortGi::Short
    };
    match group {
        // Actual recovered legacy order is descending CCK and OFDM rate
        // codes; use the independently defined standard rate identities.
        0 => Ok(Rate::Cck(get(
            &[Cck::M11, Cck::M5_5, Cck::M2, Cck::M1],
            code & 31,
        )?)),
        1 => Ok(Rate::Ofdm(get(
            &[
                Ofdm::M48,
                Ofdm::M24,
                Ofdm::M12,
                Ofdm::M6,
                Ofdm::M54,
                Ofdm::M36,
                Ofdm::M18,
                Ofdm::M9,
            ],
            code & 31,
        )?)),
        2..=3 => Ok(Rate::Ht {
            mcs: (nss - 1) * 8 + (mcs & 7),
            bandwidth: get(&WIDTHS, group - 2)?,
            gi: short,
        }),
        4..=7 => Ok(Rate::Vht {
            mcs,
            nss,
            bandwidth: get(&WIDTHS, group - 4)?,
            gi: short,
        }),
        8..=11 => Ok(Rate::He {
            mcs,
            nss,
            allocation: Allocation::Full(get(&WIDTHS, group - 8)?),
            gi: get(&GUARDS, guard)?,
            dcm: false,
        }),
        12..=22 => Ok(Rate::Eht {
            mcs,
            nss,
            allocation: get(eht, group - 12)?,
            gi: get(&GUARDS, guard)?,
        }),
        _ => Err(format!("unknown firmware group {group}")),
    }
}

#[derive(Default)]
struct FirmwareStats {
    rows: u32,
    qualified: u32,
    invalid: u32,
    rates: u32,
    max_delta: u32,
    discrepancies: u32,
    bits_discrepancies: u32,
}

fn audit_firmware_row(
    fields: &[&str],
    stats: &mut FirmwareStats,
    eht: &[Allocation],
) -> Result<(), String> {
    let [
        index,
        _,
        _,
        group,
        _,
        rate0,
        rate1,
        rate2,
        rate3,
        code,
        ndbps,
    ] = fields
    else {
        return Err("malformed firmware row".into());
    };
    let parse = |s: &str| s.parse::<u32>().map_err(|e| e.to_string());
    let group = parse(group)?;
    let code = u32::from_str_radix(code.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?;
    let nominal_kbps = [parse(rate0)?, parse(rate1)?, parse(rate2)?, parse(rate3)?];
    let rate = firmware_rate(group, code, 0, eht)?;
    stats.rows += 1;
    if rate.kbps().is_err() {
        stats.invalid += 1;
        return Ok(());
    }
    stats.qualified += 1;
    if group != 0 {
        let bits = rate.symbols().map_err(|e| format!("{e:?}"))?.bits();
        let actual = parse(ndbps)?;
        // These vendor integer fields can truncate or round the exact
        // rational value. Record every difference beyond that ambiguity.
        if actual < bits.numerator() / bits.denominator()
            || actual > bits.numerator().div_ceil(bits.denominator())
        {
            println!("row {index} group {group} code {code:#x}: N_DBPS {actual} vs {bits:?}");
            stats.bits_discrepancies += 1;
        }
    }
    let columns: &[(usize, u32)] = if group < 8 {
        &[(0, 0), (1, 1)]
    } else {
        &[(0, 0), (2, 1), (3, 2)]
    };
    for &(column, guard) in columns {
        let actual = nominal_kbps[column];
        if actual == 0 {
            return Err(format!("zero nominal rate row {index} column {column}"));
        }
        let expected = firmware_rate(group, code, guard, eht)?
            .kbps()
            .map_err(|e| format!("{e:?}"))?
            .round();
        let delta = actual.abs_diff(expected);
        stats.rates += 1;
        stats.max_delta = stats.max_delta.max(delta);
        if delta > 100 {
            stats.discrepancies += 1;
            println!(
                "row {index} group {group} code {code:#x} column {column}: {actual} vs {expected} kbps"
            );
        }
    }
    Ok(())
}

fn firmware_reference(eht: &[Allocation]) -> Result<(), String> {
    let mut stats = FirmwareStats::default();
    let mut lines = io::stdin().lock().lines();
    let header = lines
        .next()
        .ok_or("missing header")?
        .map_err(|e| e.to_string())?;
    if header
        != "index\traw0\traw1\tgroup\traw3\trate0_kbps\trate1_kbps\trate2_kbps\trate3_kbps\trate_code\traw_ndbps"
    {
        return Err("unknown firmware table format".into());
    }
    for line in lines.by_ref() {
        let line = line.map_err(|e| e.to_string())?;
        audit_firmware_row(&line.split('\t').collect::<Vec<_>>(), &mut stats, eht)?;
    }
    drop(lines);
    if usize::try_from(stats.rows).map_err(|e| e.to_string())? != 252 + 32 * eht.len() {
        return Err(format!("unexpected firmware row count {}", stats.rows));
    }
    println!(
        "Firmware: {} rows, {} standard arithmetic qualified, {} invalid/vendor-only, {} rate comparisons, {} discrepancies >100 kbps (max {}), {} N_DBPS discrepancies",
        stats.rows,
        stats.qualified,
        stats.invalid,
        stats.rates,
        stats.discrepancies,
        stats.max_delta,
        stats.bits_discrepancies
    );
    Ok(())
}

fn main() -> Result<(), String> {
    match std::env::args().nth(1).as_deref() {
        None => linux_reference(),
        Some("--firmware-pd1") => firmware_reference(&FIRMWARE_EHT_PD1),
        Some("--firmware-pd2") => firmware_reference(&FIRMWARE_EHT_PD2),
        Some(_) => Err("unknown mode".into()),
    }
}
