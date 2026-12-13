// SPDX-License-Identifier: GPL-2.0-only
//! Identity-bound static dispatch evidence, not a live ownership witness.

use super::{RAM_BASE, RAM_SHA, RAM_SIZE, from_archive, report, rf_band};
use crate::identity::{invalid, read, text, verify_hash};
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::Path,
};

struct Region {
    bytes: Vec<u8>,
    base: u32,
}

impl Region {
    fn open(root: &Path, name: &str, base: u32, length: usize, hash: &str) -> io::Result<Self> {
        let bytes = read(&root.join(name))?;
        require(bytes.len() == length, "incorrect capture extent")?;
        verify_hash(&bytes, hash, name)?;
        Ok(Self { bytes, base })
    }

    fn extent(&self, address: u32, length: usize) -> io::Result<&[u8]> {
        let start = address
            .checked_sub(self.base)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| invalid("unmapped capture address"))?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| invalid("capture extent overflow"))?;
        self.bytes
            .get(start..end)
            .ok_or_else(|| invalid("unmapped capture extent"))
    }

    fn words<const N: usize>(&self, address: u32) -> io::Result<[u32; N]> {
        let mut words = [0; N];
        for (slot, bytes) in words
            .iter_mut()
            .zip(self.extent(address, N * 4)?.as_chunks::<4>().0)
        {
            *slot = u32::from_le_bytes(*bytes);
        }
        Ok(words)
    }

    fn word(&self, address: u32) -> io::Result<u32> {
        Ok(self.words::<1>(address)?[0])
    }

    fn byte(&self, address: u32) -> io::Result<u8> {
        Ok(self.extent(address, 1)?[0])
    }
}

fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

fn name(raw: &[u8]) -> io::Result<&str> {
    let end = raw
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| invalid("missing name terminator"))?;
    require(
        end != 0 && raw[..end].is_ascii() && raw[end..].iter().all(|&b| b == 0),
        "invalid diagnostic name",
    )?;
    text(&raw[..end])
}

fn code_bytes(code: &Region, address: u32, length: usize, out: &mut impl Write) -> io::Result<()> {
    for byte in code.extent(address, length)? {
        write!(out, "{byte:02x}")?;
    }
    writeln!(out)
}

fn dispatch(ram: &Region, code: &Region, out: &mut impl Write) -> io::Result<()> {
    let expected = [
        ("hminfo", 0x0222_8ec0, 0xe004_0e02),
        ("ThermalProtAband", 0x0222_90a0, 0xe002_d1ac),
        ("ThermalProtGband", 0x0222_90c8, 0xe002_d1ac),
    ];
    let mut names = BTreeSet::new();
    let mut found = BTreeSet::new();
    for address in (0x0222_8600..0x0222_9280).step_by(40) {
        let key = name(ram.extent(address, 32)?)?;
        names.insert(key);
        if let Some(&(_, entry, target)) = expected.iter().find(|row| row.0 == key) {
            require(
                address == entry
                    && ram.words::<2>(address + 32)? == [target, 1]
                    && found.insert(key),
                "incorrect or ambiguous diagnostic dispatch",
            )?;
            write!(out, "dispatch\t{key}\t{entry:08x}\t{target:08x}\t1\t")?;
            code_bytes(code, target, 8, out)?;
        }
    }
    require(found.len() == expected.len(), "missing diagnostic dispatch")?;
    writeln!(out, "dispatch_table\t80\t{}", names.len())?;
    for (key, address, fields) in [
        ("KeepFullPwr", 0x0222_9384, [2, 0x0222_de00, 1, 0, 1]),
        (
            "HmAlg2gAirTimeRatio",
            0x0222_b264,
            [2, 0x0222_1c57, 1, 0, 255],
        ),
        (
            "HmAlg5gAirTimeRatio",
            0x0222_b298,
            [2, 0x0222_1c58, 1, 0, 255],
        ),
        (
            "HmAlg6gAirTimeRatio",
            0x0222_b2cc,
            [2, 0x0222_1c59, 1, 0, 255],
        ),
    ] {
        require(
            name(ram.extent(address, 32)?)? == key && ram.words::<5>(address + 32)? == fields,
            "configuration descriptor differs",
        )?;
        writeln!(
            out,
            "config\t{key}\t{address:08x}\t{fields:08x?}\t{}",
            ram.byte(fields[1])?
        )?;
    }
    let targets = ram.words::<5>(0x0221_5c74)?;
    require(
        targets
            == [
                0xe004_0e62,
                0xe004_0f3c,
                0xe004_1036,
                0xe004_1096,
                0xe004_1146,
            ],
        "selector table differs",
    )?;
    for (index, address) in targets.into_iter().enumerate() {
        write!(out, "selector\t{index}\t{address:08x}\t")?;
        code_bytes(code, address, 8, out)?;
    }
    write!(out, "response_tail\t")?;
    code_bytes(code, 0xe004_102c, 10, out)?;
    Ok(())
}

fn pp16(code: &Region, rom: &Region, address: u32) -> io::Result<u32> {
    let half = u32::from(u16::from_le_bytes(
        code.extent(address, 2)?
            .try_into()
            .map_err(|_| invalid("PP16 extent"))?,
    ));
    require(half & 0xf003 == 0xa002, "not a captured PP16 instruction")?;
    let offset = ((half >> 8 & 1) << 11)
        | ((half >> 7 & 1) << 10)
        | ((half >> 3 & 1) << 9)
        | ((half >> 9 & 1) << 8)
        | ((half >> 5 & 3) << 6)
        | ((half >> 2 & 1) << 5)
        | ((half >> 10 & 3) << 3)
        | ((half >> 4 & 1) << 2);
    require(offset / 4 < 1005, "PP16 index outside captured dictionary")?;
    rom.word(rom.base + 0x11_71e8 + offset)
}

fn immediate(lui: u32, addi: u32) -> io::Result<u32> {
    require(
        lui & 0x7f == 0x37 && addi & 0x707f == 0x13,
        "expected LUI/ADDI",
    )?;
    let value = addi >> 20;
    Ok((lui & 0xffff_f000).wrapping_add((value ^ 0x800).wrapping_sub(0x800)))
}

fn selectors(ram: &Region, code: &Region, rom: &Region, out: &mut impl Write) -> io::Result<()> {
    for (upper, lower, compressed, band, expected) in [
        (0xe004_0dda, 0xe004_0ddc, true, 0, 2_407_000),
        (0xe004_0dcc, 0xe004_0de2, true, 1, 5_000_000),
        (0xe004_0dcc, 0xe004_0dce, false, 1, 5_002_500),
        (0xe004_0dec, 0xe004_0dee, true, 2, 5_950_000),
    ] {
        let addi = if compressed {
            pp16(code, rom, lower)?
        } else {
            code.word(lower)?
        };
        let raw = immediate(pp16(code, rom, upper)?, addi)?;
        require(raw == expected, "RF discriminator differs")?;
        require(rf_band(raw) == Some(band), "RF band differs")?;
        writeln!(out, "rf_selector\t{raw}\t{band}")?;
    }
    write!(out, "rf_instructions\t")?;
    code_bytes(code, 0xe004_0dcc, 0x36, out)?;
    let format = b"WlanIdx = %d, RfBand = %d, IsLongRange = %d \n\0";
    require(
        ram.extent(0x0221_59cc, format.len())? == format,
        "station format differs",
    )
}

fn state_tables(ram: &Region, code: &Region, out: &mut impl Write) -> io::Result<()> {
    for index in 0..7 {
        let words = ram.words::<3>(0x0221_5e88 + 12 * index)?;
        match index {
            2 => require(words == [0xe004_5042, 0xe004_4f84, 0], "state 2 differs")?,
            4 => require(
                words == [0xe004_42b8, 0xe004_4d94, 0xe004_4230],
                "state 4 differs",
            )?,
            _ => {}
        }
        writeln!(out, "state\t{index}\t{words:08x?}")?;
    }
    for (table, event, state, expected) in [
        (0x0221_5de0, 2, 2, 0xe004_4fa6),
        (0x0221_5d90, 6, 4, 0xe004_4e32),
    ] {
        let target = ram.word(table + event * 4)?;
        require(target == expected, "event dispatch differs")?;
        write!(out, "state_event\t{state}\t{event}\t{target:08x}\t")?;
        code_bytes(code, target, 8, out)?;
    }
    Ok(())
}

fn lists(ram: &Region, out: &mut impl Write) -> io::Result<()> {
    for (index, root) in ram.words::<2>(0x0223_0104)?.into_iter().enumerate() {
        if root == 0 {
            writeln!(out, "radio\t{index}\tabsent")?;
            continue;
        }
        let other = root
            .checked_add(0x2ac)
            .ok_or_else(|| invalid("radio offset overflow"))?;
        let primary = ram.words::<2>(root)?;
        let secondary = ram.words::<2>(other)?;
        writeln!(
            out,
            "radio\t{index}\t{root:08x}\t{primary:08x?}\t{secondary:08x?}"
        )?;
    }
    let head = 0x0223_0e8c;
    let [mut current, tail] = ram.words::<2>(head)?;
    let mut previous = head;
    let mut linked = BTreeSet::new();
    while current != head {
        require(
            current % 4 == 0 && linked.insert(current),
            "invalid timer list node",
        )?;
        let [following, preceding] = ram.words::<2>(current)?;
        require(preceding == previous, "invalid timer backlink")?;
        previous = current;
        current = following;
    }
    require(previous == tail, "invalid timer tail")?;
    writeln!(
        out,
        "timer_list\t{head:08x}\t{}\t{}\t{}",
        linked.len(),
        linked.contains(&0x0224_9cf8),
        linked.contains(&0x0224_9d14)
    )?;
    writeln!(
        out,
        "hmlo_gates\t{}\t{}\t{}\t{}",
        ram.byte(0x0222_ff05)?,
        ram.byte(0x0222_de73)?,
        ram.byte(0x0222_de74)?,
        ram.byte(0x0222_ff06)?
    )
}

pub(super) fn run(root: &Path, out: &mut impl Write) -> io::Result<()> {
    let ram = Region::open(root, "02200000.bin", RAM_BASE, RAM_SIZE, RAM_SHA)?;
    let code = Region::open(
        root,
        "e0000000.bin",
        0xe000_0000,
        0xb8000,
        "57ededf01a7695f8dd43184387b46e63b98b8026760c65ded267a51769543c03",
    )?;
    let rom = Region::open(
        root,
        "00800000-rom.bin",
        0x0080_0000,
        0x0012_0000,
        "a2a89e1c125a253ff380f067b055c238e3c67eff6b59ceb6c10b487faa4abac3",
    )?;
    writeln!(
        out,
        "hmlo-contract-v1\tsource\toriginal_archive\townership_qualified\tfalse"
    )?;
    dispatch(&ram, &code, out)?;
    selectors(&ram, &code, &rom, out)?;
    state_tables(&ram, &code, out)?;
    lists(&ram, out)?;
    report::view(&from_archive(&ram.bytes)?.describe()?, out)
}
