// SPDX-License-Identifier: GPL-2.0-only
//! Read-only qualification helper for a deployed ARM64 FIT and its PREL32
//! kernel exports. This checks concrete module dependencies, not runtime
//! structure compatibility or permission to load the module.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Write},
};

type Result<T> = std::result::Result<T, String>;

fn bytes(input: &[u8], offset: usize, len: usize) -> Result<&[u8]> {
    input
        .get(offset..offset.checked_add(len).ok_or("offset overflow")?)
        .ok_or_else(|| "truncated input".into())
}

fn be32(input: &[u8], offset: usize) -> Result<usize> {
    let word: [u8; 4] = bytes(input, offset, 4)?
        .try_into()
        .map_err(|_| "invalid word")?;
    usize::try_from(u32::from_be_bytes(word)).map_err(|_| "word overflow".into())
}

fn cstring(input: &[u8], offset: usize) -> Result<&str> {
    let tail = input.get(offset..).ok_or("string offset outside input")?;
    let end = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated string")?;
    std::str::from_utf8(&tail[..end]).map_err(|_| "non-UTF8 string".into())
}

fn padded(offset: usize) -> Result<usize> {
    offset
        .checked_add(3)
        .map(|v| v & !3)
        .ok_or_else(|| "alignment overflow".into())
}

fn fit_kernel(input: &[u8]) -> Result<&[u8]> {
    if be32(input, 0)? != 0xd00d_feed || be32(input, 4)? != input.len() {
        return Err("invalid FIT header or size".into());
    }
    let structure = bytes(input, be32(input, 8)?, be32(input, 36)?)?;
    let strings = bytes(input, be32(input, 12)?, be32(input, 32)?)?;
    let mut path = Vec::new();
    let mut properties = BTreeMap::new();
    let mut cursor = 0;
    loop {
        let tag = be32(structure, cursor)?;
        cursor += 4;
        match tag {
            1 => {
                let name = cstring(structure, cursor)?;
                path.push(name);
                cursor = padded(cursor + name.len() + 1)?;
            }
            2 => {
                path.pop().ok_or("unbalanced FIT node")?;
            }
            3 => {
                if path.is_empty() {
                    return Err("property outside FIT node".into());
                }
                let size = be32(structure, cursor)?;
                let name = cstring(strings, be32(structure, cursor + 4)?)?;
                cursor += 8;
                let data = bytes(structure, cursor, size)?;
                if properties.insert((path.join("/"), name), data).is_some() {
                    return Err("duplicate FIT property".into());
                }
                cursor = padded(cursor + size)?;
            }
            4 => {}
            9 if path.is_empty() => break,
            _ => return Err(format!("invalid FIT token {tag}")),
        }
    }

    let get = |path: &str, name: &str| {
        properties
            .get(&(path.to_owned(), name))
            .copied()
            .ok_or_else(|| format!("missing {path}:{name}"))
    };
    let default = cstring(get("/configurations", "default")?, 0)?;
    let config = format!("/configurations/{default}");
    let kernel = cstring(get(&config, "kernel")?, 0)?;
    let image = format!("/images/{kernel}");
    for (name, expected) in [
        ("type", "kernel"),
        ("arch", "arm64"),
        ("compression", "lzma"),
    ] {
        if cstring(get(&image, name)?, 0)? != expected {
            return Err(format!("unexpected kernel {name}"));
        }
    }
    get(&image, "data")
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Export {
    record: usize,
    value: usize,
    namespace: String,
}

fn relative(image: &[u8], offset: usize) -> Option<usize> {
    let word: [u8; 4] = image.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    offset.checked_add_signed(isize::try_from(i32::from_le_bytes(word)).ok()?)
}

fn bounded_string(image: &[u8], offset: usize) -> Option<&str> {
    let tail = image.get(offset..)?;
    let end = tail.iter().take(129).position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..end]).ok()
}

fn exports(image: &[u8], imports: &BTreeSet<String>) -> Result<BTreeMap<String, Export>> {
    if image.get(56..60) != Some(b"ARMd") {
        return Err("not an ARM64 Image".into());
    }
    let image_size = u64::from_le_bytes(
        bytes(image, 16, 8)?
            .try_into()
            .map_err(|_| "invalid Image size")?,
    );
    let mapped_size = usize::try_from(image_size).map_err(|_| "Image size overflow")?;
    if mapped_size < image.len() || imports.is_empty() {
        return Err("invalid mapped Image size or empty import set".into());
    }
    let mut found = BTreeMap::new();
    for record in (64..image.len().saturating_sub(11)).step_by(4) {
        let Some(name) = relative(image, record + 4).and_then(|at| bounded_string(image, at))
        else {
            continue;
        };
        if !imports.contains(name) {
            continue;
        }
        let Some(value) = relative(image, record).filter(|&value| value < mapped_size) else {
            continue;
        };
        let Some(namespace) = relative(image, record + 8).and_then(|at| bounded_string(image, at))
        else {
            continue;
        };
        if !namespace.bytes().all(|b| b.is_ascii_graphic()) {
            continue;
        }
        let export = Export {
            record,
            value,
            namespace: namespace.into(),
        };
        if found.insert(name.to_owned(), export).is_some() {
            return Err(format!("ambiguous PREL32 export for {name}"));
        }
    }
    for import in imports {
        let export = found
            .get(import)
            .ok_or_else(|| format!("missing export {import}"))?;
        if !export.namespace.is_empty() {
            return Err(format!("namespaced import {import}: {}", export.namespace));
        }
    }
    Ok(found)
}

fn imports(input: &str) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for line in input.lines().filter(|line| !line.trim().is_empty()) {
        let mut words = line.split_whitespace();
        if words.next() != Some("U") {
            return Err(format!("not a strong undefined import: {line}"));
        }
        let name = words.next().ok_or("missing import name")?;
        if words.next().is_some() || !names.insert(name.into()) {
            return Err(format!("invalid or duplicate import: {line}"));
        }
    }
    Ok(names)
}

fn live_base(exports: &BTreeMap<String, Export>, symbols: &str) -> Result<u64> {
    let mut base = None;
    let mut matched = BTreeSet::new();
    for line in symbols.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if let [address, _, name] = fields.as_slice() {
            if let Some(export) = exports.get(*name) {
                let address =
                    u64::from_str_radix(address, 16).map_err(|_| "invalid symbol address")?;
                let value = u64::try_from(export.value).map_err(|_| "export value overflow")?;
                let candidate = address
                    .checked_sub(value)
                    .ok_or("invalid live export address")?;
                if candidate == 0 || base.is_some_and(|prior| prior != candidate) {
                    return Err(format!("inconsistent live export address: {name}"));
                }
                base = Some(candidate);
                matched.insert(*name);
            }
        }
    }
    if matched.len() < 2 {
        return Err("insufficient live export addresses".into());
    }
    base.ok_or_else(|| "no live export address match".into())
}

/// Resolve the actual live export table bounds, independently of the
/// byte-pattern discovery pass. Data that happens to look like a PREL32
/// record elsewhere in the image is not a kernel export.
fn live_table(
    symbols: &str,
    base: u64,
    image_len: usize,
    start: &str,
    stop: &str,
) -> Result<std::ops::Range<usize>> {
    let find = |name| -> Result<usize> {
        let mut found = None;
        for line in symbols.lines() {
            let fields: Vec<_> = line.split_whitespace().collect();
            if let [address, _, symbol] = fields.as_slice() {
                if *symbol == name {
                    let absolute = u64::from_str_radix(address, 16)
                        .map_err(|_| "invalid table symbol address")?;
                    let offset = absolute.checked_sub(base).ok_or("table before image")?;
                    let offset = usize::try_from(offset).map_err(|_| "table offset overflow")?;
                    if found.replace(offset).is_some() {
                        return Err(format!("duplicate table symbol {name}"));
                    }
                }
            }
        }
        found.ok_or_else(|| format!("missing live table symbol {name}"))
    };
    let start = find(start)?;
    let stop = find(stop)?;
    if start < 64
        || start % 4 != 0
        || stop > image_len
        || start > stop
        || !(stop - start).is_multiple_of(12)
    {
        return Err("invalid live export table bounds".into());
    }
    Ok(start..stop)
}

fn verify_tables(
    exports: &BTreeMap<String, Export>,
    symbols: &str,
    base: u64,
    image_len: usize,
) -> Result<()> {
    let normal = live_table(
        symbols,
        base,
        image_len,
        "__start___ksymtab",
        "__stop___ksymtab",
    )?;
    let gpl = live_table(
        symbols,
        base,
        image_len,
        "__start___ksymtab_gpl",
        "__stop___ksymtab_gpl",
    )?;
    if normal.start < gpl.end && gpl.start < normal.end {
        return Err("overlapping live export tables".into());
    }
    for (name, export) in exports {
        if ![&normal, &gpl].iter().any(|table| {
            table.contains(&export.record) && (export.record - table.start).is_multiple_of(12)
        }) {
            return Err(format!("{name} is outside the actual live export tables"));
        }
    }
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, fit] if cmd == "extract" => {
            let input = fs::read(fit).map_err(|e| e.to_string())?;
            io::stdout()
                .write_all(fit_kernel(&input)?)
                .map_err(|e| e.to_string())
        }
        [cmd, image, undefined, kallsyms] if cmd == "exports" => {
            let image = fs::read(image).map_err(|e| e.to_string())?;
            let names = imports(&fs::read_to_string(undefined).map_err(|e| e.to_string())?)?;
            let found = exports(&image, &names)?;
            let symbols = fs::read_to_string(kallsyms).map_err(|e| e.to_string())?;
            let base = live_base(&found, &symbols)?;
            verify_tables(&found, &symbols, base, image.len())?;
            println!("live_base={base:016x}");
            for (name, export) in &found {
                let address = base
                    .checked_add(u64::try_from(export.value).map_err(|_| "export value overflow")?)
                    .ok_or("export address overflow")?;
                println!("{name}\t{address:016x}\tPREL32@{:x}", export.record);
            }
            println!("checked_imports={}", found.len());
            Ok(())
        }
        _ => Err(
            "usage: wave7-fence-abi extract FIT | exports IMAGE UNDEFINED_SYMBOLS LIVE_KALLSYMS"
                .into(),
        ),
    }
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        let mut image = vec![0; 512];
        image[16..24].copy_from_slice(&512_u64.to_le_bytes());
        image[56..60].copy_from_slice(b"ARMd");
        // Literal PREL32 records: value at 80 and 96, names at 256/272,
        // shared empty namespace at 300.
        image[128..140].copy_from_slice(&[0xd0, 0xff, 0xff, 0xff, 124, 0, 0, 0, 164, 0, 0, 0]);
        image[140..152].copy_from_slice(&[0xd4, 0xff, 0xff, 0xff, 128, 0, 0, 0, 152, 0, 0, 0]);
        image[256..262].copy_from_slice(b"alpha\0");
        image[272..277].copy_from_slice(b"beta\0");
        image
    }

    #[test]
    fn resolves_negative_value_offsets_and_exact_live_base() -> Result<()> {
        let image = fixture();
        let wanted = imports(" U alpha\n U beta\n")?;
        let found = exports(&image, &wanted)?;
        assert_eq!(found["alpha"].value, 80);
        assert_eq!(found["beta"].value, 96);
        assert_eq!(
            live_base(&found, "100050 T alpha\n100060 T beta\n")?,
            0x100000
        );
        assert!(live_base(&found, "100050 T alpha\n100064 T beta\n").is_err());
        assert!(live_base(&found, "100050 T alpha\n100060 T beta [module]\n").is_err());
        Ok(())
    }

    #[test]
    fn rejects_missing_duplicate_and_namespaced_exports() -> Result<()> {
        let wanted = imports("U alpha\nU beta\n")?;
        let mut image = fixture();
        image[272] = b'X';
        assert!(exports(&image, &wanted).is_err());
        let mut image = fixture();
        image[300] = b'X';
        assert!(exports(&image, &wanted).is_err());
        let mut image = fixture();
        // Another valid alpha record at 160, same value and name.
        image[160..172].copy_from_slice(&[0xb0, 0xff, 0xff, 0xff, 92, 0, 0, 0, 132, 0, 0, 0]);
        assert!(exports(&image, &wanted).is_err());
        assert!(imports("U alpha\nU alpha\n").is_err());
        Ok(())
    }

    #[test]
    fn rejects_patterns_outside_live_export_tables() -> Result<()> {
        let image = fixture();
        let wanted = imports("U alpha\nU beta\n")?;
        let found = exports(&image, &wanted)?;
        let symbols = "100080 R __start___ksymtab\n10008c R __stop___ksymtab\n10008c R __start___ksymtab_gpl\n100098 R __stop___ksymtab_gpl\n";
        verify_tables(&found, symbols, 0x100000, image.len())?;
        let outside = symbols
            .replace(
                "10008c R __start___ksymtab_gpl",
                "1000a4 R __start___ksymtab_gpl",
            )
            .replace(
                "100098 R __stop___ksymtab_gpl",
                "1000b0 R __stop___ksymtab_gpl",
            );
        assert!(verify_tables(&found, &outside, 0x100000, image.len()).is_err());
        let overlap = symbols.replace(
            "10008c R __start___ksymtab_gpl",
            "100080 R __start___ksymtab_gpl",
        );
        assert!(verify_tables(&found, &overlap, 0x100000, image.len()).is_err());
        Ok(())
    }
}
