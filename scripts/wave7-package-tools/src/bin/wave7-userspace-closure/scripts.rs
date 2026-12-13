// SPDX-License-Identifier: GPL-2.0-only
//! Actual target compiler inputs, native import exports and runtime require.
use super::{
    Failures, MODULES, Names, Result, UCODE, bytecode, contained, failure, files, loader, local,
    output, package_names, target,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::Command,
};

const WIFI: &[&str] = &[
    "lib/netifd/wireless/mac80211.sh",
    "lib/wifi/mac80211.uc",
    "usr/share/hostap/wdev.uc",
    "usr/share/hostap/wifi-detect.uc",
];
pub const WPAD: &[&str] = &[
    "usr/share/hostap/hostapd.uc",
    "usr/share/hostap/wpa_supplicant.uc",
];

#[derive(Debug, Serialize, Deserialize)]
pub struct Script {
    pub file: String,
    pub kind: String,
    pub sources: Names,
    pub dynamic_modules: Names,
    pub runtime_modules: Names,
    pub named_native_imports: bytecode::Imports,
}

fn entrypoints(root: &Path, selected: &Names) -> Result<(Names, Names)> {
    let packages = package_names(root, selected)?;
    let mut entries = Names::new();
    if packages.contains("wifi-scripts") {
        entries.extend(WIFI.iter().map(|s| (*s).into()));
    }
    if packages.contains("wpad-basic-mbedtls") {
        entries.extend(WPAD.iter().map(|s| (*s).into()));
    }
    for directory in ["lib/netifd/wireless", "lib/wifi"] {
        for path in files(root, Path::new(directory))? {
            let relative = local(root, &path)?;
            if path.is_symlink()
                && !path
                    .canonicalize()
                    .is_ok_and(|resolved| resolved.starts_with(root))
            {
                entries.insert(relative);
            } else if contained(root, Path::new(&relative)) {
                let mut first = String::new();
                // Only a shebang is relevant. Limit the read to the first
                // 4096 bytes, so an arbitrary executable is not read as text.
                let mut bytes = Vec::new();
                BufReader::new(fs::File::open(&path)?)
                    .take(4096)
                    .read_until(b'\n', &mut bytes)?;
                if bytes.starts_with(b"#!") {
                    first = String::from_utf8_lossy(&bytes).into_owned();
                }
                let is_ucode = first.match_indices("ucode").any(|(i, _)| {
                    let before = i.checked_sub(1).and_then(|j| first.as_bytes().get(j));
                    let after = first.as_bytes().get(i + 5);
                    !before.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        && after.is_none_or(u8::is_ascii_whitespace)
                });
                if path.extension().is_some_and(|e| e == "uc") || is_ucode {
                    entries.insert(relative);
                }
            }
        }
    }
    let mut libraries = Names::new();
    for dir in ["usr/share/ucode/wifi", "usr/share/hostap"] {
        for path in files(root, Path::new(dir))?
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "uc"))
        {
            libraries.insert(local(root, &path)?);
        }
    }
    libraries.retain(|p| !entries.contains(p));
    Ok((entries, libraries))
}

fn decode_quoted_path(line: &str) -> Option<PathBuf> {
    let (_, quoted) = line.split_once('"')?;
    let mut bytes = quoted.bytes().peekable();
    let mut decoded = Vec::new();
    while let Some(b) = bytes.next() {
        match b {
            b'"' => return String::from_utf8(decoded).ok().map(PathBuf::from),
            b'\\' => {
                let escaped = bytes.next()?;
                let value = match escaped {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'\\' | b'"' => escaped,
                    b'a' => 7,
                    b'b' => 8,
                    b'f' => 12,
                    b'v' => 11,
                    b'0'..=b'7' => {
                        let mut v = u16::from(escaped - b'0');
                        for _ in 0..2 {
                            if !bytes.peek().is_some_and(|c| matches!(c, b'0'..=b'7')) {
                                break;
                            }
                            v = v * 8 + u16::from(bytes.next()? - b'0');
                        }
                        u8::try_from(v).ok()?
                    }
                    _ => return None,
                };
                decoded.push(value);
            }
            _ => decoded.push(b),
        }
    }
    None
}

fn trace_inputs(
    root: &Path,
    relative: &str,
    output: &Path,
    trace: &str,
    record: &mut Script,
    failures: &mut Failures,
) -> Result<()> {
    let ucode = root.join(UCODE).canonicalize()?;
    let entry = root.join(relative).canonicalize()?;
    let mut target_seen = false;
    let mut entry_seen = false;
    let mut escaped = Names::new();
    for line in trace.lines() {
        let Some((_, result)) = line.rsplit_once(" = ") else {
            continue;
        };
        if line.starts_with("readlink(") || line.starts_with("readlinkat(") {
            if entry_seen
                && (result.parse::<u64>().is_ok() || result == "-1 EINVAL (Invalid argument)")
            {
                let Some(actual) = decode_quoted_path(line) else {
                    escaped.insert(line.to_owned());
                    continue;
                };
                if actual.extension().is_some_and(|ext| ext == "so") {
                    match local(root, &actual) {
                        Ok(relative) if contained(root, Path::new(&relative)) => {
                            record.dynamic_modules.insert(relative);
                        }
                        _ => {
                            escaped.insert(actual.display().to_string());
                        }
                    }
                }
            }
            continue;
        }
        let descriptor = result
            .strip_suffix('>')
            .and_then(|value| value.split_once('<'))
            .filter(|(fd, _)| fd.parse::<u64>().is_ok());
        let Some((_, path)) = descriptor else {
            if target_seen && result.parse::<u64>().is_ok() {
                escaped.insert(line.to_owned());
            }
            continue;
        };
        let actual = Path::new(path);
        if actual == ucode {
            target_seen = true;
        }
        if !target_seen || actual == output && line.contains("O_WRONLY") {
            continue;
        }
        let Ok(relative) = local(root, actual) else {
            escaped.insert(path.to_owned());
            continue;
        };
        if actual == entry {
            entry_seen = true;
        }
        if entry_seen {
            record.sources.insert(relative);
        }
    }
    if !escaped.is_empty() || !entry_seen {
        failures.push(json!({"file":relative,"reason":"wireless compiler opened unadmitted inputs","outside":escaped,"entry_observed":entry_seen}));
    }
    Ok(())
}

fn provider(module: &str) -> String {
    format!("{MODULES}/{}.so", module.replace('.', "/"))
}

fn requirements(
    root: &Path,
    bytes: &[u8],
    record: &mut Script,
    failures: &mut Failures,
    exports: &mut BTreeMap<String, Names>,
) -> Result<()> {
    let (required, imports) = match bytecode::requirements(bytes) {
        Ok(result) => result,
        Err(error) => {
            failures.push(json!({"file":record.file,"reason":"unqualified runtime ucode require","detail":error.to_string()}));
            return Ok(());
        }
    };
    for module in required {
        let path = provider(&module);
        if contained(root, Path::new(&path)) {
            record.runtime_modules.insert(path);
        } else {
            failures.push(json!({"file":record.file,"reason":"unqualified runtime ucode require","detail":format!("unadmitted runtime ucode module: {module}")}));
        }
    }
    for (module, keys) in imports {
        let provider = provider(&module);
        if record.dynamic_modules.contains(&provider) {
            if !exports.contains_key(&provider) {
                let before = failures.len();
                let actual = loader::exports(root, &provider, failures)?;
                if failures.len() == before {
                    exports.insert(provider.clone(), actual);
                }
            }
            if let Some(actual) = exports.get(&provider) {
                let missing: Names = keys.difference(actual).cloned().collect();
                if !missing.is_empty() {
                    failures.push(json!({"file":record.file,"reason":"missing named native ucode exports","module":provider,"missing":missing}));
                }
            }
        } else {
            failures.push(json!({"file":record.file,"reason":"native import resolution differs from compiler","module":provider}));
        }
        record.named_native_imports.insert(provider, keys);
    }
    Ok(())
}

fn compile(
    root: &Path,
    relative: &str,
    module: bool,
    work_path: &Path,
    output_path: &Path,
    trace_path: &Path,
) -> Result<std::process::Output> {
    let original = target(root)?;
    output(
        Command::new("timeout")
            .args([
                "30s",
                "strace",
                "-qq",
                "-y",
                "-s",
                "4096",
                "-e",
                "trace=open,openat,openat2,readlink,readlinkat",
                "-o",
            ])
            .arg(trace_path)
            .args(original.get_args().skip(1))
            .arg(root.join(UCODE))
            .arg("-L")
            .arg(root.join("usr/share/ucode"))
            .arg("-L")
            .arg(root.join(MODULES))
            .arg(if module {
                "-c,no-interp,module"
            } else {
                "-c,no-interp"
            })
            .args(["-s", "-o"])
            .arg(output_path)
            .arg(root.join(relative))
            .current_dir(work_path),
    )
}

pub fn closure(
    root: &Path,
    scratch: &Path,
    selected: &Names,
    mut exports: BTreeMap<String, Names>,
    failures: &mut Failures,
) -> Result<Vec<Script>> {
    if !contained(root, Path::new(UCODE)) {
        failures.push(json!({"file":UCODE,"reason":"missing target compiler"}));
        return Ok(Vec::new());
    }
    if !contained(root, Path::new("lib/apk/db/installed")) {
        failures.push(
            json!({"file":"lib/apk/db/installed","reason":"missing admitted package inventory"}),
        );
        return Ok(Vec::new());
    }
    let (entries, libraries) = entrypoints(root, selected)?;
    if entries.is_empty() && libraries.is_empty() {
        return Ok(Vec::new());
    }
    let work = tempfile::Builder::new()
        .prefix("wireless-ucode.")
        .tempdir_in(scratch)?;
    let work_path = work.path().canonicalize()?;
    let output_path = work_path.join("bytecode");
    let trace_path = work_path.join("opened");
    let mut records = Vec::new();
    for relative in entries.union(&libraries) {
        let module = libraries.contains(relative);
        let mut record = Script {
            file: relative.clone(),
            kind: if module { "module" } else { "script" }.into(),
            sources: Names::new(),
            dynamic_modules: Names::new(),
            runtime_modules: Names::new(),
            named_native_imports: BTreeMap::new(),
        };
        if !contained(root, Path::new(relative)) {
            failures.push(json!({"file":relative,"reason":"missing or escaping wireless script"}));
            records.push(record);
            continue;
        }
        if output_path.exists() {
            fs::remove_file(&output_path)?;
        }
        if trace_path.exists() {
            fs::remove_file(&trace_path)?;
        }
        let result = compile(
            root,
            relative,
            module,
            &work_path,
            &output_path,
            &trace_path,
        )?;
        if !result.status.success()
            || !result.stderr.is_empty()
            || !output_path.is_file()
            || fs::metadata(&output_path)?.len() == 0
        {
            failures.push(failure(
                relative,
                "target wireless script compilation failed",
                &result,
            ));
        } else {
            trace_inputs(
                root,
                relative,
                &output_path,
                &fs::read_to_string(&trace_path)?,
                &mut record,
                failures,
            )?;
            requirements(
                root,
                &fs::read(&output_path)?,
                &mut record,
                failures,
                &mut exports,
            )?;
        }
        records.push(record);
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_trace_paths() {
        assert_eq!(
            decode_quoted_path(
                r#"readlinkat(AT_FDCWD, "/tmp/a\040b.so", 0x0, 1) = -1 EINVAL (Invalid argument)"#
            ),
            Some(PathBuf::from("/tmp/a b.so"))
        );
        assert_eq!(
            decode_quoted_path(r#"readlink("/tmp/a\"b.so", 0x0, 1) = 1"#),
            Some(PathBuf::from("/tmp/a\"b.so"))
        );
        assert_eq!(
            decode_quoted_path(r#"readlink("/tmp/a\q.so", 0x0, 1) = 1"#),
            None
        );
    }
}
