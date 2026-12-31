// SPDX-License-Identifier: GPL-2.0-only
//! Qualify real target loader and ucode dependencies against signed image inputs.
mod bytecode;
mod graph;
mod loader;
mod scripts;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode, Output},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
type Names = BTreeSet<String>;
type Failures = Vec<Value>;
const LOADER: &str = "lib/ld-musl-aarch64.so.1";
const UCODE: &str = "usr/bin/ucode";
const MODULES: &str = "usr/lib/ucode";

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn relative(path: &Path) -> bool {
    !path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
}

fn contained(root: &Path, path: &Path) -> bool {
    relative(path)
        && root.join(path).is_file()
        && root
            .join(path)
            .canonicalize()
            .is_ok_and(|actual| actual.starts_with(root))
}

fn name(path: &Path) -> Result<String> {
    Ok(path
        .to_str()
        .ok_or_else(|| invalid("non-UTF8 image path"))?
        .to_owned())
}

fn local(root: &Path, path: &Path) -> Result<String> {
    name(path.strip_prefix(root)?)
}

fn actual(root: &Path, path: &Path) -> Result<String> {
    if !contained(root, path) {
        return Err(invalid(format!("unadmitted image object: {}", path.display())).into());
    }
    local(root, &root.join(path).canonicalize()?)
}

// Do not follow directory symlinks or inspect an escaping directory tree.
fn files(root: &Path, directory: &Path) -> Result<Vec<PathBuf>> {
    fn walk(root: &Path, directory: &Path, result: &mut Vec<PathBuf>) -> Result<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let path = entry.path();
            if ty.is_dir() {
                if !path.canonicalize()?.starts_with(root) {
                    return Err(invalid("escaping image directory").into());
                }
                walk(root, &path, result)?;
            } else {
                result.push(path);
            }
        }
        Ok(())
    }
    let dir = root.join(directory);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    if !dir.canonicalize()?.starts_with(root) {
        return Err(invalid(format!("escaping image directory: {}", dir.display())).into());
    }
    let mut result = Vec::new();
    walk(root, &dir, &mut result)?;
    result.sort_unstable();
    Ok(result)
}

fn output(command: &mut Command) -> Result<Output> {
    Ok(command.output()?)
}

fn text(bytes: &[u8]) -> Result<&str> {
    Ok(std::str::from_utf8(bytes)?)
}

fn checked(command: &mut Command) -> Result<String> {
    let output = output(command)?;
    if !output.status.success() {
        return Err(invalid(format!(
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        ))
        .into());
    }
    Ok(String::from_utf8(output.stdout)?)
}

fn failure(file: &str, reason: &str, output: &Output) -> Value {
    json!({"file": file, "reason": reason, "status": output.status.code().unwrap_or(-1),
        "stdout": String::from_utf8_lossy(&output.stdout), "stderr": String::from_utf8_lossy(&output.stderr)})
}

fn target(root: &Path) -> Result<Command> {
    if !contained(root, Path::new(LOADER)) {
        return Err(invalid("missing or escaping target musl loader").into());
    }
    let mut command = Command::new("timeout");
    command
        .args(["30s", "qemu-aarch64", "-L"])
        .arg(root)
        .arg(root.join(LOADER))
        .arg("--library-path")
        .arg(format!("{}/lib:{}/usr/lib", root.display(), root.display()));
    Ok(command)
}

fn package_names(root: &Path, selected: &Names) -> Result<Names> {
    let db = Path::new("lib/apk/db/installed");
    if !contained(root, db) {
        return Err(invalid("missing admitted package inventory").into());
    }
    let mut packages = selected.clone();
    packages.extend(
        fs::read_to_string(root.join(db))?
            .lines()
            .filter_map(|line| line.strip_prefix("P:"))
            .map(str::to_owned),
    );
    Ok(packages)
}

fn required(packages: &Names) -> Result<Names> {
    let modules: Names = packages
        .iter()
        .filter_map(|p| p.strip_prefix("ucode-mod-"))
        .map(str::to_owned)
        .collect();
    if !["nl80211", "rtnl", "ubus"]
        .iter()
        .all(|n| modules.contains(*n))
    {
        return Err(invalid("missing required wireless ucode package selection").into());
    }
    if modules.iter().any(|n| {
        n.is_empty()
            || !n
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    }) {
        return Err(invalid("invalid selected ucode module name").into());
    }
    Ok(modules)
}

#[derive(Debug, Serialize, Deserialize)]
struct Report {
    linux_elf_objects: usize,
    firmware_elf_objects: usize,
    dynamic_executables: Vec<loader::Scope>,
    runtime_plugins: Vec<loader::Scope>,
    wireless_scripts: Vec<scripts::Script>,
    embedded_ucode_scopes: Vec<loader::Scope>,
    required_ucode_modules: Names,
    unexercised_shared_objects: Names,
    failures: Failures,
}

fn elf_inventory(root: &Path, report: &mut Report) -> Result<Names> {
    let mut shared = Names::new();
    for path in files(root, Path::new(""))? {
        if path.is_symlink() || !path.is_file() {
            continue;
        }
        let relative = local(root, &path)?;
        let mut header = [0; 64];
        let mut file = fs::File::open(&path)?;
        let mut size = 0;
        while size < header.len() {
            let n = file.read(&mut header[size..])?;
            if n == 0 {
                break;
            }
            size += n;
        }
        if size < 4 || &header[..4] != b"\x7fELF" {
            continue;
        }
        if relative.starts_with("lib/firmware/") || relative.starts_with("usr/lib/firmware/") {
            report.firmware_elf_objects += 1;
            continue;
        }
        report.linux_elf_objects += 1;
        if size != header.len()
            || header[4..6] != [2, 1]
            || u16::from_le_bytes([header[18], header[19]]) != 183
        {
            report
                .failures
                .push(json!({"file":relative,"reason":"not little-endian AArch64 ELF"}));
            continue;
        }
        let elf_type = u16::from_le_bytes([header[16], header[17]]);
        if !matches!(elf_type, 2 | 3) {
            continue;
        }
        let headers = checked(Command::new("llvm-readelf").arg("-l").arg(&path))?;
        let interpreter = headers.lines().find_map(|line| {
            line.split_once("Requesting program interpreter: ")
                .and_then(|(_, tail)| tail.split_once(']').map(|(value, _)| value))
        });
        match interpreter {
            None if elf_type == 3
                && headers
                    .lines()
                    .any(|line| line.split_whitespace().next() == Some("DYNAMIC")) =>
            {
                shared.insert(relative);
            }
            None => {}
            Some(interpreter) if interpreter != format!("/{LOADER}") => {
                report
                    .failures
                    .push(json!({"file":relative,"interpreter":interpreter}));
            }
            Some(_) => {
                report.dynamic_executables.push(loader::closure(
                    root,
                    &relative,
                    None,
                    &mut report.failures,
                )?);
            }
        }
    }
    if report.dynamic_executables.is_empty() {
        report
            .failures
            .push(json!({"reason":"no dynamic target executables"}));
    }
    Ok(shared)
}

fn audit(root: &Path, selected: &Names, scratch: &Path) -> Result<Report> {
    let _ = target(root)?;
    let required = required(selected)?;
    let mut report = Report {
        linux_elf_objects: 0,
        firmware_elf_objects: 0,
        dynamic_executables: Vec::new(),
        runtime_plugins: Vec::new(),
        wireless_scripts: Vec::new(),
        embedded_ucode_scopes: Vec::new(),
        required_ucode_modules: required.clone(),
        unexercised_shared_objects: Names::new(),
        failures: Vec::new(),
    };
    let mut shared = elf_inventory(root, &mut report)?;
    report.runtime_plugins = loader::plugins(root, &required, &mut report.failures)?;
    let exports = report
        .runtime_plugins
        .iter()
        .filter(|scope| scope.initialized == Some(true))
        .filter_map(|scope| {
            scope
                .exports
                .as_ref()
                .map(|exports| (scope.file.clone(), exports.clone()))
        })
        .collect();
    report.wireless_scripts =
        scripts::closure(root, scratch, selected, exports, &mut report.failures)?;
    report.embedded_ucode_scopes =
        loader::embedded(root, &report.wireless_scripts, &mut report.failures)?;
    for scope in report
        .dynamic_executables
        .iter()
        .chain(&report.runtime_plugins)
        .chain(&report.embedded_ucode_scopes)
    {
        for library in &scope.libraries {
            shared.remove(&actual(root, Path::new(&library.path))?);
        }
    }
    report.unexercised_shared_objects = shared;
    Ok(report)
}

fn write_report(path: &Path, report: &impl Serialize) -> Result<()> {
    let mut file = fs::File::create(path)?;
    serde_json::to_writer_pretty(&mut file, report)?;
    writeln!(file)?;
    Ok(())
}

fn inspect(args: &[String]) -> Result<Value> {
    let mut failures = Vec::new();
    let value = match args {
        [kind, compiled] if kind == "bytecode" => {
            let (requirements, imports) = bytecode::requirements(&fs::read(compiled)?)?;
            json!([requirements, imports])
        }
        [kind, root, owner] if kind == "loader" => {
            json!(loader::closure(
                &Path::new(root).canonicalize()?,
                owner,
                None,
                &mut failures
            )?)
        }
        [kind, root, owner, extension] if kind == "loader" => {
            json!(loader::closure(
                &Path::new(root).canonicalize()?,
                owner,
                Some(extension),
                &mut failures
            )?)
        }
        [kind, root, extension] if kind == "exports" => {
            json!(loader::exports(
                &Path::new(root).canonicalize()?,
                extension,
                &mut failures
            )?)
        }
        [kind, root, packages] if kind == "plugins" => {
            let selected: Names = serde_json::from_str(packages)?;
            json!(loader::plugins(
                &Path::new(root).canonicalize()?,
                &selected,
                &mut failures
            )?)
        }
        [kind, root, scratch] if kind == "scripts" => {
            json!(scripts::closure(
                &Path::new(root).canonicalize()?,
                Path::new(scratch),
                &Names::new(),
                BTreeMap::new(),
                &mut failures
            )?)
        }
        [kind, root, script_report] if kind == "embedded" => {
            let scripts: Vec<scripts::Script> = serde_json::from_str(script_report)?;
            json!(loader::embedded(
                &Path::new(root).canonicalize()?,
                &scripts,
                &mut failures
            )?)
        }
        _ => return Err(invalid("invalid userspace inspection arguments").into()),
    };
    Ok(json!([value, failures]))
}

fn run() -> Result<bool> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [mode, rest @ ..] if mode == "inspect" => {
            println!("{}", inspect(rest)?);
            Ok(true)
        }
        [mode, root, report, apk, repo, identities, dest] if mode == "package-graph" => {
            let report: Report = serde_json::from_reader(fs::File::open(report)?)?;
            write_report(Path::new(dest), &graph::package_graph(&Path::new(root).canonicalize()?, &report, Path::new(apk), Path::new(repo), Path::new(identities))?)?;
            Ok(true)
        }
        [root, packages, dest] => {
            let path = Path::new(dest);
            let scratch = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")).canonicalize()?;
            let selected = fs::read_to_string(packages)?.lines().map(str::to_owned).collect();
            let report = audit(&Path::new(root).canonicalize()?, &selected, &scratch)?;
            write_report(path, &report)?;
            println!("{} Linux ELF objects, {} firmware ELF objects, {} dynamic executables, {} runtime extensions, {} wireless scripts/modules, {} embedded VM loader scopes, {} unexercised shared objects, {} failures",
                report.linux_elf_objects, report.firmware_elf_objects, report.dynamic_executables.len(),
                report.runtime_plugins.len(), report.wireless_scripts.len(), report.embedded_ucode_scopes.len(),
                report.unexercised_shared_objects.len(), report.failures.len());
            for failure in &report.failures { println!("{failure}"); }
            Ok(report.failures.is_empty())
        }
        _ => Err(invalid("usage: wave7-userspace-closure ROOT SELECTED_PACKAGES REPORT | package-graph ROOT CLOSURE APK REPOSITORY IDENTITIES REPORT | inspect KIND ARGS...").into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("Wave7 userspace closure: {error}");
            ExitCode::FAILURE
        }
    }
}
