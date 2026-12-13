// SPDX-License-Identifier: GPL-2.0-only
//! Target dynamic linker and actual native ucode extension scopes.
use super::{
    Failures, LOADER, MODULES, Names, Result, UCODE, actual, contained, failure, files, local,
    output, target, text,
};
use crate::scripts::{Script, WPAD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, Serialize, Deserialize)]
pub struct Library {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Entry {
    pub executable: String,
    pub script: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Scope {
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub libraries: Vec<Library>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initialized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exports: Option<Names>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entrypoints: Option<Vec<Entry>>,
}

pub fn closure(
    root: &Path,
    owner: &str,
    plugin: Option<&str>,
    failures: &mut Failures,
) -> Result<Scope> {
    let relative = plugin.unwrap_or(owner);
    let mut scope = Scope {
        file: relative.to_owned(),
        owner: plugin.map(|_| owner.to_owned()),
        libraries: Vec::new(),
        kind: None,
        initialized: None,
        exports: None,
        entrypoints: None,
    };
    if !contained(root, Path::new(owner)) || !contained(root, Path::new(relative)) {
        failures
            .push(json!({"file":relative,"reason":"missing or escaping runtime owner or object"}));
        return Ok(scope);
    }
    let mut cmd = target(root)?;
    cmd.arg("--list");
    if let Some(plugin) = plugin {
        cmd.arg("--preload").arg(root.join(plugin));
    }
    let result = output(cmd.arg(root.join(owner)))?;
    for line in text(&result.stdout)?.lines() {
        let Some((name, destination)) = line.trim().split_once("=>") else {
            continue;
        };
        let name = name.trim();
        let destination = destination.trim();
        let dest = destination
            .rsplit_once(" (")
            .map_or(destination, |(d, _)| d);
        let path = if name == "libc.so" && dest == format!("/{LOADER}") {
            LOADER.to_owned()
        } else if let Ok(path) = local(root, Path::new(dest)) {
            path
        } else {
            failures.push(json!({"file":relative,"unexpected_resolution":line}));
            continue;
        };
        if !contained(root, Path::new(&path)) {
            failures.push(json!({"file":relative,"unexpected_resolution":line}));
            continue;
        }
        scope.libraries.push(Library {
            name: name.to_owned(),
            path,
        });
    }
    if !result.status.success() || !result.stderr.is_empty() || scope.libraries.is_empty() {
        failures.push(failure(
            relative,
            "target loader resolution failed",
            &result,
        ));
    }
    if let Some(plugin) = plugin {
        let original = actual(root, Path::new(plugin))?;
        if !scope.libraries.iter().any(|lib| {
            actual(root, Path::new(&lib.path)).is_ok_and(|resolved| resolved == original)
        }) {
            failures.push(json!({"file":relative,"reason":"requested extension absent from target loader closure"}));
        }
    }
    Ok(scope)
}

pub fn exports(root: &Path, relative: &str, failures: &mut Failures) -> Result<Names> {
    let path = Path::new(relative);
    let module = path.strip_prefix(MODULES)?.with_extension("");
    let parts: Option<Vec<_>> = module
        .iter()
        .map(|p| {
            p.to_str().filter(|p| {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        })
        .collect();
    let Some(parts) = parts.filter(|_| contained(root, path)) else {
        failures.push(json!({"file":relative,"reason":"missing or invalid ucode module"}));
        return Ok(Names::new());
    };
    let expression = format!(
        "REQUIRE_SEARCH_PATH = [{}]; let module = require({}); if (type(module) != \"object\") exit(1); print(keys(module));",
        serde_json::to_string(&format!("{}/{MODULES}/*.so", root.display()))?,
        serde_json::to_string(&parts.join("."))?
    );
    let result = output(
        target(root)?
            .arg(root.join(UCODE))
            .arg("-e")
            .arg(expression),
    )?;
    let parsed = serde_json::from_slice::<Vec<String>>(&result.stdout);
    if result.status.success() && result.stderr.is_empty() {
        if let Ok(names) = parsed {
            let unique: Names = names.iter().cloned().collect();
            if unique.len() == names.len() {
                return Ok(unique);
            }
        }
    }
    failures.push(failure(
        relative,
        "target ucode initialization failed",
        &result,
    ));
    Ok(Names::new())
}

pub fn plugins(root: &Path, required: &Names, failures: &mut Failures) -> Result<Vec<Scope>> {
    let mut records = Vec::new();
    let paths = files(root, Path::new(MODULES))?;
    let mut present = Names::new();
    for path in &paths {
        if path.parent() == Some(&root.join(MODULES))
            && path.extension().is_some_and(|ext| ext == "so")
        {
            if let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) {
                present.insert(stem.to_owned());
            }
        }
    }
    for missing in required.difference(&present) {
        failures.push(json!({"file":format!("{MODULES}/{missing}.so"),"reason":"selected ucode extension absent"}));
    }
    for path in paths
        .into_iter()
        .filter(|p| p.extension().is_some_and(|ext| ext == "so"))
    {
        let relative = local(root, &path)?;
        let before = failures.len();
        let mut scope = closure(root, UCODE, Some(&relative), failures)?;
        scope.kind = Some("ucode".into());
        if failures.len() == before {
            scope.exports = Some(exports(root, &relative, failures)?);
            scope.initialized = Some(failures.len() == before);
        }
        records.push(scope);
    }
    let mut candidates = Vec::new();
    for path in files(root, Path::new("usr/lib/pppd"))?
        .into_iter()
        .filter(|p| p.extension().is_some_and(|ext| ext == "so"))
    {
        candidates.push((local(root, &path)?, "usr/sbin/pppd", "pppd"));
    }
    for (relative, owner, kind) in [
        ("lib/libustream-ssl.so", "bin/uclient-fetch", "uclient-tls"),
        ("lib/libsetlbf.so", "bin/busybox", "service-preload"),
    ] {
        let path = root.join(relative);
        if path.exists() || path.is_symlink() {
            candidates.push((relative.into(), owner, kind));
        }
    }
    for (relative, owner, kind) in candidates {
        let mut scope = closure(root, owner, Some(&relative), failures)?;
        scope.kind = Some(kind.into());
        records.push(scope);
    }
    Ok(records)
}

pub fn embedded(root: &Path, scripts: &[Script], failures: &mut Failures) -> Result<Vec<Scope>> {
    let mut consumers: BTreeMap<(String, String), BTreeMap<String, String>> = BTreeMap::new();
    for script in scripts.iter().filter(|s| WPAD.contains(&s.file.as_str())) {
        let stem = Path::new(&script.file)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let executable = format!("usr/sbin/{stem}");
        if !contained(root, Path::new(&executable)) {
            failures.push(json!({"file":executable,"reason":"missing or escaping embedded VM executable","script":script.file}));
            continue;
        }
        let owner = actual(root, Path::new(&executable))?;
        for module in script.dynamic_modules.union(&script.runtime_modules) {
            consumers
                .entry((owner.clone(), module.clone()))
                .or_default()
                .insert(executable.clone(), script.file.clone());
        }
    }
    let mut records = Vec::new();
    for ((owner, module), entries) in consumers {
        let mut scope = closure(root, &owner, Some(&module), failures)?;
        scope.kind = Some("embedded-ucode".into());
        scope.entrypoints = Some(
            entries
                .into_iter()
                .map(|(executable, script)| Entry { executable, script })
                .collect(),
        );
        records.push(scope);
    }
    Ok(records)
}
