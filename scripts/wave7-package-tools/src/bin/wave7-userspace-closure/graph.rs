// SPDX-License-Identifier: GPL-2.0-only
//! Resolve observed dependency edges to unique authenticated APK owners.
use super::{LOADER, Names, Report, Result, actual, checked, contained, invalid, relative};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    process::Command,
};

type Edge = (String, String, String, String, String);

struct Graph<'a> {
    root: &'a Path,
    ownership: BTreeMap<String, Names>,
    objects: BTreeMap<String, String>,
    edges: BTreeSet<Edge>,
    needed: BTreeMap<String, Vec<String>>,
}

impl Graph<'_> {
    fn owner(&mut self, path: &str) -> Result<String> {
        if !contained(self.root, Path::new(path)) {
            return Err(invalid(format!("unadmitted userspace object: {path}")).into());
        }
        let owners = self
            .ownership
            .get(path)
            .filter(|names| names.len() == 1)
            .ok_or_else(|| {
                invalid(format!(
                    "no unique signed APK owner: {path}: {:?}",
                    self.ownership.get(path)
                ))
            })?;
        let owner = owners
            .first()
            .ok_or_else(|| invalid("missing package owner"))?
            .clone();
        self.objects.insert(path.to_owned(), owner.clone());
        Ok(owner)
    }

    fn add(&mut self, consumer: &str, provider: &str, kind: &str) -> Result<()> {
        let c = self.owner(consumer)?;
        let p = self.owner(provider)?;
        self.edges.insert((
            c,
            p,
            consumer.to_owned(),
            provider.to_owned(),
            kind.to_owned(),
        ));
        Ok(())
    }

    fn resolve(&mut self, path: &str) -> Result<String> {
        self.owner(path)?;
        let actual = actual(self.root, Path::new(path))?;
        if actual != path {
            self.add(path, &actual, "symlink")?;
        }
        Ok(actual)
    }

    fn scope(&mut self, scope: &super::loader::Scope) -> Result<()> {
        let mut providers = BTreeMap::new();
        for library in &scope.libraries {
            if providers
                .insert(library.name.as_str(), library.path.as_str())
                .is_some_and(|old| old != library.path)
            {
                return Err(invalid(format!(
                    "ambiguous target loader resolution: {}",
                    library.name
                ))
                .into());
            }
        }
        let mut paths: BTreeSet<_> = providers.values().copied().collect();
        paths.insert(&scope.file);
        paths.insert(scope.owner.as_deref().unwrap_or(&scope.file));
        for path in paths {
            let actual = self.resolve(path)?;
            if !self.needed.contains_key(&actual) {
                let dynamic = checked(
                    Command::new("llvm-readelf")
                        .arg("-d")
                        .arg(self.root.join(&actual)),
                )?;
                let names = dynamic
                    .lines()
                    .filter_map(|line| {
                        line.split_once("(NEEDED)")
                            .and_then(|(_, rest)| rest.split_once('['))
                            .and_then(|(_, rest)| rest.split_once(']'))
                            .map(|(name, _)| name.to_owned())
                    })
                    .collect();
                self.needed.insert(actual.clone(), names);
            }
            let dependencies = self
                .needed
                .get(&actual)
                .ok_or_else(|| invalid("missing dynamic dependency inventory"))?
                .clone();
            for name in dependencies {
                let provider = providers.get(name.as_str()).ok_or_else(|| {
                    invalid(format!(
                        "DT_NEEDED {name} not resolved in {}: {actual}",
                        scope.file
                    ))
                })?;
                self.add(&actual, provider, "elf")?;
                self.resolve(provider)?;
            }
        }
        Ok(())
    }
}

fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(format!("invalid APK metadata field: {key}")).into())
}

fn identity(value: &str, extra: &[u8]) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

fn ownership(apk: &Path, repo: &Path, identities: &Path) -> Result<BTreeMap<String, Names>> {
    let mut ownership = BTreeMap::<String, Names>::new();
    let mut packages = Names::new();
    for line in fs::read_to_string(identities)?.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        let [name, version, _] = fields.as_slice() else {
            return Err(invalid("invalid authenticated APK identity").into());
        };
        if !identity(name, b"_.+-")
            || !identity(version, b"_.+~:-")
            || !packages.insert((*name).to_owned())
        {
            return Err(invalid("invalid authenticated APK identity").into());
        }
        let archive = repo.join(format!("{name}-{version}.apk"));
        let metadata: Value = serde_json::from_str(&checked(
            Command::new(apk)
                .args(["adbdump", "--format", "json"])
                .arg(&archive),
        )?)?;
        if string(&metadata["info"], "name")? != *name
            || string(&metadata["info"], "version")? != *version
        {
            return Err(invalid(format!(
                "wrong authenticated APK metadata: {}",
                archive.display()
            ))
            .into());
        }
        for directory in metadata["paths"]
            .as_array()
            .ok_or_else(|| invalid("missing signed APK paths"))?
        {
            let base = directory.get("name").map_or(Ok(""), |value| {
                value
                    .as_str()
                    .ok_or_else(|| invalid("invalid APK directory"))
            })?;
            let Some(entries) = directory.get("files") else {
                continue;
            };
            for entry in entries
                .as_array()
                .ok_or_else(|| invalid("invalid signed APK files"))?
            {
                let path = Path::new(base).join(string(entry, "name")?);
                if !relative(&path) {
                    return Err(
                        invalid(format!("invalid signed APK path: {}", path.display())).into(),
                    );
                }
                ownership
                    .entry(super::name(&path)?)
                    .or_default()
                    .insert((*name).to_owned());
            }
        }
    }
    Ok(ownership)
}

pub fn package_graph(
    root: &Path,
    report: &Report,
    apk: &Path,
    repo: &Path,
    identities: &Path,
) -> Result<Value> {
    if !report.failures.is_empty() {
        return Err(invalid("cannot qualify dependencies of a failed userspace closure").into());
    }
    let mut graph = Graph {
        root,
        ownership: ownership(apk, repo, identities)?,
        objects: BTreeMap::new(),
        edges: BTreeSet::new(),
        needed: BTreeMap::new(),
    };
    for scope in report
        .dynamic_executables
        .iter()
        .chain(&report.runtime_plugins)
        .chain(&report.embedded_ucode_scopes)
    {
        graph.scope(scope)?;
    }
    for scope in &report.embedded_ucode_scopes {
        let owner = scope
            .owner
            .as_deref()
            .ok_or_else(|| invalid("missing embedded VM owner"))?;
        let entries = scope
            .entrypoints
            .as_ref()
            .ok_or_else(|| invalid("missing embedded VM entrypoints"))?;
        for entry in entries {
            if graph.resolve(&entry.executable)? != owner {
                return Err(invalid(format!(
                    "embedded VM executable differs from loader scope: {}",
                    entry.executable
                ))
                .into());
            }
            graph.add(&entry.executable, &entry.script, "embedded-ucode-script")?;
        }
    }
    for script in &report.wireless_scripts {
        for source in &script.sources {
            graph.add(&script.file, source, "script")?;
        }
        for module in &script.dynamic_modules {
            graph.add(&script.file, module, "ucode-import")?;
            graph.resolve(module)?;
        }
        for module in &script.runtime_modules {
            graph.add(&script.file, module, "ucode-require")?;
            graph.resolve(module)?;
        }
    }
    let runtime = graph.owner(LOADER)?;
    let owners: Names = graph.objects.values().cloned().collect();
    let objects: Vec<_> = graph
        .objects
        .into_iter()
        .map(|(file, package)| json!({"file":file,"package":package}))
        .collect();
    let edges:Vec<_>=graph.edges.into_iter().map(|(consumer,provider,file,dependency,kind)|json!({"consumer":consumer,"provider":provider,"file":file,"dependency":dependency,"kind":kind})).collect();
    Ok(
        json!({"owners":owners,"baseline":[runtime],"objects":objects,"edges":edges,"unexercised_shared_objects":report.unexercised_shared_objects}),
    )
}
