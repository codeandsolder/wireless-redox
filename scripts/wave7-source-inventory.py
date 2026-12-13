#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a prepared native OpenWrt package's sources to the verified Git archive."""

from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tomllib


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def source_entries(root):
    entries = {}
    for path in root.rglob("*"):
        entries[path.relative_to(root)] = path.lstat().st_mode
    return entries


def kbuild_output(name, module):
    """The module's output directory contains generated objects, not new sources."""
    if name.startswith(".") and name.endswith(".cmd"):
        name = name[1:-4]
    return (name in {"Module.symvers", "modules.order", ".module-common.o",
                     f"{module}.mod", f"{module}.mod.c", f"{module}.mod.o",
                     f"{module}.ko"}
            or re.fullmatch(r"[a-zA-Z0-9_]+\.o|libwireless_[a-zA-Z0-9_]+\.rmeta",
                            name) is not None)


def verify_tree(pinned, prepared, extra, extended_config=None):
    require(pinned.is_dir() and not pinned.is_symlink()
            and prepared.is_dir() and not prepared.is_symlink(),
            "regular pinned and prepared source roots required")
    expected = source_entries(pinned)
    for name, mode in sorted(expected.items()):
        original = pinned / name
        actual = prepared / name
        try:
            actual_mode = actual.lstat().st_mode
        except FileNotFoundError as error:
            raise ValueError(f"missing prepared source: {name}") from error
        require(stat.S_IFMT(mode) == stat.S_IFMT(actual_mode),
                f"prepared source inode kind differs: {name}")
        if stat.S_ISREG(mode):
            # Git records executable permission, not the host extraction umask.
            require(bool(mode & stat.S_IXUSR) == bool(actual_mode & stat.S_IXUSR),
                    f"prepared source executable bit differs: {name}")
            if name == extended_config:
                prefix = original.read_bytes()
                require(actual.read_bytes().startswith(prefix + (b"\n" if prefix else b"")),
                        f"vendored config did not retain original contents: {name}")
            else:
                require(file_digest(original) == file_digest(actual),
                        f"prepared source bytes differ: {name}")
        elif stat.S_ISLNK(mode):
            require(original.readlink() == actual.readlink(),
                    f"prepared source symlink differs: {name}")
        else:
            require(stat.S_ISDIR(mode), f"unsupported pinned source inode: {name}")

    def walk(directory):
        for path in directory.iterdir():
            rel = path.relative_to(prepared)
            mode = path.lstat().st_mode
            if rel in expected:
                if stat.S_ISDIR(mode):
                    walk(path)
                continue
            if not extra(rel, mode):
                raise ValueError(f"unexpected prepared source entry: {rel}")

    walk(prepared)
    return len(expected)


def packaging_output(rel, mode, arch, additional_directories=()):
    if rel.parent != Path("."):
        return False
    packaging = {".pkgdir", f"apk-{arch}", f"ipkg-{arch}", "ipkg-install",
                 *additional_directories}
    if rel.name in packaging and stat.S_ISDIR(mode):
        # Generated package staging roots are independently authenticated.
        return True
    stamp = (rel.name in {".built", ".built_check", "version.date",
                         "Module.symvers.tmp", ".dep_files", ".autoremove"}
             or re.fullmatch(r"\.(prepared|configured)_[0-9a-f_]+(?:_check)?",
                             rel.name) is not None)
    return stamp and stat.S_ISREG(mode)


def verify(pinned, prepared, module, arch):
    require(re.fullmatch(r"wireless_[a-zA-Z0-9_]+", module), "invalid module")
    require(re.fullmatch(r"[a-zA-Z0-9_+-]+", arch), "invalid package architecture")
    count = verify_tree(pinned, prepared, lambda rel, mode:
        packaging_output(rel, mode, arch) or
        (rel.parent == Path("kernel/production/ath12k") and
         stat.S_ISREG(mode) and kbuild_output(rel.name, module)))
    print(f"Exact prepared source inventory: {count} original paths; generated outputs isolated")


def verify_dfs(pinned, archived, prepared, arch):
    """Match the pinned workspace, cargo vendor output, and actual prepared tree."""
    require(re.fullmatch(r"[a-zA-Z0-9_+-]+", arch), "invalid package architecture")
    config_path = Path(".cargo/config.toml")
    config = archived / config_path
    vendor = archived / "vendor"
    require(config.is_file() and not config.is_symlink() and
            config.parent.is_dir() and not config.parent.is_symlink(),
            "missing regular vendored cargo configuration")
    require(vendor.is_dir() and not vendor.is_symlink(), "missing regular vendor tree")
    # OpenWrt's generator appends cargo's source replacement and offline
    # mode to the original config; all other workspace files stay exact.
    def vendor_extra(rel, mode):
        if rel == Path("vendor"):
            return stat.S_ISDIR(mode)
        if rel == config_path:
            return stat.S_ISREG(mode)
        if rel == Path(".cargo"):
            return stat.S_ISDIR(mode) and {x.name for x in config.parent.iterdir()} == {"config.toml"}
        return False

    count = verify_tree(pinned, archived, vendor_extra, config_path)
    settings = tomllib.loads(config.read_text())
    require(settings.get("net", {}).get("offline") is True and
            settings.get("source", {}).get("vendored-sources", {}).get("directory") == "vendor",
            "vendored cargo configuration does not select the local offline tree")
    lock = tomllib.loads((pinned / "Cargo.lock").read_text())
    expected = Counter((item["name"], item["version"], item.get("checksum"))
                       for item in lock["package"] if "source" in item)
    found = Counter()
    verified_files = 0
    for crate in sorted(vendor.iterdir()):
        require(crate.is_dir() and not crate.is_symlink(), f"invalid vendor crate: {crate.name}")
        manifest = crate / "Cargo.toml"
        checksums = crate / ".cargo-checksum.json"
        require(manifest.is_file() and not manifest.is_symlink() and
                checksums.is_file() and not checksums.is_symlink(),
                f"missing vendor crate manifest/checksums: {crate.name}")
        package = tomllib.loads(manifest.read_text())["package"]
        checksum = json.loads(checksums.read_text())
        found[(package["name"], package["version"], checksum["package"])] += 1
        files = {str(rel): mode for rel, mode in source_entries(crate).items()
                 if not stat.S_ISDIR(mode) and rel != Path(".cargo-checksum.json")}
        require(files.keys() == checksum["files"].keys(),
                f"vendored file inventory differs: {crate.name}")
        for path, digest in checksum["files"].items():
            file = crate / path
            require(file.is_file() and file.resolve().is_relative_to(crate.resolve()) and
                    (stat.S_ISREG(files[path]) or stat.S_ISLNK(files[path])) and
                    file_digest(file).hex() == digest,
                    f"vendored file digest differs: {crate.name}/{path}")
            verified_files += 1
    require(found == expected, "vendored crate identities differ from pinned Cargo.lock")
    prepared_count = verify_tree(archived, prepared, lambda rel, mode:
        packaging_output(rel, mode, arch, ("target",)))
    print(f"Exact DFS vendor/prepared sources: {count} pinned paths, {sum(found.values())} locked crates, "
          f"{verified_files} vendor files, {prepared_count} prepared paths; generated outputs isolated")


def verify_registry_vendor(archived, cache, report):
    """Independently match retained vendor files to locked registry archives.

    Cargo vendor normalizes its checksum metadata and can omit packaging
    files. Report the omissions rather than guessing Cargo's version-specific
    selection rules. The independent original generator replay establishes
    the exact selected inventory and archive bytes.
    """
    lock = tomllib.loads((archived / "Cargo.lock").read_text())
    packages = {}
    for item in lock["package"]:
        if "source" not in item:
            continue
        require(item["source"].startswith("registry+") and
                re.fullmatch(r"[a-f0-9]{64}", item.get("checksum", "")),
                "independent replay requires locked registry archives")
        require(re.fullmatch(r"[a-zA-Z0-9_-]+", item["name"]) and
                re.fullmatch(r"[a-zA-Z0-9.+-]+", item["version"]),
                "invalid registry package identity")
        key = (item["name"], item["version"], item["checksum"])
        require(key not in packages, "ambiguous locked registry package")
        packages[key] = item["source"]
    results = []
    remaining = set(packages)
    for crate in sorted((archived / "vendor").iterdir()):
        require(crate.is_dir() and not crate.is_symlink(),
                f"invalid vendor crate: {crate.name}")
        package = tomllib.loads((crate / "Cargo.toml").read_text())["package"]
        checksum = json.loads((crate / ".cargo-checksum.json").read_text())
        key = (package["name"], package["version"], checksum["package"])
        require(key in remaining, f"unlocked or duplicate vendor crate: {crate.name}")
        remaining.remove(key)
        name, version, digest = key
        basename = f"{name}-{version}"
        archives = [candidate for candidate in sorted(cache.glob(f"*/{basename}.crate"))
                    if candidate.is_file() and not candidate.is_symlink()
                    and file_digest(candidate).hex() == digest]
        require(archives, f"missing exact locked registry archive: {basename}")
        archive = archives[0]
        original = {}
        with tarfile.open(archive, "r:*") as stream:
            seen = set()
            for item in stream:
                path = Path(item.name)
                require(not path.is_absolute() and ".." not in path.parts
                        and path.parts and path.parts[0] == basename,
                        f"unexpected registry archive path: {item.name}")
                relative = path.relative_to(basename)
                require(relative not in seen, f"duplicate registry archive path: {item.name}")
                seen.add(relative)
                if item.isdir():
                    continue
                require(relative != Path("."), "invalid registry archive root")
                if item.isfile():
                    with stream.extractfile(item) as data:
                        original[relative] = ("file", hashlib.file_digest(data, "sha256").hexdigest(),
                                              bool(item.mode & 0o111))
                elif item.issym():
                    original[relative] = ("symlink", item.linkname)
                else:
                    raise ValueError(f"unsupported registry archive inode: {item.name}")
        retained = set()
        for relative, mode in sorted(source_entries(crate).items()):
            if relative == Path(".cargo-checksum.json") or stat.S_ISDIR(mode):
                continue
            path = crate / relative
            if stat.S_ISREG(mode):
                record = ("file", file_digest(path).hex(), bool(mode & 0o111))
            elif stat.S_ISLNK(mode):
                record = ("symlink", str(path.readlink()))
            else:
                raise ValueError(f"unsupported vendor inode: {relative}")
            require(original.get(relative) == record,
                    f"vendor file differs from locked registry archive: {basename}/{relative}")
            retained.add(relative)
        require(retained, f"empty registry vendor crate: {basename}")
        require(file_digest(archive).hex() == digest,
                f"registry archive changed during verification: {basename}")
        results.append({
            "name": name, "version": version, "source": packages[key],
            "archive_sha256": digest, "archive": str(archive),
            "retained_files": len(retained), "archive_files": len(original),
            "omitted_files": sorted(str(path) for path in original.keys() - retained),
        })
    require(not remaining, "missing locked registry vendor crates")
    report.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    print(f"Locked registry archive payloads: {len(results)} crates, "
          f"{sum(p['retained_files'] for p in results)} exact retained files")


def verify_cargo_metadata(archived, cargo, report):
    # Use Cargo's actual locked source resolution rather than reconstruct
    # replacement/source ID semantics from config strings.
    archived = archived.resolve(strict=True)
    vendor = archived / "vendor"
    lock = tomllib.loads((archived / "Cargo.lock").read_text())
    expected = Counter((item["name"], item["version"], item.get("source"))
                       for item in lock["package"])
    result = subprocess.run([str(cargo), "metadata", "--locked", "--offline",
                             "--format-version", "1"], cwd=archived,
                            text=True, capture_output=True, timeout=60)
    require(result.returncode == 0,
            f"locked offline DFS Cargo resolution failed: {result.stderr}")
    metadata = json.loads(result.stdout)
    require(Path(metadata["workspace_root"]).resolve() == archived,
            "Cargo selected a different DFS workspace")
    found = Counter()
    packages = []
    for package in metadata["packages"]:
        source = package["source"]
        path = Path(package["manifest_path"]).resolve(strict=True)
        require(path.is_relative_to(archived) and
                path.is_relative_to(vendor) == (source is not None),
                f"Cargo resolved an unadmitted manifest: {path}")
        found[(package["name"], package["version"], source)] += 1
        packages.append({"name": package["name"], "version": package["version"],
                         "source": source, "manifest": str(path.relative_to(archived))})
    require(found == expected, "Cargo resolved package identities differ from the lock")
    report.write_text(json.dumps(sorted(packages, key=lambda p: p["manifest"]),
                                 indent=2) + "\n")
    print(f"Locked offline Cargo resolution: {len(packages)} exact workspace/vendor packages")


def main():
    try:
        if len(sys.argv) == 5 and sys.argv[1] == "dfs-registry":
            verify_registry_vendor(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]))
        elif len(sys.argv) == 5 and sys.argv[1] == "dfs-metadata":
            verify_cargo_metadata(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]))
        elif len(sys.argv) == 6 and sys.argv[1] == "dfs":
            verify_dfs(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), sys.argv[5])
        elif len(sys.argv) == 5:
            verify(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])
        else:
            raise SystemExit(f"usage: {sys.argv[0]} PINNED PREPARED MODULE ARCH | dfs PINNED ARCHIVED PREPARED ARCH | dfs-metadata ARCHIVED CARGO REPORT | dfs-registry ARCHIVED CACHE REPORT")
    except (ValueError, OSError) as error:
        raise SystemExit(f"Wave7 source inventory: {error}") from error


if __name__ == "__main__":
    main()
