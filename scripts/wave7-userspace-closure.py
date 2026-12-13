#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify executable and runtime-extension closure in an actual Wave7 image."""

import argparse
from collections.abc import Iterable
import json
from pathlib import Path
import re
import struct
import subprocess


INTERPRETER = "/lib/ld-musl-aarch64.so.1"
LOADER_PATH = Path(INTERPRETER.lstrip("/"))
UCODE_DIRECTORY = Path("usr/lib/ucode")
PPPD_DIRECTORY = Path("usr/lib/pppd")
REQUIRED_UCODE_MODULES = {"nl80211", "rtnl", "ubus"}


def contained_file(root: Path, relative: Path) -> bool:
    path = root / relative
    return path.is_file() and path.resolve().is_relative_to(root)


def target_command(root: Path) -> list[str]:
    if not contained_file(root, LOADER_PATH):
        raise ValueError("Missing or escaping target musl loader")
    return [
        "qemu-aarch64", "-L", str(root), str(root / LOADER_PATH),
        "--library-path", f"{root}/lib:{root}/usr/lib",
    ]


def loader_closure(
    root: Path, owner: Path, plugin: Path | None = None
) -> tuple[dict, list[dict]]:
    relative = plugin if plugin is not None else owner
    record = {"file": str(relative), "libraries": []}
    if plugin is not None:
        record["owner"] = str(owner)
    failures = []
    if not contained_file(root, owner) or not contained_file(root, relative):
        return record, [{
            "file": str(relative),
            "reason": "missing or escaping runtime owner or object",
        }]
    command = [*target_command(root), "--list"]
    if plugin is not None:
        # musl list mode resolves the original executable and its extension
        # in one symbol scope without starting the executable or constructors.
        command.extend(["--preload", str(root / plugin)])
    result = subprocess.run(
        [*command, str(root / owner)], capture_output=True, text=True, timeout=30
    )
    for line in result.stdout.splitlines():
        if "=>" not in line:
            continue
        name, destination = line.strip().split("=>", 1)
        name = name.strip()
        dest = destination.strip().rsplit(" (", 1)[0]
        if dest == INTERPRETER and name == "libc.so":
            target = LOADER_PATH
        else:
            target = Path(dest)
            if not target.is_relative_to(root):
                failures.append({"file": str(relative), "unexpected_resolution": line})
                continue
            target = target.relative_to(root)
        if not contained_file(root, target):
            failures.append({"file": str(relative), "unexpected_resolution": line})
            continue
        record["libraries"].append({"name": name, "path": str(target)})
    if result.returncode or result.stderr or not record["libraries"]:
        failures.append({
            "file": str(relative), "status": result.returncode,
            "stderr": result.stderr, "stdout": result.stdout,
        })
    if plugin is not None and not any(
        (root / lib["path"]).resolve() == (root / plugin).resolve()
        for lib in record["libraries"]
    ):
        failures.append({
            "file": str(relative),
            "reason": "requested extension absent from target loader closure",
        })
    return record, failures


def required_ucode_modules(packages: Iterable[str]) -> set[str]:
    modules = {
        name.removeprefix("ucode-mod-")
        for name in packages if name.startswith("ucode-mod-")
    }
    if not REQUIRED_UCODE_MODULES <= modules:
        raise ValueError("Missing required wireless ucode package selection")
    if any(not re.fullmatch(r"[a-zA-Z0-9_-]+", name) for name in modules):
        raise ValueError("Invalid selected ucode module name")
    return modules


def runtime_plugins(root: Path, required: set[str]) -> tuple[list[dict], list[dict]]:
    """Use installed plugin namespaces and real process owners, not a global symbol union."""
    records, failures = [], []
    ucode = Path("usr/bin/ucode")
    ucode_modules = sorted((root / UCODE_DIRECTORY).rglob("*.so"))
    present = {path.stem for path in ucode_modules if path.parent == root / UCODE_DIRECTORY}
    for name in sorted(required - present):
        failures.append({
            "file": str(UCODE_DIRECTORY / (name + ".so")),
            "reason": "selected ucode extension absent",
        })
    for path in ucode_modules:
        relative = path.relative_to(root)
        record, errors = loader_closure(root, ucode, relative)
        record["kind"] = "ucode"
        records.append(record)
        failures.extend(errors)
        if errors:
            continue
        # The real ucode runtime must also find the entry symbol and execute
        # module initialization. Restrict its search path to the admitted image
        # instead of allowing fallback to host files or another module tree.
        module = relative.relative_to(UCODE_DIRECTORY).with_suffix("")
        if any(not re.fullmatch(r"[a-zA-Z0-9_-]+", part) for part in module.parts):
            failures.append({"file": str(relative), "reason": "invalid ucode module name"})
            continue
        pattern = str(root / UCODE_DIRECTORY / "*.so")
        expression = (
            f"REQUIRE_SEARCH_PATH = [{json.dumps(pattern)}]; "
            f"print(type(require({json.dumps('.'.join(module.parts))})));"
        )
        result = subprocess.run(
            [*target_command(root), str(root / ucode), "-e", expression],
            capture_output=True, text=True, timeout=30,
        )
        record["initialized"] = (
            result.returncode == 0 and result.stdout == "object" and not result.stderr
        )
        if not record["initialized"]:
            failures.append({
                "file": str(relative), "reason": "target ucode initialization failed",
                "status": result.returncode, "stderr": result.stderr, "stdout": result.stdout,
            })

    # The other runtime owners are selected by actual OpenWrt install paths:
    # pppd's versioned plugin directory, uclient's TLS dlopen provider, and
    # procd's setlbf preload (checked with the installed BusyBox consumer).
    # List mode is important: pppd plugin activation requires privileges and
    # service/network startup is not part of offline admission.
    candidates = [
        (p.relative_to(root), Path("usr/sbin/pppd"), "pppd")
        for p in sorted((root / PPPD_DIRECTORY).rglob("*.so"))
    ]
    for relative, owner, kind in (
        (Path("lib/libustream-ssl.so"), Path("bin/uclient-fetch"), "uclient-tls"),
        (Path("lib/libsetlbf.so"), Path("bin/busybox"), "service-preload"),
    ):
        path = root / relative
        if path.exists() or path.is_symlink():
            candidates.append((relative, owner, kind))
    for relative, owner, kind in candidates:
        record, errors = loader_closure(root, owner, relative)
        record["kind"] = kind
        records.append(record)
        failures.extend(errors)
    return records, failures


def audit(root: Path, required: set[str]) -> dict:
    target_command(root)
    report = {
        "linux_elf_objects": 0, "firmware_elf_objects": 0,
        "dynamic_executables": [], "runtime_plugins": [],
        "required_ucode_modules": sorted(required),
        "unexercised_shared_objects": [], "failures": [],
    }
    shared_objects = set()
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(root)
        with path.open("rb") as stream:
            header = stream.read(64)
        if header[:4] != b"\x7fELF":
            continue
        # Remoteproc firmware is qualified by its separate exact manifest.
        if relative.is_relative_to("lib/firmware") or relative.is_relative_to("usr/lib/firmware"):
            report["firmware_elf_objects"] += 1
            continue
        report["linux_elf_objects"] += 1
        if (
            len(header) < 64 or header[4:6] != b"\x02\x01"
            or struct.unpack_from("<H", header, 18)[0] != 183
        ):
            report["failures"].append({
                "file": str(relative), "reason": "not little-endian AArch64 ELF",
            })
            continue
        elf_type = struct.unpack_from("<H", header, 16)[0]
        if elf_type not in (2, 3):
            continue
        # Section headers may have been stripped; PT_INTERP is authoritative.
        headers = subprocess.run(
            ["llvm-readelf", "-l", str(path)], capture_output=True, text=True, check=True
        )
        interpreter = re.search(r"Requesting program interpreter: ([^\]]+)", headers.stdout)
        if not interpreter:
            if elf_type == 3 and re.search(r"^\s*DYNAMIC\s", headers.stdout, re.MULTILINE):
                shared_objects.add(relative)
            continue
        if interpreter.group(1) != INTERPRETER:
            report["failures"].append({"file": str(relative), "interpreter": interpreter.group(1)})
            continue
        record, failures = loader_closure(root, relative)
        report["dynamic_executables"].append(record)
        report["failures"].extend(failures)
    if not report["dynamic_executables"]:
        report["failures"].append({"reason": "no dynamic target executables"})
    plugins, failures = runtime_plugins(root, required)
    report["runtime_plugins"] = plugins
    report["failures"].extend(failures)
    exercised = {
        (root / lib["path"]).resolve().relative_to(root)
        for record in report["dynamic_executables"] + plugins
        for lib in record["libraries"]
    }
    # An unreferenced DSO can require symbols from its eventual consumer.
    # Do not silently call it qualified or invent an arbitrary consumer.
    report["unexercised_shared_objects"] = sorted(str(path) for path in shared_objects - exercised)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("selected_packages", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    required = required_ucode_modules(args.selected_packages.read_text().splitlines())
    report = audit(args.root.resolve(strict=True), required)
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(
        f"{report['linux_elf_objects']} Linux ELF objects, "
        f"{report['firmware_elf_objects']} firmware ELF objects, "
        f"{len(report['dynamic_executables'])} dynamic executables, "
        f"{len(report['runtime_plugins'])} runtime extensions, "
        f"{len(report['unexercised_shared_objects'])} unexercised shared objects, "
        f"{len(report['failures'])} failures"
    )
    for failure in report["failures"]:
        print(json.dumps(failure))
    return bool(report["failures"])


if __name__ == "__main__":
    raise SystemExit(main())
