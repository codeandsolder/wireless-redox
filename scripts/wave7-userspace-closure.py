#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resolve every actual Linux userspace executable with the target loader."""

import argparse
import json
from pathlib import Path
import re
import struct
import subprocess


def audit(root: Path) -> dict:
    loader = root / "lib/ld-musl-aarch64.so.1"
    if not loader.is_file() or not loader.resolve().is_relative_to(root):
        raise ValueError("Missing or escaping target musl loader")
    command = [
        "qemu-aarch64",
        "-L",
        str(root),
        str(loader),
        "--list",
        "--library-path",
        f"{root}/lib:{root}/usr/lib",
    ]
    report = {
        "linux_elf_objects": 0,
        "firmware_elf_objects": 0,
        "dynamic_executables": [],
        "failures": [],
    }
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(root)
        with path.open("rb") as stream:
            header = stream.read(64)
        if header[:4] != b"\x7fELF":
            continue
        # Remoteproc firmware is not executable by the Linux CPU. Its
        # exact content is independently checked by the firmware manifest.
        if relative.is_relative_to("lib/firmware") or relative.is_relative_to(
            "usr/lib/firmware"
        ):
            report["firmware_elf_objects"] += 1
            continue
        report["linux_elf_objects"] += 1
        if (
            len(header) < 64
            or header[4:6] != b"\x02\x01"
            or struct.unpack_from("<H", header, 18)[0] != 183
        ):
            report["failures"].append(
                {"file": str(relative), "reason": "not little-endian AArch64 ELF"}
            )
            continue
        if struct.unpack_from("<H", header, 16)[0] not in (2, 3):
            # Kernel modules and other relocatable objects have no interpreter.
            continue
        # Actual OpenWrt packages may strip section headers; program headers
        # remain authoritative for the executable interpreter.
        headers = subprocess.run(
            ["llvm-readelf", "-l", str(path)],
            capture_output=True,
            text=True,
            check=True,
        )
        interpreter = re.search(
            r"Requesting program interpreter: ([^\]]+)", headers.stdout
        )
        if not interpreter:
            continue
        if interpreter.group(1) != "/lib/ld-musl-aarch64.so.1":
            report["failures"].append(
                {"file": str(relative), "interpreter": interpreter.group(1)}
            )
            continue
        result = subprocess.run(
            [*command, str(path)], capture_output=True, text=True, timeout=30
        )
        libraries = []
        for line in result.stdout.splitlines():
            if "=>" not in line:
                continue
            name, destination = line.strip().split("=>", 1)
            name = name.strip()
            fields = destination.split()
            dest = fields[0] if fields else ""
            # Musl is also libc; the explicitly invoked loader can report
            # itself using the target's original PT_INTERP spelling.
            if dest == "/lib/ld-musl-aarch64.so.1" and name == "libc.so":
                libraries.append({"name": name, "path": str(loader.relative_to(root))})
                continue
            target = Path(dest)
            if (
                target.is_relative_to(root)
                and target.is_file()
                and target.resolve().is_relative_to(root)
            ):
                libraries.append(
                    {"name": name, "path": str(target.relative_to(root))}
                )
            else:
                report["failures"].append(
                    {"file": str(relative), "unexpected_resolution": line}
                )
        if result.returncode or result.stderr or not libraries:
            report["failures"].append(
                {
                    "file": str(relative),
                    "status": result.returncode,
                    "stderr": result.stderr,
                    "stdout": result.stdout,
                }
            )
        report["dynamic_executables"].append(
            {"file": str(relative), "libraries": libraries}
        )
    if not report["dynamic_executables"]:
        report["failures"].append({"reason": "no dynamic target executables"})
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    report = audit(args.root.resolve(strict=True))
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(
        f"{report['linux_elf_objects']} Linux ELF objects, "
        f"{report['firmware_elf_objects']} firmware ELF objects, "
        f"{len(report['dynamic_executables'])} dynamic executables, "
        f"{len(report['failures'])} failures"
    )
    for failure in report["failures"]:
        print(json.dumps(failure))
    return bool(report["failures"])


if __name__ == "__main__":
    raise SystemExit(main())
