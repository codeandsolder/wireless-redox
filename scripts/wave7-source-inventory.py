#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a prepared native OpenWrt package's sources to the verified Git archive."""

import hashlib
from pathlib import Path
import re
import stat
import sys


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


def verify(pinned, prepared, module, arch):
    require(pinned.is_dir() and not pinned.is_symlink()
            and prepared.is_dir() and not prepared.is_symlink(),
            "regular pinned and prepared source roots required")
    require(re.fullmatch(r"wireless_[a-zA-Z0-9_]+", module), "invalid module")
    require(re.fullmatch(r"[a-zA-Z0-9_+-]+", arch), "invalid package architecture")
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
            require(file_digest(original) == file_digest(actual),
                    f"prepared source bytes differ: {name}")
        elif stat.S_ISLNK(mode):
            require(original.readlink() == actual.readlink(),
                    f"prepared source symlink differs: {name}")
        else:
            require(stat.S_ISDIR(mode), f"unsupported pinned source inode: {name}")

    packaging = {".pkgdir", f"apk-{arch}", f"ipkg-{arch}", "ipkg-install"}
    output = Path("kernel/production/ath12k")

    def walk(directory):
        for path in directory.iterdir():
            rel = path.relative_to(prepared)
            mode = path.lstat().st_mode
            if rel in expected:
                if stat.S_ISDIR(mode):
                    walk(path)
                continue
            if rel.parent == Path("."):
                if rel.name in packaging and stat.S_ISDIR(mode):
                    # These are generated package staging roots, not Kbuild
                    # inputs; their payloads are independently authenticated.
                    continue
                stamp = (rel.name in {".built", ".built_check", "version.date",
                                     "Module.symvers.tmp", ".dep_files", ".autoremove"}
                         or re.fullmatch(r"\.(prepared|configured)_[0-9a-f_]+(?:_check)?",
                                         rel.name) is not None)
                if stamp and stat.S_ISREG(mode):
                    continue
            if rel.parent == output and stat.S_ISREG(mode) and kbuild_output(rel.name, module):
                continue
            raise ValueError(f"unexpected prepared source entry: {rel}")

    walk(prepared)
    print(f"Exact prepared source inventory: {len(expected)} original paths; generated outputs isolated")


def main():
    if len(sys.argv) != 5:
        raise SystemExit(f"usage: {sys.argv[0]} PINNED PREPARED MODULE ARCH")
    try:
        verify(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    except (ValueError, OSError) as error:
        raise SystemExit(f"Wave7 source inventory: {error}") from error


if __name__ == "__main__":
    main()
