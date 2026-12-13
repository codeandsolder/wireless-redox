#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare the actual image root to an independent OpenWrt package installation."""

import hashlib
import json
import os
import pathlib
import stat
import sys


def inventory(root):
    root = pathlib.Path(root).resolve(strict=True)
    if root == pathlib.Path("/") or not root.is_dir():
        raise ValueError(f"invalid image root: {root}")
    entries = {}
    links = {}

    def visit(directory):
        with os.scandir(directory) as children:
            for child in children:
                path = pathlib.Path(child.path)
                name = path.relative_to(root).as_posix()
                info = child.stat(follow_symlinks=False)
                mode = info.st_mode
                entry = {"mode": mode}
                if stat.S_ISDIR(mode):
                    visit(path)
                elif stat.S_ISLNK(mode):
                    entry["target"] = os.readlink(path)
                elif stat.S_ISREG(mode):
                    with path.open("rb") as stream:
                        entry["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
                    entry["bytes"] = info.st_size
                    if info.st_nlink > 1:
                        links.setdefault((info.st_dev, info.st_ino), []).append(name)
                else:
                    raise ValueError(f"unexpected image inode: {name}")
                entries[name] = entry

    visit(root)
    for names in links.values():
        if len(names) > 1:
            names.sort()
            for name in names:
                entries[name]["hardlinks"] = names
    return entries


def digest(entries):
    return hashlib.sha256(
        json.dumps(entries, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()


def compare(expected, actual):
    differences = [
        {"path": path, "replayed": expected.get(path), "image": actual.get(path)}
        for path in sorted(expected.keys() | actual.keys())
        if expected.get(path) != actual.get(path)
    ]
    return {
        "replayed_entries": len(expected),
        "image_entries": len(actual),
        "replayed_inventory_sha256": digest(expected),
        "image_inventory_sha256": digest(actual),
        "differences": differences,
    }


def verify_report(root, report):
    with open(report, encoding="utf-8") as stream:
        result = json.load(stream)
    entries = inventory(root)
    current = digest(entries)
    if (result["differences"] or result["image_entries"] != len(entries)
            or result["replayed_entries"] != len(entries)
            or result["image_inventory_sha256"] != current
            or result["replayed_inventory_sha256"] != current):
        raise ValueError("image root no longer matches the original replay receipt")
    print(f"Image root still matches replay receipt: {len(entries)} entries; SHA256 {current}")


def verify_payload(replayed_root, image_root, report):
    # The complete archive inventory is independently compared with the
    # recipe output first. A shared directory can acquire other packages'
    # entries, so verify all payload inodes, not the whole image subtree.
    replayed_root = pathlib.Path(replayed_root).resolve(strict=True)
    image_root = pathlib.Path(image_root).resolve(strict=True)
    expected = inventory(replayed_root)
    for name, entry in sorted(expected.items()):
        path = image_root / name
        info = path.lstat()
        if path.parent.resolve(strict=True) != path.parent:
            raise ValueError(f"redirected installed payload parent: {name}")
        mode = entry["mode"]
        if stat.S_ISDIR(mode):
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError(f"installed payload directory differs: {name}")
            continue
        if mode != info.st_mode:
            raise ValueError(f"installed payload mode differs: {name}")
        if stat.S_ISLNK(mode):
            if os.readlink(path) != entry["target"]:
                raise ValueError(f"installed payload link differs: {name}")
        else:
            with path.open("rb") as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual != entry["sha256"] or info.st_size != entry["bytes"]:
                raise ValueError(f"installed payload bytes differ: {name}")
            # Preserve explicit hardlink identity when the package uses it.
            for link in entry.get("hardlinks", []):
                if not os.path.samestat(info, (image_root / link).lstat()):
                    raise ValueError(f"installed payload hardlink differs: {name}")
    result = {"entries": len(expected), "inventory_sha256": digest(expected),
              "payload_files": sum(not stat.S_ISDIR(x["mode"]) for x in expected.values()),
              "files": {name: entry for name, entry in sorted(expected.items())
                        if not stat.S_ISDIR(entry["mode"])},
              "differences": []}
    with open(report, "x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(f"Exact installed package payload: {result['payload_files']} files/links")


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "--verify-payload":
        verify_payload(*sys.argv[2:])
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "--verify-report":
        verify_report(sys.argv[2], sys.argv[3])
        return 0
    if len(sys.argv) != 4:
        raise SystemExit(f"usage: {sys.argv[0]} REPLAYED_ROOT IMAGE_ROOT REPORT")
    result = compare(inventory(sys.argv[1]), inventory(sys.argv[2]))
    with open(sys.argv[3], "x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    if result["differences"]:
        for item in result["differences"]:
            print(f"image root differs from replay: {item['path']}", file=sys.stderr)
        return 1
    print(
        f"Exact independently replayed image root: {result['image_entries']} entries; "
        f"inventory SHA256 {result['image_inventory_sha256']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
