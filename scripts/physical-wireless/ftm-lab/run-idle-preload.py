#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the same-latch idle-preload control under the atomic hardware lease."""
import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess as sp
import signal

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("link_policy", type=Path)
    parser.add_argument("harness", type=Path)
    parser.add_argument("image", type=int, choices=(1, 2))
    parser.add_argument("--attempt", type=int, default=1)
    args = parser.parse_args()
    if args.attempt < 1:
        parser.error("attempt must be positive")
    link = runpy.run_path(str(args.link_policy.resolve()))
    state, set_state, remote = (link[name] for name in ("state", "set_state", "remote"))
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, link["interrupted"])
    harness = args.harness.resolve()
    name = f"preload-{args.image}" + (f"-attempt-{args.attempt}" if args.attempt != 1 else "")
    for dependency in ("trace.py", "trace-helper.sh", "hostapd.conf", "tmr-classified.bpf.o",
                       "qualified-module.sha256", "test-leased-native-engine.sh"):
        if not (harness/dependency).is_file():
            raise FileNotFoundError(harness/dependency)
    journal = harness/(name + ".json")
    if journal.exists():
        raise FileExistsError(journal)
    if remote("uname", "-r").strip() != "7.4.0-rc1-2-cachyos-rc":
        raise RuntimeError("Unexpected original Wyse boot")
    original = state()
    if set(original.values()) != {"1"}:
        raise RuntimeError(f"Unexpected original link policy: {original}")
    expected = original | dict.fromkeys(("l0s_aspm", "l1_1_aspm", "l1_2_aspm"), "0")
    evidence = dict(original=original, tested=expected, restored=None, capture=None)
    dump = link["dump"]
    dump(journal, evidence)
    try:
        set_state(expected)
        before = remote("sudo", "-n", "lspci", "-vv", "-s", "02:00.0")
        log = harness/(name + ".log")
        with log.open("x") as out:
            result = sp.run(["bash", str(harness/"test-leased-native-engine.sh"),
                             "monitor", "6", "1", "255", "0x3802", "0x1000",
                             "32", "0", "0", "1", "0", "1", str(args.image)],
                            cwd=harness, stdout=out, stderr=sp.STDOUT)
        match = re.search(r"^results: (.+)$", log.read_text(), re.M)
        if not match:
            raise RuntimeError(f"No capture directory in {log}")
        capture = Path(match.group(1)).resolve()
        if capture.parent != harness.parents[3]/"hostapd-preparation":
            raise RuntimeError(f"Unexpected capture directory: {capture}")
        evidence["capture"] = str(capture)
        dump(journal, evidence)
        after = state()
        dump(capture/"pcie-aspm.json", dict(label=name, before=expected, after=after, units=32))
        (capture/"pcie-before.txt").write_text(before)
        (capture/"pcie-after.txt").write_text(remote("sudo", "-n", "lspci", "-vv", "-s", "02:00.0"))
        for file in ("pcie-aspm.json", "pcie-before.txt", "pcie-after.txt"):
            sp.run(["chown", "jan:jan", str(capture/file)], check=True)
        if result.returncode or expected != after:
            raise RuntimeError(f"Trial failed ({result.returncode}): {capture}")
        print(name, capture, flush=True)
    finally:
        set_state(original)
        evidence["restored"] = state()
        dump(journal, evidence)
        print("verified restored link state", evidence["restored"], flush=True)

if __name__ == "__main__":
    main()
