#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated native host FTM experiment, under atomic hardware lease and recovery holds."""
import argparse
import re
import runpy
import signal
import subprocess as sp
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("link_policy", type=Path)
    parser.add_argument("harness", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("module", type=Path)
    parser.add_argument("helper", type=Path)
    parser.add_argument("bpf", type=Path)
    parser.add_argument("name")
    parser.add_argument("--preload", action="store_true")
    parser.add_argument("--burst", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", args.name):
        parser.error("Invalid evidence prefix")
    h = args.harness.resolve()
    journal = h/(args.name+".json")
    if journal.exists():
        raise FileExistsError(journal)
    link = runpy.run_path(str(args.link_policy.resolve()))
    state, set_state, remote, dump = (link[n] for n in ("state", "set_state", "remote", "dump"))
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, link["interrupted"])
    if remote("uname", "-r").strip() != "7.4.0-rc1-2-cachyos-rc":
        raise RuntimeError("Unexpected original Wyse boot")
    original = state()
    if set(original.values()) != {"1"}:
        raise RuntimeError(f"Unexpected original link policy: {original}")
    expected = original | dict.fromkeys(("l0s_aspm", "l1_1_aspm", "l1_2_aspm"), "0")
    evidence = dict(original=original, tested=expected, restored=None, capture=None)
    dump(journal, evidence)
    try:
        set_state(expected)
        before = remote("sudo", "-n", "lspci", "-vv", "-s", "02:00.0")
        log = h/(args.name+".log")
        with log.open("x") as out:
            result = sp.run(["bash", str(args.inventory.resolve()), "native-host-burst-monitor" if args.burst else "native-host-preload-monitor" if args.preload else "native-host-monitor", str(h),
                             str(args.module.resolve()), str(args.helper.resolve()), str(args.bpf.resolve())],
                            cwd=h, stdout=out, stderr=sp.STDOUT)
        match = re.search(r"^results: (.+)$", log.read_text(), re.M)
        if not match:
            raise RuntimeError(f"No capture directory in {log}")
        capture = Path(match.group(1)).resolve()
        if capture.parent != h.parents[2]/"hostapd-preparation":
            raise RuntimeError(f"Unexpected capture directory: {capture}")
        evidence["capture"] = str(capture)
        dump(journal, evidence)
        after = state()
        dump(capture/"pcie-aspm.json", dict(label=args.name, before=expected, after=after))
        (capture/"pcie-before.txt").write_text(before)
        (capture/"pcie-after.txt").write_text(remote("sudo", "-n", "lspci", "-vv", "-s", "02:00.0"))
        for file in ("pcie-aspm.json", "pcie-before.txt", "pcie-after.txt"):
            sp.run(["chown", "jan:jan", str(capture/file)], check=True)
        if result.returncode or expected != after:
            raise RuntimeError(f"Trial failed ({result.returncode}): {capture}")
        print(args.name, capture, flush=True)
    finally:
        set_state(original)
        evidence["restored"] = state()
        dump(journal, evidence)
        sp.run(["chown", "jan:jan", str(journal)], check=True)
        print("verified restored link state", evidence["restored"], flush=True)


if __name__ == "__main__":
    main()
