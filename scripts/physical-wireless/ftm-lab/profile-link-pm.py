#!/usr/bin/env python3
"""Run exact stock-kernel FTM controls under the atomic Wyse/Asus lease.

The original enabled state is journalled before any change, and restored
between trials and on exit. Linux may couple link states; reject any
unrequested change rather than label the resulting capture incorrectly.
"""
import argparse
import json
from pathlib import Path
import re
import signal
import subprocess as sp

ATTRS = ("l0s_aspm", "l1_aspm", "l1_1_aspm", "l1_2_aspm", "l1_1_pcipm", "l1_2_pcipm")
LINK = "/sys/bus/pci/devices/0000:02:00.0/link/"
OPTIONS = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=2"]
SSH = ["runuser", "-u", "jan", "--", "ssh", *OPTIONS, "acer", "ssh", *OPTIONS, "wyse-eth"]
TRIALS = {
    "control": ((), 1, 1),
    "no-l1-2": (("l1_2_aspm",), 1, 1),
    "no-aspm-substates": (("l1_1_aspm", "l1_2_aspm"), 1, 1),
    "no-l1": (tuple(name for name in ATTRS if name != "l0s_aspm"), 1, 1),
    "no-l0s-or-aspm-substates": (("l0s_aspm", "l1_1_aspm", "l1_2_aspm"), 1, 1),
    "multi-no-l0s-or-aspm-substates": (("l0s_aspm", "l1_1_aspm", "l1_2_aspm"), 16, 3),
    "multi-no-l1": (tuple(name for name in ATTRS if name != "l0s_aspm"), 16, 3),
    "no-link-pm": (ATTRS, 1, 1),
    "multi-no-link-pm": (ATTRS, 16, 3),
}


def remote(*argv, data=None):
    return sp.run([*SSH, *argv], input=data, capture_output=True, text=True,
                  timeout=20, check=True).stdout


def state():
    # One management connection for an entire observed state. A timeout
    # is not evidence that a write did or did not reach the device.
    for attempt in range(3):
        try:
            raw = remote("cat", *(LINK + name for name in ATTRS)).split()
            result = dict(zip(ATTRS, raw, strict=True))
            if not set(result.values()) <= {"0", "1"}:
                raise ValueError(f"Invalid PCIe state: {result}")
            return result
        except (sp.TimeoutExpired, sp.CalledProcessError):
            if attempt == 2:
                raise


def set_attr(name, value):
    if name not in ATTRS or value not in ("0", "1"):
        raise ValueError((name, value))
    for attempt in range(3):
        if state()[name] == value:
            return
        try:
            remote("sudo", "-n", "tee", LINK + name, data=value + "\n")
        except (sp.TimeoutExpired, sp.CalledProcessError):
            # Re-observe before retrying an ambiguous posted operation.
            if state()[name] == value:
                return
            if attempt == 2:
                raise
        if state()[name] == value:
            return
    raise RuntimeError(f"PCIe setting {name} did not reach {value}")


def set_state(expected):
    # L1 must be enabled before enabling its substates; disable substates
    # before L1. All writes are per-device kernel link controls.
    order = ("l1_aspm",) if expected["l1_aspm"] == "1" else ()
    order += ("l1_2_aspm", "l1_1_aspm", "l1_2_pcipm", "l1_1_pcipm", "l0s_aspm")
    if expected["l1_aspm"] == "0":
        order += ("l1_aspm",)
    observed = state()
    for name in order:
        if observed[name] != expected[name]:
            set_attr(name, expected[name])
            observed = state()
    if observed != expected:
        raise RuntimeError(f"Link-state mismatch: {observed}, expected {expected}")


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def run(harness, label, expected, frames, limit, units):
    if state() != expected:
        raise RuntimeError("Unexpected link state before FTM trial")
    before = remote("sudo", "-n", "lspci", "-vv", "-s", "02:00.0")
    log = harness / (label + ".log")
    with log.open("x") as out:
        result = sp.run(["bash", str(harness/"run-native-engine-stock.sh"),
                         str(units), "1", "0", "7" if limit > 1 else "0", str(frames), "6",
                         "255", "1", str(limit)], cwd=harness, stdout=out, stderr=sp.STDOUT)
    match = re.search(r"^results: (.+)$", log.read_text(), re.M)
    if not match:
        raise RuntimeError(f"No capture directory in {log}")
    capture = Path(match.group(1)).resolve()
    if capture.parent != harness.parents[3] / "hostapd-preparation":
        raise RuntimeError(f"Unexpected capture directory: {capture}")
    after = state()
    dump(capture/"pcie-aspm.json", dict(label=label, before=expected, after=after, units=units))
    (capture/"pcie-before.txt").write_text(before)
    (capture/"pcie-after.txt").write_text(remote("sudo", "-n", "lspci", "-vv", "-s", "02:00.0"))
    for name in ("pcie-aspm.json", "pcie-before.txt", "pcie-after.txt"):
        sp.run(["chown", "jan:jan", str(capture/name)], check=True)
    if result.returncode or expected != after:
        raise RuntimeError(f"Trial failed ({result.returncode}): {capture}, state {after}")
    if (capture/"route-bus-profile.bin").stat().st_size != 1416:
        raise ValueError(f"Invalid BAR profiling receipt: {capture}")
    print(label, capture, flush=True)
    return str(capture)


def interrupted(signum, _frame):
    raise InterruptedError(f"signal {signum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--units", type=int, choices=(32, 64), default=64)
    parser.add_argument("harness", type=Path)
    parser.add_argument("name", help="Unique evidence prefix")
    parser.add_argument("trials", nargs="+", choices=TRIALS)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", args.name):
        parser.error("Invalid evidence prefix")
    harness = args.harness.resolve()
    journal = harness/(args.name + ".json")
    if journal.exists() or len(set(args.trials)) != len(args.trials):
        parser.error("Evidence prefix already used or duplicate trial names")
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupted)
    if remote("uname", "-r").strip() != "7.4.0-rc1-2-cachyos-rc":
        raise RuntimeError("Unexpected original kernel")
    original = state()
    if set(original.values()) != {"1"}:
        raise RuntimeError(f"Unexpected original link state: {original}")
    evidence = dict(original=original, restored=None, captures={}, units=args.units)
    dump(journal, evidence)
    try:
        for trial in args.trials:
            set_state(original)
            disabled, frames, limit = TRIALS[trial]
            expected = original | dict.fromkeys(disabled, "0")
            set_state(expected)
            evidence["captures"][trial] = run(harness, args.name + "-" + trial, expected, frames, limit, args.units)
            dump(journal, evidence)
    finally:
        set_state(original)
        evidence["restored"] = state()
        dump(journal, evidence)
        print("verified restored link state", evidence["restored"], flush=True)


if __name__ == "__main__":
    main()
