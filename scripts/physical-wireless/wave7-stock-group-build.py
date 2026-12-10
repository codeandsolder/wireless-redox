#!/usr/bin/env python3
"""Replay the exact archived Wave7 stock build in a private scratch tree.

Run with uv run --no-project python. Never modify the archived originals.
Input: SCRATCH/backports, SCRATCH/kernel, SCRATCH/original-ath12k.ko.
The source archive must be the unmodified aql-source from 2026-11-30.
"""
from pathlib import Path
import argparse
import hashlib
import shlex
import subprocess

MODULE = Path("drivers/net/wireless/ath/ath12k")
OBJECTS = ("core.o", "qmi.o", "ahb.o", "wmi.o")
OLD_TOOL = "/home/jan/projects/wave7-rebase-20261127-wbm/staging_dir/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl/bin"
OLD_KERNEL = "/home/jan/build/wave7/rebase-20261127/build_dir/target-aarch64_cortex-a53_musl/linux-qualcommbe_ipq53xx/linux-6.18.64"
OLD_BACKPORTS = "/home/jan/build/wave7/rebase-20261127/tso-preflight-20261128/source"
STOCK_SHA = "0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30"
SYMVERS_SHA = "deb03395fd135a8bc0327ab85b73c9c7886a3a33fcb9fcaed51ac5530a20814b"
OBJECT_SHA = {
    "core.o": "60215947c3908f9791f0aab961acf49c829ecc9af5ed4673df066681f006180c",
    "qmi.o": "ecbd37d9ce36ab29da3dbc93fdd30e06b33a1d8e0891851b6c9f4143226b4252",
    "ahb.o": "46adc98b58c61776228180601cc2440f2786c8641c2e183ba902f3c99728ddea",
    "wmi.o": "949cdccc78976adfe8cc3e8a39e010efab012d57ce8cf438167ee5bd9c0892d5",
}
NEW_IMPORTS = {
    "ktime_get_with_offset", "of_machine_compatible_match", "timer_shutdown_sync",
    # Concurrent diagnostic sampler: rescheduling and online CPU selection.
    "__cond_resched", "nr_cpu_ids",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def run(args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True)


def output(args):
    return subprocess.check_output(args, text=True).strip()


def symbols(path, flag, prefix=""):
    return {
        line.split()[-1]
        for line in output(["llvm-nm", flag, str(path)]).splitlines()
        if line.strip() and line.split()[-1].startswith(prefix)
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("toolchain_bin", type=Path)
    args = parser.parse_args()
    root = args.scratch.resolve()
    tree, kernel = root / "backports", root / "kernel"
    tool = args.toolchain_bin.resolve()
    stock = root / "original-ath12k.ko"
    candidate = root / "candidate-ath12k.ko"
    patch = Path(__file__).with_name("wave7-stock-group.patch").resolve()
    objcopy = str(tool / "aarch64-openwrt-linux-musl-objcopy")
    require(sha(stock) == STOCK_SHA, "wrong stock module")
    require(sha(kernel / "Module.symvers") == SYMVERS_SHA, "wrong stock kernel")
    require(not candidate.exists(), "candidate already exists; use fresh scratch")

    def replay(name):
        target = MODULE / name
        command_file = tree / target.parent / ("." + target.name + ".cmd")
        with command_file.open() as handle:
            command = handle.readline().split(":=", 1)[1]
        argv = [
            arg.replace(OLD_TOOL, str(tool))
            .replace(OLD_KERNEL, str(kernel))
            .replace(OLD_BACKPORTS, str(tree))
            for arg in shlex.split(command)
        ]
        if argv[0] == "/usr/local/bin/sccache":
            argv[0] = "/usr/local/libexec/sccache-client"
        require(
            argv[0] in {
                "/usr/local/libexec/sccache-client",
                str(tool / "aarch64-openwrt-linux-musl-ld"),
            },
            "unrecognized recorded tool",
        )
        run(argv, tree)
        print("REPLAY", name, flush=True)

    # Prove the source, compiler, headers and flags reproduce the original
    # machine code, data, symbols and relocations before applying the patch.
    for name in OBJECTS:
        replay(name)
        stripped = root / (name + ".nodbg")
        run([objcopy, "--strip-debug", str(tree / MODULE / name), str(stripped)])
        require(sha(stripped) == OBJECT_SHA[name], f"{name}: stock reproduction mismatch")
        stripped.unlink()
        print("BASELINE", name, OBJECT_SHA[name], flush=True)

    run(["patch", "--batch", "--forward", "--fuzz=0", "-p1", "-i", str(patch)], tree)
    for name in (*OBJECTS, "ath12k.o", "ath12k.ko"):
        replay(name)
    # Keep local function names for the private qualification trace.
    run([objcopy, "--strip-debug", str(tree / MODULE / "ath12k.ko"), str(candidate)])

    verify_candidate(stock, candidate, kernel)


def verify_candidate(stock, candidate, kernel):
    require(sha(stock) == STOCK_SHA, "wrong stock module")
    require(sha(kernel / "Module.symvers") == SYMVERS_SHA, "wrong stock kernel")
    added = symbols(candidate, "-u") - symbols(stock, "-u")
    require(added == NEW_IMPORTS, f"unexpected added imports: {sorted(added)}")
    require(
        symbols(candidate, "--defined-only", "__kstrtab_")
        == symbols(stock, "--defined-only", "__kstrtab_"),
        "exported symbol set changed",
    )
    for field in ("name", "vermagic", "depends", "license"):
        require(
            output(["modinfo", "-F", field, str(candidate)])
            == output(["modinfo", "-F", field, str(stock)]),
            f"module {field} changed",
        )
    exports = {line.split()[1] for line in (kernel / "Module.symvers").read_text().splitlines() if line}
    require(added <= exports, f"missing kernel exports: {sorted(added - exports)}")
    print("CANDIDATE", sha(candidate), str(candidate), flush=True)


if __name__ == "__main__":
    main()
