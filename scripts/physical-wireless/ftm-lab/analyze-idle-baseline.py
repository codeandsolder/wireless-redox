#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Inventory complete stock idle snapshots; absence of activity is not a lease."""
import argparse
from collections import Counter
import hashlib
import json
import re
from pathlib import Path
import struct

ROW = struct.Struct('<2Q124I')
REGISTERS = (68, 69, 70, 71, 72, 73, 74, 75, 76, 80, 87, 88, 91)


def command_phase(captures):
    """Match one logged send to the sampler interval; do not infer timing
    from a directory name or from a state observed after a command."""
    sources, counts = [], Counter()
    for directory in sorted(set(captures)):
        log = directory/'wyse-dmesg.txt'
        if not log.is_file():
            continue
        raw = (directory/'snapshots.bin').read_bytes()
        rows = list(ROW.iter_unpack(raw))
        if not rows:
            continue
        log_bytes = log.read_bytes()
        sends = [int(x) for x in re.findall(rb'ftm_active: send_ns=(\d+) command=', log_bytes)
                 if rows[0][0]-10_000_000 <= int(x) <= rows[-1][1]]
        if len(sends) != 1:
            continue
        send = sends[0]
        local = Counter()
        for start,end,*w in rows:
            if not (w[0] == 1 and w[1] == 255 and
                    w[48] == w[114] == w[123] == 0xd803 and
                    w[112] >> 28 == w[113] >> 28):
                continue
            phase = 'pre' if end < send else 'post' if start >= send else 'overlap'
            key = (phase, w[112]>>28, bool(w[91]&(1<<27)), w[91]&511)
            counts[key] += 1
            local[key] += 1
        sources.append(dict(capture=str(directory), send_ns=send,
                            snapshots_sha256=hashlib.sha256(raw).hexdigest(),
                            dmesg_sha256=hashlib.sha256(log_bytes).hexdigest(),
                            counts=sorted(local.items())))
    return dict(sources=sources, counts=sorted(counts.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('captures', nargs='+', type=Path)
    parser.add_argument('--command-phase', action='store_true')
    args = parser.parse_args()
    if args.command_phase:
        print(json.dumps(command_phase(args.captures), indent=2))
        return
    states = Counter()
    sources = []
    for directory in sorted(set(args.captures)):
        raw = (directory / 'snapshots.bin').read_bytes()
        if len(raw) % ROW.size:
            raise ValueError(f'Incomplete snapshot: {directory}')
        selected = 0
        for _, _, *w in ROW.iter_unpack(raw):
            if not (w[0] == 1 and w[1] == 255 and
                    w[48] == w[114] == w[123] == 0xd803 and
                    w[112] >> 28 == w[113] >> 28 == 4 and w[91]):
                continue
            states[tuple(w[i] for i in REGISTERS)] += 1
            selected += 1
        sources.append(dict(capture=str(directory), sha256=hashlib.sha256(raw).hexdigest(),
                            rows=len(raw)//ROW.size, selected=selected))
    print(json.dumps(dict(sources=sources, selected=sum(states.values()),
                          registers=REGISTERS,
                          states=[dict(words=[f'{w:08x}' for w in key], count=count)
                                  for key, count in sorted(states.items())]), indent=2))


if __name__ == '__main__':
    main()
