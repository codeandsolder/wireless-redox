# SPDX-License-Identifier: GPL-2.0-only
"""Decode complete bounded PCIe TXS/TX-free witness packets, preserving all words."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import struct

STATS = re.compile(
    r"^seen=(\d+) emitted=(\d+) bytes=(\d+) invalid=(\d+) "
    r"read_errors=(\d+) output_errors=(\d+)$", re.M,
)


def decode_packet(data):
    if len(data) < 8 or len(data) % 4:
        raise ValueError("partial DMA packet")
    words = struct.unpack(f"<{len(data)//4}I", data)
    header = words[0]
    if header & 0xffff != len(data):
        raise ValueError("declared DMA extent mismatch")
    kind = header >> 27
    if kind == 0:
        if len(data) < 16 or (len(data) - 16) % 48:
            raise ValueError("invalid TXS geometry")
        reports = [words[i:i+12] for i in range(4, len(words), 12)]
        return dict(kind="TXS", words=words, reports=reports)
    if kind != 6:
        raise ValueError("unexpected producer")
    count = (header >> 16) & 0x3ff
    version = (words[1] >> 16) & 15
    if version < 4:
        raise ValueError("unsupported TX-free version")
    remaining = count
    sections = []
    section = dict(wcid=None, headers=[], tokens=[])
    stop = 2
    for word in words[2:]:
        if not remaining:
            break
        stop += 1
        if word & (1 << 31):
            if section["headers"] or section["tokens"]:
                sections.append(section)
            section = dict(wcid=(word >> 12) & 0xfff, headers=[], tokens=[])
        elif word & (1 << 30):
            section["headers"].append([(word >> 24) & 15, (word >> 28) & 3])
        else:
            ids = [v for v in [word & 0x7fff, (word >> 15) & 0x7fff] if v != 0x7fff]
            remaining -= len(ids)
            if remaining < 0:
                raise ValueError("overcounted token prefix")
            section["tokens"].extend(ids)
    if remaining:
        raise ValueError("incomplete counted prefix")
    if section["headers"] or section["tokens"]:
        sections.append(section)
    return dict(kind="TXFREE", version=version, count=count, words=words,
                sections=sections, trailing_words=words[stop:])


def analyze(path, log):
    raw = path.read_bytes()
    matches = STATS.findall(log.read_text())
    if len(matches) != 1:
        raise ValueError("missing or ambiguous collector statistics")
    seen, emitted, payload_bytes, invalid, read_errors, output_errors = map(int, matches[0])
    if not seen or seen != emitted or invalid or read_errors or output_errors:
        raise ValueError("capture loss or invalid packet")
    packets = []
    offset = 0
    last_by_cpu = {}
    while offset < len(raw):
        if len(raw) - offset < 20:
            raise ValueError("truncated capture record")
        record_len, dma_len, cpu, host_ns = struct.unpack_from("<IIIQ", raw, offset)
        if record_len != 16 + dma_len or not 8 <= dma_len <= 16383:
            raise ValueError("inconsistent record metadata")
        stop = offset + 4 + record_len
        if stop > len(raw):
            raise ValueError("truncated DMA record")
        if host_ns < last_by_cpu.get(cpu, 0):
            raise ValueError("regressed clock on CPU")
        last_by_cpu[cpu] = host_ns
        packet = decode_packet(raw[offset+20:stop])
        packet.update(host_ns=host_ns, cpu=cpu, dma_len=dma_len)
        packets.append(packet)
        offset = stop
    if len(packets) != emitted or sum(p["dma_len"] for p in packets) != payload_bytes:
        raise ValueError("capture totals contradict collector")
    free = [p for p in packets if p["kind"] == "TXFREE"]
    status = [p for p in packets if p["kind"] == "TXS"]
    sections = [s for p in free for s in p["sections"]]
    headers = [h for s in sections for h in s["headers"]]
    # Header codes, not per-token or per-attempt ground truth.
    return dict(sha256=hashlib.sha256(raw).hexdigest(),
                packets=packets,
                txfree_packets=len(free),
                txs_packets=len(status),
                txfree_versions=dict(Counter(p["version"] for p in free)),
                txfree_extents=dict(Counter(p["dma_len"] for p in free)),
                txfree_token_counts=dict(Counter(p["count"] for p in free)),
                txfree_total_tokens=sum(p["count"] for p in free),
                txfree_sections=len(sections),
                txfree_trailing_words=sum(len(p["trailing_words"]) for p in free),
                section_geometry={f"{h}/{t}": n for (h, t), n in
                                  Counter((len(s["headers"]), len(s["tokens"])) for s in sections).items()},
                count_codes=dict(Counter(h[0] for h in headers)),
                status_codes=dict(Counter(h[1] for h in headers)),
                reference_retry_sum=sum(max(h[0] - 1, 0) for h in headers),
                reference_failure_sum=sum(h[1] != 0 for h in headers),
                txs_formats=dict(Counter((r[0] >> 23) & 3 for p in status for r in p["reports"])))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packets", type=Path)
    parser.add_argument("collector_log", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.packets, args.collector_log), indent=2))
