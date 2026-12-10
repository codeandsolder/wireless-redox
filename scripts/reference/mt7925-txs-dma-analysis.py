# SPDX-License-Identifier: GPL-2.0-only
"""Qualify TXS record extent and optional reference-driver request/report joins."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
from statistics import median

EVENT = re.compile(
    r"^\s*(.*?)\s+\[(\d+)\]\s+\S+\s+(\d+)\.(\d{6}): (\w+): (.*)$"
)
COUNTS = re.compile(r"^# entries-in-buffer/entries-written:\s+(\d+)/(\d+)\s+#P:(\d+)\s*$", re.M)
LOSS = re.compile(r"^\s*(overrun|commit overrun|dropped events):\s*(\d+)\s*$", re.M)
PROBE = re.compile(r"^\s*(wr_txs_\d+_(?:rx_end|rx|record))\s+(\d+)\s+(\d+)\s*$", re.M)
FIELDS = re.compile(r"\b(\w+)=(0x[0-9a-fA-F]+|\d+)\b")


def fields(line):
    return {name: int(value, 16 if value.startswith("0x") else 10)
            for name, value in FIELDS.findall(line)}


def txs_header(word):
    # Same hardware classification as the raw PCIe RX check.
    return word >> 27 == 0 and ((word >> 16) & 0x380f) != 0x3801


def fit_clock(rows, centered):
    # Fit only the independently continuous host/report-clock segment,
    # using even-indexed observations. The odd-indexed observations are
    # held out; this is not a calibration of either RF endpoint.
    if len(rows) < 4:
        return None
    t = [r["host_us"] for r in rows]
    device = [r["words"][4] for r in rows]
    gaps = [b-a for a,b in zip(t,t[1:])]
    if any(gap <= 0 or gap >= 1 << 31 for gap in gaps):
        return None
    residual = [((b-a+(1<<31)) % (1<<32)-(1<<31))-gap
                for a,b,gap in zip(device,device[1:],gaps)]
    maximum = max(map(abs,residual))
    if maximum > 10_000:
        return dict(continuous=False, device_host_delta_residual_max_us=maximum)
    x = [(value-t[0])/1_000_000 for value in t]
    xx, yy = x[::2], centered[::2]
    mx, my = sum(xx)/len(xx), sum(yy)/len(yy)
    slope = sum((a-mx)*(b-my) for a,b in zip(xx,yy))/sum((a-mx)**2 for a in xx)
    intercept = my-slope*mx
    heldout = [b-(intercept+slope*a) for a,b in zip(x[1::2],centered[1::2])]
    return dict(continuous=True, seconds=x[-1], drift_ppm=slope,
                heldout_abs_max_us=max(map(abs,heldout)),
                device_host_delta_residual_max_us=maximum)


def clock_hypotheses(records, joins):
    # Candidate clock arithmetic only. Group by original hardware band,
    # format and independently marked traffic phase; do not extend a
    # device clock through authentication/reset. Front-code interpretation
    # on format one is only a comparison hypothesis, not a decoded body.
    groups = defaultdict(list)
    for row in records:
        if row["phase"] in ("small", "large"):
            words = row["words"]
            groups[(words[2] >> 28 & 3, words[0] >> 23 & 3)].append(row)
    result = {}
    modulus = 1 << 30
    def relative(value, first):
        return (value - first + modulus // 2) % modulus - modulus // 2
    for (band, fmt), rows in groups.items():
        scales = {}
        for scale in (0, 16, 32, 64):
            offsets = [r["words"][4] - 32*(r["words"][5] & 0x1ffffff)
                       - scale*(r["words"][2] & 0xffff) for r in rows]
            centered = [relative(value, offsets[0]) for value in offsets]
            scales[scale] = dict(spread=max(centered)-min(centered),
                                 relative_min=min(centered), relative_max=max(centered))
            if scale == 32:
                scales[scale]["heldout_fit"] = fit_clock(rows, centered)
        result[f"{band}/{fmt}"] = dict(records=len(rows), candidate_scales=scales)
    host = {}
    for scale in (1, 8, 16, 32, 64):
        residuals = [r["host_us"] - r["request_host_us"]
                     - scale*(r["words"][2] & 0xffff) for r in joins]
        if residuals:
            host[scale] = dict(records=len(residuals), minimum=min(residuals),
                               median=median(residuals), maximum=max(residuals),
                               negative=sum(r < 0 for r in residuals))
    return dict(traffic_clock_offsets=result, descriptor_gap_residuals=host)


def analyze(path):
    raw = path.read_bytes()
    source = raw.decode()
    preamble, sep, body = source.partition("\nTRACE\n")
    body, end, cleanup = body.partition("\nTRACE END\n")
    _, profile_sep, probe_profile = preamble.partition("\nPROBE_PROFILE\n")
    profile, clock_sep, tail = probe_profile.partition("\nTRACE_CLOCK ")
    clock, stats_sep, stats = tail.partition("\nTRACE_STATS\n")
    totals = COUNTS.search(body)
    loss = LOSS.findall(stats)
    if not all((sep, end, profile_sep, clock_sep, stats_sep, totals)):
        raise ValueError("incomplete trace envelope")
    probes = PROBE.findall(profile)
    if (
        totals[1] != totals[2]
        or totals[1] == "0"
        or "[mono]" not in clock
        or any(int(v) for _, v in loss)
        or Counter(name for name, _ in loss)
            != {name: int(totals[3]) for name in ("overrun", "commit overrun", "dropped events")}
        or len(probes) != 3
        or len({name.rsplit("_", 1)[0].removesuffix("_rx") for name, _, _ in probes}) != 1
        or any(int(missed) for _, _, missed in probes)
        or "\nRESTORED\n" not in "\n" + cleanup
    ):
        raise ValueError("trace loss, clock, probe profile or restoration unqualified")
    # Use exact probe names, including unique instance identity.
    probe_names = {}
    for name, _, _ in probes:
        suffix = next((s for s in ("rx_end", "record", "rx") if name.endswith("_" + s)), None)
        if suffix in probe_names.values():
            raise ValueError("duplicate probe identity")
        probe_names[name] = suffix
    events = [m for line in body.splitlines() if (m := EVENT.match(line))]
    if len(events) != int(totals[1]):
        raise ValueError("truncated trace rows")
    observed = Counter()
    active = {}
    pending = defaultdict(list)
    records, joins, unqualified_joins = [], [], 0
    requested_formats = Counter()
    lengths = Counter()
    txfree_envelopes = []
    phase = "association"
    for actor, cpu, sec, usec, name, payload in (m.groups() for m in events):
        timestamp = int(sec) * 1_000_000 + int(usec)
        context = (actor, cpu)
        v = fields(payload)
        if name == "tracing_mark_write":
            phase = {"BEGIN_SMALL_PINGS": "small", "BEGIN_LARGE_PINGS": "large",
                     "END_PINGS": "post"}.get(payload, phase)
            continue
        if name in probe_names:
            observed[name] += 1
        kind = probe_names.get(name)
        if kind == "rx":
            if context in active or v["buffer"] == 0:
                raise ValueError("overlapping or null RX invocation")
            active[context] = dict(header=v["h0"], length=v["len"], buffer=v["buffer"], rows=[])
        elif kind == "record":
            owner = active.get(context)
            if owner is None or not txs_header(owner["header"]):
                raise ValueError("handler outside original raw PCIe TXS RX invocation")
            offset = 16 + 48 * len(owner["rows"])
            if v["address"] != owner["buffer"] + offset or offset + 48 > owner["length"]:
                raise ValueError("record is not at original bounded DMA offset")
            row = dict(host_us=timestamp, phase=phase, header=owner["header"],
                       length=owner["length"], offset=offset,
                       words=[v[f"w{i}"] for i in range(12)])
            owner["rows"].append(row)
            records.append(row)
        elif kind == "rx_end":
            owner = active.pop(context, None)
            if owner is None:
                raise ValueError("unmatched RX return")
            if txs_header(owner["header"]):
                length = owner["length"]
                if (
                    v["accepted"] != 0
                    or length != owner["header"] & 0xffff
                    or length < 16
                    or (length - 16) % 48
                    or len(owner["rows"]) != (length - 16) // 48
                ):
                    raise ValueError("TXS declared/DMA/handler geometry mismatch")
                lengths[length] += 1
            elif owner["rows"]:
                raise ValueError("non-TXS invocation carried a TXS handler")
            elif owner["header"] >> 27 == 6 and ((owner["header"] >> 16) & 0x380f) != 0x3801:
                # The original receive extent, not the unobserved body.
                # Preserve contradictions as observations rather than
                # dropping them from the physical evidence.
                txfree_envelopes.append(dict(
                    header=owner["header"], length=owner["length"],
                    declared=owner["header"] & 0xffff,
                    token_count=(owner["header"] >> 16) & 0x3ff,
                    accepted=v["accepted"],
                ))
        elif name == "mt7925_lab_txs_request":
            if v["pid"] < 3 or v["txd5"] & 0xff != v["pid"] or not v["txd5"] & 0x400:
                raise ValueError("invalid original tracked descriptor request")
            requested_formats[(v["txd5"] >> 8) & 1] += 1
            pending[v["wcid"], v["pid"]].append((timestamp, v))
        elif name == "mt7925_lab_txs_peer_data":
            owner = active.get(context)
            if owner is None or not owner["rows"]:
                raise ValueError("stock skb match outside original DMA record")
            row = owner["rows"][-1]
            w0, _, w2, w3, *_ = row["words"]
            key = (v["wcid"], v["pid"])
            if key != ((w2 >> 16) & 0xfff, w3 >> 24) or v["format"] != (w0 >> 23) & 3:
                raise ValueError("stock skb match contradicts wire identity")
            if "stock_match" in row:
                raise ValueError("duplicate stock lookup for one original record")
            row["stock_match"] = True
            candidates = pending.pop(key, [])
            if len(candidates) != 1 or candidates[0][0] > row["host_us"]:
                unqualified_joins += 1
                continue
            request_time, request = candidates[0]
            if request["length"] != v["length"]:
                unqualified_joins += 1
                continue
            row.update(requested_format=(request["txd5"] >> 8) & 1,
                       request_txd5=request["txd5"],
                       report_format=v["format"], request_host_us=request_time,
                       payload_length=v["length"])
            joins.append(row)
    if active or not records:
        raise ValueError("unterminated RX invocation or no complete records")
    if any(observed[name] != int(hits) for name, hits, _ in probes):
        raise ValueError("probe hit counts contradict trace rows")
    return dict(
        sha256=hashlib.sha256(raw).hexdigest(),
        trace_entries=len(events),
        dma_extents=dict(lengths),
        txfree_envelopes=txfree_envelopes,
        txfree_geometry={f"{length}/{declared}/{count}/{accepted}": n
            for (length, declared, count, accepted), n in Counter(
                (r["length"], r["declared"], r["token_count"], r["accepted"])
                for r in txfree_envelopes).items()},
        records=records,
        report_formats=dict(Counter((r["words"][0] >> 23) & 3 for r in records)),
        requested_formats=dict(requested_formats),
        exact_peer_data_joins=len(joins),
        unqualified_peer_data_joins=unqualified_joins,
        request_report_pairs={f"{a}->{b}": count for (a, b), count in
            Counter((r["requested_format"], r["report_format"]) for r in joins).items()},
        unmatched_requests=sum(map(len, pending.values())),
        clock_hypotheses=clock_hypotheses(records, joins),
    )


def analyze_stock_fixture(path):
    # These repository fixtures preserve exact physical words and the
    # independently captured phase markers, but no original TXD join.
    raw = path.read_bytes()
    runs, rows = [], []
    phase = "association"
    for line in raw.decode().splitlines():
        if line.startswith("# run "):
            if rows:
                runs.append(rows)
                rows = []
            phase = "association"
        elif line == "# BEGIN_SMALL_PINGS":
            phase = "small"
        elif line == "# BEGIN_LARGE_PINGS":
            phase = "large"
        elif not line.startswith("#"):
            time, *words = line.split()
            if len(words) != 12:
                raise ValueError("incomplete stock fixture record")
            rows.append(dict(host_us=int(time), phase=phase,
                             words=[int(word,16) for word in words]))
    if rows:
        runs.append(rows)
    return dict(sha256=hashlib.sha256(raw).hexdigest(),
                runs=[clock_hypotheses(rows, []) for rows in runs])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--stock-fixture", action="store_true",
                        help="analyze a repository fixture with exact stock words and phase markers")
    args = parser.parse_args()
    report = analyze_stock_fixture(args.trace) if args.stock_fixture else analyze(args.trace)
    print(json.dumps(report, indent=2))
