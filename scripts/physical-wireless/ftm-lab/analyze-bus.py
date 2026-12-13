#!/usr/bin/env python3
"""Check exact physical BAR timing counters against the original route receipt."""
from pathlib import Path
import hashlib
import json
import struct
import sys

CLASSES = ("route", "ready", "l1_selector", "l2_selector", "indexed_selector",
           "busy", "other_aperture", "other")
COUNTERS = ("version","read_count","read_ns","write_count","write_ns","guard_count","guard_ns",
            "map_count","map_ns","verify_count","verify_ns","delay_count","delay_ns",
            "batch_ns","stop_machine_ns","ack_ns")
BUCKET_UPPER_NS = [1000,2000,4000,8000,16000,32000,64000,None]

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def analyze(path):
    raw = (path/"route-bus-profile.bin").read_bytes()
    version, = struct.unpack_from("<Q", raw)
    assert version == 1 and len(raw)==8+2*len(CLASSES)*11*8
    groups = {}
    for operation in ("read","write"):
        entries = {}
        for name in CLASSES:
            offset = 8+(len(groups)*len(CLASSES)+len(entries))*11*8
            count, elapsed, maximum, *buckets = struct.unpack_from("<11Q",raw,offset)
            assert sum(buckets)==count and maximum<=elapsed
            assert bool(count)==bool(elapsed) and bool(count)==bool(maximum)
            entries[name] = dict(count=count, elapsed_ns=elapsed, max_ns=maximum,
                                 mean_ns=elapsed/count if count else None, buckets=buckets)
        groups[operation]=entries
    profile = dict(zip(COUNTERS, struct.unpack("<16Q",(path/"native-profile.bin").read_bytes()), strict=True))
    assert profile["version"]==1
    cap = (path/"native-capture.bin").read_bytes()
    _, _, start, end, frame, report = struct.unpack_from("<6Q",cap)
    batches, trace_count, _, _, remap_failure, acked = struct.unpack_from("<6I",cap,100)
    assert acked==1 and remap_failure==0 and start<=end
    trace = list(struct.iter_unpack("<4I",(path/"native-trace.bin").read_bytes()))
    assert len(trace)==trace_count
    # The profile also includes remap probes outside the original trace
    # aperture. It may exceed the trace count; it must never be smaller.
    for op, label in enumerate(("read","write")):
        for addr, cls in [(0x830a5e64,"indexed_selector"),(0x830a5e88,"busy")]:
            assert groups[label][cls]["count"] >= sum(a==addr and o==op for a,v,o,b in trace)
    reads = sum(x["elapsed_ns"] for x in groups["read"].values())
    writes = sum(x["elapsed_ns"] for x in groups["write"].values())
    delay = profile["delay_ns"]
    assert reads+writes+delay <= profile["batch_ns"] <= profile["stop_machine_ns"] <= end-start
    assert (path/"host-rxd.log").read_text().find("invalid=0 read_errors=0 output_errors=0")>=0
    settings=json.loads((path/"pcie-aspm.json").read_text())
    assert settings["before"]==settings["after"]
    result = dict(capture=path.name, aspm=settings, module_sha256=(path/"module-sha256.txt").read_text().strip(),
                  duration_ns=end-start, batches=batches, trace_operations=trace_count,
                  raw_bar_read_ns=reads, raw_bar_write_ns=writes, delay_ns=delay,
                  raw_guard_read_ns=groups["read"]["route"]["elapsed_ns"]+groups["read"]["ready"]["elapsed_ns"],
                  other_in_batch_ns=profile["batch_ns"]-reads-writes-delay,
                  stop_machine_overhead_ns=profile["stop_machine_ns"]-profile["batch_ns"],
                  inter_batch_ns=end-start-profile["stop_machine_ns"], bucket_upper_ns=BUCKET_UPPER_NS,
                  raw_io=groups, profile=profile,
                  input_sha256={f:digest(path/f) for f in ("route-bus-profile.bin","native-profile.bin",
                      "native-capture.bin","native-trace.bin","retire-events.bin","host-rxd.bin","pcie-aspm.json")})
    return result

if __name__ == "__main__":
    results = [analyze(Path(name)) for name in sys.argv[1:]]
    assert len({r["module_sha256"] for r in results})==1
    print(json.dumps(results,indent=2))
