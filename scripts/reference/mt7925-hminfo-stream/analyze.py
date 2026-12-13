"""Original stock MCU diagnostic TX/ingress/parser correlation, no RF inference."""
import collections
import dataclasses
import json
from pathlib import Path
import re
import statistics
import struct
import sys

PROBES = (b"test 0", b"hminfo 0", b"hminfo 1 0", b"hminfo 1 1",
          b"hminfo 1 2", b"hminfo 2", b"hminfo 3", b"hminfo 4")

@dataclasses.dataclass(frozen=True)
class Record:
    ns: int
    kind: int
    seq: int
    packet: bytes

def parse(raw):
    pos = 0
    while pos < len(raw):
        if len(raw)-pos < 4: raise ValueError("truncated extent")
        extent, = struct.unpack_from("<I",raw,pos)
        pos += 4
        if not 24 < extent <= 24+4095 or extent > len(raw)-pos:
            raise ValueError("invalid extent")
        ns,kind,seq,n,reserved=struct.unpack_from("<QIIII",raw,pos)
        if reserved or kind>2 or n!=extent-24:
            raise ValueError("invalid record header")
        yield Record(ns,kind,seq,raw[pos+24:pos+extent])
        pos += extent

def correlate(records, selectors):
    # Do not silently discard or deduplicate any event. These commands are
    # serialized, so one complete ordered TX -> RX -> parser chain is expected.
    ordered=sorted(records,key=lambda r:r.ns)
    if any(a.ns>=b.ns for a,b in zip(ordered,ordered[1:])):
        raise ValueError("non-distinct timestamp")
    if len(ordered)!=3*len(selectors):
        raise ValueError(f"expected {3*len(selectors)} records, got {len(ordered)}")
    rows=[]
    for i,sel in enumerate(selectors):
        tx,rx,parser=ordered[3*i:3*i+3]
        if (tx.kind,rx.kind,parser.kind)!=(2,0,1):
            raise ValueError(f"unexpected order at {i}")
        if len(tx.packet)!=384 or not 1<=tx.seq<=15 or tx.packet[39]!=tx.seq:
            raise ValueError(f"invalid original TX at {i}")
        if tx.packet[34:36]!=b"\x0e\0" or tx.packet[43]!=6:
            raise ValueError(f"wrong original command at {i}")
        payload=tx.packet[48:]
        expected=PROBES[sel]+b"\0"
        n,=struct.unpack_from("<H",payload,12)
        if n!=len(expected) or payload[16:16+n]!=expected:
            raise ValueError(f"unexpected request selector at {i}")
        if rx.seq!=0 or len(rx.packet)!=380 or rx.packet[36:39]!=bytes((7,tx.seq,2)):
            raise ValueError(f"wrong ingress header at {i}")
        if parser.seq!=tx.seq or parser.packet!=rx.packet:
            raise ValueError(f"parser did not receive original ingress at {i}")
        rows.append({"index":i,"selector":sel,"seq":tx.seq,
                     "fill_to_ingress_ns":rx.ns-tx.ns,"ingress_to_parser_ns":parser.ns-rx.ns})
    return rows

def analyze(directory):
    log=(directory/"run.log").read_text()
    selectors=[(int(i),int(v)) for i,v in re.findall(r"^QUERY (\d+) (\d+)$",log,re.M)]
    if selectors!=list(enumerate(i%len(PROBES) for i in range(48))):
        raise ValueError("missing or reordered trial commands")
    if "TRIAL_RC=0 RESTORATION_RC=0" not in log:
        raise ValueError("trial/restoration incomplete")
    capture=(directory/"capture.log").read_text()
    counts=re.findall(r"^kind=(\d+) seen=(\d+) emitted=(\d+) bytes=(\d+) invalid=(\d+) read_errors=(\d+) output_errors=(\d+)$",capture,re.M)
    expected=[(k,48,48,48*(384 if k==2 else 380),0,0,0) for k in range(3)]
    if [tuple(map(int,c)) for c in counts]!=expected:
        raise ValueError(f"capture accounting differs: {counts}")
    rows=correlate(list(parse((directory/"stream.bin").read_bytes())),[v for _,v in selectors])
    seqs=[r["seq"] for r in rows]
    if set(seqs)!=set(range(1,16)):
        raise ValueError("wire sequence coverage incomplete")
    summary={"queries":len(rows),"sequence_histogram":dict(collections.Counter(seqs)),
             "observed_sequence_decreases":sum(b<a for a,b in zip(seqs,seqs[1:])),
             "latency_ns":{key:{"min":min(v),"median":statistics.median(v),"max":max(v)}
                           for key in ("fill_to_ingress_ns","ingress_to_parser_ns")
                           for v in [[r[key] for r in rows]]},"exchanges":rows}
    return summary

if __name__=="__main__":
    print(json.dumps(analyze(Path(sys.argv[1])),indent=2))
