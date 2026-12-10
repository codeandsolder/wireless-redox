# SPDX-License-Identifier: GPL-2.0-only
"""Compare complete action/TMR coverage and host arrival timing.

RX probe timestamps are *delivery* times. stop_machine can delay delivery;
we never infer an on-air time or the exact latch hold from these times.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import runpy
import statistics
import struct

AP = bytes.fromhex("085bd6352e2e")
PEER = bytes.fromhex("282e89bbb98a")

def analyze(path, read_records):
    log = (path/"host-rxd.log").read_text()
    assert "invalid=0 read_errors=0 output_errors=0" in log
    rows = list(struct.iter_unpack("<QQ124I", (path/"snapshots.bin").read_bytes()))
    counts = [w[66] for _,_,*w in rows]
    assert counts == sorted(counts) and set(counts) == set(range(counts[-1]+1))
    assert rows[-1][2+48] == rows[-1][2+53] == 0xd803
    records = read_records(path/"host-rxd.bin")
    native = (path/"burst-receipts.bin").exists()
    receipts = []
    if native:
        raw = (path/"burst-receipts.bin").read_bytes()
        assert raw and len(raw)%248==0
        for i in range(0,len(raw),248):
            b = raw[i:i+248]
            d,serial,start,end,frame_ns,report_ns = struct.unpack_from("<6Q",b)
            assert struct.unpack_from("<I",b,120)[0] == 1
            receipts.append(dict(device=d,serial=serial,start=start,end=end,frame_ns=frame_ns,
                                 report_ns=report_ns,raw=b[136:184],dialog=b[184],followup=b[185],
                                 sequence=struct.unpack_from("<H",b,186)[0],
                                 vector=b[140]%255+1,phy=struct.unpack_from("<8I",b,48),
                                 ancillary=struct.unpack_from("<3I",b,80)))
        assert counts[-1] == len(receipts)
        epoch = receipts[0]["device"]
        records = [r for r in records if r[0]>=epoch]
        assert collections.Counter(r["raw"] for r in receipts)==collections.Counter(b for _,b,f in records if f is None)
    frames = [(t,b,f) for t,b,f in records if f is not None]
    tmrs = [(t,b) for t,b,f in records if f is None]
    # Require unique vector identity within this exact bounded capture.
    # A wrap or ambiguous duplicate must instead use a stronger join.
    assert len({b[12] for _,b,_ in frames}) == len(frames)
    assert len({b[4]%255+1 for _,b in tmrs}) == len(tmrs)
    assert all(f[4:10]==PEER and f[10:16]==f[16:22]==AP for _,_,f in frames)
    assert all(b[12:14]+b[16:20]==AP and b[4] for _,b in tmrs)
    by_vector = {b[4]%255+1:(t,b) for t,b in tmrs}
    assert set(by_vector) <= {b[12] for _,b,_ in frames}
    by_receipt = {r["vector"]:r for r in receipts}
    assert not native or set(by_receipt)==set(by_vector)
    data = []
    prev = None
    for t,b,f in frames:
        v=b[12]
        hit=by_receipt.get(v)
        r=dict(stamp_ns=t,dialog=f[26],followup=f[27],vector=v,
               seq=struct.unpack_from("<H",f,22)[0],retry=bool(f[1]&8),
               delivered=v in by_vector)
        if prev is not None:
            r["delivery_minus_previous_engine_end_ns"]=t-prev["end"]
        if hit is not None:
            assert hit["raw"]==by_vector[v][1] and hit["dialog"]==f[26] and hit["followup"]==f[27] and hit["sequence"]==r["seq"]
            assert max(hit["frame_ns"],hit["report_ns"])<=hit["start"]<=hit["end"]
            r.update(serial=hit["serial"],native_frame_ns=hit["frame_ns"],
                     frame_to_engine_start_ns=hit["start"]-hit["frame_ns"],
                     host_service_ns=hit["end"]-hit["start"])
            # Join the last complete pre-execution snapshot of this exact
            # PHY capture, not a later observation or an unrelated latch.
            selected = [(a,e,w) for a,e,*w in rows
                        if e <= hit["start"] and
                        w[112]>>28 == w[113]>>28 == 15 and
                        w[114] == w[123] == w[48] == w[53] == 0xd001 and
                        tuple(w[54:62]) == hit["phy"] == tuple(w[115:123]) and
                        tuple(w[95:98]) == hit["ancillary"]]
            assert selected, (path, hit["serial"])
            a,e,w = selected[-1]
            latest_rx = max(hit["frame_ns"],hit["report_ns"])
            # Frame and TMR delivery must precede admission completion,
            # but a callback can arrive between bounded capture batches.
            assert latest_rx <= e <= hit["start"]
            r.update(snapshot_ns=e-a,delivery_to_snapshot_start_ns=a-latest_rx,
                     snapshot_to_engine_start_ns=hit["start"]-e)
            prev=hit
        data.append(r)
    missing=[r for r in data if not r["delivered"]]
    result=dict(capture=path.name,native=native,frames=len(frames),tmrs=len(tmrs),
                missing=len(missing),acks=counts[-1],coverage=len(tmrs)/len(frames),
                source_sha256={f:hashlib.sha256((path/f).read_bytes()).hexdigest()
                               for f in ("host-rxd.bin","snapshots.bin","rx.json")},
                missing_delivery_delta_ns=[r["delivery_minus_previous_engine_end_ns"] for r in missing
                                          if "delivery_minus_previous_engine_end_ns" in r],
                rows=data)
    if native:
        result["source_sha256"]["burst-receipts.bin"]=hashlib.sha256((path/"burst-receipts.bin").read_bytes()).hexdigest()
        result["mean_start_lag_ns"]=statistics.mean(r["frame_to_engine_start_ns"] for r in data if r["delivered"])
        result["mean_service_ns"]=statistics.mean(r["host_service_ns"] for r in data if r["delivered"])
        result["admission_timing"] = {}
        for key in ("snapshot_ns","delivery_to_snapshot_start_ns","snapshot_to_engine_start_ns"):
            v=[r[key] for r in data if r["delivered"]]
            result["admission_timing"][key]=dict(count=len(v),minimum=min(v),median=statistics.median(v),maximum=max(v),mean=statistics.mean(v))
    if (path/"retire-events.bin").exists():
        events=list(struct.iter_unpack("<4Q",(path/"retire-events.bin").read_bytes()))
        assert len(events)==len(receipts)+1
        assert events[0][1]==1 and events[0][0]!=receipts[0]["device"]
        for (device,serial,before,after),r in zip(events[1:],receipts,strict=True):
            assert (device,serial)==(r["device"],r["serial"])
            assert r["start"]<=before<=after<=r["end"]
        warm = struct.unpack_from("<6Q",(path/"repeat-first-capture.bin").read_bytes())
        assert (events[0][0],events[0][1]) == warm[:2]
        assert warm[2] <= events[0][2] <= events[0][3] <= warm[3]
        result["ack_boundary_ns"]=[dict(device=d,serial=s,before=b,verified=a) for d,s,b,a in events]
        by_serial = {serial:(before,after) for _,serial,before,after in events[1:]}
        previous_ack = None
        intervals = collections.defaultdict(list)
        for row in data:
            if row["delivered"]:
                before,after = by_serial[row["serial"]]
                intervals["rx_delivery_to_verified_ack_ns"].append(after-row["native_frame_ns"])
                intervals["ack_write_readback_fence_ns"].append(after-before)
                end = row["native_frame_ns"]+row["frame_to_engine_start_ns"]+row["host_service_ns"]
                intervals["verified_ack_to_return_ns"].append(end-after)
                previous_ack = after
            elif previous_ack is not None:
                intervals["missing_delivery_minus_previous_ack_ns"].append(row["stamp_ns"]-previous_ack)
        result["retirement_timing"] = {
            k:dict(count=len(v),minimum=min(v),median=statistics.median(v),maximum=max(v),mean=statistics.mean(v))
            for k,v in intervals.items()
        }
        result["source_sha256"]["retire-events.bin"]=hashlib.sha256((path/"retire-events.bin").read_bytes()).hexdigest()
    (path/"delivery-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    return result

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--decoder",type=Path,required=True,
                        help="original lab qualify-native-burst.py, containing read_records")
    parser.add_argument("capture",type=Path,nargs="+")
    args=parser.parse_args()
    read_records=runpy.run_path(str(args.decoder.resolve()))["read_records"]
    for p in args.capture:
        r=analyze(p.resolve(),read_records)
        print(json.dumps({k:v for k,v in r.items() if k not in ("rows","ack_boundary_ns")},indent=2))
