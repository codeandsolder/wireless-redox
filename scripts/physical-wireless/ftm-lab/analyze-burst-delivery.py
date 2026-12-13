#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Join independently qualified exact native receipts to host RXD delivery.

These host delivery stamps do not establish RF arrival times. A frame
without a report before a verified ACK is not a measured sample.
"""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def analyze(path, read_records):
    qualification = json.loads((path/"native-route-qualification.json").read_text())
    assert qualification["capture"] == path.name
    assert qualification["module_sha256"] == (path/"module-sha256.txt").read_text().strip()
    for name, sha in qualification["source_sha256"].items():
        assert digest(path/name) == sha, name
    data = (path/"burst-receipts.bin").read_bytes()
    assert data and len(data) % 248 == 0
    caps = [struct.unpack_from("<6Q", data, i) for i in range(0, len(data), 248)]
    events = list(struct.iter_unpack("<4Q", (path/"retire-events.bin").read_bytes()))
    entries = qualification["entries"]
    epoch = caps[0][0]
    records = [r for r in read_records(path/"host-rxd.bin") if r[0] >= epoch]
    assert sum(frame is None for _, _, frame in records) == len(caps)
    frames, reports = {}, {}
    prior_ack = epoch
    receipts = []
    for cap, event, entry in zip(caps, events, entries, strict=True):
        device, serial, start, end, frame_stamp, report_stamp = cap
        assert device == epoch and serial == len(receipts) + 1 == entry["serial"]
        assert event[:2] == (epoch, serial) and prior_ack <= start <= event[2] < event[3] <= end
        assert end-start == entry["duration_ns"]
        frame_indices = [i for i, (_, raw, frame) in enumerate(records)
                         if frame is not None and raw.hex() == entry["raw_frame"]]
        report_indices = [i for i, (_, raw, frame) in enumerate(records)
                          if frame is None and raw.hex() == entry["raw_report"]]
        assert len(frame_indices) == len(report_indices) == 1
        fi, = frame_indices
        ri, = report_indices
        assert fi not in frames and ri not in reports
        assert records[fi][2][26] == entry["dialog"]
        assert all(prior_ack <= records[i][0] <= event[3] for i in (fi, ri))
        assert all(prior_ack <= t <= start for t in (frame_stamp, report_stamp))
        frames[fi], reports[ri] = serial, serial
        receipts.append(dict(serial=serial, dialog=entry["dialog"], service_ns=end-start,
                             ack_verified_ns=event[3], coefficient_selections=entry["coefficient_selections"],
                             frame_delivery_ns=records[fi][0], report_delivery_ns=records[ri][0]))
        prior_ack = event[3]
    deliveries = []
    for i, (stamp, raw, frame) in enumerate(records):
        if frame is None:
            assert i in reports
            continue
        following = next((r for r in receipts if stamp <= r["ack_verified_ns"]), None)
        deliveries.append(dict(stamp_ns=stamp, relative_to_begin_ns=stamp-epoch,
                               vector=raw[12], dialog=frame[26], followup=frame[27],
                               serial=frames.get(i),
                               before_ack_serial=following["serial"] if following else None))
    return dict(capture=path.name, module_sha256=qualification["module_sha256"],
                inputs={name:digest(path/name) for name in (*qualification["source_sha256"],
                                                            "native-route-qualification.json")},
                receipts=receipts, action_deliveries=deliveries,
                unmeasured_nonterminal=sum(f["dialog"]!=0 and f["serial"] is None for f in deliveries),
                terminal_deliveries=sum(f["dialog"]==0 for f in deliveries))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reader", type=Path, help="Independent qualify-native-burst.py")
    parser.add_argument("captures", type=Path, nargs="+")
    args = parser.parse_args()
    reader = runpy.run_path(str(args.reader.resolve()))["read_records"]
    print(json.dumps([analyze(path, reader) for path in args.captures], indent=2))


if __name__ == "__main__":
    main()
