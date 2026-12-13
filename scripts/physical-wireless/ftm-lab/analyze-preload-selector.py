#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe selector continuity before the first estimator, not RAM residency."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

RECEIPT = struct.Struct('<IIi5I3Q26I')
ROW = struct.Struct('<2Q124I')
CAPTURE = struct.Struct('<6Q')
TRACE = struct.Struct('<4I')
SELECTOR = 0x830A5E64


def analyze(directory):
    receipt_path = directory/'idle-preload.bin'
    capture_path = directory/'repeat-first-capture.bin'
    snapshot_path = directory/'snapshots.bin'
    trace_path = directory/'repeat-first-trace.bin'
    receipt = RECEIPT.unpack(receipt_path.read_bytes())
    version, mode, result, *_ = receipt
    assert version in (1, 2) and mode in (1, 2) and result == mode
    # The full idle-preload control uses repeat=1 and not the lean route path.
    assert (directory/'repeat-mode.txt').read_text().strip() == '1'
    device, serial, start, end, frame, report = CAPTURE.unpack_from(capture_path.read_bytes())
    idle_end, selector, status = receipt[9], receipt[-2], receipt[-1]
    assert idle_end <= device <= min(frame, report) <= max(frame, report) <= start <= end
    assert status & (1<<27) and not status & 511
    samples, counts = [], Counter()
    previous_end = idle_end
    overlap = 0
    for a,z,*w in ROW.iter_unpack(snapshot_path.read_bytes()):
        if a >= start:
            break
        if a < idle_end or z > start:
            overlap += 1
            continue
        assert previous_end <= a <= z
        previous_end = z
        # All engine words were sampled in this full snapshot. The route and
        # ready values bracket the latched PHY input, not the selector read;
        # the latter is known only to lie somewhere inside [a,z].
        sample = dict(start_after_idle_ns=a-idle_end, end_after_idle_ns=z-idle_end,
                      state=w[0], state_after=w[30], peer=w[1], peer_after=w[31],
                      route_before=w[114], route_after=w[123], route_final=w[48],
                      ready_before=w[112]>>28, ready_after=w[113]>>28,
                      selector=w[88], status=w[91])
        samples.append(sample)
        counts[(w[88], w[91])] += 1
    assert samples, 'no complete samples between upload and service'
    assert samples[-1]['ready_before']==samples[-1]['ready_after']==15
    assert samples[-1]['route_before']==samples[-1]['route_after']==0xd001
    # Observe the first estimator selector access itself, before the host
    # changes it. This extends the marker witness through preparation, but
    # does not observe every firmware access or establish RAM contents.
    selector_ops = [(i, v, op, batch) for i,(addr,v,op,batch) in
                    enumerate(TRACE.iter_unpack(trace_path.read_bytes())) if addr==SELECTOR]
    assert len(selector_ops)>=2 and selector_ops[0][2]==0 and selector_ops[1][2]==1
    first_read = selector_ops[0][1]
    first_write = selector_ops[1][1]
    return dict(capture=str(directory), version=version, mode=mode, start_after_idle_ns=start-idle_end,
                selector_at_upload_end=selector, status_at_upload_end=status,
                sample_count=len(samples), excluded_overlapping=overlap,
                first_estimator_selector_read=first_read,
                first_estimator_selector_write=first_write,
                marker_matches_first_estimator_read=first_read==selector,
                observed_selector_changes=sum(s['selector']!=selector for s in samples),
                observed_unavailable_or_busy=sum(not s['status']&(1<<27) or bool(s['status']&511) for s in samples),
                observed_words=[dict(selector=k[0],status=k[1],count=v) for k,v in sorted(counts.items())],
                samples=samples, sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                                        for p in (receipt_path,capture_path,snapshot_path,trace_path)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('captures',nargs='+',type=Path)
    args = parser.parse_args()
    print(json.dumps([analyze(p.resolve()) for p in args.captures],indent=2))


if __name__ == '__main__':
    main()
