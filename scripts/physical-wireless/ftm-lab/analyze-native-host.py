"""Verify the original native host route receipt against raw RX and RV32 oracles.

Run with uv run --offline --no-project python analyze-native-host.py CAPTURE
ORACLE_ROOT (the timing-handoff evidence directory).
"""
import hashlib
import json
import runpy
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

OUTPUT = struct.Struct("<11Q12I2i12I")
OUTCOME = struct.Struct("<i3I3Q")
PEER = bytes.fromhex("085bd6352e2e")
LOCAL = bytes.fromhex("282e89bbb98a")
MASK = (1 << 48) - 1


def exactly_one(items):
    items = list(items)
    assert len(items) == 1, len(items)
    return items[0]


SELECTOR = 0x830A5E64
BUSY = 0x830A5E88
TRACE = struct.Struct("<4I")


def verify_preload(p, root, coefficients, route_start, phy, service_trace):
    """Independently audit the full original image, marker and physical echoes."""
    assert coefficients is not None, "original coefficient fixture required"
    helpers = runpy.run_path(str(Path(__file__).with_name("analyze-idle-preload.py")))
    geometry = helpers["expected_geometry"](phy[7], root.parent/"02200000.bin")
    assert geometry["width"] == geometry["primary"] == 0
    assert geometry["expected_image"] == 1
    image = helpers["coefficient_image"](coefficients, 1)
    image.append(image[1120])  # original explicit-index idempotent marker
    status, batches, count, reserved, start, end, longest = OUTCOME.unpack(
        (p/"native-host-preload.bin").read_bytes())
    rows = list(TRACE.iter_unpack((p/"native-host-preload-trace.bin").read_bytes()))
    assert status == 1 and not reserved and len(rows) == count
    assert start < end <= route_start and 0 < longest <= end-start
    assert all(1 <= row[3] <= batches for row in rows)
    assert all(a[3] <= b[3] for a,b in zip(rows,rows[1:]))
    assert all(addr in (SELECTOR,BUSY) and op in (0,1) and
               (addr != BUSY or (op == 0 and value & (1<<27)))
               for addr,value,op,_ in rows)
    writes = [(i,v,batch) for i,(addr,v,op,batch) in enumerate(rows) if op == 1]
    assert len(writes) == 3*len(image)
    # Check every physical select/set/clear and immediate actual echo.
    # The native idle owner also reads the selector at batch boundaries
    # and immediately before each write; all those reads must agree.
    for ordinal,(value,index) in enumerate(image):
        base = (value<<17)|(index<<5)|0x14
        for phase in range(3):
            n = 3*ordinal + phase
            i,request,batch = writes[n]
            assert i>0 and rows[i-1][0]==SELECTOR and rows[i-1][2]==0
            prior = rows[i-1][1]
            expected = (base | (prior&1)) if phase==0 else ((base&~16)|int(phase==1))
            assert request == expected
            actual = request & ~0x10
            assert rows[i+1] == (SELECTOR,actual,0,batch)
            stop = writes[n+1][0] if n+1<len(writes) else len(rows)
            interval = rows[i+1:stop]
            assert all(v==actual for addr,v,op,_ in interval if addr==SELECTOR)
            polls = [v for addr,v,op,_ in interval if addr==BUSY]
            if phase:
                assert polls and not polls[-1]&0x1ff
    value,index=image[-1]
    marker=(value<<17)|(index<<5)|4
    first = [(v,op) for addr,v,op,_ in TRACE.iter_unpack(service_trace) if addr==SELECTOR]
    assert first and first[0]==(marker,0)
    first_write=next(i for i,(_,op) in enumerate(first) if op==1)
    assert all(v==marker and op==0 for v,op in first[:first_write])
    return dict(duration_ns=end-start, max_batch_ns=longest, batches=batches,
                trace_count=count, verified_writes=len(writes), coefficient_commands=len(image),
                marker=marker, marker_matches_first_service_read=True, geometry=geometry)


def verify_timestamp(root, exe, report, phy, fine, bias, first, second):
    oracle_report = bytes((0,)) + report[1:40]
    oracle_input = oracle_report + struct.pack(
        "<11I", 0, phy[7] >> 24 & 15, 0, 0, phy[2] >> 8 & 32767,
        fine & 65535, phy[4], phy[5] & 2047, 0, 0, bias & 0xffffffff)
    observed = struct.unpack("<QQiI", subprocess.run(
        ["qemu-riscv32", str(exe)], input=oracle_input, capture_output=True, check=True).stdout)
    assert observed[:2] == (first, second)
    return observed


def build_timestamp(root, exe):
    subprocess.run(["clang", "--target=riscv32-linux-gnu", "-march=rv32imac",
                    "-nostdlib", "-static", "-fuse-ld=lld",
                    "-Wl,--section-start=.fwdata=0x02200000",
                    str(root / "timestamp-correction-oracle.S"), "-o", str(exe)], cwd=root, check=True)


def verify_burst(p, root, coefficients):
    from collections import Counter
    reader = runpy.run_path(str(root / "fine-correction/qualify-native-burst.py"))["read_records"]
    raw_output = (p/"native-host-burst.bin").read_bytes()
    outputs = list(OUTPUT.iter_unpack(raw_output))
    boundaries = list(struct.iter_unpack("<QQII", (p/"native-host-boundaries.bin").read_bytes()))
    status, batches, trace_count, rx_count, first_ack, end, max_batch = OUTCOME.unpack(
        (p/"native-host-outcome.bin").read_bytes())
    assert status == 1 and len(outputs) == len(boundaries) in (7, 8)
    assert (p/"native-host.bin").read_bytes() == raw_output[:OUTPUT.size]
    captured = reader(p/"native-host-rxd.bin")
    independent = reader(p/"host-rxd.bin")
    assert len(captured) == rx_count
    assert "invalid=0 read_errors=0 output_errors=0" in (p/"host-rxd.log").read_text()
    assert Counter(raw for _,raw,_ in captured) == Counter(raw for _,raw,_ in independent)
    frames = [(ns,raw,frame) for ns,raw,frame in captured if frame is not None]
    reports = [(ns,raw) for ns,raw,frame in captured if frame is None]
    assert len(frames) == 8 and len(reports) == len(outputs)
    assert all(f[4:22] == LOCAL + PEER + PEER for _,_,f in frames)
    assert all(r[12:14] + r[16:20] == PEER for _,r in reports)
    terminal_ns, _, terminal = exactly_one(row for row in frames if row[2][26] == 0)
    dialogs = {frame[26] for _,_,frame in frames if frame[26]}
    assert len(dialogs) == 7
    trace = (p/"native-host-trace.bin").read_bytes()
    assert len(trace) == trace_count * TRACE.size
    result, receipts, events, used_reports, used_frames = [], [], [], set(), set()
    offset = 0
    prev_cutoff = None
    dev = outputs[0][0]
    preload = verify_preload(p, root, coefficients, outputs[0][1], outputs[0][11:19], trace)
    with tempfile.TemporaryDirectory(prefix="native-host-burst-") as tmp:
        tmp = Path(tmp)
        exe = tmp/"timestamp-oracle"
        build_timestamp(root, exe)
        for i, (output, boundary) in enumerate(zip(outputs, boundaries, strict=True)):
            (device, route_start, frame_ns, start, cutoff, feedback_ns, first, second,
             tod, toa, serial, *fields) = output
            phy, ancillary = fields[:8], fields[8:11]
            (residual,bias,fine,passes,stages,image,selector,vector,seq,dialog,
             feedback_dialog,feedback_token,retired,joined,restored) = fields[11:]
            ack, step_end, trace_begin, count = boundary
            assert device == dev and serial == i+1
            assert device <= route_start <= frame_ns <= start <= ack < cutoff <= step_end <= end
            assert prev_cutoff is None or route_start == prev_cutoff < frame_ns
            assert i != 0 or first_ack == ack
            assert retired == 1 and restored == int(i == len(outputs)-1)
            assert trace_begin == offset and count > 0
            offset += count
            assert offset <= trace_count
            assert selector and vector == selector % 255 + 1 and bias == 0 and not phy[3] & (1<<22)
            report_ns, report = exactly_one((ns,r) for ns,r in reports
                                            if route_start <= ns <= start and r[4] == selector)
            assert report_ns not in used_reports
            used_reports.add(report_ns)
            _, raw_frame, frame = exactly_one(row for row in frames
                                              if row[0] == frame_ns and row[1][12] == vector
                                              and row[2][26] == dialog
                                              and int.from_bytes(row[2][22:24],"little") == seq)
            assert frame_ns not in used_frames
            used_frames.add(frame_ns)
            peer_ps = None
            if dialog:
                assert joined == 1 and feedback_token == dialog and frame_ns < feedback_ns <= end
                _, _, feedback = exactly_one(row for row in frames if row[0] == feedback_ns
                                             and row[2][26:28] == bytes((feedback_dialog,dialog)))
                assert (int.from_bytes(feedback[28:34],"little"),
                        int.from_bytes(feedback[34:40],"little")) == (tod,toa)
                peer_ps = (toa-tod)&MASK
            else:
                assert frame_ns == terminal_ns and joined == feedback_ns == feedback_token == 0
            observed = verify_timestamp(root, exe, report, phy, fine, bias, first, second)
            cap = bytearray(192)
            struct.pack_into("<6Q", cap, 0, device, serial, start, step_end, frame_ns, report_ns)
            struct.pack_into("<8I3I", cap, 48, *phy, *ancillary)
            struct.pack_into("<6I", cap, 100, batches, count, phy[4], phy[5]&2047, 0, retired)
            struct.pack_into("<Q", cap, 128, max_batch)
            cap[136:184] = report
            struct.pack_into("<BBH", cap, 184, dialog, frame[27], seq)
            receipt = struct.pack("<4i4I2Q", status,0,0,fine,passes,stages,residual,image,first,second)
            receipts.append(bytes(cap)+receipt+struct.pack("<II",trace_begin,count))
            events.append(struct.pack("<4Q",device,serial,ack,cutoff))
            result.append(dict(serial=serial,dialog=dialog,selector=selector,vector=vector,
                               service_ns=cutoff-start,frame_to_ack_ns=cutoff-frame_ns,
                               feedback_after_ack=bool(dialog and feedback_ns>cutoff),
                               local_ps=((first-second)&MASK)*250,peer_ps=peer_ps,oracle=observed))
            prev_cutoff = cutoff
        assert {r["dialog"] for r in result if r["dialog"]} == dialogs
        assert len(used_reports) == len(reports)
        assert outputs[0][4] < terminal_ns, "first report must retire before terminal"
        # Restore occurs outside the last measured trace range; it may
        # observe estimator gates but cannot start another measurement.
        assert all(op == 0 for _,_,op,_ in TRACE.iter_unpack(trace[offset*TRACE.size:]))
        (tmp/"burst-receipts.bin").write_bytes(b"".join(receipts))
        (tmp/"retire-events.bin").write_bytes(b"".join(events))
        (tmp/"burst-trace.bin").write_bytes(trace[:offset*TRACE.size])
        (tmp/"repeat-mode.txt").write_text("7")
        replay = root/"rxd-clock-bridge-20261210/ax200-phc/native-route-20261213-c8e4/replay-native-route.py"
        source = replay.read_text()
        old = "expected_coefficients=0 if burst_index else 1344"
        assert source.count(old) == 1
        adjusted = tmp/"replay.py"
        adjusted.write_text(source.replace(old, "expected_coefficients=0"))
        (tmp/"selector_witness.py").symlink_to(replay.with_name("selector_witness.py"))
        for i, row in enumerate(result):
            checked = json.loads(subprocess.check_output(
                ["uv","run","--offline","--no-project","python",str(adjusted),str(tmp),str(i)]))
            assert checked["acked"] == 1 and checked["coefficient_selections"] == 0
            row["coefficient_selections"] = checked["coefficient_selections"]
    return dict(capture=p.name, preload=preload, reports=result,
                nonterminal_coverage=len(dialogs),terminal_measured=len(outputs)==8,
                max_batch_ns=max_batch,raw_sha256={f.name:hashlib.sha256(f.read_bytes()).hexdigest()
                    for f in [*sorted(p.glob("native-host*.bin")),p/"host-rxd.bin"]})


def verify(p, root, coefficients=None):
    if (p/"native-host-burst.bin").exists():
        return verify_burst(p, root, coefficients)
    reader = runpy.run_path(str(root / "fine-correction/qualify-native-burst.py"))["read_records"]
    raw_output = (p / "native-host.bin").read_bytes()
    (device, route_start, frame_ns, start, cutoff, feedback_ns, first, second,
     tod, toa, serial, *fields) = OUTPUT.unpack(raw_output)
    phy = fields[:8]
    ancillary = fields[8:11]
    (residual, bias, fine, passes, stages, image, selector, vector, seq, dialog,
     feedback_dialog, feedback_token, retired, joined, restored) = fields[11:]
    status, batches, trace_count, rx_count, ack, end, max_batch = OUTCOME.unpack(
        (p / "native-host-outcome.bin").read_bytes())
    assert (status, retired, joined, restored) == (1, 1, 1, 1)
    assert device <= route_start <= frame_ns <= start <= ack < cutoff <= end
    assert frame_ns < feedback_ns <= cutoff and dialog and feedback_token == dialog
    assert serial == 1 and selector and vector == selector % 255 + 1
    assert bias == 0 and not phy[3] & (1 << 22)
    captured = reader(p / "native-host-rxd.bin")
    independent = reader(p / "host-rxd.bin")
    assert len(captured) == rx_count
    assert "invalid=0 read_errors=0 output_errors=0" in (p / "host-rxd.log").read_text()
    reports = [(stamp, raw) for stamp, raw, frame in captured
               if frame is None and raw[12:14] + raw[16:20] == PEER]
    report_ns, report = exactly_one(reports)
    assert route_start <= report_ns <= start and report[4] == selector
    _, raw_frame, frame = exactly_one((ns, raw, frame) for ns, raw, frame in captured
                                     if ns == frame_ns and frame is not None
                                     and raw[12] == vector
                                     and frame[4:16] == LOCAL + PEER
                                     and frame[26] == dialog
                                     and int.from_bytes(frame[22:24], "little") == seq)
    _, raw_feedback, feedback = exactly_one((ns, raw, frame) for ns, raw, frame in captured
                                            if ns == feedback_ns and frame is not None
                                            and frame[4:22] == LOCAL + PEER + PEER
                                            and frame[26:28] == bytes((feedback_dialog, dialog)))
    assert feedback[4:22] == frame[4:22]
    assert (int.from_bytes(feedback[28:34], "little"),
            int.from_bytes(feedback[34:40], "little")) == (tod, toa)
    for raw in (raw_frame, report, raw_feedback):
        exactly_one(x for x in independent if x[1] == raw)
    # A peer protocol terminal is a scheduling condition, not a physical fence.
    exactly_one(f for ns, _, f in captured if f is not None and f[26] == 0
                and f[4:22] == frame[4:22] and ns <= start)
    trace = (p / "native-host-trace.bin").read_bytes()
    assert len(trace) == trace_count * 16
    preload = None
    if (p/"native-host-preload.bin").exists():
        preload = verify_preload(p, root, coefficients, route_start, phy, trace)
    # Adapt the *observed* fields to the established route replay format;
    # all scratch files are isolated and never replace the original capture.
    with tempfile.TemporaryDirectory(prefix="native-host-oracle-") as tmp:
        tmp = Path(tmp)
        cap = bytearray(192)
        struct.pack_into("<6Q", cap, 0, device, serial, start, end, frame_ns, report_ns)
        struct.pack_into("<8I3I", cap, 48, *phy, *ancillary)
        struct.pack_into("<6I", cap, 100, batches, trace_count, phy[4], phy[5] & 2047, 0, retired)
        struct.pack_into("<Q", cap, 128, max_batch)
        cap[136:184] = report
        struct.pack_into("<BBH", cap, 184, dialog, frame[27], seq)
        (tmp / "native-capture.bin").write_bytes(cap)
        (tmp / "native-result.bin").write_bytes(struct.pack(
            "<4i4I2Q", status, 0, 0, fine, passes, stages, residual, image, first, second))
        (tmp / "native-trace.bin").write_bytes(trace)
        (tmp / "repeat-mode.txt").write_text("0")
        replay = root / "rxd-clock-bridge-20261210/ax200-phc/native-route-20261213-c8e4/replay-native-route.py"
        if preload is not None:
            # Same independent sample replay, only expected upload count
            # changes after the separately audited complete preload.
            source = replay.read_text()
            old = "expected_coefficients=0 if burst_index else 1344"
            assert source.count(old)==1
            adjusted = tmp/"replay.py"
            adjusted.write_text(source.replace(old, "expected_coefficients=0"))
            (tmp/"selector_witness.py").symlink_to(replay.with_name("selector_witness.py"))
            replay = adjusted
        checked = json.loads(subprocess.check_output(
            ["uv", "run", "--offline", "--no-project", "python", str(replay), str(tmp)]))
        assert checked["oracle_average"] == fine and checked["acked"] == 1
        exe = tmp / "timestamp-oracle"
        build_timestamp(root, exe)
        observed = verify_timestamp(root, exe, report, phy, fine, bias, first, second)
    return dict(capture=p.name, serial=serial, dialog=dialog, selector=selector, vector=vector,
                local_ps=((first - second) & MASK) * 250, peer_ps=(toa - tod) & MASK,
                peer_error_words=feedback[40:44].hex(),
                service_ns=cutoff-start, max_batch_ns=max_batch, oracle=observed,
                coefficient_selections=checked["coefficient_selections"], preload=preload,
                raw_sha256={f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in
                            [*sorted(p.glob("native-host*.bin")), p/"host-rxd.bin"]})


if __name__ == "__main__":
    coefficients = Path(sys.argv[3]).resolve() if len(sys.argv)>3 else None
    print(json.dumps(verify(Path(sys.argv[1]), Path(sys.argv[2]).resolve(), coefficients), indent=2))
