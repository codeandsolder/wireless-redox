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


def verify(p, root):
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
        checked = json.loads(subprocess.check_output(
            ["uv", "run", "--offline", "--no-project", "python", str(replay), str(tmp)]))
        assert checked["oracle_average"] == fine and checked["acked"] == 1
        exe = tmp / "timestamp-oracle"
        subprocess.run(["clang", "--target=riscv32-linux-gnu", "-march=rv32imac",
                        "-nostdlib", "-static", "-fuse-ld=lld",
                        "-Wl,--section-start=.fwdata=0x02200000",
                        str(root / "timestamp-correction-oracle.S"), "-o", str(exe)], cwd=root, check=True)
        oracle_report = bytes((0,)) + report[1:40]
        oracle_input = oracle_report + struct.pack(
            "<11I", 0, phy[7] >> 24 & 15, 0, 0, phy[2] >> 8 & 32767,
            fine & 65535, phy[4], phy[5] & 2047, 0, 0, bias & 0xffffffff)
        observed = struct.unpack("<QQiI", subprocess.run(
            ["qemu-riscv32", str(exe)], input=oracle_input, capture_output=True, check=True).stdout)
        assert observed[:2] == (first, second)
    return dict(capture=p.name, serial=serial, dialog=dialog, selector=selector, vector=vector,
                local_ps=((first - second) & MASK) * 250, peer_ps=(toa - tod) & MASK,
                peer_error_words=feedback[40:44].hex(),
                service_ns=cutoff-start, max_batch_ns=max_batch, oracle=observed,
                coefficient_selections=checked["coefficient_selections"],
                raw_sha256={f: hashlib.sha256((p/f).read_bytes()).hexdigest() for f in
                            ("native-host.bin", "native-host-outcome.bin", "native-host-trace.bin",
                             "native-host-rxd.bin", "host-rxd.bin")})


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]), Path(sys.argv[2]).resolve()), indent=2))
