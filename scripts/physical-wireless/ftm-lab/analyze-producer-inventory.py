#!/usr/bin/env python3
"""Analyze revision-qualified stock producer observations, not a producer fence."""
import argparse
import hashlib
import json
import re
import runpy
import struct
from collections import Counter
from pathlib import Path

# BTF/pahole verified: 16-byte timestamps, 148-byte words, 4-byte tail padding.
RECORD = struct.Struct("<QQ37I4x")
EXPECTED_FIRMWARE = [
    "23ff53b4bb639b30481e2e06bb1688569ad1ba971b897936db539882abfbd120",
    "8eb46014d2a6b4124472eee7476d995008a6f40b1daffef87eb42f30d98699e1",
]

def records(raw):
    if not raw or len(raw) % RECORD.size:
        raise ValueError(f"invalid record extent {len(raw)}")
    rows = []
    prev = 0
    for start, end, *v in RECORD.iter_unpack(raw):
        if not prev <= start <= end:
            raise ValueError("non-monotonic observation interval")
        prev = end
        coherent = (
            v[0] == v[35] and v[1] == v[36]
            and v[2:4] == v[33:35] and v[17:19] == v[31:33]
        )
        bands = struct.pack("<7I", *v[24:31])
        rows.append({
            "start": start, "end": end, "coherent": coherent,
            "state": v[4], "peer": v[5], "route": v[0],
            "callbacks": v[2:4], "callbacks_after": v[33:35],
            "filter": [v[17], (v[18] >> 16) & 255],
            "filter_after": [v[31], (v[32] >> 16) & 255],
            "band_modes": [bands[0], bands[14]],
            "bands": [bands[1], bands[15]],
        })
    return rows

def summarize(rows):
    stable = [r for r in rows if r["coherent"]]
    return {
        "samples": len(rows),
        "bracket_coherent": len(stable),
        "max_read_ns": max((r["end"] - r["start"] for r in rows), default=0),
        "max_inter_sample_ns": max((b["start"]-a["end"] for a,b in zip(rows,rows[1:])), default=0),
        "callbacks_nonzero_before_or_after": sum(any(r["callbacks"]+r["callbacks_after"]) for r in rows),
        "filter_nonzero_before_or_after": sum(any(r["filter"]+r["filter_after"]) for r in rows),
        "band_mode_1_samples": sum(1 in r["band_modes"] for r in rows),
        "coherent_states": dict(Counter(f"{r['state']}:{r['peer']}" for r in stable)),
        "coherent_routes": dict(Counter(hex(r["route"]) for r in stable)),
        "coherent_band_modes": dict(Counter(str(r["band_modes"]) for r in stable)),
        "coherent_callbacks": dict(Counter(str([hex(x) for x in r["callbacks"]]) for r in stable)),
        "coherent_filters": dict(Counter(str(r["filter"]) for r in stable)),
    }

# Immutable physical evidence retains its original receipt layout.
# Version 2 extends the same journal to eight steps for a fresh boot.
WARM_BEFORE = (0xd803, 0x08000000, 0x200, 0x08000004, 0x40d34d34)
WARM_AFTER = (0xd001, 0x08000004, 0x201, 0x08000084, 0xe0d34d34)
COLD_BEFORE = (0xd803, 0x40, 0x08000000, 0x80000, 0x200, 0x08000004, 0xb0f0f0f, 0x20000000)
COLD_AFTER = (0xd001, 0x43, 0x08000004, 0x800f0, 0x201, 0x08000084, 0xb0f0d0f, 0xe0d34d34)

def arm_journal(data, baseline):
    version = struct.unpack_from("<I", data)[0]
    count = {1: 5, 2: 8}.get(version)
    if count is None:
        raise ValueError("unrecognized arming receipt")
    receipt = struct.unpack(f"<IIii{10+2*count}I", data)
    cold = baseline[1] == 0x20000000
    before, after = (COLD_BEFORE, COLD_AFTER) if cold else (WARM_BEFORE, WARM_AFTER)
    if cold and version != 2:
        raise ValueError("cold profile requires extended journal")
    original = (0x20000000, 0x80000, 0x40, 0xb0f0f0f) if cold else (0x40d34d34, 0x800f0, 0x43, 0xb0f0d0f)
    if (baseline[1], baseline[8], baseline[10] & ~0x01010000, baseline[11]) != original:
        raise ValueError("wrong arming baseline")
    expected = list(baseline)
    if (baseline[0], baseline[4], baseline[5], baseline[7], baseline[9]) != (0xd803, 1, 255, 0x08000000, 0x200):
        raise ValueError("wrong pre-arm control")
    expected[0] = expected[35] = 0xd001
    expected[1] = expected[36] = 0xe0d34d34
    expected[7], expected[8], expected[9], expected[10], expected[11] = 0x08000084, 0x800f0, 0x201, 0x43, 0xb0f0d0f
    if receipt[1] != len(before) or receipt[2] != 0:
        raise ValueError(f"unqualified arming journal: {receipt[:6]}")
    if receipt[6:8] != receipt[8:10] or receipt[14:14+len(after)] != after or any(receipt[14+len(after):14+count]):
        raise ValueError("unverified arm writes or remap")
    if receipt[4] and (receipt[3] or receipt[10:12] != receipt[12:14] or
                        receipt[14+count:14+count+len(before)] != before or any(receipt[14+count+len(before):])):
        raise ValueError("unverified reverse writes")
    return receipt, cold, expected

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("expected_module_sha256")
    parser.add_argument("--rxd-reader", type=Path, help="existing qualified native burst decoder")
    args = parser.parse_args()
    p = args.capture
    if (p/"module-sha256.txt").read_text().strip() != args.expected_module_sha256:
        raise ValueError("wrong module")
    if (p/"kernel.txt").read_text().strip() != "7.4.0-rc1-2-cachyos-rc":
        raise ValueError("wrong kernel")
    if [line.split()[0] for line in (p/"firmware-sha256.txt").read_text().splitlines()] != EXPECTED_FIRMWARE:
        raise ValueError("wrong firmware")
    log = (p/"wyse-dmesg.txt").read_text()
    raw = (p/"snapshots.bin").read_bytes()
    rows = records(raw)
    host = p/"host-action.txt"
    host_result = None
    arm = p/"arm-receipt.bin"
    arm_result = None
    if arm.exists() and not host.exists():
        baseline = RECORD.unpack_from(raw)[2:]
        receipt, cold, expected = arm_journal(arm.read_bytes(), baseline)
        if receipt[4:6] != (1, 0):
            raise ValueError(f"idle arming incomplete: {receipt[:6]}")
        summary = list(re.finditer(r"ftm_active: arm_idle rc=0 restore=0 samples=(\d+) capture_error=0 recovery=0", log))
        if not summary or (p/"response.bin").stat().st_size != 0:
            raise ValueError("missing idle-only control receipt")
        status = summary[-1]
        observed = list(RECORD.iter_unpack(raw))
        after = list(RECORD.iter_unpack((p/"arm-after.bin").read_bytes()))
        if len(observed) != 64 or len(after) != 1 or observed[-1][1] > after[0][0]:
            raise ValueError("wrong arming or restoration sample extent")
        restored_words = after[0][2:]
        # Stock state-6 and post-idle captures independently establish
        # RMAC+0x6c bits 16/24 as changing receive status, not arming fields.
        # All other bits of this and every other register must still match.
        volatile = {10: 0x01010000}
        if not all(
            (word ^ expected[i]) & ~volatile.get(i, 0) == 0
            for sample in observed[1:]
            for i, word in enumerate(sample[2:])
        ):
            raise ValueError("armed observation differed from exact expected fields")
        if any((a ^ b) & ~(0x01010000 if cold and i == 10 else 0)
               for i, (a, b) in enumerate(zip(restored_words, baseline))):
            raise ValueError("restored observation differed from baseline")
        if not all(row["coherent"] for row in rows):
            raise ValueError("incoherent armed observations")
        send, reply = observed[0][1], observed[-1][1]
        arm_result = {
            "armed_samples": len(observed) - 1,
            "armed_window_ns": observed[-1][1] - observed[1][0],
            "changes": [
                {"register": "WF_DMA+0x1c", "before": "0xd803", "after": "0xd001"},
                {"register": "0x8308f114", "before": "0x08000000", "after": "0x08000084"},
                {"register": "0x83080018", "before": "0x200", "after": "0x201"},
                {"register": "WF_RMAC+0x60", "before": "0x40d34d34", "after": "0xe0d34d34"},
            ],
            "full_restored_snapshot_equal": restored_words == baseline,
            "rmac6c_live_status": dict(Counter(hex(sample[12]) for sample in observed[1:])),
            "receipt_sha256": hashlib.sha256(arm.read_bytes()).hexdigest(),
            "restored_snapshot_sha256": hashlib.sha256((p/"arm-after.bin").read_bytes()).hexdigest(),
        }
        if cold:
            arm_result["profile"] = "cold"
            arm_result["changes"] += [
                {"register": "0x820e506c", "before": "0x40", "after": "0x43"},
                {"register": "0x83007254", "before": "0x80000", "after": "0x800f0"},
                {"register": "0x820e5600", "before": "0xb0f0f0f", "after": "0xb0f0d0f"},
            ]
            arm_result["changes"][3]["before"] = "0x20000000"
    elif host.exists():
        host_log = host.read_text()
        window = re.search(r"host_window_ns=(\d+)", host_log)
        match = re.search(r"host_send_ns=(\d+)\nhost_done_ns=(\d+) reply=(\d+) netlink_ack=(\d+) cookie=(\d+) tx_status=(\d+) status_cookie=(\d+) ack=(\d+) error=(-?\d+)", host_log)
        if not window or not match:
            raise ValueError("no executed host request")
        windows = list(re.finditer(r"ftm_active: host_window_ns=(\d+)", log))
        if not windows or windows[-1][1] != window[1]:
            raise ValueError("wrong host sampling window")
        log = log[windows[-1].start():]
        status = re.search(
            r"ftm_active: arm_idle rc=0 restore=-?\d+ samples=(\d+) capture_error=-?\d+ recovery=[01]"
            if arm.exists() else r"ftm_active: host_samples=(\d+) capture_error=0", log)
        if "ftm_active: send_ns=" in log or (p/"response.bin").stat().st_size != 0:
            raise ValueError("unexpected diagnostic command in host-only control")
        send, reply, received, netlink_ack, cookie, tx_status, status_cookie, ack, error = map(int, match.groups())
        if not status or not received or not netlink_ack or not cookie or error:
            raise ValueError("host frame not accepted")
        if not rows[0]["end"] <= int(window[1]) <= send <= rows[-1]["end"] or send > reply:
            raise ValueError("request outside sampling interval")
        if tx_status and cookie != status_cookie:
            raise ValueError("foreign status cookie")
        host_result = {
            "send_ns": send,
            "netlink_reply_and_ack": True,
            "tx_ack": bool(ack) if tx_status else None,
            "cookie": cookie,
            "helper_sha256": (p/"host-helper-sha256.txt").read_text().strip(),
            "object_sha256": (p/"host-helper-object-sha256.txt").read_text().strip(),
            "all_register_samples_identical": len({v[2:] for v in RECORD.iter_unpack(raw)}) == 1,
            "sampling_after_send_ns": rows[-1]["end"] - send,
        }
        if "x86 ISA needed: x86-64-baseline" not in (p/"host-helper-isa.txt").read_text():
            raise ValueError("wrong helper target")
    else:
        sends = list(re.finditer(r"ftm_active: send_ns=(\d+) command=",log))
        if not sends:
            raise ValueError("missing command")
        log = log[sends[-1].start():]
        send = int(sends[-1][1])
        reply = re.search(r"ftm_active: reply_ns=(\d+) rc=0 len=\d+", log)
        status = re.search(r"ftm_active: samples=(\d+) capture_error=0 command_rc=0", log)
        if not reply or not status:
            raise ValueError("incomplete exchange")
        reply = int(reply[1])
        if not rows[0]["end"] <= send <= reply <= rows[-1]["end"]:
            raise ValueError("incomplete sampling interval")
    if len(rows) != int(status[1]):
        raise ValueError("incomplete sampling")
    def stat(file):
        return {name: int(n) for name,n in re.findall(r"^\s*([^\r\n]+?) num (\d+)$", (p/file).read_text(), re.M)}
    before, after = stat("responder-before.txt"), stat("responder-after.txt")
    deltas = {key: after[key]-value for key,value in before.items() if key in after}
    result = {
        "capture": p.name, "module_sha256": args.expected_module_sha256,
        "snapshots_sha256": hashlib.sha256(raw).hexdigest(),
        "command_duration_ns": reply-send,
        "sample_duration_ns": rows[-1]["end"]-rows[0]["start"],
        "responder_deltas": deltas,
        "all": summarize(rows),
        "pre": summarize([r for r in rows if r["end"] <= send]),
        "command": summarize([r for r in rows if r["start"] >= send and r["end"] <= reply]),
        "active_state_6": summarize([r for r in rows if r["state"] == 6]),
        "post_idle": summarize([r for r in rows if r["start"] >= reply and r["state"] == 1 and r["peer"] == 255]),
        "limitation": "Bracket-coherent observations are sampled values, not an MCU/DMA exclusion fence.",
    }
    if arm_result is not None:
        if any(deltas.values()):
            raise ValueError("unexpected responder activity in idle-only experiment")
        result["arm_idle"] = arm_result
        result.pop("command_duration_ns")
    if host_result is not None:
        result["host_action"] = host_result
    if arm.exists() and host_result is not None:
        observed = list(RECORD.iter_unpack(raw))
        before = observed[0][2:]
        receipt, cold, expected = arm_journal(arm.read_bytes(), before)
        restored, recovery = receipt[4:6]
        if (restored, recovery) not in ((1, 0), (0, 1)):
            raise ValueError(f"unqualified arming journal: {receipt[:6]}")
        for sample in observed[1:]:
            v = sample[2:]
            if v[0] != 0xd001 or v[35] != 0xd001 or v[1] not in (0xe0d34d34, 0xf0d34d34) or v[36] not in (0xe0d34d34, 0xf0d34d34):
                raise ValueError("unexpected route or RMAC state")
            if v[7] != 0x08000084 or v[9] != 0x201:
                raise ValueError("unexpected arming mode")
            if any(v[i] for i in (2, 3, 17, 31, 33, 34)) or any(v[i] & 0xff0000 for i in (18, 27, 32)) or v[24] & 0xff:
                raise ValueError("alternate producer activity")
        held_samples = [v for v in observed[1:] if v[3] >> 28 == 15 or v[-1] >> 28 == 15]
        first_held = (p/"first-held.bin").read_bytes()
        arm_host = {
            "receipt_sha256": hashlib.sha256(arm.read_bytes()).hexdigest(),
            "observed_held_samples": len(held_samples),
            "restored": bool(restored),
            "recovery_required": bool(recovery),
            "first_held": None,
        }
        if first_held:
            start, end, route1, rmac1, route2, rmac2, *words = struct.unpack("<QQ52I", first_held)
            first, second = words[:24], words[24:]
            if not (send <= start <= end <= observed[-1][1]) or (route1, rmac1, route2, rmac2) != (0xd001, 0xf0d34d34, 0xd001, 0xf0d34d34):
                raise ValueError("incoherent held snapshot bracket")
            if first[:8] != second[:8] or first[16:18] != second[16:18]:
                raise ValueError("held PHY or firmware identity changed")
            if any(first[i] or second[i] for i in (18, 19, 20)) or any((first[i] | second[i]) & 0xff0000 for i in (21, 23)) or (first[22] | second[22]) & 0xff:
                raise ValueError("alternate producer during held capture")
            if restored or not recovery or not held_samples:
                raise ValueError("unretired held latch must retain recovery")
            arm_host["first_held"] = {
                "sha256": hashlib.sha256(first_held).hexdigest(),
                "start_ns": start, "end_ns": end,
                "phy_words": [hex(x) for x in first[:8]],
                "firmware_state_peer": first[16:18],
                "firmware_scratch_selector": hex(first[10]),
                "firmware_scratch_bias": hex(first[11]),
                "firmware_scratch_table": hex(first[12]),
                "firmware_scratch_residual": hex(first[13]),
                "full_words_first": [hex(x) for x in first],
                "full_words_second": [hex(x) for x in second],
            }
        elif held_samples:
            raise ValueError("held indication without complete captured report")
        if restored:
            after = list(RECORD.iter_unpack((p/"arm-after.bin").read_bytes()))
            if len(after) != 1 or observed[-1][1] > after[0][0]:
                raise ValueError("missing final snapshot")
            arm_host["restored_snapshot_equal"] = after[0][2:] == before
        result["arm_host"] = arm_host
    if (p/"host-rxd.bin").exists():
        if args.rxd_reader is None:
            raise ValueError("raw RXD capture requires the original qualified decoder")
        counters = re.search(r"seen=(\d+) emitted=(\d+) bytes=(\d+) invalid=(\d+) read_errors=(\d+) output_errors=(\d+) saved=(\d+) saved_bytes=(\d+)", (p/"host-rxd.log").read_text())
        if not counters:
            raise ValueError("no RXD capture counters")
        seen, emitted, payload, invalid, read, output, saved, saved_bytes = map(int, counters.groups())
        if invalid or read or output or emitted != saved:
            raise ValueError("RXD collector failed")
        read_records = runpy.run_path(str(args.rxd_reader))["read_records"]
        records_ = read_records(p/"host-rxd.bin")
        if len(records_) != saved:
            raise ValueError("RXD record count mismatch")
        # The BPF payload counter includes each eight-byte timestamp.
        if payload != saved_bytes or payload != sum(len(r[1]) + 8 for r in records_):
            raise ValueError("RXD payload count mismatch")
        active = [r for r in records_ if send <= r[0] <= rows[-1]["end"]]
        frames = [r[2] for r in active if r[2] is not None]
        peer = bytes.fromhex("085bd6352e2e")
        local = bytes.fromhex("282e89bbb98a")
        matching = [frame for frame in frames if frame[4:10] == local and frame[10:16] == peer and frame[16:22] == peer]
        result["rxd"] = {
            "sha256": hashlib.sha256((p/"host-rxd.bin").read_bytes()).hexdigest(),
            "seen": seen, "emitted": emitted, "saved": saved,
            "active_records": len(active),
            "timing_reports": sum(r[2] is None for r in active),
            "ftm_responses": len(matching),
            "dialogs": [list(frame[26:28]) for frame in matching],
        }
        if "arm_host" in result:
            reports = [(stamp, raw) for stamp, raw, frame in active
                       if frame is None and raw[12:14] + raw[16:20] == peer]
            candidates = [(stamp, raw, frame) for stamp, raw, frame in active
                          if frame is not None and frame[4:10] == local
                          and frame[10:16] == peer and frame[16:22] == peer]
            pairs = []
            for stamp, raw in reports:
                if raw[4] == 0:
                    continue
                vector = raw[4] % 255 + 1
                eligible = [(ts, r, f) for ts, r, f in candidates if r[12] == vector]
                if len(eligible) == 1:
                    ts, r, f = eligible[0]
                    pairs.append({
                        "report_ns": stamp, "frame_ns": ts,
                        "selector": raw[4], "rx_vector": vector,
                        "dialog": f[26], "followup": f[27],
                        "sequence_control": int.from_bytes(f[22:24], "little"),
                        "raw_report": raw.hex(), "raw_frame": r.hex(),
                    })
            result["arm_host"]["peer_reports"] = len(reports)
            result["arm_host"]["candidate_pairs"] = pairs
            result["arm_host"]["unique_pair_with_held_observation"] = (
                len(reports) == len(pairs) == 1
                and result["arm_host"]["first_held"] is not None
            )
            # No software receipt or calibrated measurement is produced here.
    return result

if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
