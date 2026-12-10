#!/usr/bin/env python3
"""Verify the retained-coherent stock group experiment, not a DMA fence."""
import argparse
from collections import Counter
from decimal import Decimal
from pathlib import Path
import re

MEMBERS = {"c000000.wifi", "soc@0:wifi"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(receipt, mode):
    control_restored = True
    requested_mode = mode
    def one(pattern, source):
        matches = re.findall(pattern, source, re.MULTILINE)
        require(len(matches) == 1, f"expected one {pattern}, found {len(matches)}")
        return matches[0]

    before, remainder = receipt.split("=== trace ===\n", 1)
    trace, remainder = remainder.split("=== trace stats ===\n", 1)
    stats, remainder = remainder.split("=== group logs ===\n", 1)
    logs, restored = remainder.split("restored AP:\n", 1)
    require(restored.rstrip().endswith("\nstock-group-cycle-restored-not-fenced"),
            "missing restoration receipt")
    require(one(r"^config hash=([0-9a-f]{64})$", before)
            == one(r"^config hash=([0-9a-f]{64})$", restored), "configuration changed")
    original_shape = before.split("original AP:\n", 1)[1].split("stock parameters:", 1)[0]
    require(original_shape == restored.split("config hash=", 1)[0], "AP shape changed")

    entries, written, cpus = map(int, one(
        r"^# entries-in-buffer/entries-written: (\d+)/(\d+)\s+#P:(\d+)$", trace))
    require(entries == written and entries > 0, "trace truncated")
    for field in ("overrun", "commit overrun", "dropped events"):
        values = list(map(int, re.findall(rf"^{field}: (\d+)$", stats, re.MULTILINE)))
        require(len(values) == cpus and not any(values), f"trace {field}")
    require(sum(map(int, re.findall(r"^entries: (\d+)$", stats, re.MULTILINE))) == entries,
            "trace entries mismatch")

    def member_times(pattern):
        rows = re.findall(pattern, logs, re.MULTILINE)
        require(len(rows) == 2 and {row[0] for row in rows} == MEMBERS,
                "missing or duplicate member")
        return {member: int(ns) for member, ns in rows}

    off = member_times(r"wave7-group: off member=(\S+) result=7 ns=(\d+)$")
    joined = member_times(r"wave7-group: joined member=(\S+) ns=(\d+)$")
    retained = int(one(r"wave7-group: retained-barrier ack=1 ns=(\d+)$", logs))
    retire = int(one(r"wave7-group: retire ns=(\d+)$", logs))
    require(max(off.values()) < min(joined.values()) <= max(joined.values()) < retained < retire,
            "OFF/join/retire ordering")
    if mode == "fw-teardown":
        eligible, started = one(r"wave7-group: teardown-begin eligible=([01]) ns=(\d+)$", logs)
        started = int(started)
        require(started < min(off.values()), "WMI teardown began after OFF")
        if eligible == "1":
            done, invalid, count, poll, finished = one(
                r"wave7-group: teardown-end done=([01]) invalid=([01]) count=(\d+) poll=(\d+) ns=(\d+)$", logs)
            count,poll,finished = map(int,(count,poll,finished))
            require(started < finished < min(off.values()) and poll <= 300, "WMI teardown wait order")
            rows = re.findall(r"wave7-group: teardown-slot member=(\S+) pdev=(\d+) begin=(\d+) sent=(\d+) result=(-?\d+) events=(\d+) event=(\d+) status=([0-9a-f]{8})$", logs, re.MULTILINE)
            require(count == len(rows) == len({(r[0],r[1]) for r in rows})
                    and {r[0] for r in rows} == MEMBERS, "incomplete original WMI teardown inventory")
            all_matched = True
            for m,pdev,submitted,sent,result,events,event,status in rows:
                submitted,sent,result,events,event,status = map(int,(submitted,sent,result,events,event,int(status,16)))
                require((not submitted or started < submitted < finished)
                        and (not sent or submitted and submitted <= sent < finished)
                        and (not event or started < event < finished)
                        and bool(events) == bool(event), "invalid WMI teardown event timing")
                matched = bool(submitted and sent and result == 0 and events == 1
                               and submitted <= event and status == 0)
                all_matched &= matched
                print(f"{m} pdev={pdev}: WMI teardown sent={bool(sent)} result={result} events={events} status={status:#x} matched={matched}; not fenced")
            require((done == "1") == (invalid == "0" and all_matched), "teardown completion flag contradicts history")
        else:
            require("wave7-group: teardown-end " not in logs and "wave7-group: teardown-slot " not in logs,
                    "ineligible teardown tracker unexpectedly used")
            done,finished = "0",started
        if done == "1":
            mode = "fw-peer-idle"
            require(all(finished < int(ns) for ns in re.findall(r"wave7-group: fw-tqm-hold .* ns=(\d+)$", logs,re.MULTILINE)),
                    "gate operation preceded WMI teardown completion")
        else:
            mode = "observe"
            require(not re.search(r"wave7-group: (?:fw-tqm-hold|fw-tqm-pair|rxmlo-trial|tqmmlo-trial|idle-request|idle-experiment) ", logs),
                    "gate or idle operation after failed WMI teardown barrier")
        print(f"Original WMI MLO teardown complete={done}, eligible={eligible}; not fenced")
    barrier = retained
    if mode in ("halt", "tcl", "sources", "tcl-block", "rx-gates", "mlo", "mlo-idle", "tqm-idle", "fw-observe", "fw-tqm-idle", "fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache"):
        _, elapsed = one(r"wave7-group: ce-halt ack=1 poll=(\d+) elapsed_ns=(\d+)$", logs)
        barrier = int(one(r"wave7-group: ce-barrier ack=1 ns=(\d+)$", logs))
        require(retained < barrier < retire and 0 < int(elapsed) <= barrier - retained,
                "CE halt ordering")
    else:
        require("wave7-group: ce-halt " not in logs and "wave7-group: ce-barrier " not in logs,
                "unexpected CE halt in observe mode")

    if mode in ("tcl", "sources", "tcl-block", "rx-gates", "mlo", "mlo-idle", "tqm-idle", "fw-observe", "fw-tqm-idle", "fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache"):
        stage, count = ("tcl", 4) if mode == "tcl" else ("source", 7)
        _, elapsed = one(rf"wave7-group: {stage}-halt ack=1 poll=(\d+) elapsed_ns=(\d+)$", logs)
        tcl_barrier = int(one(rf"wave7-group: {stage}-barrier ack=1 ns=(\d+)$", logs))
        require(barrier < tcl_barrier < retire and 0 < int(elapsed) <= tcl_barrier - barrier,
                "source halt ordering")
        rows = re.findall(rf"wave7-group: {stage} " r"member=(\S+) ring=(\d+) before=([0-9a-f]{8}) "
                          r"after=([0-9a-f]{8}) head=([0-9a-f]{8}) tail=([0-9a-f]{8})$", logs,
                          re.MULTILINE)
        require(len(rows) == 2 * count and {(m, int(r)) for m, r, *_ in rows}
                == {(m, r) for m in MEMBERS for r in range(count)}, "missing host source rings")
        for _, _, old, new, head, tail in rows:
            require(int(old, 16) & 0xc0 == 0xc0 and int(new, 16) & 0xc0 == 0x80
                    and head == tail, "source ring not disabled and idle")
    else:
        require(not re.search(r"wave7-group: (?:tcl|source)-(?:halt|barrier) ", logs),
                "unexpected host source halt")
    if mode in ("tcl-block", "rx-gates", "mlo", "mlo-idle", "tqm-idle", "fw-observe", "fw-tqm-idle", "fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache"):
        poll, elapsed = one(r"wave7-group: tcl-block-halt ack=1 poll=(\d+) elapsed_ns=(\d+)$", logs)
        aggregate = int(one(r"wave7-group: tcl-block-barrier ack=1 ns=(\d+)$", logs))
        require(tcl_barrier < aggregate < retire and 0 < int(elapsed) <= aggregate - tcl_barrier
                and int(poll) < 1000, "aggregate halt ordering")
        rows = re.findall(r"wave7-group: tcl-block member=(\S+) mask=([0-9a-f]{8}) "
                          r"before=([0-9a-f]{8}) after=([0-9a-f]{8})$", logs, re.MULTILINE)
        require(len(rows) == 2 and {row[0] for row in rows} == MEMBERS, "missing aggregate member")
        for member, mask, old, new in rows:
            mask, old, new = (int(value, 16) for value in (mask, old, new))
            require(mask == (0x378 if member == "c000000.wifi" else 0x778),
                    "wrong chip-specific aggregate mask")
            required = mask | (mask << 8) | (1 << 19)
            require(old != 0xffffffff and new != 0xffffffff and new & required == required
                    and not ((old >> 8) & mask & ~old), "aggregate halt or original control invalid")
    else:
        require("wave7-group: tcl-block-" not in logs, "unexpected aggregate halt")
    if mode in ("rx-gates", "mlo", "mlo-idle", "tqm-idle", "fw-observe", "fw-tqm-idle", "fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache"):
        stage_ends = re.findall(r"wave7-group: rx-gate-stage stage=(\d+) ack=1 ns=(\d+)$",
                                logs, re.MULTILINE)
        require([int(stage) for stage, _ in stage_ends] == [0, 1, 2], "missing receive stage")
        rows = re.findall(r"wave7-group: rx-gate member=(\S+) stage=(\d+) "
                          r"before=([0-9a-f]{8}) after=([0-9a-f]{8}) status=([0-9a-f]{8}) "
                          r"misc=([0-9a-f]{8}) head=([0-9a-f]{8}) tail=([0-9a-f]{8}) "
                          r"poll=(\d+) ns=(\d+)$", logs, re.MULTILINE)
        require(len(rows) == 6 and {(r[0], int(r[1])) for r in rows}
                == {(m, i) for m in MEMBERS for i in range(3)}, "missing receive member")
        begin = aggregate
        for stage, end in stage_ends:
            i, end = int(stage), int(end)
            mask, active, polls = ((0x10, 0x10, 1000), (0x20, 0x20, 80), (0xe00, 4, 80))[i]
            require(begin < end < retire, "receive stage out of order")
            for member, stage, old, new, status, misc, head, tail, poll, timestamp in rows:
                if int(stage) != i:
                    continue
                old, new, status, misc, head, tail = (
                    int(value, 16) for value in (old, new, status, misc, head, tail))
                require(new == old & ~mask and not status & active and
                        (i != 2 or misc & 0xc0 == 0x80) and int(poll) < polls
                        and begin < int(timestamp) < end, f"{member} receive gate not held")
            begin = end
        rx = int(one(r"wave7-group: rx-gate-barrier ack=1 ns=(\d+)$", logs))
        require(begin < rx < retire, "missing final receive barrier")
    else:
        require("wave7-group: rx-gate-" not in logs, "unexpected receive barrier")
    if mode == "mlo":
        stages = re.findall(r"wave7-group: mlo-stage stage=(\d+) ack=1 poll=(\d+) ns=(\d+)$",
                            logs, re.MULTILINE)
        require([int(stage) for stage, _, _ in stages] == [1, 2, 3, 4], "MLO stages incomplete")
        begin = rx
        for _, poll, timestamp in stages:
            timestamp = int(timestamp)
            require(begin < timestamp < retire and int(poll) < 80, "MLO stage order")
            begin = timestamp
        mlo = int(one(r"wave7-group: mlo-barrier ack=1 ns=(\d+)$", logs))
        require(begin < mlo < retire, "MLO barrier order")
    elif mode in ("mlo-idle", "tqm-idle", "fw-observe", "fw-tqm-idle", "fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache"):
        stages = re.findall(r"wave7-group: mlo-stage stage=(\d+) ack=1 poll=(\d+) ns=(\d+)$",
                            logs, re.MULTILINE)
        require([int(stage) for stage, _, _ in stages] == [1, 2, 3], "MLO admission stages incomplete")
        begin = rx
        for _, poll, timestamp in stages:
            timestamp = int(timestamp)
            require(begin < timestamp < retire and int(poll) < 80, "MLO stage order")
            begin = timestamp
        mlo = int(one(r"wave7-group: mlo-barrier ack=0 ns=(\d+)$", logs))
        require(begin < mlo < retire, "MLO experiment order")
        refusal = mode == "tqm-idle" and "wave7-group: tqm-experiment stable=0 " in logs
        if mode == "fw-observe":
            stable, timestamp = one(r"wave7-group: fw-observe stable=([01]) ns=(\d+)$", logs)
            timestamp = int(timestamp)
            require(begin < timestamp < mlo, "firmware observation order")
            rows = re.findall(r"wave7-group: fw-read member=(\S+) register=([0-9a-f]{8}) "
                              r"value=([0-9a-f]{8}) result=(-?\d+) ns=(\d+)$", logs, re.MULTILINE)
            regs = [0xa3c000] + [base + offset for base in (0x9427f8, 0x942888)
                                 for offset in (0, 4, 8, 12, 16, 20, 24, 0x74, 0x7c, 0x80, 0x84, 0x88)]
            seen = set()
            for member, reg, value, result, ns in rows:
                key = (member, int(reg, 16))
                require(member in MEMBERS and key[1] in regs and key not in seen
                        and begin < int(ns) < timestamp, "invalid firmware observation")
                seen.add(key)
                if stable == "1":
                    require(int(result) == 0 and int(value, 16) not in (0xffffffff, 0xdeadc0de),
                            "unavailable firmware register")
            if stable == "1":
                require(seen == {(member, reg) for member in MEMBERS for reg in regs},
                        "incomplete firmware observation")
            require("wave7-group: idle-request " not in logs and "wave7-group: tqm-control " not in logs,
                    "unexpected write request during firmware observation")
            print(f"Firmware observation stable={stable}, sampled={len(rows)}; not fenced")
        elif refusal:
            timestamp = int(one(
                r"wave7-group: tqm-experiment stable=0 drained=0 restored=1 poll=0 ns=(\d+)$", logs))
            require(begin < timestamp < mlo, "TQM refusal ordering")
            controls = re.findall(
                r"wave7-group: tqm-control member=(\S+) original=([0-9a-f]{8}) "
                r"requested=([0-9a-f]{8}) observed=([0-9a-f]{8})$", logs, re.MULTILINE)
            require(1 <= len(controls) <= 2 and len({row[0] for row in controls}) == len(controls),
                    "missing or duplicate TQM control attempts")
            require(all(member in MEMBERS and int(original, 16) == 1 and int(requested, 16) == 9
                        for member, original, requested, _ in controls), "invalid TQM control request")
            require(all(int(row[3], 16) == 9 for row in controls[:-1])
                    and int(controls[-1][3], 16) == 1, "not a clean TQM write refusal")
            for phase in (0, 1):
                rows = re.findall(
                    rf"wave7-group: idle-observe member=(\S+) phase={phase} "
                    r"register=00a3c000 value=([0-9a-f]{8})$", logs, re.MULTILINE)
                require(len(rows) == 2 and {m for m, _ in rows} == MEMBERS
                        and all(int(v, 16) == 1 for _, v in rows),
                        "original TQM control not independently observed/restored")
            require("wave7-group: idle-request " not in logs and "wave7-group: idle-experiment " not in logs
                    and "wave7-group: tqm-prefetch " not in logs, "unexpected idle experiment after refusal")
            print(f"TQM prefetch: {controls[-1][0]} refused block request; original controls restored; not fenced")
        elif mode == "fw-block-request" and "wave7-group: idle-experiment " not in logs:
            experiment_ns = int(one(r"wave7-group: block-trial stable=0 done=0 restored=1 attempted=[12] poll=\d+ signal=[0-9a-f]{8}:[0-9a-f]{8} ns=(\d+)$", logs))
            require(begin < experiment_ns < mlo and "wave7-group: idle-request " not in logs,
                    "refused request mux trial ordering")
        elif mode == "fw-tqm-cache" and "wave7-group: idle-experiment " not in logs:
            experiment_ns = int(one(r"wave7-group: tqm-cache-restored restored=[01] ready=[01] ns=(\d+)$", logs))
            require(begin < experiment_ns < mlo and "wave7-group: idle-request " not in logs,
                    "cache-only trial ordering")
        else:
            idle, poll, timestamp = one(
                r"wave7-group: idle-experiment stable=1 idle=([01]) restored=1 poll=(\d+) ns=(\d+)$", logs)
            experiment_ns = int(timestamp)
            require(begin < experiment_ns < retire and int(poll) <= 2000, "idle experiment order")
            rows = re.findall(r"wave7-group: idle-request member=(\S+) ctrl=([0-9a-f]{8}) "
                              r"signal=([0-9a-f]{8}) wbm=([0-9a-f]{8}) seq=([0-9a-f]{8}) cache=([0-9a-f]{8})$",
                              logs, re.MULTILINE)
            require(len(rows) == 2 and {row[0] for row in rows} == MEMBERS, "missing held request samples")
            for _, ctrl, signal, wbm, seq, _ in rows:
                require(int(ctrl, 16) == 0x7df, "idle request not held")
                if idle == "1":
                    require(int(signal, 16) == 0x1f and int(wbm, 16) & 0x8000 and
                            int(seq, 16) & 0x10, "invalid idle indication")
            require(int(timestamp) < mlo < retire, "restored request ordering")
            if mode == "tqm-idle":
                drained, tqm_poll, tqm_ns = one(
                    r"wave7-group: tqm-experiment stable=1 drained=([01]) restored=1 poll=(\d+) ns=(\d+)$", logs)
                require(int(timestamp) < int(tqm_ns) < mlo and int(tqm_poll) <= 1000, "TQM restoration order")
                samples = re.findall(r"wave7-group: tqm-prefetch member=(\S+) control=([0-9a-f]{8}) "
                                     r"prefetch=([0-9a-f]{8}) states=([0-9a-f]{8}):([0-9a-f]{8}):([0-9a-f]{8}):([0-9a-f]{8})$",
                                     logs, re.MULTILINE)
                require(len(samples) == 2 and {row[0] for row in samples} == MEMBERS, "missing TQM samples")
                for _, control, prefetch, *states in samples:
                    require(int(control, 16) == 9, "TQM block not held")
                    if drained == "1":
                        require(not (int(prefetch, 16) & 0xff0000) and all(int(v, 16) == 0 for v in states),
                                "invalid TQM drain indication")
                print(f"TQM prefetch: drained={drained}, polls={tqm_poll}; control restored; not fenced")
            print(f"UMAC idle request: idle={idle}, polls={poll}; request restored; not fenced")
    else:
        require("wave7-group: mlo-stage " not in logs, "unexpected MLO halt")
    if mode == "fw-early":
        rows = re.findall(r"wave7-group: fw-early member=(\S+) phase=([012]) register=00a3c000 "
                          r"value=([0-9a-f]{8}) result=(-?\d+) ns=(\d+)$", logs, re.MULTILINE)
        require(len(rows) == 6 and {(r[0], int(r[1])) for r in rows}
                == {(member, phase) for member in MEMBERS for phase in range(3)},
                "missing paired firmware samples")
        for member, phase, value, result, ns in rows:
            phase, ns = int(phase), int(ns)
            if phase == 0:
                require(ns < off[member], "pre-OFF sample order")
            elif phase == 1:
                require(off[member] < ns < min(joined.values()), "post-OFF sample order")
            else:
                require(retained < ns < retire, "post-join sample order")
            if int(result) == 0:
                require(int(value, 16) not in (0xffffffff, 0xdeadc0de), "unavailable firmware register")
            else:
                require(int(value, 16) == 0xffffffff, "failed firmware read exposed value")
        print(f"Firmware phase observation: {[(m, p, v, r) for m,p,v,r,_ in rows]}; not fenced")
    if mode == "fw-tqm":
        rows = re.findall(
            r"wave7-group: fw-tqm member=(\S+) original=([0-9a-f]{8}) read=(-?\d+) "
            r"same=(-?\d+) same-read=(-?\d+) before=([0-9a-f]{8}) set=(-?\d+) "
            r"set-read=(-?\d+) held=([0-9a-f]{8}) host=([0-9a-f]{8}) "
            r"restore=(-?\d+) restore-read=(-?\d+) restored=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        require(len(rows) == 2 and {r[0] for r in rows} == MEMBERS, "missing paired firmware TQM trials")
        for member, original, read, same, same_read, before, set_ret, set_read, held, host, restore, restore_read, restored, ns in rows:
            require(int(ns) < off[member], "firmware TQM trial after OFF")
            require(original == "00000001" and read == "0", "unqualified original TQM control")
            require(restore == restore_read == "0" and restored == original, "TQM restoration not confirmed")
            if same == same_read == "0":
                require(before == original, "same-value write changed control")
            if set_ret == set_read == "0":
                require(held in ("00000001", "00000009") and host == held, "unexpected TQM readback")
            print(f"{member}: same={same}/{same_read}, set={set_ret}/{set_read}, held={held}, host={host}, restored={restored}")
    if mode in ("fw-tqm-hold", "fw-tqm-idle", "fw-rxmlo", "fw-rxmlo-hold", "fw-rxmlo-idle", "fw-tqmmlo-hold", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache", "fw-cache-lane", "fw-cache-trace"):
        held, timestamp = one(r"wave7-group: fw-tqm-pair held=([01]) ns=(\d+)$", logs)
        timestamp = int(timestamp)
        require(timestamp < min(off.values()), "pair admission after OFF")
        writes = re.findall(r"wave7-group: fw-tqm-hold member=(\S+) write=(-?\d+) read=(-?\d+) value=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        require(len(writes) <= 2 and len({r[0] for r in writes}) == len(writes)
                and all(r[0] in MEMBERS and int(r[4]) < timestamp for r in writes), "invalid TQM writes")
        rows = re.findall(r"wave7-group: fw-tqm-sample member=(\S+) phase=([01234]) valid=([01]) control=([0-9a-f]{8}) prefetch=([0-9a-f]{8}) states=([0-9a-f]{8}):([0-9a-f]{8}):([0-9a-f]{8}):([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        require(len({(r[0],r[1]) for r in rows}) == len(rows), "duplicate TQM sample")
        if held == "1":
            require(len(writes) == 2 and all(r[1:4] == ("0","0","00000009") for r in writes), "pair write not verified")
            phases = 5 if mode in ("fw-tqm-idle", "fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache") else 3
            require(len(rows) == 2 * phases and {(r[0], int(r[1])) for r in rows}
                    == {(m,p) for m in MEMBERS for p in range(phases)}, "incomplete TQM hold samples")
            for member, phase, valid, control, prefetch, *tail in rows:
                states, ns = tail[:4], int(tail[4])
                if phase == "0":
                    require(int(writes[-1][4]) < ns < timestamp and valid == "1" and control == "00000009"
                            and not int(prefetch,16) & 0xff0000 and all(int(v,16) == 0 for v in states), "TQM pre-OFF not held/drained")
                elif phase == "1":
                    require(off[member] < ns < min(joined.values()), "TQM post-OFF order")
                elif phase == "2":
                    require(retained < ns < retire, "TQM post-join order")
                elif phase == "3":
                    require(begin < ns < experiment_ns, "TQM pre-idle sample order")
                else:
                    require(experiment_ns < ns < mlo, "TQM post-idle sample order")
                if mode in ("fw-tqm-idle", "fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache", "fw-cache-lane", "fw-cache-trace"):
                    require(valid == "1" and control == "00000009" and not int(prefetch,16) & 0xff0000
                            and all(int(v,16) == 0 for v in states), "TQM gate not retained")
            require("wave7-group: fw-tqm-rollback " not in logs, "unexpected rollback of held gate")
        else:
            rollback = re.findall(r"wave7-group: fw-tqm-rollback member=(\S+) write=(-?\d+) read=(-?\d+) value=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
            require(len(rollback) == len(writes) and {r[0] for r in rollback} == {r[0] for r in writes}
                    and all(r[1:4] == ("0","0","00000001") and int(r[4]) < timestamp for r in rollback), "TQM rollback unconfirmed")
            require(all(r[1] == "0" for r in rows), "unexpected post-OFF sample after rollback")
        print(f"TQM pair held={held}; samples={[(r[0],r[1],r[2],r[3],r[4],r[5:9]) for r in rows]}; not fenced")
    if mode in ("fw-rxmlo", "fw-rxmlo-hold", "fw-rxmlo-idle", "fw-tqmmlo-hold", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache", "fw-cache-lane", "fw-cache-trace"):
        families = (False, True) if mode in ("fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache", "fw-cache-lane", "fw-cache-trace") else (mode == "fw-tqmmlo-hold",)
        for tqm in families:
            prefix = "tqmmlo" if tqm else "rxmlo"
            host_prefix = "tqmmlo-host" if tqm else "rxmlo-reo"
            host_rings = (0,1,2,3) if tqm else (2,3)
            eligible, held, restored, attempted, stamp = one(
                rf"wave7-group: {prefix}-trial eligible=([01]) held=([01]) restored=([01]) attempted=([0-9a-f]{{2}}) ns=(\d+)$", logs)
            require(int(stamp) < min(off.values()), "RXDMA trial after OFF")
            persistent = mode != "fw-rxmlo"
            require(eligible == held == "1" and restored == ("0" if persistent else "1"), "RXDMA trial did not hold as requested")
            samples = {}
            for member, phase, ring, words, ns in re.findall(
                rf"wave7-group: {prefix}-sample member=(\S+) phase=([012]) ring=([0-3]) words=([0-9a-f:]+) ns=(\d+)$", logs, re.MULTILINE):
                key = member, int(phase), int(ring)
                require(member in MEMBERS and key not in samples and int(ns) < int(stamp), "invalid RXDMA sample")
                values = tuple(int(w,16) for w in words.split(":"))
                require(len(values) == 12 and not any(w in (0xffffffff,0xdeadc0de) for w in values), "invalid RXDMA words")
                samples[key] = values
            require(set(samples) == {(m,p,r) for m in MEMBERS for p in range(2 if persistent else 3) for r in range(4)}, "missing RXDMA samples")
            configured = {(m,r) for m in MEMBERS for r in range(4) if samples[m,0,r][1]}
            require(len(configured) == 4, "unexpected RXDMA ring topology")
            for m,r in configured:
                initial = samples[m,0,r]
                peers = [samples[p,0,k] for p,k in configured if p != m and (r < 2) != (k < 2)]
                require(sum(initial[:3] == peer[:3] and initial[5:7] == peer[10:12]
                            and initial[10:12] == peer[5:7] for peer in peers) == 1, "RXDMA peer mismatch")
            for (m,phase,r), values in samples.items():
                original = samples[m,0,r]
                require(values[:4] == original[:4] and values[5:] == original[5:]
                        and values[4] & ~0xc0 == original[4] & ~0xc0, "RXDMA geometry changed")
                require(not (values[4] & 0x3f00 or values[7] & 0x180), "RXDMA state machines busy")
                if (m,r) in configured:
                    require(values[3] == (0x27fe0000 if tqm else 0x3ff80000) and bool(values[4] & 0x40) == (phase != 1), "RXDMA ring enable/occupancy mismatch")
                else:
                    require(not values[3] and not values[4] & 0x40, "inactive RXDMA ring changed")
            writes = re.findall(rf"wave7-group: {prefix}-write member=(\S+) ring=([0-3]) enable=([01]) before=([0-9a-f]{{8}}) after=([0-9a-f]{{8}}) read=(-?\d+) write=(-?\d+) verify=(-?\d+) ns=(\d+)$", logs, re.MULTILINE)
            require(len(writes) == (4 if persistent else 8) and int(attempted,16).bit_count() == 4, "RXDMA write count")
            for enabled, group in ([(False,writes[:4])] if persistent else [(False,writes[:4]),(True,writes[4:])]):
                require({(w[0],int(w[1])) for w in group} == configured, "wrong RXDMA write targets")
                rings = [int(w[1]) for w in group]
                require(rings == sorted(rings, reverse=enabled), "RXDMA gate order")
                for m,r,e,b,a,rr,wr,vr,ns in group:
                    require(rr == wr == vr == "0" and bool(int(e)) == enabled
                            and bool(int(a,16)&0x40) == enabled and int(ns) < int(stamp), "RXDMA write not acknowledged")
            if persistent:
                reo = {}
                for m,p,r,h,words,ns in re.findall(
                    rf"wave7-group: {host_prefix} member=(\S+) phase=([1234]) ring=([0-3]) held=([01]) words=([0-9a-f:]+) ns=(\d+)$", logs, re.MULTILINE):
                    phase, ring, stamp_ns = int(p), int(r), int(ns)
                    key = m, phase, ring
                    require(m in MEMBERS and key not in reo, "invalid REO sample key")
                    values = tuple(int(w,16) for w in words.split(":"))
                    require(len(values) == 12, "invalid REO sample words")
                    if phase == 1:
                        require(off[m] < stamp_ns < min(joined.values()), "REO post-OFF sample order")
                    elif phase == 2:
                        require(retained < stamp_ns < retire, "REO post-join sample order")
                    elif phase == 3:
                        require(begin < stamp_ns < experiment_ns, "REO pre-idle sample order")
                    else:
                        require(experiment_ns < stamp_ns < mlo, "REO post-idle sample order")
                    original = samples[m,0,ring]
                    expected = (values[:4] == original[:4] and values[5:] == original[5:]
                                and values[4] & ~0xc0 == original[4] & ~0xc0
                                and not values[4] & 0x40
                                and not any(w in (0xffffffff,0xdeadc0de) for w in values))
                    require((h == "1") == expected, "REO held flag contradicts sample")
                    reo[key] = expected
                phases = (1,2,3,4) if mode in ("fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache") else (1,2)
                require(set(reo) == {(m,p,r) for m in MEMBERS for p in phases for r in host_rings}, "missing independent peer samples")
                if mode in ("fw-rxmlo-idle", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache", "fw-cache-lane", "fw-cache-trace"):
                    require(all(reo.values()), "REO admission not retained through idle request")
                held_flag, stamp_ns = one(rf"wave7-group: {host_prefix}-pair held=([01]) ns=(\d+)$", logs)
                require((held_flag == "1") == all(reo[m,2,r] for m in MEMBERS for r in host_rings)
                        and retained < int(stamp_ns) < retire, "REO pair status mismatch")
                print(f"{prefix} pre-OFF disable verified; post-OFF host samples held={all(reo.values())}; not fenced")
            else:
                print("RXDMA/REO paired firmware local gates: both producer and consumer rings disabled and restored; not fenced")
    if mode in ("fw-parser-flush", "fw-reo-flush", "fw-sequencer"):
        before_rows = re.findall(
            r"wave7-group: parser-flush-before member=(\S+) ctrl=([0-9a-f]{8}) status=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        require(len(before_rows) == 2 and {r[0] for r in before_rows} == MEMBERS
                and all(r[1:3] == ("00000004","00000420") and begin < int(r[3]) < mlo for r in before_rows),
                "parser original controls unavailable")
        result_rows = re.findall(
            r"wave7-group: parser-flush-result member=(\S+) initial-readback=([0-9a-f]{8}) ctrl=([0-9a-f]{8}) status=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        stable, done, polls, stamp = one(r"wave7-group: parser-flush-trial stable=([01]) done=([01]) poll=(\d+) ns=(\d+)$", logs)
        stamp = int(stamp)
        require(len(result_rows) == 2 and {r[0] for r in result_rows} == MEMBERS and int(polls) <= 1000
                and all(max(int(b[3]) for b in before_rows) < int(r[4]) < stamp for r in result_rows), "parser flush result")
        if stable == "1":
            require(all(r[1] in ("00000004","00000005") and r[2] in ("00000004","00000005") for r in result_rows),
                    "parser flush readback")
        if done == "1":
            require(stable == "1" and all(r[3] == "00000c20" for r in result_rows), "parser completion contradicts readback")
        restored_rows = re.findall(
            r"wave7-group: parser-flush-restore member=(\S+) ctrl=([0-9a-f]{8}) status=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        restored, restore_ns = one(r"wave7-group: parser-flush-restored restored=([01]) ns=(\d+)$", logs)
        require(restored == "1" and len(restored_rows) == 2 and {r[0] for r in restored_rows} == MEMBERS
                and all(r[1] == "00000004" and stamp < int(r[3]) < int(restore_ns) for r in restored_rows), "parser restoration")
        idle_ns = int(one(r"wave7-group: idle-experiment stable=1 idle=[01] restored=1 poll=\d+ ns=(\d+)$", logs))
        require(stamp < idle_ns < int(restore_ns) if done == "1" else int(restore_ns) < idle_ns, "parser/idle ordering")
        print(f"WBM cache-1 ordinary flush: stable={stable} done={done} polls={polls}; results={result_rows}; restored; not fenced")
    if mode == "fw-reo-flush":
        before_rows = re.findall(
            r"wave7-group: reo-flush-before member=(\S+) eligible=([01]) number=(\d+) cmd-head=(\d+) status-head=(\d+) status-tail=(\d+) block=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        result_rows = re.findall(
            r"wave7-group: reo-flush-result member=(\S+) ret=(-?\d+) stable=([01]) matches=(\d+) len=(\d+) header=([0-9a-f]{8}) info=([0-9a-f]{8}) timestamp=([0-9a-f]{8}) count=(\d+) polls=(\d+) block=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        pair, pair_ns = one(r"wave7-group: reo-flush-pair complete=([01]) ns=(\d+)$", logs)
        require(int(pair_ns) < min(off.values()), "REO flush must precede both OFFs")
        require(len(before_rows) == len(result_rows) == 2 and
                {r[0] for r in before_rows} == {r[0] for r in result_rows} == MEMBERS, "missing REO flush attempt")
        commands = re.findall(r"wave7-group: reo-flush-command member=(\S+) words=([0-9a-f:]+) ns=(\d+)$", logs, re.MULTILINE)
        require(len(commands) <= 2 and len({r[0] for r in commands}) == len(commands)
                and all(r[0] in MEMBERS for r in commands), "duplicate REO command capture")
        success = True
        for member, eligible, number, _, _, _, block, stamp in before_rows:
            row = next(r for r in result_rows if r[0] == member)
            _, ret, stable, matches, length, header, info, _, count, polls, after, end = row
            require(int(stamp) < int(end) < int(pair_ns) and int(number) > 0 and
                    not int(block,16) & 0x10 and int(polls) <= 1000, "REO flush ordering/geometry")
            command = next((r for r in commands if r[0] == member), None)
            if command is not None:
                words = [int(w,16) for w in command[1].split(":")]
                require(len(words) == 12 and words[:5] == [(283 << 1) | (36 << 10),0,int(number) | (1 << 16),0,1 << 14]
                        and not any(words[5:11]) and int(stamp) < int(command[2]) < int(end), "wrong REO command wire")
            if matches == "1":
                require(command is not None, "completion without original command")
                require(int(header,16) & 0xffff == int(number) and int(count) >= 1 and 100 <= int(length) <= 104, "wrong REO status owner")
            done = (eligible == "1" and ret == "0" and stable == "1" and matches == "1"
                    and not int(header,16) & 0x0c000000 and not int(info,16) & 0x00030001)
            success &= done
            print(f"{member} REO full cache flush success={done}; command={number}; header={header} info={info}; block={block}->{after}")
        require((pair == "1") == success, "REO flush pair flag contradicts status")
        samples = re.findall(r"wave7-group: reo-cache-observe member=(\S+) phase=([012]) register=([0-9a-f]{8}) value=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        expected = {(m,p,r) for m in MEMBERS for p in (0,1,2) for r in
                    ("00a38d48","00a38d74","00a38d78","00a3a038","00a3a040","00a3a04c","00a3a058","00a3a05c","00a3a060","00a3a064")}
        require(len(samples) == len(expected) and {(m,int(p),r) for m,p,r,_,_ in samples} == expected,
                "missing REO cache observations")
        for m,p,reg,value,ns in samples:
            require((int(ns) < int(pair_ns) if p == "0" else off[m] < int(ns) < min(joined.values()) if p == "1"
                     else retained < int(ns) < retire), "REO cache sample ordering")
        print("Original REO command/status ring observed, no status consumed; not fenced")
    if mode == "fw-sequencer" or (mode in ("fw-block-request", "fw-tqm-cache") and "wave7-group: idle-experiment " in logs) or (requested_mode == "fw-teardown" and mode == "fw-peer-idle"):
        steps = re.findall(r"wave7-group: idle-step member=(\S+) phase=(before|held|final|restored) poll=(\d+) fsm=([0-9a-f]{8}) intf=([0-9a-f]{8}) err=([0-9a-f]{8}) signal=([0-9a-f]{8}) nonempty=([0-9a-f]{8}) wbm=([0-9a-f]{8}) sequence=([0-9a-f]{8}) reo=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        histories = re.findall(r"wave7-group: idle-history member=(\S+) stored=(\d+) changes=(\d+) ns=(\d+)$", logs, re.MULTILINE)
        require(len(histories) == 2 and {r[0] for r in histories} == MEMBERS, "missing sequencer history")
        idle_end = int(one(r"wave7-group: idle-experiment stable=1 idle=[01] restored=1 poll=\d+ ns=(\d+)$", logs))
        for member, stored, changes, stamp in histories:
            rows = [r for r in steps if r[0] == member]
            require(len(rows) == int(stored) + 3 and rows[0][1] == "before" and rows[-2][1] == "final" and rows[-1][1] == "restored", "incomplete sequencer phases")
            held = rows[1:-2]
            require(1 <= int(stored) <= 8 and int(changes) >= int(stored) and all(r[1] == "held" for r in held), "invalid transition count")
            polls = [int(r[2]) for r in held]
            require(polls[0] == 0 and polls == sorted(set(polls)) and polls[-1] <= int(rows[-2][2]), "unordered sequencer samples")
            require(all(begin < int(r[-1]) < idle_end for r in rows) and int(rows[-2][-1]) < int(stamp) < int(rows[-1][-1]), "sequencer sample ordering")
            require(all(a[3:11] != b[3:11] for a,b in zip(held,held[1:])), "duplicate transition")
            print(f"{member}: sequencer before={rows[0][3:11]} held={[(r[2],r[3:11]) for r in held]} final={rows[-2][3:11]} restored={rows[-1][3:11]} changes={changes}; not fenced")
    if mode == "fw-block-request":
        stable, done, restored, attempted, polls, sig0, sig1, stamp = one(
            r"wave7-group: block-trial stable=([01]) done=([01]) restored=([01]) attempted=([012]) poll=(\d+) signal=([0-9a-f]{8}):([0-9a-f]{8}) ns=(\d+)$", logs)
        require(restored == "1" and int(attempted) in (1,2) and int(polls) <= 2000, "request mux trial incomplete")
        writes = re.findall(r"wave7-group: block-write member=(\S+) observed=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        require(len(writes) == int(attempted) and len({m for m,_,_ in writes}) == len(writes)
                and all(m in MEMBERS and begin < int(ns) < int(stamp) for m,_,ns in writes),
                "missing or duplicate request write")
        observed = {m:int(v,16) for m,v,_ in writes}
        if stable == "1":
            require(int(attempted) == 2 and all(v == 0x199 for v in observed.values()),
                    "stable request not held")
            before_normal = min(int(row[-1]) for row in steps if row[1] == "before")
            require(begin < int(stamp) < before_normal, "request mux trial ordering")
        else:
            require(done == "0" and "wave7-group: idle-experiment " not in logs,
                    "normal request after failed independent request")
        rows = re.findall(r"wave7-group: block-sample member=(\S+) phase=([012]) reg=([0-9a-f]{8}) value=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        regs = (0xa400cc,0xa400d0,0xa400d4,0xa400d8,0xa400dc,0xa400e0,0xa42004,0xa42008,0xa4200c,
                0xa34000,0xa3405c,0xa34070,0xa36010,0xa36014,0xa36018,0xa3804c,0xa3a058,0xa3a060,
                0xa3a0a0,0xa3a0a4,0xa3a0a8,0xa3a0ac,0xa3e05c,0xa3e064,0xa3e074,0xa3e07c,0xa3e0a0,0xa3e0a8)
        expected = {(m,p,r) for m in MEMBERS for p in "012" for r in regs}
        require(len(rows) == len(expected) and {(m,p,int(r,16)) for m,p,r,_,_ in rows} == expected, "incomplete block samples")
        for member in MEMBERS:
            captures = {}
            last = begin
            for phase in "012":
                part = [r for r in rows if r[0] == member and r[1] == phase]
                times = [int(r[-1]) for r in part]
                require(last < min(times) <= max(times) < int(stamp), "block phase order")
                last = max(times)
                values = {int(r[2],16):int(r[3],16) for r in part}
                require(values[0xa400cc] == 0x7de and values[0xa400d0] == (observed.get(member,0) if phase == "1" else 0)
                        and values[0xa400d4] == 1 and values[0xa400e0] == 0
                        and values[0xa34000] == 0x7d and values[0xa3804c] == 3,
                        "unexpected request, acknowledgement override, or original control")
                captures[phase] = values
            print(f"{member}: independent request mux signal transitions {[hex(captures[p][0xa400d8]) for p in captures]}; raw states {[(p,hex(v[0xa42004]),hex(v[0xa42008])) for p,v in captures.items()]}; not fenced")
        if done == "1":
            require(all(int(v,16) & 9 == 9 for v in (sig0,sig1)), "invalid completion")
        print(f"REO/TQM real request mux stable={stable}, attempted={attempted}, done={done}, polls={polls}; restored; not fenced")
    if mode == "fw-tqm-cache":
        eligible, stable, done, attempted, f0, f1, e0, e1, polls, stamp = one(
            r"wave7-group: tqm-cache-trial eligible=([01]) stable=([01]) done=([01]) attempted=([012]) fresh=([01]):([01]) evidence=([0-9a-f]{8}):([0-9a-f]{8}) poll=(\d+) ns=(\d+)$", logs)
        restored_flag, ready, restore_ns = one(r"wave7-group: tqm-cache-restored restored=([01]) ready=([01]) ns=(\d+)$", logs)
        restore_ns = int(restore_ns)
        require(begin < int(stamp) < restore_ns < mlo and int(polls) <= 2000, "cache trial order")
        rows = re.findall(r"wave7-group: tqm-cache member=(\S+) phase=([0123]) config=([0-9a-f]{8}) status=([0-9a-f]{8}) alternate=([0-9a-f]{8}) empty=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        samples = {(m,int(p)): tuple(int(v,16) for v in (c,s,a,e)) for m,p,c,s,a,e,_ in rows}
        require(len(rows) == len(samples) and {m for m,p in samples if p == 0} == MEMBERS, "cache baseline incomplete")
        writes = [m for m,p,*_ in rows if p == "1"]
        require(len(writes) == int(attempted) and len(set(writes)) == len(writes)
                and set(samples) == ({(m,0) for m in MEMBERS} | {(m,p) for m in writes for p in (1,2,3)}),
                "cache attempt/restore samples incomplete")
        for m,p,c,s,a,e,ns in rows:
            require(begin < int(ns) < int(stamp) if p != "3" else int(stamp) < int(ns) < restore_ns, "cache sample order")
        mismatches = {m: (samples[m,0][0], samples[m,3][0]) for m in writes
                      if samples[m,3][0] != samples[m,0][0]}
        require((restored_flag == "1") == (not mismatches), "flush restoration flag contradicts readback")
        control_restored = not mismatches
        if mismatches:
            print(f"TQM flush control restoration failed: {mismatches}; later stock AP restoration is separate")
        if eligible == "0":
            require(stable == done == attempted == "0", "ineligible cache write")
        if done == "1":
            require(eligible == stable == f0 == f1 == "1" and attempted == "2", "cache completion without fresh observations")
            for m, raw in zip(writes, (e0,e1)):
                initial, final, witness = samples[m,0][1], samples[m,2][1], int(raw,16)
                require(initial & 0x801 == 1 and not initial & 0x600 and
                        final & 0x801 == 1 and not final & 0x600 and
                        witness != 0xffffffff and (witness & 0x801 != 1 or (witness ^ initial) & 0x3ff000),
                        "stale or failed cache completion")
        if done == ready == restored_flag == "1":
            require("wave7-group: idle-experiment " in logs and restore_ns < experiment_ns, "missing post-flush comparison")
        else:
            require("wave7-group: idle-experiment " not in logs, "unexpected idle request without fresh restored flush")
        print(f"TQM entire-cache trial eligible={eligible} stable={stable} fresh={f0}:{f1} done={done} polls={polls}; control_restored={restored_flag}; not fenced")
    if mode in ("fw-cache-lane", "fw-cache-trace"):
        eligible, stable, done, restored_flag, attempted, e0, e1, polls, stamp = one(
            r"wave7-group: fw-cache-trial eligible=([01]) stable=([01]) done=([01]) restored=([01]) attempted=([012]) evidence=([0-9a-f]{8}):([0-9a-f]{8}) poll=(\d+) ns=(\d+)$", logs)
        stamp = int(stamp)
        require(stamp < min(off.values()) and int(polls) <= 2000, "pre-OFF firmware cache trial order")
        require("wave7-group: idle-request " not in logs and "wave7-group: idle-experiment " not in logs, "unexpected post-OFF cache idle experiment")
        rows = re.findall(r"wave7-group: fw-cache-sample member=(\S+) phase=([01]) result=(-?\d+:-?\d+:-?\d+:-?\d+) before=([0-9a-f:]+) fw=([0-9a-f:]+) host=([0-9a-f:]+) ns=(\d+)$", logs, re.MULTILINE)
        samples = {}
        def valid_cache(values):
            c, st, alt, empty = values
            return not (c & ~3 or st & ~0x3fffffff or st & 0x600 or empty & ~0xfffff)
        for m,p,result,before,fw,host,ns in rows:
            require(m in MEMBERS and (m,p) not in samples and int(ns) < stamp, "invalid firmware cache sample")
            values = [tuple(int(v,16) for v in group.split(":")) for group in (before,fw,host)]
            require(all(len(group) == 4 for group in values), "bad firmware cache sample extent")
            samples[m,p] = (result == "0:0:0:0" and values[0] == values[1] == values[2] and valid_cache(values[2]), values[2], int(ns))
        require({m for m,p in samples if p == "0"} == MEMBERS, "missing original firmware cache views")
        writes = re.findall(r"wave7-group: fw-cache-write member=(\S+) result=(-?\d+) ns=(\d+)$", logs, re.MULTILINE)
        restores = re.findall(r"wave7-group: fw-cache-restore member=(\S+) result=(-?\d+) ns=(\d+)$", logs, re.MULTILINE)
        targets = {m for m,_,_ in writes}
        require(len(writes) == len(targets) == int(attempted) and targets <= MEMBERS
                and len(restores) == len(targets) and {m for m,_,_ in restores} == targets
                and set(samples) == ({(m,"0") for m in MEMBERS} | {(m,"1") for m in targets}),
                "incomplete firmware cache command history")
        baseline = all(samples[m,"0"][0] and samples[m,"0"][1][0] == 0
                       and samples[m,"0"][1][1] & 0x801 == 1 for m in MEMBERS)
        require((eligible == "1") == baseline, "firmware cache eligibility contradicts views")
        require(eligible == "1" or not targets, "write after rejected original views")
        after_rows = re.findall(r"wave7-group: tqm-cache member=(\S+) phase=([456]) config=([0-9a-f]{8}) status=([0-9a-f]{8}) alternate=([0-9a-f]{8}) empty=([0-9a-f]{8}) ns=(\d+)$", logs, re.MULTILINE)
        after = {(m,p): (tuple(int(v,16) for v in (c,s,a,e)), int(ns)) for m,p,c,s,a,e,ns in after_rows}
        require(len(after) == len(after_rows) and set(after) == ({(m,p) for m in targets for p in ("4","5")} | {(m,"6") for m in MEMBERS}), "missing immediate, final or post-join observations")
        for m,result,ns in writes:
            restore = next(row for row in restores if row[0] == m)
            require(max(samples[x,"0"][2] for x in MEMBERS) < int(ns) < after[m,"4"][1] <= after[m,"5"][1]
                    < int(restore[2]) < samples[m,"1"][2] < stamp, "firmware cache write/restore ordering")
        require(all(retained < after[m,"6"][1] < retire for m in MEMBERS), "post-join cache sample order")
        restored_actual = all(result == "0" and samples[m,"1"][0] and samples[m,"1"][1][0] == samples[m,"0"][1][0] for m,result,_ in restores)
        require((restored_flag == "1") == restored_actual, "firmware cache restoration flag contradicts views")
        control_restored = restored_actual
        if done == "1":
            require(stable == eligible == "1" and int(attempted) == 2 and all(r[1] == "0" for r in writes), "unqualified fresh firmware cache completion")
            for (m,_,_),raw in zip(writes,(e0,e1)):
                initial, final, witness = samples[m,"0"][1][1], after[m,"5"][0][1], int(raw,16)
                require(witness != 0xffffffff and not witness & ~0x3fffffff and not witness & 0x600 and
                        (witness & 0x801 != 1 or (witness ^ initial) & 0x3ff000) and
                        valid_cache(after[m,"5"][0]) and final & 0x801 == 1, "stale or failed firmware cache completion")
        for m in sorted(MEMBERS):
            print(f"{m}: original={samples[m,'0'][1]}; immediate/final={[(p, after[m,p][0]) for p in ('4','5') if (m,p) in after]}; post-join={after[m,'6'][0]}; not fenced")
        print(f"Pre-OFF firmware TQM cache: eligible={eligible} stable={stable} done={done} attempts={attempted} polls={polls} control_restored={restored_flag}; not fenced")
        if mode == "fw-cache-trace":
            traces = re.findall(
                r"wave7-group: cache-trace member=(\S+) result=(-?\d+) samples=(\d+) runs=(\d+) overflow=([01]) invalid=([01]) max-gap=(\d+) max-read=(\d+) begin=(\d+) end=(\d+) ns=(\d+)$", logs, re.MULTILINE)
            runs = re.findall(
                r"wave7-group: cache-run member=(\S+) index=(\d+) config=([0-9a-f]{8}) status=([0-9a-f]{8}) count=(\d+) first=(\d+) last=(\d+)$", logs, re.MULTILINE)
            require(len(traces) == len(targets) and {r[0] for r in traces} == targets
                    and {r[0] for r in runs} <= targets, "incomplete concurrent cache traces")
            for m,result,count,nruns,overflow,invalid,gap,read,begin,end,ns in traces:
                count,nruns,gap,read,begin,end,ns = map(int,(count,nruns,gap,read,begin,end,ns))
                write = next(row for row in writes if row[0] == m)
                part = [(int(i),int(c,16),int(st,16),int(n),int(first),int(last))
                        for member,i,c,st,n,first,last in runs if member == m]
                require(result == write[1] and ns <= int(write[2])
                        and nruns == len(part) <= 64
                        and [r[0] for r in part] == list(range(nruns)),
                        "concurrent trace extent or result mismatch")
                require(sum(r[3] for r in part) + int(overflow) == count,
                        "concurrent trace sample count mismatch")
                for i,c,st,n,first,last in part:
                    require(n > 0 and samples[m,"0"][2] < first <= last <= ns
                            and (i == 0 or part[i-1][5] <= first)
                            and (i == 0 or part[i-1][1:3] != (c,st)),
                            "invalid concurrent trace run")
                    if i:
                        require(first - part[i-1][5] <= gap, "underreported sampling gap")
                    if n == 1:
                        require(last - first <= read, "underreported read interval")
                baseline = samples[m,"0"][1][:2]
                coverage = bool(part and 0 < begin <= end <= ns
                                and part[0][4] < begin and end <= part[-1][5]
                                and part[0][1:3] == baseline
                                and overflow == invalid == "0")
                if result == "0":
                    require(0 < begin <= end <= ns and part, "missing submitted command interval")
                # Each run's first pair finishes no later than first+max_read.
                # A run spanning the return may still contain an interior pair.
                # Sequential reads are not atomic; this is temporal activity only.
                inside = [r for r in part if begin <= r[4] and r[4] + read <= end]
                observed = [(hex(c),hex(st),n) for _,c,st,n,_,_ in inside]
                fresh = [hex(st) for _,c,st,_,_,_ in inside
                         if not c & ~3 and not st & ~0x3fffffff
                         and not st & 0x600
                         and (st & 0x801 != 1 or (st ^ baseline[1]) & 0x3ff000)]
                print(f"{m}: concurrent cache samples={count}, runs={nruns}, max-gap={gap} ns, max-read={read} ns, full-interval={coverage}, interior={observed}, fresh-candidate-status={fresh if coverage else 'unqualified'}; diagnostic only")
    events = re.findall(r"^.*?\s(\d+\.\d+): (.+)$", trace, re.MULTILINE)
    require(len(events) == entries, "missing trace lines")
    start = Decimal(one(r"\s(\d+\.\d+): tracing_mark_write: group-unbind-start$", trace))
    end = Decimal(one(r"\s(\d+\.\d+): tracing_mark_write: group-unbind-end$", trace))
    ns = Decimal(1_000_000_000)
    require(start * ns < min(off.values()) and retire < end * ns, "barrier outside trace")
    frees, completions = Counter(), Counter()
    for timestamp, event in events:
        parts = event.split()
        kind = parts[0]
        if kind.startswith(("dma_free", "dma_unmap")):
            require(len(parts) >= 2 and parts[1] in MEMBERS, "unexpected DMA device")
            if kind.startswith("dma_free"):
                require(Decimal(timestamp) * ns >= retire, "coherent free before retirement")
                frees[parts[1]] += 1
            elif Decimal(timestamp) * ns < retire:
                completions[parts[1]] += 1
    require(set(frees) == MEMBERS, "missing coherent retirement for a member")
    print(f"{requested_mode}: {entries} complete events; both OFF/join acknowledgements; "
          f"no early coherent frees; early streaming unmaps {dict(completions)}; "
          f"coherent frees {dict(frees)}; restored AP; not fenced")
    return control_restored


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("mode", choices=("observe", "halt", "tcl", "sources", "tcl-block", "rx-gates", "mlo", "mlo-idle", "tqm-idle", "fw-observe", "fw-early", "fw-tqm", "fw-tqm-hold", "fw-tqm-idle", "fw-rxmlo", "fw-rxmlo-hold", "fw-rxmlo-idle", "fw-tqmmlo-hold", "fw-peer-idle", "fw-parser-flush", "fw-reo-flush", "fw-sequencer", "fw-block-request", "fw-tqm-cache", "fw-cache-lane", "fw-cache-trace", "fw-teardown"))
    args = parser.parse_args()
    try:
        if not verify(args.receipt.read_text(), args.mode):
            parser.exit(1, "verified negative receipt: experiment control restoration failed; stock AP restored; not fenced\n")
    except ValueError as exc:
        parser.exit(1, f"invalid group receipt: {exc}\n")
