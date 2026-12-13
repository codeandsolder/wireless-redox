"""Decode paired, fixed-layout HMLO observations without granting metric ownership.

Archive projection and live sample parsing are deliberately distinct. A
matching pair is a bounded observation, not an atomic firmware snapshot.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import re
from pathlib import Path
import struct

RAM_BASE = 0x02200000
RAM_SHA = "83879f4f7ecc02ba1ffe3747f64126a56b51acfa9c3af25d966208db485d85b5"
STA_BASE = 0x02233e98
STA_COUNT = 20
BSS_BASE = 0x02231008
BSS_COUNT = 5
STORE = 0x02249af8
def metric_addresses() -> tuple[int, ...]:
    """Consume the exact same fixed word inventory as the C observer."""
    values = []
    for line in Path(__file__).with_name("metric_words.def").read_text().splitlines():
        match = re.fullmatch(r"HMLO_WORD\((0x[0-9a-f]{8})\)", line)
        if not match:
            raise ValueError("invalid metric word declaration")
        address = int(match[1], 16)
        if address & 3 or not RAM_BASE <= address < RAM_BASE + 0x70000:
            raise ValueError("metric word outside original RAM")
        values.append(address)
    if not values or len(set(values)) != len(values):
        raise ValueError("empty or duplicate metric word inventory")
    return tuple(values)


METRIC_ADDRESSES = metric_addresses()
RF_BAND = {2407000: 0, 5000000: 1, 5002500: 1, 5950000: 2}
MODE_BANDS = {0: (0,), 1: (1,), 2: (2,), 6: (1, 2), 7: (0, 1), 8: (0, 2)}


@dataclass
class View:
    stations: dict[int, tuple[int, int, int, int]]
    bss: dict[int, tuple[int, int, int, int, int]]
    words: dict[int, int]

    def validate(self) -> None:
        if set(self.stations) != set(range(STA_COUNT)):
            raise ValueError("incomplete station inventory")
        if set(self.bss) != set(range(BSS_COUNT)):
            raise ValueError("incomplete BSS inventory")
        if set(self.words) != set(METRIC_ADDRESSES):
            raise ValueError("incorrect metric field inventory")
        for index, row in self.bss.items():
            if row[0] != BSS_BASE + 0x10c * index:
                raise ValueError("unknown BSS table geometry")

    def field(self, address: int, width: int = 1, *, signed: bool = False) -> int:
        # Exact byte/halfword inside one independently observed aligned word.
        shift = address & 3
        if width not in (1, 2, 4) or shift + width > 4:
            raise ValueError("unobserved field extent")
        raw = self.words[address & ~3].to_bytes(4, "little")
        return int.from_bytes(raw[shift:shift + width], "little", signed=signed)

    def describe(self) -> dict:
        self.validate()
        by_pointer = {row[0]: (i, row) for i, row in self.bss.items()}
        candidates = [[], [], []]
        unresolved = []
        mode = self.field(0x02249ccd)
        rate_scan_gate = self.field(0x02249cd1)
        # Reproduce formatter/collector candidate selection from *this view*.
        # Neither predicted scan order nor existing stamps establish execution.
        for slot, (pointer, state, rate0, rate1) in sorted(self.stations.items()):
            if not (state & 0xff) or not pointer:
                continue
            if pointer not in by_pointer:
                unresolved.append({"slot": slot, "bss_pointer": f"{pointer:08x}"})
                continue
            bss, (_, _, own, rf, group) = by_pointer[pointer]
            if own >> 16 == slot or rf not in RF_BAND:
                continue
            band = RF_BAND[rf]
            gate = (group >> 16) & 0xff
            candidates[band].append({
                "slot": slot, "wlan": state >> 16, "bss": bss,
                "raw_rf": rf, "group_gate": gate,
                "raw_rate_inputs": [rate0, rate1],
                "collector_eligible": band in MODE_BANDS.get(mode, ()) and gate != 0xff,
            })
        generation = self.field(0x02249cdc, 4)
        bands = []
        for i, possible in enumerate(candidates):
            slot = self.field(STORE + 0x22 + 2*i, 2)
            wlan = self.field(STORE + 0x28 + 2*i, 2)
            rf = self.field(STORE + 0x9c + 4*i, 4)
            stamp = self.field(STORE + 0x30 + 4*i, 4)
            qualified = [c for c in possible if c["collector_eligible"]]
            first = possible[0] if possible and not unresolved else None
            last = possible[-1] if possible and not unresolved else None
            last_eligible = qualified[-1] if qualified and not unresolved else None
            ratio = self.field(0x02221c57 + i)
            rx_rate = self.field(STORE + 0x54 + 4*i, 4)
            tx_air = self.field(STORE + 0xc8 + 0x30*i, 4)
            rx_air = self.field(STORE + 0xd0 + 0x30*i, 4)
            def counters(offset: int) -> list[int]:
                start = STORE + offset + 0x30*i
                return [
                    self.field(start + 8*j, 4) |
                    (self.field(start + 8*j + 4, 4) << 32)
                    for j in range(6)
                ]
            bands.append({
                "band": i, "visible_candidates": possible,
                "predicted_formatter_first": first,
                "predicted_last_metadata": last,
                "predicted_last_eligible": last_eligible,
                # The post-collection rate scan is separately gated and
                # does not test the collection mode/group gate per peer.
                "conditional_last_rate_candidate": last if rate_scan_gate else None,
                "metadata": {"slot": slot, "wlan": wlan, "raw_rf": rf},
                "generation_stamp": stamp,
                "stamp_equals_collection": stamp == generation,
                "metadata_matches_predicted_last": None if last is None else (
                    slot, wlan, rf
                ) == (last["slot"], last["wlan"], last["raw_rf"]),
                "predicted_first_last_eligible_disagree": (
                    None if first is None or last_eligible is None else first != last_eligible
                ),
                "predicted_metadata_eligible_disagree": (
                    None if last is None or last_eligible is None else last != last_eligible
                ),
                "raw_config": self.field(STORE + 3 + i),
                "raw_long_range": self.field(STORE + 9 + i),
                "rssi": [self.field(STORE + offset + i, signed=True) for offset in (0xc, 0x12, 0x18, 0x1b, 0x1e)],
                "rx_rate_word": rx_rate,
                "previous_rx_rate_word": self.field(STORE + 0x60 + 4*i, 4),
                "tx_rate_word": self.field(STORE + 0x3c + 4*i, 4),
                "previous_tx_rate_word": self.field(STORE + 0x48 + 4*i, 4),
                "rate_comparison_words": [self.field(STORE + off + 4*i, 4) for off in (0x6c, 0x78, 0x84, 0x90)],
                "counter_delta_words": counters(0xa8),
                "counter_baseline_words": counters(0x138),
                "raw_rate_config": self.field(0x0222de6c+i),
                "airtime_words": [tx_air, rx_air],
                "formatter_airtime": [tx_air >> 10, rx_air >> 10],
                "ratio_byte": ratio,
                "formatter_tput": ((ratio * rx_rate) & 0xffffffff) // 100,
            })
        return {
            "collection_mode": mode, "collection_generation": generation,
            "post_collection_rate_scan_gate": rate_scan_gate,
            "timer_enabled": self.field(0x0222ff05),
            "schedule_gate": self.field(0x0222de73),
            "precondition_gate": self.field(0x0222de74),
            "unresolved_active_bss_pointers": unresolved, "bands": bands,
            "ownership_qualified": False,
        }


def from_archive(path: Path) -> View:
    raw = path.read_bytes()
    if len(raw) != 0x70000 or hashlib.sha256(raw).hexdigest() != RAM_SHA:
        raise ValueError("wrong original archived RAM")
    def word(address: int) -> int:
        if not RAM_BASE <= address <= RAM_BASE + len(raw) - 4 or address & 3:
            raise ValueError("unmapped archived word")
        return struct.unpack_from("<I", raw, address - RAM_BASE)[0]
    stations = {}
    for i in range(STA_COUNT):
        a = STA_BASE + 0x100*i
        stations[i] = (word(a+0xc), word(a+0x18), word(a+0x98), word(a+0x9c))
    bss = {}
    for i in range(BSS_COUNT):
        a = BSS_BASE + 0x10c*i
        bss[i] = (word(0x02212904+4*i), word(a+0x18), word(a+0x20), word(a+0xc4), word(a+0x104))
    return View(stations, bss, {a: word(a) for a in METRIC_ADDRESSES})


def parse_view(lines: list[str]) -> View:
    view = View({}, {}, {})
    for line in lines:
        kind, *fields = line.split()
        if kind == "STA" and len(fields) == 5:
            key, *words = int(fields[0]), *[int(x, 16) for x in fields[1:]]
            target = view.stations
        elif kind == "BSS" and len(fields) == 6:
            key, *words = int(fields[0]), *[int(x, 16) for x in fields[1:]]
            target = view.bss
        elif kind == "METRIC" and len(fields) == 2:
            key, *words = [int(x, 16) for x in fields]
            target = view.words
        else:
            raise ValueError("unknown or malformed row: " + line)
        if key in target or any(not 0 <= x <= 0xffffffff for x in words):
            raise ValueError("duplicate or invalid row")
        target[key] = words[0] if kind == "METRIC" else tuple(words)
    view.validate()
    return view


def paired(text: str) -> dict:
    header, *body = text.splitlines()
    marker, before, after, comparison = header.split()
    if marker != "SAMPLE" or comparison not in ("equal", "changed") or not 0 <= int(before) <= int(after):
        raise ValueError("malformed sample bracket")
    if body.count("SECOND") != 1:
        raise ValueError("missing or duplicate reverse view")
    i = body.index("SECOND")
    first, second = parse_view(body[:i]), parse_view(body[i+1:])
    if (comparison == "equal") != (first == second):
        raise ValueError("sample comparison mismatch")
    return {
        "source": "paired_observation", "bracket_ns": int(after)-int(before),
        "inventory_words_equal": (
            {i: row[:2] for i, row in first.stations.items()} ==
            {i: row[:2] for i, row in second.stations.items()}
            and first.bss == second.bss
        ),
        "rate_input_words_equal": (
            {i: row[2:] for i, row in first.stations.items()} ==
            {i: row[2:] for i, row in second.stations.items()}
        ),
        "metric_words_equal": first.words == second.words,
        "views": [first.describe(), second.describe()],
        "ownership_qualified": False,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--archive", type=Path)
    source.add_argument("--samples", type=Path, nargs="+")
    args = p.parse_args()
    if args.archive:
        print(json.dumps({"source": "original_archive", "view": from_archive(args.archive).describe()}, indent=2))
    else:
        print(json.dumps([{"file": str(f), **paired(f.read_text())} for f in args.samples], indent=2))


if __name__ == "__main__":
    main()
