# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for the original stock trace analysis envelope."""
import runpy
import tempfile
import unittest
from pathlib import Path

analyze = runpy.run_path(str(Path(__file__).with_name("mt7925-txs-trace-analysis.py")))["analyze"]


def trace(events):
    return "\n".join([
        "TRACE_CLOCK local [mono] mono_raw",
        "TRACE_STATS",
        "overrun: 0",
        "commit overrun: 0",
        "dropped events: 0",
        "TRACE_DATA",
        f"# entries-in-buffer/entries-written: {len(events)}/{len(events)}   #P:1",
        *events,
        "TRACE_END",
        "TRACE_CLEANUP rc=0",
        "",
    ])


def event(t, name, fields, actor="napi-1", cpu=0):
    return f"{actor} [{cpu:03d}] ..... {t // 1000000}.{t % 1000000:06d}: mt7925_lab_{name}: {fields}"


def descriptor(t):
    return event(t, "txdesc", "wcid=1 pid=3 link=0")


def wire(t, tick):
    return event(t, "txs_wire", f"word0=32768 word1=0 word2=65536 word3=50331648 word4={tick}")


def matched(t, **kwargs):
    return event(t, "txs", "wcid=1 pid=3 word0=32768", **kwargs)


class TraceTests(unittest.TestCase):
    def run_trace(self, content):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace.txt"
            path.write_text(content)
            return analyze(path)

    def test_wrap_and_independent_retry_headers(self):
        events = [
            descriptor(90), wire(100, 4294967290), matched(101),
            descriptor(110), wire(120, 14), matched(121),
            event(122, "txfree", "wcid=1 count=15 status=2"),
            event(123, "txfree", "wcid=1 count=0 status=0"),
        ]
        report = self.run_trace(trace(events))
        self.assertEqual(report["stock_skb_matches"], 2)
        self.assertEqual(report["descriptor_candidates_unique"], 2)
        band = report["matched_by_band"][0]
        self.assertEqual(band["near_1MHz_10ms"], 1)
        self.assertEqual(band["residual_all_us"]["median"], 0)
        aggregate = report["txfree_by_wcid"][1]
        self.assertEqual(aggregate["reference_retry_sum"], 14)
        self.assertEqual(aggregate["reference_failure_sum"], 1)
        self.assertEqual(aggregate["count"], {0: 1, 15: 1})

    def test_missing_original_match_and_ambiguous_descriptor(self):
        events = [
            descriptor(90), descriptor(91), wire(100, 1),
            matched(101, actor="other-2"), matched(102, cpu=1), matched(103),
            wire(120, 21),
        ]
        report = self.run_trace(trace(events))
        self.assertEqual(report["stock_skb_matches"], 1)
        self.assertEqual(report["unmatched_lookup_events"], 2)
        self.assertEqual(report["raw_without_stock_match"], 1)
        self.assertEqual(report["descriptor_candidates_ambiguous"], 1)
        self.assertEqual(report["descriptor_candidates_unique"], 0)

    def test_incomplete_or_lossy_trace_rejected(self):
        content = trace([wire(100, 1), matched(101)])
        for invalid in [
            content.replace("overrun: 0", "overrun: 1", 1),
            content.replace("dropped events: 0\n", ""),
            content.replace("2/2", "2/3"),
            content.replace(matched(101) + "\n", ""),
            content.replace("[mono]", "[local]"),
            content.replace("TRACE_CLEANUP rc=0", "TRACE_CLEANUP rc=1"),
            content.replace("TRACE_END\n", ""),
        ]:
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    self.run_trace(invalid)


if __name__ == "__main__":
    unittest.main()
