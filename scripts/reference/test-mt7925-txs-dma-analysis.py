# SPDX-License-Identifier: GPL-2.0-only
"""Behavioral tests for trace provenance and original descriptor matching."""
from collections import Counter
import runpy
import tempfile
import unittest
from pathlib import Path

module = runpy.run_path(str(Path(__file__).with_name("mt7925-txs-dma-analysis.py")))
analyze = module["analyze"]
clock_hypotheses = module["clock_hypotheses"]
fit_clock = module["fit_clock"]
GROUP = "wr_txs_123"
WORDS = [0x8000, 0, 0x10000, 0x03000000, 0x1234, 0x82000000,
         0xffffffff, 0xffff8888, *([0xdeadbeef] * 4)]


def event(t, name, fields, actor="napi-1", cpu=0):
    return f"{actor} [{cpu:03d}] ..... {t // 1000000}.{t % 1000000:06d}: {name}: {fields}"


def trace(events):
    names = Counter(line.split(": ", 2)[1] for line in events)
    return "\n".join([
        "BEFORE", "PROBE_PROFILE",
        *(f"{GROUP}_{n} {names[GROUP+'_'+n]} 0" for n in ("rx", "rx_end", "record")),
        "TRACE_CLOCK local [mono] mono_raw", "TRACE_STATS",
        "overrun: 0", "commit overrun: 0", "dropped events: 0",
        "TRACE", f"# entries-in-buffer/entries-written: {len(events)}/{len(events)}   #P:1",
        *events, "TRACE END", "RESTORED", "Not connected.", "",
    ])


def rx(t=100, *, address=0x1000, length=64, header=0x10040, **kwargs):
    return event(t, GROUP+"_rx", f"buffer={address:#x} len={length} h0={header:#x}", **kwargs)


def record(t=101, *, address=0x1010, fmt=0, **kwargs):
    words = WORDS.copy()
    words[0] |= fmt << 23
    return event(t, GROUP+"_record", f"address={address:#x} "+
                 " ".join(f"w{i}={w:#x}" for i, w in enumerate(words)), **kwargs)


def end(t=102, accepted=0, **kwargs):
    return event(t, GROUP+"_rx_end", f"accepted={accepted}", **kwargs)


def request(t=90, fmt=1, length=100):
    return event(t, "mt7925_lab_txs_request",
                 f"wcid=1 pid=3 txd5={0x403 | (fmt<<8):#x} length={length}")


def match(t=102, fmt=0, length=100, **kwargs):
    return event(t, "mt7925_lab_txs_peer_data",
                 f"wcid=1 pid=3 format={fmt} length={length}", **kwargs)


class RawDMAWitnessTests(unittest.TestCase):
    def run_trace(self, content):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace.txt"
            path.write_text(content)
            return analyze(path)

    def test_clock_hypotheses_wrap_and_distinct_original_formats(self):
        rows = []
        for tick, delay in [(0x1fffffe, 2), (0x1ffffff, 4), (0, 9), (1, 1)]:
            words = WORDS.copy()
            words[2] = (words[2] & ~0xffff) | delay
            words[4] = (32*(tick+delay)+123) & 0x3fffffff
            words[5] = tick
            rows.append(dict(words=words, phase="small", host_us=1000+32*delay,
                             request_host_us=500))
        result = clock_hypotheses(rows, rows)
        offsets = result["traffic_clock_offsets"]["0/0"]["candidate_scales"]
        self.assertEqual(offsets[32]["spread"], 0)
        self.assertGreater(offsets[16]["spread"], 0)
        self.assertGreater(offsets[64]["spread"], 0)
        self.assertEqual(result["descriptor_gap_residuals"][32]["minimum"], 500)
        self.assertEqual(result["descriptor_gap_residuals"][32]["maximum"], 500)

    def test_fit_does_not_cross_device_clock_discontinuity(self):
        rows = [dict(host_us=1_000_000*i, words=[0,0,0,0,1_000_000*i])
                for i in range(6)]
        fit = fit_clock(rows, [10*i for i in range(6)])
        self.assertTrue(fit["continuous"])
        self.assertEqual(fit["drift_ppm"], 10)
        self.assertEqual(fit["heldout_abs_max_us"], 0)
        rows[3]["words"][4] += 200_000
        self.assertFalse(fit_clock(rows, [10*i for i in range(6)])["continuous"])

    def test_exact_record_offsets_and_cross_cpu_overlap(self):
        events = [
            rx(100, length=112, header=0x10070),
            rx(101, address=0x2000, cpu=1),
            record(102), record(103, address=0x2010, cpu=1),
            end(104, cpu=1), record(105, address=0x1040, fmt=1), end(106),
        ]
        result = self.run_trace(trace(events))
        self.assertEqual(result["dma_extents"], {64: 1, 112: 1})
        self.assertEqual([r["offset"] for r in result["records"]], [16, 16, 64])
        self.assertEqual(result["report_formats"], {0: 2, 1: 1})
        self.assertEqual(result["records"][0]["words"], WORDS)

    def test_txfree_original_envelope_without_inventing_body(self):
        events = [rx(), record(), end(),
                  rx(103, length=20, header=0x30020014), end(104),
                  rx(105, length=28, header=0x30030014), end(106),
                  rx(107, length=20, header=0x30010014), end(108, accepted=1)]
        result = self.run_trace(trace(events))
        self.assertEqual(result["txfree_geometry"], {
            "20/20/2/0": 1, "28/20/3/0": 1, "20/20/1/1": 1,
        })
        self.assertEqual(result["txfree_envelopes"][1]["header"], 0x30030014)
        self.assertNotIn("tokens", result["txfree_envelopes"][0])

    def test_format_mismatch_is_observed_not_rewritten(self):
        events = [request(), rx(), record(), match(), end(103)]
        result = self.run_trace(trace(events))
        self.assertEqual(result["exact_peer_data_joins"], 1)
        self.assertEqual(result["request_report_pairs"], {"1->0": 1})
        self.assertEqual(result["records"][0]["payload_length"], 100)
        self.assertEqual(result["unmatched_requests"], 0)

    def test_ambiguous_pid_or_length_does_not_create_join(self):
        for events in (
            [request(90), request(91), rx(), record(), match(), end(103)],
            [request(length=101), rx(), record(), match(), end(103)],
            [rx(), record(), match(), end(103)],
        ):
            result = self.run_trace(trace(events))
            self.assertEqual(result["exact_peer_data_joins"], 0)
            self.assertEqual(result["unqualified_peer_data_joins"], 1)

    def test_wrong_extent_or_context_rejected(self):
        for events in (
            [rx(), record(address=0x1020), end()],
            [rx(length=112), record(), end()],
            [rx(length=112, header=0x10070), record(), end()],
            [rx(), record(cpu=1), end()],
            [rx(), record(), end(accepted=1)],
            [rx(header=0x10000040), record(), end()],
            [rx(), record()],
            [record(), end()],
            [rx(), record(), match(fmt=1), end(103)],
            [rx(), record(), end(), match(103)],
        ):
            with self.subTest(events=events):
                with self.assertRaises(ValueError):
                    self.run_trace(trace(events))

    def test_loss_or_incomplete_restore_rejected(self):
        good = trace([rx(), record(), end()])
        for bad in (
            good.replace("3/3", "3/4"),
            good.replace("overrun: 0", "overrun: 1", 1),
            good.replace(f"{GROUP}_rx_end 1 0", f"{GROUP}_rx_end 1 1"),
            good.replace(f"{GROUP}_record 1 0", f"{GROUP}_record 2 0"),
            good.replace("[mono]", "[local]"),
            good.replace("RESTORED", "NOT RESTORED"),
            good.replace("TRACE END\n", ""),
        ):
            with self.assertRaises(ValueError):
                self.run_trace(bad)


if __name__ == "__main__":
    unittest.main()
