# SPDX-License-Identifier: GPL-2.0-only
import runpy
import struct
import tempfile
import unittest
from pathlib import Path

module = runpy.run_path(str(Path(__file__).with_name("decode.py")))
decode = module["decode_packet"]
analyze = module["analyze"]


def free(count, *words, version=4):
    return struct.pack(f"<{len(words)+2}I", 6 << 27 | count << 16 | (len(words)+2)*4,
                       version << 16, *words)


class CaptureTests(unittest.TestCase):
    def test_pair_and_counted_prefix_preserve_trailing_bytes(self):
        packet = free(3, 0xc0001000, 0x42000000, 1 | (0x7fff << 15),
                      0x80002000, 0x41000000, 2 | (3 << 15), 0xdeadbeef)
        result = decode(packet)
        self.assertEqual(result["sections"], [
            dict(wcid=1, headers=[[2, 0]], tokens=[1]),
            dict(wcid=2, headers=[[1, 0]], tokens=[2, 3]),
        ])
        self.assertEqual(result["trailing_words"], (0xdeadbeef,))

    def test_bad_extent_and_count(self):
        packet = free(1, 1 | (0x7fff << 15), 0)
        for bad in (packet[:-4], packet+b"\0"*4, free(2, 1 | (0x7fff << 15)),
                    free(1, 1 | (2 << 15)), free(0, version=3)):
            with self.assertRaises(ValueError):
                decode(bad)

    def test_collector_integrity(self):
        packet = free(1, 0x80001000, 0x41000000, 1 | (0x7fff << 15))
        record = struct.pack("<IIIQ", 16+len(packet), len(packet), 2, 100) + packet
        log = f"READY\nseen=1 emitted=1 bytes={len(packet)} invalid=0 read_errors=0 output_errors=0\n"
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory) / "packets.raw"
            l = Path(directory) / "collector.log"
            p.write_bytes(record)
            l.write_text(log)
            self.assertEqual(analyze(p,l)["txfree_total_tokens"], 1)
            for bad in (record[:-1], record+record, record[:4]+b"\x00"*4+record[8:]):
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    analyze(p,l)
            p.write_bytes(record)
            l.write_text(log.replace("read_errors=0", "read_errors=1"))
            with self.assertRaises(ValueError):
                analyze(p,l)

    def test_status_exact_words(self):
        words = [64, 0, 0, 0, *range(12)]
        packet = struct.pack("<16I", *words)
        self.assertEqual(decode(packet)["reports"], [tuple(range(12))])
        with self.assertRaises(ValueError):
            decode(packet[:-4])

if __name__ == "__main__":
    unittest.main()
