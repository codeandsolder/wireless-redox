# MT7925 raw PCIe TX-free/TXS witness candidate

This read-only laboratory witness records complete TX-free and TXS metadata
packets at the original mt7925_rx_check entry. No ordinary data frame is
copied. The original handler length bounds every read. The collector uses
the existing HMLO witness's generic ring-buffer collector ABI, including
per-CPU loss counters. The new decoder preserves all wire words and the
original monotonic timestamp; it does not assign an aggregate header to
individual tokens or infer calibrated retry counts.

Current qualification: BPF and collector objects compiled via managed
sccache, decoder tests and shell syntax passed. The leased execution was
rejected before it started, so verifier admission and live capture are
not qualified. No new physical packet or metric is claimed.

Build in an external scratch directory using the established
mt7925-hminfo/capture.c collector in the combined integration checkout:

```sh
/usr/local/libexec/sccache-client clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c packets.bpf.c -o /path/to/scratch/packets.bpf.o
/usr/local/libexec/sccache-client clang -O2 -Wall -Wextra -Werror -c ../mt7925-hminfo/capture.c -o /path/to/scratch/capture.o
```

The runner is only for the existing authorized isolated lab, under an
active coordinated Wave7/Wyse lease. It requires the stock Wyse driver,
wired management, a disconnected client and the established single-link
lab profile. It stages the objects and existing reversible stock
capture helper in a private directory, collects only the metadata
packets and restores the original connection state. The historical offline decoder requires the complete binary capture and
collector log with zero loss. Its original source and tests are preserved
at [dbcc6939](https://github.com/codeandsolder/wireless-redox/tree/dbcc6939f422a7676201c56da1528f5b3fb213e0/scripts/reference/mt7925-txfree),
retained by origin/archive/campaign-checkpoints. Extract decode.py and
test-decode.py into an external evidence directory and run them with uv.
The maintained native parser and physical fixture regressions live in
crates/mt7925.

The preceding physical TXS A/B/A and stock raw traces independently
recorded 324 TX-free RX envelopes: 319 of 20 bytes with one token,
two of 20 bytes with two tokens, two of 28 bytes with two tokens,
and one of 28 bytes with three tokens. All declared and actual lengths
agreed. The existing TXS DMA analyzer exports exact original TX-free
envelope geometry from the three A/B/A traces. These envelopes, not this unexecuted witness, support
the new native extent check.
