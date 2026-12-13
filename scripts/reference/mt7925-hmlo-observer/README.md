# MT7925 stock HMLO provenance observer

Reference-only observation for the exact Wyse WM image
20260813113118, patch 20260813113015a and stock kernel
7.4.0-rc1-2-cachyos-rc. This is not a native driver component.

## Why these fields

The original formatter (e0040f3c) independently selects the first
eligible station. Collection (e0041fe6) walks the same 20 fixed
records; candidate metadata and config are written before the mode
and BSS+0x106 gate, then the generation stamp precedes the metric
helpers. The subsequent rate scan (e0041db4, called at e00420d2 on
the non-baseline-only collection path) has its own global gate at
0x02249cd1. It walks the active candidate set without the earlier
per-peer mode/group gate. RX rate +0x54 is saved to +0x60; e0041d0c
computes an estimate from station and shared RSSI/config fields, and
zero falls back to the previous word. TX +0x3c is table-derived from
station+0x98/0x9b/0x9c/0x9e/0x9f, with prior word +0x48. The post-scan
rate writes do not update per-band generation. Its use of the shared
WLAN metadata at +0x28 for an additional lookup is another independent
source boundary. The first, last metadata, last eligible collection
and conditional last rate candidate can all differ.

The six original 64-bit counter selectors (4/e4/e5/d8/6/8) are read
through e00411c4; e00412e4 uses delta bank store+0xa8 and prior bank
store+0x138, each with stride 0x30 per band. Prior zero suppresses
the initial delta; a later nonzero generation alone is not proof of
meaningful acquisition. Formatter Tput is ratio * RX rate (low 32
bits) divided unsigned by 100, not delivered bytes. The archive has
zero rate gate, zero baseline/delta banks, all ratios 100, zero
generations and no eligible station.

## Observer and analyzer

The module retains the established stock private-header ABI assertions,
runtime power admission, original remap restoration and exact
dispatcher checks. It reads a fixed 20-station / five-BSS inventory
and shared manifest of aligned metric words (including both full
counter banks), forward then reverse under the existing host remap
serialization. No dynamic station pointer is dereferenced. The MCU
keeps running: equal views are observations, not an atomic snapshot,
execution trace, or exclusion fence. Unknown active BSS pointers
invalidate scan-order predictions without discarding raw observations.
Do not infer physical residence or measurement authority from these
fields. A later unqualified rate update can retain an earlier stamp.

Build in a dedicated scratch directory using the exact stock kernel
headers and exact mt76 private reference headers. Copy these files
there, provide a reference-kernel symlink to the qualified header
tree, and run the existing managed compiler wrappers:

    make -C "$STOCK_HEADERS" M="$SCRATCH" LLVM=1 \
        'CC=/usr/local/libexec/sccache-client clang' \
        HOSTCC=/usr/local/libexec/sccache-strict-wrappers/clang \
        HOSTCXX=/usr/local/libexec/sccache-strict-wrappers/clang++ -j2 modules

Check modinfo and the exact module hash before loading. Do not copy
build outputs into this repository.

From the Rust workspace, using the managed compiler:

    sccache-runtime --host-toolchain --leased-intermediates -- \
        cargo test --locked -p wireless-fw-diagnostics
    sccache-runtime --host-toolchain --leased-intermediates -- \
        cargo run --locked -p wireless-fw-diagnostics -- hmlo archive /path/to/02200000.bin
    sccache-runtime --host-toolchain --leased-intermediates -- \
        cargo run --locked -p wireless-fw-diagnostics -- hmlo samples sample-*.txt
    sccache-runtime --host-toolchain --leased-intermediates -- \
        cargo run --locked -p wireless-fw-diagnostics -- hmlo trial run.log

Trial mode retains exact monotonic brackets, phase/index markers, per-phase
observational counts and observed state transitions; it rejects incomplete,
duplicate or backward pairs. Phase labels do not establish causal ordering
of unsampled firmware changes. Archive mode verifies the exact original RAM hash and does not
manufacture a live pair. Test scenarios are explicitly hypothetical.

## Physical trial

Only under a campaign hardware lease and on the exact stock lab
driver, with independent wired management. Root loads the qualified
module, reads /sys/kernel/debug/mt7925_hmlo_provenance/sample into
individual files, then unloads the module. Acquire idle, acknowledged
associated, controlled traffic, settled and disconnected observations;
retain original boot ID, link/peer identities, actual packet delivery
and interface counters. Use an isolated AP, temporary profiles with no
default route, and verify exact stock/management restoration before
releasing the lease. A two-link trial needs a separately admitted MLO
AP; do not enable a speculative firmware policy or disturb baseline
hardware recovery. Repeat observations across the acquisition window;
an apparently coherent pair cannot establish producer execution.

The analyzer reports conditional scan-order predictions and the
separate raw measurements, never a qualified metric owner. The
positive acquisition and associated native acceptance remain physical
gates.
