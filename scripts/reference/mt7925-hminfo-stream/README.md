# MT7925 fixed diagnostic response stream (stock reference)

Reference-only physical capture of the exact Wyse stock driver / firmware.
Not part of the production native driver. The fixed eight read-only chip
configuration probes use the existing stock serialized MCU owner.
No arbitrary text, RF or firmware configuration.

The independent BPF capture sites are successful return from the stock
TX fill function (encoded skb and original wait sequence), EID7 ingress
before the stock parser, and the chip-config parser's original packet
and expected sequence. The TX timestamp is descriptor construction
completion, not a physical DMA doorbell or firmware timestamp.
The collector detaches all four probes before draining and checking
per-CPU counters. A malformed, oversized, nonlinear, dropped or
unreadable candidate invalidates the run. The original observation
qualifies only the selected driver functions on this exact build.

## Reproduce

Use the exact stock kernel headers (7.4.0-rc1-2-cachyos-rc) and qualified
private mt76 reference headers; copy the sources into a dedicated scratch
directory and symlink the reference header tree there as reference-kernel.
Use the managed compiler paths already configured on the campaign host:

    make -C "$STOCK_HEADERS" M="$SCRATCH" LLVM=1 \
        'CC=/usr/local/libexec/sccache-client clang' \
        HOSTCC=/usr/local/libexec/sccache-strict-wrappers/clang \
        HOSTCXX=/usr/local/libexec/sccache-strict-wrappers/clang++ -j2 modules
    cd "$SCRATCH"
    /usr/local/libexec/sccache-client clang -target bpf -D__TARGET_ARCH_x86 \
        -g -O2 -I/usr/include/x86_64-linux-gnu -c reply.bpf.c -o reply.bpf.o
    /usr/local/libexec/sccache-client clang -O2 -Wall -Wextra -c capture.c -o capture.o
    sha256sum hminfo_diag.ko reply.bpf.o capture.o btf-sha256.txt > SHA256SUMS

The include path assumes the exact x86_64 header installation used in
the original build. Check module vermagic and recorded hashes. The BPF
source explicitly bounds copy size after compiler optimization; the
verifier rejected an earlier version that did not retain this bound.

Under an exclusive Wyse hardware lease, stage the four verified inputs
and manifest in a temporary directory on the target (use the authorized
wired management route). Run the provided exact Wyse trial script as root
with the staging directory as its only argument, recording stdout/stderr
as run.log. The script checks stock firmware hashes, six kernel/module
BTF identities, original disconnected managed wireless interface and
wired management, attaches the collector, executes six rounds of eight
fixed probes and waits through pre/post quiet windows. It checks cleanup
and leaves no loaded reference module. Independently verify boot ID,
stock driver, wired management and wireless state before releasing the
lease. No AP or association changes are performed. The staging
directory must not be used by any other worker.

Collect run.log, capture.log and stream.bin (verify their hashes after
transfer). Analyze from the Rust workspace with the managed compiler:

    sccache-runtime --host-toolchain --leased-intermediates -- \
        cargo test --locked -p wireless-mt7925 --example hminfo_probe
    sccache-runtime --host-toolchain --leased-intermediates -- \
        cargo run --locked -p wireless-mt7925 --example hminfo_probe -- stream /path/to/collected-trial

The analyzer orders independent records by their original monotonic
timestamps, demands exactly three matching records per command and
checks the collector's no-loss accounting and successful restoration.
The original unmodified stream is in
crates/mt7925/tests/fixtures/hminfo-stock-reply-stream-20261213.
The Rust regression checks every original TX header/payload and every
reply with the actual production codec. Do not retain generated modules,
objects, executables or staging directories. Preserve raw capture and
compact receipts separately.

The completed original trial had 48 matching requests/ingress/parser
triples, all 15 sequence values, three wraps and no extra EID7 arrivals.
Empty station replies preserve tokenized request text beyond declared
length. This does not prove general physical producer exclusion or
fresh station metrics. Full original trial, tool versions, build,
restoration and hash receipts:
 /home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hminfo-reply-stream-20261213-77049f2b
