# Powered Wave7 REO diagnostic receipt (#354)

This is the offline correlation format for the separately admitted,
cold-only powered REO diagnostic. It does not authorize module load,
firmware stop, DMA release, warm reset, physical fence or another
diagnostic attempt. Successful #404 baseline, the independent #272
image admission and physical lease remain prerequisites.

## Source and log framing

The initial source is the retained powered diagnostic checkpoint
95a646f19896e65704a3ee1bb0f38ca172502f18. Exact message grammar is
defined by its original binding, REO status and worker transition
messages. The two retained CacheRestore values must be printed in
separate records in physical chip order (IPQ5332 then QCN6432):

```rust
for (slot, receipt) in receipts.iter().enumerate() {
    pr_info!("Wave7 powered REO member restored: slot={} receipt={:?}\n", slot, receipt);
}
```

This replaces the one paired Debug array log in
kernel/adapter/wave7_coldboot.rs; the original receipts and admission
state are not changed. The actual retained Linux 6.18.64
kernel/printk/internal.h defines PRINTKRB_RECORD_MAX = 1024, although
PRINTK_MESSAGE_MAX is 2048. A representative combined record is 1513
bytes and the conservative field-width upper bound is 1789 bytes,
including module prefix. Separating member records bounds the payload
below the actual 1024-byte ring-buffer limit. A short/truncated combined
record is not an acceptable success witness.

The #355 owner has the exact source handoff in issue comment 7608465977;
this offline verifier does not modify their active worktree. The
separate powered image must include and qualify the logging change.

## Capture and verify

The `powered_reo_receipt` example is both a read-only collector and
offline verifier. Build a static AArch64 Linux musl userspace executable
with the pinned managed toolchain, e.g.:

```sh
cargo build --locked -p wireless-ath12k --example powered_reo_receipt \
  --target aarch64-unknown-linux-musl --release \
  --config 'target.aarch64-unknown-linux-musl.linker="rust-lld"'
```

During a separately admitted diagnostic, after the explicit terminal
outcome, run the collector on the original boot under the physical
lease. Its stdout is the capture artifact; preserve it unmodified on
the host. The `capture` command opens /dev/kmsg read-only and
nonblocking. The actual kernel initializes each open cursor to the
first valid record, returns exactly one complete record per read and
signals overwritten records with EPIPE. Only EAGAIN ends the snapshot
successfully; EOF, EPIPE, partial records or any other read error
(with the exception of a retried EINTR) reject it. The original boot
UUID surrounds the raw records in a single capture envelope, whose
final line is written only on successful capture of the same boot.
32 MiB bounds a continuously logging source; the retained target's
CONFIG_LOG_BUF_SHIFT=17. The collector does not clear or write logs.

On the host, verify the retained artifact:

```sh
cargo run --locked -p wireless-ath12k --example powered_reo_receipt -- verify "$capture_file"
```

The collector is invoked as `powered_reo_receipt capture`. It must
not be installed into or executed on the active cold-boot baseline.
Do not filter the raw stream, reconstruct it from dmesg/logread, or
discard unrelated records: that would break sequence continuity.
Preserve separate admitted-image and physical-lease receipts, and
hash the complete original capture. No physical capture is authorized
by this document.

The verifier requires a complete, contiguous stream of raw record
sequence numbers and the powered-diagnostic module prefix, kernel-origin log facility and
exact expected record severity. It binds
each of the four observed commands to the original two-slot group
inventory (not probe arrival order); validates command and status
number, boot, hardware kind, original submitted/observed/deadline
times, common per-phase deadlines, and raw cache-specific completion
word. Both flush completions must precede unblock publication.
Uniform success does not override cache-controller error or a wrong
unblock subtype. Each member's terminal receipt must match both
previous observations exactly, including raw hardware timestamps and
status words. Both member receipts must follow all four observed completions.
The original block word is retained; the final receipt
reports equality after revalidation, not a separately logged second
raw register read.

Missing or duplicated evidence, late/foreign receipts, record loss,
malformed or terminal fault messages, a reboot or wrong module
reject the whole diagnostic. There is no partial success result. The
final status is paired-restoration-reported-not-dma-fenced. It
establishes correlation of the supplied records, not independent
hardware measurement, capture authenticity or image admission.
