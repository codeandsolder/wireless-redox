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

## 2026-12-11 qualification

The previous #355 source claim expired; the actual logger fix was
implemented under #354 on separate integration branch
integration/wave7-powered-receipt-20261211, not the leased fourth
cold-boot image. Native code 9f306ef5 links the actual
wireless_ath12k_powered_diagnostic.ko against the unchanged retained
Linux 6.18.64 ABI. SHA256
d38147529b03c6d815bf3878f1b9d1918c829369b624e3a159025f9748896ccf.
Measured 3213 ARM64 frames (module 1474, ath12k 965, mac80211 448,
cfg80211 253, ieee80211 73), maximum 2032/2048 bytes. Module strings
contain the member log, not the old paired array. Modpost only warns
about stack-audit metadata; retained kernel is compile-only with
mod_unload vermagic, not a physically admitted powered image.

Combined test checkpoint 3f7aae4e passes 16 original REO and nine
collector/verifier tests. The original paired CacheProbe regression
now feeds actual CacheRestore, CacheAttempt, Status and BootIdentity
Debug records to the offline wire decoder and checks exact original
values and the 1024-byte logging bound. Standalone tool code c5a06bd2
passes all nine tests; const/documentation-only lint follow-up 3459ad58
passes strict Clippy with attribute-reason policy. Actual AArch64
musl static PIE linked from c5a06bd2, SHA256
a0a438a31631085f330b4169a32158b4c7f9294a057334c02bbb6351ca038593.
QEMU executes the original binary's verify command on a synthetic
complete capture and rejects an incomplete capture without boot-end.
This is software qualification, not an observed physical receipt.
Historical combined integration base still needs scoped reconciliation
and its final strict gate before physical admission.

Receipts, exact commands, hashes, synthetic CLI input and output in
Asus campaign worker-build/wr-fence-receipt-20261211-0403.

## 2026-12-11 production block-evidence transplant

The code-only delta from 7976e7bc to 0c1fce52, excluding fourth-only
documentation and the already-present platform_group documentation
change, applies to 406726fd as 1a213b87. All ten changed code blobs
were compared and match exactly. It adds the full idle receipt
verifier and the bounded first/last held block observations, actual
first common poll, original deadline and explicit missing-read cutoff.
The current #404 physical trial remains pinned to the original
fourth module and matching verifier; neither was changed.

The exact fourth-ABI qualification and generated register decoding
are recorded in the source companion
`integration/wave7-idle-block-evidence-20261211`, in this same
document. Native successor source 0c1fce52 passes 38 hosted focused
tests, 16 AArch64 QEMU receipt tests and all 3350 stack frames <=2048
bytes (maximum 2032) with the original fourth ABI. Production
1a213b87 also passes the 38 focused hosted tests. de295bd9 adds
meaningful ownership/diagnostic contracts to 108 inherited must_use
attributes in 17 files, without altering executable logic.

This transplant is on the full-production diagnostic base, not an
admitted production module or publication on current main. Reconcile
it with the current #355 composition and real complete OpenWrt
provider ABI before qualification; do not merge the fourth-only tree.
Receipts: Asus campaign worker-build/wr-fence-evidence-20261211-0725.

Final focused production Clippy on de295bd9 passes -D warnings,
must_use_without_reason, allow_attributes_without_reason and
deprecated_semver. The annotation-only follow-up changes exactly
108 attributes, with the original 38/38 hosted behavioral tests
on the identical executable logic at 1a213b87. No lint suppression
or change to hardware semantics. Full shared publication and
production native link are not implied by this focused gate.
