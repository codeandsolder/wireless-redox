# Powered Wave7 REO diagnostic receipt (#354)

This is the offline correlation format for the separately admitted,
cold-only powered REO diagnostic. It does not authorize module load,
firmware stop, DMA release, warm reset, physical fence or another
diagnostic attempt. The successful #404 baseline, exact admitted
kernel ABI and a supervised physical lease are prerequisites. A
new FIT is unnecessary when the retained diagnostic kernel supplies
the module's complete import closure.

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
separate powered module must include and qualify the logging change.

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

The collector is invoked as `powered_reo_receipt capture`. Upload
it to temporary RAM storage on the supervised powered diagnostic boot,
not the existing ordinary baseline.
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

## Exact fourth diagnostic RAM kernel, 2026-12-11

The independently qualified fourth discovery module e36b0750
and paired REO diagnostic 6c479d74 are joined at 177771dc.
The scoped candidate deliberately avoids unrelated subsequent PPE
imports: it is an experiment against the original fourth ABI,
not an alternative production implementation or ABI shim.
22a87b17 adds precise per-radio rejection and gate observations;
944e2fb9 keeps large original peer samples in a separate frame;
a15afb30 rejects failure evidence even in an otherwise complete
capture, including bounded invalidation records.

At 5b5d23ac8c1fdd3abcacff5bd4da08d89cb55ea7 the same immutable
coldboot marker and all original kernel restrictions apply to
both cold-only modules. The powered variant is distinguished by
its compiled module mode, name, and independently pinned loader
digest, not an additional FIT marker. Build with
WIRELESS_REDOX_COLD_BOOT=1 and WIRELESS_REDOX_POWERED_DIAGNOSTIC=1.
Use the retained fourth FIT on a fresh physical cold boot; the
already-bound discovery module cannot be replaced within its
retained epoch. The #404 one-shot loader must pin the selected
module name, digest and actual linked build note.

Exact OpenWrt provider 49b23401473f526691e7d652d7ecda741c2753ba.
Actual Kbuild with its managed compiler, isolated MO and sealed
ABI inputs produced the powered module. 213/213 focused hosted
tests pass; all 3252 ARM64 measured frames <=2048 bytes, maximum
2032. Original kernel ABI and original baseline module digests
verified before and after the build. The stripped module is 2.9
MiB with matching vermagic 6.18.64 SMP aarch64, no autoload alias,
no module dependencies, and unchanged linked build note.

- Module SHA256: 0f326a3b4d90ad36d4ead367b709bcae2fc462e1a9077d0d8ab6cf4151bb23b5
- Build ID: 56230514f5f4c2de7a1b4056cb39fdab03936261
- Note SHA256: 1e76645b9dfd0404e1fac642e8fac5c2631eb72e25bdd85406a447b4b17f0b1b
- Asus evidence/module directory:
  /home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-powered-reo-fourth-20261211
- Physical handoff: #404 comment 7610800676.

The production-powered integration a05311c7 was also linked
against sealed normal production provider ed38d9180d (3621 frames,
maximum 2032 bytes; 2309 hosted tests pass on bb2dfc3a).
That production module is not the fourth RAM ABI module.
Neither qualification establishes a physical cache restoration.

## Paired ordinary UMAC idle-request extension

The combined optional idle diagnostic 7976e7bc is separately built
for the exact fourth ABI by #272 (admissions/
wave7-development-powered-idle-20261211-0710). It logs the original
two-member baseline, bounded held history and exact final restoration
after the REO receipt. The module and capture command are unchanged.

Use the new offline verifier on its original raw capture:

```sh
powered_reo_receipt verify-idle CAPTURE_FILE
```

The existing capture binary can still collect the raw stream. The
explicit verify-idle profile requires the selection marker after both
original cache restorations, one terminal successful idle summary,
and both complete member records, before the overall diagnostic
completion. The generic verify command also validates idle records
when present. A REO-only capture does not pass verify-idle.

The original members are correlated to their original boot identities.
The checker reconstructs both bracketed register snapshots using the
actual read-only Sample decoder, verifies their original unrequested
configuration and the exact restored request, and checks the raw
held transition words and chronological brackets. It accounts for
the extra first-member observation during second-member assertion,
all paired polls, and the first-eight-distinct-states history limit.
The last held sample is separate even when intermediate transitions
were omitted by bounded storage. Positive Indicated must agree with
both members' final sampled aggregate indicators. The original
absolute request deadline is not present in this module's logs;
a NotIndicated outcome may include late complete indications, and
the checker does not manufacture a deadline or claim continuous
observation. A failed/restoration-failed trial never verifies as a
successful diagnostic. The output retains observed count, raw
register transitions, final held and restored times per member.
Neither result is a physical DMA-fence witness.

The tests exercise the real idle Session with negative mode-22
register values and hypothetical positive/oscillating states, pass
actual retained Debug samples through the raw-record parser, and
reject dropped/duplicate/foreign/corrupt records, wrong provenance,
and missing explicitly selected experiment. No physical input was
fabricated: the synthetic fixtures are software tests only.

## Successor block-evidence experiment (not the armed fourth trial)

The separate branch `integration/wave7-idle-block-evidence-20261211`
extends the existing reversible ordinary idle request, not the
already admitted 7976e7bc module. Keep that module and its matching
7cdbe563 verifier unchanged for the armed #404 trial.

After the first complete, timely paired held poll and the final
eligible poll (aggregate indication or maximum poll count), the
successor reads both original powered members' block observations.
The existing group lock and source/peer/parser closure checks
bracket these reads. The exact original request configuration and
boot/chip identities must match before and after each snapshot.
There are no additional register writes; the original restore
order and independent restoration budget are unchanged.

The optional reads share the original absolute request deadline.
If it expires before a read, retain the exact skipped member,
poll and timestamp; if it expires during a read, retain the late
sample and cutoff timestamp, without starting another read.
A previously sampled timely positive common indication remains a
positive observation, not a claim that the extra late read was
timely. Access, identity, configuration and malformed-status failures
enter the original restoration path and invalidate success.

The extended summary includes deadline, maximum poll count and
cutoff. Separate first/latest block records distinguish an explicit
absent sample from a missing log record. The successor verifier
requires the scheduled observations, or the exact cutoff explaining
their absence, and correlates them with the original member order,
configuration and held/restored chronology. It also checks the
positive/negative common result against the retained final pair and
absolute deadline. It deliberately does not accept the older
summary grammar as an equivalent successor receipt.

The chip-specific register offsets and meanings are checked against
both generated QSDK headers, not inferred from a similar device:

| Register | IPQ5332 | QCN6432 |
|---|---|---|
| REO aggregate | 0xa3a058 | 0xa3a060 |
| REO state words | 0xa3a0a0/0xa3a0a4 | 0xa3a0a8/0xa3a0ac |
| TQM local request/done | 0xa3e05c | 0xa3e064 |
| TQM source vector | 0xa3e074 | 0xa3e07c |
| TQM sequence log | 0xa3e0a0 | 0xa3e0a8 |

The common missing-signal mask uses TQM/WBM/TCL/REO/MXI bits 0..4.
REO aggregate bits 0..2 are all states idle, REO in idle and
entrance rings nonempty. TQM local debug request/done are bits 1/0;
the sequence log contains timer 0 in bits 15:1, timer 1 in bits
30:16 and index bit 0. Timer units and internal TQM source-vector
or REO state-word bit meanings are not established. WBM decoding
separates named individual FIFO indicators (mask 0x170fff)
from the four aggregate indications.

For comparison, existing physical mode-23 fixture
`crates/ath12k/tests/fixtures/wave7-umac-block-idle.txt`
shows common 0x14 (TQM/WBM/REO missing), REO aggregate zero and
unchanged per-chip state words (IPQ5332 0x40000000/0; QCN6432
0/0x10), and TQM source vector 0xfefef3ff throughout. TQM timer
0 changes from 28880 to 31139/13982 under override and 1060/23879
afterward (IPQ5332/QCN6432 respectively), whereas timer 1 remains
29137. WBM status 0x174fff has no missing named FIFO indicator,
but producer, consumer and all-idle aggregates are absent.
The three captured WBM R1 SM-state words 0xa36010/14/18 are zero
throughout on both chips. Their named state fields exist in both
generated headers; numerical state meanings remain unqualified.
Thus zero state words and FIFO idle alone do not prove a drain.

The new observations diagnose a future missing aggregate signal;
they cannot authorize a physical DMA-fence witness or replace the
independent terminal fabric isolation proof. The current hardware
owner need not wait for, upload or execute this successor.

Final source qualification: 0c1fce5220ca7b5d72e8a1846a1f89801fbe0e5e.
The actual first common poll is recorded separately from assertion
confirmation and distinct-state history. Both members' first poll
must complete before the first block read; for multiple polls, the
first block pair must precede the final common poll. The verifier
rejects invented or absent first-poll evidence.

Hosted 5 register-decoding, 17 idle-session and 16 receipt tests pass
with focused Clippy -D warnings. The exact AArch64-musl static PIE
test artifact (SHA256
fbde826c1e4c38c1374e487f1c86c9cdcbceaef39966632b5ef0d664dff53e2d)
passes 16/16 under host QEMU. Managed Cargo exports the test artifact
with --destination-artifacts before execution; QEMU is not installed
inside the immutable compiler runtime.

Actual Kbuild linked the powered diagnostic against the unchanged
fourth RAM kernel, with COLD_BOOT=1, POWERED_DIAGNOSTIC=1 and
POWERED_IDLE_TRIAL=1. The unstripped module SHA256 is
7546709ff46ea9537248b6470bfb15de8dabeffa3fb4cf59f6f0af34f310bfc2.
All 3350 measured frames pass the 2048-byte budget (module 1607,
ath12k 969, mac80211 448, cfg80211 253, ieee80211 73; maximum 2032).
The original four ABI inputs are unchanged. This is a linked
diagnostic qualification, not a new physical admission. The extra
attribute-reason lint found 108 inherited attributes in the fourth
historical tree; the production transplant fixes them separately.

For production, use the code-only transplant on 406726fd at 1a213b87
and contract annotation follow-up de295bd9, branch
`integration/wave7-idle-block-production-20261211`.
The ten changed code blobs at 1a213b87 exactly match 0c1fce52.
No historical fourth-only provider, runtime or deployment changes
were imported. The actual current production provider/kernel pairing
and shared publication remain independently required.

Receipts: Asus campaign
`worker-build/wr-fence-evidence-20261211-0725`.
