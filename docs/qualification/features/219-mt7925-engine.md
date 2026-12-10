# MT7925 TOAE engine ownership and native transaction

Issue #378, follow-up to #375 (fine estimator arithmetic) and #373
(timing report routing). August 2026 target image, not a generic
MediaTek PHY ABI. This is a staged implementation; engine admission
does not by itself qualify ranging or calibrate a timestamp.

## Physical ownership experiment

Two scheduler-leased experiments used the stock driver on Wyse and the
Asus AX200 laboratory responder, channel 6, 20 MHz, eight requested
FTM frames. Both completed successfully; cumulative responder counts
rose from 38 to 40 successful bursts, zero failed bursts.

* Stock control: eight normal FTM frames, no host timing reports.
  MCU workspace selector and fine correction changed and the TOAE
  control sequence was observed, including coefficient upload and six
  successive refinement stages of the first measurement.
* Host-only: route 0xd803 -> 0xd001 (mask 0x3802, value 0x1000),
  eight normal frames and eight timing reports, eight acknowledged
  hardware latches, no probe error/drop. MCU workspace report selector
  stayed zero; observed TOAE controls, powers and corrections did not
  change. Route restored after experiment. This isolates the original
  CPU-report handler, not all unrelated MCU PHY work.

Both captures used bounded stop-machine MMIO snapshots with restored
PCI remap selectors. Besides the original qualified route and latch
acknowledgement, only reads were added. No host-driven TOAE trigger
was attempted in these runs.

Evidence root on Asus:
`/home/jan/analysis/mt7925-ftm-20261207`.

| Capture | SHA256 of snapshots.bin |
| --- | --- |
| hostapd-preparation/ap-test-2z2UN7 | 34c0fffedb58a435639ea1077cdc70a87908a9504f8ca652f12f60eda4db3c45 |
| hostapd-preparation/ap-test-FLdxA2 | 1329e8813dd8a8165cf9356c32dadfbe6ed9e7c32401ab4d71a7bded663ac2ba |

640 records each, little-endian QQ112I. Address ordering in
`timing-handoff/engine-ownership/module/ftm_active_fast.c`
(SHA256 323823f18d65bba5d94a2ba9348b08663de17d9423c9b00980af6ed5d396c2f9).
Original host report and responder artifacts alongside snapshots.

## Recovered preparation and search registers

e0061392 is the CPU report decoder. The ordinary e0061302 branch
enables both logical receive banks. e006239c performs the selected-bank
fine setup, coefficient upload, passes and signed average; e0060a72
performs final disable/mode reset and RMAC acknowledgement.

Logical bank selection (metadata bits 15:14) uses 64 KiB stride;
physical PHY selection (caller argument) uses 1 MiB stride. The CPU
report entry calls e0061392 with physical zero. The normal live report
observed logical zero. Do not equate these two domains.

| Original operation | Physical band-zero register |
| --- | --- |
| e00ac8dc enable | 83080004/08 bits 1,29, logical; 830a3050/54 bits 2,3, physical |
| e00ac810 RX mode | 83080ca4 logical, preserve mask 00023fff, mode <<14 |
| e00ac7fe fine availability | 830a5e88 bit 27 |
| e00ac82c TOAE initialization | 830a5bc4, request/width/primary/operation/signal fields |
| e00ac7c0 and ROM DBW | 830a5e10 bits 28:30 |
| e00ac374 noise-signal | 830a5e50, (signal<<14) OR 0x802 |
| e00ac3ae,6aa,6f8 gain/edge/DLPE | 830a5e54 |
| e00ac430 CSD | 830a5e58/5c |
| e00ac478 path map | 830a5e60 bits 15:30; constant 4 in bits 12:14 |
| e00ac346 indexed command | 830a5e64 |
| e00ac748 indexed sample | 830a5e68 low 30 bits |
| e00ac4c4 HCOMP / e00ac524 JMMP | 830a5e60 bits 0/1 |
| e00ac622 stage/iteration | 830a5e60 state and iteration fields |
| e00ac5c4 FFT shifts | 830a5e8c low, 830a5e90 high |
| ROM 8464da initial power | 830a5e6c low 30 bits |
| e00ac75a gain | 830a5e18 low 10 bits |
| e00ac78e residual | 830a5e9c + 4*index, low 19 bits |

The stock control saw all four logical enables equal 0x20000002,
logical zero receive mode 0x4000c000 (high bits read-only or
otherwise retained by hardware), physical enables 0xcc vs idle 0xc0,
TOAE initializer 0x01800402 and pass config 0x01800202. Input
ancillary registers 83080c40=0x01010000, 83080ce8=0x801f945a,
83080cc8=0x20020c00. Workspace paths=2, gain class=1, mode=0,
request=2. Candidate selectors and stage triggers match recovered
geometry. Actual register readback may differ from the bus write
value because of hardware-controlled bits.

ROM 846340 resets an engine field through group 0x53 index 8
(field ID 0x530008 + logical_band*0x100000). The DLM group dispatch
and ROM table 0x854270 resolve logical zero to 830a5bc4 bit 17.
Group 0x63 is not populated in the captured dispatch table. The
original reset ignores the physical-band argument. Busy-poll
functions also read fixed 830a5e88 low nine bits, even when the
control write uses another physical band. No independent physical
band-one reset/ownership claim follows from the address arithmetic.

## Native implementation and executable oracles

`crates/mt7925/src/ftm/engine.rs` and submodules retain bank
geometry, ordinary input decoding, indexed coefficient iterator,
stage config, and preparation register plans. No RF capability is
advertised. e0061534 expands five differential coefficient rows of
224 commands each (row start index held constant, hardware advances).
e0061684 adds 224 filter commands with an explicit index and sign
selected by the original width/primary remapping. 1344 commands total.
All 80 width/primary combinations match lifted original execution.
Tables and signed wrap are retained; expanded command streams are
not embedded in the driver.

The native per-pass planner reproduces e0061944 including gain table,
packed antenna selector and CSD lookup. The original CSD halfwords
immediately precede the gain rows in the initialized stack frame;
larger nonzero-chain quotients read the first gain row, not zeros.
Zero-chain inputs are rejected rather than reading uninitialized
stack via division by zero. The original outer count is
`(paths >> 2) + 1`.

Stage configuration e0061c48 supports both original algorithm
branches for pure register planning, including all 16 iterations.
Ordinary CPU-report caller uses algorithm zero. The DLM residual
scratch at 0225db14 persists: stage zero uses candidate power
and returns before updating scratch, so stage one consumes the
retained residual from an earlier stage/measurement. Do not
substitute stage-zero residual register for that history.
The original DLM capture has sixteen zero words there.

Independent QEMU RV32 oracles execute lifted original instructions,
with decoded PP16 instructions and original initialized DLM. The
coefficient and stage oracles record original hardware arguments;
the pass oracle records actual gain/path/CSD call arguments;
the MMIO oracle executes original preparation and register helper
instructions with memory-mapped simulated physical register pages.
Only logging and original ROM DBW dispatch are substituted in the
MMIO oracle; no Rust expression is used to calculate the reference.

| Fixture | Independent validation | SHA256 |
| --- | --- | --- |
| engine-coefficients.bin | 80 width/primary combinations, 1344 commands each | b1678186bad8bf67cb3068801e93b72be569c2d84feb0bcb307acb398a8ec924 |
| engine-stage.bin | 128 state/FFT cases | af72d58ddce7887066d3f78f8479a7796839de98b1a898d500c5dc265378b9d0 |
| engine-pass.bin | 2114 pass configurations | 3ac242ae2ff2bb3139b7ba0a232f8b9b5e197b8e53b51a3be6a7d8f483a35502 |
| engine-mmio.bin | 128 randomized initial/pass register images, both physical addresses | 30d539b3b735aca052e9c282724f53f978d2bf1e465852ae0b5ea96b3b11fbaa |

Fixture paths: `crates/mt7925/tests/ftm/`; tests:
`cargo test -p wireless-mt7925 --test ftm_engine`.
Oracle sources and disassembly under
`timing-handoff/engine-ownership` in the evidence root.
Commands use uv Python, managed sccache clang and qemu-riscv32.
No need to retain compiled oracle executables.

## Bounded native transaction

The native executor in `ftm/engine/transaction.rs` consumes the
recovered register plans and original fine search rather than
replicating the arithmetic. Its `EngineIo` contract requires a live
report owner, exclusion of the MCU report handler, serialized both-bank
PHY/remap access and a boot epoch checked throughout the transaction.
A noncopyable `EngineHistory` is tied to the existing device-instance
and boot-generation identity, and persists the residual across stages,
passes and reports. Loss of ownership or failed cleanup invalidates
the history. A newly booted device needs independently initialized or
imported residual state.

The executor enables the ordinary two-bank path, selects mode 3,
initializes and uploads 1344 coefficients, runs bounded initial-power
and fresh-candidate searches, averages the signed per-pass estimates
and disables the original receive-mode/enable fields. The original
per-operation polling limit and a separate total poll budget prevent
unbounded waits. The execution path currently admits logical/physical
zero and ordinary mode zero; the ROM reset dispatch for logical one
is unresolved, unlike the pure register-planning arithmetic.

The caller retains the unacknowledged report until cleanup and
correlation complete. No implicit RMAC acknowledgement is performed
by the executor. A failed cleanup returns no successful estimate
and requires recovery. Coefficient RAM and the other original setup
registers are retained after successful teardown, matching the stock
path; this is not a blanket snapshot/restore of unrelated PHY state.

Behavioral integration tests use a modeled device with independent
sample-bank changes. The test sequence initial strength 1024, gain 64,
candidate power 16384, first delay 100, second-stage fresh delays 99
and 90, residual 8, was separately executed using the original RV32
search oracle (result 90, two stages). Tests require fresh rereads of
the earlier candidate, not just reads of the newly appended one.
They also cover a timed-out upload, partially applied writes,
ownership loss during a write, stale ownership before the first
write, cross-boot history rejection and final cleanup failure.
Seventeen focused tests (seven oracle/geometry and ten transaction)
and strict Clippy for the affected library and integration targets
passed on nightly-2026-12-03 with managed sccache.

## Native execution on Wyse, 2026-12-09

The diagnostic module links the actual native Rust estimator crate
and drives its resumable transaction from a stock-kernel platform
backend. The owner is the boot epoch plus a non-reusable report
serial; the laboratory adapter additionally checks live route, MCU
state, coarse latch and previous MCU report selector. Each bounded
32-unit stop-machine batch restores both PCI remap selectors before
releasing host CPU exclusion. Original receipt acknowledgement is
outside the Rust transaction, after successful cleanup. This is a
diagnostic owner for the observed stream, not production RF admission.

Three leased executions on channel 6 used the same AX200 responder,
host-only DMA 0xd001 and ordinary logical/physical bank zero. Each
completed the coefficient upload, initial power and gain reads, one
refinement trigger, five indexed candidate reads, teardown, and
acknowledgement of its owned latch. Each restored the route and
collected all 640 snapshots without capture errors.

| Capture | Initial power | Gain | Time (ms) | Max CPU exclusion (ms) |
| --- | ---: | ---: | ---: | ---: |
| riqnEd | 890678 | 56 | 220.039 | 1.856 |
| vObnso | 882534 | 56 | 217.952 | 1.620 |
| O72Roz | 889982 | 56 | 221.293 | 1.585 |

All three used 211 batches. All five indexed sample words were zero
in each run, despite nonzero initial power and actual refinement
busy transitions. The original RV32 search replays these exact inputs
to zero in all three cases. This is an invalid measurement, not a
qualified zero-delay correction. Responder success count remained 40;
no native exchange completed as a successful ranging burst.
The transaction now rejects a whole fresh candidate prefix with no
signal power as EmptySamples and executes abort cleanup. A genuinely
zero delay with nonzero signal power is distinct.

Physical traces exposed two sign-extension errors:
- e00ac634 C.LUI immediate 0x3f is -1; the actual preserve mask
  is 0xfffff07f, not 0x0003f07f. Preserve the antenna/path map
  (stock 0x08084000 -> 0x08084080 -> 0x08084088).
- e00ac81c C.LUI immediate 0x24 is -28; preserve mask is
  0xfffe3fff, not 0x00023fff. Preserve receive-control bit 30
  (stock 0x40000000 -> 0x4000c000 -> 0x40000000).

The independent stage-write.S and mode-write.S harnesses execute
unmodified standard RV32C instructions from the CRAM image, confirming
both transformations. The third physical execution included both fixes;
the empty sample bank remained.

An extended original-instruction oracle executes e0061d58 indexed
sample decoding, e0061722 packed signed sample conversion, e0061446
power accumulation and the complete original search. Raw hardware
inputs replace only MMIO reads. 64 searches / 287 stages, including
ten 16-stage searches, agree at every stage with native arithmetic.
Fixture raw-search-vectors.txt SHA256:
840f298a8cade88bad2523928d1d124b0764bff6ce9dd4f718a54b34bd0926a3.
Sources lift-raw-search.py, raw-search-vectors.py and
replay-native-trace.py under timing-handoff/fine-correction.

Evidence under hostapd-preparation/ap-test-{riqnEd,vObnso,O72Roz}
in the Asus investigation root. SHA256 native-trace.bin:
- riqnEd: a3a1fd0b18559290736a029ea1699d3b60a0f622bca6a6c5118d6b14330ad4f1
- vObnso: 23441cf0c4917debbde4222ed1edabbf957ae07524bfee4b871f750d19974b68
- O72Roz: 824f8636a52a3b02f491608c57e0c9994480c568ffc925cd69fe3327e9dfe0ac

Each directory also has native-capture.bin, native-result.bin,
native-replay.json, stock-driver and responder evidence, and exact
loaded module SHA256. Module sources under
timing-handoff/engine-ownership/native-module. Build against exact
Wyse stock headers 7.4.0-rc1-2-cachyos-rc using signed Arch
rust 1:1.99.1-1 and LLVM 23.1.3-2, managed sccache. Rustup
same-version compiler is not metadata-compatible with this kernel.
Pinned Cargo validation compiler remains unchanged.

## Remaining qualification

Native host execution must own the still-latched report, both affected
receive enables, the physical engine and remap access, retain residual
history and detect epoch/latch invalidation. The ordinary report route
experiment establishes MCU handler exclusion for that report stream,
not a blanket exclusion guarantee. Host-driven execution and cleanup on
a live latch now returns nonzero physical samples and a complete
fine-estimator result after restoring indexed selection bit 4 (see
the December 10 physical result below). Remaining gates are repeatable
physical operation, timestamp calibration/comparison, complete successful
ranging exchange and production ownership. Stock upload completes in
approximately 12 ms; the successful native diagnostic held the latch
about 177 ms. The special report path and unobserved bank reset mapping
remain unqualified.

## Empty-bank rejection and PCIe page mapping

Two additional leased executions retained the all-zero failure. In
LSRrXC all five samples were read immediately and again 100 us later;
both sets were zero. Initial power 887170, gain 56. Native output
status -2, cause -9 (EmptySamples), cleanup zero, latch acknowledged.
Route restored, 640 snapshots, capture error zero. Elapsed 215.978 ms.

The same run established actual offset addressing through the L2
aperture: with L1 set to 0x18500000 and L2 to 0x830a0000,
BAR 0x135bc4 and 0x135e88 read 0x01800000 and 0x08000000,
respectively, identical to the separate exact-address L2 accesses.

cLQnBw validates the faster stock-kernel diagnostic access backend.
The backend rechecks the above two independent registers on the
current device; only the 0x830a0000 PHY page uses a cached L2 base
and offset, other addresses keep exact mapping. Every access retains
the original route/power/latch guard; every batch restores L1/L2.
Posted writes are flushed by the following guard read and the final
batch verification before remap restoration. This reduced the owned
transaction from approximately 220 ms to 160.507 ms (211 batches,
maximum CPU exclusion 1.311 ms). EmptySamples still occurred,
cleanup and latch acknowledgement succeeded, original route restored,
all 640 snapshots captured without error. Responder count remained
40, so neither additional attempt qualifies a successful exchange.
This proves offset mapping for this PHY page, not all L2 targets.
The generic production MMIO owner has not yet been changed.

Evidence: hostapd-preparation/ap-test-LSRrXC and ap-test-cLQnBw.
LSRrXC native-trace.bin SHA256
be81c6117d7c76fa6571efd01bc674d89baffc0b9a93f23375f348855060473e.
cLQnBw native-trace.bin SHA256
e93f4cdd565a75e089f350f30748145fec6b08c93900b937fb41074c80dd0103.
The adapter source preserves the exact-address and settling variants
as native_probe-before-settle.h and native_probe-settle.h.
The current native_probe.h is the measured page-offset variant.

## Indexed selector strobe correction (2026-12-10)

Recovered the complete archived engine checkpoint 5e9423ae onto
fa26e1c5 (recovery df48c28d). The archived cLQnBw trace showed
coefficient selection already setting bit zero (e.g. 0x08000005),
followed by another write of 0x08000005, then 0x08000004.
The separate set operation therefore did not create a rising
transition after command selection. Firmware selector helper
e00ac346 and pulse helper e00ac588 distinguish the command fields
from the live strobe; stock captures contain both low and high
strobe values. Fixed the selector builders and transaction to
preserve the current strobe on command selection, for both
coefficient and candidate commands, and retain the separate
pulse operations. The model now requires a selected coefficient
and completed strobe sequence before counting an upload, rather
than counting any falling transition. Source 31e1fb1131e8cf14e0ed56e91b259f7b23aec38b.

Validation: 17 focused engine/transaction tests and strict affected
Clippy passed on the campaign pinned nightly-2026-12-03 using
managed sccache. The physical diagnostic module linked/modposted
against Wyse's actual 7.4.0-rc1-2-cachyos-rc headers using the
previously qualified distro Rust toolchain. Compiler stack metadata
maxima: native.o 840 B, wireless_mt7925.o 872 B,
wireless_mac80211.o 1688 B (all below 2048 B).
Module SHA256:
b93de769fad6083ad982ca04907a693214cf04eacbfb17774c0f739e1c146aad.

The strobe correction alone was incomplete; see the subsequent
indexed selection-command correction below. Whether either resolves
the empty-bank failure is not established.
No sixth physical run: root-access preflight could not execute
through the available execution interface. No hardware was leased
or changed in this attempt. Rebuild the diagnostic using
timing-handoff/engine-ownership/native-module/build-native.sh,
with Kbuild's redox-root pointing to the recovered source and
the exact Wyse stock headers; repeat the previous channel-6
host-only route test under an atomic Wyse/Asus lease. Compare
coefficient selector transitions, busy response, and all indexed
samples, then qualify actual corrected timestamps. Do not mark
the issue complete on compilation alone.

### Indexed selection-command bit 4 — corrected 2026-12-10

The original selector helper e00ac346 has a second significant field.
BFOZ a1,a1,5,16 inserts the low 12 index bits at bits 16:5;
BFOZ a2,a2,0,4 is the special zero-MSB form inserting source bit zero
at bit 4 (not a five-bit extract or a strobe operation); BFOZ
a3,a3,1,3 inserts the three command bits at bits 3:1. ANDI -31
preserves the live bit zero while clearing bits 4:1. Both coefficient
callers pass a2=1,a3=2; the indexed candidate caller passes a2=1,a3=5.
Thus the bus write low fields are 0x14/0x15 and 0x1a/0x1b respectively.
The separate e00ac588 set/clear operations read the register anew.

The Andes GCC XAndesperf implementation independently confirms the
special BFOZ form (https://gcc.gnu.org/pipermail/gcc-patches/2025-August/692407.html).
The local Ghidra public instruction definitions agree. Stock captures
nxgow9, DeHZRl, cvYV6l (640 snapshots each) have only low fields
1,4,5,11; bit 4 never appears in those sampled readbacks. Do not equate
that observed readback with the original bus write. Whether bit 4
self-clears or is write-only is not determined by the snapshots.

An RV32 QEMU oracle executes the original standard instructions
e00ac352..e00ac371 directly from e0000000.bin, replacing only the
three BFOZ opcodes with equivalent documented RV32 operations and
relocating MMIO to a local word. All 3296 cases (1568 coefficient
fixture entries and 80 candidate indices, each with a retained low
and high strobe) match corrected write words. Oracle source on Asus:
timing-handoff/engine-ownership/indexed-selector-write.S;
source SHA256 d1207e812ddc92da7258e84ffbac2facba947eaf30e51dfaba8524347550a734;
output SHA256 d51585be33dc3cf77fa536c0992a3e240afa688da2266c1f4b0736c825508c15.
The test model now distinguishes selection writes from sampled
readback, and tests both initial strobe states. Its bit-4-cleared
readback is a model of the observed stock behavior, not independent
proof of the physical trigger mechanism.

18 focused tests and strict affected Clippy passed on the pinned
nightly-2026-12-03 with managed sccache. Physical requalification
requires rebuilding the corrected diagnostic and capturing both bus
writes and readback under the Wyse/Asus lease. At this checkpoint
Wyse is leased to #360 for native association work; no new physical
measurement has been attempted. #378 remains open.

### Corrected diagnostic rebuilt and awaiting local sudo — 2026-12-10

Built checkpoint 3874d291 against the retained exact Wyse stock
7.4.0-rc1-2-cachyos-rc headers on Asus, using the previously qualified
distro Rust and managed sccache. Link/modpost and stack-size gates
passed; stock Kbuild still emits objtool long-symbol and non-allocatable
stack-metadata warnings. Maxima: native 840 B, MT7925 872 B,
mac80211 1688 B. Module SHA256:
48ec241d80d251a9946f5e04439fea2fb52d0ff969f2866618b198c578237db9.

An atomic 15-minute Wyse/Asus lease was acquired, but Asus rejected
sudo -n before the test script started (password required). Both
devices were released. No physical change or result from this attempt.

Interactive handoff on Asus, as jan:
`/home/jan/analysis/mt7925-ftm-20261207/hostapd-preparation/qualify-indexed-command.sh`.
It verifies the exact module digest, authenticates sudo in the
operator's terminal, checks the worker claim, acquires both devices,
runs the existing stock boot/restore and FTM test, and releases
the lease on exit. The single 4.4 MiB test module is retained in
the campaign worker build directory for this handoff; copied headers
and other object files have been removed.

Updated timing-handoff/fine-correction/replay-native-trace.py to
require real indexed bit-4 writes, preserve the immediately observed
strobe, distinguish sampled readback fields from writes, count all
1344 coefficient selections, and report latch acknowledgement,
remap restoration and batch timing. The original RV32 raw-search
oracle is compiled in an automatically removed temporary directory
when replaying a successful result. Regeneration of the 64-search,
287-stage fixture was byte-for-byte identical. The archived cLQnBw
physical trace correctly fails the new selection check (zero
coefficient selections, five unselected samples) and records its
original EmptySamples result with successful acknowledgement and
cleanup. The post-correction hardware path remains to be tested.


### First successful physical native estimator — 2026-12-10

The active #378 claim expired and was recovered on current main
4cebac2b; all five checkpoint commits cherry-picked cleanly to b21db239.
The diagnostic module from 3874d291 was unchanged (SHA256
48ec241d80d251a9946f5e04439fea2fb52d0ff969f2866618b198c578237db9).
Cold-storage root SSH without explicit BatchMode reached Asus. The
first lab attempt associated successfully but stopped before insmod
because the cleaned BPF object was missing; it restored the network.
Rebuilt tmr-check.bpf.o from retained source using Clang BPF target.

Under atomic Wyse/Asus lease r9tybeQX, the existing stock-kernel
diagnostic ran on channel 6, 20 MHz, eight requested frames, host-only
DMA route 0xd001. Capture ap-test-pGISBc:

* Status 1, cause 0, cleanup 0; one pass, three refinement stages.
* Initial power 893954, gain 56; selected corrections 1044, 903, 903.
* Original RV32 replay of all 30 actual indexed words independently
  returns 903, with strength 498307, 728448, 875392 at the three stages.
* Residual 12100; first/second uncalibrated timestamp-lane values
  17963622 and 17411355. These are not a calibrated range measurement.
* All 1344 coefficient selection writes admitted, all 30 candidate
  writes carry bit 4, every selection retains live bit zero. Sampled
  selector readback never contains bit 4. No selection errors.
* 212 batches, 11013 traced accesses, total 176.781 ms; maximum
  CPU exclusion 1.590 ms. One owned latch acknowledged, remap
  failure 0, DMA route saved 0xd803 restored, 640 snapshots,
  capture error 0.
* BPF capture emitted seven records, with no invalid/read/output
  errors. Responder success count remained 40; this is a successful
  physical native PHY estimator transaction, not a complete successful
  ranging burst. Stock driver and normal Asus wireless restored.

The first successful raw candidate prefixes are now a Rust regression
test. Full capture and native-replay.json are retained on Asus under
hostapd-preparation/ap-test-pGISBc. SHA256:
- native-trace.bin 5ac4ead5c3f3b0e6f06f49f1dea099282177e3628c0d58f5b3196646b73a92b0
- native-result.bin 2f804fef004dae8feb1f87227c490984635bbbdd7ea4fc8fa17d4b36f4b153e2
- native-capture.bin a954ad92e5fc2930bdda8cea1f38abe17ec40446a2a42abc239c07ac1a62565f
- snapshots.bin f415b8acf6f4db0ab4d8686d913f619ed65b36d94b5b465f61aa7a940d01f410

The scoped temporary root Git safe.directory entry was removed and
both hardware leases released. #378 remains open for its remaining
physical qualification and production integration gates.


### Complete timestamp-lane arithmetic — 2026-12-10

Native `ftm::correction::TimestampCorrection` now combines the raw
report first lane, selected ordinary or alternate second-lane
counter, signed fine estimate and optional table adjustment. It
returns the 48-bit workspace values and next signed bias without
committing either to a report or implying physical calibration.

An independent RV32 oracle runs e00607da..e0060a70 from original
firmware bytes, with branch relocation, PP16 expansions and Andes
BFOZ/GP/LEA instruction expansions. It intercepts the prospective
lane pair at e00608e0 before the original duplicate-pair gate.
The original DLM image is mapped at 0x02200000; the gate byte,
workspace fields and report bytes are set per synthetic case.
600 cases exercise formats 0/1, both alternate roles, widths 0..2,
modes 0..4, gates 0/1/2, signed fine extrema and sign-zero
rounding, 32/48-bit boundaries and signed bias overflow. The fixture
is the actual oracle output, not computed from Rust.

A non-obvious difference in the alternate positive-fine branch:
e006091c computes a wrapped u32 difference (scaled - offset);
e0060920 shifts it logically right by 30, and e0060924 shifts it
left by two. The result is a zero-extended 34-bit quantity, NOT
a sign-extended offset. Relative to simple signed arithmetic this
can add 2^34 ticks. Negative raw fine, including -1 which scales to
zero, follows the separate subtraction path. Both offsets are
selected by the original role byte: zero 0x23280, nonzero 0x11940.
The optional table branch subtracts T3 with i32 wrap before
sign-extending the new bias and adding unsigned T1 in a wider sum;
T2 adds to the first lane. Only raw gate one enables adjustment.
The production API requires explicit supplied coefficients; it
does not embed the captured table values as defaults. Missing
enabled coefficients or unsupported table row/column return no
correction.

All 600 exact oracle cases match Rust. 48 focused tests (28 base
FTM, 9 engine, 11 transaction) and strict affected Clippy pass
with managed sccache and pinned nightly. The alternate and enabled
table branches are instruction-verified, not physically qualified.
All retained physical captures have table gate zero. No gate
was forced on real hardware. Actual timestamp calibration, the
alternate source's physical semantics and report/session ownership
remain qualification requirements.

- timestamp-correction-oracle.S (Asus timing-handoff): 208126bf6b7d8f6f7403ada98339be9d5e83517c29a7b222803a338f0350aa00

- timestamp-correction-vectors.py (Asus timing-handoff): 09a01028ee3e4fd8c7ca762dde7eeb438c9a580d695a85bf2570e5ac3ce4af9b
- tests/ftm/timestamp-correction.txt: 41345905c92da79bb8a7677a1d8f9cb7b1c91c059a3b2d40eb881c69efa93a58


### Repeatability, latch admission and physical timestamp replay — 2026-12-10

The original corrected module (48ec241d...) repeated successfully in
LF0j6Y: estimate 875, one pass, two stages, 1344 coefficient and 15
candidate selection writes, independent RV32 estimator replay agrees,
175.261 ms duration/1.406 ms max batch, ack 1, remap failure 0, route
restored, native lanes 17832680 and 17280583. JEKpi7 rejected before
engine start (status -7, zero trace): matching frame/vector 237 and
report/selector 236 arrived 3.280211 ms apart, exceeding the old 1 ms
delivery-skew heuristic despite the latch remaining held.

Added native admission::LatchWindow with bounded route/latch lifetime,
unique eligible vector, either arrival order and retained duplicate
counts. The caller must independently verify unchanged physical latch,
device and session/peer identity. The diagnostic uses the same Rust
function under the pair lock; guards the first observed coarse value
and selector until admission, rejects mixed low-counter snapshots,
and uses TimestampCorrection with the captured gate/bias (no invented
table). The 5 ms hold budget is a diagnostic policy, not a physical
measurement timing tolerance. Regression covers JEKpi7's real skew,
deadline, duplicate/foreign/ambiguous vectors and reverse arrival.

Rebuilt module SHA256
df055a7799d402e6f212caf483d377690e2f5c9c8873f2f5bfa28eb926f7e435.
Exact stock kernel link/modpost passed (existing objtool warnings);
stack maxima native 856 B, MT7925 872 B, mac80211 1688 B. All 49 FTM
tests and strict Clippy passed. Two leased runs of the updated module:

- YgnCm0: status 1, cause/cleanup 0, estimate 837, one pass/three
  stages, 184.311 ms / 1.583 ms max batch, 212 batches, 11013 accesses,
  all 1344 coefficient and 30 candidate selections valid, no remap
  failure, ack 1, route restored, capture error 0. Oracle agrees.
  Lanes 18002530 and 17450203; residual 12112.
- xaD3jz: status -8, no engine trace. While RMAC high nibble remained
  f, first coarse value 598946 changed to 694306 in the following
  1.679 ms snapshot; matching frame/report had arrived between those
  snapshots, after the first observation. New guard refused to bind
  a report to the changed counter. This is a safe admission rejection,
  not a failed fine estimator. It does not establish whether the first
  latch was an unrelated report, a stale coarse value, or hardware
  update ordering. Do not silently relax the ownership guard.

Both new attempts restored original route and normal connectivity.
All leases released and scoped root Git trust removed.

The prospective original timestamp function e00607da..e0060a70 was
also executed on the actual retained raw reports, PHY counter/fraction,
fine estimates and table-disabled bias of pGISBc, LF0j6Y and YgnCm0.
Both lanes agree exactly for every admitted physical report.
Native first-minus-second intervals 552267, 552097, 552327 nominal
250 ps ticks (138066.75, 138024.25, 138081.75 ns). A separate stock
control kHNqnA with the same channel, bandwidth, frame count and
monitor setup produced three stable MCU workspace pairs:
(19352422,18800201), (238550747,238094864), (459820472,459364425).
Their intervals were 552221,455883,456047. First stock interval
lies inside the three native intervals; later stock intervals
are in a different exchange phase. These comparisons do NOT measure
range error: different physical exchanges, no four-timestamp
calibrated association, no identical-input stock commit. The live
instruction oracle does verify the original arithmetic on identical
native inputs. Responder success count did not increment in either
native run; production ownership/session integration remains open.

Raw evidence and per-capture native-replay.json/timestamp-oracle.json
under Asus hostapd-preparation. Diagnostic sources under
timing-handoff/engine-ownership/native-module.

- native.rs: d4fa7e4d2a3850763ca8067239c1ff5bb11035c44b0250eb1265ea51b8f955c3

- native_probe.h: 957447a6a4fd2a244b1a35f81e42387e6f3a25e94d735ae1132e63b0f308dc24

- capture.c: 6cb7ab3da861f02e8fe110f4c7114afff24383aaaf55d4223e474b9d050fb075
- LF0j6Y/snapshots.bin: e8ebf09573328f12d588a28973612cf0ffb18aec43c2312b16d3c5f568009255
- LF0j6Y/native-trace.bin: f55884b23c04af7ecff8d8b44e94cf23f10e8144e143f37f5cf77495f3c3dd6c
- LF0j6Y/native-result.bin: 5959ec11f0adc96f2badc9242465c14612b1f37576cc205c2ccccca9ffa4d0b2
- LF0j6Y/native-capture.bin: 86da90fa4c86e0d40879e00119095284c360e7c036e4dfdf96a1b455c30e73ad
- LF0j6Y/timestamp-oracle.json: 18afab6b4fe72e205c637045013f9376d200332b97e6ef6fd58903889318ea20
- JEKpi7/snapshots.bin: 0f9235374ea5cbeb50dcff636aee555b78ec105dfcfac8d5751fdb30e096e4fc
- JEKpi7/native-trace.bin: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- JEKpi7/native-result.bin: 20c4b7e7c379ca546059db194c15ef2189513c37cf8bd76852ceb7aec3e6b398
- JEKpi7/native-capture.bin: 5d89f056865052bcb89c910d2d62872e029fb273c3db03f8968a52a41593c1b5
- kHNqnA/snapshots.bin: b698f75e0102eddad446f178d113501087684572b7452617b4aca4df8238f77c
- YgnCm0/snapshots.bin: 0a628224789e357d989f314a3a8f288f424283819a94b8a3954a4742eaa16c54
- YgnCm0/native-trace.bin: 4c210c0100e9ebc95a653b73154a700592334ae8b3bbebaf787ee284c1cbd8da
- YgnCm0/native-result.bin: 0e5572ffaf1dce6bba948ff719baf227d34f37d496b9eb95034fd3534130432b
- YgnCm0/native-capture.bin: 483c8c4f0e096bf8725180da0adf759bc6aef33a6251c7fc1d16aad91c74703b
- YgnCm0/timestamp-oracle.json: d4416f07b2af80bf2aaa394041a0e2da0de32f176c656fed08c782849df839af
- xaD3jz/snapshots.bin: 2dae69aa70f80bf0bb57f46ecc4a8ed79f602e8d1f2d1bca7039d32d85d52b3f
- xaD3jz/native-trace.bin: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- xaD3jz/native-result.bin: a5758252c8c9a57fe244cdefb78c953e9739396701e6c82da1ddcad5f19d4229
- xaD3jz/native-capture.bin: 5d89f056865052bcb89c910d2d62872e029fb273c3db03f8968a52a41593c1b5


### Coherent latch capture and reproduced status-read race — 2026-12-10

xaD3jz contained an asserted *late* RMAC status alongside a prior
exchange's PHY words. In the diagnostic the status was sampled after
all timing and engine-register reads; a report can assert in this
interval, independently of host CPU exclusion. Merely accepting a
changed coarse counter would weaken ownership.

Added admission::coherent_phy_snapshot, requiring an asserted RMAC
latch on both sides of two identical complete PHY reads (all seven
timing words and width). Diagnostic captures route and status before
the first PHY read and again after the repeated read, keeps the
existing late status, coarse and selector guard, and performs no
admission or acknowledgement on incoherent data. First coherent
snapshot anchors the unchanged-latch check. Expanded raw record from
112 to 124 words, preserving original offsets: 112/113 bracket RMAC,
114/123 bracket DMA, 115..122 second PHY read (zero if skipped).
This addresses torn reads, not arbitrary future hardware ABA or
production session ownership.

Rebuilt module SHA256
0eb79aa3ac6946772070584f6369f0d42a9050b2a8798d696b267f5eec85d928.
Exact stock kernel link/modpost passed; prior objtool warnings remain.
Native/MT7925/mac80211 max frames 856/872/1688 B. Two new atomic
Wyse/Asus-leased runs, both successful with cleanup, latch ack,
remap and route restoration:

- BG5xoG: estimate 822, one pass/two stages, 176.708 ms,
  max batch 1.304 ms, 10939 accesses, 1344 coefficient and
  15 candidate selections, lanes 17866722/17314592, interval 552130.
- 9a2dCo: estimate 1044, one pass/two stages, 179.097 ms,
  max batch 1.542 ms, 10939 accesses, 1344 coefficient and
  15 candidate selections, lanes 17859172/17307015, interval 552157.
  The actual previously hypothesized race was reproduced: first record
  starts at 829721428595 ns, bracket status e0d34d34/e0d34d34,
  late status f0d34d34, stale coarse 597984, route d001 throughout.
  No ack or engine admission. Following record starts 1773417 ns later,
  bracket status f0d34d34/f0d34d34, two identical PHY inputs with
  coarse 693344; admitted and completed. This is direct evidence
  of late-status/old-register association and successful correction.

Both fine-estimator and prospective timestamp instruction oracles
match all actual admitted inputs exactly (five total successful
physical captures now). Separate stock first interval 552221 ticks
remains within native range 552097..552327. Not a calibrated
four-timestamp ranging result. Responder success count remained 41;
the native diagnostic still holds one report around 177 ms, longer
than the observed inter-frame period. Multi-report ownership,
throughput and full exchange integration remain open. No leases
retained; both devices restored and scoped root Git trust removed.

- BG5xoG/snapshots.bin: 164dbd9da27140bdaae704d1a843fbbfb1df0813cbe03412a2853e61d0a6849c
- BG5xoG/native-trace.bin: c661953f5a6b054f74efd0c31a9d1967f17ee59208e51f576b01073dcf3ff350
- BG5xoG/native-result.bin: f6596c4b5af7abfebf7a2eff8c2b9c0b84e5c113a4ffe075fc8f852ea8aa41a1
- BG5xoG/native-capture.bin: f36f994a553ca975bf21b38f4742a8dab9aef51466ee9bda4946d86763b40df5
- BG5xoG/native-replay.json: 8ce1c114f379e654515487f840a12c87fb2d3c1b4d3b577e5660412cfa2dceea
- BG5xoG/timestamp-oracle.json: 31b960cdc81693d92a5d7baa802e707c260e16df88f37644c686f459d286f37b
- 9a2dCo/snapshots.bin: 97fcad2e07c7511ac03a71a17384ea6f67107436e112ee20b9e01e65255b287d
- 9a2dCo/native-trace.bin: dfc81d4f0346fb708444061950f78586531a7a8c4a98991eb9628079d8ae403f
- 9a2dCo/native-result.bin: 8e3663e428e749a46d1f1528d05dabafb94c9d638bb7f82a392fd446296488dc
- 9a2dCo/native-capture.bin: dbee8bb85c89ae16c3d7b4b3ac232e9d0f1a63d3e22ee8502874d0a86c9f69b1
- 9a2dCo/native-replay.json: 61e7c08d40e7b9341a32a78128d6718c0b83ae057d20afe72b3386381b43338e
- 9a2dCo/timestamp-oracle.json: b840208de65878ea382b55e51e5aba3542dd2d5e5d6e7b17af9a5555c39d6952
- native.rs: f35b37bdb27d42e0c11b89b74fc52c8e804fb4eb7ee375f96362664e331fb2c0
- native_probe.h: bc9bc02e707d6b3167c7404473585390141bf5fee887a82d9d256eb863f1924f
- capture.c: eef3b3e669db2457cd79b92f16174b16f9c098c66ded6151de4eb540bf3ecb2d


### Physical service-time profiling — 2026-12-10

Measured inclusive nanosecond accumulators in the diagnostic for
read/write, guard, map, verify, delay, stop_machine batch and ACK.
Instrumentation performs no additional device accesses, but timestamp
collection changes wall-clock timing. Profiled module SHA256
772c1cf447109a50ca6d423305a4f3675b9d0a82725d7876f25c8c5c776874b3.

| Metric | M4rBS5, 32 units | 4qYiQi, 64 units |
|---|---:|---:|
| Total service ms | 270.616 | 246.833 |
| Batches | 212 | 106 |
| Maximum CPU exclusion ms | 1.736 | 2.911 |
| Guard count | 11440 | 11228 |
| Guard inclusive ms | 193.619 | 190.488 |
| Read count | 6884 | 6884 |
| Read inclusive ms | 183.306 | 182.854 |
| Write count | 4129 | 4129 |
| Write inclusive ms | 30.515 | 30.509 |
| Map inclusive ms | 8.145 | 4.281 |
| Full verify count | 427 | 215 |
| Full verify inclusive ms | 19.610 | 9.974 |
| Delay count | 2723 | 2723 |
| Delay ms | 5.681 | 5.682 |
| Inside batch ms | 262.414 | 240.206 |
| Stop-machine overhead ms | 8.172 | 6.619 |

Guard and map timers are nested inside other inclusive timers; do not
sum those columns. Guard costs roughly 72% of the profiled 32-unit
measurement (17 us average), including two PCIe reads of DMA route
and RMAC latch per guard. Doubling batch size reduced scheduling
overhead only modestly and raised maximum CPU exclusion. Keep 32
as the normal diagnostic default; do not remove per-access checks
without establishing an equivalent ownership mechanism.

Both profiled runs succeeded, ack/cleanup/remap/route good, 11013
traced accesses, one pass/three stages, estimates 826 and 865.
Original RV32 fine and timestamp replay matches exactly on both;
local intervals 552327 and 552297 nominal ticks. Profiling now
opt-in via native_profiling=1; bounded batch parameter 32/64 units.
run-native-engine-stock.sh accepts units and profiling arguments
(default 32 0). Rebuilt opt-in module SHA256
b2cfc1440815dd5d9ca2bc6013d8801543a00e119152e0a8beea5b83535cf2f5;
profile-disabled physical run 5pgeyv succeeded, 768 raw fine,
seven stages, 215 batches, 190.642 ms / 2.027 ms max batch,
11444 accesses, 140 candidate words, ack/cleanup/remap/route good,
no profile blob. Original RV32 fine and both lanes exact, interval
552172. All eight successful physical captures now have original
arithmetic agreement. The measured normal report service remains
too slow for consecutive 25.5 ms burst arrivals.

Continuous-exclusive Rust measure() no longer revalidates the
full report receipt at every single work unit: it drives the
existing bounded-poll transaction without artificial batch
boundaries. Per-access EngineIo ownership contract and resumable
advance() verification are unchanged. This improves the
continuous-exclusive API, not the current stop_machine diagnostic.
All 51 focused tests and strict Clippy pass; stack maxima 856,
872, 1688 B. Exact stock kernel Kbuild link passed.

Next concrete opportunity: independent inspection of all eight
successful native traces finds 32578 selector reads after an
initial write; EVERY one matches the previous write with command
bit 4 cleared. Eight initial reads are not predicted. Approximately
4000 reads per report plus their guards could be eliminated by
a verified transaction-scoped selector shadow; physical register
semantics and revocation behavior must be qualified before making
it a production default. Do not elide the initial read, cache
the candidate data/busy status, or reuse a shadow across owners.
Profile establishes host PCIe latency as dominant, not Rust
arithmetic or scheduling. No full native ranging success yet.

All leases released, original connections/routes restored and
scoped root Git trust removed. Evidence hashes:
- M4rBS5/snapshots.bin: 2916851b16a4f35e07ba8d3a97028dfd87fcf272cb80ed9c899eb37cff6669f0
- M4rBS5/native-trace.bin: 942db76467ff1e04f038c8330902ec6ff70db0e37b202b89da60b85124518731
- M4rBS5/native-result.bin: 1d20497479d0aeffb4baea6542250a2d0acd5d4da26c4ff0c4d56440c7c2be7d
- M4rBS5/native-profile.bin: a31ee0e412e0a808ffb15409efa54aa724e60d329fdbf9e75a0d74fe47d19c0f
- M4rBS5/profile.json: 54a3491930281aeb8f5a9cd47f209013c48272a072547d17014cb8ed91646e80
- M4rBS5/native-replay.json: 61ec60faae0f5c23c9029726f7476fee349a673d7b3339b6e8acf57b6df4d8ac
- M4rBS5/timestamp-oracle.json: ab4d01b5e12e194d7f7d54de455b69cdfca452c488b261d6bbf42cc6cb826cee
- 4qYiQi/snapshots.bin: 2a9c58e9dac6c8d795fc09c54e5791093de61deec9744007de2233b09798e457
- 4qYiQi/native-trace.bin: 4fe4e65b63c63dc15b9175ddc85efd8696a25804e2b9f36f503b86bcfc8d0a8b
- 4qYiQi/native-result.bin: 5bc76cb7f655424aea782b3fa2d18b1fc13d0abb2c841fafb42d010c259338d9
- 4qYiQi/native-profile.bin: 8bb29507acdcf60746aa33443890001f98110cafc8f25d5c820a8b857f9c2b44
- 4qYiQi/profile.json: 976d27d2d3d0006d0498d30d5144cdacfc5072eada650e640532104ca0b25bb4
- 4qYiQi/native-replay.json: 2587ea97e9e901b1ec90c13bad58c9cfb59c549832e377a6feb8414b28086b34
- 4qYiQi/timestamp-oracle.json: a2ae4ab4d5654611bf7a1f99bf24fe8c9dbcbb965e55042c79e079b2821a78a5
- 5pgeyv/snapshots.bin: 45205fd86d6d018f6837004006863edc26943d0e13bf9333dc66499ce7a95c26
- 5pgeyv/native-trace.bin: 27648687897b3e3592dab93cf17bbea4b0d17640e4642872109b6c98eab26d62
- 5pgeyv/native-result.bin: c6333125ba0b0cfb3b6475b14f41f7fb2f30e1c7f85319f31c4dc69ad9f4d8ac
- 5pgeyv/native-replay.json: 742dc5564d084561e62cbe61b959111c207c38aff74da64ed1c5d6a4b038e0b6
- 5pgeyv/timestamp-oracle.json: 4cd9880868450946d593ed9de0a2cb8328d74b5ff0598f94cc0d1c4c922334d0
- native.rs: f35b37bdb27d42e0c11b89b74fc52c8e804fb4eb7ee375f96362664e331fb2c0
- native_probe.h: ef67a6eed4cbc2f4216fd96b7ce34f0027aab698df1ebd66c3dde40394bd4289
- capture.c: 94a9f8e8304869485f138b6b9bb226366626a0bfe43b60b7495ecb7b4e45d45c


### Verified batch-local selector shadow — 2026-12-10

EngineIo explicitly advertises SelectorReadback::Live or
CommandBitCleared for the actual owned silicon. The latter is a
capability, not an unconditional assumption. Transaction reads
the selector physically initially; after successful indexed writes,
it predicts only that selector's readback (value with bit 4 cleared).
Every shadow interval ends with a real comparison before another
register write or batch/transaction completion. No prediction
survives a batch, failed selector write or cleanup after failure.
Actual writes, other register reads, delays and per-access platform
guards remain unchanged. A mismatch raises SelectorChanged, forces
physical reads for cleanup and invalidates residual history.
Tests compare complete write logs, sample reads, waits, results,
and history with ordinary live execution and inject a divergent
physical readback. 53 focused tests and strict Clippy passed.

Diagnostic native_selector_shadow parameter defaults off; opt-in is
run-native-engine-stock.sh 32 0 1 (units, profiling, shadow).
Trace replay distinguishes physically observed selector reads from
inferred predecessor values only when the capture explicitly records
shadow enabled. Every physical selector read is compared to the prior
write except the initial read. Rebuilt exact stock-kernel module
SHA256 c29037771018107b486dfa264b80839d803bcf0dca88b0d93e578b1d13b0099e.
Modpost/BTF and 2048-byte stack gate passed; native/MT7925/mac80211
max frames 856/872/1688 bytes.

Three leased runs of this same module:
| Metric | fynnj9 (live) | bpGhyz (shadow) | 0YbbZU (shadow/profiled) |
|---|---:|---:|---:|
| Fine estimate | 876 | 1076 | 1048 |
| Stages | 3 | 2 | 2 |
| Service ms | 197.858 | 150.528 | 229.330 |
| Batches | 212 | 212 | 212 |
| Max batch ms | 1.681 | 1.181 | 1.617 |
| Physical selector reads | 4065 | 428 | 428 |
| Inferred selector reads | 0 | 3835 | 3835 |
| Actual traced accesses | 11013 | 7318 | 7318 |
| Local interval ticks | 552288 | 552132 | 552154 |

All three results and both timestamp lanes match the original RV32
oracle on actual captured inputs, with latch ACK, cleanup, remap
and route restoration successful. The two shadow runs have no
observed readback mismatch. 1344 coefficient selections unchanged.
Different search depths make the timing comparison approximate;
the unprofiled same-module run pair shows 23.9% lower service
time and 89.5% fewer physical selector reads. The test model
confirms identical physical writes under identical input.

Profiled shadow run 0YbbZU: 3212 actual reads / 4106 writes,
7745 guard calls costing 164.923 ms inclusive (~72%), 427 full
verifications costing 19.557 ms, 2709 delays costing 5.666 ms,
220.399 ms inside batches and 8.901 ms stop-machine overhead.
The guard remains dominant. The 150.5 ms normal service time
is still much longer than the observed 25.5 ms burst interval.
Investigate production exclusive lifecycle/PHY ownership and
coefficient upload amortization with direct hardware evidence
rather than remove ownership checks on stock driver. No complete
native ranging exchange; eleven successful physical estimator
captures now verified. All leases released, original connection
and route restored, scoped root Git trust removed.

Evidence:
- fynnj9/snapshots.bin: 38e395abe6557177f2c03254d1293999625eb9f2e4ebacb05f307d0b282dddbd
- fynnj9/native-trace.bin: 1b34829d965f18510254fc4549e76fd0e49a51d806d4a1c317886d0a8aca2d4d
- fynnj9/native-result.bin: cfee3a04ed08aae69ee88e5856583f7ddc8d74ec99645caed601dce9fa66aa09
- fynnj9/selector-shadow.txt: 9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa
- fynnj9/native-replay.json: badaf6960a9bd7ce2d74b77ee60a65a9472b0278a4dc594467a09f846f3e9456
- fynnj9/timestamp-oracle.json: a11483350866bd35edeae40546c8b0a652d0fcba194a408482f2a42bdb0cdc1f
- bpGhyz/snapshots.bin: 8797ae53837f1c30cf33fc2e48525c479e55071f8fa7820610841bca27d6a1ca
- bpGhyz/native-trace.bin: 6ddf69d323cdfc59ea93afccad44ef628572a56600c069de360bb9c23160c1d5
- bpGhyz/native-result.bin: 4af5aae3ac877a2dd20fe5e405649a29a00444ae11c7f7f2bff28c6a3c45945f
- bpGhyz/selector-shadow.txt: 4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865
- bpGhyz/native-replay.json: 88761a3b9405370b1652c2040a5350fcc1d2d9be9eb85a5690b993640ebcc4f8
- bpGhyz/timestamp-oracle.json: ff96c816fc1750fc93349bcd03bb16aafe4737209e91143d0bee09654d68647e
- 0YbbZU/snapshots.bin: b6919a1b6ed7492011bcce386615db9aec4495416183c8ce426b1ae74644a77b
- 0YbbZU/native-trace.bin: b00b0defc5873f55c3a7148f7ae36b3d77df42a848ac8390987e4f6a23cf9a81
- 0YbbZU/native-result.bin: 89eda19f4104770bbef3b5df1f066b8bf93fb676c0bd943e20ebcf55df6a6e92
- 0YbbZU/native-profile.bin: 95e017e941065995f4d71ac6e224b6c8248255ed91c2073031fd189818d27693
- 0YbbZU/profile.json: ee05cddeed8bea03f5f09d684ba4d46d5596bc16c6c62636f1fdd6bbfd8ca51e
- 0YbbZU/selector-shadow.txt: 4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865
- 0YbbZU/native-replay.json: 8e3c1d9ad80d2d8a76d54cb5538009d60e3c831b0399fd77c3e7f4bcf6a4f49a
- 0YbbZU/timestamp-oracle.json: 20271ff26dd519a2fdb9d2c3f44f37218648ebb58d2d80688949dae4ed52c382
- native.rs: eb43d4e11e1f1a7bbd7c00a761285ccef408098f2271749b28ec87ed689e0c68
- native_probe.h: 21ca19b7592f6647159cb4aafc39c7fe0f6bf3986cf45490fde9f4bea6de7172
- capture.c: 94a9f8e8304869485f138b6b9bb226366626a0bfe43b60b7495ecb7b4e45d45c
- replay-native-trace.py: db8e210f5a0f7b42d6ab2f6b344200962a2250848e372e4084237c6796070fcc


### Same-held-latch coefficient residency experiment — 2026-12-10

The original five differential rows are invariant; the final 224
coefficients are either normal or negated. CoefficientImage names
the exact complete RAM image, not just width/primary. EngineIo
must explicitly establish residency after preparation; unknown or
different image requires a full upload. A prior upload alone does
not establish RAM retention. The model tests exact image match,
fresh candidate reads and full reload on mismatch. 54 focused
tests and strict Clippy passed.

Lab repeat mode deliberately holds the same report through complete
first transaction cleanup, then repeats the same input and original
residual before ACK. Mode 1 reloads the full image; mode 2 tests
residency by omitting the upload only for the matching image. No
cross-report reuse implied. Module SHA256
aeb94fad747e9e737f32c493d5034ab906e7d91e19b9b99f743396413c5faba0;
exact stock kernel link and 2 KiB gate passed, native/MT7925/mac80211
max frames 856/872/1688 bytes.

| Capture / transaction | Coefficients | Stages | Initial power | Fine | Duration ms |
|---|---:|---:|---:|---:|---:|
| FvcPkk first | 1344 | 5 | 891764 | 671 | 158.234114 |
| FvcPkk repeat reload | 1344 | 1 | 1141504 | 1244 | 156.013851 |
| VKuk98 first | 1344 | 5 | 882118 | 578 | 159.205487 |
| VKuk98 repeat resident | 0 | 1 | 1127616 | 1156 | 1.704923 |

First five raw candidate words match exactly between first and
repeat in EACH capture, including the no-upload run. Initial
power differs after repetition even with full reload; repeated
fine estimate differs because convergence sees a changed initial
power, not demonstrated coefficient corruption. Original RV32
fine and both timestamp lanes match all four actual captured
inputs. Latch identity, route, original input and residual remain
the same within each pair; first transaction deliberately does
not acknowledge, second does. No remap or cleanup failure.
Retained run has one batch, 129 physical accesses, max batch
1.689361 ms. Original control repeat 7269 accesses, 211 batches.
This qualifies reuse through the tested disable/reset/prepare
sequence on the SAME held latch; it is not evidence that RAM
survives ACK, future frames, device recovery or an RF reconfiguration.
No complete native calibrated burst. Next test new-report
retention under the same exclusive route epoch. Both leases
released and original routes restored.

- FvcPkk/snapshots.bin: 29aab725ff91bdea13f52737c3f7c9573116d16e28690727e937f3bafcde1333
- FvcPkk/repeat-mode.txt: 4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865
- FvcPkk/repeat-first-capture.bin: 4bab80a3516e99ba30ddf92f523eb5778c5adedc420d5573f30fad173070055a
- FvcPkk/repeat-first-result.bin: fad8f53be1692f958d7bedd9d888e6ffb448677c906fcb7c49731451011b2452
- FvcPkk/repeat-first-trace.bin: dd0c23beba5e4a3063a4890b823e50ed09eec60ca45ae25d9eba2a4c45cbb2ef
- FvcPkk/repeat-first-replay.json: 7bac3fa481745282334e0ce4f756dfb408d05773745f4ced6e7d425080b81774
- FvcPkk/repeat-first-timestamp-oracle.json: bd09856e9505853270e414155dca7089910ca2f7cefcc3aad49c25e792d7b187
- FvcPkk/native-capture.bin: 8a3f79b71af3c104fcf0cb9ab93bde4ff2189e32ec2c0268a8a67d2946ca16f0
- FvcPkk/native-result.bin: 564c5bb98c50032474fbbcc60c7ed9f2e5b67a09157f5b0870d0baddaf40e103
- FvcPkk/native-trace.bin: 770d66bc8728235695b08c473d1e448d287aed34dac955262f70d663cd9f9d42
- FvcPkk/native-replay.json: 4698bd863613e4b60c4ad38013768abf4f7c1981ab9e3ce9db28f94a8625791d
- FvcPkk/native-timestamp-oracle.json: d1e9d1d70d9dc2f6f78c9338ee2413da84136d3365f612c0111762a8339d8160
- VKuk98/snapshots.bin: b79f6ea9f72962d352d01ddeb7b4763c5f767edcde4e147097e428c4672a5cae
- VKuk98/repeat-mode.txt: 53c234e5e8472b6ac51c1ae1cab3fe06fad053beb8ebfd8977b010655bfdd3c3
- VKuk98/repeat-first-capture.bin: 0b35e2acdcb65f2fa6f2493fc001762f3a5a3ad3824b1681be00f47751c4a0e7
- VKuk98/repeat-first-result.bin: 4febc12428d0590efdeef5096e98e35bb03e8071176db4856f15fe0c747dbeba
- VKuk98/repeat-first-trace.bin: 68dae7dd12d21657e7a93850d90a7813fdfb60e6aea159fe2486c4f4276a2ed6
- VKuk98/repeat-first-replay.json: de2c4cd7195156ed7b1f7357b2f0cad63fbd3658d47605eaed08bd7cca2eeefa
- VKuk98/repeat-first-timestamp-oracle.json: 7a36d5e5f5c0f05bea6de69a0d208e712ac12e270d37ebb5f96c395d2f3adf77
- VKuk98/native-capture.bin: 22c5eb977d51f813d66da6bf8b546f752f38cdc997b7d0432bf6d92e35572afd
- VKuk98/native-result.bin: d9e5e602875157de29aebd8b70dfff8742975345463add0501270ecaa2826ac0
- VKuk98/native-trace.bin: 1317f9b37f7c59b3c92cefe0433db20533fea4bdd9f81417b087c301a99ffe92
- VKuk98/native-replay.json: 37073931eed6739fa9a107cd3d5aa14a57ceb44aea729eb2c6c7450719f61a26
- VKuk98/native-timestamp-oracle.json: f56414501d2bded38089f6fd36a47fca3d2162f1bebda765c0a1b72c5a5b247b
- native.rs: 5136bd45a079331d365286426cad9070b92fe0f7fe70eed8057043ff449723fb
- native_probe.h: a5cf0d15ac70693f08a13eeb4f401d9e3da107045ab71391c5a9a5b787ab5927
- capture.c: 825e6f51f8679a825e6c53660fdcdc26297d9b4eaa3c00a0a45cf37236ca264d


### Cross-report admission and delayed-ACK isolation — 2026-12-10

Extended the lab diagnostic with a two-independent-report mode:
mode 3 tries matching resident image, mode 4 is full reload control.
First report completes and acknowledges, then new admission window
clears prior frame/report candidates, requires a new coherent latch,
increments report serial in the same route epoch, and retains the
completed residual history. This does not yet qualify cross-report
RAM retention. Module SHA256
adcb9e8fd9a26f00c054114e1087ac0a402f9a79543c2b21f64dd70b4b60333f;
exact kernel build and stack maxima 856/872/1688 B.

OIX39O, 16 requested frames, reload-control mode: first report
840 fine, four stages, 154.369 ms, 1344 coefficient writes.
OQ6xsQ, 31 requested frames, resident mode: first report 580 fine,
six stages, 157.846 ms, 1344 coefficient writes. Both first
transactions match original RV32 fine and both lanes, acknowledge
and restore successfully; later result/capture/trace completely
empty, not a second transaction failure. Each BPF stream contained
one timing report and six frames total (first paired plus five
during the hold). After ACK, coarse counter kept changing but
RMAC stayed idle e0d34d34, route d001. Physical bank enable and
logical mode fields returned exactly to pre-measurement idle values.
No additional report arrived despite longer requested burst.
Replay --first-repeat --first-only validates first result without
claiming cross-report success.

To distinguish a long hold from engine register side effects, ran
identical 16-frame 255-delta host-only controls without any estimator
writes (native_measure=0), with optional 160 ms first-latch delay.
Module SHA256
165da6f053525cad92fbedc0a7f290664c90d498062374448465f8b19f465771.
Same bracketed PHY coherency and route checks; no changes except
the original route and acknowledgement. Hold bounded <=200 ms.

| Capture | First hold | Timing reports | Frames | ACKs |
|---|---:|---:|---:|---:|
| Sgsyxy | prompt | 6 | 6 | 6 |
| U1sNQm | 160.221 ms | 1 | 6 | 1 |

Prompt control ACKs occurred at 0,25.629,54.711,82.607,110.842,
136.824 ms relative to first late asserted snapshot. Delayed control
frames occurred at 1.206,27.643,58.174,84.434,110.470,135.336 ms;
only first timing report, one ACK at 160.221 ms. Both captures had
no capture errors, BPF invalid/read/output errors zero, route and
normal connection restored. This reproduces the lost-report
behavior with **no estimator writes**: long initial hold is
sufficient to suppress subsequent report delivery in the tested
exchange. Neither control achieved all 16 requested frames; do
not infer the exact firmware/peer timeout mechanism from counts.
A 31-frame request does not cure the cold-upload hold.

Next: qualify coefficient preload in a separately established
exclusive PHY lifecycle or an initial warm-up exchange, before
the actual measurement burst. Cannot assume idle PHY ownership
from route bit alone, nor treat same-latch retention as proof of
retention across ACK/reconfiguration. All hardware leases released,
root scoped Git trust removed. No full calibrated four-timestamp
range yet. Reproduction sources and capture hashes:

- OIX39O/snapshots.bin: 8c7a96108cb6ea89f6f9395d695631ad5272147c2cb1758fb36655c67e2f8a5e
- OIX39O/host-rxd.bin: 414aac0a38cd2fe757324f5a468922a1cec0d1e902f1052bae28541268862f77
- OIX39O/repeat-mode.txt: 7de1555df0c2700329e815b93b32c571c3ea54dc967b89e81ab73b9972b72d1d
- OIX39O/repeat-first-capture.bin: 209f5a515df02ef47c29e773cd107c83339a8d52e9453cfdc9ef6fa252670561
- OIX39O/repeat-first-result.bin: d1b1cf6a4e88bbf885a63d18c691756c2e69e7351d17063407ad2b42c51b1014
- OIX39O/repeat-first-trace.bin: 28e97e6f04c4de22d57ed83f449ebdcf3f8f1ce17099f76ab9f9d9c1b7ed5cd9
- OIX39O/repeat-first-replay.json: c8bb2ba68a10b1eaa66583833fa6f7f7bbbcffb294e9bd117e6b21a2855a9ef0
- OIX39O/repeat-first-timestamp-oracle.json: af3576289c289db4d12789c243a83848f0eb3eea7f8bc42c147905ef5960303f
- OIX39O/native-capture.bin: 5d89f056865052bcb89c910d2d62872e029fb273c3db03f8968a52a41593c1b5
- OIX39O/native-result.bin: 17b0761f87b081d5cf10757ccc89f12be355c70e2e29df288b65b30710dcbcd1
- OIX39O/native-trace.bin: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- OQ6xsQ/snapshots.bin: 7e44db7e2f9011e1ba8e9ecffeb569c45744acd5619e9530d7b845e6bd9f7d5c
- OQ6xsQ/host-rxd.bin: 3df23743dc323e0c8f117af23c1566000ea513b57dce23f6f3977910f1612534
- OQ6xsQ/repeat-mode.txt: 1121cfccd5913f0a63fec40a6ffd44ea64f9dc135c66634ba001d10bcf4302a2
- OQ6xsQ/repeat-first-capture.bin: e708191aea39c2c9c4bd181b4c5473724e0c53e182df24969434e21574a57355
- OQ6xsQ/repeat-first-result.bin: 4170975f5214a2ce89c58f51a72563ef3aa6d288881df4749f28e340595f688d
- OQ6xsQ/repeat-first-trace.bin: 02d1037e74bf62e890cf00ae865ee4602ce64eb8a7806f1ad267502891310613
- OQ6xsQ/repeat-first-replay.json: e0a7de053036de4d02b9c0e10631853ca23e248957cbd937e50e4e1e13257c09
- OQ6xsQ/repeat-first-timestamp-oracle.json: aa3aca4a53cdbccd0483a878b1844ecd6b95530c88907c4c432a2d66792ffbd4
- OQ6xsQ/native-capture.bin: 5d89f056865052bcb89c910d2d62872e029fb273c3db03f8968a52a41593c1b5
- OQ6xsQ/native-result.bin: 17b0761f87b081d5cf10757ccc89f12be355c70e2e29df288b65b30710dcbcd1
- OQ6xsQ/native-trace.bin: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- Sgsyxy/snapshots.bin: 8aec41504580c367919ab9b55fd209fac8f5a6cd3274c5ac774312b881a67f93
- Sgsyxy/host-rxd.bin: b5808cc3b66fe46431d646fe2b09fe1e2e8af316246af3ac140869c54a7c6412
- Sgsyxy/hold-ms.txt: 9a271f2a916b0b6ee6cecb2426f0b3206ef074578be55d9bc94f6f3fe3ab86aa
- U1sNQm/snapshots.bin: eceee677cf7c9d731c806815df5510e8586df4016ba108bb71f4bb84cc29dda6
- U1sNQm/host-rxd.bin: 858a4c6b748fdafcd262da9595e709d00d47e833b29c620a1a8ed3876cce6b03
- U1sNQm/hold-ms.txt: 1cb3ae0c7cf44aff95d12f73a367a8a51aedeb2a2a4deb4f0c4cb72d5845d2f5
- native.rs: 5136bd45a079331d365286426cad9070b92fe0f7fe70eed8057043ff449723fb
- native_probe.h: d918ffd8aa01333e93d9be99868c2c735eff572e4f941430d685d22e143ea870
- capture.c: 1d903425f1fad2c700b5d2cdc8dffd1e376025487963cdc29f80a92d899a8cf4


### Independent warm-up and complete native physical report burst — 2026-12-10

Warm-up modes 5/6 execute a separate one-frame request under
the existing stock-driver mutex and device/runtime-PM ownership.
The warm-up latch is fully measured and acknowledged, its route
restored and exchange retired. Verify idle state/selector before
and after a fresh baseline capture and unchanged associated BSSID.
The next command acquires a fresh host-only DMA route epoch.
Residual scratch is read from the new physical snapshot rather than
carried across independent exchanges. Coefficient retention across
the intervening MCU-controlled period is the experimental variable.

Exact kernel module SHA256
779af68d63bea5ed796d8f0f03ab737fa75588e6857c6131a60da97b07b5b986.

| Capture | Warm-up ms | Fresh first report ms | Uploads on fresh report | Fresh reports/ACKs |
|---|---:|---:|---:|---:|
| UUvYiO retained | 159.441 | 3.457 | 0 | 6/6 |
| 1IU9io reload | 155.483 | 159.694 | 1344 | 1/1 |

In these controls only the fresh first report executes the native
estimator; the remaining delivered reports are promptly acknowledged
without measuring. Both warm-up and both fresh estimates and
timestamp pairs independently match original RV32. Fresh report
identity and route epoch differ from warm-up. The same-image
hypothesis survives the tested ACK, retirement and new exchange
setup. Both responder success counters incremented once, which
includes the warm-up and does not separately prove burst completion.

Mode 7 extends this to every fresh admitted report. A bounded trace
and receipt buffer retains original per-report PHY/report identity,
result, timings and actual MMIO trace. The next report has a fresh
candidate-admission interval, serial and retained residual within
the same route epoch. No shadow or coefficient image is inferred
from an unrelated report. Admission failure stops the diagnostic;
measurement failure or incomplete cleanup cannot establish residency.
The diagnostic explicitly opts in to the tested image-retention
hypothesis; this is not a general production lifecycle guarantee.

Module SHA256
5b0c8ebce8c2ea844a85e0866cbd4da8d1fc126e0a17fa73a207ec8fec3bf24a.
Exact stock-kernel link and 2048-byte stack gate passed; native,
MT7925 and mac80211 maximum stack frames 856/872/1688 bytes.

NZPjJa: warm-up estimate 903, 4 stages, 157.913 ms, 1344
coefficients. The separate 8-requested-frame exchange delivered
six frames, including a terminal dialog-zero frame, and six timing
reports, all measured natively with zero coefficient reloads:

| Dialog | Follow-up | RXV | Report selector | Fine | Stages | Service ms | Local interval ticks |
|---|---|---|---|---|---:|---:|---:|---:|
| 12 | 0 | 213 | 212 | 1028 | 1 | 2.507828 | 552169 |
| 13 | 12 | 217 | 216 | 734 | 2 | 2.317103 | 456199 |
| 14 | 13 | 223 | 222 | 865 | 1 | 1.973229 | 456097 |
| 15 | 14 | 231 | 230 | 997 | 1 | 1.932452 | 455994 |
| 16 | 15 | 235 | 234 | 895 | 1 | 1.887782 | 456073 |
| 0 | 16 | 240 | 239 | 1009 | 2 | 2.819853 | 456184 |

Mean 2.239708 ms. All six plus warm-up fine estimates and both
timestamp lanes exactly reproduced by original RV32 instruction
oracles. No selection, remap, capture, or cleanup failures; all six
fresh latches acknowledged, no post-route BPF frames/reports omitted.
Residual starts at zero in fresh exchange, then retained 11108
across stages/reports and finishes 11286. Route and normal
connections restored. The six delivered frames are not eight
requested frames; the terminal token establishes the observed
exchange end, not the reason for the lower negotiated/delivered
count. Peer success counter 43->44 includes warm-up.

Five previous-dialog follow-ups (12..16) retain peer TOD=0,
TOA 139808605/115816412/115793377/115830540/115780217 ps.
Local nominal elapsed values
138042250/114049750/114024250/113998500/114018250 ps;
peer-minus-local residuals
1766355/1766662/1769127/1832040/1761967 ps.
Both peer error words zero on each follow-up, hence no finite
peer-declared error bound. These are uncalibrated residuals, not
physical distances. Terminal frame supplies final prior feedback
but creates no further pending dialog. Preserve the six raw
Connac3 frames, six exact 48-byte timing reports and native pairs
as a compact regression fixture, rather than constructing fake
feedback. The shared IEEE 802.11 parser and native report decoder
must agree on each RX vector/selector, original peer, dialog and
follow-up token.

The throughput blocker is resolved for this tested stock-kernel
diagnostic: 2.24 ms average against 25--30 ms arrival spacing.
Next establish production driver exclusive lifecycle (no stock
stop_machine dependency), actual calibration and bounded
uncertainty, native ranging-session integration and reset/abort
qualification. Do not expose PMSR based only on these captures.

Evidence paths and hashes:
- UUvYiO/host-rxd.bin: f68d2a5774a1ce272cd31c3ad547cf9631fbb97981c277a3ed3516b1d9210e29
- UUvYiO/module-sha256.txt: 79cfa17f9bcc8b92c03628d40d75b3446aeb205c5c290a680748601720d0cae9
- UUvYiO/native-capture.bin: 7f589a4352b0f3c41f843e94645c3105f3370e2ee5034bb1e2aeda4e88276291
- UUvYiO/native-replay.json: b1f55fe202d36a8d82246efe274600b66fa7f13ba77672df31cd3c54a2d66a6c
- UUvYiO/native-result.bin: b0587352242e003894693ba84c3797c9c82ed8a411c561387df3029431c9c29a
- UUvYiO/native-timestamp-oracle.json: 4a55cbf533a7fbe0a9553412783237d22008b83a2cd51df0d6923c22e818065d
- UUvYiO/native-trace.bin: f0ff96e2df443f42bd807b574c6e15b0a43c614d0004adb626ac47b3c73ef45c
- UUvYiO/repeat-first-capture.bin: 2dc169ff25b7136574b89efd35724568810e250d7b0625b6dcea6c509e947949
- UUvYiO/repeat-first-replay.json: 0d290fea6cfd2c7ff4dad716eab93a9ec5b83dfd8a0387751d640355e04ec217
- UUvYiO/repeat-first-result.bin: 18cfbb22a985ca1e118078f5386a94ded58534b9238ec1c0def19e3aa379e48c
- UUvYiO/repeat-first-timestamp-oracle.json: 67e7ccede204685460fc589fe3268142f9971568cc4afa216130130906fb93a9
- UUvYiO/repeat-first-trace.bin: 4cf5fb8b5c3d028552701f9262d5b66afc79bbf252f4fe3b31abd2c513d0f58d
- UUvYiO/repeat-mode.txt: f0b5c2c2211c8d67ed15e75e656c7862d086e9245420892a7de62cd9ec582a06
- UUvYiO/snapshots.bin: 4d8c9fe18d4a14b584f538c9a65ec5ef9cadf2d2cfb46b1caca80723fed55d32
- UUvYiO/warm-baseline.bin: b8942b9ae20e29cbdeea1bd24a94ca58c49f4e4b529bb169721281cc904d2f3d
- UUvYiO/warm-snapshots.bin: 774b2112bee3a1b85e5a6d5fbb34259cd39f29e50353717c424783d55fdd7884
- 1IU9io/host-rxd.bin: 8b96877a870a2fc12ec127687100356617dcc99b0a22d7d1872a5dd4b4f6828e
- 1IU9io/module-sha256.txt: 79cfa17f9bcc8b92c03628d40d75b3446aeb205c5c290a680748601720d0cae9
- 1IU9io/native-capture.bin: 1b9f992861c8e692bbebadc4c9a8e1b9837f9b81ef6e5e23bb440eb100e4a518
- 1IU9io/native-replay.json: 033b6c5e88b206441832e1189927f70f87c7b73c100b2a1f4ae476c175399b4d
- 1IU9io/native-result.bin: f2aa0f89b5176b4e4654513f5353b8d314aca3d5d67549795ecdb94a89518198
- 1IU9io/native-timestamp-oracle.json: 5b2000bd70713075decce987d4e9b7db6c06952d63563713f833cbb285be900d
- 1IU9io/native-trace.bin: dea0bb2de04ca3f5a33b0d1984aab35edbbf610bb6034c280ba6afe15c338539
- 1IU9io/repeat-first-capture.bin: ad6135f3cbb0ca283906e56b2c7d3983a6b8c2b278666c203917e91ab31addb3
- 1IU9io/repeat-first-replay.json: 520a86d0a3042d65acf63733acd2fc48d7937075e1cc21882f8b1427e78c3c12
- 1IU9io/repeat-first-result.bin: 22a5316f41425d45cba95bd03dc7109fc2b804daef1a6dd9b5485b729581d7bf
- 1IU9io/repeat-first-timestamp-oracle.json: 22433da76e5116682dba60d08c9eac23f71b2e4af9b61a2ced179cae68e48600
- 1IU9io/repeat-first-trace.bin: 424582f7677a052c4bcdd570aef3fa335a4043b746ce3b31cf08abc71461c6b7
- 1IU9io/repeat-mode.txt: 06e9d52c1720fca412803e3b07c4b228ff113e303f4c7ab94665319d832bbfb7
- 1IU9io/snapshots.bin: 4b8ca56cf4a8ba038c656e57a1dc8e2a88fae60433309c15f5bb5abf85cff2ad
- 1IU9io/warm-baseline.bin: c80d3a0cf9ed52226002151b4e46cc25ec922718efe3fb92705e3f9c31cd255e
- 1IU9io/warm-snapshots.bin: ac61b7c6241ebe9462a7f981acda827a7133d68b19f83442e59eb2ca49a7b5b5
- NZPjJa/burst-receipts.bin: 846cdf82952d2a90cc8ba94c04d3165f2a414800561de4f05089b605234d0364
- NZPjJa/burst-trace.bin: bf58a2f1bb11c075425b7b800fb442891eb885f59f1d93e169c78ecb4b386324
- NZPjJa/host-rxd.bin: a022572e887b770484e894ecf8db5132f30afe244231201445b8e8b1cc2c607f
- NZPjJa/module-sha256.txt: 52d75ea5912aef6f87eaf233938c1402885cd1df684c9d94daeb7feb7594129b
- NZPjJa/native-capture.bin: 5d89f056865052bcb89c910d2d62872e029fb273c3db03f8968a52a41593c1b5
- NZPjJa/native-result.bin: 17b0761f87b081d5cf10757ccc89f12be355c70e2e29df288b65b30710dcbcd1
- NZPjJa/native-trace.bin: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- NZPjJa/repeat-first-capture.bin: b5c26f5a49eae94efe4149a3c0e8571f776317722258a01b8e88f69cb043f4ae
- NZPjJa/repeat-first-result.bin: 677e701a4d89be9802e9ef73f98d7eaf13a63c281b696627028e7937723a71a6
- NZPjJa/repeat-first-trace.bin: 8f9e1d99df815cdb3025452095bb440851bfb9af213b1ef5398b579e4ae2a0bc
- NZPjJa/repeat-mode.txt: 10159baf262b43a92d95db59dae1f72c645127301661e0a3ce4e38b295a97c58
- NZPjJa/report-1-replay.json: 89fba44a4cdc228225c397934ad99234611c231f8c2d3caff000828706697631
- NZPjJa/report-1-timestamp-oracle.json: 324f004f3b5bda2043ac5a6cf86967bc1c9648b1b0fd31b21fa9bf344c66c3a3
- NZPjJa/report-2-replay.json: 424d7670148b7a24aabb0144558c572b1739289a0951d3240e189502b312b2e0
- NZPjJa/report-2-timestamp-oracle.json: c8bebb18002312225b90bee6affc7361538c47b653af64866140e5321520606b
- NZPjJa/report-3-replay.json: 1c24ef8e3983f1ae1ea23b2a754d27fd5c79b86fc410b57daa48f16ccfa8e512
- NZPjJa/report-3-timestamp-oracle.json: 2a94d75d3431f6ec1d5bb09a8272cfc304ad38cb428161fa41ed8cffdcbf6d6b
- NZPjJa/report-4-replay.json: e5da8b597e73f6b1cc875dc055e65934164638aa55da43255b9391cd617a3f2a
- NZPjJa/report-4-timestamp-oracle.json: 958f2fc61686a917473700d5acd943603635643d9e3d9b4b71f5f5c60e6d8ffe
- NZPjJa/report-5-replay.json: 64f28074b01b8df21e4f96b40f501163f4730021d15ce8a4ffe6b76558b013d8
- NZPjJa/report-5-timestamp-oracle.json: a4e4df17e82f458625b70d44bf5d1ad13739bc13366b8096a9cf714c4fe82f79
- NZPjJa/report-6-replay.json: bb29cc7d2645ab8e055853bec36c353612b809cfa552f74a133aee6cc7c54d5f
- NZPjJa/report-6-timestamp-oracle.json: e0e016068824495470a3aa9060fd8b1a6bcb241d3846998a4a20a4953581815f
- NZPjJa/snapshots.bin: 8adad7005139940576ef654bee90d57b4a476231807ddb0ecc0dc72bb39b20b5
- NZPjJa/warm-baseline.bin: 7f7343ad3c1ea66e6dfc3d05ce3470399e5118781d1c177150060a8ea641c83b
- NZPjJa/warm-replay.json: 978a34366ae026e6e70580fea72cfc24a3739191f9bacb9372a61b0457d64da1
- NZPjJa/warm-snapshots.bin: a25ca0b2242a0f34b5c678378e18e4663197d88eb803e9b1f5294ac8b1bc4ab3
- NZPjJa/warm-timestamp-oracle.json: 1276c2532f471caffef46fb68794b4ffae03a0c034ce35dde89729d0c4fd936f
- native.rs: 5136bd45a079331d365286426cad9070b92fe0f7fe70eed8057043ff449723fb
- native_probe.h: 9b10fac019d78beb714f979d4a76ab7c91fe46b0a371c189e9bdab4dbff1eff3
- capture.c: b44c085750c0517128d41120179a878edd17acfd2a8e1aa64cdc071d6acf0d91
- replay-native-trace.py: 433d0eb79ca66c8274cd37b9f5237aee85dc642c9a3f91a3c7baa567c401bd6a
- native-burst.bin: f04b79f9b4e4b2c8e8c769bb4dd04460a872e4ba347972efce22316f2e3b3d59


### Multi-channel native burst repeatability — 2026-12-10

Repeated the mode-7 independent warm-up + native burst with the
same previously linked module
5b0c8ebce8c2ea844a85e0866cbd4da8d1fc126e0a17fa73a207ec8fec3bf24a
on 2.4 GHz channels 1, 11, then 6. Physical equipment was not
intentionally moved; actual antenna separation/path not measured.
Only channel changed; normal wireless restored after each run.
Three runs, all six delivered native reports (five previous-dialog
feedback pairs and terminal dialog zero) per fresh exchange.
All 21 transactions including warm-ups exactly match independent
original RV32 fine and both timestamp-lane oracles. All 18 fresh
reports have zero coefficient uploads, complete frame/report
accounting and ACKs; no BPF invalid/read/output errors.

| Capture | Channel | Mean service ms | Max service ms | Peer minus local nominal residuals ps |
|---|---:|---:|---:|---|
| yeedP0 | 1 | 1.967302 | 2.231755 | 1814703,1816123,1816444,1815768,1815455 |
| TXi7uu | 11 | 2.153566 | 2.940485 | 1801631,1768417,2193191,1766454,1763811 |
| 4PofjS | 6 | 1.916330 | 2.244527 | 1796641,1799326,1796875,1796751,1798000 |

Medians 1815768,1768417,1796875 ps respectively. Within-run
span 1741 ps on channel 1, 2685 ps on channel 6. Prior channel
6 NZPjJa median 1766662 ps, difference 30213 ps between sessions.
Channel 11 third dialog 14 residual 2193191 ps vs median
1768417 ps, local elapsed 113625000 ps vs neighboring ordinary
114004750/114047000 ps. Firmware arithmetic exactly reproduced
for this report too; no invalid selector/readback/remap/cleanup.
Do not silently remove or calibrate away outliers. Its raw interval
428600 ticks, first correction -28, second correction -25928
(-26800 fraction/offset plus 872 fine), fine estimate 1117,
gain and samples retained in the report replay. Raw timing inputs
and fractional/coarse alignment differ, not a Rust arithmetic
mismatch. No exact cause of the outlier established.
All peer error words zero, no finite reported error bound.
Medians differ across both channel and time, so one constant
offset is not validated. Ordinary ppm-level clock error over
~115 us cannot by itself account for ~1.8 us offset (would need
~1.5% relative rate error); RF delays, reference-point mismatch,
and firmware/peer-specific calibration still need separation.
No physical distance claimed.

The expanded compact native-burst.bin fixture contains four
bursts (original NZPjJa and the three new ones), 24 frame/TMR
pairs, actual coherent PHY words, original oracle fine, table
gate/bias, and independently reproduced timestamp lanes. It checks
actual Rust TimestampCorrection calculation before pairing the
five follow-ups in each burst through the shared parser. Layout:
u8 channel, u8 count; repeated LE u16 frame extent, original
Connac3 frame, 48-byte TMR, eight LE u32 PHY words, LE i16
fine, u8 gate, LE i32 bias, two LE u64 oracle lanes.
No assumed calibration constant.

Evidence paths and hashes:
- yeedP0/burst-receipts.bin: ab4ac6bd4ab0632a6490d388ab7400e19cc77c3e93962505c0be374d9171fa82
- yeedP0/burst-trace.bin: 265e4bd0a8e2c101fbcc6cd04e48f73e4e9bc27c664476ee5019a4c26d6c11f7
- yeedP0/channel-summary.json: eda5b4862fadae9b4236ae1824a79e7f790d8416d3b3155dd398393a8276ba8c
- yeedP0/host-rxd.bin: 180947bcd40c0f08a65568a04aca1b8465340ed62dc6a9226a0b0ad89b8ed291
- yeedP0/host-rxd.log: 8b1fc655c9da34485797ed04f67fdbada1142e95e3a154d7c9fc5339c9b9dee5
- yeedP0/hostapd.conf: 07184a610bb5408761b77a528c4cfcbe528cc201b5463b2c8ff6ae0b0d314eee
- yeedP0/module-sha256.txt: 52d75ea5912aef6f87eaf233938c1402885cd1df684c9d94daeb7feb7594129b
- yeedP0/repeat-first-capture.bin: da1f3ce8913e4a4994480719b31f7ddba1f9dfeaf9e106d00ca5b6a566b80e27
- yeedP0/repeat-first-result.bin: ef20cd9fee89bdacdde9fdb4c0abbf0ef41683b0ef56eb2e325b0954a75606ff
- yeedP0/repeat-first-trace.bin: 4c75ce48a3abdb097518bfe22ab65a5ca5e65e210d1d547d74428e3f401ce108
- yeedP0/report-1-replay.json: 2974a1c3fdde2626785834e6e031ccf1bac666ab156bff7b5b19029d095d4a82
- yeedP0/report-1-timestamp-oracle.json: 42ed79cfa18d01038659ebbcc22f2218c76886973eb3befe5f147635f7c58385
- yeedP0/report-2-replay.json: 997702509edc1b161b1360d9121d3b0712ee9f71caa2692f9c5d608561acf418
- yeedP0/report-2-timestamp-oracle.json: d74277a0049d984e53bb28113b3bb07cb234f4d0f3d74cac9e33611666c78440
- yeedP0/report-3-replay.json: 2d830fa61bb1b2b1452ca69541031ba46a24bcd372a5aae6279bd9167e15114e
- yeedP0/report-3-timestamp-oracle.json: 9812bd87d70f9df8964fab6bba9d607d3cb269098fd2403fe365b274b4aad9d1
- yeedP0/report-4-replay.json: 94d26c02763a05775fe9299ed4317179bd95321e099dc5745d2fd3a23cfdfe1a
- yeedP0/report-4-timestamp-oracle.json: 020883fb5f090bd531234736d3913206759d37694eda36fb76885ddf8ec8e26e
- yeedP0/report-5-replay.json: a41197b61d49fccc010bd5bc16d85bf6b4c4d2e2cce5a56ad6ad7442252206f9
- yeedP0/report-5-timestamp-oracle.json: 0f823730d2e4de1f1bd6808ca9a0ffbaad77d33a3accb64521fedcd5af440ebe
- yeedP0/report-6-replay.json: 62bb2f79ae70f1e59495a3502e4fed19bdf9dd0fcf6f1add2ea62e27da082370
- yeedP0/report-6-timestamp-oracle.json: 4b1f124c70b7b902293288a0c93c63e509ea3a49b773bd54b4499987cdec79ec
- yeedP0/snapshots.bin: f2d835c790637e2ae7f5cb2e8e7e2149b9dc96775ccf0d642eaaf4cfb2120d6f
- yeedP0/warm-baseline.bin: cfad30bb4f855eb74c334d62b1af0b76b994883b65e226bb9967ba8cb0bd85c1
- yeedP0/warm-replay.json: 4269d41dcd20abe74aeb0369657d92c5a283582840d43196de2f812428360156
- yeedP0/warm-snapshots.bin: 86769b3ca938186789d638815dacc9c4c734cb6cdcc0f52c9b5fecb5fcdeda3e
- yeedP0/warm-timestamp-oracle.json: e298f2072fb3fa3fe5e1b2d27562b73f393f3fc644d888e1176a196b165ab97d
- TXi7uu/burst-receipts.bin: 2b43ffceac649a7aa866ce7dae2a7bd289e1196c503fb63c64be202c49ce3620
- TXi7uu/burst-trace.bin: 7a896697f30d7c5221535687f1440158b3323abc38910f9f9a719e0582275033
- TXi7uu/channel-summary.json: 52af6a65e2767b6f31d01b37ce7208bb9ccc38530ec704db9a3e4c891e8a9576
- TXi7uu/host-rxd.bin: f752b665c1cd60d06e116a13ba84bccaf792005c4dd094201ca98a7a4657700e
- TXi7uu/host-rxd.log: fe8e0b22c58a8a9f95c7cc8d3a5db4dc450dda9af3e3a28ba582e9f4c931c4b3
- TXi7uu/hostapd.conf: 30d73a2be6e3316e1df53126f63fe3acd0f8af969ce866cd9458e78e1222702f
- TXi7uu/module-sha256.txt: 52d75ea5912aef6f87eaf233938c1402885cd1df684c9d94daeb7feb7594129b
- TXi7uu/repeat-first-capture.bin: b26fd38b0dfbe2de9c1e0ea1bcad780d71cf0be9020d37f7ae9cd6b08b7afcd8
- TXi7uu/repeat-first-result.bin: a6364b90ed870f42557384857fb80a098b22fdfe05952985a3e6258984184a90
- TXi7uu/repeat-first-trace.bin: 502810485ce8b6933ae8ffb976db18924615cdc0e870e4314c56acef77eb048f
- TXi7uu/report-1-replay.json: 7b904117c177ebc3d4c1ff68d1544b78132d9c4deaffe3e32b99250ae7bd29df
- TXi7uu/report-1-timestamp-oracle.json: 292a59a43d36925f114efd67d1e0a5bb7d5a0477b0148dcdd62e134cd7754689
- TXi7uu/report-2-replay.json: 840c2ec4bd878bae20dc107266578e9d38210c7f8ac69dc27a920026aa679297
- TXi7uu/report-2-timestamp-oracle.json: 6de6206716862a4056632a6b837b470cb47ab10101c2b930f3a52fadd9b1000d
- TXi7uu/report-3-replay.json: f031def54afff1c86043f7aa11197ffd5232dfa489a7e55b47342e7f088a8173
- TXi7uu/report-3-timestamp-oracle.json: a7873d71db0d926d1d5c2e2c97fb61374c6054a5c65fd7a32f97dee9a32c796f
- TXi7uu/report-4-replay.json: f8fd77ae12c4d1aa48200f8a239531fd30aacc2f1b56a4899a6fa5cdc82e2921
- TXi7uu/report-4-timestamp-oracle.json: 8cf62d5035e3f8a7f0bc84a751a2d9f226674eb216a9a8f83c76d57049d8376a
- TXi7uu/report-5-replay.json: 5f05991c98caeb09e703f94274f9799c56f2f26e93cae3c32b733a3bafd13240
- TXi7uu/report-5-timestamp-oracle.json: f4aca07f616e5ed994b2568f105e6397aa6d9910640b49d1c8ebf04bffe00ac6
- TXi7uu/report-6-replay.json: 30df174dde04fe21848122efd42d62345eb41247cd29e5a44209c9352e562823
- TXi7uu/report-6-timestamp-oracle.json: 6aaf2b01e37f33d91617f54e7956a36f09d2c33d494895235eef3cd679c7a64c
- TXi7uu/snapshots.bin: 835c6066fb72a9bda59ca963341891198044b3e284a48bae38cc97fbf1145246
- TXi7uu/warm-baseline.bin: 9ce5cedc7ccd04ed1f11a2d5d0b9c5ace3da7baff4dc8626a6bc4e7766ab577c
- TXi7uu/warm-replay.json: 60631aa8b402091d48d451559ad8e446095ee319a36a031acff1888fb2ff00be
- TXi7uu/warm-snapshots.bin: bc8688d79e1a2ad2f59a0363594618d471207e87dd20515fdafe59bf7d56397f
- TXi7uu/warm-timestamp-oracle.json: 8356a660bb567d8ad243d1a3d0cc903b33ef6af2d058b0bf08e22cb6a8a75a33
- 4PofjS/burst-receipts.bin: 3d63056098643a54f12cdde9e151fa322f8f2c9a95046d7811175d9f6c9d04e9
- 4PofjS/burst-trace.bin: c1d8fd29a51180965694469a8340900d80798e1870b61d20b1404007d8cd58c8
- 4PofjS/channel-summary.json: 2864e7c4f20437cd6038d8b888027846ee70988e8ef20600048a2f685920141f
- 4PofjS/host-rxd.bin: edead960ed8e67bb8981a799df93a6e72c746a8b2cd739de858f94d44f44195d
- 4PofjS/host-rxd.log: 7eabaf0974f303952c7676508a22ccb2c37205429bf59120031bab34b4da8ca6
- 4PofjS/hostapd.conf: 6287f3fa8df651fb7180e0ebeda5d4441d9fe105440e1612a4e7be42291ccd17
- 4PofjS/module-sha256.txt: 52d75ea5912aef6f87eaf233938c1402885cd1df684c9d94daeb7feb7594129b
- 4PofjS/repeat-first-capture.bin: e6f28f43f2b2793cfe3554ae286d16f97613ab50cea5f740193529f6738e0e82
- 4PofjS/repeat-first-result.bin: 5bae2094f7da3b130de577ec3a327e594a3c38b838b4e4599e087c32ef32383a
- 4PofjS/repeat-first-trace.bin: a70c78b3edd39e1f31d746e0a0c4922d1747da2df724de1db8ded87fea1f2808
- 4PofjS/report-1-replay.json: 0984ff8dbaca5bb3efce485086f0989353304f3b9e17c4f1205e9218f17847f0
- 4PofjS/report-1-timestamp-oracle.json: b510c74accf4bed888ef9f8d3000cb653e00e9f4f4c6bfc6a9ec41cf9f343a4e
- 4PofjS/report-2-replay.json: 51221cb95e44f0b0020b4b8bc55e0a570f99612f56c35fbd9023b5766c44c6f5
- 4PofjS/report-2-timestamp-oracle.json: a0c4ffaa79141eb1e4cee39418e13a9d83e4a02a6ca0625c7b87619415c761da
- 4PofjS/report-3-replay.json: 7f4edc8a5a0598c8a4680b2dfb0c6bb8185dd33f1986d5d26f45dd277bce7564
- 4PofjS/report-3-timestamp-oracle.json: 968615486cafd05a43cddab049b1dd5c0142d70e6a29cff7f8352d6fffb497c6
- 4PofjS/report-4-replay.json: 1b43fdf52bfdfe69f6aaefc13f3ead574ee5f7f10a45091b338b4e6e5e40485f
- 4PofjS/report-4-timestamp-oracle.json: 184cdbdfb04361d6e8169d892d7395cfc5e5b9508dc73b192d6ac01c5eece0e5
- 4PofjS/report-5-replay.json: 0a73e922e1e1d651381bb98f2209df0573a01fcd9115cff086f098f1646edc3e
- 4PofjS/report-5-timestamp-oracle.json: 72869dc1be93085232c3517c6bfc58be59e478a9937907988d8b1243cfeed707
- 4PofjS/report-6-replay.json: d1d4b583b632501385f73b863bb60e6b38f74d1385321473df95ebdd45b2866f
- 4PofjS/report-6-timestamp-oracle.json: f8b452ed23ca1e06760f2c94b4ce40b9790243ca48ca5070cfb2292865275aca
- 4PofjS/snapshots.bin: e706c08e6351f79e8b931c59d1ad4c6cfd4efe9c84effa60a832dd4213d02f8d
- 4PofjS/warm-baseline.bin: af6dbb8d724ee28f37640b136da448d9fa5e48534685d0cedb4ab9c3c7dad281
- 4PofjS/warm-replay.json: ecb9ee9f25d134b75708d05adab5f597ddd2730edeb3a719532c99dd2fc85664
- 4PofjS/warm-snapshots.bin: 7bbe8c07e83bb7b2b73e1478b357c86c143ff32d47630872a991d62f96203c57
- 4PofjS/warm-timestamp-oracle.json: 132489db5ab90b84972d2726b03d992da7b9567574854637de1e9ac19598d013
- native-burst.bin: 783a1b4a5fe3b799b3b213c1339a928109331d87c40c9238e847d567c7ed86c3


### Nominal residual decomposition and coefficient certificate lifecycle — 2026-12-10

All 20 peer feedback pairs across four captured warmed bursts
satisfy the exact diagnostic identity:

    residual = peer_interval - raw_interval - first_adjustment + second_adjustment
    raw_interval = 250 ps * (TMR_input - 25 * PHY_coarse)

Adjustments are differences of corrected vs raw lane in nominal
picoseconds. Ordinary 20 MHz mode, table gate zero, no wrap.
TXi7uu ch11 dialog 14 vs 15, values in ps:

| Component | 14 | 15 | Difference |
|---|---:|---:|---:|
| Peer elapsed | 115818191 | 115813454 | +4737 |
| Raw local interval | 107150000 | 107350000 | -200000 |
| First adjustment | -7000 | -7000 | 0 |
| Second adjustment | -6482000 | -6704000 | +222000 |
| Corrected local interval | 113625000 | 114047000 | -422000 |
| Residual | 2193191 | 1766454 | +426737 |

222 ns second adjustment = 200 ns from four fraction counts
(58 vs 54) plus 22 ns from scaled fine (872 vs 784). Both
agree with original instructions. Cannot determine which
physical lane is wrong from interval alone. First vs median
later residual slopes -64.09, -51.78, +1423.06, -33.19 ppm
(NZPjJa, yeedP0, TXi7uu, 4PofjS) are not independent
oscillator estimates because exchange format differs. No
justified scalar calibration or rejection threshold from
these measurements. Need independent rate evidence and
controlled propagation path/delay.

The EngineIo residency interface now consumes a verified
certificate before the first preparation step, rather than
merely querying the previous image after preparation. Every
partial upload, interrupted preparation, cancellation or
pending destruction leaves the backend without that certificate.
Only a complete estimator transaction with verified cleanup
notifies the backend of the exact programmed image. Backend
may decline retention; it must still invalidate on ownership,
reset, power, RF configuration or unqualified transition.
No assumption that boot identity alone establishes retention.
The lab Rust adapter consumes its experimental image; the
existing lab harness separately retains successful results.
Regression tests exercise partial mismatched upload and
cancellation, successful cold-to-warm reuse and failed
first preparation write. This is a software lifecycle change,
not an additional physical retention qualification.

Decomposition evidence: timing-handoff/fine-correction/native-burst-calibration-decomposition.json, SHA256 82e2e2f66923cb32bf6a13f4fd577d155b35de7236f3d1864a4577ab8c8a295c.
All 56 focused tests (28 base, 13 engine, 15 transaction), strict
affected Clippy and formatting passed using pinned nightly and
managed sccache after this lifecycle change.


### Matched stock workspace and on-air peer feedback — 2026-12-10

The separate stock MCU-route capture kHNqnA contains three
new stable ready workspace pairs, each matching one unique
received RX-vector/selector and the following peer feedback.
Workspace status zero and ready one, two consecutive snapshots
agree on correction inputs and both lanes. The peer context
itself remains zero and peer-valid clear in this capture; do
not describe these as committed peer observations. Original
TMR packets are not exposed on the stock route. This compares
stock-produced workspace timestamps, not identical-input
full-stock peer-session commits.

| Dialog | RXV/selector | Stock local ps | Peer elapsed ps | Residual ps |
|---|---|---:|---:|---:|
| 12 | 32/31 | 138055250 | 139821773 | 1766523 |
| 14 | 41/40 | 113970750 | 115774128 | 1803378 |
| 16 | 55/54 | 114011750 | 115819067 | 1807317 |

All three original stock second lanes equal ordinary workspace
coarse/fraction/fine reconstruction (962/1139/928 fine raw,
751/889/725 scaled; positive fractions 50/33/38). Coarse,
fraction and width also agree with the separately sampled PHY
words. For dialogs 14 and 16 the later PHY word3 bit22 is set
although workspace format is zero. It is not permissible to
treat the later register image as a coherent pre-ACK input or
strip the bit to make the raw-input decoder succeed. Direct raw
ordinary second-lane replay is valid for dialog 12 only; the
workspace path reconstructs the other two. Preserve both
observations. The matched stock residuals overlap the native
channel-6 distribution; the approximately 1.8 us nominal
offset is not unique to native arithmetic. The measurements
still have no independently calibrated path, rate or finite
peer error bounds.

A compact stock-feedback.bin fixture retains the actual six
RX frame records (three source and next follow-up pairs),
workspace selector, post-workspace PHY words, raw fine,
stored pair and all WorkspaceCorrection fields. Test checks
frame/vector and token association, exact workspace second
lane, raw coarse/fraction/width agreement and format
discrepancy, and actual residual. No fabricated first TMR.

- stock-peer-feedback-comparison.json: db29d3dbfbcdf668a277baab0485d943efa044d5b9b221e79668a88b3f718eb9
- stock-feedback.bin: 3ac0004ed2e59e9652d9feb99ae16529fd99e6e3dd9eb3fb3a68dbd939a2b805


### Shared owned-report transaction — 2026-12-10

Recovered all 21 prior worker commits from 56dc6583 onto the
new coordinator base 7460beb70d92f41d66d0cf1b2eaf9a70001a2556
without conflicts. Combined ReportTransaction now owns the
original TimingInput, coherent PHY words, physical bank,
front-end register words, selected table and retained bias.
It decodes EngineInput before writes, drives EngineTransaction
with its original EngineOwner and only computes the timestamp
pair from its retained input after successful estimator cleanup.
ReportMeasurement carries the same owner, report selector/peer,
fine measurement, prospective pair/next bias and exact coefficient
image. No caller-supplied replacement PHY or estimate is needed
after completion. The platform still must prove report/frame
association, physical ownership, ACK and publication; this receipt
alone is not calibrated or a committed peer observation. Alternate
PHY input is rejected before modification by the existing ordinary
engine decoder. No new claim of alternate hardware support.

The stock-kernel lab Rust adapter now calls ReportTransaction
instead of independently composing the engine and correction,
and propagates consumption of the coefficient certificate from
each temporary Io into retained State. This is the intended
common path for later production driver integration after #312.
Regression combines original NZPjJa report and coherent ancillary
words with the independent controlled two-stage power prefix,
checks original report identity and prospective lanes, and
exercises replacement of the physical report owner mid-flight.
All 58 focused tests (28 base, 14 engine, 16 transaction) passed
on the new base. Diagnostic adapter source SHA256 ce10369d13362a15223beffd08648b8526c0088f2ca205f0ee06930ae07c3588.
Strict affected Clippy, formatting and diff checks also passed.


### Physical shared-report transaction qualification — 2026-12-10

Built the migrated lab adapter on the exact Wyse stock kernel
7.4.0-rc1-2-cachyos-rc using the managed compiler/cache. Link,
modpost, BTF and vermagic verified. Existing objtool long-symbol
and nonallocatable .stack_sizes warnings remain. SHA256
aaad369854c83ed412067dfed67f22a2e53e7e7d83bf3fd0794db400453b34e8.
Maximum stack frames: diagnostic native.o 1096 B, MT7925 872 B,
mac80211 1688 B; all below 2048 B. The SentinelX job record
was orphaned, but the durable build log records completed link,
BTF and final module hash, corroborated by the actual ELF.

Atomic Wyse/Asus-leased G99Zfn: ordinary 20 MHz channel 6,
independent one-frame warm-up then eight-requested-frame burst.
Warm-up 817 fine, five stages, 164.550225 ms, 1344 coefficient
uploads, successful cleanup/ACK. Fresh burst delivered six
frames/reports, terminal dialog 0; all six handled by the shared
ReportTransaction path, zero uploads, each one stage/one batch,
129 actual traced accesses per report, no selector divergence.

| Dialog | Fine | Service ms | Local interval ps | Peer elapsed ps | Nominal residual ps |
|---|---:|---:|---:|---:|---:|
| 12 | 1185 | 1.710198 | 138011750 | 139780204 | 1768454 |
| 13 | 1029 | 1.794632 | 113992250 | 115765663 | 1773413 |
| 14 | 964 | 1.799531 | 114004750 | 115774764 | 1770014 |
| 15 | 1189 | 1.700403 | 114011000 | 115776352 | 1765352 |
| 16 | 802 | 1.808118 | 114086500 | 115853467 | 1766967 |
| 0 | 742 | 1.795215 | 114048250 | — | — |


Mean 1.768016 ms, range 1.700403–1.808118 ms. All seven actual
fine estimates and both prospective timestamp lanes independently
replayed exactly against original RV32. Complete post-route
capture accounting, six actual frame/report identities and six
ACKs, no BPF invalid/read/output errors. Both exchanges restored
route d803, no capture or command errors; original connection
restored and lease released. Responder success count 47->48
includes warm-up. Peer error words zero, no calibrated distance.
Now five independent warmed bursts, thirty delivered reports
and twenty-five complete peer follow-ups. This qualifies the
shared composition and consumptive residency lifecycle on actual
hardware, not the production driver's as-yet-unimplemented PHY
ownership, calibrated uncertainty or PMSR publication.

Evidence hashes:
- G99Zfn/burst-receipts.bin: b575b1d6ca0c962315cf3096af477ff449e4eddbcfa4beee1dce7cdb973d78f1
- G99Zfn/burst-trace.bin: d609f51c5db7141dca295131fcc82051850c0b8bb6e483d7fbfb204be902b56b
- G99Zfn/host-rxd.bin: 4ec0a61d99a0e12cf7ee52aba0b7f1269831a623ee81144811a22ca80fdb14eb
- G99Zfn/module-sha256.txt: c11dbd2e80bd0ac3fde67cd15457f3302a3b0df67dfcf657de1a9bfa3c2ae3f9
- G99Zfn/repeat-first-capture.bin: 8498fe69eb092972bebaa7160a3658bb7693b0c0fdaea19dea00566c591ffc4e
- G99Zfn/repeat-first-result.bin: 9cdf69ae5f21b6ff97af8536bdb961d14bc8d05d1394a9f6f0ac79b536421526
- G99Zfn/repeat-first-trace.bin: 452e67cc93d76793634e97a31957fcc85ae3ff07ac9ddead58c34f6f29b9eef0
- G99Zfn/repeat-mode.txt: 10159baf262b43a92d95db59dae1f72c645127301661e0a3ce4e38b295a97c58
- G99Zfn/report-1-replay.json: deb7231b4674547105399d4688f4855c57c41c01985fcdfb95abc27865ce9dbb
- G99Zfn/report-1-timestamp-oracle.json: 7218111cab553adebbda12db0adfe3c6e48a9aa4a3d98abf380ff17c6d7f7d2f
- G99Zfn/report-2-replay.json: 0a4eb16476006cc911a93525c33cdad7320e6ae25afed026b4a7b1df7ba49ec1
- G99Zfn/report-2-timestamp-oracle.json: fccd9c672f31a27b829fa40dbebd53b267be0bf4126cf6c9eeedf021dc6f3619
- G99Zfn/report-3-replay.json: fde92da44a114d04ea829925c52cea2c8b34212d853bf26e84849ea5820034bf
- G99Zfn/report-3-timestamp-oracle.json: be13fdb77da9843c93cd56e418fa5e733d68db84c84ffd6db00e4d07e184ba54
- G99Zfn/report-4-replay.json: d9c3eb81c348485a7052e5b3ae7d3e6e5033fee6a9e6c8364d3b86603255f2f7
- G99Zfn/report-4-timestamp-oracle.json: c420b889b7994b549e45aecbae184bd3fb585fb820b5e6a3677230920b2a288f
- G99Zfn/report-5-replay.json: 20e214866e44a47e069c74640841c8093be7e0c4b28f70df6f50a73d84044949
- G99Zfn/report-5-timestamp-oracle.json: 20710023dcfd2299028be9c14499d638f835d9d47d074b5a4211e78b74a75dc4
- G99Zfn/report-6-replay.json: 99ccc47b981b8130798782a820ac83d00d49f203ec71bc7d7a418f7d107f04d8
- G99Zfn/report-6-timestamp-oracle.json: 87aaec494fb4ebc6bce7534110de997aca0402cc0888912725cd7efeb0c71133
- G99Zfn/shared-transaction-summary.json: ac522b16fc923192b0a6af7cbfd4d2cf9f113a8a91ad53e6ea98b10fff335564
- G99Zfn/snapshots.bin: 827e6dc435cfbd6bf4c0dd24cb2425a9c378f4331b65de962564bfa97b27885a
- G99Zfn/warm-baseline.bin: 53fce80f13bb5a3be955ca9a622d16ade29cb6aa1d45e2e5e177a621d3f46c03
- G99Zfn/warm-replay.json: bf97fc4f39b26b4fe531f1eaaa24186b5a51eefa176f2b68d45ffa8662b8a78c
- G99Zfn/warm-snapshots.bin: b167269b3136e8fee88156338c57992349cf19ec7ee4ccbbc310a78bdb776ada
- G99Zfn/warm-timestamp-oracle.json: d7bc099caccd2a16acbd686d7a7d72c349bc31ae9954567a1eef3fb548909873


### Exact-latch retirement gate — 2026-12-10

ReportTransaction now distinguishes prospective measurement from
a single-use RetiredReport. Lower-level EngineTransaction remains
available for diagnostics; the combined report path does not reissue
its coefficient certificate on engine cleanup alone. Retire consumes
the completed transaction and requires ReportIo::acknowledge for
the original EngineOwner. Only successful verified physical retirement
returns usable residual history and allows coefficient retention.
No receipt or reusable history on uncertain acknowledgement.
Discarding a completed but unretired report invalidates history;
the platform must recover the latch. A prospective copy is diagnostic
data, not a way to construct RetiredReport.

The diagnostic adapter retains Rust State until retirement. Its
ReportIo callback validates the exact serial/device, existing physical
coarse/selector/route/epoch guard, acknowledges RMAC bit 28 and
reads the register back (asserted f0d34d34 to idle e0d34d34 in
prior captures). Requires upper status nibble e and unchanged host
route d001 before advancing ACK count. Never retry an uncertain
write against a possibly different latch. The lab-only same-latch
repeat explicitly discards its unretired transaction; it does not
grant a production certificate from that repeat. Failed retirement
clears prospective output fields and marks failure. This does not
establish peer calibration or the final shared session commit.

59 focused tests (28 base, 14 engine, 17 transaction) passed.
New test covers success, ACK remaining asserted, replacement owner,
incomplete transaction, and discard without acknowledgement.
- native.rs: 0017090b004b3963f4201d76c173856079345e03154c1fba5f47b48d3e9812d8
- native_probe.h: 908b95f570c9b0a734f19105c5fbf1408f2aa1cccc8533b9bf20e82142c4bdc3
Strict affected Clippy, formatting and diff checks passed.


### Physical exact-latch retirement qualification — 2026-12-10

Exact stock 7.4.0-rc1-2-cachyos-rc module link/modpost/BTF and
vermagic verified. SHA256
c608ebd67244c1fbf1b5fd7a3c1fe3faac964e67c034e385b5b8c21ff3f04604.
Maximum stack frames native/MT7925/mac80211 1304/872/1688 bytes,
all below the 2048-byte gate. AUNG55 atomic Wyse/Asus-leased run,
ordinary channel 6, one-frame warm-up then eight-requested-frame
burst. Warm-up fine 937, three stages, 156.573325 ms, 1344 writes.
Every successful ReportIo retirement verified immediate RMAC
upper nibble e and unchanged host route before counting ACK.
Independent later snapshots also record nibble e for all seven
ACK transitions. Six fresh reports, no omitted frame/report,
terminal dialog 0, no coefficient reload:

| Dialog | Fine | Service ms | Nominal peer-minus-local ps |
|---|---:|---:|---:|
| 12 | 868 | 2.088227 | 1765283 |
| 13 | 815 | 1.788394 | 1760285 |
| 14 | 1062 | 1.925763 | 2188780 |
| 15 | 1031 | 1.875761 | 1764397 |
| 16 | 981 | 1.800058 | 1773392 |
| 0 | 1116 | 1.844907 | — |


Mean 1.887185 ms, all six one stage/one batch. Original RV32
fine and both timestamp lanes exact on all seven transactions,
capture errors and BPF invalid/read/output errors zero; cleanup,
remaps, ACK and route restoration passed. Both radio leases
released and original connections restored. Five follow-ups
include another approximately 2.189 us residual outlier on
channel 6; no calibrated distance. Six warmed bursts, 36
delivered native reports, 30 complete peer follow-ups. A
connector failure occurred before the first invocation began;
confirmed no capture/process then successfully retried under
same active lease. This proves positive physical retirement
readback, not a destructive fault-injection test on hardware.

Evidence hashes:
- AUNG55/burst-receipts.bin: 995a511b404780e0be15255363fa4fb865e5cf7e4aa12fdb18baaac8c12edc0c
- AUNG55/burst-trace.bin: 989a489c1a0fb0877ea666dc8b037820e1ad2ec7d7e2d70e0386a356f193f29b
- AUNG55/host-rxd.bin: 495271947ffb86fb50311c72bc710ac679282bd8d59207f111c005da218becab
- AUNG55/module-sha256.txt: 5a974c672667cfaa275ae8046689b8bdb5bc078edede7adbc2fd9a59b542e454
- AUNG55/repeat-first-capture.bin: 3c6c477801bd984a3f7f23af32f8376731dd2c6f55c662d3cb5d977ec2659dd6
- AUNG55/repeat-first-result.bin: 6caf0f169deb34311a418fd0d19f2948e11d4276509c7fb476c5001f2ca99786
- AUNG55/repeat-first-trace.bin: 40a1387d5cc144679919dc69f3e587c5980a05a802341cec99696ce4ee7a03f9
- AUNG55/repeat-mode.txt: 10159baf262b43a92d95db59dae1f72c645127301661e0a3ce4e38b295a97c58
- AUNG55/report-1-replay.json: d0daaad2531108c9a49ed6d98c170e00771f9025d01b396b750be00efeaba76b
- AUNG55/report-1-timestamp-oracle.json: ea82b950276de7511697fce29470e682140d3440eafad06862e02617015f7e26
- AUNG55/report-2-replay.json: 6e33027d0d21896b1c54bcd1c6311856f77fe91323fd834900e7da636690dbe7
- AUNG55/report-2-timestamp-oracle.json: b2c4ab1421deef0b5667a64293cde2ab00e1660dd27b7f04a9ab22cb5fa6bcc0
- AUNG55/report-3-replay.json: 8fffbda303ca0181c1eb61a9e40fa6f3bf23f0d0f22db9d5daafcd22ec9cf2b7
- AUNG55/report-3-timestamp-oracle.json: 1dac7e1439769ff38738b7bd1562bab2bb507154bc547ee35d3bbbcf3b52aa05
- AUNG55/report-4-replay.json: 81816fdc83fce0386e1a3dc38830610fa38144a3de8fa2e26131eed0d12186c4
- AUNG55/report-4-timestamp-oracle.json: dfb3671206e36d5789abd54ca9edcbc29bb9609d65a96795fd91a9a88c89d59f
- AUNG55/report-5-replay.json: 5bafdb04d325fb18164bf241330448af939c4f58156c13d829258e0f5aa3151d
- AUNG55/report-5-timestamp-oracle.json: e1d73b0e0dc4f31147f47dd567afe81be8f182abc6caae547897d0f59d590999
- AUNG55/report-6-replay.json: 393d93ef03461bdd4a99b7087303d8ae2045467a54e2fb310f74bce4afad6058
- AUNG55/report-6-timestamp-oracle.json: 64aa6127e319c2020023932cfc7afb8f6daed805a60bd2066330b413bfc2aa8f
- AUNG55/retirement-summary.json: 7c41cd940e65a8cdd80387d7c90329b77b021321c19b00741969b1cceb684f57
- AUNG55/snapshots.bin: d8b402d837a918addca99c2e85ab5688aa995fa4160e4144dbc00f4697e7d18d
- AUNG55/warm-baseline.bin: 3da76ab7fdcf67b772e3468a8ff9d3d1181d8d26b2b298e34bea8be2811b8d4d
- AUNG55/warm-replay.json: f0c3125e4913e7cda6609be5dda8484a307816c7f12bf9753123fc4194927d55
- AUNG55/warm-snapshots.bin: f307b65a5b565595cf7f3a0ab7e93347423af97696909f5f5414cc5f16ba69dd
- AUNG55/warm-timestamp-oracle.json: c65b6869014963e0535a8c51a458af7a49c6eb70e95a8b9258d2532f554f5192


### Original frame and session attribution — 2026-12-10

FrameBinding retains the original EngineOwner, logical ExchangeId,
decoded TimingInput, and the existing shared mac80211 peer::Pending.
The caller supplies the expectation at original frame admission
and independently verifies unique LatchWindow pairing, physical
ownership, normalized native payload and correct channel incarnation.
Reject invalid FCS, ICV/MIC, non-unicast or translated RX,
wrong channel, mismatched RX vector/selector, original peer,
receiver, BSSID, dialog or incomplete scope. Terminal dialog zero
does not create a pending measurement. Attribute consumes the
binding and RetiredReport, requiring the original live exchange,
same physical owner and identical decoded timing input; no
substitution with a later report sharing the wrapping selector.
The shared Pending accepts subsequent feedback once; no new
session allocator, token correlator, or calibrated range inferred.
ReportMeasurement now retains its complete original ReportInput
(physical bank, coherent PHY words, ancillary, table and bias)
instead of only TimingInput, so quality evidence survives retirement.

Test model uses the original first two NZPjJa RX frames and TMR,
controlled power prefix, verified retirement and explicit test
exchange/clock identities. Tests reject a foreign session, wrong
dialog/vector, FCS error, a substituted timing input with the
same selector/peer, and duplicate feedback. Remote validity and
clock continuity remain Unknown. These tests are software
qualification against real frame bytes, not a production device
session or a calibrated observation; #312 still gates integration.

### Recurring residual outlier signature

Extended decomposition to all six warmed captures (30 actual
feedback pairs). Both large excess residuals, TXi7uu ch11 dialog
14 (2193191 ps) and AUNG55 ch6 dialog 14 (2188780 ps), have
coherent PHY word6 0x23020c00, i.e. bits 24 and 25 asserted.
All other 28 feedback pairs have both bits clear, range
1760285..1832040 ps, median 1771703 ps. Flagged median 2190985.5
ps, 419282.5 ps above unflagged median. This is a retrospective
correlation on two events, not a qualified correction or error
bound. No events with only one of the two bits in this dataset.
The unflagged NZPjJa dialog 15 residual 1832040 ps also shows
smaller variability; flag clear does not establish accuracy.

AUNG55 dialog14 relative to next dialog15: peer +18383 ps,
raw local interval +1200000 ps, first adjustment unchanged,
second adjustment +1606000 ps (32 fraction counts at 50 ns,
plus 6 ns fine contribution), corrected local interval
-406000 ps, residual +424383 ps. Unlike the previous TXi7uu
outlier, most raw interval and fraction changes cancel; both
leave approximately +425 ns excess. The two flagged frames
share an exact raw condition despite different fractional
counts, fine estimates, RF channel and gain-class word.
Firmware e00ac8ca reads bit25, e00618c8..e00618ea retains it
twice at workspace +0x174/+0x175 and includes it in a diagnostic
log; the recovered ordinary correction expression does not
consume it. No physical meaning or corrective constant inferred.
Earlier stock outlier captures with 48-word snapshots do not
retain PHY word6; cannot establish stock flag equivalence.
Retain original flagged samples and investigate the hardware
condition instead of deleting the samples or subtracting a
fitted 400 ns. Native burst regression expanded to all 36
actual reports, 30 subsequent feedbacks, including both flags.

Analysis data: timing-handoff/fine-correction/six-burst-raw-residuals.json
SHA256 1d4413e5626676798ab9033e6e5997eadc27281d17b4a8eb517bd1a1a30fcc06.
Expanded 12108-byte fixture SHA256
57eedf134421c4c3c5a698ca99c551ddef0f6f56fb0f25adaab42ea32162c6a7.

Final validation: 61 focused tests (28 base, 14 engine, 19 transaction), strict affected Clippy, formatting and diff checks passed.


### Extended burst and feedback/retirement ordering — 2026-12-10

Rebuilt e91c7453 on exact Wyse stock kernel 7.4.0-rc1-2-cachyos-rc.
Module SHA256
f7c40208a504485731efb472b0802c15dcdf4b574895f2763a03cd3fca7e4947;
link/modpost/BTF and vermagic passed. Maximum stack frames
native/MT7925/mac80211 1432/872/1688 bytes (2048-byte gate).
Existing long-symbol objtool/nonallocatable .stack_sizes warnings.
The diagnostic runs the new full-ReportInput estimator/retirement
path, not the production MAC session integration.

Two separate atomic Wyse/Asus-leased ordinary 20 MHz ch6 captures.
Both warm-up exchanges and all fresh reports completed verified
physical ACK, cleanup, remap and route restoration. Responder
success counts 49->50 and 50->51 include warm-up only. Original
connections restored and both leases released after each run.

| Capture | Requested frames / minimum spacing | Delivered measured reports | Complete follow-ups | Mean service ms | Max service ms |
|---|---:|---:|---:|---:|---:|
| ldXzAI | 31 / 25.5 ms | 6 | 5 | 1.868574 | 2.174168 |
| TudPMh | 31 / 10 ms | 12 | 12 | 2.098197 | 3.224724 |

The first response retains FTM Parameters IE payload
01b0ffb62bfe240000 and 01b064fb2efe240000 respectively. Lower
spacing doubled delivered reports despite identical requested
frame count; don't infer an independent peer frame-count cap.
All 18 fresh reports reused the existing coefficient image;
two TudPMh reports required two stages/two batches. All 20
transactions including warm-ups reproduced both fine estimator
and timestamp lanes exactly in original RV32 oracles. No BPF
invalid/read/output errors. The new reusable qualification script
reads complete captures, correlates exact raw timing records and
frame identities, verifies post-ACK state and independently
replays both oracles. It permits a single unmatched terminal
action only when its peer, original follow-up token and position
match the final measured exchange. It does not silently drop any
nonterminal frame/report or treat requested count as delivered.

TudPMh final nonzero dialog23 was captured at 2721166145277 ns.
Its estimator began 2721167826164 ns and ended 2721169556340 ns.
The final zero-dialog, follow-up23 action arrived in the
independent BPF capture at 2721169554324 ns, 2016 ns before the
engine ended. No corresponding TMR was delivered. All 12 fresh
timing records were retired, but 13 FTM actions were captured.
The terminal action carries the previous exchange's validly
formatted feedback and does not require its own estimator.
Retain RX feedback independently of physical latch admission;
do not clear it when resetting the next latch's TMR pair table.

FrameBinding now holds a lifetime-bound Feedback owner with
either existing mac80211 peer::Pending or its accepted borrowed
Report. Feedback may arrive before or after physical retirement.
Checks original valid native RX descriptor and channel in either
case; shared correlator owns token/identity/age/duplicate checks.
The early Report stays private until successful attribute of the
exact original RetiredReport and current ExchangeId. Caller must
retain original DMA/normalized frame ownership for this lifetime;
no heap or second session/token allocator is introduced. Session
revocation still invalidates attribution; unknown peer validity
and rate/calibration remain unknown. Tests model the real
TudPMh last measurement and unmeasured early terminal frame.

Eight warmed bursts, 54 measured native reports, 47 complete
peer follow-ups. Five significant residuals all share coherent
PHY word6 bits 24 and 25 asserted: 2182735..2193191 ps,
median 2185675 ps. All other 42 have both bits clear,
1756963..1832040 ps, median 1767678.5 ps. Difference of medians
417996.5 ps. Three independent bursts now contain the condition,
on ch6 and ch11; no isolated bit24/25 combinations observed.
Do not infer a 418 ns correction or a finite error bound;
unflagged residuals also vary and stock capture provenance is
insufficient to establish the same condition.

Evidence and hashes:
- ldXzAI/burst-receipts.bin: 2a44a4aa2426ce86d9cda3b67315d61c4b9e9b14fa42ee29ac59f62cc392e285
- ldXzAI/burst-trace.bin: ec5ce797aecaa0d39e202d53f46c87e1e80e89e30d0a58da195c2ed433c71fd9
- ldXzAI/host-rxd.bin: 9e70f95ed16317f1f890bb2c7fbc3e628142847beb026f2d2e6054fc6d4d10a1
- ldXzAI/module-sha256.txt: b8208095efb30d2035c10c040dc1aef258cf1c1a2e43556310194f36226ed789
- ldXzAI/qualification-summary.json: d0bc5620e751defc20441d52356732725a97d53cc85a23fe5b38ca8022c9cb4f
- ldXzAI/repeat-first-capture.bin: 34ba7ce220e243710bef2b84842c804e676352daafdb47488b16da454d270518
- ldXzAI/repeat-first-result.bin: dc6809c53b20e4a834f49135f1040bc6488e32d8626825144f0376f7d975692d
- ldXzAI/repeat-first-trace.bin: e74c434b987a47aeade34b0abec0265da940b4508498833f9af0772638066c16
- ldXzAI/repeat-mode.txt: 10159baf262b43a92d95db59dae1f72c645127301661e0a3ce4e38b295a97c58
- ldXzAI/report-1-replay.json: a135dc64548f597fc3df4a257adceed0e69e2e283d62cd3f7b40aba741a4f07e
- ldXzAI/report-1-timestamp-oracle.json: 0afe7411b2c2549d55f296f0a0439f17cb36d63635bf93b31e9af57c9fabd221
- ldXzAI/report-2-replay.json: 72337dde02bb07e561541800d6e8f07f140ffe6d1eebae3a8ec97238b4c7e997
- ldXzAI/report-2-timestamp-oracle.json: bcb06dc560896696646854a94357a13008b9c635611392f68760bcf9a323dd64
- ldXzAI/report-3-replay.json: 08da5c0cfae27cb7588ed0f997e1fe6029fc1bf753c9d2c599ab16fca2c91c93
- ldXzAI/report-3-timestamp-oracle.json: 5a3a71c607dde6f19a098dec32c678a0b9acaabf04f12fb6690af5479c08b725
- ldXzAI/report-4-replay.json: b7b44772bd754265f4bd29625257ef3299942142279e389562a29d6ada51646f
- ldXzAI/report-4-timestamp-oracle.json: 76f84f689e043532f7d8f3dd3745437ef07629c2b01aa802d377c2e1db7a5ece
- ldXzAI/report-5-replay.json: 1df360fa6f1889ea3e11d0541da840fac6cc1813a3be4f60c20a3f650bcf56da
- ldXzAI/report-5-timestamp-oracle.json: 47e4592f2b2cd8e9c5d2d9be1bf3552044333d885401fc48410f5035b9f6df52
- ldXzAI/report-6-replay.json: 332bf693e757f3a45e15832103778023aaa3ad23265b9f3a5864c9162e3a6c39
- ldXzAI/report-6-timestamp-oracle.json: 5cfbd68a5dbf45b9efc5f57cb8022ae075ae7e5ac3df86dce727ff43413d0441
- ldXzAI/snapshots.bin: 401e727474c0f35a198ecb9b4039422e711c75c705e7977d8d637dc20b82287d
- ldXzAI/warm-baseline.bin: e348812a9164105cbf4286fb6301240f84523c456e0848cfdae2bbcc2e327764
- ldXzAI/warm-replay.json: c0a8e3bfeee3a23ba6ad4f99401c095c8e775e634fc5d2f82ebd6bdf6a0bdd0e
- ldXzAI/warm-snapshots.bin: ac5710525ea92e817ad5cf891950efef49446e83bbdf032c4fe718be1fa9af08
- ldXzAI/warm-timestamp-oracle.json: 6a7660993ef4101e0f02585ca1cf501d1ee776c7a72c362f6cf0ccd2c96964df
- TudPMh/burst-receipts.bin: 9249bd75484f40f1501a94a12e4e771d5f685090dca80a9af91aee9c8ad99d19
- TudPMh/burst-trace.bin: f120890f373f8e0f838e6a6e880d04cc32ad93acd1420110b19efbac6328c333
- TudPMh/host-rxd.bin: d0d9ea62a4980b9406b5ac98458252ca855a45e4659625dc42689784e97e94cf
- TudPMh/module-sha256.txt: b8208095efb30d2035c10c040dc1aef258cf1c1a2e43556310194f36226ed789
- TudPMh/qualification-summary.json: 5f0026ce55a8e8851e117844430f14e89f5b22750ed4348c3c6b11a95ca53528
- TudPMh/repeat-first-capture.bin: 7cdbb9610c0fd8e2d39f6a8c8980808811a64c76af5a9103a2d72547c5b972e4
- TudPMh/repeat-first-result.bin: 20008144a5f6d74bf0e0cf7ed45778a10357ed74413b3d98ec1fbd8d5af9c218
- TudPMh/repeat-first-trace.bin: 5bcd2ceef1f4d779b7122ded451531f19882f2c317b39b45b5e70160911d0076
- TudPMh/repeat-mode.txt: 10159baf262b43a92d95db59dae1f72c645127301661e0a3ce4e38b295a97c58
- TudPMh/report-1-replay.json: 3fa474e637ea03c0f461a5a310ea55cb7ea4ce570987f18d201967efcd4de34f
- TudPMh/report-1-timestamp-oracle.json: 6d074da97ab4bdaa7ef335b278fbcf0fd6596045578ed22a1c3f9ee4d5a0f7a3
- TudPMh/report-10-replay.json: 75e10d5cb44284ce2619d985820c25e26ff86439c489f44d86660c43ef17be30
- TudPMh/report-10-timestamp-oracle.json: a6e88b25595c848ef2b988f2cdbeda5e7abe35e1cb2507e8b2c259edd70d6c6c
- TudPMh/report-11-replay.json: 293328cf9cb058c6915c38c817fed036182a990803a286fbe1598df8d2e601c7
- TudPMh/report-11-timestamp-oracle.json: 2676f78163350f9a21ef92d885185190783ac71e17307f52865a5580c9b4fea2
- TudPMh/report-12-replay.json: a0064a34aa0bf8144648d81ddfd19afc01bacf76a8b72891b8ab637cf14ee417
- TudPMh/report-12-timestamp-oracle.json: b2f8cb69032bfa7ac71979acb7b28d3a0483bf2830a1e388cf8d4d84f817fc50
- TudPMh/report-2-replay.json: 11f11b2632c67fbc708cb49298903afa2625c2372da9ebeb75176ed96e7a38d4
- TudPMh/report-2-timestamp-oracle.json: 572f4e94100a2aecbcabeb6d0a23c142f3d932ab158c3ea3961564df5ad1f60e
- TudPMh/report-3-replay.json: 42ab3ddd8a0f76164c18468ee5bab1a787d1eb7977ed6f5340a86c59777c649a
- TudPMh/report-3-timestamp-oracle.json: 71b3b0cef8cffb2b2bb0fd0140555a9a792de15f4d833d2e91e06bd4e950a7d4
- TudPMh/report-4-replay.json: 8a91330308e4542aa76df9b44dd34ddb99e648a044f649ddcaa55dc5523d6adc
- TudPMh/report-4-timestamp-oracle.json: 7bf42fe51fa3600d440e4392ac0ec4a06b959dfe9015866f774c0f2bbe07bd69
- TudPMh/report-5-replay.json: f5ab9e04bac09c270daa8325a04ef99be52b9347b201c4c99337f797697dad5c
- TudPMh/report-5-timestamp-oracle.json: 3127e9b38080029d88a2fa171416cd97ea1ff1d738e859492238e6e9654044fe
- TudPMh/report-6-replay.json: ce309bc6bb3f19b6cc0ee5503ceab7acb53b6e49f9cfee64bc908ea5091d5fd0
- TudPMh/report-6-timestamp-oracle.json: 2b7bcc4fe735bf322fc4c9f768c543f6d6aa0405274c35b1c8fb9b0a39d31dfa
- TudPMh/report-7-replay.json: bebda17072071181cad1df63aea2e53f2334413b98d2cd72bf4147e92ceaee0b
- TudPMh/report-7-timestamp-oracle.json: 2641efd6b8be733141fca7e4a9aa9eda9f9f79ca51ca20f0cd35a92c1123c560
- TudPMh/report-8-replay.json: b4295024080c06c20a5a1c12cfd522a3e0f11119bef86cc91aa853712049acc9
- TudPMh/report-8-timestamp-oracle.json: f1f8dab5aa4a039f81dd8774a35b25971ff211190d20a48841f201dbe8efb0ea
- TudPMh/report-9-replay.json: db4cca0d0a95ae003e084c537e477b2bce59da151c6fbd8f71ae74ae4388ab2d
- TudPMh/report-9-timestamp-oracle.json: f36356047bef35594d700d868d718f8d94fdd7c971032d433f302133d34ae939
- TudPMh/snapshots.bin: 25717cd73a0df1bd26604cff94dc523123d94abaf30635be5ef271b65d3ee974
- TudPMh/warm-baseline.bin: e45d8e7d2885c8d73955b8d72bb70e9aab5d3b9136574c64b714246cb8e3f057
- TudPMh/warm-replay.json: a5f713cd2d798ba36ba1a0e96b8cba8f93c854dc79b26274ff815bb04ed54eac
- TudPMh/warm-snapshots.bin: 4b9216ed3b2fed1eee9fe8d434dd716bd6091c19a0bf00e77cc71d9fb2f05f18
- TudPMh/warm-timestamp-oracle.json: 33de066200564de948c3234530d34ad9b56ac4976453a4238807ed733fddc202
- qualify-native-burst.py: 078e2ed0cc74bc02c04ebbc17de6cb5123400a3c6535430bc7dddc57d148e890
- Expanded capture fixture (18396 B): e8001f531a88e9585cd3c787864a9fe201f255fd1ac54bb3f853737b7bbee71f

Validation: 62 focused tests (28 base, 14 engine, 20 transaction), strict affected Clippy, formatting and diff checks passed; refactored capture replay test rerun 14/14.

Final early-feedback revision exact-kernel link, modpost, BTF, vermagic and 2048-byte stack gate passed; maxima 1432/872/1688 B. Module SHA256 61bcb7dba8433fe7788c849f6749cbd543a00d2b333935be5f4abae3389f7cce. The actual physical captures use preceding e91c7453; early-feedback owner is qualified by captured-input tests, not yet exercised in production.


### Stock MCU bracketed workspace control and retirement misordering

Stock diagnostic module deeec68aaf41ad84c716bc303bf5adf525b05d58b867774ce5f30818d1479e12
built against the exact running 7.4.0-rc1-2-cachyos-rc kernel;
link/modpost/BTF and stack maxima 1432/872/1688 B passed.
Added a separate read-only stock-conditions blob, leaving the
124-word native trace ABI unchanged. Each record reads the
workspace selector, two timestamp lanes, alternate source and
retained +0x174/+0x175 condition bytes on both sides of the
normal snapshot. MCU route remains unchanged (DMA0 d803 in
state 6); no host estimator or latch ACK. Reject changing
brackets, non-repeated records, old pair, ambiguous RX vector
or wrong subsequent peer/token. Do not equate ready with fresh.

Two leased stock runs: haLTsx ch6 31 requested/10 ms, 12
actions; qTjqJA ch11 31 requested/25.5 ms, six actions.
Stock handled three coherent physical latches in each,
all six had PHY word6 bits24/25 clear through their held
lifetime and retained workspace bit25 copies clear. Five
stable pairs with original peer feedback and independently
reconstructible second lane:

| Capture | Dialog | Selector | Frame to observed stable pair ms | Nominal residual ps |
|---|---:|---:|---:|---:|
| haLTsx | 15 | 98 | 38.729671 | 1799072 |
| haLTsx | 19 | 117 | 38.385910 | 1798934 |
| qTjqJA | 11 | 239 | 40.972051 | 1756194 |
| qTjqJA | 13 | 40 | 39.887288 | 1758719 |
| qTjqJA | 15 | 95 | 49.929463 | 1755403 |

All peer-valid flags clear and responder success count unchanged.
These are workspace results, not committed calibrated ranges.
Frame-to-observed-ready includes sampling latency, not exact
firmware runtime. Compare native ldXzAI frame-to-retirement
3.158..4.130 ms (mean 3.516), TudPMh 3.219..5.216 ms (mean
3.811). At 10 ms spacing stock saw 12 actions but held only
three latches; native retired all 12 delivered TMRs in its
independent test. Do not claim identical paired RF measurements.

haLTsx rows 29..46 demonstrate a stable ready bit and unchanged
brackets for the NEW selector98/coarse7594089 while lanes remain
first17755480/second17203384 from selector82/coarse689236.
Second lane cannot be reconstructed from current coarse/fine/
fraction, even allowing both signs. Row49 instead has fresh lanes
190283805/189827675 and reconstructs. Stock can finish AFTER the
following feedback frame, so it must not be required to publish
before that frame. Filter stale ready pairs by independent original
input identity/arithmetic, not just repeated equality. Actual 5207 B
stock fixture now contains three earlier pairs, five new positive
pairs and this real mixed-generation negative case. No flagged
stock observation yet, so the five native flagged residuals remain
a correlation, not an MCU/native divergence or calibration fix.
Single-bit exhaustive comparison across all 47 native feedback
pairs found only word6 bits24/25 (and its duplicate ancillary
register) perfectly separating the five large outliers; no base
RXD or TMR bit independently separates them.

ReportTransaction::retire now takes a mutable borrow and consumes
only a completed receipt. Early retirement returns Incomplete
without losing the active engine, which remains advanceable or
cancellable. Completed receipt and residual are removed BEFORE
physical ACK, so an uncertain ACK remains non-retryable, and a
second retire cannot touch hardware. An extra advance after
completion returns Terminated without discarding the receipt.
The lab Rust adapter retains its consuming FFI boundary and
calls the new mutable method. Regression actually starts a
pending transaction, attempts premature retirement, cancels and
checks physical cleanup; also tests extra advance and repeated
retirement for successful, failed and changed-owner ACK cases.

63 focused tests (28 base, 15 engine, 20 transaction), strict
affected Clippy, formatting and diff checks passed using managed
sccache/pinned nightly. Hardware leases released and connections
restored after both stock controls. No host PHY modifications in
these controls beyond restored read-only MMIO remap selection.

Evidence:
- haLTsx/snapshots.bin: 3f24d432d43c222ecfb2dc92bfed00b64f798e8e481f34da9c24711fead10649
- haLTsx/stock-conditions.bin: 13ccc2286d297afc1dbc28cc50caa8738a548b52d1d02d56c39d2c6278d6bf38
- haLTsx/host-rxd.bin: 710316124b763f42cf852b6a8aa37f8b667a24e96dd8c95b381ec6889b908cfd
- haLTsx/stock-condition-summary.json: 903ae58efba23ecb20c43fc8ab93ec5b383302701f91dd6604cde8e9f2a7d19c
- haLTsx/module-sha256.txt: 779fc5f1c63ce2bde06dadf1502a3bd8e89ea7ddaa41444c8234d8bd1f18da62
- qTjqJA/snapshots.bin: b91f8a7beeb77f84399740fadce451a24ba0f69414029c1623be59ebf91570e3
- qTjqJA/stock-conditions.bin: 02ab4f3be44815713a3ce2dfee6f3de4e4e565e4c9238f5b47f969f8123d58b0
- qTjqJA/host-rxd.bin: e97dd22d7003963abf2ef564408090e6b07480637cca1876c7d98df9d8667ed6
- qTjqJA/stock-condition-summary.json: bc6a94910f97faa330ce087fd862c45f04353ab8f923dbc180393b543e567b2f
- qTjqJA/module-sha256.txt: 779fc5f1c63ce2bde06dadf1502a3bd8e89ea7ddaa41444c8234d8bd1f18da62
- timing-handoff/fine-correction/qualify-stock-condition.py: e74189fc47a20f9e5def81600ff86c615c1114982485fb6df12f9889f4021dbb
- timing-handoff/engine-ownership/native-module/capture.c: 4827d65a50738bc8fd949d22bc82351ff969d5a3af47f6a47f3778ab89942f28
- timing-handoff/engine-ownership/native-module/native.rs: 4f75c651730de5d5a19d8a26033a93e9a115dcaafc843d64f06e5d59febced28
- hostapd-preparation/run-stock-condition.sh: ae9c7245b3f7710c94192d35957cdf2aaecb8dbff70346e2ad1b2d9317d0013b
- hostapd-preparation/test-leased-engine-stock-control.sh: 176c831765a423eda8aac9c3f323f815c1ef3a3c11bffb02d1813ebbb66adf6a
- Expanded stock fixture: 51cf3f2d36f0a84452ba5b7dd1a2dc9dae9d3fc3bda0f231da4b56a2502aeee6


### Revised retirement physical qualification — 2026-12-10

Exact kernel module SHA256
4759ad5da45fee22255ef4fff0c39ac4a34299d29e9ee0e2b7c22de53d0358eb,
7.4.0-rc1-2-cachyos-rc link/modpost/BTF/vermagic passed; stack
maxima 1432/872/1688 B. Existing objtool warnings remain.
9yITmo atomic Wyse/Asus-leased channel 11 ordinary 20 MHz run,
31 requested / 10 ms minimum spacing, warm-up plus eleven
delivered measured reports (terminal dialog zero with TMR).
Warm-up 938 fine, two stages, 145.306015 ms; fresh eleven
zero coefficient reloads, all verified physical ACK and cleanup.
Mean 1.862927 ms, range 1.530077..2.587991 ms.
All twelve actual fine estimates and both prospective timestamp
lanes exact on independent original RV32 replay. Complete
capture accounting, BPF invalid/read/output errors zero; route
d803 restored, original connections restored and lease released.
The changed retire API physically exercised on the positive
path, and misordering/failure paths qualified in the model.

| Dialog | Fine | Service ms | PHY condition | Nominal residual ps |
|---|---:|---:|---:|---:|
| 12 | 1153 | 2.179544 | 0 | 1809453 |
| 13 | 1218 | 1.825140 | 3 | 2234875 |
| 14 | 1349 | 1.853645 | 3 | 2230138 |
| 15 | 1084 | 1.684158 | 0 | 1809375 |
| 16 | 1140 | 1.743772 | 0 | 1809168 |
| 17 | 813 | 1.717366 | 0 | 1762791 |
| 18 | 818 | 2.587991 | 0 | 1753880 |
| 19 | 1046 | 1.775584 | 0 | 1805950 |
| 20 | 955 | 1.753253 | 0 | 1809045 |
| 21 | 1076 | 1.841670 | 0 | 1809300 |
| 0 | 990 | 1.530077 | 0 | — |


Nine independent warmed bursts: 65 measured reports, 57
complete peer follow-ups. Seven flagged residuals across four
bursts, 2182735..2234875 ps, median 2188780 ps; 50 unflagged
1753880..1832040 ps, median 1768435.5 ps. Median separation
420344.5 ps. Additional channel 11 capture shows two flagged
events and no flagged/unflagged overlap, but between-run bias
remains; no physical calibration or empirical correction fitted.
Expanded actual native fixture 22080 B SHA256
d12cb573d4894b17321457c9161fbbb70f44d5e6a8f11c596c46b9fb6f24f505.

Evidence hashes:
- 9yITmo/burst-receipts.bin: 4454ad95561c666ee7223d9828dd047e84ba8c52a947f73b8878f8ec07dd8146
- 9yITmo/burst-trace.bin: b4b101d252afa4f5539e174412264095aedf89c52edf8aa3cfc52062d8d4bb78
- 9yITmo/host-rxd.bin: ee178baefa57273e8f2c4e59a5d6fd13069455c252ca90f29e2f70106f620a69
- 9yITmo/module-sha256.txt: 078a1db0d3d8acbd21272cd13672b452c9fd867fa6acd99fa4335b738284ed5b
- 9yITmo/qualification-summary.json: ced82bf70c95dc29baaaf99399d4288f79dc3efd459ca08b2315db2dd8106dd7
- 9yITmo/repeat-first-capture.bin: 1e1fa3bcdaf0f960504a956c16c2298fef40fe11c110e99a1205ae3de7b1fbae
- 9yITmo/repeat-first-result.bin: a3b8104fabca84ae4b5f06d4c33543eefe996f415746d5df3498ce8c9e014b3f
- 9yITmo/repeat-first-trace.bin: 27a25adabc10d8aa6be9b6571c72147b879fd06f0f7ac08d9353734742691262
- 9yITmo/repeat-mode.txt: 10159baf262b43a92d95db59dae1f72c645127301661e0a3ce4e38b295a97c58
- 9yITmo/report-1-replay.json: 229c085d27e21d826ec8929d56e8761be41923ba825c40c81c38bee019507b79
- 9yITmo/report-1-timestamp-oracle.json: d7eb6505c0afdef12ae265febfbc15ad0928dd20e9b22deb22a36cdb0f440482
- 9yITmo/report-10-replay.json: eabf92094947fe16541a71ee31c358a463a92fe189ad9a279cde47bb9d315878
- 9yITmo/report-10-timestamp-oracle.json: 952fec57b083adae374e570ce371d16c5ed69f14e5ba20158c91115ab6e9bcd1
- 9yITmo/report-11-replay.json: 9e563a48d188495200017aa04efa3aa53e1c881bf25d557ee02da428b874b4fc
- 9yITmo/report-11-timestamp-oracle.json: 27d60bba996b2228556e6f1ccdc19a6d275a3ec716747f596b40a32e05eb5379
- 9yITmo/report-2-replay.json: a15192dcf9c23497d3ec5ba58da92488d33b61a007c8f012b48a477b1f6a6dbc
- 9yITmo/report-2-timestamp-oracle.json: f2a773c9c720f07d116b6c5054005e3a9965f96cfd70f76c0a5d18970e08479b
- 9yITmo/report-3-replay.json: b1c6b660af33e5ffca5cb84c7c79ee8154c36af601c021ed5112cf93887ab237
- 9yITmo/report-3-timestamp-oracle.json: d7f60ed7b5d81a087f44fa2d26a7fb16a6fbb04139974194e783544d333c3c42
- 9yITmo/report-4-replay.json: 6630322e2a85da409a588f207e7e7dd95b00ee1383e3ef7aad36214a79b86702
- 9yITmo/report-4-timestamp-oracle.json: c7446a03827d0ca940f977184024a8541d4a6b85133a5460672286143b7ce176
- 9yITmo/report-5-replay.json: 9e12bb4aee7616073e7a8debf23bfa2fd6c06e67013adb2c18e718ce716d30d6
- 9yITmo/report-5-timestamp-oracle.json: 546eee258992ae521434237daf56db7dc89aae4276a8489591f4dc72fec7677a
- 9yITmo/report-6-replay.json: b7331cff07f92158495a293592f2906d141dac24c4c22166e73e9982f6704818
- 9yITmo/report-6-timestamp-oracle.json: 5923f7127c486271a1145287002a0df08c75f3b5172e35f1e4b45785ac178b70
- 9yITmo/report-7-replay.json: da87021a31335b40e46f444d74307752295b025c00627192f1a8a131fc53ea27
- 9yITmo/report-7-timestamp-oracle.json: 76a9b9b413e89395f4ce5c0d76b18b975e719fd02b354b751345f5aa9f12ddc2
- 9yITmo/report-8-replay.json: 7d965d7b65b0e34cc65562fb0dd2567400ce84f485f02a00deb9d90e1896ca57
- 9yITmo/report-8-timestamp-oracle.json: facbd6b45c80b8c867af329c4ef60a1c09ab99c979992323f2632cbdfe15990c
- 9yITmo/report-9-replay.json: e4d2ef905422230c4ddcf1e3334fe53863ab14dd12740f15fb5b645fcb144765
- 9yITmo/report-9-timestamp-oracle.json: 1620372ef80e3c5a340e0d4221ce83211754623db04097c1db7eb0eb698576f0
- 9yITmo/snapshots.bin: 9aa67ac81ae7e4068a18022ad82ac5c66b8abab5570bbd238e86107649f784d8
- 9yITmo/warm-baseline.bin: 4ed3abe4c8ffcb7882e09a58530539a81c102fd0b34aab50fc739fcbef65594b
- 9yITmo/warm-replay.json: d536f2ff8dd17ca53b302297bf83ccc3ebe581e9ef741f546985dc52e418709d
- 9yITmo/warm-snapshots.bin: 21988655e7de98784ab31f2e7ecdb8b4366852bb7666f9c357c810494d0c3435
- 9yITmo/warm-timestamp-oracle.json: 4743abd60ef049e1ae387424c0843d6c0d3279d6d0b9be58fdb9927c9913493b

Final expanded fixture: 15/15 engine tests and strict affected Clippy passed; 63 total focused tests.

### Independent PHY flag consistency and terminal cancellation — 2026-12-10

The 83080cc8 retained flag read is not a second independent input:
it is exactly word six of the latched 83080cb0..83080cc8 array.
The diagnostic capture performs the later read in its engine-register
snapshot after the double PHY bracket. The old decoder accepted a
contradictory value, losing original input coherence at the transaction
boundary. Reject any disagreement before preparation; the coherent
flagged case remains accepted, without assigning a physical meaning or
correction to bits 24/25. Read-only inspection of all nine original
mode-7 burst receipt files plus their warm-up captures (74 total, cap
size 192, receipt size 248, PHY offset 48, ancillary offset 80) found
74/74 exact word-six/ancillary-two matches. No new RF trial needed to
establish that retrospective consistency.

A late cancel after successful engine cleanup previously destroyed the
only completed receipt while returning Terminated. It now rejects
without mutating the completed receipt or hardware, so the exact
physical latch remains retireable once. Mixed invalid input from a
foreign boot also invalidates residual history before any decode
rejection. Real captured inputs and the existing device model cover
both conditions, valid flagged input, late cancellation, successful
ACK, uncertain ACK and replaced owner. 63 focused tests, strict Clippy,
formatting and diff checks pass on the recovered baseline.

The native burst fixture now retains all three independently sampled
ancillary words. The 65 existing measured records were joined one-to-one
to the original nine mode-7 receipt files on the exact 48-byte TMR and
32-byte PHY block (receipt capture offsets 136 and 48 respectively).
Every key matched exactly once and all 65 receipts were consumed. The
12 bytes from capture offset 80 are appended to each original 55-byte
timing record; frame and terminal-feedback framing are unchanged.
The resulting native-burst.bin is 22860 bytes, SHA256
200c03b383322bcd03b49ded34bb5ffd54ebdb3751c6a7c99161a279fa223c7c.
All recorded inputs decode with their independent flag read; toggling
bit 25 in only that read is rejected. Transaction/binding tests also
use the recorded PHY, ancillary, table and bias rather than copied
constants. The first NZPjJa actual retained bias is zero, independently
confirmed by report-1-timestamp-oracle.json; the previous modeled -32
bias was not a property of that capture. The model still yields the
original 90-tick estimator result and same expected timestamp pair.

Prepared 6.18.64 x86 kernel build of wireless_mt7925.o passed with
managed sccache and pinned toolchain: 694 functions, maximum frame
1640 bytes against the 2048-byte limit; maximum emitted FTM frame
792 bytes (Snapshot::observations), ReportTransaction::new 456 bytes,
EngineTransaction::new 232 bytes. This is a core object check, not a
fresh physical module/production backend qualification of generic methods.

Final fixture regression: 28 base, 15 engine and 20 transaction tests
passed, strict affected Clippy, formatting and diff checks passed.

### Original report dispatch and bank-specific read provenance — 2026-12-10

Original e0060c8c, e0061302 and e0061392..e006143a control
flow was rechecked against selector-decoded.txt. The BFOZ insertion
(2,5) after shift right six produces `(metadata >> 6 & 15) << 2`.
The ordinary parser checks the ready operation (ROM dispatch 8293b8
= 82b4cc, logical RMAC field group 13/14 offset 2c3, 101 bounded
read attempts), then accepts flag bit nine or classes five/eight.
Class five invokes separate e00607a4 (ROM dispatch 8294cc =
84587a, 1001 bounded checks) and sets workspace 16b, which can
replace the request via e006074c. That class is not yet a qualified
ordinary input. Class thirteen bypasses the special preparation;
other classes with flag bit ten take e00612c6/e006117a instead of
ordinary bank enable and return preparation code two. e0061404
bypasses the TOAE fine engine for code two even if PHY format is
ordinary. Native geometry decoding now rejects that special path,
class five and missing flag-nine outside class eight. Real ready,
route and MCU exclusion still require backend ownership.

All 74 native receipts (including warm-ups) have class thirteen,
flags 2700, metadata 0340 (69) or 034c (5), and request header
0102 (67) or 0502 (7). No class-five or special report physical
acceptance inferred. Synthetic control-flow cases cover class 5,
8, 13 and other classes with and without both relevant flags; real
transaction tests reject special preparation before any MMIO.

The latched PHY input helpers e00ac9a0/e00ac97c/e00ac98e use
logical selector: 83080cb0..83080cc8/83081000 or their +10000
bank-one counterparts. The front-end helpers e00ac736/e00ac8b8/
e00ac8ca instead shift their physical argument by 20 bits:
83080c40/83080ce8/83080cc8 or +100000. Banks now exposes both
original address sets; duplicate-read agreement is required only
when the two addresses alias. The production executor remains
restricted to logical and physical zero (other bank reset/ownership
not qualified). The geometry decoder does not conflate distinct
registers or imply a new runnable band. 35 affected engine and
transaction tests and strict Clippy passed with managed sccache;
formatting and diff checks passed.

A further read-only stock-control trial on channel 11 was planned
with atomic Wyse/Asus lease. The unprivileged invocation exited at
runuser, and the authorized sudo runner returned password required.
No capture or RF change occurred; lease released. Older 112-word
post-only snapshots (five stock captures, 640 records each) contain
four distinct apparently held coarse values, none flagged, but do
not provide the required pre/post coherence. Current two bracketed
stock captures still provide six coherent unflagged latches and
no flagged stock condition. A new privileged stock run is required
to extend that comparison; no fitted correction or calibrated range.

Prepared x86 6.18.64 core object recompiled after d26f3a01:
696 measured functions, largest frame 1640 bytes; largest FTM
frame 792 bytes, ReportTransaction::new 456 bytes. All below the
2048-byte gate. No new physical module or generic-backend stack
qualification implied. Managed sccache and pinned toolchain used.

### Channel-11 stock MCU control via cold-storage root SSH — 2026-12-10

The user supplied the authorized privileged route: SSH root@asus from
cold-storage, with the campaign hardware-run and atomic Wyse/Asus lease
retained. Root Git ownership check needed only the exact claimed
worktree safe.directory in command-local Git configuration; no global
Git or sudo policy changed. Existing exact module SHA256
4759ad5da45fee22255ef4fff0c39ac4a34299d29e9ee0e2b7c22de53d0358eb
ran in stock monitor mode (native_measure=0, route mask/value zero).
Capture ap-test-56zvNL, 31 requested and 31 captured FTM frames,
25 units minimum delta, channel 11, 20 MHz. Stock responder successes
52 -> 53, zero failures, capture 640 snapshots and 31 BPF records,
invalid/read/output errors all zero. RMAC route d803 unchanged.
Three distinct bracketed coherent latches (coarse 739226, 8850536,
15375790) all bits 24/25 clear. Stock workspace rows 34 and 59 have
stable ready pairs from the preceding selector/coarse, with new
selectors 113 and 164 respectively; reject via exact second-lane
reconstruction. Row 82 has selector 164, dialog 34, first 384823530,
second 384367532, coarse 15375790, fraction 52, raw fine 1002,
local 113999500 ps, peer 115800630 ps, residual 1801130 ps, peer
validity clear. Original condition bytes both zero. No calibrated
range or flagged stock event inferred. Across three bracketed stock
controls there are nine coherent unflagged latches and six
reconstructible workspace/feedback pairs.

Added the three actual bracketed rows to stock-feedback.bin using
original frames matched by RX vector and next dialog. This exercises
rejection of two stale pairs and acceptance of the later corrected
pair for the same selector. Fixture 6983 bytes, SHA256
9ee6d320ca1098c4806644bfc4dab8ea82b6eadcab72248c896aa32b7c6533a8.
Original capture directory on Asus:
/home/jan/analysis/mt7925-ftm-20261207/hostapd-preparation/ap-test-56zvNL
- snapshots.bin a66b3f39468b5c5e20ac2929d4346828bfe7b70920833c6d4a8cec2561d8c03c
- stock-conditions.bin 1d73f9c0d21b9c22b59aa124183a5b197531693f63db9761b71d557daa2884ed
- host-rxd.bin 3b1ab776f7c5d8af4d9df232b162a62014ee3d425345016a5e7018e0dd33652f
- stock-condition-summary.json a38b352f873891b6db663ddababa6c32fffcad4f2707086b99091e01c50d9cc7
Asus Monsanto Wi-Fi and wired management restored; Wyse original stock
kernel, wired management and managed disconnected Wi-Fi restored;
monitor and diagnostic module removed. Both radio leases released.

Expanded stock freshness regression passed; strict engine-test Clippy,
formatting and diff checks passed using managed sccache.

### Channel-1 and maximum-spacing channel-6 stock controls — 2026-12-10

Recovered all 35 prior checkpoints after claim expiry into
wr-ftm-20261210-1744 (same base 45e2c335; restored tree f8b652a6).
Two independent stock MCU controls used the existing exact diagnostic,
atomic Wyse/Asus lease and authorized cold-storage root SSH.

- ap-test-8sgSuF, channel 1, 31 requested, delta 50: 640 snapshots,
  two bracketed PHY latches (coarse 667704 and 15409398), both bits
  24/25 clear. BPF emitted 22 records with four invalid records;
  the entire run is excluded from timestamp-pair qualification.
  Snapshot SHA256 e901bf85d5d551f47c952ee24e33b9dfa21c92025edb9f2b38c70bf7cab30616;
  condition SHA256 d47b4508bf7c6075b4518e4974e440d81d18a0e511bcc179e4b8fbf1121ce06c;
  RXD SHA256 1415f92826537825e11335360f8c38de24a4da66e4bf55fd9fb5521773043982.
- ap-test-R1kEL2, channel 6, 31 requested, delta 255: six frames
  captured without BPF errors, three coherent unflagged PHY latches,
  three exactly reconstructible bracketed workspace pairs. Rows
  28/54/82, selectors 12/19/30, dialogs 11/13/15, residuals
  1760367/1760740/1760535 ps respectively. Span 373 ps, observed
  frame-to-ready 40.018615/40.512467/41.276154 ms. Row 82's later
  PHY coarse no longer matches the original workspace; do not infer
  its condition from that later read. Retained condition is zero.
  Snapshot SHA256 28c2903f66a76251cd40691911381c31cec3b678643b661bee14e95360990064;
  condition SHA256 597e2ce0e25cebf4020e7a2d331eb1040bc2cf4613300d8e3d10854b08c16ad8;
  RXD SHA256 3c111d8e88031a40b65fd0d3a24f3d7ec0b2f3c8a5be67eb0090975ecc220c5b;
  qualification JSON SHA256 a0681b0396cf2388e410acc2d677847f0ed20e79c99536078c46ae0cd3e59dcb.

Four clean bracketed stock runs now have 12 coherent unflagged
latches and nine reconstructible workspace/feedback pairs. The
invalid-RXD run adds two coherent unflagged PHY-only latches, not
qualified pairs. No flagged stock event; sample count and collection
bias do not establish that flag assertion is exclusive to host routing.
Independent residual-class analysis in Notion 432f74be902081899ed5dd73764e2d96
finds median within-burst flagged excess 425830 ps (seven samples).
Do not treat this as calibrated correction. Stock regression fixture
now 8777 bytes, SHA256 1ce7bab546165f6ee24cf539b52880d6e22c260a8a2890dd2dcdc3fd3bc973bb.
Expanded focused test and strict Clippy passed, format/diff clean.
Both radios and original connections restored; both leases released.

### Unlatched stock PHY flags are not exclusive to host routing — 2026-12-10

Read-only comparison of all five bracketed stock runs, including
8sgSuF (RX capture invalid, retained for register-only analysis).
After the final coherent held latch (RMAC high nibble 15), require
state 6, RMAC nibble 14 on both sides, route d803 on all four reads,
exact agreement of independent word-six/ancillary reads and repeated
low coarse word. These are explicitly unlatched samples, not complete
coherent FTM inputs. The stock MCU workspace selector remains at its
last processed report while later PHY words continue changing.

| Capture | Last held row | Both clear | Bit 25 only | Both set |
| --- | ---: | ---: | ---: | ---: |
| haLTsx | 77 | 294 | 10 | 17 |
| qTjqJA | 86 | 153 | 1 | 15 |
| 56zvNL | 81 | 149 | 1 | 32 |
| R1kEL2 | 80 | 319 | 2 | 1 |
| 8sgSuF | 73 | 329 | 6 | 3 |

Totals: 1244 clear, 20 bit-25-only, 68 both set, no bit-24-only
observations. Rows are not independent events and do not establish
which RF frame produced the unlatched state. All 14 distinct held
latches were clear, including the two from the invalid-RXD run.
Thus bits 24/25 themselves are not exclusive to host routing, but
no flagged stock timestamp pair has been established. Median full
snapshot read 964–1073 us, sample period 1973–2042 us; stock holds
three latches for tens of milliseconds each, then remains unlatched
until session retirement even as raw PHY counters keep changing.
Repeatedly sampling unlatched words cannot improve paired coverage.

Reproduce on Asus in
/home/jan/analysis/mt7925-ftm-20261207/timing-handoff/fine-correction/stock-unlatched-conditions-20261210
with `uv run --no-project python analyze.py`.
Script SHA256 348e447e23684ef077559d65af484272283ce5a0bed192dbd475ada51592db96;
result SHA256 548544bab7582f59a92c0547816e12f369dbd9fd8cd9d4eceb6da2caf7daeabe.

### Rebuilt native diagnostic, matched channel-6 spacing — 2026-12-10

Rebuilt the isolated diagnostic against the recovered current Rust
implementation (45aa4f7a) and exact Wyse stock 7.4.0-rc1-2-cachyos-rc
headers/toolchain through managed sccache. Module SHA256
dbb2bc6efe2b37a5f8b72c977b967a1c17f68e8eb2e9d15511fdc58188d7d54f.
Link, modpost, BTF, vermagic and stack gates passed: native.o
19 functions / 1432 B maximum, mt7925 334 / 872 B, mac80211
447 / 1688 B. The initial final module-object compilation hit ZFS
allocation-clock EIO; managed retry succeeded (sccache-deduplicated
#1243, comment 7593778307). No local compilation bypass.

Atomic Wyse/Asus lease; ap-test-i1z6rE, channel 6, 31 requested,
delta 255, 64 work units per batch, selector shadow, mode 7.
Warmup 136.685591 ms, 106 batches, two stages, 1344 coefficient
writes. Six subsequent reports and five peer follow-ups, zero BPF
capture errors. All seven measurements including warmup match
independent RV32 search and timestamp oracles. All cleanup and
exact report ACK verified; all fresh reports single pass, five
single-stage and one two-stage, no coefficient reload. Fresh mean
service 2.171810 ms, range 1.844721–2.876204 ms, maximum batch
2.402069 ms. Host route d001 restored to d803, original network
connections restored and both leases released.

| Dialog | Condition bits 25:24 | Peer-minus-local residual (ps) |
| ---: | ---: | ---: |
| 12 | 3 | 2183555 |
| 13 | 0 | 1758962 |
| 14 | 0 | 1758038 |
| 15 | 3 | 2184218 |
| 16 | 0 | 1759128 |

Clear median 1758962 ps is 1573 ps below the separate stock control
R1kEL2 median at matching requested channel and spacing. Flagged
excess relative to native clear median 424593 and 425256 ps.
The residual class persists with current implementation and exact
oracles; this is not calibrated ranging or an identified correction.
No flagged owned stock pair has been qualified.

Aggregate: ten warmed bursts, ten warmups, 71 fresh native reports,
62 complete follow-ups (nine flagged and 53 clear). New fixture
24951 bytes, SHA256
3fbbbc73f4fc62c90ef39ba8630a7c6e879341327c4b9ab52e6d66309d94b57e.
All six records retain raw frame and report, actual bracketed table
gate/bias, independent ancillary words and oracle timestamp lanes.

Evidence root: /home/jan/analysis/mt7925-ftm-20261207/hostapd-preparation/ap-test-i1z6rE.
SHA256:
- burst-receipts.bin 0a542a024e251705f7a3deb3e34134cc25333d626626165290f8f4261fce43a9
- burst-trace.bin 6847abea2c8c38b0b5641332d944c9bea62cf888ad4f24969c42bff8efc9b2ed
- host-rxd.bin bfd137235162233350a70290a76f72a10d50b79fe3ee6dbfe03bea3970c95119
- snapshots.bin f6f7ee20579e76fee1cf3fc350b63988b437cf91898b63b38609b64889badaf1
- qualification-summary.json eed6e3860c8025ae86178e789b2344f143adace6de57f9498c170680521ba7ab
- repeat-first-capture.bin 21bc8f06846d32e0f1dc882c246598d368933f2d19782b423548a144806f1e00
- repeat-first-result.bin 1b0ace37dc0f1c4a3813db36aba4cee8f15f70360639a8480313bda1feb8a03c

Canonical diagnostic sources retained unchanged. Isolated build
source hashes: Kbuild 9a817396ed44779b888dbe414f560fac7656f7ad6efbe8da653a32f48900e545,
capture.c 4827d65a50738bc8fd949d22bc82351ff969d5a3af47f6a47f3778ab89942f28,
native.rs 4f75c651730de5d5a19d8a26033a93e9a115dcaafc843d64f06e5d59febced28,
native_probe.h 908b95f570c9b0a734f19105c5fbf1408f2aa1cccc8533b9bf20e82142c4bdc3.

### Independent short stock sessions and stock engine phase timing — 2026-12-10

After claim expiry, recovered all 38 commits from 90c012e9
into wr-ftm-20261210-1849 (identical tree e112db98).
Under a fresh atomic Wyse/Asus lease, used the existing exact
stock diagnostic (4759ad5da45fee22255ef4fff0c39ac4a34299d29e9ee0e2b7c22de53d0358eb)
with six requested frames per session, on three channels.
All 18 captured RX frames were clean. Six coherent held latches,
all flag-clear, six exact reconstructed workspace/peer pairs:

| Capture | Channel/delta | Dialog | Residual ps | Frame to observed stable pair ms |
| --- | --- | ---: | ---: | ---: |
| ZFrmaI | 6/100 | 11 | 1749366 | 82.250 |
| OUKHzn | 11/255 | 11 | 1819961 | 40.586 |
| OUKHzn | 11/255 | 13 | 1820027 | 40.862 |
| OUKHzn | 11/255 | 15 | 1821363 | 41.709 |
| ryPYvq | 1/255 | 11 | 1741349 | 70.354 |
| ryPYvq | 1/255 | 14 | 1720369 | 70.637 |

Seven clean bracketed stock runs now have 18 coherent held latches
and 15 reconstructible pairs. No flagged held stock sample.
The two earlier invalid-RXD PHY-only latches remain separate.
The new rows retain original frames, full bracketed workspace and
unchanged consecutive snapshot evidence. stock-feedback.bin now
12383 B, SHA256 8db3bd8bc61495f12f94c7cf74d473822df04c7d627ca399429b57ca430b7a91.
Both radios restored to original connections, both leases released.

New evidence: stock engine phase attribution across all 18 clean
held latches. Require active session, stock d803 on all four route
reads, ready nibble 15 before/after, full matching PHY words.
Indexed selector readbacks at 830a5e64 show command bits 3:1=2
(coefficient selection) during EVERY held latch, including repeated
reports within the same session. All reach 0x37e4/5 (index 447,
coefficient zero, command bit4 self-cleared), then 0x8a/b (first
candidate, fifth word). Last observed candidate selector remains
identical in the following snapshot. This is sampled evidence of
repeated upload and refinement, not a complete write trace.

Conservative observation-span lower bounds use the start of the
later snapshot minus the end of the earlier snapshot, never assume
a known read instant within either capture:

| Phase | Min ms | Median ms | Max ms |
| --- | ---: | ---: | ---: |
| Full held latch | 35.230 | 36.948 | 79.137 |
| Before first observed coefficient | 4.034 | 4.826 | 6.456 |
| Between first and last observed coefficients | 25.731 | 26.909 | 28.062 |
| After last observed coefficient | 0.776 | 2.820 | 44.772 |

Post-coefficient span by last observed candidate index:
0 (13 latches) median 2.703 ms; 1 (2) 13.473 ms;
3 (2) 33.669 ms; 4 (1) 44.772 ms. Each final selector
identifies the fifth word of the corresponding candidate. The
relationship is consistent with ~10–11 ms per additional
refinement stage in stock firmware; no exact per-stage execution
times or missing intermediate operations inferred. The native
warmed path avoids repeated coefficient upload, and the previous
i1z6rE run measured 1.845–2.876 ms service for one/two stages.
This supports retaining the independently verified coefficient
certificate, rather than reducing required candidate reads.

Reproducible analysis on Asus:
/home/jan/analysis/mt7925-ftm-20261207/timing-handoff/fine-correction/stock-engine-phase-20261210
uv run --no-project python analyze.py
Script SHA256 d33e2b461dfd5a22af86ab2fd65e5a23be2d3eab31eb8a49f3bd60fe6624bdf9;
result SHA256 8c96fd159e191b2ba52c250aa7db6cd88cd0c50fa4d38f8859a3898300260dec.

New capture SHA256 (snapshot, conditions, RXD, qualification JSON):
- ZFrmaI:
  46aff86f06fe8cdfd372ab76e3bfaf164e096ec0019b4bcfc5795de9454685ab
  267bc274dff5b52456a16813dec65e5cea217c3835da4ed8c4425827e58ff73a
  e76f3ac5175812373f9139eeac8583ab6e1da43b4fbea2e08399f10104bcebea
  81b41a9856112c458517e7b4b7a89de5130f4bb83b4f91e90029544484bc8db7
- OUKHzn:
  b650c405ba3e2706fd0f98853f3f3fc17fb53faadbee8a23e020e34f57983f72
  e021153d4b0979a7ea56607fbfa21853bdaa2e8388b840932148eff25265c775
  c8b3881fc5f0bd05b4cba5564bba6a8d4453ef78fc2f52aac1de5664539a1d73
  70479baabd7c6e8d49683060bfa99169202d8d30a2c1a2c27c50b05d96c4f148
- ryPYvq:
  e91443a771933785b376c29971363a90ee139897e372d3797c50fabfb99aac4e
  3d864ffe3bc8e14a8842130d8899d057f5e14788080875c12d72689c8b6deb17
  d8ff18226bb4b52fa33169b5068c6e8dfd2ff8fa3080c206dbe2b8cf0161617f
  af68216188d112e9bb2bed4f38abeab8aae362cc7ae0bdd2cc7874e501a8274c

35 focused tests and strict affected Clippy passed, format and diff
checks clean. No calibrated correction or production exposure.

### Independent AX200 responder measurements and sparse native burst

2026-12-10, Asus AX200 firmware 77.563a6e92.0 cc-a0-77.ucode
(decompressed SHA256 1866a58a1daee56b120362122d5f7548b443b53d33f2558a7e4407d58fd27dab).
The firmware command-version TLV declares location responder config
0x08:04 v9 and MCSI notification 0x08:fe v3. The actual original
32-byte responder configuration was captured via iwlwifi_dev_hcmd.
The documented MCSI valid bit 9 and enable flag bit 2 were applied
through send_hcmd, with every other field preserved; the original flag
was restored explicitly. Both radios and connections restored and
leases released after each trial. The first two setup attempts stopped
before issuing the debug command because perf intentionally terminated
with status 143; the capture helper now handles that outcome and
rejects lost trace records.

Actual v3 responder payload is 2296 bytes, unlike the older kernel
header. Observed fields: dialog at 8 and 0x38, role at 9 (1),
peer at 12:18, AP at 18:24, raw u32 counters at 0xa8/0xac,
turnaround ps at 0x11c. The latter is exactly the on-air follow-up
TOA minus TOD for every matched record. A varying block from
0x150 through 0x2f8 resembles complex channel estimates but is not
decoded or calibrated. Raw modulo-32 counter delta times 3125 ps is
a nominal 320 MHz interpretation (7680 counts for approximately
24 us first-versus-subsequent exchange difference), not an
independently established clock domain or calibrated timing reference.

UbUE6M: stock joint capture, ch6, delta255, five MCSI records matched
to received follow-up bytes. RX capture had 294 invalid records and
is excluded from timestamp qualification; these matches establish
payload layout only.

Yosx1D: native ch6, delta255, six fresh reports plus warmup, five
unambiguous pairs, no invalid/read/output errors, exact independent
RV32 timestamp and search oracle matches with ACK. Mean fresh service
1.996 ms. Six responder notifications matched including warmup.
Fresh residuals ps 2186794,1879808,1763156,1763479,2188833.
Flagged dialog 12/16 excess over clear median 423315/425354 ps.
Under the nominal AX200 raw-counter scale, corresponding raw-minus-local
excess is 387000/416500 ps; responder correction remainder spans only
41986 ps across these five exchanges. This narrows the source of the
425 ns class but does not establish a calibrated correction.

1gVOm9: native ch11, delta25 (2.5 ms), 32 fresh action frames
including one retry, 18 actual TMR receipts, 14 frames without a
receipt. All 18 and warmup match original RV32 search and timestamp
oracles, with exact immediate ACK flags. The snapshot ACK counter
progresses through every count; a periodic status may already show
the next held latch (15) after the previous ACK's verified 15->14
transition. Final active state has count18/status14, final idle state
route d803. Mean fresh service 1.916 ms. Original dense qualifier
correctly rejects incomplete burst coverage. Separate sparse qualifier
accounts for every frame, exact TMR identities and full coherent
bracketed inputs. 16 unambiguous feedback pairs; dialog23 original
vector128 and retry vector132 have distinct receive identities, only
the latter has a receipt. Do not assign peer interval to either
attempt without additional evidence. Duplicate feedback for dialog22
is accepted once; terminal dialog0 has no future feedback.
All 31 MCSI records match received on-air feedback, 16 with qualified
native pairs. Flagged dialog30 excess 424034.5 ps over clear
noninitial median 1765307.5 ps. Nominal AX200 raw-minus-local excess
407750 ps, correction excess 9154 ps; total correction remainder span
43055 ps. A clear-bit metadata 034c dialog24 after the retry has a
508423.5 ps excess (2273731 ps residual), nominal raw-minus-local
excess 482250 ps and correction excess 19043 ps. Therefore neither
retained flag alone nor a single 425 ns subtraction can qualify
physical timing. No calibration inferred or production path exposed.

These two joint native captures used existing exact diagnostic module
4759ad5da45fee22255ef4fff0c39ac4a34299d29e9ee0e2b7c22de53d0358eb;
the previous turn independently requalified the current implementation.
Aggregate: 12 native sessions, 12 warmups, 95 fresh delivered reports,
83 paired followups; 11 dense-qualified bursts and one explicitly
sparse burst. 37 MCSI records matched in clean joint native captures,
21 joined to unambiguous native pairs (three flagged). Five additional
stock byte matches from the invalid-RXD session are separate.

Reproduction directory on Asus:
 /home/jan/analysis/mt7925-ftm-20261207/timing-handoff/ax200-mcsi-20261210
Scripts (SHA256):
 trace.py 8c9f8a65823682676c438f063ac6d692c3e0dcf2e2c308cc4831e880dca50a17
 compare.py f3a34b07a8c5687b4f165c8688571b5cac56e12db94efbdcd750396aa934e597
 trace-helper.sh 2a4ec55c8af2460f55767f444001dba107c00cc09fa87c2f777e82883def4947
 test-leased-engine-stock-control.sh a640bd0cef765f4e697acd12a4b7a0b1646576d8c499270a677b5720da4b8fbd
 test-leased-native-engine.sh ea787b1f67680b13457ba7680768f4f9c245584e8b37cb0c8908f3c70f7f91e3
 qualify-sparse.py 265330856187eaefa7ed1b8f7825df0da877252ec51828f6368295b0cd128e18
Original captures under hostapd-preparation/ap-test-{UbUE6M,Yosx1D,1gVOm9}.
Qualification/comparison JSON SHA256:
 UbUE6M comparison c2ddacc5764839c8ddd3c88e26f102f9edc8d9893a294725de7a1e8425e344db
 Yosx1D qualification 3b259e00cded979a9aa9ff03539f05f680f618e466ce9b210d9b9f481718763b
 Yosx1D comparison fee7978a6e3b07213a70809524b48f54d7aa9335a6084574cbfcf898f1b6d2cb
 1gVOm9 qualification f7d8066a7a10e1ce89406d2bb696682ecfa8fa4ab09055de06d1f539ca3efd61
 1gVOm9 comparison 19c56d217f130e7577bdffaeaf7ce2151c6ca7971e00c524dc32164754e80a63
1gVOm9 original capture hashes:
 hcmd.json 880a664b63c20e7b39a282bfc717f3d1f3655621f5a34ce565dda6a8db1952f4
 mcsi-config.json 3576a8dbe3872cb1055893c86cc293865bdf3f8aed33a56fdb93f341be3fad40
 rx.json 4492c47195d149054002db23785468d2be6dc9f69110d0e9a0dab32393a3190c
 host-rxd.bin 47c0bc6faa9de63be5e3261836ea726bd309bad3f5ad03fba023c5fe306faebb
 burst-receipts.bin 9a72412048b68670ce6c4003aad6765e65dfa0db72132b70cf05a1becd383831
 burst-trace.bin 4f87084adb4543075663db429a7092d865050627f8917a19593e697dd7f07718
 snapshots.bin a81be4bee3139b11beaaa81741776f32197425a6e3667075eb499ea830ca964d
Yosx1D original capture hashes:
 hcmd.json 45b6e850bf021b4d40502718e710bd216c0daa72b27f58182168816c922353d0
 mcsi-config.json 776df735971471e0aec143002255fc41cc57361c4f9504b8df8f1af15ca5543b
 rx.json c275f3c5168890af0835e2b3289213b6e9ed6541037b56608a5da08ba801456c
 host-rxd.bin 8bbadb01dd68bfce6170d01255c3d6cb14cb3c9c8839c05bb8602b3c02683f7b
 burst-receipts.bin 9863143b70955566eecf2ec20baf2623d7de5232cac60acbef8ef5811c0db0da
 burst-trace.bin d12cfc8c80e01a0063f2c4d918e706b960dd5ae61bfb1ebb2e1a7e2e6bc75cb9
 snapshots.bin 818df7669244a51b255382c20838fb004bb8e9dc0deb242e517d3e5371ede060
Fixture native-burst.bin 27042 B SHA256
 04a7b6a03b3ff1d79af2892ad90029c92a815bd3c5431efcaa70600d4f92f150
Fixture native-sparse.bin SHA256
 67131e242aad3c0f4208dae50419c916a3640c49151a425fbafee1da59a0f43d
Sparse fixture retains all original RX timestamps/descriptors/frames,
optional exact report and original oracle correction inputs/outputs.
No artificial TMR for a missing report.

Validation: all 36 focused Rust tests passed (15 engine and 21
transaction), including sparse capture. Strict affected Clippy passed
after two mechanical lint fixes. Format and diff checks clean.

### Short-spacing loss isolated to occupied host-routed latch

2026-12-10, same ch11 and exact existing diagnostic module
4759ad5da45fee22255ef4fff0c39ac4a34299d29e9ee0e2b7c22de53d0358eb.
Immediate-ACK control ng8BrL, requested delta25 (2.5 ms), 31
action frames, 31 exact TMR vectors, 31 ACKs and 30 matching AX200
MCSI feedback notifications; zero invalid/read/output errors.
One action has retry set, with only one observed reception of
that dialog; no inference about the unobserved earlier attempt.
Compare previous mode-7 estimator 1gVOm9 with same route d001,
channel and requested spacing: 32 fresh action receptions, 18
TMRs and 18 ACKs. All 14 missing-report frames were delivered to
the RX probe between -57.519 and +218.462 us relative to preceding
estimator end (host time, NOT on-air time; global CPU exclusion
can delay RX delivery). Mean frame-admission-to-engine-start
1.600 ms, mean engine service 1.916 ms. The two independent
observers receive the frame/feedback even when the MT7925 TMR
never reaches the host. This implicates held-latch service time
rather than the RX parser or sparse pairing.

Native 5 ms spacing (uOxFfo, ch11, delta50), 20 fresh action
frames, 18 delivered TMRs, 18 ACKs, 17 unambiguous feedback pairs
and 20 exact AX200 MCSI feedback matches; all delivered reports
and warmup pass independent RV32 search/timestamp oracles.
Missing dialogs13/16 delivered +2.173/-209.371 us relative to
preceding engine end. Mean frame-to-engine-start 1.600 ms,
mean service 2.015 ms. Higher spacing improves coverage in this
capture but is not sufficient to guarantee all measurements.
Actual negotiated/emitted frame count differs between runs;
no claim about requested versus delivered on-air frame count.

The original lab driver executes the final engine batch and exact
retirement in separate stop_machine calls, then clears the entire
RX pairing array after the CPUs resume. A report arriving in the
post-ACK/pre-rearm interval could be lost from the diagnostic
pairing window. This race is distinct from physically absent TMRs
in the captures above. Correct lifetime boundary is the verified
physical ACK, not return to the sampler. Subsequent experiment
uses inline retirement in the final bounded execution batch and
publishes the new pair window before other CPUs resume; retained
ownership verification and bounded work remain mandatory.

Reproduction: Asus analysis/mt7925-ftm-20261207/timing-handoff/
ax200-mcsi-20261210/analyze-delivery.py, SHA256
f5eb73f2baa46c2ce41bd4788c9a97934938e90460175e98fac1ca02146c6776.
Original captures under hostapd-preparation/ap-test-{ng8BrL,uOxFfo}.
No calibrated range inferred, no production route change.

### Inline verified retirement and measured ACK boundary

Isolated exact-stock-kernel diagnostic rebuilt against current Rust
implementation (22b124db) with the versioned lab-only
`scripts/physical-wireless/ftm-lab/inline-retire.patch`.
The patch changes successful mode-7 retirement to occur in the final
bounded stop_machine invocation, after restoring the original
apertures. It uses the same Rust transaction retirement and exact
owner revalidation/W1C/readback, not a bypass. At the verified ACK,
while other CPUs remain stopped, the old RX pairing window is
cleared and a new fence published. Both RX callbacks check the
timestamp against the fence under the pairing lock; delayed
pre-fence callbacks cannot populate the next window. Subsequent
sampler rearm does not erase post-ACK records. Warm-to-fresh
route transition explicitly clears the old window.
New retire-events debugfs blob retains device epoch, report
serial, before-W1C timestamp, verified ACK/fence timestamp.
This patch is diagnostic only; production device integration
should use owned device access instead of global stop_machine.

Exact base source SHA256 (original lab native-module):
 capture.c 4827d65a50738bc8fd949d22bc82351ff969d5a3af47f6a47f3778ab89942f28
 native_probe.h 908b95f570c9b0a734f19105c5fbf1408f2aa1cccc8533b9bf20e82142c4bdc3
 native.rs 4f75c651730de5d5a19d8a26033a93e9a115dcaafc843d64f06e5d59febced28
 Kbuild 42cf44f32e4c76b7326a3e5171244523c495e3a34ff04f32b0d0f87ef2bfeae6
 build-native.sh bed6445f8115aaa393d347c0906dd9b142a4392c087d9e8555e3fa9f3cbafa7a
Versioned zero-context patch SHA256
 9d3bdbedd979b21ce90ad61a1bffdbb85a54362328d07f95936cd53c3d0035d8.
Applied to exact original copies with patch -p1 and cmp confirmed
byte-for-byte identity with the physically exercised source.
Build using the original exact Wyse 7.4.0-rc1-2-cachyos-rc
headers and managed sccache, with Kbuild redox-root redirected
to this worktree. Link/modpost/BTF/vermagic completed; existing
objtool long-symbol/.stack_sizes warnings remain. Stack max:
 native.o 1432 B / mt7925.o 872 B / mac80211.o 1688 B.
Module SHA256 a352734ef78ce10176f5fdb31a696bd097cfc4470754578aa84536bd4f0188f5.
The initial oAZcIb attempt stopped during cold coefficient upload
(20 batches, 19.502 ms, ESTALE from owner verification, no ACK).
The original route was restored, and module unloaded. Warmup
failure occurred before inline retirement, and is not included
in any qualification count.

Repeat cy5stl ch11/delta25: clean RX capture, 31 fresh action
frames, 18 TMR receipts and exact verified ACKs, 17 unambiguous
feedback pairs, one warmup, all original RV32 search/timestamp
oracles exact. All 31 AX200 feedback notifications match on-air
bytes. No TMR for the other 13 frames. Inline retirement does
not solve the short-spacing physical loss.

| Diagnostic interval | Minimum | Median | Maximum |
| --- | ---: | ---: | ---: |
| RX probe delivery to verified ACK | 2.838 ms | 3.223 ms | 3.945 ms |
| W1C write, readback and fence | 7.866 us | 8.010 us | 8.045 us |
| Verified ACK to sampler return | 35.172 us | 91.590 us | 301.352 us |
| Missing-frame delivery minus preceding ACK | 14.340 us | 83.914 us | 98.182 us |

All missing-frame callbacks occur after the preceding verified ACK;
the corresponding TMR never arrived at the RX probe. These host
arrival times are not air times. Mean frame-to-engine-start is
1.462 ms and mean engine service (including inline retirement)
1.968 ms. The bottleneck is the combined admission and estimator
service time, not the ~8 us physical ACK or the post-ACK table
reset. Next useful experiment: reduce admission overhead by
avoiding unrelated diagnostic MMIO reads and sleeping after a
newly verified retirement; preserve both complete PHY reads,
independent ancillary duplicate, ownership/route checks,
exact pair selection, table provenance and full estimator prefix.
Production integration must avoid diagnostic global CPU exclusion
and establish supported minimum spacing and cold image policy.
No calibration or guaranteed minimum spacing inferred from these
finite trials. Both devices restored and leases released.

Cumulative exact native qualification: 14 successful warmups,
131 fresh delivered TMRs, 117 unambiguous feedback pairs, 14
sessions (11 dense, three explicitly sparse). 88 AX200 feedback
matches in clean native captures, 55 joined to unambiguous native
pairs. Immediate-ACK controls and failed warmup remain separate.

Reproduce delivery comparison using the native Rust capture analyzer
and original RXD/FTM decoders (no duplicate RX parser):

```sh
lab=/home/jan/analysis/mt7925-ftm-20261207
cargo run --locked --offline -p wireless-mt7925 --example ftm_delivery -- \
  08:5b:d6:35:2e:2e 28:2e:89:bb:b9:8a \
  "$lab"/hostapd-preparation/ap-test-{1gVOm9,ng8BrL,uOxFfo,cy5stl}
```

Use the managed Rust compiler wrapper and pinned toolchain. Output is
tab-separated inventory, exact ACK events, source digests and integral
nanosecond timing statistics (median multiplied by two, mean as sum/count).
Only captures ending in a successful `validated` marker qualify.
Historical script SHA256 25e543461bc740fa725b99c080436b3a0ea33ffa6aa3f86e14d65aa94a5c0677.
cy5stl capture SHA256:
 delivery-summary.json 3a7a5e550da5b1d8d0d1ec293f6cbaad6449247fba422568e1cac4eae8d4ebc1
 qualification-summary.json 754a95a11ae44830392c769c4dd7fa661df75776c8b87f0d6b764b7829f92d75
 mcsi-comparison.json c3837a9bbfe7b9515a49cf3f29f3fae047293d38c97231f227f44821bdbc52f2
 retire-events.bin 9e791c3474b6f2be6f32633e263ed0de1a58c1b39ad8a0221f98cc32d2d870ea
 burst-receipts.bin 17692ddc5a1c909a6797349d07beb679fd44edd157efd55994ad4e4a0917f173
 burst-trace.bin 38e7a6a203b7ac77ba3582a2ea01559fd3010fe234ffa349ad3dc55ae7965de6
 host-rxd.bin 6b5d52f28abcb1c66cea0d4ab5c25948e19c27c21c0fe7d0137f5e6522edf983
 snapshots.bin afbcbb2d830a4ac0660e5e06fdfa76546487f582cb65729ca09cd194444dfadc
 rx.json e84dd5d57768bb639724b8c401e03d7258c89750d02658bb30082552e15f20ea
ng8BrL original RXD/snapshot/RX JSON:
 74a044ea5a3b985187dde3e2b1556cee6736d60a3fd75c62f0b5a03551cdb110
 7098818ec3972e12500cf7dd43f2b752c1cb47e684d06653418ed0bfa9648549
 56fdd936398c6d56e449f88d413c87bbf15ce3982b7361a8e980b92973cb9a79
uOxFfo qualification, comparison, RXD, snapshots, receipts, trace:
 78c4a33d277a6c5f72efc12c5fef15b041768cb2db207244906c4a35fe62b9d6
 345a02a59f8fd7cbd6fe1b2eae42269952f056ac5d004b825b95e6756894a294
 138f6ef4187ea464f8e56b0ee8e150ffd62d0a35c9f9b79ed69a76d27e9ca2d3
 b688e56b9e2e14ca434d63b77b687c0dcc3e3fcc1c6e3d2d23cd99635a72d1c0
 f168251d51edc66d6a097c6b1a37d2f3165ad7d652d21c29dfee235dfc29035a
 30374b45cc8ba638929ff20e95ca3a781b432de63322cb40ca211cfe769b37bd

### Lean admission and newly observed latch/terminal hazards

2026-12-10. The full pre-execution snapshot of cy5stl had
median 946.736 us (mean 940.158 us), with mean latest
frame/TMR-delivery-to-snapshot-start 415.696 us and mean
snapshot-end-to-engine-start 82.564 us. Join each receipt to
the last prior bracketed d001 snapshot of its exact eight PHY
words and independent three ancillary reads. The enhanced
`ftm_delivery` reproduces these admission phase spans.

The selectable mode-7 lean path retains the state before/after,
workspace selector, table bias/gate, both complete PHY reads,
repeated coarse low, independent ancillary words and residual,
and every original route/ready check. It omits unrelated
diagnostic MMIO reads and does not sleep after successful
retirement. Omitted snapshot fields remain zero (not observations).
The original full capture remains a control. The first lean
trial XlO5Of, module SHA 5d299d7c7ef50a6691784c1373c3ae3302d409226ea096522614764fd94ec71f,
delivered 23 TMRs for 32 fresh frames, median snapshot
249.507 us and median RX-to-verified-ACK 2.434 ms, but its 640
samples ended before MCU idle. Route restored by original
cleanup; exclude from complete-burst qualification.

Replace the fixed lean sample count with bounded completion:
up to 2048 records within the existing 3 s command wait,
require exact state1 before/after and d803 on both route reads,
ready not held, actual prior host-route transition. Original
full mode stays at 640 samples. Fail if idle is not observed.
Module SHA256
 366c253dcfdfeb869836f320cf6501291b99b1b5dda9911e60f6c2847e5fc500.
Exact stock kernel link and 2 KiB stack checks pass
(1432/872/1688 B). Actual clean qualified native captures:

| Capture | Delta | Fresh frames | TMRs | Feedback pairs | Median snapshot us | Median RX-to-ACK ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| cy5stl full inline | 25 | 31 | 18 | 17 | 946.736 | 3.223 |
| Pge0WS lean | 25 | 31 | 22 | 21 | 265.725 | 2.481 |
| f1svtQ lean | 50 | 20 | 20 | 19 | 262.628 | 2.444 |

Pge0WS mean admission 0.776 ms, mean engine service 1.889 ms.
f1svtQ mean admission 0.708 ms, engine service 1.925 ms.
All 42 fresh reports and two warmups match original RV32
search and timestamp oracles; all 51 AX200 notifications match
on-air feedback. f1svtQ is complete for the 20 emitted fresh
action frames (not a claim that 31 were emitted).
Replayed exact ACK event rather than sampler return as the
same-epoch admission boundary. For captures with retire-events,
require exactly one event per warmup/receipt, epoch+serial match,
original delivery before start, before-W1C < verified ACK <=
end, and next RX after previous ACK; next engine start still
after previous engine return. Warm-to-fresh and old captures
without events retain the original stricter return boundary.
Versioned replay patch changes no estimator oracle operations.

New selectable event-driven admission: wake sampler only when
exact RX vector has one frame and one TMR, increment generation
under pairing lock and wake outside it; 400 us bounded fallback
for route/ready transitions, no new busy polling. Wake is not
proof of latch identity. Module SHA
 3e5764049bace1543b36e2895ff199e7966866d4ca363f2576727f5e4ceef4d5.
Two runs exposed distinct failures, excluded from full-burst
qualification:

- z28K5W delta25, 31 frames, 9 exact target TMR deliveries but
  8 accepted/ACKed measurements. Dialog21 vector227 had exact
  ACK (serial9) at 33.842 ms relative to route. Dialog22 vector232
  and TMR selector231 were delivered at 34.382/34.401 ms. A new
  ready15 latch was observed in rows35 onward. Its full stable
  PHY words changed from
  00001071 001c0008 4c003d16 46838400 0822cf2b 0a040000 20020c00 80000000
  to
  00000552 00200002 51003208 46837c00 0822cf2b 04040000 20020c00 80000000.
  Both ordinary; all 43 coarse bits identical (136498987).
  Previous TMR timestamp 3412905475 ticks, new 3426761000 ticks;
  new raw local interval using stale coarse is 3571581250 ps
  rather than previous 107700000 ps. Old low-word exclusion
  silently held this latch until firmware idle. Do not assign
  stale coarse to the new TMR or assume a second coherent read
  alone proves freshness. New Rust checked_ordinary_snapshot
  rejects repeated full counter within same independently
  bounded counter domain; test exact real pair and valid low-word
  equality with changed high bits, wrap to zero, alternate and torn
  snapshots. Do not infer identity merely from differing coarse.
- TvglqQ delta50, 22 target frames, 21 target TMR receipts/ACKs
  (dialog12..32), terminal dialog0 no TMR. At ~645.896 ms after
  route establishment, an unrelated TMR (flags 2500, selector cb,
  peer 12:0f:fc:e0:ea:72) reached global host route; new ready15
  and no target pair. Original bounded admission rejects ESTALE
  and restores route, rather than assigning it to the target.
  Target exchange had already finished transmitting by ~132 ms.
  This motivates early terminal route release, not broadening
  the target peer filter or accepting unrelated reports.

Rust regression corpus now preserves five independently
qualified bursts in native-sparse.bin (134 fresh original
action frames, 96 exact delivered report inputs, 90 feedback
pairs; one ambiguous retry source and five terminal reports).
Size 43161 B, SHA256
 9b175a9bfcf5a9e15962d32619e496446de9ca0086054aeb3905fb3d3c57554f.
Original first capture regenerated byte-identically; subsequent
captures uOxFfo, cy5stl, Pge0WS, f1svtQ. Generic per-capture
expected inventories and original oracle results, retry identity
and duplicate feedback retained. 37 focused Rust tests passed
(16 engine, 21 transaction), strict affected Clippy passed,
format and diff clean.

Current aggregate fully qualified native: 16 warmups, 173
fresh delivered reports, 157 unambiguous feedback pairs;
139 AX200 feedback matches, 95 joined to qualified native
pairs. Preliminary/incomplete/rejected trials excluded.
Patch sequence under scripts/physical-wireless/ftm-lab:
inline-retire.patch, lean-admission.patch, event-admission.patch,
terminal-route.patch applied in order to exact original lab
sources identified above. replay-inline-retire.patch applies to
fine-correction/replay-native-trace.py (base SHA
 433d0eb79ca66c8274cd37b9f5237aee85dc642c9a3f91a3c7baa567c401bd6a;
updated be17d2701f8259650ab9d37814d8851fd9752152fdf4b7797a4c861fff2da553).
Both source sequences verified with patch -p1 and cmp.
Lean/replay/event/terminal patch SHA256:
 69ee7387955cc290e123ef91febff5fe7b9f8e0a9d65831fe792b43bd5b79db9
 142a3c8ece8dbb74c1cbb110a42fe0d29d606341b53dc0dd77a9468b099c1e44
 570e57c66fc706b9a4f982ca87b17548c33fb2265c7d324b164a2042c5c75de0
 af46208996f36a4b4e5fb1f6ffd2c6ce2c4bce91509a6044fa33dc317acc6f04
Historical analyzer SHA256 (archived external lab copy at
 timing-handoff/delivery-replay-20261210/historical-analyze-delivery.py)
 497cb53c3c9a736735cc36ddd88006909e4a5e42e50da69cdacc70d3fbfaaba7.
Pge0WS original RXD/snapshot/RX JSON/retire events/receipts/trace:
 e9d09e07ad430ecec1ee68e2feb9869eb971df43e1577e7063b2b6de90691360
 9a1f8cd0f6341b1dddb459e7f104c1d0f4ae0d770bccb4dd3363435fd428f73b
 8009d5f5a68961303152c52b385db72c7e4513add7c3d607089a5bb587e30ce0
 2d4586b4827f04b09ccfcc10d1d4ce87d0010963b9687e589abe6d995af1466a
 4795e1b5cf3d7d675752208952cc5b8fdce788cff8cf50f65a4f4a7bc11821c7
 696b146d57e247bb066c75134c2d60d96015bd0e8c889ba6b46bac27e7cada1a
f1svtQ original RXD/snapshot/RX JSON/retire events/receipts/trace:
 ad38aa5de8299ee2962efa5a9b137999a7811c788018d7c5506cdbf0a69727cc
 5df4a91e1520d4fa8d9a393ab54a05668fde54d99d0abe154eacae9583348ecf
 0db2820508f6c3569154cf51221c13e6efae8cdd440efd0db47c5636a399fc2d
 4bab268bbcfc13b7c410564d517bac64087f4c6d9a4e476d7fa3d4ce1e70e475
 6ed0982367d781673926f7b0ad937112d518a9c69a8f689149de2912ced8ede0
 f3cdbc935d6336dce4a1a953f9c6c9fb7f2a59895d93061f6be1070795d91bbc

Final terminal-fence module SHA256
 1a355b3a82fcd4ec6e3fd7ca224dce997dd8bd531cff8670be55f6d3f7747a28.
Exact stock kernel link and 2 KiB stack gate passed:
native 1432 B (20 functions), mt7925 872 B (334), mac80211
1688 B (447). Both terminal completion cases verified:

| Capture | Delta | Fresh frames | TMRs | Feedback pairs | Median snapshot us | Median RX-to-ACK ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| yWs8F0 event + terminal | 50 | 21 | 20 | 20 | 262.651 | 2.284 |
| hofE2D event + terminal | 25 | 31 | 23 | 22 | 262.677 | 2.213 |

yWs8F0: all 20 nonterminal actions delivered exact TMRs and
verified ACKs; terminal feedback-only action has no TMR.
Host route restored after feedback-only fence, first active
state6/d803 observation at 140.261--140.483 ms relative to
route, final MCU idle at 820.616 ms. No late foreign TMR.
Mean admission 494.140 us; median delivery-to-snapshot
134.697 us. Maximum RX-to-ACK 5.197 ms.
hofE2D: 23 exact TMRs including terminal, 23 verified ACKs,
route restored after exact terminal ACK. Mean admission
446.946 us, median delivery-to-snapshot 126.812 us,
mean service 2.011 ms. Maximum RX-to-ACK 4.179 ms.
Both runs clean, command/capture error zero, all fresh and
warmup reports match original RV32 search/timestamp oracles.
Eight short-delta frames never deliver a TMR; the engine's
variable-stage execution remains a throughput constraint.
Do not assume bounded ACK latency below 2.5 ms.

AX200 coverage correction: mcsi-coverage.patch applies to
ax200-mcsi-20261210/compare.py. Record missing, ambiguous or
interval/frame-mismatched native witnesses separately instead
of asserting complete debug coverage. Only exact joins count.
yWs8F0 has 20 matched notifications including warmup, 19
independent native feedback joins, one unwitnessed dialog31
(interval 115824361 ps, also reported for dialog30). This
repeated interval and missing notification do not establish
a stale feedback timestamp; exclude from independent
calibration. hofE2D has 31 matched notifications, all 22
native feedback joins. Pge0WS/f1svtQ unchanged (21/19 joins).
Patch SHA256
 ee361c0cce334ba2773092e5e75b3b082296cc33aa20ae7d070e753a3e056b2c.
Final aggregate: 18 warmups, 216 fresh delivered reports,
199 structural feedback pairs; 190 AX200 feedback matches,
136 independently joined native pairs. Excludes rejected
and preliminary runs. No calibrated physical range yet.

yWs8F0 RXD/snapshot/RX JSON/retire events/receipts/trace:
 3976bdb2670dd84142e9c598bbd9474c6754d0c3374afe57a3c9515057583a7e
 bd42e184e3e798debe83bc0b85903d5763cb95624e7f259a12fdfa332deb7ff9
 c22a31f6f081b63e2a04b4dfca174e27653c1ec1399952e1eddb25c197c46939
 b182f406b533c259d8d175c31730c7021085089340b2f07e9cdb1b1e8f5b3f83
 796ca6cdce12aec5518493e1a849263e588e03fdb9d3a2b510f95e86eb9cb9c4
 42431da3eb1b0c983559277215577feb874f5087db92a27790cfa2340f301138
hofE2D RXD/snapshot/RX JSON/retire events/receipts/trace:
 370a4484e8f355b02996a5e7b977adb049aee7d058cb2d2f5a827e33b1d80e20
 8ca858b54b88380d8f474617c1541eba1fd3944a64d2b7aaf1a17849ea5579f5
 4f4624cf64381aaee8ec9a44809081e5921fec7a97363fa23c5c7d565f2aed73
 4440a0aba8bb31daaa28b731421d5fa01a29bf8584eff695d345dbf52834f1de
 25c9eced211d3a5e21f5be633ab2d913e2e8eed13162c5e69a1009fe81d58384
 6f7685cf71753db956e0cc0fd9651626dd0b200eb98dd1f6b0b1d031ebb62784

### Publication boundary

The ordinary host-owned bank-zero, mode-zero PHY transaction is
qualified independently of the production driver integration. The
native transaction implements the recovered complete estimator pass
and stage sequence, scoped bank writes, coherent admission, exact
owner retirement, abort/cleanup, and independently witnessed
timestamp arithmetic. Matched stock controls establish the
ordinary clear-condition timing path; flagged PHY conditions and
the remaining physical calibration are not qualified as range.

Publish these allocation-free primitives and physical regression
evidence without advertising or activating PMSR. Issue #219 owns
the calibrated ranging interface and final capability decision;
#312 owns the native MT7925 device integration baseline (including
the producer ownership prerequisites #360/#361). Keep those
requirements independent of landing the present code. The lab
uses a scoped host-only route and serialized MMIO access; it does
not constitute a deployed native driver or establish all radio
and bandwidth modes.

Performance attribution from the 85 fully qualified fresh
reports in Pge0WS, f1svtQ, yWs8F0, hofE2D:
75 one-stage, 7 two-stage, 2 four-stage, 1 five-stage. One
stage generally requires 129 trace accesses and about 1.8 ms
engine service; two stages 178-179 accesses and 2.4-2.6 ms;
four 304 accesses and about 3.9 ms; five 383 accesses and
4.743 ms. Retain the complete original candidate prefix at
every stage; dropping candidates or prematurely acknowledging
a still-owned latch to improve coverage is not an optimization.
Future production qualification should measure the actual
serialized MMIO backend and its bounded execution cost, with
no diagnostic global CPU exclusion.

### Repository-native delivery replay

Serial validator job 000000223 merged the source cleanly but
rejected the tracked Python analyzer under the repository
Python policy. Replace it with the dependency-free Rust
`crates/mt7925/examples/ftm_delivery.rs` executable, using the
native MAC RX and FTM/TMR decoders and explicit expected
responder/initiator addresses. It verifies exact input bytes,
receipt and vector inventories, coherent PHY/ancillary reads,
ACK sequence and retirement owner/window; output is exact
integer TSV (see invocation above). Source SHA256
 d84b53e149378194f99b41964e764681b5a1a58ef2850d096c79a5272262eef2.
The managed pinned compiler, three analyzer tests and strict
Clippy passed; the repository Python gate reports no tracked
Python files. Historical original lab decoder/oracle is kept
outside the repository for reproducible independent evidence.

Replay Pge0WS, f1svtQ, yWs8F0, hofE2D, 1gVOm9, uOxFfo,
cy5stl and immediate-ACK control ng8BrL. Compare to the
original independent per-capture delivery-summary.json files:
all 217 action identities, 139 native receipt timings,
108 ACK events, 36 original input file hashes, 40 timing
statistic groups exactly agree (all counts, extrema, medians
and means). Both native and immediate-ACK delivery counts
unchanged. Negative physical captures XlO5Of and TvglqQ
reject absent final route restoration; z28K5W rejects
receipt/TMR/ACK inventory mismatch; wrong responder rejects
foreign receipt. No failed capture emits validated. Actual
TSV evidence retained on Asus at
`timing-handoff/delivery-replay-20261210/replay.tsv` SHA256
 58d652d032ff35cc43e8b6bba65951e26767437b09b9895fa20f860daa030772.
No estimator or hardware semantics changed in this policy fix.
