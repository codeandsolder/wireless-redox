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
All six transaction and six engine/oracle tests passed, with
strict Clippy for the affected library and integration targets.

The platform backend remains to be implemented/qualified. The stock
driver's remap mapping operations do not share an explicit lock
with the diagnostic module: its saved selector bookkeeping is
internal to the driver. Do not retain remap selectors across ordinary
stock driver activity. Conversely, do not stop all host CPUs for
an entire potentially long coefficient upload/search. A live test
must use bounded accesses with restored remaps and verify route,
latch identity and device epoch, or use the exclusive native BAR
owner with an appropriate PHY ownership contract.

## Remaining qualification

Native host execution must own the still-latched report, both affected
receive enables, the physical engine and remap access, retain residual
history and detect epoch/latch invalidation. The ordinary report route
experiment establishes MCU handler exclusion for that report stream,
not a blanket exclusion guarantee. A host-driven measurement and
cleanup with a live fresh latch, matched to a real RX frame/report, is
still required. The special report path, unobserved bank reset mapping
and physical timestamp calibration remain unqualified.
