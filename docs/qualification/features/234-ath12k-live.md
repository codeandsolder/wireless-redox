# Wave7 channel-switch and calibration-cache qualification (#234)

## Recovered additional target observations

The original #320 decoder remains read-only. This extension decodes thirteen
additional named diagnostics per exact image, preserving distinct source sites
even if their strings are identical. These are source-qualified diagnostics,
not a claim that the current transport exports them at runtime.

| Source site | Stock IPQ5332 | Stock QCN6432 | WBE IPQ5332 ordinal | WBE QCN6432 ordinal | Words |
|---|---:|---:|---:|---:|---:|
| HAL switch summary | 658 | 660 | 687 | 690 | 5 |
| HAL switch stages | 659 | 661 | 688 | 691 | 5 |
| WAL switch stages | 4538 | 4745 | 3748 | 3951 | 9 |
| Home RRI/RFA save | 3463 | 3671 | 3291 | 3495 | 5 |
| Primary-20 RRI/RFA save | 3465 | 3673 | 3293 | 3497 | 4 |
| S2W RRI/RFA save | 3467 | 3675 | 3295 | 3499 | 5 |
| Scan RRI/RFA save | 3468 | 3676 | 3296 | 3500 | 5 |
| Channel calibration control | 7321 | 7582 | 6782 | 7036 | 7 stock / 8 WBE |
| DTIM calibration control | 7336 | 7597 | 6797 | 7051 | 3 |
| Scan calibration decision 1 | 7339 | 7600 | 6800 | 7054 | 4 |
| Scan calibration decision 2 | 7343 | 7604 | 6804 | 7058 | 4 |
| DTIM W2S FCS failure | 8478 | 8742 | 8100 | 8357 | 2 |
| Home FCS failure | 8481 | 8745 | 8104 | 8361 | 6 |

Source files and stock source lines: whal_reset.c:2489/2509,
wal_channel_change_hw.c:804, phyrf_hds_hdt.c:2225/2296/2356/2406,
phyrf_cal_sm_v3.c:1813/3744/3816/3967, phyrf_reset.c:5175/5363.
WBE adds the eighth PDET flag to the channel decision diagnostic, not to
DTIM or scan records. The two scan decisions share a format string but
are distinct source lines. RRI/RFA save metadata and calibration decisions
preserve the original signed categorical values; none of them establishes
successful restore or grants RF authorization. HAL/WAL phase observations
preserve raw words; do not assume their timebase is the same as the separate
explicitly microsecond end-to-end sites or sum phase intervals.

The source is the existing immutable firmware research on Acer, under
/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/.
The full descriptor export SHA-256 values rechecked on 2026-12-10:

- pd1-descriptors.tsv: d7bf8c74ef47d11fa4585293d3da171965ccc55437d21f89eaa28ea0069557ca
- pd2-descriptors.tsv: 18929187713df0c823813d00046f9af54aea1f3b845a7bd3312f40a3d40e944f
- wbe14-pd1-embedded.tsv: 5ef83c7d1a66b47344dc2d4ce8dcef3dec7a04535949398bf191e62e241c8e02
- wbe14-pd2-embedded.tsv: fe24c19f7456eecf3fd6882191b2ed93768f1f8988cb80646addbfdd8d33750d

The exact firmware digest namespace is already selected by diagnostic_catalog.
All 52 new site/image combinations have field and shape fixtures. These are
independently derived from descriptor exports, with synthetic argument values,
not recordings of physical switch transactions.

## Required physical and integration evidence

1. Recover actual stock and native transport access for these records, including
   the mapping from WBE embedded ordinal to live ID. Independently determine
   whether HTT stats type 76/tag 213 exists on the target before using it.
2. Collect cold, repeat and scan-return transitions under the existing RF
   authority, with original boot, radio, PHY, board, configuration, calibration,
   and capture-clock identities. Distinguish a reported save from a restored
   cache and explicit FCS failure from missing evidence.
3. Attribute timing observations to actual acknowledged channel transactions;
   use an independently measured host interval where firmware timebase is
   unresolved. Preserve failures, unknowns and collection discontinuity.
4. Production module integration and live acceptance follow #355/#311. Never
   mark this issue physically qualified from decoder fixtures or stock-only
   observations. No calibration skip or forced RF debug path is introduced.

## Stock host transport evidence (067)

Archived host module on Acer:
`/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/wifi_3_0.ko`.
SHA-256: 0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a.

Disassembly using `llvm-objdump -dr --disassemble-symbols=...`:

- `dp_pdev_htt_stats_dbgfs_init`: a4874 starts at 1; a4934–a4944
  increments and compares against 255. Merely finding a numeric request file
  does not establish a firmware capability.
- `dp_pdev_htt_stats_dbgfs_show`: a35b0 loads the original 16-bit type;
  a35d8 calls `dp_h2t_ext_stats_msg_send`; a35ec waits with 2000 ms timeout.
- `htt_htt_stats_print_tag`: bb7e0 bounds the dispatch at 192;
  `dp_htt_stats_print_tag`: 78558 bounds the older dispatch at 138.
  Reference tag 213 cannot enter either print dispatch. Empty debugfs text
  is not evidence that target type 76 is unsupported, nor that it succeeded.
  A raw correlated response is needed.

Stock PD1 HAL timing source: b00fcc04/b00fcc50 are the summary and stages
logging sites. b00fcbe0 and b00fcc28–b00fcc48 subtract 64-bit timestamp
pairs. b00fcbc8 calls b031e560; b031e574 reads c31:30 directly if the
clock is available (otherwise the routine returns zero). This supports
retaining original raw timing words, not assigning a microsecond unit or
treating a zero clock reading as elapsed-time evidence.

## Exact target calibration latency telemetry: HTT request 52, tag 193

The earlier stock host's tag 168 is a distinct legacy calibration profile
layout. It is not the tag emitted by the four target firmware producers.
Read the exact ELF dispatch tables (index = request minus one); entry 51
points to the following producer chain:

| Firmware | Dispatch table | Entry 51 | Wrapper | Allocator/header path | Builder |
|---|---:|---:|---:|---:|---:|
| Stock PD1 | b0427780 | b0177d20 | b0142b1c | b0142adc | b023cfbc |
| Stock PD2 | d048a8a8 | d0197e94 | d016276c | d016272c | d025f53c |
| WBE PD1 | b043a2cc | b017dbec | b01479a8 | b0147968 | b024cd04 |
| WBE PD2 | d049d014 | d0198c9c | d0162668 | d0162628 | d026a69c |

All four allocate 0x71c bytes and set TLV word 0x007180c1 (tag 193,
body 1816 bytes). The producer builders use the same structure:
two unqualified words, four counts at offset 12, four 32-byte names at
offset 28, four groups of eight 52-byte rows at offset 156 (offsets
include TLV header). Each group scans 26 possible calibration types in
ascending order and copies at most eight enabled records. There is no
claim that the other eighteen types are inactive merely because they are
not represented. Only populated group names and active rows are decoded.

Independently read name-pointer tables b045f5a8, d04c7f70, b0476c88,
d04de678 from the respective exact ELF images: all contain
COLD_BOOT_CAL, FULL_CHAN_SWITCH, SCAN_CHAN_SWITCH, DPD_SPLIT_CAL.

The stock PD1 builder b023d034–b023d0a0 emits the count and interval
statistics from source offsets 4–24, three histogram words from offsets
28–36, then last/accumulated/maximum fault statistics from 40/44/48,
and raw calibration type at output offset 48. Source b0236900–b02369e0
increments count before running the calibration, updates raw min/max,
last and sum afterward, and increments one of three bins with thresholds
interval and twice interval. The timer at b031e528 reads c31:30 then
calls an indirect conversion routine (offset 0x30); conversion units
and counter resets remain unqualified. A zero is not success, a count
is not necessarily a completed operation, and no timing/coherence or
cache-validity guarantee follows from these statistics.

The stock 067 host `htt_htt_stats_print_tag` dispatch bound is 192.
The userspace libwlanfw_htt.so dispatch is likewise bounded at 192;
SHA-256 27ea4b459d1b0a66e01fd6a211c83a05309836cc4c44dad2ab2948dd198648e5
(identical archived 006/055/067 binaries). Therefore the standard stock
printers cannot display actual tag 193. This is a producer/consumer ABI
mismatch, not evidence that the hardware fails to collect the data.

Stock transport: `dp_h2t_ext_stats_msg_send` 583f4 allocates a 32-byte
payload, 5846c/58474 encode selector in bits 16–23 and HTT command 0x10,
with a physical-device selection mask in bits 8–15. The debugfs caller
a35ac–a35d8 passes four zero configuration words. The response handler
58f38–58f98 strips a 16-byte header and sends the raw payload to
`htt_stats_msg_receive`, with length bounded by 2048 bytes including
header. The receive callback be444–be490 extracts the original 12-bit
tag and body length, and calls the text printer even for unrecognized
tags; it also reassembles TLVs spanning receive buffers. A raw capture
at that boundary, or the stock vendor event path, is needed for physical
qualification, not formatted debugfs text.

The native borrowed decoder is intentionally restricted to the four
digest-qualified producer images. It verifies tag, exact extent,
populated group names, active row counts, type bounds and ordering,
preserves original raw bytes, and never treats unused slots as readings.
No new RF commands, calibration skip or transmit authorization.

## Physical WBE reference-driver request (2026-12-10)

Under a 15-minute Wave7 hardware lease, running OpenWrt 6.18.64
with the reference ath12k/ath12k_wifi7 modules exposed two MAC0
debugfs endpoints. The installed PD1 and PD2 firmware SHA-256 values
were e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c
and 5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1,
respectively. Both accepted selector 52 with zero configuration
and completed reading htt_stats with exit status 0 and zero output.
No RF setting, AP interface or module was changed; the MLD still
reported its original 2412/5975 MHz links. The original debug selector
was 0 on both endpoints; the driver rejects setting its reserved reset
selector via htt_stats_type, so the selected read-only statistic
remained 52. No statistics reset was requested.

The matching local reference source at
/home/jan/projects/wave7-coldboot-image-20261210/build_dir/target-aarch64-openwrt-linux-musl_musl/linux-qualcommbe_ipq53xx/linux-6.18.64/drivers/net/wireless/ath/ath12k/debugfs_htt_stats.c
shows that ath12k_debugfs_htt_stats_req waits for the response completion
and times out otherwise; ath12k_debugfs_htt_ext_stats_handler matches the
cookie, checks the response length and parses TLVs, and the printer's
default case silently discards unrecognized TLVs. Successful empty reads
establish transport completion only: they do not prove the response
contains tag 193 or any calibration readings. There was no live
ath12k HTT tracepoint or dynamic kprobe interface. Capturing the raw
message requires an explicit qualified receive-side capture path.
The hardware lease was released rather than replacing modules or
disturbing the concurrent DMA-fence campaign.

## Explicit retention results and FCS eligibility

The same four descriptor exports provide additional source-site
identities; the decoder retains raw values and absence of arguments
rather than inferring a cache hit or completed RF switch.

| Diagnostic | Stock PD1 | Stock PD2 | WBE PD1 ordinal | WBE PD2 ordinal | Words |
|---|---:|---:|---:|---:|---:|
| Register save result | 3470 | 3678 | 3298 | 3502 | 2 |
| Register restore result | 3477 | 3685 | 3304 | 3508 | 2 |
| Home restore result | 3490 | 3698 | 3312 | 3516 | 2 |
| EDPD restore attempt | 3473 | 3681 | 3300 | 3504 | 6 |
| Restore return | 3474 | 3682 | 3301 | 3505 | 7 |
| Home save return | 3484 | 3692 | 3308 | 3512 | 8/7 |
| Home restore call | 3489 | 3697 | 3311 | 3515 | 6 |
| Invalid restore | 3478 | 3686 | 3305 | 3509 | 4 |
| Invalid home restore | 3491 | 3699 | 3313 | 3517 | 4 |
| Restore failure | 3476 | 3684 | 3303 | 3507 | 2 |
| EMLSR nominal fallback | 8454 | 8718 | 8077 | 8334 | 1 |
| Channel nominal fallback | 8468 | 8732 | 8090 | 8347 | 1 |
| Retention nominal fallback | 8471 | 8735 | 8093 | 8350 | 1 |
| EDPD restore state | 3475 | 3683 | 3302 | 3506 | 1 |
| EDPD clear state | 8482 | 8746 | 8105 | 8362 | 1 |
| ADT EDPD save | 4058 | 4266 | 3214 | 3418 | 8 |
| ADT EDPD save end | 4059 | 4267 | 3215 | 3419 | 8 |
| DTIM save input | 3464 | 3672 | 3292 | 3496 | 1 |
| S2W save input | 3466 | 3674 | 3294 | 3498 | 1 |
| S2W restore input | 3472 | 3680 | 3299 | 3503 | 1 |
| Channel FCS eligibility | 8485 | 8749 | 8108 | 8365 | 6 |
| Home flags | 8480 | 8744 | 8103 | 8360 | 2 |
| Agile scan FCS rejection | 8483 | 8747 | 8106 | 8363 | 3 |
| Scan FCS rejection | 8484 | 8748 | 8107 | 8364 | 4 |
| Regular save call | absent | absent | 3297 | 3501 | 6 |
| DTIM FCS eligibility | absent | absent | 8101 | 8358 | 5 |

All source sites use phyrf_hds_hdt.c, phyrf_hds_adt.c or
phyrf_reset.c. Stock home-save return includes an HDL time word that
WBE omits; no synthetic duration is introduced. WBE adds a distinct
regular save call and positive DTIM eligibility site. EDPD ADT save
records contain a module selector, not a switch profile. The FCS
positive records come from IsChannelSwitchFCS and IsDtimW2SFCS, so
they are eligibility observations, not proof of actual retention or
completed switching. The two logged slot indices remain independent.
No global calibration validity is inferred from individual EDPD flags.

## Original extended-statistics exchange (2026-12-10)

Exact WBE reference source from the current 6.18.64 image:
`drivers/net/wireless/ath/ath12k/{dp.h,dp_tx.c,dp_rx.c,debugfs_htt_stats.h,mac.c}`.
`ath12k_dp_tx_htt_h2t_ext_stats_req` emits a zero-initialized 32-byte
command: ID 0x10, one physical target-pdev bit in byte 1, selector 52
in byte 2, four zero configuration words and a reserved word, then a
64-bit little-endian opaque cookie at offset 24. Target pdev is the
original firmware pdev (not a zero-based host MAC number); bit zero
denotes SoC statistics in the reference interface. For single-pdev
host configurations the original driver resolves firmware pdev from
the active band's acknowledged capabilities.

Response ID 0x1c has a 16-byte header: original ID word, cookie at
offset 4, then selector bits 7:0, status 10:8, done bit 11 and payload
length 31:16. Status 0 = full, 1 = partial, 2 = unable, 3 = invalid.
Reserved bits are not treated as status. The TLV extent is 12-bit tag
and 12-bit byte length as in the original iterator. The new
`calibration_cache::exchange` module supplies request encoding and
allocation-free, caller-storage-bounded correlation. It separates
transport completion from decoded report validity, correlates against
the original radio, boot and non-reused cookie, invalidates on loss,
reset, timeout or matching malformed frames, and never promotes
partial/missing/duplicate reports. The owner must provide the exact
HTC extent and complete physical context, and serialize publication
and ordered receive dispatch. No firmware authorization inferred.

Focused validation on Asus: pinned nightly 2026-12-03, managed
sccache, strict Clippy and 21/21 tests passed, including all 1832
possible two-fragment boundaries of a 1831-byte TLV stream. Logs:
`/home/jan/build/wireless-redox/quality/calcache-20261210-1346/exchange-{clippy,test}.log`.
The original #259 ftrace capture and #224 generalized observer are
shared infrastructure; requested inclusion of 0x1c from both owners
(issue comments 7587001026 and 7587155698). #224 holds Wave7/Wyse at
13:23 UTC. Original-stock raw request-52 response, actual native
transport/upper integration, and native physical acceptance remain
distinct requirements.

### Deployed WBE host verification and boot-local ownership

The exact deployed host ELF captured under #259, SHA-256
0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30,
independently confirms the source layout. At 0x3da90
ath12k_dp_tx_htt_h2t_ext_stats_req allocates 32 bytes, calls the
target-pdev resolver at 0x3db08, places the selector at 0x3db0c,
the one-hot target-pdev mask at 0x3db1c, configuration words at
0x3db2c–0x3db44 and the 64-bit cookie at 0x3db48, then submits
through HTC at 0x3db50. The 0x1c branch of the original receive
handler at 0x3ca30 reaches the statistics handler at 0x3cbd8.
That handler loads the cookie at 0x60f28, extracts done and length
from the word at offset 12, and iterates TLVs from offset 16.
It can signal completion even after a TLV parse error
(0x6103c–0x61050 branches back to 0x6102c). Therefore an empty,
completed debugfs read is not proof of a valid report.

The boot-local Owner holds reusable bounded response storage and
allocates strictly increasing nonzero cookies across all radios.
Original publication is acknowledged separately from early ingress;
no report escapes before the original transport acknowledges the
send. Cancellation conflicting with observed ingress invalidates
the exchange. Terminal protocol errors remain distinct from
pending and explicit invalidation. Retiring or abandoning an
operation never reuses its cookie and never claims DMA quiescence.
The production composition must retain one owner across the physical
boot and pass actual ingress context and publication receipts from
the existing HTC/CE path (#355), rather than implement a second
transport. Shared-path handoff: issue comment 7587609603.

Validation: 24/24 focused tests and strict Clippy using the pinned
nightly and managed sccache; logs in
/home/jan/build/wireless-redox/quality/calcache-20261210-1346/owner-{clippy,test}.log.

## Physical WBE original request-52 response (2026-12-10, 15:07 Warsaw)

The shared #259 observer (0c3dc5f0) and #224's exact-stock source
variant were reused in an isolated experiment, not another production
path. Only message selection was changed to 0x1c, with the original
16-byte minimum, bounded buffer, physical binding checks and frozen
capture receipt. Source SHA256:
8f1eb9d3eaf78d5190c3f50f366ddb6121fa105ca3730aba7fdb47fd6ebd6296.
It built using managed sccache and GCC 14.4 against the exact archived
stock kernel at Acer
/home/jan/build/wave7/rebase-20261127/edma-tx-ownership-20261130/linked,
Module.symvers deb03395fd135a8bc0327ab85b73c9c7886a3a33fcb9fcaed51ac5530a20814b.
Candidate digest eacb6d2e80c654a200dcabb21d289c5eb945142e67ae6f3a3877cb1453e23b20;
verified interhost transfer. Fresh FIT, shape, all 27 export checks,
exact deployed core module, live symbols and ftrace entry passed.
Boot b916552d-0815-4b7b-b39b-0a49020f2117.
The two firmware segment SHA256 values above were reverified on the
same kernel boot under a separate read-only lease:
IPQ5332/hw1.0/q6_fw1.b02 and QCN6432/hw1.0/q6_fw2.b02.

Under lease.Pzy97S26, the initial attempt found both selectors zero
after an intervening stock firmware reload; the observer was removed
and original binding/configuration restoration confirmed. The successful
attempt selected read-only statistic 52 (zero configuration words)
on both MAC0 endpoints, then read each sequentially, recording request
brackets, response bytes, immutable capture counts and restoration.
Original debugfs text was empty in all four successful reads.
Neither statistics reset nor RF configuration change was requested.
Selector 52 remains selected on both endpoints because writing the
reserved original selector zero is rejected. Observer unloaded;
MLD retained its 2412/5975 MHz links. Wave7 lease released.

The two capture streams each contain exactly two original HTT frames,
with zero unknown, rejected, dropped or changed-binding records.
Independent physical member binding distinguishes IPQ5332/QCN6432 even
though both original stock cookies equal 0xf0f0f0f000000001 (pdev 1).
Each frame is 1836 bytes with info0=0x1c, info1=0x071c0834:
selector 52, status 0, terminal done, exact 1820-byte payload. Exactly
one TLV header 0x007180c1 (tag 193, body length 1816). The four group
counts are [0,8,0,1] and both populated names and type ordering agree
with the recovered producer. The full-channel-switch types are
0,1,4,5,16,21,23,25; DPD split type 14. Each active row has count 1,
min/max/last/total equal, histogram interval 2000, one appropriate
histogram bin and zero fault statistics. No clock unit is assigned.

| Member | Full channel switch raw interval values (type order above) | DPD split raw |
| --- | --- | ---: |
| IPQ5332 | 1,3,1639,33450,372,11,17,4 | 26 |
| QCN6432 | 2571,120451,4180,350224,672,861,23,17793 | 30 |

Repeat 31 seconds later returned bit-identical original frames on
both devices, with a different capture envelope timestamp. This
establishes non-destructive repeated reads over this interval, not
counter lifetime across restart or completion/cache-hit semantics.

Capture envelope SHA256:
- first fd28f697330e09e15ca6d91b910cd2e7157864eddffa18dcb33066f0fb86b6c2
- repeat 7640950ec5a9e42daf386ebb2099a84f3eeae0205faec9d9ff23387ffc138981

Exact original response fixture SHA256:
- tests/support/calibration-wbe-ipq5332.bin:
  3d801aebb455b7d93975c96102f72025d59c9ca1017edcaed91d558cd5d3f6d7
- tests/support/calibration-wbe-qcn6432.bin:
  bbb3e35b1d6c28c93012fb5617bf424315e23d8452d2c7856e51fe124a23439f

The fixtures contain only original HTT calibration frames, no capture
envelope or AP configuration. The native replay test exercises exact
response association and decoded group/row/histogram values, including
the identical-cookie different-physical-device case. The full
original receipts, verified observer source, actual candidate, capture
and restore logs, firmware digests and raw frame inspection are at
/home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-calcache-234-20261210.
Shared observer handoff: #259 comment 7588713586; issue #234 physical
receipt comment 7588718884. This qualifies the target producer ABI
through the reference driver; actual native HTC/CE publication and
channel-switch acceptance remain #355/#311-gated.

## Timing unit resolved by exact firmware cross-reference

Earlier references to unqualified interval units are superseded for
request 52/tag 193 only. The indirect timer conversion's output unit
is established by the original firmware's independent explicit
microsecond diagnostic. In all four DSP ELFs the calibration
accumulator samples the same helper before and after the operation,
stores the low 32 bits of the first sample, subtracts that from the
second, then updates min/max/last/sum and bins by comparison against
interval and twice interval. Independently, the same exact helper is
called twice around calDbRegenHandler's calibration operation, and
its low-word difference is passed directly to the descriptor
"calDbRegenHandler :: Total Callibration completed in %u uSec"
(cmdProcessTlv2.c stock line 6004 / WBE line 6481). No scaling step
intervenes between the subtraction and the explicitly labelled log.

| Exact image | Clock helper | Accumulator pre/post calls | Accumulator subtraction | Diagnostic pre/post calls | Diagnostic subtraction / descriptor |
| --- | ---: | --- | ---: | --- | --- |
| Stock PD1 | b031e528 | b023692c/b0236978 | b0236990 | b003464c/b003465c | b0034660/b0538500 |
| Stock PD2 | d03440f8 | d0258ee4/d0258f30 | d0258f48 | d0039b90/d0039ba0 | d0039ba4/d05b7500 |
| WBE PD1 | b0331ee4 | b0246cbc/b0246d0c | b0246d24 | b0033f98/b0033fa8 | b0033fac/b054e510 |
| WBE PD2 | d0356ff4 | d02646d8/d0264728 | d0264740 | d0039538/d0039548 | d003954c/d05cc520 |

The original four descriptor export digests and firmware SHA256
values above identify the evidence. The interval, min, max, last
and sum fields are now exposed as microseconds, without altering
the encoded 32-bit values. The physical reports therefore show
type 5 last intervals of 33.450 ms (IPQ5332) and 350.224 ms
(QCN6432) and 2 ms histogram interval, while DPD split type 14
last intervals were 26/30 us. These are firmware-reported
individual calibration operation durations, not total switch time,
cache-hit savings or proof of clock accuracy. Counter overflow,
counter lifetime and atomicity are not independently established.

Physical fixture replay at ad0779ea: 25/25 focused tests and strict
Clippy passed on the pinned nightly and managed sccache. Logs in
/home/jan/build/wireless-redox/quality/calcache-20261210-1346/physical-replay-{clippy,test}.log.

## Counter initialization, visibility and comparative observations

The original four images initialize exactly 0x1520 bytes (four
groups x 0x548 = 26 rows x 52 bytes per group). The initialization
zeros this array, seeds the minimum field with 0xffffffff and the
histogram interval with 2000 if zero, then sets the original
initialization indicator. Direct call sites in the exact firmware
disassemblies:

| Image | Counter array | Initializer | Direct call |
| --- | --- | --- | --- |
| Stock PD1 | b0520f70 | b024eb54 | b024dc64 |
| Stock PD2 | d058e150 | d02712c4 | d02703d4 |
| WBE PD1 | b0537300 | b02603c8 | b025f41c |
| WBE PD2 | d05a3768 | d027deb4 | d027cf08 |

Each direct caller is the original PHY initialization sequence.
No additional direct calls to these exact initializer entries were
found in the four disassemblies; no aligned literal function
pointers to those entries were found in file-backed PT_LOAD
segments. This does not exclude other resets or indirect paths,
so the capture owner still supplies an independently qualified
counter incarnation, rather than equating a kernel boot or cookie
with a counter lifetime.

For the WBE PD1 producer, b024cd50–b024cd5c checks the leading
per-type flag for 1, b024cde0 increments the group's emitted count,
and b024cdf0–b024ce04 stops once all 26 types have been inspected
or the first eight flagged rows have been emitted. The same geometry
is present in the other three exact producer images. Consequently,
a previously visible high type can be displaced from a full group
by earlier types. An absent row must not provide a zero baseline.
The accumulator increments count before invoking the underlying
calibration, stores the low clock word in the last field before
the call, and only after return replaces it with the elapsed
interval and updates histogram/sum. The unprotected report copy
can observe that intermediate clock word and inconsistent counter
updates; invocation count is not completion count. Min retains its
initial sentinel until a completed update. No inferred elapsed
time, successful operation or cache hit follows from a zero delta.

The latency comparison module accepts two original reports only
in the same exact image, physical radio and capture-owned counter
incarnation, with forward timestamps in the same clock domain.
Configuration identities are preserved in both observations but
can differ across a switch. It merges the ordered type prefixes,
distinguishes not-emitted from potentially beyond-capacity types,
and retains both raw rows. The arithmetic comparison reports
nondecreasing observed differences and explicit decreases rather
than guessing wraps or resets; histogram counts are compared only
when bin intervals match. It allocates no storage, assigns no
completion count and does not claim that unseen wraps or concurrent
producer updates were absent.

The existing original repeated WBE fixtures compare with zero
observed differences across all 18 emitted rows, without
manufacturing zero-valued absent rows. Additional behavioral tests
exercise changing visibility in a full prefix, decreasing
accumulated values, changed bin interval, and counter/image/boot/
clock substitution. 28/28 focused tests and strict Clippy passed
with managed sccache and pinned nightly. Logs:
 /home/jan/build/wireless-redox/quality/calcache-20261210-1346/comparison-{clippy,test}.log.

## Native shared transport handoff

The actual deployed stock ath12k_mac_get_target_pdev_id function
at 0x205b8 matches the local reference source: on single-pdev
hardware, it uses the active VIF's channel-band-matched firmware
pdev from the original service-ready PHY inventory, or the first
firmware pdev when no VIF is active; other hardware uses the
original physical pdev. Both captured Wave7 requests returned
the original pdev 1 cookie on independently identified device
members. The native upper must derive the target pdev from
acknowledged PHY discovery, not Linux MAC index, an MLD link ID,
or a report cookie.

Shared files are actively claimed by #355/#259/#224. The live
#355 composition is discovery-only and currently discards optional
RawHtt/HTT Service messages in the original protocol callback;
it has no runtime RF producer. The calibration transport handoff
is recorded in #355 comment 7589330185: original controller-owned
HTT reservation, definitive actual CE publication/cancellation,
then exact original ordered HTT payload and acknowledged boot/radio
context. No competing native transport or speculative publication
path was added.

## Original native transport and ordered ingress contract

The renewed #234 claim recovered the entire previous checkpoint
(ac8adcfc, identical source tree at 4c47efb1). The boot-local
calibration owner now supplies a typed preparation method for the
existing serialized Transport. It requires the acknowledged WMI
physical radio and chip, accepted HTT version and published LMAC
inventory. It resolves the negotiated HTT service/CE pipe and calls
the original Transport::prepare, returning its unique reservation,
exact 40-byte HTC frame and exchange ticket. If reservation fails,
the unpublished exchange is cancelled while both owners remain
exclusively borrowed. No endpoint, firmware pdev or credit is
invented. Mapping and definitive CE publication/cancellation remain
with the original existing transport owner.

Ordered receive uses the original htc_ingress::Event and exact
returned CPU packet. Raw HTT and negotiated HTT service payloads
share one route, while other services, stale boot/radio, and old
cookies do not participate. Loss of an active exchange's validated
extent invalidates the response, not a synthetic empty packet; a
later loss cannot retroactively invalidate an already complete
report. The caller supplies the original acknowledged radio context
and must not substitute a kernel clock for firmware timing.

A new integration target starts the original typed QMI, HTC, WMI
and LMAC owners using deterministic platform-register/firmware
fixtures, preserving one original hardware/cookie witness from
WMI INIT through LMAC. Runtime uses actual native CE Tx::submit_htc,
Rx status/completion/synchronization and htc_ingress::Ingress.
Tests require the real negotiated endpoint and acknowledged PDEV 1,
reject requests before each startup milestone, wrong chip/PDEV/
boot, prove failed descriptor publication retains the original
mapping/reservation until cancellation, and observe a firmware
response after the CE doorbell but before the calibration owner's
publication receipt. They replay the exact IPQ5332 capture with only
the opaque cookie changed to the request ticket, through both raw
CE5 and framed HTT CE1, including nonzero unused buffer padding,
same-byte WMI message, old cookie, stale boot, invalid extent and
independent TX DMA completion. No hardware/native firmware echo
claim is made from the fixture.

31/31 focused tests (28 unit, 3 integration) and strict Clippy
passed on pinned nightly through managed sccache.
Logs: /home/jan/build/wireless-redox/quality/calcache-20261210-1606/transport-{clippy,test}.log.
The production composition must use this reservation and ingress
contract; the physical Wave7 remains held for the #404 diagnostic
boot trial, so #234 has not acquired a competing hardware lease.

## Concrete kernel controller adapter

Code checkpoints 33364458 and 030ddcef add the kernel adapter at
kernel/adapter/ath12k_production/calibration_cache.rs. It is a child
of the original HTC controller, not an additional transport or
CE owner. The module declaration and codegen witness are the only
shared-source changes. The per-boot owner now fixes the exact
firmware profile at construction; a new request cannot substitute
another firmware image. The adapter allocates reusable 2048-byte
response storage in process context once per boot. Preparation
reserves through the original ingress lock, then maps outside that
lock using the original HTC mapping/retirement method. Publication
uses the actual Controller::publish result, never a speculative
receipt. Failed mapping/cancellation retains the original
reservation and ticket for retry; no synthetic credit return.
Ordered receive uses the original CPU packet and exact extent.
An observed matching response before the still-mapped packet's
actual doorbell rejects publication; matching ingress racing an
already-executed doorbell is retained until its definitive receipt.
Contradictory unpublished cancellation invalidates the report.

All 32 focused tests (28 unit, four integration) and strict Clippy
passed on the pinned nightly and managed sccache. The added
integration test injects a matching captured response before the
original CE doorbell, verifies no descriptor publication, and
requires original cancellation and explicit exchange abandonment.

ARM64 Kbuild compiled the actual kernel HTC adapter and its
monomorphized allocation, mapping, publish, cancel, unmapped
cancel and ingress functions using the original OpenWrt production
kernel metadata and managed kernel-rustc wrapper. Compiler stack
metadata contains 30 calibration-specific frames; largest 1184 B
(prepare), publish 128 B, cancel 144 B, cancel_unmapped 416 B,
observe 16 B. All calibration-specific frames fit 2048 B. The
whole older probe's stack gate still reports an unrelated
rx_skb::admit_packets frame of 2208 B; it is not a calibration
qualification failure or proof of a production-wide pass.
Logs, stack metadata, object SHA-256 receipts and status:
 /home/jan/build/wireless-redox/quality/calcache-20261210-1606/
 (adapter-{clippy,test}.log, final-arm64.log,
 final-calibration-stack.txt, final-calibration-stack-summary.txt,
 final-adapter-stack-gate.txt, final-object-sha256.txt).
The scoped target objects were discarded after preserving receipts.

Git merge-tree clean against #355 worker 4287d47a and combined
integration 0f175def. The operational native Member still must
instantiate the adapter, supply exact boot/profile/current radio
context, serialize its process operations with ordered callback
delivery, and join/cancel pending work during original retirement.
The discovery-only frontend has no operational RF producer.
Do not declare physical native request echo or switch/cache
acceptance from fixture replay. At this historical checkpoint the
#355/#311 publication gates still applied; the coordinator subsequently
separated implementation publication from physical acceptance (see below).
The #224 worker held Wave7 and Wyse at this checkpoint, so no
competing hardware operation was performed.

## Exact calibration operation names

The firmware's own CAL_STATS diagnostic dispatch independently identifies
14 named operation indices. The other 12 entries of the 26-entry
dispatch route to INVALID_CAL_ID (printed value 0xfe); that is an
unlabelled diagnostic category, not proof of an invalid latency row.
The two WBE images have non-null state-machine callbacks for several
unlabelled indices (including 2, 6–12, 19, 22 and 24). Preserve them
without inventing names. In WBE, types 18 and 20 explicitly bypass
this timing accumulator; the printer's type 18 name alone therefore
does not establish that it produces an active row.

| Image | Printer entry | Type jump table | ADC descriptor | Default case |
|---|---:|---:|---:|---:|
| Stock PD1 | b02414d0 | b0430ad0 | b0556880 | b02414f8 |
| Stock PD2 | d0263ad4 | d0493e68 | d05d68e0 | d0263afc |
| WBE PD1 | b0251358 | b0445840 | b056a8f0 | b0251380 |
| WBE PD2 | d026ed78 | d04a8710 | d05e98e0 | d026eda0 |

The table slot, not the descriptor ordinal or its printed argument,
is the original index. Each of the 104 file-backed table slots was
resolved to the branch target and its descriptor. The ADC descriptor
is loaded before the indirect branch; slot zero jumps directly to the
shared printer. This namespace is independently joined to latency
through the calibration state-machine input type, 52-byte indexed
timing accumulator, and the same type byte passed to the separate
legacy statistics updater. The latter indexes a 26-type group and
the diagnostic printer iterates that array and calls the name
dispatch with the original index:

| Image | Timing index scale | Updater call | Type array base | Printer type-loop call |
|---|---:|---:|---:|---:|
| Stock PD1 | b0236910 | b0236960 | b051cf30 | b024167c |
| Stock PD2 | d0258ec8 | d0258f18 | d058a110 | d0263c80 |
| WBE PD1 | b0246cb0 | b0246cf0 | b05330f0 | b0251508 |
| WBE PD2 | d02646cc | d026470c | d059f558 | d026ef28 |

The WBE PD1 builder writes the same accumulator index into the final
row word at b024cdd8. The four exact image tables agree:

| Index | Original label | IPQ5332 captured us | QCN6432 captured us |
|---:|---|---:|---:|
| 0 | ADC | 1 | 2571 |
| 1 | DAC | 3 | 120451 |
| 3 | NOISE_FLOOR | — | — |
| 4 | RXDCO | 1639 | 4180 |
| 5 | COMB_TXLO_TXIQ_RXIQ | 33450 | 350224 |
| 13 | DPD_MEMORYLESS | — | — |
| 14 | DPD_MEMORY | 26 | 30 |
| 15 | IBF | — | — |
| 16 | PDET_AND_PAL | 372 | 672 |
| 17 | RXDCO_IQ | — | — |
| 18 | RXDCO_DTIM | — | — |
| 21 | BWFILTER | 11 | 861 |
| 23 | PADROOP | 17 | 23 |
| 25 | RXSPUR | 4 | 17793 |

Type 14 is in the captured DPD_SPLIT_CAL group; all other observed
types are in FULL_CHAN_SWITCH. These are captured individual
accumulator observations, not the sum or elapsed time of a
controlled switch experiment. Dashes mean no captured row.

Reproduction on Acer:
  /home/jan/analysis/wave7-calcache-234-20261210/extract-calibration-types.py
  sha256 f8fc62800ab8eeeedcb645dde0f5be76801165d3d705b66272fd40e8c3740c1d
  /home/jan/analysis/wave7-calcache-234-20261210/type-dispatch.tsv
  sha256 9ac58e684fb7ee7a54510b08c81ba878c8912bca78e63380369cc41b67e7052a

Rust exposes the named operation separately from the original index
on both latency rows and comparison rows. Unknown names do not
alter validation or the original index; the exact four-profile
tests cover all 26 indices, and physical capture replay checks
the recovered operation categories alongside the raw counters.

33/33 focused tests (29 unit, four integration) and strict Clippy
passed on the pinned nightly through managed sccache.
Receipts: calcache-20261210-1606/type-{clippy,test}.log and type.status.

## Loaded image provenance handoff

The actual package kernel's qcom_q6v5_mpd.c wcss_pd_load() boots
the root PD then calls qcom_mdt_load() with the child device,
original MDT name, PAS ID and root memory mapping. In mdt_loader.c,
qcom_mdt_bins_are_split() detects segments outside the MDT extent;
mdt_phdr_loadable() selects file-backed PT_LOAD records;
__qcom_mdt_load() bounds-checks the destination and file/memory
sizes and calls mdt_load_split_segment(), which requests the
derived .bNN filename directly into the original destination and
checks the exact returned size before release_firmware().

Independently checked the four original outer MDT headers on Acer:
each is 4232 bytes, three program headers, only index 2 loadable,
p_offset 0x2000 and p_flags 0. Index 2 is therefore always loaded
via the original split-segment path. File sizes equal the exact
catalog .b02 extents:

| Image | Outer MDT SHA-256 | .b02 physical address | File size | Memory size |
|---|---|---:|---:|---:|
| Stock PD1 | b0a81930843be44738f32be1ffa653be9c499ee746c991eac2c82c60bf4c7872 | 4aefd000 | 568f10 | 569000 |
| Stock PD2 | 57b8b17a92aad2c83b747f191fa173454802b29443bd6ec29bb59cecef3dc7e4 | 4b4fd000 | 5e9250 | 5ea000 |
| WBE PD1 | e1b51d636d3bec8e4e78b4f2cf28739c0a7c07c60dff11a382a15520e5eaac23 | 4aefd000 | 57e520 | 57f000 |
| WBE PD2 | 33b224ad0821ca4b23581d080e800124fa335df5a814673cdf2adcc347a632f1 | 4b4fd000 | 5fd7f0 | 5fe000 |

Addresses and lengths are hexadecimal. Crucially, all four outer
MDT hash-segment bodies (136 bytes from offset 0x1000) are entirely
zero. The exact .b02 SHA-256 is absent from each outer MDT.
An MDT name, MDT digest, WMI version string or successful PAS
boot alone must not select an exact diagnostic catalog.

Shared native loader integration should hash the original loaded
file extent, before zero-fill or DSP execution, and expose that
receipt with the child PD and successful firmware boot epoch.
A later filesystem read is not proof of what was actually loaded.
In particular, hash p_filesz, not p_memsz. The original loader
supports embedded and split segments; both should use the actual
copied bytes. Do not keep a stale receipt after failed load,
failed start or retirement. Unknown image disables exact-image
diagnostics, not unrelated baseline device operation.
This is a provider/composition handoff, not a change to the live
package kernel or the held #404 diagnostic NAND trial.

### Implemented measured provider and catalog binding (10 December)

OpenWrt provider candidate:
[699d2796](https://github.com/codeandsolder/openwrt-acer-wave-7/commit/699d279635b95ca13bc2832350057f12358a8a11).
The original MDT loader now optionally measures the original header
and copied file extents, in program-header order, through bounded
512-byte I/O readbacks and streaming SHA-256 before zero-fill or
execution. The measurement retains the loadable segment count,
file byte extent and two raw digests. The MPD child owns its receipt
and loaded root generation; failed load/start and retirement invalidate
it. The accessor requires both original remoteproc transition locks,
the original child/root binding, matching running generations, and
positive running power references. It does not perform a second
firmware request or require diagnostic qualification for baseline startup.

The actual mdt_loader.c and qcom_q6v5_mpd.c objects compiled from the
exact prepared ARM64 kernel Kbuild command lines through managed
sccache, with -Werror and the original 2048-byte C frame gate.
Checkpatch: 0 errors, 0 warnings; patch dry-run passed all five files.
Object SHA-256:
- mdt_loader.o: 95441a5db988ca162185e4c06cef554ff7643d8224849156997cf945682de152
- qcom_q6v5_mpd.o: bce8e01934948f89581eb43984149ed4279abe81255fc004dbb66e1a1db97090

The shared portable catalog accepts binary SHA-256 directly
([03e1ccf5](https://github.com/codeandsolder/wireless-redox/commit/03e1ccf58b27d2ae814b5efd34774b4d324bf22a)).
The native selection API additionally requires the original boot and
physical chip, exactly one loadable segment, and the known exact file
extent ([6c524bca](https://github.com/codeandsolder/wireless-redox/commit/6c524bca57e0d407a3fb6808115cff82d430736a)).
The outer MDT digest is retained independently: this catalog identifies
the DSP byte namespace, not the entire signed boot bundle.
41/41 focused tests (29 calibration, four actual native-owner
integration, three catalog, five PMLO) and strict Clippy passed with
managed sccache and pinned nightly. Tests cover each single-bit digest
mutation, cross-chip selection, stale boot/device identity, unsupported
segment count and incorrect lengths including zero-fill.

Provider handed to #272 and #355 without editing their active package
or composition trees. No physical deployment of the new measurement
provider is claimed. Detailed logs under
/home/jan/build/wireless-redox/quality/calcache-20261210-1904/.

### Native composition receipt delivery

Actual consumer integration branch integration/wave7-loaded-image-20261210,
tip [8935f119](https://github.com/codeandsolder/wireless-redox/commit/8935f119a6ec3d999284251db9583e29e3c5dcc4).
It includes both shared catalog commits and is cleanly mergeable against
origin/integration/wave7-native-20261210 edc1056fa9dc45b270ab308371f530b8ac23e348
(merge-tree f945251cb2b08e5440466e88e2abab0ed64df856).

The existing WLFW socket is installed before remoteproc boots. The
physical boot owner therefore obtains the receipt only after synchronous
successful start, inside the existing powered child/root pair callback.
The C bridge passes a fixed-layout raw extent and digests, not the
kernel-private receipt. No new lock acquisition occurs inside that
callback. After releasing transition locks, the original serialized
QMI worker accepts the receipt once, verifies boot/chip, and accepts an
identical duplicate only. Its existing runtime pass receives an
immutable reference. If startup raced receipt delivery, the same worker
is requeued; no competing consumer or RF operation is created. The
actual receipt and selected diagnostic catalog are logged. Unavailable
or unknown measurements do not fail baseline startup.

ARM64 production composition code generation with original kernel
metadata and managed sccache passed. The first compilation detected
the changed runtime signature in the existing composition witness;
updated it and recompiled successfully. The C bridge compiled using
the saved target Kbuild flags and patched provider headers. All 3074
emitted Rust function frames across the production module and four
native library objects are at most 2032 bytes (gate 2048). Receipt
specific frames: pair callback 224, delivery 208, paired wrapper 176,
accessor 48 bytes. Object SHA-256:
- module.o: 12a62ff766b0136087aa1c27198998a942255bdebbaf940535fe73e6992d5f84
- remoteproc_helper.o: 0bb7946b1d625c9d44774c1d6690d934dcca0f7c85c24fc1508aa602231ea9f1

Full module link requires the provider export from a rebuilt package
kernel. The current composition Upper remains discovery-only: receipt
delivery does not claim an active calibration exchange, native HTT
response or native RF switch acceptance. Do not mix this candidate
into the already qualified historical coldboot image. Shared handoff:
[#355](https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7596834135),
[#272](https://github.com/codeandsolder/wireless-redox/issues/272#issuecomment-7596835114).

### Native read-only calibration exchange candidate

The next composition is independent of the historical coldboot image:
[integration/wave7-calcache-native-20261210](https://github.com/codeandsolder/wireless-redox/tree/integration/wave7-calcache-native-20261210),
production code at [12867616](https://github.com/codeandsolder/wireless-redox/commit/1286761604bc6693ea18fc0e0307dd3a4ee28156),
board-fixture follow-up at [e54a6a06](https://github.com/codeandsolder/wireless-redox/commit/e54a6a06727aad430837343b14c993f05d6bf836).
It incorporates original CE/HTC calibration ownership, measured-loader
receipt delivery, exact MDT digest selection, and the shared native paired
runtime admission and UMAC corrections through a550d415. Header identity is
now required in addition to the measured payload digest and file extent;
all single-bit mutations of the four original MDT digests are rejected.

An explicit WIRELESS_REDOX_CALIBRATION_QUALIFICATION=1 Kbuild flag enables
one diagnostic exchange per physical boot, only with the coldboot or
composition-check build mode. Normal discovery never submits it. The
original runtime starts only with an acknowledged radio and complete
startup; the boot/pdev/chip and measured image are matched. The existing
ordered receive callback delivers original validated HTT extents. A
three-second host monotonic deadline begins after actual CE publication;
expiry uses the existing WLFW worker even during paired runtime pauses.
Unpublished mapped or unmapped reservations retain their original exchange
and controller until cancellation is confirmed. Group producer join cancels
remaining reservations before device callback teardown. No additional
transport, worker, RF role, switch, or guessed clock/counter incarnation.
Future operational multi-feature extended-statistics requests must share
cookie ownership; this is a one-shot discovery diagnostic.

The WR_CAL1 receipt emits the original request key, boot, pdev, chip,
measured MDT/payload hashes, extent, preparation/expiry and completion
monotonic timestamps, followed by bounded ordered raw TLV chunks and end.
Run `cargo run -p wireless-ath12k --example calibration_native_capture -- LOG`
using the managed pinned toolchain to replay a captured boot log. Replay
requires both distinct members, strict key attribution, ordered offsets,
exact lengths, and an in-deadline report. Its two tests replay the existing
physical reference-driver TLVs with explicitly synthetic native receipt
records. Native transport validates the HTT envelope in the kernel; this
log/replay independently verifies the report TLV, not the original HTT
packet header. No physical native echo has yet been obtained.

ARM64 native object generation using existing kernel ABI and managed
sccache passed. The first combined build caught a separate shared UMAC
idle initializer frame (2176 bytes); owner fix fa3447ca subsequently
merged. Final gate: 3163 Rust frames across module, ath12k, mac80211,
cfg80211 and ieee80211; maxima 2032/1952/1744/1456/544 bytes, respectively,
all <=2048. Calibration advance 1568, cancel 1040, observe 720 bytes.
Module SHA-256 46659db904112178d0c8ff993454aea44d05d540acdd1ba1a22c48121aa9b67c.
Receipts and individual object hashes under
/home/jan/build/wireless-redox/quality/calcache-20261210-1956/.
Host owner/catalog/PMLO and replay suites passed 43 tests on the campaign
base; combined validation exposed the newer shared BDF validator rejecting
the old three-byte test placeholder. Reused the shared complete valid raw
board fixture and exercised all QMI file chunks; the last two integration
commits change tests only, not the qualified production object.

The separate corrected baseline remains #272/#404's first physical
priority. For a subsequent diagnostic candidate, package the exact
combined ref with OpenWrt provider 699d279635b95ca13bc2832350057f12358a8a11;
require the real qcom_mpd_userpd_measurement_locked kernel export after
rebuild, use the normal exact archive/vendor pin process, and pass the
calibration flag alongside the coldboot flag only for this candidate.
No claim of linked kernel, native hardware response, channel-switch/cache
acceptance, or publication gate satisfaction is made yet.

Combined focused revalidation after the fixture correction: 43/43 passed
(29 calibration, 4 integration, 3 catalog, 5 PMLO, 2 replay). Combined
strict Clippy and the final extracted board-download helper Clippy passed.
Logs: final-combined-test.log, final-combined.status,
final-fixture-clippy.log and final-fixture-clippy.status.


## Independent implementation publication and native acceptance

The coordinator separated the software implementation from physical acceptance
on 2026-12-10. The recovered #234 implementation is based on
1629e4b45ca2f06c40b48a85aad6a062e3a37054 and is eligible for independent
serial validation. This scope includes the exact firmware catalog, report
and retention decoding, boot-local transaction owner, original HTC/CE
adapter, concrete adapter codegen witnesses, captured response fixtures,
and strict native-log replay. It does not duplicate the active #355
physical Member or change the current #272/#404 diagnostic image.

The combined native diagnostic candidate, measured-loader provider and
integration handoffs above remain the path to exercise the actual
physical Member. The physical acceptance issue is #412 (tracker #406);
it requires the merged implementation and #311, not MT7925. In particular,
native two-radio response capture, RF switch/cache measurement,
temperature/chainmask qualification and clock/counter lifetime validation
must not be inferred from stock captures or hosted replay. Any operational
integration beyond the one-shot coldboot diagnostic must retain common HTT
cookie ownership and existing RF/regulatory/retirement authority.
