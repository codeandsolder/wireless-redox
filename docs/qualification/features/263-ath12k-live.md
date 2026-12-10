# Wave7 board/calibration boot integration (#263)

## Actual input contract

The native WLFW boot owner now validates the complete binary board
before any corresponding download request. It validates host calibration
against that exact acknowledged board before any calibration request.
Malformed input is not missing optional input. ELF is rejected at this
Wave7 boot boundary because no qualified raw layout decoder exists for
it; the generic container selector still identifies it correctly.
Oversized selected extents are rejected, never truncated. EEPROM
selection cannot be bypassed via skip_calibration.

The original allocation survives the completed transfer instead of being
dropped and reopened. BoardProvenance is available from the actual
firmware_boot::Boot held by the WLFW lane. It ties exact board and
attempted host-calibration blobs and their typed raw Profile to the
service Identity and actual QMI BoardIdentity. Selected::source records
container exact/default, standalone, and device/default calibration
selection. A Pending calibration is not acknowledged, and optional
missing, host acknowledged, EEPROM acknowledged, host rejected and
EEPROM rejected remain distinct. The exact attempted host allocation is
retained on optional rejection, not represented as an applied result.

Consumers must retain the origin identity and check calibration state;
stored software calibration version, statically selected merge ranges
and raw layout mask do not establish applied firmware calibration,
measured coefficients or RF capabilities. No host-side merge,
substitution, correction or coefficient programming is performed.

## Real 6 GHz donor correction

The retained, previously booted stock 6 GHz image on Asus:
`/home/jan/firmware/wave7/trials/20261130-6g160-pmu-seeded/wave7-lab-6g160-pmu-seeded-sysupgrade.bin`.
The actual root SquashFS was extracted, then four original board/caldata
files. The IPQ5332 pair hashes match #314's original stock/WBE fixtures.

| QCN6432 artifact | SHA-256 | Physical extent | Mask | Header +8 | Full LE16 XOR |
|---|---|---:|---:|---:|---:|
| board.bin | bdfdf48ff3c3859997dd4afceaa72c561d72926923138bdb20f142a28b78f811 | 0x1ac00 | 4 | 0x18800 | 0xffff |
| caldata_1.bin | 5e2cc782f6f0cd002b5243d27f99f432de3c88d72b5baa5b0544033359df0e3b | 0x1ac00 | 4 | 0x18800 | 0xffff |

The initial parser rejected both originals with Length because it
required the header word to match the packed physical extent. That
header describes the old 5 GHz template. Do not repair the original
bytes or special-case these two hashes. The actual firmware uses the
mask-derived extent:

- Stock PD2 d024d108..d024d120: equal board/cal masks; d0255b40 called
  with the mask, result passed as r1 to d0253f08 on the cal pointer.
- d0253f08..d0253f38: LE16 XOR over exactly the supplied extent;
  successful result equals 0xffff.
- d0255b40..d0255b78: 0xa000 common plus the mask-selected 0x5800,
  0xe800 and 0x10c00 band sizes.
- d0064dac..d0064e04: actual board section pointer construction from
  the mask and same lengths, with final extent in r18.
- d0064e6c..d0064e78: r18 passed to d0253f08 on the actual board
  pointer. d024d554..d024d5b8 also recomputes the checksum over the
  mask-derived extent after the selective firmware merge.

Evidence: Acer
`/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/pd2-llvm-disassembly.txt`.

Image::parse now rejects an actual byte extent that differs from the
mask-derived size, including a truncation at the stale header word.
Image::header_length returns the original raw +8 word as provenance,
not an alternative bound. The XOR is checked over the entire packed
file. This works for all seven supported masks without a donor-specific
exception. No firmware or calibration files modified.

## Tests and handoff

The 25 focused hosted tests pass (6 board-data, 9 firmware boot,
10 firmware files), including every geometry, 6 GHz stale-header
regression, truncation, corrupt data, pair mismatch, no silent
oversize truncation, stale/partial ACK, original retained allocation
and selected source, missing/EEPROM/rejected optional distinctions.

#272 package owner and #355 module owner notified. #263 was admitted
for independent implementation while retaining the external publication
gate on #311. Physical native acceptance remains required. The Wave7
firmware calibration-version ABI and native runtime owner are now
implemented (see below); live service advertisement and response still
require qualification. Do not substitute stored artifact version for
the live version, or infer physical coefficients from the raw profile.

The corrected Rust inspector accepted both extracted QCN6432 6 GHz
originals: 109568 bytes, raw header length 100352, mask 4, project
145, revision 16, stored calibration version 1 for both. The static
merge reports board crystal/TPC/RX gain and calibration AoA at
0x1665e+0x578. This is not a live firmware version or merge receipt.
No bytes were modified. The nine firmware-boot tests passed again
following test factoring; strict all-target/all-feature Clippy passed.

ARM64 Kbuild compiled both the native ath12k and adapter-check objects.
A separate build of the exact unmodified campaign base e6a2f39a,
with the same kernel, wrapper and flags, established the identical
four existing >2048-byte stack frames: RX admit_packets (2208),
UL OFDMA Request::prepare (2272), Transaction::arm (3152), and
Transaction::reserve (2112). Adapter maxima are 2208/2208 bytes
(base/candidate), portable ath12k maxima 3152/3152. No new over-limit
frame is introduced. This is an object compilation and differential
stack audit, not a passing absolute stack gate or hardware acceptance.


## Active firmware calibration-version report

The stock 067 host encoder in wifi_3_0.ko (0x2f11c..0x2f1c8)
allocates eight bytes, writes TLV 0x02730004, copies the PDEV argument,
and sends WMI command 0x402a. qca_ol.ko ol_ath_set_config_param
(0x3e850) passes PDEV zero. The query is SoC-wide, not a radio ID.

All four firmware variants implement the same response wire layout:

| Firmware | Producer | Three-result helper | Selected board accessor |
|---|---|---|---|
| stock PD1 | b025f5d0..b025f628 | b0233798 | b0247c54 |
| stock PD2 | d0281dcc..d0281e28 | d0269588 | d026a334 |
| WBE PD1 | b02741a8..b0274204 | b02574c4 | b025847c |
| WBE PD2 | d02957c8..d0295824 | d0274f0c | d0275ec4 |

Each allocates 40 bytes, writes 0x02740024, passes TLV +4/+8/+12
as three result pointers, copies 19 bytes from selected board +0x164
to TLV +16, and sends event 0x4017. The remaining five body bytes
have no qualified meaning. The stock host extractor at
0x2ef50..0x2efc0 reads the three words and copies MCN text, forcing
a terminating zero; the qca_ol handler 0xd648..0xd798 identifies
status zero as board not calibrated with this feature, status one
as OK, and other nonzero status as NOT OK. Do not expose version
fields for status zero. Nonzero status retains both reported version
words and bounded MCN bytes, not a guessed Unicode string.

Stock PD2 command table d0496fb4 index 0x29 dispatches to d02856f4
which tails to the producer; analogous tails b0262ef8, b0277b14,
d0298d40 are present in the other images. No request transaction or
PDEV identity is returned. The stock PD2 three-result helper selector
16 uses table d049415c + 15*4 -> d026962c -> opcode 0x11630;
stock PD1 corresponding table b0430dc4 + 15*4 -> b0246fbc.
WBE helpers select the same opcode directly. Stock PD2 dispatcher
d026f4c4..d026f508 selects group 0x11600 -> d026d6f4, with
d0494f48 + 0x30*4 -> d026e13c, forwarding the three pointers
through the method at vtable +0xd8 via d026ec28.

Sources: Acer stock rootfs-067/lib/modules/5.4.213 under
/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c;
firmware disassemblies under
/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata
(pd1, pd2, wbe14-pd1, wbe14-pd2 -llvm-disassembly.txt).
Stock host modules SHA256: wifi_3_0.ko
0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a;
qca_ol.ko 4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a.

The pinned ath12k wmi.h defines raw WMI service CHECK_CAL_VERSION
as 122. The stock qca_ol host service-ready handler 0x67770 uses
host enum 100 through wmi_service_enabled, not a raw wire bit.
The stock mapping at handle +0x1b4 has no recovered assignment
for enum 100 (+0x190 in its mapping array); neighboring stores
are 0xffff. Do not treat host enum 100 as a wire service bit or
force the query if 122 is absent. Live service-ready advertisement
is not established by this static evidence.

### Ownership and verification

The typed wmi_calibration API has NotAdvertised, NotSent, Awaiting,
and Reported states. Transport owns the one-shot query on the
acknowledged primary WMI endpoint and original boot. Cancellation
before publication is retryable; published queries are never repeated.
An absent service or insufficient credit causes no command; startup
does not wait for a report. A raw generic command cannot bypass the
typed owner. Only a response on the original boot, endpoint and RX
pipe with a corresponding published ticket is accepted; malformed,
duplicate, wrong-endpoint and unsolicited reports are rejected.
The accepted observation is retained independently of the ordinary
control lane and cannot replace or retire another command.

HTC consumes the typed event before protocol forwarding, releases
the RX packet and wakes the original worker. HIF startup schedules
the optional query after DFS and before group publication, without
waiting for the response. The original Boot retains the accepted
observation alongside exact immutable board/calibration provenance,
logging once per boot. WLFW runtime receives a read-only reference
to that Boot. #355 must integrate this runtime signature and update
any exhaustive ingress matches; #234 received the consumer handoff.

Checkpoint 94b9abae: 15/15 focused tests pass (10 firmware_boot,
5 wmi_calibration), including actual hosted QMI/HTC boot, WMI
initialization, one-shot publication, response attachment, duplicate
and stale/wrong-owner rejection, no-credit behavior, and preservation
of the original board allocation. No physical native response captured.
The #311 publication gate remains mandatory.

Native acceptance after the #311 dependency must retain the exact
module/package and firmware identities, service-ready raw service
inventory, original selected board/caldata hashes and transfer receipts.
For each physical boot, record whether service 122 is advertised,
whether the command is published (only once, on the primary WMI
endpoint), and whether the corresponding 0x4017 report arrives.
A status-zero result is valid evidence of unavailability, not version
zero; an absent service or reply remains unqualified. The query
must not affect RF configuration or block association/throughput.
Use the normal physical lease and qualification harness, not a second
driver or injected vendor command. Consumers #229/#222/#234 must
retain the original boot identity and not treat firmware's OK status
as independent measurement of calibration coefficients.

Final validation: strict targeted all-feature Clippy for library,
firmware_boot and wmi_calibration tests passes. Both actual ARM64
Kbuild objects compile. Initial HIF progress frame 2176 bytes,
first diagnostic split 2096, final query preparation split 1824.
Separate retain_calibration_version frame 320 and
progress_calibration_version frame 1632. Final adapter 1188 frames,
max 2208 (same preexisting RX violation); portable 764 frames,
max 3152 (same three UL OFDMA violations at 2272/3152/2112).
No new >2048-byte frames relative to exact baseline e6a2f39a.
Absolute stack gate remains blocked by those preexisting violations.
The final kernel-only split does not change the hosted protocol code.

### Physical query disposition receipt

The acknowledged transport now retains the exact ControlTicket even in
the Awaiting state, before any response arrives. HIF emits one
boot-bound query disposition at the calibration startup stage's exit:
NotAdvertised, NotSent (advertised but no credit), Awaiting(ticket),
or Reported(observation). The separate report observation continues
to be retained on later worker passes. Thus a missing firmware response
can be distinguished from absent service advertisement or a command
that was never published, without waiting for an optional report.
The original prepared/cancelled command never constitutes publication.

### Terminal download receipts

The original QMI transfer cursor now seals a receipt only for a
correlated terminal result: its actual published Ticket (including
service incarnation), firmware result, successful cumulative wire
extent and acknowledged segment count. Cancellation, stale responses,
partial success, malformed replies and uncertain publication cannot
manufacture a terminal receipt. Explicit rejection records the
preceding acknowledged prefix, not the rejected segment or full source.
For EEPROM the successful extent is the nominal protocol request
extent, not host-provided calibration bytes.

The acknowledged board allocation retains its own terminal receipt;
all four terminal host/EEPROM calibration outcomes carry their
respective receipt in CalibrationState. Missing, not requested and
pending remain distinct. The entire attempted host calibration is
retained on optional rejection, with the receipt identifying the exact
acknowledged prefix. No result or extent is equated to applied RF
calibration. Later provenance consumers borrow original bytes and
receipts without reopening or reconstructing a transaction.

Receipts additionally bind the original wire source discriminator,
target board ID where applicable, and complete attempted wire extent.
The native WLFW worker emits the board and calibration receipts
and original selected source/metadata before its M3 request. It
does not format raw firmware allocations or reopen files. On a
fatal explicitly rejected retained file it emits the terminal receipt
before closing the original worker; an ambiguous failure has none.
Required calibration rejection remains fatal, while optional rejection
retains its original attempted allocation and acknowledged prefix.

Required and optional explicit calibration rejection now share the
same terminal provenance and original attempted allocation; policy
only decides whether boot may continue. A required rejection retains
a fatal receipt and faults startup. An optional rejection followed by
an unrelated later fault must not be reported as that fault's download
receipt. An uncertain transfer retains no successful terminal receipt.

### Boot-owned calibration query disposition (2026-12-10)

Recovered the complete 14-commit archived chain through 442bfb76 onto
main 45e2c335. The transport now mints a boot-bound Snapshot even for
NotAdvertised or NotSent, not only for a received report. BoardProvenance
retains firmware_query, replacing the report-only firmware_version field.
The original Boot accepts monotonic transitions from its own transport:
NotSent to Awaiting or Reported, Awaiting to Reported with the same
publication ticket, identical snapshots idempotently; regression,
foreign boot and replacement publication/report are rejected.
None remains distinct from an acknowledged service inventory. HIF
retains the exact snapshot before runtime and at optional query stage
exit. No extra query, waiting, credit consumption or RF change is added.

At b709a7b1, 39 unique focused cases passed (6 board, 13 boot, 10 files,
5 QMI, 5 WMI); strict targeted all-feature Clippy passed. Both actual
ARM64 probe objects compiled with compiler stack metadata: 765 portable
and 1216 adapter frames, maxima 3152 and 2208 bytes, respectively.
The same four preexisting over-limit UL OFDMA/RX frames remain, with
no added violation. Query stage 1648, snapshot retention 432, stage
exit log 480, Boot observation 272, board provenance 432 and WLFW
receipt log 1200 bytes. Receipts:
coordinator-20261205/admissions/wave7-caldata-20261210-1635.

Read-only merge-tree with composition checkpoint e9ac5f93 shows
conflicts in transport, firmware_boot tests, hif_start, htc and wlfw.
Keep composition's RF-owned DFS (no generic DFS command), add
CalibrationVersion after LMAC acknowledgment and before group Published,
retain snapshots before Runtime, preserve split startup state borrowing,
wait diagnostics and upper runtime gate. The runtime callback borrows
the original Boot, not a second file or independent snapshot owner.
Actual native service advertisement and response still require #311.

## Independent implementation publication

Recovered all sixteen commits through 9c69eb7e on main d3e25d3a
without conflicts; resulting checkpoint f00e64b3. The five focused
suites passed again: 6 board, 13 boot, 10 files, 5 QMI, 5 WMI
(39 total, no failures or ignores; pinned nightly and managed sccache).
The coordinator now tracks physical acceptance separately in #408,
requiring #263 and #311. The implementation is independently eligible
for serial validation. Actual native firmware advertisement, applied
calibration and physical RF measurements remain qualification work;
no stock or hosted observation substitutes for them.

## Exact original artifact digests

The native WLFW diagnostics now hash the complete selected board and
attempted host-calibration extent from the original immutable allocation,
through the existing exported synchronous kernel SHA-256 library
function. A correlated fatal rejection borrows the same terminal receipt
and complete attempted source before the worker closes. The acknowledged
prefix remains separate from the complete attempted digest. EEPROM has
no host artifact or digest; cancellation, uncertain publication and
malformed replies do not manufacture a terminal rejection receipt.

Scoped code a9f8a47d is a clean cherry-pick of archived 1c7c7c84 onto
the independently queued #263 source 01c873ce. All 41 focused hosted
tests (6 board, 15 boot, 10 files, 5 QMI, 5 WMI) and strict targeted
all-feature Clippy passed. Both actual ARM64 Kbuild objects compiled
with compiler stack metadata. Digest helper 64 bytes, success receipt
log 1104 bytes, failed receipt log 256 bytes. Portable object: 771
frames/max 3152; adapter: 1220/max 2208; same four previously observed
over-limit RX and UL OFDMA frames, no new violation. The adapter imports
sha256 and the prepared ARM64 kernel exports it. Evidence retained in
coordinator-20261205/admissions/wave7-caldata-digest-20261210.
Physical acceptance is now #408, dependent on #263 and #311. The
original receipt and its digest do not establish applied calibration.
