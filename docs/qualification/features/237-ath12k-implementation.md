# Dynamic link removal and link-info: qualified software interface

Issue #326 implements the software portion of #237. This is a typed WMI
codec and original-identity observation interface, not production RF
enablement or a hardware retirement receipt.

## Wire contract

All words are little endian. WMI message IDs below exclude the independent
high header byte; command/event direction is part of the contract.

| Direction | ID | Payload (excluding WMI header) |
| --- | --- | --- |
| Host removal | 0x48006 | 0x464/8: VDEV, valid IE length; 0x11: whole extension IE, zero-padded to 4 bytes |
| Firmware countdown | 0x48004 | 0x463/4: VDEV; 0x462/20: count, QTimer low/high, TSF low/high |
| Host link-info query | 0x48008 | 0x489/12: VDEV and six MLD MAC bytes in two words |
| Firmware link-info report | 0x48006 | 0x48a/20: status, echoed VDEV, MLD MAC (two words), hardware mode index; 0x12 array of 0x48b/8 entries |

The removal parser expects the full extension IE, not merely the
reassembled MLE payload. The IE begins 255, length, 107, followed by
reconfiguration multi-link control and common information, then exactly
one unfragmented per-STA removal profile. The driver validates the known
common fields and optional MLD/MAC against the original local identity,
and the profile link number against the original VDEV's link. The
firmware compares the optional profile address against the VDEV's local
MAC. The wire length excludes the zero padding, which is included in
ARRAY_BYTE's length. No oversized, fragmented or unrelated profile is
silently sent to the single-profile firmware parser.

The countdown's declared field is a u32; the four recovered constructors
zero-extend a u16. The two full timestamp pairs retain their original
values. Their declaration identifies QTimer and TSF, but does not
qualify the QTimer rate, the TBTT reference instant, sampling uncertainty
or the mapping to the shared authority clock. A zero countdown is not
a physical absence event.

The query response status is 0 success, 1 common failure, 2 VDEV not up,
3 roaming, 4 non-MLO. Other statuses remain raw failure observations.
The entry word contains VDEV bits 0..7, IEEE link ID bits 8..15,
activity bits 16..17 (0 inactive, 1 active), and reserved bits 18..31.
The second word is frequency in MHz. Activity 2/3 remains unknown.
Reject reserved bits, duplicate IEEE link IDs, malformed nested extents,
and reserved link IDs. Do not equate VDEV IDs across distinct firmware
owners. An omitted or inactive record, or any failed response, is not
evidence of resource retirement.

Stock PD2 allocates 28 + 12*n payload bytes and skips writing the array
header for zero entries. The event-buffer allocator clears the payload.
Thus a final all-zero TLV word is a valid empty report in this ABI,
as is an explicitly typed empty array. A fixed-only failure is also
accepted; a fixed-only success is malformed. These forms never create
synthetic link state.

## Evidence

Independent firmware instruction and literal evidence, not execution
against a legacy host implementation:

* Acer stock 0.6.7 PD2 q6_fw2.b02 SHA-256
  fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4.
  Removal parser d02a577c..d02a5a44 (length at +1, control +3,
  common length +5, single profile and optional address/countdown).
  MAC compare d02a59a4 calls d02d9c00 with VDEV+4.
  Countdown constructor d02dfd18..d02dfd94, reads u16 at d02dfd40.
  Query registration d04c8ae8 = 0x48008, callback d02c4310, group
  0x480/subcommand 8 dispatch d02c4404..d02c4418 to d02c4090.
  Query handler reads MAC at fixed+8, emits response d02c4134..d02c4264,
  status/VDEV/MAC/mode at d02c4160..d02c4188, nested words at
  d02c41bc..d02c4238. Empty array branch d02c414c..d02c4188,
  allocation wrapper d02b9f50 -> d0331208 -> d0330fec, zeroing
  at d03311d0..d03311dc.
* Stock PD1 q6_fw1.b02 SHA-256
  b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2.
  Countdown b02bc9f4; query dispatcher b02a10c8 -> b02a0d50.
* WBE 1.4 PD2 q6_fw2.b02 SHA-256
  5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1.
  Removal parser d02b4db0, countdown d02f3108, query d02d48e8 ->
  d02d455c. WBE PD1 countdown b02d1e9c, query b02b53b8 -> b02b502c.
* Stock host wifi_3_0.ko SHA-256
  0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a:
  encoder 0x35c68..0x35db8 corroborates command ID, fixed/array tags,
  unpadded valid length, padded array length and byte-sized VDEV.
* Public QSDK declarations pinned at
  [30f8398fa2da1decd57e12f771010c5a215ecab2](https://github.com/everything411/qsdk/tree/30f8398fa2da1decd57e12f771010c5a215ecab2/qca/src/qca-wifi/cmn_dev/fw_hdr/fw):
  wmi_unified.h SHA-256
  0cc2be6304a6a1d149a52007d606a78b371ad7b6f86a2ab04aeee2f4823a3579,
  lines 1690–1710, 2594–2616, 48616–48661, 49021–49082.
  wmi_tlv_defs.h SHA-256
  ca0dcf3a69a3121ba5022611e929a52422ff63926427eb0411b70b6e4481e1e6,
  tag enum lines 1318–1321, 1358–1360, command/event tables 5625–5627,
  7751–7759, 7786–7789. Query tag 0x489 is immediately before the
  independently observed report tag 0x48a. Public host API corroboration
  wmi_unified_11be_tlv.c SHA-256
  6acded21f67bdf609fdf72add5d2c945c553a3499ddcfcfdd0eed39adfa1a36d,
  query encode/extract and countdown extraction. No vendor implementation
  copied into the Rust crate.

Disassembly and original images are on Acer under
/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra and
/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c. The downloaded
pinned public evidence is retained in the Asus qualification directory
dynamic-link-20261207, outside the source tree.

## Ownership and qualification

A caller-resolved binding contains both the original firmware boot/radio/VIF
and the existing shared reconfiguration link ID; numeric identities are
not interchangeable across those domains. The query slot borrows an
immutable original route snapshot and correlates the exact echoed VDEV and
MLD to the resolved ingress. Completion does not authorize reuse of an
ambiguous unnumbered response route. The owner must establish actual
ingress quiescence or prove nonpublication before reuse. An old report
cannot attach to a replacement link or reused VIF. The caller serializes
route ownership and dispatch; the wire module does not claim a hardware
fence.

The countdown yields one shared Notice, not an entire AP announcement
snapshot, so it cannot cancel unrelated link deadlines. Once clock and
reference semantics are qualified, the shared Removal::from_tbtt and
Authority::announce/advance own timing. Authority requires distinct
fenced and hardware_absent evidence before retirement; the firmware
countdown/report supplies neither.

Eight independent focused tests cover literal wire vectors, all truncations,
wrong identifiers and lengths, optional known fields, exact original
MAC/link identity, zero padding and output atomicity, unknown activity,
empty and full IEEE link sets, stale ingress/VIF/link incarnation, failed
queries, serialization and drain, and simulated shared-authority
retirement with both actual receipts required. They pass strict Clippy
and the managed-cache offline Rust build. Live role/service admission,
actual QTimer/TSF calibration, cross-radio behavior, command/event capture,
migration/TTLM interaction and real queue/DMA fences remain #237.

## Management reception removal metadata

Stock and WBE firmware additionally emit tag 0x461/4 inside an
ARRAY_STRUCT in management RX event 0x7001. The value is VDEV (bits 0..7),
**hardware** link ID (8..15), and remaining TBTTs (16..31). This is
not the IEEE link number from the reconfiguration element. The
independent QSDK declarations (wmi_unified.h 48608–48626, wmi_tlv_defs.h
6075–6088) corroborate the field sizes; the host extractor explicitly
assigns hw_link_id (wmi_unified_11be_tlv.c 1430–1434).

Recovered constructors: stock PD2 d0298330..d0298360 (helper d030b110),
send 0x7001 at d0298414..d0298428; stock PD1 b02754ec..b02754f0;
WBE PD1 b0289ef4..b0289ef8; WBE PD2 d031db64..d031db8c (helper
d031dc40..d031dc60), send 0x7001 at d031dc20..d031dc34.
A separate declared MLO link-info-sync message is not qualified here.

The borrowed decoder locates a homogeneous typed array without relying
on preceding optional-array positions. It leaves unrelated records
uninterpreted and detects mixed or repeated removal arrays. A specific
notice requires an unambiguous (VDEV, hardware link) match against the
original and current inventory binding; duplicate matches are errors.
The management receive link need not itself be the link referenced in
the metadata. Management-frame admission, source firmware routing and
the mapping to actual IEEE links remain with their existing owners.
Neither absent metadata nor a zero countdown establishes absence,
authentication, a complete announcement, or a hardware fence.

The standalone countdown timestamp calls are stock PD2 d03440f8
(counter register c31:30 and DAL callback) and d0113c64 (VDEV TSF
context); this further identifies provenance but does not prove rate,
epoch or cross-clock calibration. No fixed counter frequency is assumed.
