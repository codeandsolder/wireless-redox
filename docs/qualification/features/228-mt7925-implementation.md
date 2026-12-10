# MT7925 TWT agreement interface (#340)

Native software phase of #228; production integration and physical
qualification are #342. No live firmware commands or RF measurements.

## Evidence and wire layout

Actual MT7925 Windows driver 26.40.3.70, Microsoft Update Catalog package
a51d5654-965a-4cfb-9cc2-e06eb3a7cb5c, PCI 14c3:7925 subsystem e0ff17aa.
Extracted mtkwecx.sys SHA-256:
5d6fdf9ae826a22ee2f504a6a23ac800372e0d2e3f8207184b06cd59696c63e2.

The target nicUniCmdTwtArgtUpdate (0x14015aa10) converts the 44-byte
agreement update to unified command 0x14 with 36-byte payload. Its
stores establish the following little-endian layout independently of
the related MT6897 header:

| Offset | Size | Meaning |
| --- | --- | --- |
| 0 | 1 | BSS, duplicated at 15 |
| 1 | 3 | Reserved |
| 4 | 2 | Tag 0 |
| 6 | 2 | Inclusive length 32 |
| 8 | 1 | Table index |
| 9 | 1 | Control |
| 10 | 1 | Own MAC |
| 11 | 1 | Flow |
| 12 | 2 | Peer/group |
| 14 | 1 | Duration in 256-us units for observed individual negotiation |
| 15 | 1 | BSS |
| 16 | 8 | Target TSF |
| 24 | 2 | Mantissa |
| 26 | 1 | Exponent |
| 27 | 1 | AP role, zero in observed client commands |
| 28 | 1 | Trigger, announced, protection bits 0/1/2 |
| 29 | 7 | Additional raw fields, zero for observed individual planner |

The Windows host planner has 16 entries. #342 subsequently recovered
and physically verified the target firmware scheduler has eight rows;
the host planner capacity is not the device capacity.
twtPlannerRxNegoResult (0x14017f9d0) calls add on acceptance (4);
5/6 are negotiation retry, 7 rejects. twtPlannerAddAgrtTbl
(0x14017e354) uses control 0. twtFillTWTElement (0x14017de90)
sets implicit recurrence and 256-us duration units. Delete
(0x14017e6b8) uses control 2 and zero schedule fields. Suspend
(0x140180470) deletes but retains host table ownership, then calls
the separate peer teardown (0x140180530, control 3). Termination
(0x1401806c0) deletes/releases, then calls peer teardown. Control 3
has peer/BSS and zero other selectors. Reset (0x14017f3f0) uses
control 4 and clears the 16-entry host table. Actual firmware cleanup
scope still requires qualification; no automatic peer-wide reset.

Resume (0x14017f52c) retrieves the original 17-byte parameter record
via 0x14017ea10 and re-adds control 0. Assembly 0x14017f64c..f65b
loads full target at parameter +9 and writes both words. The
host record update at 0x14017eaf0 stores full TSF, while the
modify wrapper at 0x14017f328 does not issue a distinct firmware
update. No live nudge, explicit recurrence, broadcast/AP or other
chip's controls 1/5/6 are asserted as supported.

## TSF query

Actual target nicUniCmdGetTsf (0x14015af90) allocates unified command
0x1a, length 12, tag 0 length 8, auto band 0xff and original
hardware-BSSID/BSS bytes at offsets 9/10. Related unified schema
and nicUniCmdEventGetTsfDone corroborate expected event 0x1a, prefix
4, tag 0 length 16, radio/hardware-BSSID/reserved and two TSF words.
Actual Windows twtPlannerGetTsfDone (0x14017ee10) consumes both words;
the MT7925 branch reads callback +0x18/+0x1c. Native event routing
and clock correlation are not captured yet. The codec returns raw
TSF and selectors, not a qualified shared clock observation.

## Independent August RAM evidence

RAM 20260813113118, patch 20260813113015a, distinct from September
Windows package firmware. Both archived 02200000.bin snapshots
contain the same 160-byte table at 0x02264e38:
7092102a0a51ee9d6d8a39e9cf4fdd4d76437f91b0c48fffab1d8636c6fb61d9.
diag_twt_sta at 0xe009bebc reads flag +1, flows +0x24/+0x25,
advances 40 bytes across four BSSs. Initialization 0xe009a306..a312
sets count +0x26 to 0, flow slots and +0x27 to 0xff.
0xe009a412..a4d2 manipulate the count and two flow slots. The actual
idle entries contain flag/count zero, ff ff flow IDs. No active
agreement is inferred from this diagnostic format.

## Native ownership and validation

The shared authority reserves a single slot in the recovered eight-entry
firmware table, with a generation-qualified ticket and exact peer,
parent activation and BSS revision. Preparation and definitive completion
use the same application checks. A timeout does not release a slot or
prove installation. Only the qualified definitive outcome or recovery
fence changes authority state. The original accepted wire record is
retained for resume, which replaces only the confirmed full-width TSF.
The delete command is a table-entry operation; peer teardown and reset
have separate codecs and are not implicit. Paused termination requires
qualified cleanup rather than assuming an active firmware entry.

The native codec covers individual implicit station agreements and exact
representable duration conversion. Broadcast, explicit recurrence, AP,
live nudge, firmware cleanup scope and actual transport/clock/ACK routing
are not established. The live disconnected scheduler table and command/TSF paths were
qualified under #342; associated installation, wake and recovery
validation remain. See [the current #342 qualification](../twt-live-mt7925.md). Tests exercise wire vectors, all 512 supported combinations of slot,
flow and flags, malformed inputs, ownership and stale-ticket rejection,
slot reuse, counteroffers, TSF reports and pause/resume with full TSF.

## Reproduction

Acer: `/home/jan/analysis/mt792x-20261202/wyse/full-capture-20261202/pp16-analysis/twt-340-20261207/`.
Ghidra exports and state scans are retained there, including
`ExportWindowsTwt.java`, `ExportWindowsTsf.java`, `ExportTwtRegion.java`,
`ExportTwtCandidates.java` and `scan_twt_state.py`.

| Export | SHA-256 |
| --- | --- |
| windows-twt.txt | 6a3ce1cdba5bf7401e529027a96694d027ebf5383c700c90f060806a8903b82a |
| firmware-twt.txt | f080f1ad45001e14d06de66e9fece19309ca04e8b6e095776988438639253c00 |
| state-listing.txt | e10f3a4ad6c7f48774968046d89b565a155b42538e6d33d9e2478d2751d7351d |
| resume-asm.txt | e28b7a1e193dfcea3b522b18739c7f390f1105926ad1b05eaa4af27272be4140 |
| table-lookup-modify-asm.txt | d14e598634c71375106cd2048c8d97fd85eb20bc4ce63c394773c42ed0d0920b |
| windows-tsf.txt | adff7ae3fb9dcd473f3881d75856f0edb8d5235d2169383283081c32b101491a |
| tsf-command-asm.txt | f4a18237cf952bc54d67f0ff06bac4725cf47ade795efb8b4e15a039c343f87d |

Related MT6897 source is retained under
`/home/jan/build/wave7/mt7925-scan-source/vendor-mt6897/`; it corroborates
TSF event shape, but is not evidence that the target implements it.
