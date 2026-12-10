# #436: native ath12k WMI echo dispatch receipt

## Wire evidence

Stock Wave7 067 PD1 and PD2 register command ID 0x1d001 with distinct echo handlers. Both load the original fixed-parameter word at offset 4 and copy it to a new event's offset 4; they emit event 0x1d001 with TLV header 0x00360004.

| Image | Handler | Registration record |
| --- | --- | --- |
| PD1 | 0xb02e7d2c | 0xb04607b0 |
| PD2 | 0xd030b0c0 | 0xd04c9178 |

The input tag 0x95 and output tag 0x36 are independently evaluated from the QSDK13 and pinned Linux WMI TLV enumerations, including explicit aliases and assigned values. Both fixed structures contain just a u32 value after the TLV header. Hence command bytes for value 0x1234abcd are `01 d0 01 00 04 00 95 00 cd ab 34 12`; the reply differs in the tag only (`36`).

Reproduction: Acer `/home/jan/firmware/wave7/research/20261210-wmi-echo-436/inspect_echo.py`, run with `uv run --no-project python inspect_echo.py`. The output checks both original image SHA-256 digests, finds the exact registration records and verifies the disassembly's value copy and event ID/tag. The script and output are checksummed beside one another.

## Meaning and integration

This is evidence that the identified firmware echo handler executed. PDEV parameter command 0x4003 and bitmap commands 0x403b through 0x4040 use a separate dispatcher (PD1 0xb02621b0, PD2 0xd02849b0). Both command groups have registration mode 1 (PD1 echo group 0xb04607bc, PDEV group 0xb045f9ac; PD2 echo group 0xd04c9184, PDEV group 0xd04c8374). The PD2 shared WMI dispatcher at 0xd0330d80 iterates 12-byte command records, retrieves the callback at 0xd0330dbc, parses the TLV at 0xd0330e50, checks the group mode at 0xd0330e84, then directly calls the registered handler at 0xd0330f5c for these non-special IDs. This supports synchronous dispatch within the receive invocation, but does not establish ordered receive invocations on the original endpoint or completion of downstream work. Neither the command ID nor the echo value establishes inter-handler serialization, RF application, DMA quiescence, or a spatial-reuse stage acknowledgement. No such inference is implemented.

The original HTC transport owns one echo lane per boot. It allocates a unique nonzero cookie, reserves actual WMI credits and accepts a reply only after CE publication on the negotiated WMI endpoint and original boot. CE completion itself is not a reply. Cancellation restores unpublished credits; timeout affects only the exact pending request. Duplicate, stale and unsolicited values never advance a request. Malformed TLV extents are rejected. An accepted reply remains available until the requesting caller collects it, so a competing request cannot overwrite it. Raw WMI echo submission is prohibited.

The kernel adapter prepares the DMA mapping outside the ingress lock, uses the existing pending-publication/cancellation path, and consumes the matching receive event in the original HTC controller. The caller collects the receipt with `take_echo_receipt`; `echo_state` provides observation without consuming it. `echo_timeout_if_pending` resolves a timed-out request without discarding unrelated control state. The adapter probe explicitly emits code for these methods.

This is an optional read-only diagnostic, not a new required boot stage. Target-side ordering and live physical receipt qualification remain separate. The original controller event is consumed before frontend protocol dispatch.

## Qualification

Hosted behavior tests cover independently constructed wire replies, origin/cookie correlation, actual CE publication and descriptor failure, DMA completion without reply, timeout, cancellation, duplicate replies, retained receipt collection, raw command rejection, and an unrelated outstanding control response. ARM64 kernel compilation and stack accounting are part of the admission evidence. The serial validator is authoritative for publication; physical testing must use the existing hardware lease.

Validated source ff753e8e: 122 hosted tests passed (103 CE owner, 10 transport, 5 calibration, 4 echo); strict affected Clippy passed. Native ARM64 stack frames: driver 734, max 1792 B; adapter 1169, max 1904 B; echo-specific driver/adapter maxima 96/624 B. All below the 2048 B frame limit.

PD2 PDEV sub-dispatch additionally resolves the low command byte minus one
through the jump table at 0xd0496fb4. The parameter command 0x4003 enters
0xd0285184 and tail-dispatches to 0xd0281300; bitmap commands 0x403b–0x4040
enter 0xd0285838, 0xd0285800, 0xd028580c, 0xd0285818, 0xd0285824, and
0xd0285830 respectively. The bitmap paths converge on the paired word
updates through 0xd010cefc (call at 0xd0285858 and tail jump at 0xd028586c).
These are recovered software dispatch paths, not evidence that RF application
has completed. The Acer reproduction script and checked evidence include
the raw table entries and disassembly excerpts.

Reconciled against the published TWT ownership change (main 34abd95e):
156 hosted regressions passed, plus a focused mixed CE publication test
(157 total). The mixed batch validates independent echo and TWT ownership,
failed descriptor retry, successful shared publication, and receipt
isolation. ARM64 combined build measured 745 driver and 1197 adapter frames;
maxima remain 1792 and 1904 bytes, with echo-specific maxima 96 and 624 bytes.
