# Physical oscillator trim: software evidence boundary (#319)

Parent [#271](https://github.com/codeandsolder/wireless-redox/issues/271)
retains physical qualification and integration. This module is read-only.
It is independent of baseline network admission and does not advertise an
adjustable oscillator or a PTP hardware clock.

## Evidence and limits

The [four-image static audit](https://app.notion.com/p/42ef74be90208131af05f1440fec902a)
recovered the same 21-entry half-ppm request LUT from the following ELF images:

| Image | SHA-256 | LUT address |
|---|---|---|
| stock PD1 | b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2 | b0439268 |
| stock PD2 | fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4 | d049c628 |
| WBE 1.4 PD1 | e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c | b0450f68 |
| WBE 1.4 PD2 | 5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1 | d04b3e78 |

The table is 0, 3, 6, 9, 12, 15, 19, 22, 25, 28, 32, 35, 38, 41, 44,
47, 51, 54, 57, 61, 64. The stock PD2 initializer sets the limit to eight
half-ppm units, corresponding to 25 table steps. The table saturates at
20 half-ppm units. The nominal model is 625 quarter-ppb units per step
(156.25 ppb/code), not an observed oscillator response. Actual input/output
code selection is nonlinear at boundaries; the nominal model does not
predict either applied code or measured frequency direction. Reject an
invalid configuration instead of reproducing the debug handler's modulo
aliasing.

The common BDF section contains LE16 input/output capacitor codes at
0x66c4/0x66c6. The original source artifacts were re-read on Acer
(sha256sum and four bytes at the offsets), confirming the following values:

| Radio/source | Exact bytes | Stored codes | SHA-256 (stock and WBE copies) |
|---|---|---|---|
| IPQ5332 template | f0 01 70 00 | 496 / 112 | 014e88d9abf15353fc6f2659e5e60524867377e426ce4e021972fc7c1eb65a79 |
| IPQ5332 caldata | f0 01 70 00 | 496 / 112 | 28fcefdec0c482d3a09fe81d03d62c6ee8ca438fe03cef4a6ae8f53b026109ac |
| QCN6432 template | 80 01 28 00 | 384 / 40 | f63bb6540a01b18dd342493f7cac32573ceb5888b048a92da6600a21633f42f7 |
| QCN6432 caldata | a6 01 26 00 | 422 / 38 | ee077ea46ebe8d9dae38af54bf4a03881742e2ac80a24a7e852f6398817e1aa5 |

An already captured physical readback word has distinct layouts:
IPQ5332 input bits 31:22, output bits 21:13; QCN6432 input bits
29:20, output bits 19:10. Preserve the original word and profile.
No MMIO accessor or write operation is exposed.

The original backports 7.2 archive was digest-verified
(6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454);
the extracted ath12k sources and pinned Wave 7 patch tree
cddc97c3999149e28f42fe0a2f5ede28868d7506 provide no named dedicated
oscillator-trim host command in the inspected definitions.
Firmware internal dispatch IDs 0x10a00/01 and 0x11638/39 are not
verified WMI or HTT command IDs. Do not send them to firmware.

## Interface and ownership

- The board-data owner (#314) validates the BDF and supplies its borrowed
  common section to `BoardTrim::from_common`. The board content identity
  and source are explicit; the projection does not parse the entire BDF
  again or equate stored words with applied trim.
- `Readback` decodes captured data only; the capture owner must qualify the
  actual radio, layout and data provenance.
- `Tracker` has a boot-qualified transport radio, physical PHY and fresh
  collector incarnation. It borrows the shared telemetry Clock/Stamp
  semantics; it rejects cross-clock, stale, repeated and half-range
  ambiguous observations. Explicit loss is accepted at the same clock tick
  because discontinuity cannot be silently ignored.
- Observed code changes, including return to original codes, advance a
  separate trim epoch. Unrelated register bits do not. Explicit capture loss,
  reconfiguration or recovery also advances the epoch, discards the last
  observation, and requires fresh evidence. A collector restart needs a
  new incarnation. Samples bracket an observed change; neither timestamps
  nor equal endpoint codes prove continuous stability between samples.
- Clock correlation (#318), ranging and board provenance consumers must
  invalidate/requalify potentially affected mappings on discontinuity;
  a trim epoch is not a measured timestamp-clock ratio. No assumptions
  about shared crystal, TSF or global-counter coupling are made.
- The module registers one alphabetically ordered declaration; other
  driver ownership domains are unchanged.

## Physical acceptance (parent issue)

Establish an actual supported read-only host telemetry source, including
payload provenance, event correlation and boot/radio identity. Confirm
whether stored template, selected caldata, firmware RAM BDF and physical
readback agree. Establish sign, slope, nonlinear boundaries, settling,
temperature/channel dependence, correction/rollback, independent RF
frequency and timestamp-clock ratio, and shared crystal/counter topology.
Until then no physical trim control or clock accuracy is claimed.

Reproduction of static evidence: Acer
`/home/jan/firmware/wave7/research/20261206-phy-rate-calibration/rtt-rssi/trace_xtal.py`
and `xtal-trace.json`. Tests use the independent field/LUT evidence
and synthetic lifecycle observations; no physical access.
