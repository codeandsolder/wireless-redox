# Firmware capability evidence (Acer Wave 7)

This is a version-qualified evidence matrix, not a firmware promotion list.
A diagnostic string or a successfully parsed descriptor is not a reported
runtime capability. A firmware report is not proof that the host consumes
that feature, and host support is not hardware qualification. No new hardware
test was performed for this document.

## Reproducible diagnostic identities

Board family: Acer Predator T7c; radio identities IPQ5332 UserPD1 and QCN6432
UserPD2. The image hash below is specifically the original imported
`q6_fwN.b02` segment, **not** a hash of the complete bootable firmware bundle.
The report is the final 17-column Ghidra exporter TSV in the private
2026-12-02 analysis. SHA-256 values were checked against actual source bytes.

| Build / radio | Table VA | Evidence | Unique descriptors | Arg-count/type-count mismatch |
| --- | --- | --- | ---: | ---: |
| Stock 067 / IPQ5332 | b0538000 | Data.msc 319294671 | 11,761 | 44 |
| Stock 067 / QCN6432 | d05b7000 | Data.msc 319294671 | 12,069 | 43 |
| WBE1.4-01734 / IPQ5332 | b054e000 | Structural ordinal | 11,602 | No dictionary |
| WBE1.4-01734 / QCN6432 | d05cc000 | Structural ordinal | 11,903 | No dictionary |

Exact bindings (the board and radio fields are analysis labels; retain the
actual board/calibration and full firmware tuple separately for live trials):

```text
identity-v1	Acer-Predator-T7c	IPQ5332	stock067	b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2	319294671	1b23c421c7b7eeaded6cde83bd5dbd60a3f9cd55f128cb45da7fbd41676d9129	b0538000	dictionary-validated	d852751ff9042d50f0ff67e8764137b8c109d9ab82acee54e6c101df1efcda05
identity-v1	Acer-Predator-T7c	QCN6432	stock067	fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4	319294671	cdc295a40bae069ffb468bb1fd656c3a1511b744a1cd40de1d633865112f9ef9	d05b7000	dictionary-validated	879bb2ba7c6ac61018904bd01898de1144a0cb2653fb0c064dc5ab2974bf366f
identity-v1	Acer-Predator-T7c	IPQ5332	WBE1.4-01734	e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c			b054e000	structural-file-backed	c79bde24f6e7e88a1e179b3c3750a479d5117e145899092871a0ef72c735380e
identity-v1	Acer-Predator-T7c	QCN6432	WBE1.4-01734	5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1			d05cc000	structural-file-backed	b89056cc7bd51c4cbd087cf25a6e3b6d24fb3f1796798969d504f53a6d9f03bf
```

Private provenance on Acer:

- Stock source `/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/wifi-fw-067/`;
  PD1 `Data.msc`, PD2 `qcn6432/Data.msc`, `q6_fw1.b02` / `q6_fw2.b02`.
- WBE candidate source
  `/home/jan/firmware/wave7/vendor-radio/wbe1.4-01734/ath12k/{IPQ5332,QCN6432}/hw1.0/`.
- Export root
  `/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/importer-v5/`;
  `pd1-code-final.tsv`, `pd2-code-final.tsv`, `wbe14-pd1-final.tsv`,
  `wbe14-pd2-final.tsv`. Existing Ghidra importer, no second executable
  importer. [Original analysis](https://app.notion.com/p/42af74be902081f0a6a8eb928a90a14b)
  and [decoder workflow](../scripts/firmware-diagnostics/README.md).

December 5 offline regression consumed all four actual catalogs and
one synthetic event per distinct descriptor (47,335 events). Stock
23,621/23,830 produced 32-bit previews; all 87 independent count mismatches
remained raw, and 122 additional records had unresolved format semantics.
All 23,505 embedded records remained ordinal/raw. Cross-radio dictionaries
with equal version were rejected on SHA-256. These are parser tests with
synthetic argument words, not observed live events.

## Capability and qualification matrix

| Feature / version | Firmware evidence | Host support evidence | Hardware qualification |
| --- | --- | --- | --- |
| Qualcomm stock 067 WMI service discovery | Actual service-ready records, extensions and segmented service bitmaps are the required source of runtime feature claims. Static diagnostic catalog alone does not establish a set bit. | Native codecs in `crates/ath12k/src/wmi.rs` and `wmi_startup.rs`, independent wire and startup behavior tests; negotiate/intersect with host implementation. | No new native-driver hardware qualification from this decoder. |
| Stock 067 / WBE1.4 primary UMAC migration | Seven-state routines and completion event 0x48009, 20-byte TLVs 0x4a50004, 0x120008, 0x4a60004, static cross-radio evidence; WBE changes conditional state-6 routing. | Dec 2 inspected 6.18.64 host dispatch had MLO events 0x48001..03; at campaign baseline d487bfa no 0x48009 native handler found. Existing association-time primary selection is not dynamic migration support. | Event emission, correct ownership transfer and runtime recovery not qualified. Do not advertise from strings or infer that WBE fixes a crash. |
| WBE1.4 compatibility | Structural audit passes container/segment/board-envelope checks. Retain Acer board and calibration. | Structural compatibility alone does not prove secureboot/authentication, QMI/WMI/MPD/SSR or MLO/WSI compatibility. | Candidate structural audit modified no hardware. Separate runtime evidence required; no promotion here. |
| Stock 067 Q6 NoC recovery | Historical PD1 fault PC b032f004, LR b032a99c resolve to QuRT reporting frames, not the physical initiator. | Use full fault/trace data, QMI/SSR transitions, and exact recovery ownership; a decoded log or reporting PC does not identify a faulting bus master. | Historical failure, not a successful recovery acceptance test. |
| MT7925 August / October 2026 | Reported builds and exact MCU event traces; separate MediaTek firmware, not decoded by Qualcomm Data.msc tool. | Matched five PCIe modules on guarded A/B; upstream regression reports also show driver-version sensitivity. | October-only update reproduced August post-scan fault: negative for this failure, not general verdict on firmware. |

Board evidence: the November 16 structural audit selected QCN6432
`bus=ahb,qmi-chip-id=0,qmi-board-id=83` (100352 bytes). Accepted Acer
board SHA-256
`f63bb6540a01b18dd342493f7cac32573ceb5888b048a92da6600a21633f42f7`;
GL candidate
`7d4f02efdc2ad277991798c18a5a5f700417d4cbce590350b1273bdc488287d4`
is not byte-identical despite same envelope. Preserve Acer board and
calibration. IPQ5332 retained board SHA-256
`014e88d9abf15353fc6f2659e5e60524867377e426ce4e021972fc7c1eb65a79`,
caldata
`28fcefdec0c482d3a09fe81d03d62c6ee8ca438fe03cef4a6ae8f53b026109ac`.
Evidence:
`/home/jan/firmware/wave7/trials/20261116-wbe14-compat/structural-audit.json`.
NoC trace:
`/home/jan/firmware/wave7/trials/20261115-q6-noc/README.md`;
[earlier root-cause investigation](https://app.notion.com/p/414f74be90208197b26df2c42bd0556a).

### MT7925 matched firmware pair (separate transport)

- August: RAM build 20260813113118, patch 20260813113015a. Exact byte hashes
  were not established in the inspected A/B report; do not infer them from
  build strings.
- October: RAM build 20261016233029, patch 20261016232915a, upstream
  linux-firmware 5a3f625f2e9d9f70134af2340d82af3f19ae6891.
  RAM SHA-256 `329c0e27f780550789e4eba47452731b1723f69f9e67f525d0e50bf3cd2978ac`;
  patch `67ff85f1a39d1a100a51abd8e2a26edd2f198d7052514b6b8981948b231e5016`.
- Guarded trial 0498-20261123-204230: both links active/valid 0x3/0x3,
  429/440 each destination, 11 missing sequences 48–58, first lost TX
  0.980104227s after scan completion, 429/429 independent wire requests/
  replies, sampled TXS band1 while host intent band0/TGID0. No automatic
  firmware upgrade. Evidence:
  `/home/jan/firmware/wave7/analysis/20261123-octfirmware-ab/october-firmware-ab-report.json`
  and [MT7925 firmware evidence](https://app.notion.com/p/42af74be90208152a77efa0a115b06f1).

## Required fields for future runtime qualification

Record board/chip/radio/PHY identity, device/driver/kernel build and hashes,
actual booted firmware version, all firmware RAM/patch/MDT segment hashes,
board/calibration/regulatory hashes, service and capability reports,
host implementation version and negotiated feature set. Store original
recovery trace, exact fault domain and reset/SSR ordering, per-link membership
and real packet/token lifetime and delivery, clock uncertainty, test
conditions, matched A/B/A throughput/loss/latency/thermal/regulatory results.
Use archived known-good and candidate inputs, bounded tests, rollback
and no production changes without the separate qualification gate.
