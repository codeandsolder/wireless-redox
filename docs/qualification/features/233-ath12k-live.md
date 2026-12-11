# Stock PMLO live diagnostic framing (#233)

The independently digest-qualified stock dictionaries feed the existing
PMLO decoder and shared flight recorder. This is passive WMI observation:
no firmware debug command, estimator enablement, or link-policy admission
is inferred. A 24- or 56-bit timestamp is retained as opaque firmware ticks;
the collection timestamp and original boot/radio are provided independently.

## ABI evidence

Acer original 067 rootfs, under
`/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067`:

- `usr/sbin/cnss_diag` SHA-256
  `0784cc8b0650103ff57d6bf01766174d77fb5c49d4078d05231b31204d6c1cbf`.
  ARM32 process_diagfw_msg at 0xef58; drop word skipped at 0xefe8–0xeff0;
  short/extended header dispatch at 0xf050–0xf0fc. Configuration/event/log
  lengths are low 16 bits; messages use low 8, level bits 8–10, VDEV
  bits 11–15, ID high 16. Message extraction 0xf23c–0xf298;
  next record word indexing 0xf300–0xf314. Type 4 is unsupported.
- `lib/modules/5.4.213/wifi_3_0.ko` SHA-256
  `0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a`.
  `is_diag_event_tlv` tests 0x1d011; `extract_dbglog_data_len_tlv`
  obtains the parsed byte-array pointer/count; `diag_fw_handler`
  checks first configuration record ID zero and reads the 32-bit version.
  The public Qualcomm WMITLV_TABLE_WMI_DIAG_EVENTID also specifies
  ARRAY_BYTE (17); no independent physical event capture yet.
- Stock dictionaries in wifi-fw-067: Data.msc SHA-256
  `1b23c421c7b7eeaded6cde83bd5dbd60a3f9cd55f128cb45da7fbd41676d9129`;
  qcn6432/Data.msc SHA-256
  `cdc295a40bae069ffb468bb1fd656c3a1511b744a1cd40de1d633865112f9ef9`.
  Both version 319294671, which is necessary but not sufficient for
  image identity. Original digest-qualified descriptor layouts are in
  233-ath12k-implementation.md.

## Collection contract

The original HTC transport owns WMI service routing; StockStream retains
version evidence for exactly one boot, physical radio, negotiated service
and independently known stock image. Non-diagnostic traffic is ignored.
A malformed batch is structurally rejected before any observation.
A wrong version invalidates the stream. VDEV is never used as a PDEV.
PMLO arguments are exact little-endian 32-bit words. The shared recorder
retains a batch-loss event even if no selected message occurs. Catalog
0x1001 = exact stock IPQ5332, 0x1002 = exact stock QCN6432; metadata low
3 bits = log level, next 5 = firmware VDEV; diagnostic tag 13, batch
tag 14 in the existing 128-byte flight format. Firmware loss and host
recorder overwrites are independent. None of these records is measured
service or directly authorizes link selection.

## Native collector and qualification

The native adapter owns a fixed kernel arena for one physical boot, accepts
the original successful loader receipt (MDT geometry and payload hashes),
and binds the acknowledged primary WMI endpoint and PDEV. The original host
capture clock and radio-wide scope are independent of firmware timestamps.
It borrows the original synchronized CPU packet extent and exports through
the shared recorder without allocation, another lock, or firmware commands.
Tag 15 represents framing, version or selected-observation rejection;
firmware batch drops and host overwrite accounting remain independent.

Recovered on main cfd26211; the exact code checkpoint 2b6f121a passed 21
focused tests (5 PMLO decoders, 6 capture/transport, 3 catalog, 7 recorder).
The actual ARM64 Kbuild driver and adapter-check objects compiled against
the existing 6.18.64 target ABI via managed sccache: 2586 frames measured,
maximum 2032 bytes; PMLO capture 624, allocate 112, portable decode 432.
All original stock artifact hashes were reverified on Acer.

## Remaining integration and acceptance

The production Member owner still needs to bind the collector to the
original #234 successful loader measurement and native callback once #355
composition is available. The current collector requires a dictionary
version configuration on its own acknowledged stream. If stock emits it
only during early boot, retain that original version observation before
attaching the acknowledged PDEV; do not infer it from the image name.
WBE embedded ordinals do not establish live wire IDs. Do not enable a
speculative diagnostic producer or convert firmware estimates into measured
service. Physical predictive evaluation is #427, separately scheduled.
Do not alter the corrected #272/#404 baseline for this optional capture.
