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

## Remaining integration and acceptance

The production callback must supply the original physical identity,
qualified image digest, independently sampled host clock, and its own
serialized recorder. WBE embedded ordinals do not establish live wire IDs.
Do not enable a speculative diagnostic producer or convert firmware
estimates into measured service. Physical predictive evaluation is #427.
