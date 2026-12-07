# Primary UMAC migration wire and ownership (#325, parent #217)

## Evidence

Stock Acer 067 host modules at
/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/
on Acer. Relevant SHA256:
- wifi_3_0.ko: 0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a
- qca_ol.ko: 4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a

All addresses below are original .text disassembly offsets, not runtime
addresses. This is specification recovery from the actual firmware/host
transport, not legacy library parity or a reason to copy its lifetime bugs.

- wifi_3_0.ko 35a34..35c64, send_peer_ptqm_migrate_cmd_tlv:
  WMI command 0x4800b, fixed header 0x04a30004, VDEV in u32
  (host passes an 8-bit ID), array 0x0012xxxx, 8-byte records
  0x04a40004 and low16 ML peer / high16 target hardware link.
  Trace at 35b74 explicitly names ml_peer_id and hw_link_id.
  Body 12+8*N; full WMI message 16+8*N.
  Host chunks against actual WMI message limit. Native encoder accepts
  caller-chosen complete batches within the explicit total length.
- Stock host TLV attribute table ELF .data at file offset 0x130b8c.
  Command row at 0x13312c: 0204800b 3fc084a3 7fc08012.
  Completion row at 0x131ae0: 02048009 3fc084a5 7fc08012.
  Do not confuse command 0x48009 (different fixed 0x4a0, array
  stride 36, at 0x133144) with the completion of 0x4800b.
- Firmware completion 0x48009 fixed tag 0x4a5/4 and tag18 nested
  tag 0x4a6/4 (stock PD2 d0140b54..d0140bf4, PD1 b0121200,
  WBE1.4 PD1 b0124e20 and PD2 d013fb30). PD2 d0140bbc extracts
  12-bit ML peer ID; d0140bc4 sets status byte; d0140bcc retains
  a final raw byte with no qualified semantics. Host 36030..36154
  extracts low16 ML peer and byte at +6 of nested record.
  36160..36224 extracts VDEV and array count. qca_ol.ko
  c584..c5b8 treats status zero as success, c5bc..c5ec nonzero
  as failure (stock deauth behavior is not used as rollback proof).
- HTT T2H type 0x37 at wifi_3_0.ko 56efc..56f48:
  8-byte payload. Word0 low8 type, bits8..11 destination chip
  selector, bits12..15 other raw selector, upper16 VDEV.
  Word1 low16 destination link peer and upper16 raw ML peer.
  The destination interpretation is established by cbf9c..cc0a8:
  dp_mlo_get_soc_ref_by_chip_id consumes bits8..11; selected SoC
  local peer table uses low16 peer; dp_gen_ml_peer_id (5daa0)
  ORs 0x2000 into upper16 raw ML ID for comparison with the host's
  MLD lookup. Native wire ID is separate from the host lookup bit.
- HTT H2T type 0x24 at 57dc0..57f20: 12-byte payload;
  word0 echoes both nibbles and VDEV; word1 echoes peer and raw
  ML ID; word2 low8 status, bits8..23 PPE source, bit24 iff
  PPE source is nonzero. This corrects the earlier hypothesis
  that bit24 indicates status presence. cbf9c..cc808 passes
  selected PPE source at stack +8 and success/failure status at
  +12 (cc790:16, cc804:0). Stock PD2 d016b1e8..d016b210
  retains status independently and forwards bits8..23 only if
  bit24 is present; d0141c20 retains the PPE source.
  Raw remaining nibble and exact VDEV/ingress transport mapping
  require actual topology and firmware capture qualification.
- Stock host cc4e4, cc5d0/cc5f4, cc6c8/cc72c, cc790/cc804:
  REO shared lookup deletion, AST removal, per-TID REO commands
  and final callback plus response. The stock success-send path
  does not establish that all asynchronous REO/DMA owners retired.
  No native logical route switch based on WMI or HTT alone.
- Full four-image seven-state migration comparison and WBE1.4
  state-6 differences: https://app.notion.com/p/42af74be902081f0a6a8eb928a90a14b.
  Static code exists in all four but is not evidence that a
  particular target advertises or safely permits migration.

## Native interface

Wire codecs preserve raw IDs and status fields, reject malformed or duplicate
entries, bound output to negotiated capacity, keep exact little-endian lengths.
No heap allocation; 4096-bit set checks unique wire peer IDs in linear time.
A per-MLD transaction binds two existing peer::Resolved snapshots, same
StationId/MLD with distinct live associated links and exact boot/VDEV
incarnations. Caller supplies separately qualified HTT ingress/selector
binding, not guessed group device indices. No production service bit is
invented, no runtime feature enabled from mere MLO capability.

Admission closes at begin; original command can be withdrawn only when
known never published, and revalidates the old peer. Encoding checks deadline
and live peer snapshots again. Publication timeout/unknown outcome, failed
completion, cancellation and peer removal retain recovery state. Explicit
deadline advancement handles absent events; prepublication timeout still
allows known-unpublished withdrawal. Original ticket combines unique owner
incarnation with checked nonreused serial. Ingress must retain the original
ticket at event reception; wire numbers alone cannot disambiguate reuse.

Old and new producers independently acknowledge TX, RX, REO, TQM, PPE/AST,
crypto and routing barriers. Actual producers must remain fenced through
route installation; inactive optional PPE still requires independently
qualified absence. No packet or key owner is transferred by these receipts.
Once the datapath is fenced and the exact HTT indication recorded, prepare
the successful HTT response; original private receipt is consumed only
after actual publication (or known-unpublished cancel). WMI completion may
arrive in either order. Final event drains occur after HTT response and WMI
completion, avoiding their misinterpretation as earlier producer fences.
The event producer fence contract includes all relevant pending commands and
deferred work. Both route snapshots must still be live at commit. A caller
callback installs actual route while barriers remain held; error retains
recovery. Reopen admission only on success. Failed/aborted migration cannot
reopen by clearing a bit: require full old/new barriers and actual restoration
callback, or the existing physical Quiesced proof covering both original
boots. Shared group lifecycle still owns physical packet/descriptor retirement.

## Qualification boundary

Independent software tests cover command bytes/maximum namespace,
exact response packing, malformed/duplicate completion, real registry
association/link identities, nonreused ticket, omitted barrier cases,
both event orders, cancel/timeout/failed result, route-install failure,
peer deletion, and simulated group physical fence. Source fixture bytes
are independently authored from the recovered wire schema. Production
data-path integration, actual eligibility/service bit, firmware event
ingress/selector mappings, hardware sequencing of producer barriers,
live PPE source values and actual hardware recovery remain #217.
No live traffic or feature enablement in this tranche.
