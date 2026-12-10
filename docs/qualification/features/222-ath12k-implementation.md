# Direct buffer, spectral and CFR software qualification (#323)

## Ownership

One direct-buffer owner per radio boot and module uses the existing SRNG
source cursor and eight-byte descriptor backend. Remote tail consumption
only returns ring descriptor space. A release must match the captured boot
identity, firmware radio, module, exact original admitted DMA address,
context and return-manager field. Validate the complete batch before any
mapping leaves the inventory. Duplicate and stale releases are errors,
not second completions. Caller retains failed submissions; stage writes
do not publish on failure. Reject DMA extents overlapping a live mapping,
descriptor ring or head/tail pointer. Stop blocks posting but allows
valid outstanding releases. Physical Quiesced proof for the exact boot
is required before recovering a still-owned mapping and the ring backend.
The adapter performs DMA synchronization before sample access. No automatic
free of live DMA mappings or coherent rings on owner drop.

The Wave7 OEM post/release routines supersede the earlier upstream
18-bit-context/two-PDEV-prefix assumption: the original host posts bits
12..30 of the upper word and extracts exactly 19 bits. No PDEV prefix
is added. The host's demonstrated DMA aperture is 32 bits; constrain
ring, pointer and buffer extents to it. This is not a hardware maximum
claim. All four firmware images clear upper-word bit 5 during the
descriptor return path, so treating the raw 40-bit address field as an
unqualified address aperture is incorrect. Retain all raw descriptor
bits when decoding, but reject unposted or mismatched fields at ownership
admission. Each slot uses a nonrepeating context in the 19-bit namespace.
At 2^19 posts per namespace, fail closed instead of wrapping.
Live generation echo and a ring-local producer/event-drain fence require
separate physical qualification. Until then only a physical boot fence
can permit reuse. Exact physical retirement clears the original slot
storage for a new boot. See [Wave7 target recovery](222-ath12k-live.md).

## Qualified wire records

Sources on Acer: stock 067 ARM host modules wifi_3_0.ko and qca_ol.ko
under /home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/
lib/modules/5.4.213/, plus original four firmware disassemblies under
/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata.
Pinned backports hal.h, dp.h, dbring.c and wmi.h supply the baseline
raw descriptor fields; the original OEM host and firmware take precedence
for Wave7 ownership admission. No legacy executable comparison.

- Ring config command 0x4034, fixed TLV 0x02c00030, host 30ad8..30c80.
  Capability record 0x2bf/20 bytes, PDEV/module/minimum elements/size/
  alignment, host 263c8/26448 and stock PD2 d030cf70/d030d2c0.
- Release event 0x401c, fixed 0x2c2/16, nested 0x2c3/8 records.
  Stock PD2 d01eef14/d01eef60/d01eefd4/d01ef14c; host fixed parser
  307d0. Spectral metadata 0x2e7/48: eight signed noise floors,
  reset delay, center frequencies and raw width. Stock appends empty
  optional CV/CQI arrays. Nonempty CV/CQI variants still require
  tag/layout qualification; do not silently treat them as spectral
  data. Raw CFR metadata is retained only when count is unambiguous.
- Wave 7 spectral commands 0x15001/0x15002, fixed TLVs 0x8d/100 and
  0x8e/16, host 19888..19c54 and 19724..19878. Preserve extended
  scan mode, frequencies, width and raw final word. Trigger/enable are
  independent three-state fields. No inference of agile-mode support.
- Peer CFR command 0x601a, TLV 0x2f3/28, host 32344..32438. Peer
  event 0x6019, gain/phase tag 0x33b/48.
- Enhanced AoA event 0x402f, tag 0x4ae/48, nested 0x4af/4 type/count
  descriptors, packed tag16 values. Validate complete arrays and sparse
  chain masks; retain auxiliary fields. Phase correction helper only
  applies to a separately qualified gain/delta slice and returns absent
  for sentinel or missing groups. No calibrated angle claim.
- RCC 0x44001, fixed 0x342/36, array of 0x343/56, host 32438..328c0.
  Derive bitmap from distinct selected IDs; reject out-of-range fields,
  zero all reserved MAC padding, retain raw controls.
- CFR 16-byte capture header, checked header-word and payload length,
  optional freeze v3/v5 and explicitly qualified legacy extent, MU
  16/64-byte stride. Host qca_ol 91804..92258. Preserve v3 multiplexed
  upper timestamp field, unlike unconditional full TSF. Raw sample and
  user records remain borrowed; no guessed complex sample scaling.
- CPU-side sample/metadata rendezvous requires original boot/PDEV,
  configuration generation, PPDU and descriptor, accepts either order,
  never overwrites an occupied side; cancellation preserves both owners.

Further evidence and exact bitfields:
https://app.notion.com/p/42df74be9020813c81fcea2bd18a3120

## Qualification boundary

Software fixtures verify address/cookie bytes, failed posting, ring-tail
progress, atomic malformed/duplicate batch rejection, stale boot/context,
retirement fence, exact command bytes, RCC group masks, sparse chain
mapping, sentinel correction, capture extent and out-of-order correlation.
These are independent hand-built fixtures, not a copied implementation.

Parent #222 retains physical ring provisioning, real service-ready
advertisements, exact CV/CQI tags and physical spectral sample validation,
qualified long-running cookie reuse, live firmware event capture,
RF/channel legality, clock correlation and phase calibration. Unknown
spectral/CFR controls remain explicitly raw. This candidate does not
enable RF capture or write to a physical target.
