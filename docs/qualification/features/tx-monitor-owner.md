# TX monitor original DMA ownership (#444)

## Scope and source evidence

The software owner extends #440's exact TX monitor wire definitions; it
does not enable capture or provide an applied RF power receipt. Both
original generated MON_INGRESS_RING definitions have a 40-bit DMA
address at +0, unused WBM short-cookie/return-manager fields and the
full 64-bit opaque software cookie at +8. The original host implementation
at pinned QSDK13 host-cmn tree 4bc763707049adeb4d0161900b86e88cc48af033
confirms the full-width cookie contract:

- hal/wifi3.0/be/hal_be_api_mon.h, hal_mon_buff_addr_info_set:
  split physical address and opaque descriptor identity into separate
  low/high words, write all four fields.
- dp/wifi3.0/monitor/2.0/dp_mon_2.0.c, dp_mon_desc_pool_init:
  allocate ring-entry count minus one original descriptor slots and
  map fixed 2048-byte DMA_FROM_DEVICE fragments.
- dp_mon_buffers_replenish: store original mapping, increment cookie_2,
  combine descriptor address (lower 40 bits) and generation (upper 24
  bits), publish only after installing original owners.
- dp/wifi3.0/monitor/2.0/dp_tx_mon_2.0.c:
  one source buffer pool, separate destination rings; empty/drop entries
  do not identify a returned buffer. Compare the full identity and
  synchronize/unmap the original mapping before reading the status data.

The implementation does not imitate the host's address-as-cookie design.
It uses a nonzero, monotonically increasing allocation serial in the
remaining high bits and an indexed slot in the low bits. The slot span
is rounded up to a power of two solely for decoding the cookie; the
actual ring geometry and slot inventory are not rounded. Cookies never
repeat within an original source owner, including after arbitrary
completion order and slot reuse. Reject serial overflow rather than
wrapping; FIFO vacancy allocation is constant time. The shared SRNG
cursor implementation retains exact non-power-of-two geometry.

## Native ownership boundary

The owner transfers a fresh source cursor and caller-owned vacant
metadata storage. Each original mapped Window uses the existing
checked 2048-byte, 40-bit RXDMA data-window type. One original source
can feed multiple destination rings, serialized by the real device
owner. Destination cursor/device binding is the adapter's exclusive
inventory responsibility; a synthetic ring is not a physical witness.

- The source consumer pointer returns descriptor space, not mappings.
  Refill is bounded by both actual owner deficit and free ring space.
  Install the original mapping before publishing the ordered head.
  A write/allocation failure still publishes the successful prefix;
  the failed unpublished allocation is returned normally.
- Full-width terminal status cookies retire exactly one owner; invalid,
  duplicate or stale cookies do not advance the offending destination
  descriptor and stop publication. Drop notifications carry no owner.
- Copy/claim a finite destination prefix, return its slots in one ordered
  release, then deliver every copied event, including those after a
  consumer failure. A known error stops further publication.
- Unexpected MON_BUFFER_ADDR in metadata-only capture stops admission,
  but a complete valid reference still returns its original mapping.
  Malformed reserved bits, invalid extent and unmatched cookies do
  not release anything. Retain all unresolved mappings for the fence.
- Dropping a pool before the physical fence does not drop published
  mappings or its original source ring backend. A foreign fence returns
  the whole pool; the actual boot-containing Quiesced proof permits
  terminal drain and recovery of the original source ring.

These are software ownership contracts, not actual target qualification.
The existing generic HTT gate still rejects raw TX monitor selection.
Before dedicated publication: bind real initialized rings/pointers,
select exact boot/PDEV, account for source/destination allocation
lifetime and teardown, resolve descriptor END_OFFSET units from
actual captures, and integrate original filter ordering, buffer
synchronization and FES window correlation. Do not equate lossless
digital metadata with calibrated RF power. Physical #423 follows #311.

## Evidence

Original host sources and their blob hashes are recorded with #440
under Acer /home/jan/firmware/wave7/research/20261210-spatial-reuse-251/
power-witness. The new source/owner tests use synthetic original
descriptor vectors and externally visible pointer publication and
mapping-destruction events; no hardware capture is implied.
