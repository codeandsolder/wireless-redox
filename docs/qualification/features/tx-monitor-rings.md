# TX-monitor coherent ring binding (#445)

## Original hardware contract

The stock Wave7 067 PD1/PD2 firmware dispatchers at 0xb0149900 and
0xd0169634 lead to the handlers at 0xb0149600 and 0xd0169334.
The source and destination selectors are HTT IDs 9 and 10; the
single-PHY host-local PDEV selector is 1, not the discovered WMI PDEV
identifier. Firmware receives explicit descriptor, head, tail and MSI
addresses. The source ring count is rounded up to a power of two by
the firmware (PD1 0xb019c7c0, PD2 0xd01bca30); allocate that geometry
exactly rather than relying on firmware to correct it.

Reference evidence: Acer
`/home/jan/firmware/wave7/research/20261210-spatial-reuse-251/power-witness/ring-setup`,
including the extraction script and SHA256SUMS. The QSDK13 host source
tree 4bc763707049adeb4d0161900b86e88cc48af033 independently supplies
directions (dp_htt.c:880-888) and the zero source low threshold
(dp_tx_mon_2.0.c:2351-2362).

## Binding and lifetime

- Validate power-of-two 16-byte descriptor geometry against both HTT
  and SRNG representations before allocating. The HTT ring-size word
  field limits the maximum power-of-two count to 8192 entries.
- Independently allocate both descriptor regions and a 16-byte coherent
  pointer region. Source head/tail are +0/+4; destination head/tail are
  +8/+12. The CPU publishes source head and destination tail.
- Match the original UMAC/LMAC startup plan, CMEM and RDP. Reject
  overlaps with both ring inventories, their pointer tables and all
  additional live DMA extents supplied by the device owner (including
  full backing allocations, CE, idle links and cookie tables).
- Initialize only the new allocations, with one final DMA write
  barrier; do not program unrelated MMIO. Complete fallible allocation
  before arming storage.
- The portable Workers object binds each original cursor exclusively,
  checks exact addresses and extents, and returns both original
  resources on a rejected binding. Ready requires both claims.
- The actual kernel adapter uses the existing Armed descriptor storage,
  SharedPointerStorage and firmware-managed LmacPointer barriers. Both
  pointers may now refer to one shared independent allocation.
  GroupDrained is required to release unbound allocations and retire
  the shared pointer allocation. Bound cursor owners must release their
  original descriptor storage separately after the same fence.
- Ready generates typed source/destination HTT setup and metadata-only
  filter payloads; it is not evidence that either command was sent or
  accepted. Both cursor owners must remain retained by the device.
- Explicit polling requires no destination MSI. Group notification
  uses the already allocated logical group and requires the actual
  runtime interrupt owner to service it. No speculative IRQ assignment.

## Qualification boundary

Hosted tests cover mismatch and alias rejection, exact geometry,
initialization failures at each zero/barrier, preservation on rejected
claims, exclusive binding, exact setup/filter payloads for both chips
and shared cursor write/read publication ordering. The compile-only
kernel probe instantiates the real allocator, binding and release code.

This stage does not attach an active TX-monitor node or send HTT setup
or filters. Next: retain the original TX buffer pool (#444), bind typed
CE publication to the existing transport state, and qualify on the
physical boot. Do not equate ring readiness with firmware acceptance.

The status-buffer END_OFFSET is not yet a qualified decoding contract:
both generated chip headers describe an inclusive dword offset, while
the reference HAL passes it unchanged and the host parser compares a
byte-pointer difference against it. The packetlog path uses offset+1
as a byte count. Preserve raw descriptors and original DMA bytes until
the actual hardware convention has been established.
