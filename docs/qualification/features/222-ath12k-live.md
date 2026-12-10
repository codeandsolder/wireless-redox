# Wave7 direct-buffer target contract and spectral framing (#222)

## Original evidence

On Acer, original 067 ARM modules in
`/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/`:

| Module | SHA256 |
| --- | --- |
| qca_ol.ko | 4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a |
| qca_spectral.ko | 277256052b8ea974073b7783006b108083b84f9af41154c196bc9df7672093ad |
| wifi_3_0.ko | 0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a |

Use llvm-objdump -dr, retaining ARM relocations; four original Hexagon
disassemblies are under
`/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/`.

## DBR ownership and ingress

- qca_ol 0xa13c0..0xa14b4 connects HTC service 0x108, via service ID
  instruction 0xa140c and callback wmi_control_dbr_rx. The returned
  endpoint is retained; no assumption that the ordinary WMI endpoint
  carries this release event.
- 0xc6cd4 retains the original 32-bit DMA mapping address;
  0xc6e64..0xc6e78 writes the low address word and
  (slot << 12) & 0x7ffff000 as the high word. No PDEV cookie prefix.
  0xc77c4..0xc77d8 extracts bits 12..30 (19 bits), passes low
  address and context into the exact ring inventory lookup at 0xc6fb4.
  0xc89e8..0xc8ac4 independently compares original low addresses.
- All four original firmware serializers return the original descriptor
  low and high words, clearing upper-word bit 5 in the intermediate
  descriptor. Stock PD1 b01ce9dc..b01cea04, stock PD2
  d01eef60..d01eef88, WBE PD1 b01d87b0..b01d87cc and
  b01d8928..b01d8950, WBE PD2 d01f3cdc..d01f3cf8 and
  d01f3e54..d01f3e7c. Bits 12..30 are not masked by these serializers.
  WBE also emits metadata record 0x4cd/40 for module 3 (branch
  b01d8774..b01d8778, distinct from modules 0..2); three preceding
  metadata arrays are empty. Module 3 semantics remain unqualified;
  it must not be interpreted as spectral/CFR/sounding.
- Use the demonstrably supported 32-bit DMA aperture for owner admission,
  including coherent ring and pointer extents. Raw 40-bit address and
  20-bit upper-word context representation is retained in the descriptor
  codec so unexpected bits cannot silently alias a posted mapping.
  This is not a claim that the hardware cannot use wider DMA addressing.
- Use all 19 context bits, without a synthetic PDEV prefix. Boot/PDEV/module
  identity comes from original ingress. Nonrepeating contexts prevent
  duplicate late releases at the same address; never wrap or recycle within
  an owner. Reclaim ring cursor space separately from mapping ownership.
  Live firmware acceptance of non-slot generations is not yet demonstrated.
  Only exact physical Quiesced proof retires outstanding mappings, then
  clears slot storage for a new boot. A ring-local quiescence/reuse protocol
  remains unqualified. OEM module unregister 0xc903c..0xc9184 calls
  target_if_deinit_dbr_ring (0xc8bb0..0xc8f00), which unmaps/frees
  per-slot buffers at 0xc8dac..0xc8e04, then calls hal_srng_cleanup
  and frees coherent memory at 0xc8e2c..0xc8e5c. No firmware stop
  acknowledgement or event drain is witnessed in that routine;
  it cannot itself establish a safe independent ring-local fence.
  Upstream callers may provide additional ordering.

## Spectral Gen3 layout

OEM target type is not inferred from chip naming:
qca_ol HIF target table at 0x63518 has type 35 at 0x63584 leading to
0x6369c (QCA5332_TARGETDEF), and type 39 at 0x63594 leading to
0x63670 (QCN6432_TARGETDEF); HAL table at 0xcb5ac similarly dispatches
35 to hal_qca5332_attach, 39 to hal_qcn6432_attach.

qca_spectral target_if_pdev_spectral_init 0xac34..0xad0c selects format
one for both these types: summary padding 16, FFT overhead 24, detector
count 2. At 0xad0c..0xadfc both select four-byte bin storage.
Original consume path at 0x12070..0x121d0 checks summary signature 0xfa,
tag 2, detector and layout-specific gain change; 0x12218..0x12254
advances by fixed 24/40-byte summary stride, not its unreliable advertised
word count. Search tag 3 and length in dwords at 0x123bc..0x12434;
detector at 0x12484..0x1249c. Bit field decoding at 0x12704..0x12864,
bin count helper at 0xe3f4..0xe47c, original display-clamping conversion
at 0x114b0..0x1160c.

| Field | Compact format 0 | Wave7 extended format 1 |
| --- | --- | --- |
| Summary physical extent | 24 bytes | 40 bytes |
| Summary detector | word at +8 bits 29..30 | same |
| Summary gain change | +16 bit 30 | +20 bit 16 |
| Search header | 24 bytes | 24 bytes |
| Search body overhead | 16 bytes | 24 bytes |
| Search detector | +8 bits 0..1 | same |
| FFT count | +8 bits 2..4 | same |
| Radar check | +8 bits 5..16 | +8 bits 5..18 |
| Signed peak index | +8 bits 17..27 | +8 bits 19..29 |
| Chain | +8 bits 28..30 | +12 bits 0..2 |
| Base power | +12 bits 0..8 | +12 bits 3..11 |
| Total gain | +12 bits 9..16 | +12 bits 12..19 |
| Strong-bin count | +16 bits 0..7 | same |
| Signed peak magnitude | +16 bits 8..17 | same |
| Average/relative power | +16 bits 18..24/25..31 | same |

Search length excludes the first eight bytes; subtract the selected
body overhead to obtain the original bin area at +24. Retain the
additional eight bytes within the extended declared TLV and any
remaining mapping bytes separately; do not infer their purpose.
The implementation takes the chip-selected format, verifies both
record tags/signatures, physical bounds and matching detector, and
borrows raw bins, timestamps, headers and remainder. It deliberately
does not reproduce the original user-space-display clamping, infer
report-mode geometry or convert raw codes to power, phase or time.

## Qualification

19 focused DBR/spectral/sounding tests pass, including all 524288
context values at a repeatedly reused DMA address (without wrap),
the exact original posted descriptor bytes, rejection of out-of-range
and crossing DMA extents, atomic rejection of unexpected upper address
bits, return manager or context bit 19, post-fence slot reuse and stale
boot rejection. Spectral tests cover both static layouts and every
truncated header/declared extent, raw bin words, zero bins and trailing
padding.

No new hardware access or RF exposure. Native owner integration must
negotiate the real service/endpoint, retain the original boot, validate
service-ready ring caps and firmware routing, synchronize the actual
DMA mapping and qualify non-slot context echo under live stress.
Physical spectral bin geometry, noise/gain scaling and detector
mapping remain scan-mode-specific, and cross-radio time correlation
and CFR calibration require their own physical evidence. Publication
remains gated by #311.
