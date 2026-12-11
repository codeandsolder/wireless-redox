# Original TX-monitor DMA status node (#446)

## Physical status extent

Do not infer the TX monitor status extent from the 12-bit END_OFFSET
without a physical qualification. Both generated QCA5332/QCN6432
headers specify inclusive dwords; the reference host's byte-pointer
comparisons and packetlog length instead use the raw value as bytes.
The checksummed source contradiction is recorded on Acer under
`/home/jan/firmware/wave7/research/20261210-spatial-reuse-251/power-witness/end-offset/`.

Use an independent seeded page pool. Normal RX page-pool mappings
remain DMA_FROM_DEVICE; shared EDMA mappings remain unchanged. The
seeded status pool uses DMA_BIDIRECTIONAL because the host writes the
entire 2048-byte device-accessible data window before every posting,
including a recycled page. The real C helper synchronizes the original
mapped range for CPU, fills it with the requested byte, and synchronizes
the same range for the device. Source descriptor publication is still
ordered by the original native coherent pointer owner.

The diagnostic seed is 0xa5. Preserve the boot identity, entire raw
16-byte destination descriptor, and complete initialized 2048-byte DMA
window from the synchronized returned owner. The last nonseed byte is
only a lower bound on modification (hardware may write the seed value).
Never automatically select the interpretation that fits or parses.
Capture both devices and multiple lengths/reasons, including terminal
records and full/flush/truncated windows, before selecting a profile.

## Original node and lifetime

The kernel CE child TX-monitor Owner composes the published #444
full-cookie pool and #445 coherent bindings. All fallible host storage
and page-pool preparation precede arming the coherent allocations.
Keep the node in recovery-visible physical-device storage before binding.
Bind the source and destination once; retain any successful prefix
on failure. Prime from actual owner debt, not hardware source consumption.
The bounded destination poll counts every descriptor, including loss.

Diagnostic mode uses a single initial posted cohort: after the first
nonzero poll, no more source publication is admitted. Raw observations
are not parsed, and unresolved embedded packet references cannot be
guessed; retain all remaining mappings until the original group fence.
This is intentional finite diagnostic capture, not a continuous runtime
power-evidence stream.

Qualified mode requires a unit supplied by external physical
qualification, fixed before the original cohort is posted. Bound
the byte extent to the exact original mapping. A record framing fault
terminates iteration at the original boundary; a malformed known
record with proven framing does not prevent accounting for later
independently framed packet references. Retire only exact live
full cookies with valid metadata, synchronize every claimed packet
mapping, and report a capture fault even if every unexpected reference
was accounted for. A fault never admits a framed power observation.
All copied destination events reach their consumers even after an
earlier event failed. The original owner remains recoverable.

Drain uses Quiesced for the exact physical group, consumes the
original page owner inventory, returns both descriptor allocations
to the original bindings, and preserves every unresolved DMA mapping
until that fence. The separate GroupDrained release phase destroys
the page pool and releases the retained coherent storage. No filter
disable or CE completion substitutes for the physical fence.

## Admission boundary

Ready identifies the original coherent allocation and WMI plan.
The runtime must bind and prime this owner before typed HTT setup,
retain it through the real transport publication and physical fence,
and choose diagnostic mode until physical extent qualification exists.
No RF transmission or HTT command is enabled by this implementation.
The probe instantiates the actual kernel node and its callbacks only
for code generation and the 2048-byte frame gate.

The initial C compilation against the generic qualification kernel
correctly failed because its header lacks dma_map_page_no_bounce from
published OpenWrt 0511; compile probe_helper.o against the actual
patched retained 6.18.64 kernel instead. No fallback or fake API.
