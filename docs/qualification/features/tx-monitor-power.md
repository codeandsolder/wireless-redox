# Wave7 TX monitor power witnesses (#440)

## Original evidence and limits

Both stock067 UserPDs register HTT H2T command 0x1b and have a dedicated
TX monitor upload/ring setup path. The QSDK13 fw-api tree
d6cea55b254ce1d500d7c44b569825b5af2ec6fe and host-cmn tree
4bc763707049adeb4d0161900b86e88cc48af033 provide matching wire definitions.

| Image | Original HTT registration | Handler | Last request byte read |
| --- | --- | --- | --- |
| stock067 PD1 | b014c958..b014c960 | b014c530 | 0x31 |
| stock067 PD2 | d016c68c..d016c694 | d016c264 | 0x31 |

Hashes of original blobs:
- PD1 b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2
- PD2 fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4

The 13-dword HTT request is not an RX selection request. Target
PDEV and HTT ring IDs are distinct from physical HAL ring indices.
Host-cmn uses source ID 9 (SW to HW) and destination ID 10 (HW to SW),
with configuration sent to destination ID 10 and a 2048-byte buffer.
The full-width little-endian power-evidence filter requests setup,
start, PPDU start, terminal FES status and MAC-to-PHY descriptor;
all payload/MPDU/MSDU logging and word compaction bits are zero.
The selected record masks are full-width. The codec permits aligned
buffers from the largest selected record through 4088 bytes, bounded
by the conservative byte interpretation of the 12-bit end-offset field.
There is no firmware ACK for the configuration; CE retirement is not
evidence of applied register state or DMA cessation.

## Hardware ABI

The pinned IPQ5332 (qca5332) and QCN6432 (qcn6432) headers agree on
all selected field offsets, masks, record sizes and tag IDs.

| Tag | Payload bytes | Relevant fields |
| --- | ---: | --- |
| 72 MAC-to-PHY | 16 | qword 0: signed quarter-dBm shared/unshared at bits 41/49; bit57 requests TPC latch |
| 157 FES setup | 40 | schedule ID bits0..31, ring48..52; reuse bits42..46 |
| 182 FES start | 16 | schedule ID bits0..31, ring48..52, start reason40..42 |
| 237 PPDU start | 16 | qword0 raw timestamp; qword1 subband mask, coex antenna/BW, grant power bits32/40 |
| 185 FES end | 88 | result13..16, PHY-end valid59, abort valid60, only-null63; raw timestamps at +8; PHY SW info +0x30; reuse +0x38 bits53..57; commanded powers +0x48 bits48/56 |

The SRG-selector bit is meaningful only with OBSS-PD set; its value
zero is SRG and one is non-SRG. SRP is independent. A failed or
null-only exchange is not evidence of successful payload TX.
Power fields are signed quarter-dBm, not calibrated EIRP. The FES end
power values are copied from PCU_PPDU_SETUP_END. PPDU start contains a
coexistence grant, and MAC-to-PHY carries a programmed value; the TPC
measurement-latch bit does not return a measured result. PHY software
info is uninterpreted and only exposed when the valid bit is set.
Do not feed these fields into AppliedPower or grant admission.

The 16-byte TX destination descriptor retains the full 64-bit cookie.
Initiator=1 identifies TX_FES_SETUP's schedule ID; initiator=0 identifies
RX_RESPONSE_REQUIRED_INFO's PHY PPDU ID. Loss descriptors report
three separate 10-bit counters instead of a buffer address; terminal
seen is only defined when MPDU or TLV loss is nonzero. The original
12-bit END_OFFSET is left raw: hardware header says four-byte units,
inclusive last extent, while the reference host uses it as a byte
cursor bound and packet-log length minus one. The actual Wave7 DMA
extent convention must be measured before integrating a buffer parser.

## Physical owner integration

The portable codec owns no DMA resources. TX monitor needs a separate
source/destination ring inventory, explicit original buffer publication,
cookie uniqueness, descriptor consumption, DMA synchronization,
refill and recovery. No RX-monitor buffer pool or normal WBM completion
can substitute. Associate raw complete windows with boot identity,
ring and initiator namespace; require schedule ID agreement with
the setup/start and original destination descriptor. Distinguish
multiple PPDU starts/protection frames inside a FES; reject loss,
flush, truncation, extent mismatch, unexpected packet-buffer references
or missing terminal status. Ring loop counter alone is not an epoch.
Do not consume a buffer identified by an empty/drop descriptor.

After baseline #311, qualify the exact deployed TX monitor descriptor
extent, TLV layout and uncompressed metadata selection on both radios.
Capture original complete windows at fixed channel/chain configuration.
Correlate class/alternate-power and programmed/granted power to
actual calibrated RF measurement and original radio policy, separately
for non-SRG, SRG, non-reuse and SRP. Record the applied detector state
and source of the measurement uncertainty. Disable capture and prove
actual DMA producer quiescence before freeing buffers. This is a
digital evidence path for #423, not an RF or physical acceptance result.

Reproducible header blob verification, cross-chip field layout,
stock instruction excerpts and checksums are retained on Acer:
`/home/jan/firmware/wave7/research/20261210-spatial-reuse-251/power-witness/`.
Run `uv run --no-project python power-witness/verify.py` from the
parent directory. Hosted regression vectors are synthetic wire inputs,
not physical captures.

## Publication boundary and unexpected packet references

The generic HTC/HTT command reservation path rejects opcode 0x1b
(including the complete encoded enable/disable and every nonempty
truncated prefix) before reserving credits. Ordinary RX monitor setup
is not TX-monitor DMA ownership. A dedicated typed publication path
can be introduced only with the original TX monitor DMA owner.

Both exact generated MON_BUFFER_ADDR headers define tag 442, 16-byte
payload, full 64-bit cookie at +0, DMA byte count minus one in bits 0..11
at +8, continuation bit 16, truncation bit 17; remaining bits and
padding are reserved. Expose that record distinctly, even in a
metadata-only capture. A reference contradicts the selected metadata
filter and must be accounted for by the original packet owner, not
silently treated as unrelated telemetry. Retain the full raw cookie,
length, flags and malformed-reserved-bit indication. Do not reuse the
RX monitor's length adjustment or 18-bit pool ID for TX.

Both pinned HAL profiles define TX_MONITOR_BUF as an LMAC source
with one ring and TX_MONITOR_DST as an LMAC destination with two
possible rings, both 16-byte entries and maximum 0xfffff ring words.
The host sends separate HTT setup for SoC source (ID 9) and per-PDEV
destination (ID 10) before monitor filter setup. Their physical HAL
indices depend on the exact build's conditional enum layout; do not
infer a physical ring index from these HTT IDs. The source entry
MON_INGRESS_RING has a 40-bit physical address at +0, unused WBM
return-manager and short-cookie fields, full 64-bit software
cookie at +8. Physical owner integration remains separate.
