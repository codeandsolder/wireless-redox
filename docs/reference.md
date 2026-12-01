# Reference and provenance

Initial reference: OpenWrt wireless backports 7.2 at codeandsolder/openwrt-acer-wave-7
commit cddc97c3999149e28f42fe0a2f5ede28868d7506 (Linux base 6.18.64).

Protocol algorithms in frame.rs, sequence.rs and channel.rs are Rust
implementations of corresponding helpers in Linux include/linux/ieee80211.h
and net/wireless/util.c (GPL-2.0-only). Original authors/copyright holders
include Johannes Berg (2007–2009), Intel Mobile Communications GmbH
(2013–2014), Intel Deutschland GmbH (2017), Intel Corporation (2018–2026);
IEEE 802.11 definitions also credit SSH Communications Security Corp,
Jouni Malinen, Devicescape Software Inc. and Michael Wu. Original source
headers retain complete notices. See Linux source at
https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/net/wireless/util.c
and https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/linux/ieee80211.h.

The Rust API uses exact band-qualified channel inversion, checked frame
slicing and explicit protocol-version validation rather than exposing unchecked
C pointer access. FCS and variable-length subtype payloads are outside the fixed header parser;
Block Ack and mesh control have dedicated typed decoders. The channel mapping is not a regulatory check.

## Differential check

`scripts/reference-parity.sh <backports-7.2.tar.zst> <scratch-dir> <cargo-target-dir> <compiler> [args...]`
checks the exact pinned archive SHA-256, extracts the original C function bodies
and compares their outputs to the Rust implementation. Exhaustive domains:
65,536 frame controls, 393,216 forward channel conversions and 16,777,216
serial-number pairs (two predicates per pair). Backports 7.2 has a higher
6 GHz channel conversion limit (253) than base Linux 6.18 (233); the tests
match backports and do not conflate conversion with regulatory permission.
The parser deliberately rejects nonzero protocol versions; the raw length
helper retains Linux's bitfield behavior over all frame-control values.


## MAC receive reorder oracle

`scripts/reorder-parity.sh` accepts the same arguments as the protocol
differential check. It compiles the original sequence helpers and receive
reorder functions from the pinned backports archive's
`net/mac80211/rx.c` using a small userspace packet-queue and timer harness.
It compares the receive head, complete MPDU count, delivery order/path,
and discarded packet ownership after each of 67,668 trace operations.
All differential checks run in shared CI using its configured sccache compiler.

The randomized C comparison uses power-of-two windows and excludes the
ambiguous half-range. Additional Rust tests cover all 1–1024 window sizes,
non-power-of-two wraparound, filtered sequences, incomplete A-MSDUs,
and wrapping timer ticks. The native implementation deliberately fixes
absolute-sequence modulo aliasing at wrap, never delivers an incomplete
A-MSDU solely because hardware marks that position filtered, and purges
incomplete owners when their window position is retired.

Receive reorder logic derives from Linux `net/mac80211/rx.c` and
`agg-rx.c`, under GPL-2.0-only; original notices are retained in the Rust
source. Block Ack and QoS field layouts derive from Linux
`include/linux/ieee80211.h` and `net/mac80211/agg-rx.c`; BAR variant
layouts were cross-checked against Wireshark's
`epan/dissectors/packet-ieee80211.c` (structural format reference).


## MSDU decapsulation and aggregate geometry oracle

`scripts/msdu-parity.sh` accepts the same arguments. It extracts the original
`ieee80211_get_8023_tunnel_proto`, `__ieee80211_get_mesh_hdrlen`, and
`ieee80211_amsdu_subframe_length` helpers from backports 7.2 net/wireless/util.c.
It compares the complete 16-bit EtherType domain with RFC1042, Bridge-Tunnel
and one nonmatching SNAP prefix; all nonreserved mesh flag octets; and
every nonoverflowing mesh subframe length for each of the three length
conventions and each defined address-extension mode.

Rust validates the entire aggregate before allowing borrowed subframes to
escape, including the original Linux aggregation-injection check on the first
subframe (even if address filtering would drop it). Mesh layout inference
requires a unique valid convention; reserved AE=3 and malformed mesh controls
are rejected rather than guessed. Length extension uses usize rather than
wrapping u16 arithmetic. A short LLC payload is not read as an eight-byte
SNAP header. Final alignment padding, if present, is excluded from delivery.
Payload views are borrowed; kernel integration still must realize them using
packet/page owners and must complete crypto, controlled-port and peer
classification before admitting frames.

The data admission rules derive from Linux net/wireless/util.c and
net/mac80211/rx.c (DS routing, multicast reflection, four-address and peer
admission, legacy cipher checks and subframe SA/DA filtering). Mesh forwarding
must consume the decoded TTL, sequence and extended addresses before final
Ethernet delivery.


## Qualcomm HTC/WMI control wire and capability oracle

`scripts/control-parity.sh ARCHIVE PATCH_761 SCRATCH_DIR CARGO_TARGET_DIR COMPILER [ARGS...]`
extracts unmodified HTC header construction and base WMI service decoding
from the pinned backports archive. It also extracts the original
`ath12k_wmi_decode_service_bitmap` from Wave 7 patch 761 at the same
reference commit. The patch SHA-256 is
`67f1cefdf206e025370b1126f77ea52a4e2b848210f35b23c651bb95e1b8e12b`.
Both inputs must match their digests. The oracle compares 182,611 output
records: tag/service constants, 73,602 HTC TX headers (all nine endpoints,
all 4,089 payload lengths and both credit-flow states), 65,536 WMI TLV
tag/length combinations, 128 base services and 43,344 explicit-offset
extension maps (individual bits plus multibit patterns). It is run in CI
with the same managed compiler cache as the other references.

The base bitmap uses four low bits per little-endian word. Explicit
extended segments start at the supplied offset (at least 128); extension
arrays start at 256 and may be empty or short, provided word-aligned.
The service limit is 462, including ETH_OFFLOAD=461. Out-of-range bits
are ignored. Capability aggregation across SoCs is intersection, not union.
The Rust implementation commits service maps only after validating the
entire event, and accepts unknown TLV tags without interpreting them.

The HTC parser bounds all access by the declared frame and trailer
length; credit records require complete four-byte entries and valid
endpoint numbers. Unknown records are skipped without confusing the
record header with its payload. The transmit header matches the original
helper, but no DMA occurs in the wire decoder. Connection responses
must match the outstanding service; the mapped endpoint cannot alias
another binding. Transport reservations carry device and boot-generation
identity and distinguish prepublication cancellation from CE publication.
Credits for published frames are returned by firmware reports, never
by DMA completion. No permanent C compatibility path.

HTC and WMI wire implementation files retain BSD-3-Clause-Clear and
original Qualcomm/Linux Foundation notices, with the full license text
in LICENSES/BSD-3-Clause-Clear. Newly authored transport state and test
harness are GPL-2.0-only. The combined crate/package remains GPL-2.0-only.
The C oracle does not yet verify all WMI command/event schemas or live
firmware exchanges; hardware capture and Kbuild integration remain
separate campaign work.


## HTT version and ring setup

`scripts/htt-parity.sh ARCHIVE SCRATCH_DIR CARGO_TARGET_DIR COMPILER [ARGS...]`
extracts the original `ath12k_dp_tx_get_ring_id_type`,
`ath12k_dp_tx_htt_srng_setup` and `ath12k_dp_tx_htt_h2t_ver_req_msg` from
backports 7.2 dp_htt.c and their definitions from dp_htt.h, dp.h and hal.h.
The harness supplies fake HAL geometry and packet allocation, not kernel
DMA or firmware behavior. It compares both metadata version requests and
220,320 ring setup messages: nine reference routing cases, three MAC IDs,
255 descriptor widths, one-entry and maximum representable geometry, and
all 16 swap/low-threshold flag combinations. Output is compared as bytes.

The native API separates HAL ring roles, firmware ring IDs and pdev
indices. Hardware-facing LMAC rings use MAC+1, software-to-software rings
use MAC. Ring size and batch interrupt threshold are in four-byte words,
timer in 8us ticks (round down). Geometry, thresholds and address alignment
are checked before encoding; no silent overflow. The API also encodes
documented level interrupts, prefetch timers and response-required bits
(not set by the current C constructor). Peer map wire variants normalize
to a link peer with optional hardware identity; MLD identity is a distinct
type, not a magic validity bit. Unknown events remain borrowed and no peer
lifetime state is mutated during parsing. The oracle does not exercise
actual firmware or descriptor publication.


## SRNG and REO retirement

`scripts/srng-reo-parity.sh ARCHIVE SCRATCH_DIR CARGO_TARGET_DIR COMPILER [ARGS...]`
compiles original source/destination cursor helpers from hal.c and REO
command constructors from wifi7/hal_rx.c and the original TLV64 header
encoder. The ring trace compares 137,216 steps (67 ring sizes, 16 word
strides, 128 steps), source free counts, destination availability, next
slot and new head/tail. The command oracle compares 524,288 fixed-size
entries, all 256 Wave 7 command numbers, all 256 high DMA address bytes
and eight statistics/delete/flush flag combinations. The harness selects
the delete and flush flags from Wave 7 patches 746 and 748; it is not an
oracle for the entire patched driver lifetime.

Native source cursors separate staged, published, consumed and reclaimed
positions. Destination cursors separate the observed device head,
processed tail and published tail. Both reserve one empty slot, reject
misaligned/out-of-range pointers and reject impossible modular progress.
The host-side fake backend does not model actual device memory ordering;
the adapter must order remote observation before descriptor reads and
descriptor writes/reads before publishing head/tail. LMAC uses shared
memory and dma_wmb/dma_mb; UMAC uses ordered MMIO writes and appropriate
barriers. A full invisible device wrap is indistinguishable by a modulo
pointer; the hardware must obey the unused-slot ring contract.

IPQ5332 and QCN6432 use hal_qcn9274_ops (Wave 7 patch 733). Both have
48-byte REO command and 112-byte status ring strides. The command number
is fixed to slot+1; the status table reserves the slot even when hardware
has consumed the descriptor. A wrong kind or boot, unknown number or
status before publication cannot remove the pending owner. The wire
format does not distinguish same-kind duplicate statuses after reuse:
the hardware contract is one response per command, and reset must
quiesce/discard the old status ring before reuse.

Queue owners are retained by a unique allocation identity with boot and
serial, independently of peer/TID or a recycled DMA address. The lookup
adapter compares identity before clearing and orders the DMA update.
Deletion preserves the existing VLD-update-and-set workaround and
settles for 1,000 ms, then flushes every 128-byte line descending, base
last; only the base forwards pending MPDUs and enables the QoS 1K flag.
A successful uniform status with a cache-controller error is failure.
Failed submissions/status retry after 100 ms. Missing statuses retain
the allocation and pending number until actual recovery. The explicit
quiesced reclaim operation requires an externally established device
quiescence proof; no timer or generation alone supplies that proof.
Dropping an unreclaimed queue deliberately retains its resource rather
than implicitly unmapping device-visible memory.

Fake-device tests exercise actual descriptor staging, status decoding
and matching, retries, allocation identity, and delayed/mismatched
statuses. Ring and REO wire definitions preserve original Clear BSD
notices; the new ownership logic is GPL-2.0-only.
