# Reference and provenance

**Historical research evidence:** the differential comparison harnesses below describe previous investigation, not current validation requirements. Routine CI tests independent observable behavior and verifies the generated nl80211 UAPI schema; it does not run legacy-library comparison scripts. Obsolete harnesses are being removed. Preserve source attribution and independently supported technical findings.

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
These differential checks formerly ran in shared CI; they have been retired as gates.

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
`ath12k_dp_tx_htt_srng_setup`, `ath12k_dp_tx_htt_h2t_ver_req_msg`, and
`ath12k_dp_tx_htt_rx_filter_setup` from
backports 7.2 dp_htt.c and their definitions from dp_htt.h, dp.h and hal.h.
The harness supplies fake HAL geometry and packet allocation, not kernel
DMA or firmware behavior. It compares both metadata version requests and
220,320 ring setup messages: nine reference routing cases, three MAC IDs,
255 descriptor widths, one-entry and maximum representable geometry, and
all 16 swap/low-threshold flag combinations. The RX selection corpus adds
6,912 commands across the same nine routes and three MAC IDs, covering
256 combinations of swaps, capture lengths, offsets, compact masks,
thresholds, logging and monitor enable. Output is compared as bytes.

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

## Wi-Fi 7 WBM TX terminal release and cookie ownership

The 32-byte completion layout, address-info and cookie fields derive from
`ath12k/wifi7/hal_desc.h`, `hal.h`, `dp.h`, `dp.c` and `dp_htt.h` in the
pinned backports archive. Patch 752 supplies the actual terminal-release
predicate; its SHA-256 at the pinned Wave 7 commit is
`bbf9d889391abb38317f6ff4194a2ee340c177d5ca9949c9addecbb40400a726`.
`scripts/wbm-parity.sh` extracts and compiles that C predicate and the
original cookie generator, then checks all 128 source/status combinations,
the three original release counter arrays, all 1,048,576 wire cookie
values and 8,192 deterministic packed completion entries. The descriptor
comparison uses the original bit masks, not a Linux MMIO/DMA simulation.

TQM releases are terminal for all four-bit reasons, including reserved 15
(which does not constitute a valid TX status). FW statuses 0–4 and 6 are
terminal, MEC notification 5 and unknown statuses are not. Other sources
are not terminal. WBM internal-error indication is exposed and counted
separately, without silently changing the patched terminal predicate.
The firmware RSSI field is the high byte, whereas TQM uses the low byte.
Rate fields are present only when the hardware validity bit is set.

The cookie is 20 bits: 11 PPT index bits and 9 SPT entry bits. The wire
space is not the allocation limit; the device supplies its actual pool
geometry. When conversion is disabled or not performed, software resolves
bits 31:12 of the second buffer address word. The split cookie in the
completion overlay is retained for diagnostics, not used as a fallback.
When hardware performed conversion, the returned 64-bit descriptor VA
must exactly match a registered SPT value. The checked directory models
the contiguous 512-element allocations populated by the original C
initialization code. The adapter supplies the sorted, nonoverlapping
address ranges and descriptor strides it programmed; the Rust core uses
binary search and arithmetic, never dereferences a returned VA.

The ownership pool implements the terminal and batching semantics of Wave 7
patches 752, 753, 779, 781 and 782. A reservation owns the original packet,
DMA mapping, pdev and accounting metadata before publication. FIFO slot
reuse follows the C free list. Cancellation returns only an unpublished
owner. Terminal release transfers only a published owner that is still
eligible under the pool lock. If the pdev has disappeared, ownership stays
with teardown. Terminal evidence is consumed in place, and consecutive
pool runs (including holes) can be processed using preallocated outputs
without nested locks; DMA unmapping, accounting and status delivery belong
outside the pool lock. Ring-local counters do not require per-entry atomics.

A host serial and boot identity protect software reservations and routing.
A wire cookie or converted VA contains no allocation serial. Consequently
a repeated completion for an already reused physical descriptor cannot be
distinguished solely by the wire value. Hardware must produce exactly one
terminal release per publication and the device lifecycle must actually
quiesce and discard old completion producers before pool recreation. A
matching boot number is not itself a proof of hardware quiescence. Published
owners are deliberately not implicitly dropped. This core is not yet a
kernel DMA adapter or a live hardware validation.

## Wi-Fi 7 TCL, scatter/gather and TSO descriptors

The 32-byte TCL encoder is derived from the original
`ath12k/wifi7/hal_tx.c` and `hal_desc.h`; the 72-byte six-buffer
MSDU extension format and TCP segment control fields follow Wave 7
patches 758 and 779. The differential harness
`scripts/tcl-parity.sh ARCHIVE PATCH758 PATCH779 SCRATCH TARGET COMPILER [ARGS...]`
compiles the extracted C command constructor, buffer writer and TSO
encoder. It compares 65,536 commands, 8,192 SG extensions and 24,576
TSO segment extensions byte-for-byte, including address high bits,
metadata, classification, checksums, encapsulation/crypto overrides,
TCP flags, IDs, sequence wrap and IPv4/IPv6 header geometry.

The mapped extent must fit 40 address bits in full, not merely its
starting address. Direct commands check packet offset plus packet
length; extended commands require the complete extension and any HTT
metadata. Every TSO segment has the shared aligned header and at
most five payload slices. The plan checks the aggregate geometry
and exact segment count before the first descriptor is emitted.
IPv4 total length and IPv6 payload length use different origins;
CWR is retained on subsequent segments only with AccECN; FIN and
PSH are retained only on the last segment. IPv4 identification
increments with wrapping unless fixed. The kernel adapter still
validates actual Ethernet/IP/TCP headers, GSO metadata and admission,
and owns mapping and shared header allocation.

Source ring batch staging advances the private head only after every
descriptor write succeeds; partial bytes remain unreachable. The
caller must reserve and account for all packet owners before the
doorbell and cancel any unpublished reservations after failure.

## Wi-Fi 7 RX refill, peer metadata and WBM release

`scripts/rx-parity.sh ARCHIVE PATCH733 SCRATCH TARGET COMPILER [ARGS...]`
extracts the original `wifi7/hal_rx.c` buffer-address constructor,
reader and WBM RX error parser, and `wifi7/dp_rx.c` peer-ID decoder.
All 65,536 refill address descriptors, 262,144 metadata records across
four negotiated versions and 131,072 WBM RX parser cases matched.
The parser is patched with pinned Wave 7 patch 733 and both release layouts are extracted from original hardware parameters and TCL mappings. The WBM matrix covers converted/unconverted formats, every source,
descriptor type and manager value, randomized remaining bits, and
all parser-accepted fields used by the native RX core. Error codes
are interpreted only when the push reason denotes an error.

REO normal RX retains the physical address and optional numeric
converted identity. WBM converted RX instead carries only the low
physical word alongside the cookie and converted VA. Origin routing
checks both identities against the original radio's registered
cookie directory. It does not dereference returned hardware VAs.


## Compact QCN9274-family RX descriptors

`scripts/rx-compact-parity.sh ARCHIVE PATCH737 SCRATCH TARGET COMPILER [ARGS...]`
applies the pinned Wave 7 multi-buffer extraction fix (patch 737) to
the original QCN9274 HAL. IPQ5332 and QCN6432 share this 128-byte
prefix: 48 bytes MSDU-end and 80 bytes MPDU-start. The comparison
covers descriptor size, offsets, qword masks, and 65,536 independently
randomized first/terminal pairs across the 29 extracted metadata fields
and transmitter address. Rust rejects incomplete terminal metadata.

## Receive fragment packet-number admission

`scripts/fragment-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts `ath12k_dp_rx_h_get_pn`, `ieee80211_hdrlen`, and
`ath12k_wifi7_dp_rx_h_defrag_validate_incr_pn` verbatim from the pinned
backports archive. The native fragment collector is compared against
65,536 deterministic CCMP/GCMP sequences of two to sixteen fragments,
with all QoS four-address/HT shapes, valid consecutive numbers and
injected nonconsecutive numbers. Invalid extended-IV structure,
key/domain identity, duplicate fragments, timeout and ownership cleanup
are additionally checked by native tests; the C predicate is not an
oracle for those stronger invariants.

## Michael receive MIC

`scripts/michael-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the original Linux Michael implementation and address-role
helpers. The native implementation is compared on 16,384 deterministic
vectors covering all DS, QoS and HT header shapes and payload lengths
0–1023. Native tests additionally verify streaming across fragment
boundaries, including a split within the final eight-byte MSDU MIC.

## RX format normalization

`scripts/rx-decap-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts original ath12k crypto-overhead and raw/native-Wi-Fi
undecapsulation helpers together with Linux header-length, address-role
and Ethernet conversion functions. Compares complete Ethernet output
bytes for 32,768 deterministic frames across all DS configurations,
supported ciphers, QoS/HT header geometry, SNAP prefixes, EtherTypes,
payload lengths and RX split points. The C oracle covers the
authenticated unicast/non-aggregate domain; native tests separately
check hardware Ethernet formats, aggregate address policy, controlled
ports and invalid descriptors.

## WMI key commands

`scripts/wmi-key-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the original `ath12k_wmi_vdev_install_key` body, WMI TLV tags,
cipher/key enums and packed structures from the pinned backports archive.
The minimal host harness compares the full command header and both TLVs
byte-for-byte for 14,336 deterministic install/remove commands: supported
data and management ciphers, all legal key indices and kinds, receive
counters, TKIP MIC lengths, zeroed reserved fields and synthetic key bytes.
Native tests independently cover completion parsing, unpublished cancellation,
boot/target/operation matching and timeout poisoning.

## REO replay configuration

The SRNG/REO oracle also extracts the original Wi-Fi 7
`ath12k_wifi7_dp_setup_pn_check_reo_cmd` helper and compares 131,072
enable/disable PN-check descriptors across the five data ciphers.
Native tests require acknowledgement of the exact allocation-bound
update before the queue becomes live and retain a failed queue for
retirement rather than accepting data with uncertain configuration.

### Management integrity and MIC notifications

`scripts/bip-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the original mac80211 BIP AAD, IPN, CMAC and GMAC helpers.
The crypto shim records the exact authenticated transcript (not an AES
implementation); 16,384 cases cover both integrity key classes and all four
BIP algorithms. Independent OpenSSL known-answer tags exercise the Rust
provider contract. The WMI management RX tests cover the pinned 68-byte
header, TLV-local payload bounds and current radio/association validation.

The native cfg80211 MIC failure event follows
`net/wireless/nl80211.c:nl80211_michael_mic_failure` and the pinned
`include/uapi/linux/nl80211.h` (command 41, attributes 1/3/6/55/8/10).
The event includes the verified first TSC in little-endian wire order;
ordinary netlink integers use native endianness. Userspace retains the
existing TKIP countermeasure policy. The kernel generic-netlink adapter
must bind the event to the live interface and MLME multicast group.

### Management action classification and receive protection

`scripts/management-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the original action category and public action enums and three
predicates from `include/linux/ieee80211.h`. Compares all 65,536 category
and action-code combinations against the shared native classifier.
`pmf` tests exercise native clear/BIP/AEAD admission, separate management
PN domain, no cleartext downgrade during BIGTK recovery, and strict
group-privacy versus integrity protection. The WMI management admission
requires the actual live link and retained IV/tag for AEAD; the kernel
provider must qualify hardware plaintext or verify the cryptographic tag.

### Unprotected MLME notifications

The native notification path follows
`net/wireless/nl80211.c:cfg80211_rx_unprot_mlme_mgmt` and
`nl80211_send_mlme_event`: commands 70 (deauthentication), 71
(disassociation) and 138 (beacon), attributes 1/3/51 (WIPHY, IFINDEX,
original frame), MLME multicast. The per-interface beacon throttle is
10 seconds; disconnect notifications are not throttled. Like the original
cfg80211, an eligible beacon notification attempt consumes the interval
even if allocation/encoding fails. Reset on a real connection-result or
roam transition. The native gate uses an explicit never-reported state
so a first report at time zero is also rate-limited. PMF rejection, not
an arbitrary receive failure, supplies the notification. A notification never admits the
rejected management frame. Userspace owns SA Query and recovery.

### MLME notification ABI

`scripts/mlme-replies-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the original notification functions from pinned backports 7.2
`net/wireless/nl80211.c` and compares 1,629 complete generic-netlink
payloads and multicast/unicast routes. Cases cover split SME raw
authentication/association, request IEs including present-empty,
U-APSD zero versus absent, reconnect flag, auth/assoc timeouts,
unprotected frame subtype/rate gate, disconnect and port authorization,
CONNECT and ROAM with sparse MLO links and every combination of optional
FILS/ERP and encrypted-association fields, and external authentication
with SAE/non-SAE AKMs and optional MLD address. The original C makes
all encoding decisions; the shim models the transport and input values.

The runtime must bind split SME raw frame delivery to the real interface
and namespace multicast group, and retain actual admitted frame bytes and
association IEs until the owner-qualified transition. A split association
response precedes the CONNECT outcome; disconnect raw frame precedes the
terminal DISCONNECT where required. No fabricated success or keys. MLO
CONNECT emits per-link status; ROAM accepts only valid links and omits
that attribute. External auth is exact-socket unicast; SAE's particular
big-endian AKM encoding follows the actual Linux ABI. FILS key material
is borrowed from the qualified security owner and is only emitted on
success or roam; ERP sequence may also appear on failure. Encoding and
attribute-writer Debug output exclude payloads; the caller must erase
secret-bearing scratch on every terminal publication path. The earlier
standalone PMF reporter was removed so there is one rate gate and
one native event encoder. Live socket delivery and physical integration
remain separate qualification steps.

### AP/GO beacon, CSA and station power-save policy

`scripts/ap-tim-parity.sh` accepts the protocol differential arguments. It
extracts the original normal-band TIM/DTIM functions from backports 7.2
`net/mac80211/tx.c` and the TID selection, frame selection and More Data
helpers from `net/mac80211/sta_info.c`. The two independent userspace C
harnesses compare 8,192 TIM elements and 16,384 PS-Poll/U-APSD selections
(including frame order, driver TID masks, service limit and More Data).
The archive digest is checked and the C compilation uses managed sccache.

Native AP ownership is organized by interface, link incarnation and
association incarnation. Beacon retrieval does not consume a TBTT. Host
beacon reservation, publication and completion are separate; hardware
offload requires an ordered actual-transmission receipt. Group delivery
is bound to the exact advertised DTIM and its producer. The shared TIM
bitmap and per-link DTIM clocks deliberately separate shared station
indications from link-specific TBTTs. CSA offsets and templates remain
borrowed or held by typed owners, and channel-context and template owners
are not retired until an applied completion or external quiescence.

The station service-period owner preserves original FIFO packet objects,
filtered-before-normal ordering, cancellation rollback capacity, explicit
submission acceptance, terminal TX status and independent sleep/service/TIM
offload authority. Runtime composition must supply bounded per-radio
buffer storage, expiry scheduling, station and link serialization, and
the driver's actual completion and regulatory evidence. This oracle
does not establish kernel or physical-radio operation.

### Management transmission

`scripts/mgmt-tx-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the original `ath12k_wmi_mgmt_send` and frequency selection
helper, with the original packed structures and TLV enum. Compares 16,384
full WMI command byte streams across variable frame lengths, DMA
addresses, vdev and descriptor IDs, ROC and MLO link selection. Native
lifetime tests exercise queue accounting before worker publication,
mapping and cancellation, terminal completion, wrong boot/radio, and
quiesced drain. The firmware management ID range is 0–511; a timeout
alone cannot authorize release or ID reuse.

### Station MLME and MLO association

`scripts/mlme-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts original Linux `ieee80211_send_auth`,
`ieee80211_send_deauth_disassoc`, `ieee80211_rx_mgmt_auth`,
`ieee80211_auth`, `ieee80211_do_assoc` and the management TX status
branch from the pinned backports. Compares 4,096 authentication and
termination frame pairs, 8,320 authentication result classifications,
and 18 retry/ACK timing traces. WEP encryption, BSS allocation,
driver callbacks and scheduling are fixture boundaries; timeout
comparison measures nominal budgets before C jiffy rounding.

Rust state owns connection and operation identities separately. Driver
preparation, authentication, association installation, and port changes
require exact acknowledgments. Timeout cannot release a peer; only
drained ownership can. MLO partner status and uniform TID-to-link maps
gate admitted links; fragments use caller-owned scratch. Native tests
cover wraparound, stale events, controlled-port revocation, canceled
roam, malformed frames, nested fragments, and all 65,536 AID values.
Comeback durations round upward using 64-bit arithmetic instead of the
C 32-bit multiplication. External crypto verification is never inferred
from on-air success; full firmware SME requires advertised capability.
Association IE composition, driver execution and nl80211 notifications
remain integration-owner responsibilities; no kernel or radio parity
is inferred from these host-side checks.

### Scan commands and lifecycle

`scan-parity.sh` extracts the pinned original start/stop scan helpers and
wire structures and compares 8,192 start and 8,192 stop messages in the
equivalent subset. Native behavior deliberately differs from the original C
where the C fails to initialize scan priority, reverses the BSSID hint copy,
or declares an IE length for data it has discarded. The native encoder
checks these cases explicitly in its Rust tests. All eleven event classes
are subscribed; radio/boot, VIF and both echoed firmware identifiers bind
the active operation. The two 12-bit namespaces give 24 bits of nonreused
correlation per radio boot; firmware acceptance/echo of variable requestor
IDs requires target qualification. A stop request or host timeout cannot
release a published operation without a terminal event or quiesced reset.

### QMI memory negotiation and fixed reservations

`scripts/qmi-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
uses the original QMI encoding functions from Linux v6.18.64
and the original ath12k EI tables from the pinned backports archive.
The kernel source and header hashes are checked before extraction.
The native Rust decoder validates 4,096 generated original C requests,
and its complete grant datagrams are compared against the C encoder,
including empty grants for the split-allocation retry. The tests cover
all request counts, signed memory types and zero to two nested subregions.

`firmware_memory` implements the fixed-reservation geometry of Wave 7
patches 701, 711, 716 and 717. Q6-owned hybrid DDR and BDF advertise
physical addresses without a host mapping. M3 and hybrid AFC use
bounded physical spans; CAL and nonhybrid AFC advertise address zero.
Unsupported fixed-profile requests remain explicit ungranted entries.
MLO retains the logical QMI length while bounding the physical APSS
span to the actual reservation, and compares both lengths and address
across group members. No allocator, mapping, reset, or security policy
is implied by a validated layout; those require the kernel adapter.

### QMI discovery, host capability and service lifetime

The QMI parity script additionally compares 4,096 full host-capability
requests using the original host-capability EI schema and the original
`ath12k_host_cap_hw_link_id_init` helper. Hardware link IDs follow WSI
order, not discovery order. The three-chip table uses an exact 18-byte
wire layout; host capability preserves the optional clock, M3, features,
and MLO fields. Tests cover invalid chip/radio counts and duplicate WSI
indices. `qmi_boot` implements PHY capability, indication registration,
firmware status and readiness; its schema decoder checks duplicates,
field sizes and mandatory unknown tags, including optional-field presence.

`qmi_session` binds a serialized command lane to a boot generation,
QRTR endpoint and service incarnation. A published timeout or malformed
correlated response faults the session; it does not release firmware
resources. Indications are independent of request correlation. IDs are
never reused within the session. `qmi_group` requires all inventoried
members to register before sealing a topology, prefers valid firmware
image features over the single-chip QMI MLO flag. The downstream Wave 7
multi-chip policy treats an absent manifest as neutral and an explicit
unsupported feature bit on any member as a veto. Service loss invalidates the group.
PHY fallback applies to absent/rejected firmware capability, not a
transport failure. The platform adapter must bind the session and group
with memory grants, board-data transfers and actual remoteproc lifecycle.

### Native WLFW bootstrap and hybrid handoff

`firmware_boot` owns the serialized QMI session through PHY discovery,
registration, group sealing, host capability, memory request/grant/ready,
target capabilities, regulatory database, board data, calibration, M3,
auxiliary image and firmware-ready. On QCN6432 the downstream patch 712
INI file download follows host capability and precedes memory negotiation.
Patch 701 requires the device-info response and a confirmed 2 MiB device
BAR mapping/static window setup before regulatory and board data, and
confirmed GIC MSI readiness after firmware-ready before core startup.
The adapter must acknowledge those operations for the same boot/service;
a wire response alone is not proof of mapping, IRQ setup or DMA quiescence.

`qmi_target` preserves optional firmware identity and device-memory fields,
board ID, calibration selection and M3/AUX image extents. `qmi_download`
retains an immutable owned or borrowed source, 6,144-byte chunks and acknowledged
progress only. BDF total size denotes remaining bytes; INI total size
is constant. EEPROM calibration uses one 64-byte logical request without
a data TLV. INI (0x56) is distinct from WLAN_INI (0x2f).
The original-C parity corpus now includes 512 complete file transfers
around single- and multi-segment boundaries, using the original BDF EI
table and the exact INI EI table extracted from patch 712 at
cddc97c3999149e28f42fe0a2f5ede28868d7506 (SHA-256
0bbab79560ba20e45cb87c319a5bb895108cb578a73b1398f76dfc170be387a0).
WLAN configuration, logging and operating-mode negotiation follow this
bootstrap; actual Linux/remoteproc integration remains a separate gate.

### Firmware file and manifest selection

`firmware_files` implements the API-2 aligned little-endian IE containers
from `core.c`, `fw.c`, `hw.h` and `fw.h`. It retains the original byte
allocation with a selected extent, not a copied file. Names use signed
decimal QMI IDs, optional DT calibration variant, exact/default board ID
priority, and the per-chip firmware path. AHB and hybrid both use bus
name ahb. Standalone board.bin and regdb.bin are actual vendor file
formats. Calibration first selects cal-ahb-DEVICE.bin, then caldata.bin
for IPQ5332 or caldata_USERPD_MINUS_ONE.bin for QCN6432. EEPROM requests
never load a host file. Board, regulatory and calibration files retain
the hardware-table 256 KiB transfer cap; QCN6432 INI transfers are not
clipped. A missing optional calibration file is distinct from loader
I/O failure. Corrupt present containers are rejected (not substituted
with an unrelated file); conflicting selected aliases and malformed
tails are rejected rather than relying on the C parser's early return.
A firmware-2.bin feature IE explicitly reporting no MLO vetoes the
multi-chip group; absence is neutral for the patched Wave 7 policy.
The real Linux firmware loader uses this native selector and retains
the original allocation through the final acknowledged segment.

### WLAN start, stop and shared copy-engine configuration

After the firmware-ready and platform gates, the same QMI owner sends
WLAN_INI (0x2f, firmware logging), WLAN_CFG (0x23), then WLAN_MODE (0x22).
The runtime is admitted only after the mode acknowledgment. The original
firmware host-version string is WIN, not the operating system identity.
The target CE/service arrays carry explicit one-byte counts, little-endian
records and optional shadow v3 addresses. The original driver does not
send legacy shadow-register records. Count limits are checked without
silent truncation. An empty optional array differs from absence.

`ce_profile` shares the IPQ5332/QCN6432 12 target and host CE entries and
18 real service mappings plus a terminal zero entry from backports-7.2
`ath12k/wifi7/ce.c`. IPQ5332 advertises 18 entries; QCN6432 explicitly
advertises 19, including the terminal entry, in the hardware profile
introduced by Wave 7 patch 701. `firmware_boot`
retains the exact advertised configuration; its HTC startup resolves
control pipes from that table, validates service identity and permits
only one transport initialization per service. Subsequent HTC service
routes use the same table, rejecting ambiguous assignments and missing
directions; one-way log/diagnostic services remain representable.
An acknowledged OFF disables runtime admission, but neither OFF nor
QRTR removal proves DMA quiescence. The kernel owner must still stop
and drain interrupts, CE, SRNG and packet mappings.

The QMI reference script extends its corpus with 512 generated WLAN
INI/config/mode-on/mode-off sequences and two sequences using the exact
original target and service tables with the IPQ5332 and QCN6432 extents.

### Native CE transport and hardware initialization

`scripts/ce-parity.sh ARCHIVE SCRATCH_DIR CARGO_TARGET_DIR COMPILER [ARGS...]`
extracts the original `ath12k_wifi7_hal_ce_src_set_desc`,
`ath12k_wifi7_hal_ce_dst_set_desc` and
`ath12k_wifi7_hal_ce_dst_status_get_length` helpers and their definitions
from the pinned `wifi7/hal.c`, `hal.h` and `hal_desc.h`. The 131,072 cases
exercise 40-bit address boundaries, every nonzero 16-bit transfer length,
all transfer IDs, both byte-swap states, and status length clearing while
preserving all other status fields and the fourth source descriptor word.
This oracle compares descriptor bytes, not actual device execution.

CE ownership uses the existing SRNG staged/published/consumed/reclaimed
cursors. Receive buffers remain owned until both FIFO destination progress
and a completion status are visible. Replenishment reserves two ring slots
and accounts for unreleased status entries. An impossible status count
faults the pipe; a zero or oversized transfer still retires its DMA owner
without admitting payload. The CPU handoff synchronizes the original DMA
window, binds the completion to its boot and pipe, and consumes the
synchronized owner once for dispatch. CE1/2 carry HTC frames, CE5 carries
raw HTT messages, and CE9 has no receive callback in the reference profile.
HTC receive validates the complete frame/trailer, endpoint binding and
physical receive pipe before committing credits. TX batches preflight every
owner, endpoint, physical pipe, extent and aggregate credit reservation,
then stage descriptors transactionally, consume credits and transfer owners
before the single doorbell. The reference HTC RX/TX dispatch is in `htc.c`
and the raw HTT callback in `dp_htt.c`.

`srng_hw` and `ce_hw` derive ring programming from `wifi7/hal.c`,
`wifi7/hal_qcn9274.c`, `wifi7/hal.h`, `ce.c`, `wifi7/ce.c` and
Wave 7 patch 701. They distinguish IPQ5332 dedicated CE resource offsets
from QCN6432 device-window offsets, validate full disjoint 40-bit coherent
allocations and pointer slots, and use the exact interrupt thresholds,
ring IDs and source/destination strides. The hybrid BAR window selector
retains both static CE/UMAC selectors and verifies dynamic page selection
before access. The caller serializes MMIO and provides actual mapped
resources, DMA barriers, interrupt delivery and reset semantics. Device-wide
CE initialization must be confirmed before HTC startup, after WLAN_MODE
acknowledgment. Tests model register ordering, selector failure and ring
ownership using synthetic backends; physical silicon validation is separate.


### Concrete CE/HIF and HTC startup

`kernel/adapter/hif_start.rs` acquires one boot-specific HIF owner from the
original bound device and platform resources. `ce_hw::Kind::allocation_bytes`
uses the same rounded geometry as the hardware programming plan. The shared
Wave 7 configuration owns 11 CE rings (64,256 descriptor bytes), a shared
828-byte read-pointer table, and per-pipe packet-owner storage. MSI allocation
precedes the firmware MSI acknowledgment; direct IPQ5332 IRQ acquisition
occurs at HIF start. Actual ring programming and RX posting follow the
WLAN_MODE acknowledgment. Only successful HIF startup can advance the
native firmware state. Partial preparation and initialization retain the
original allocations through group recovery.

The native `htc_startup` clock follows the original `htc.c` Ready wait:
wait one second, request a CE service pass through the existing IRQ/work
owners, then wait one further second. The process worker publishes mandatory
HTT and WMI connections and Setup Complete in native transport order.
Each HTC connection response deadline is one second from successful CE
publication, with exact-ticket expiry checked under the ingress lock. The unpublished ring-full
case retains the original mapping and reservation, retrying after at least
one millisecond for a bounded one-second budget. That retry policy is a
native design decision rather than a C wire-protocol requirement. Ready and
connection ingress wake the original WLFW worker; there is no second
transport cursor or independent deadline publisher.

The group recovery owner retains the same HIF Arc as the WLFW registration.
After admission closure, IRQ masking and callback join, coherent and
streaming storage can drain only with the group DMA quiescence proof. The
interrupt domain is released only after destruction of its CE and NAPI
registrations. Native WMI discovery and datapath startup follow mandatory HTC startup.
The real kernel adapter check explicitly instantiates the generic worker
graph using retained, never-invoked function pointers. This qualifies
code generation, not execution on hardware.

### Wave 7 datapath startup and ring ownership

The original primary WMI connection creates a capability discovery owner.
Discovery events may arrive before Setup Complete; they are checked against
the negotiated receive endpoint, never a detached plan supplied by the
platform. A completed plan seals the actual chip, memory mode, decapsulation
policy and capability-derived resources. A late capability change cannot
replace that plan. WMI INIT additionally requires the original idle-list,
REO lookup and published cookie-table witnesses.

The WLFW worker drives the original per-device DMA allocations through the
fixed-memory profile, QMI-reported CMEM and acquired IRQ messages, reusing
CE's coherent RDP table. The armed storage and partial hardware witnesses
remain reachable through the HIF owner even if the first register write
fails. UMAC geometry retains allocation extents and expands one validated
ring at a time; large owner inventories are initialized in heap storage
before any DMA ownership transfer. This bounds the target kernel stack,
rather than materializing all expanded register plans and DMA owners in
one worker frame.

The shared WLFW group uses the exact sparse physical inventory. Once all
members initialize their coherent datapath, it prepares all local and
partner SPT DMA views, then publishes each target's complete PPT under its
own original resource lock. No nested platform locks are required. WMI
INIT follows this group barrier; the last member's publication wakes the
others without blocking their workers. Each successful INIT is followed
by HTT version negotiation, then the group installs its sole peer registry
from all original radio witnesses. The native worker uses five-second
WMI discovery/Unified Ready and three-second HTT version waits from
`wmi.c`/`dp_htt.h`; command deadlines start at actual CE publication.
Factory-test HTT metadata is V1 and normal metadata V2; RX decapsulation
is an explicit policy. Group SPT/PPT publication before INIT is a native
ownership ordering decision requiring physical qualification.

After both firmware acknowledgments, the group's RX routing table is
derived from the selected WMI PHY hardware-link IDs, not firmware pdev
numbers or WSI indices. Each supported Wave 7 member contributes one
host pdev (index zero); duplicate or out-of-range link IDs fault the
group rather than silently overwrite the origin table. The original
RXDMA refill cursor, SW2WBM link-return ring and idle banks transfer
into retained per-origin slots. After every physical member contributes,
the WLFW group installs the single shared RX pool using the same cookie
directory, routing index and refill debt as runtime NAPI. Startup fills
the ring to its usable capacity in bounded 128-buffer passes, with a
five-second native allocation retry budget; no LMAC setup or upper-layer
runtime assembly is authorized before the full group is primed.

UMAC worker claims and the shared LMAC write-pointer owner survive across
startup passes. The native HIF now assembles the original TCL, TX completion,
REO command/status/exception/destination, RX release, reinjection and monitor
workers into a retained local runtime. All claims remain reachable on partial
failure; the worker inventory and temporary refill batches use heap-backed
storage, not by-value stack handoffs. The group pool supplies the original
origin RX/link/idle owners. All members bind their local workers, prime monitor
buffers and register masked NAPI IRQs before any LMAC command is published.
All five LMAC commands advance on successful CE publication, not a firmware
acknowledgment. All members complete that sequence before any NAPI gate opens.
Each gate atomically queues every active group's initial snapshot while its
physical vectors remain masked; a shared vector rearms only after every
associated group finishes. Only after every member enables NAPI may the
upper-layer runtime callback access the live HIF/controller/radio/lookup.
This establishes concrete native ownership and startup ordering, not physical
packet or firmware qualification.

Recovery closes group and local admission, masks and joins the original
runtime, drains device-local packet/command/monitor owners and then shared
origins, and releases coherent storage and IRQ registrations only with the
group fence. Unclaimed storage and the WRP owner remain with HIF throughout.
No independently captured runtime or pool snapshot is accepted. A newly
admitted TX, REO or NAPI operation requires both local and group admission;
already admitted work retains its ownership until retirement.

Monitor DMA follows backports `dp_mon.c`, `wifi7/dp_mon.c` and
`wifi7/hal_desc.h`: the 16-byte source contains a 40-bit address and an
independent 18-bit buffer ID (not an SPT cookie). Both supported profiles
have one active pdev and one RXDMA monitor ring; the extra logical mask
indices do not represent allocated RX rings, and the reference TX monitor
branch is inactive for these rxdma1 profiles. The native worker rotates
through three times the source entry count in ID storage and bounds live
pages to usable source capacity. Source descriptor consumption alone does
not retire its page. Only a terminal destination record, an embedded capture reference, or a
matching physical fence transfers the original page. Empty records never claim a
cookie. Full and PPDU-end records expose only the synchronized, validated
status extent; flush/truncated records notify the consumer without data.
Unlike an unconditional refill per destination record, supply debt tracks
actual returned owners. Separate finite descriptor and PPDU budgets bound
NAPI work even with empty or continued status fragments. The worker refreshes
the remote head once after draining a snapshot to catch late arrivals.
The status stream uses the original 64-bit HAL header (9-bit tag, 12-bit
length, 6-bit user) with eight-byte alignment. PPDU_END is special: its
declared length covers subsequent PHY TLVs, but the physical classification
overview is four bytes. The entire valid fragment is checked before
interpretation; unknown TLVs remain available. DUMMY ends a buffer, while
tag zero, STATUS_DONE or a terminal descriptor ends a PPDU. The cursor
retains a PPDU across polls and explicitly discards replaced, flushed or
truncated PPDUs. This follows `wifi7/dp_mon.c` and the wire definitions in
`hal.h` and `wifi7/hal_rx.h`.
The original `HAL_MON_BUF_ADDR` TLV is a second terminal ownership path:
`ath12k_dp_mon_parse_status_buf` retires its cookie from the same monitor
ID inventory and uses the reported DMA length plus the five-byte monitor
length adjustment (the reference raw packet pull offset is eight bytes).
The native worker resolves each checked reference only after
returning the copied destination slots, synchronizes its original page,
and retains the original owner in the preallocated MPDU assembler. Duplicate references cannot claim either a returned status
page or a previously returned capture page. A consumer fault after batch
release poisons the epoch and prohibits further publication; remaining
unreturned pages stay with the original pool until the physical fence.
Flushed/truncated status buffers are not interpreted as capture ownership
evidence. The source ring live-page bound remains the usable ring capacity,
rather than allowing speculative growth into the larger cookie namespace.
The assembler retains scatter-backed capture owners through PPDU completion.
MPDU_START decodes the original peer/device, PHY PPDU ID and length from
the declared info2 field (the C consumer reads its length mask from info1).
MSDU_END uses the original decap format and seven hardware error bits from
wifi7/hal_rx_desc.h; errors accumulate per MPDU, including failed FCS.
Capture references and MSDU records are independent ordered streams within
the MPDU; each MSDU record retains its position relative to capture references.
Mixed decap formats are retained rather than coerced to one format.
The eight-byte capture prefix is excluded from borrowed payload slices.
Truncated or incomplete MPDUs are discarded without losing other valid
MPDUs; PPDU flush, truncation and replacement release all retained owners.
Segment, MPDU and MSDU-record storage each use one source-ring entry count;
exhaustion is reported and drops the affected MPDU, never leaking its DMA
owner. No packet copying or allocation is required in the NAPI assembly
path. The sink receives complete original scatter captures, not fabricated
802.11 frames for hardware-decapped payloads.
The raw-capture sink now receives a native radiotap prefix generated
synchronously from the same completed PPDU and its matching hardware user.
The shared IEEE 802.11 radiotap encoder handles relative alignment, zero
padding, checked 16-bit lengths, legacy rate, HT MCS, VHT, HE/HE-MU,
A-MPDU status and variable-sized EHT/U-SIG TLVs. Capture bodies remain
borrowed instead of being interpreted as ordinary data RX; corrupt frames
remain observable.
ath12k translates the actual L-SIG rate code, per-user PHY, channel number
with frequency-qualified band, timing and original error flags. RSSI
calibration and FCS extent convention are explicit radio-local sink policy;
unknown FCS provenance returns a typed output error alongside the original
scatter capture. The native-Wi-Fi path uses the original full MPDU-start
status (validity word at 44, routing at 48, classification at 52 and MAC
fields at 56..92), cross-checked against the generated QCN9224 RX MPDU
info and full QCN9274-family C descriptor. The eight-byte DMA prefix is
not a normal RX descriptor. A qualified native layout can restore the
original three-/four-address, QoS and HT-control header, including headers
split across capture pages. Body and retained FCS remain borrowed. Length,
per-field validity, original captured header, MSDU boundaries and transform
flags must agree. Protected, fragmented, aggregated, VLAN-transformed and
Ethernet-decapped captures remain in their original representation; no
invented FCS, padding or crypto fields. Layout/FCS policy defaults to
unqualified until measured on hardware. The differential oracle exercises
all 512 header validity masks for 12 data header layouts (6144 cases).
Linux monitor skb delivery binds the exact live VDEV incarnation and
successful HTT capture publication, plus a separate monotonically unique
host netdev binding. Pending filter or VDEV transitions temporarily
suppress admission; cancellation restores the previous route, whereas a
successful owner VDEV transition invalidates it even if the VDEV returns
to Up. Individual and batched CE publication share this behavior. An
incomplete PPDU stores only the binding identity, not a netdev reference.
A registered/running radiotap netdev is retained under RTNL; close and
drain the exact binding before stopping/unregistering. The radio recovery
path drains the binding after host NAPI admission closes.

The payload staging layout emits original indexed spans and exact offsets.
Radiotap and at most 36 raw MAC prefix bytes (or the restored MAC header)
are linear; remaining bytes attach independent page-pool references to the
actual synchronized owner. If the fragment capacity is exceeded, private
page-backed frag-list children preserve every span without linearization.
Staged skbs reach Linux only after assembly releases the original page
borrows, with the original capture activation revalidated. The C boundary
sets native mac80211 monitor metadata rather than Ethernet type translation.
Per-PPDU network results distinguish no route, unqualified capture,
staging failure, route loss, stack rejection and successful delivery.
The pure layout regression checks 40 capacities and 321 prefix lengths
(12,840 combinations), plus all reconstructed header split cases.

The U-SIG mapping preserves both 320 MHz placements, observed validate
and disregard bits, and converts hardware integrity-pass to BAD_USIG_CRC
with the correct polarity. It uses all six TB disregard bits, correcting the
five-bit mask in the pinned kernel header (see
https://radiotap.org/fields/U-SIG.html). Undefined PHY versions or UL/DL
and compression-mode combinations retain common metadata only.
EHT-SIG fragments are accumulated per hardware user up to the original
128-byte bound, retaining the raw bytes and decoding after U-SIG is known.
The decoder distinguishes sounding, compressed single-user, MU-MIMO and
OFDMA layouts. Common fields survive cross-user reconciliation only when
consistent. The selected MPDU user is independently corroborated against
PHY metadata before reporting STA-ID and user encoding. RU/MRU size and
index are separately qualified; all 28 documented composite allocations
are decoded without summing enum codes. Unknown layouts remain raw.
The pinned NDP NSS mask overlaps the LTF field; the non-overlapping on-air
layout is used, pending hardware confirmation. EHT LTF count-known is not
inferred from a known LTF size. HE-SIG-A distinguishes normal SU, extended-range SU, downlink MU and
uplink trigger-based formats. Independent SIG-B2 words retain per-user
identity, coding and optional generated user-order/channel metadata;
STA-ID is emitted only after integrity and per-user PHY corroboration.
HE-MU SIG-B symbol/user counts retain their original zero-based encoding.
The QCN9224 generated v1/v2 headers independently correct the original C
MU UL/DL bit (0, not 1) and B2 MU NSTS (bits 28..30, not 29..31).
See Qualcomm's [generated header reference](https://android.googlesource.com/kernel/google-modules/wlan/qcom/wcn6740/wlan/+/05544565496f121bc1ecbf35b55b3b3e1b055022/fw-api/hw/qcn9224/).
The HE-SIG-A SU extended flag is integrity-qualified; the older detailed
QCA6490 header describes ER bandwidth and GI/LTF semantics. Common
HE-MU bandwidth, puncturing and SIG-B fields are independent of the
captured user's RU size/offset. HE-SIG-B1 records have no positional
metadata, so only agreed 20 MHz allocations are emitted. Wider B1 words
remain available in telemetry without fabricated channel placement.
Current radiotap HE reserves TB data6 bits 5..7, despite older Linux
definitions. The monitor oracle checks 4096 HE-MU vectors using the
original masks and independently verified UL/DL correction. Physical monitor capture qualification, transformed-body reconstruction where evidence permits, board regulatory integration, firmware regulatory programming, ordered VDEV ingress drainage, and hardware FCS/RSSI qualification remain integration gates. `scripts/monitor-parity.sh` extracts the original
descriptor structures, masks and capture extent definitions from pinned
backports-7.2 and compares 102,400 vectors plus 64 embedded references.
Firmware does not provide an ID generation, so rotation reduces immediate
reuse but cannot itself distinguish arbitrary delayed duplicate IDs.

The monitor telemetry decoder handles PPDU start, combined RSSI, end timing,
common PHY, legacy L-SIG, HE-SIG-A, EHT U-SIG, per-user PHY and terminal user statistics using the original
Wave 7 HAL structures. Each six-bit user index retains independent counters,
validity-qualified header fields, extended FCS bitmaps and per-80 MHz RU
allocations. Extended records may arrive before the base record. Completed
reports are keyed by the full descriptor PPDU identity; narrower PHY
identities, raw hardware peer IDs, RSSI and bandwidth codes are not resolved
host metadata. User storage is allocated before ring binding, not on the
NAPI stack. Malformed or contradictory telemetry suppresses only that
report without preventing retirement of embedded capture cookies.
The monitor oracle additionally compares 256 patterns across seven original
telemetry structures (1,792 records), plus 256 MPDU/MSDU pattern pairs
and the embedded capture flags and prefix offset. A further 16,384 U-SIG
patterns compare the original HAL and radiotap masks with spec-correct
TB disregard width, validation bits and integrity polarity.

`dp_hw` requires the QMI-provided CMEM aperture and exact WMI hardware plan
before programming cookie-conversion registers and four REO destination rings.
The register and interrupt values follow `wifi7/hal.c`, `wifi7/hal_qcn9274.c`,
`dp.c` and the Wave 7 patch 733 WBM conversion mask (release rings 0–3 and 5).
The REO ring allocations each hold 2,048 32-byte descriptors, and use slots
1–4 of the shared RDP table. Tests compare the register trace for both chips
and inject every initialization failure. A successful initialization witness
is required for WMI INIT, not just an encoded command. The separate copy-cache publication below populates the PPT/SPT tables;
these witnesses alone do not establish operational DMA.

`dp_lmac` uses the exact firmware-managed RX ring configuration from
`dp.c`, `dp_rx.c`, `wifi7/dp_rx.c` and `wifi7/hal_qcn9274.c`, including
the default monitor destination count of 8,092 (not rounded to 8,192).
HAL IDs 160, 168 and 184 select the refill, monitor buffer and monitor
destination. The RDP slot is the HAL ID; the WRP slot is ID minus 160.
The compact RX selection subscribes to MPDU_START, RX_PACKET and MSDU_END,
with 48-byte MSDU-end and 80-byte MPDU-start layouts. The five HTT commands
advance on successful CE publication, not an imaginary firmware ACK.
Tests cover all three memory profiles on both chips, initialization and
publication failures, retries, and stale or duplicate worker bindings.

The fifth LMAC command selects the default status filter after publishing the
monitor destination ring. Runtime HTT RX selection changes are independent
CE reservations: status-only, full capture owned by the exact up monitor VDEV
incarnation, or globally disabled. The original filter pass/monitor other
subtype masks, full destination TLVs, 2048-byte DMA extent, capture lengths,
drop threshold and packet TLV offset are encoded independently of the compact
data RX selection. No generic HTT service request can bypass ownership of
version, ring setup or filter commands. A failed publication preserves the
previous filter; exact cancellation cannot revive a faulted transport. VDEV
state and kind are checked again at CE publication, and deletion of the
capture owner requires reverting the filter first. Unrelated WMI/HTT ingress
remains enabled during a pending runtime change. Published filter intent is
not an ACK or a DMA fence: late monitor completions still retire the original
buffers, and disable does not authorize resetting monitor DMA ownership.
The HTT oracle also invokes the original default-status and monitor-mode
constructors for 48 mode publications across three MAC IDs and four swap
combinations.

The monitor control session reserves the sole monitor incarnation per radio
before CREATE, retaining it until deletion and dependent ingress/peer drain.
It drives the published VDEV state, rather than maintaining a second firmware
phase. Opening orders CREATE, typed TX encapsulation, RX decapsulation, NSS
and RTS parameters, START acknowledgment, UP, capture-filter publication and
exact-activation netdev binding. Parameter publication uses the existing
WMI reservation and CE transaction; cancellation and failed doorbells leave
the committed values unchanged. Framing is derived from acknowledged radio
initialization; channel and stream choices come from the regulatory owner.
Changing a committed parameter invalidates the prior capture route and the
session re-establishes the requested configuration before reactivation.
Closing cancels an unpublished opening command, waits for an already
published response, closes and drains host delivery, then orders STOP,
DOWN, owner-conditional status restoration, DELETE and dependent drain.
The kernel process-context owner retains mapped and unmapped retirement
tokens, polls without waiting under RTNL or the HIF mutex, and uses the
original five-second VDEV response timeout with exact-ticket revalidation.
Credit exhaustion is retryable. A timeout requires fenced recovery, not
speculative deletion. Channel changes retain the exact VDEV incarnation:
the last accepted START/RESTART profile is committed only on its matching
successful response, and cleared by STOP, deletion, start failure or timeout.
Retuning immediately revokes the host binding, cancels superseded unpublished
commands, and waits for published responses. A changed channel profile orders
STOP/response, DOWN, status restoration, START/response, UP, capture and new
binding; an NSS-only change repairs the parameter without restarting the
channel. This follows the stop/start monitor retune sequence in the original
ath12k mac.c. A repeated request for the original channel cannot revive a
closed binding. The accepted profile is command evidence, not an RF
measurement or a hardware ingress fence. The registered monitor radio
consumes the selected firmware PHY's
separate band ranges and chain masks, and derives its local MAC and
creation stream counts from Unified Ready. Linux cfg80211 authorization
remains independent of firmware frequency bounds.


The shared Linux netdev bridge now registers the receive-only monitor role
on the original wiphy (radiotap type, no Ethernet header translation, no
unqualified injection). The process-context owner retains the original
registration Arc, HIF and control session. Administrative open queues
configuration rather than asserting readiness; carrier follows the exact
capture binding. Stop immediately closes the host binding and schedules
firmware teardown without joining work under RTNL. Reopen is blocked until
the old VDEV is retired. A unique HTC wake registration notifies the
monitor worker on VDEV/filter transitions, responses and faults. Active
capture has no polling timer; CE/credit backpressure retries are bounded,
and the actual response deadline is used. Work scheduled by the worker
cannot postpone an earlier raced interrupt wakeup. Ordered dependent
ingress drain is explicitly requested and only the exact completion can
authorize release. Recovery closes scheduling before HIF shutdown, joins
outside RTNL, consumes an exact HIF-drained witness before retiring the
unpublished session, then unregisters before platform release. The
native monitor-wiphy owner retains the original registered wiphy and
radiotap child together through recovery, and obtains their physical
parent and MAC from the original HIF and Unified Ready. The shared
cfg80211 bridge advertises monitor mode with the channel operation
and no scan operation on a monitor-only radio. It validates contiguous
20/40/80/160/320 MHz chandefs (320 MHz only in 6 GHz), copies channel
geometry and the minimum power/gain limits plus passive/radar flags
across all occupied 20 MHz subchannels, and converts the authorized
request using the original ath12k monitor EHT mode table. Discontiguous
and punctured requests are not silently reduced. The per-band firmware
range and sparse chain masks are retained separately; the original
maximum bandwidth selector is retained raw, not guessed as MHz.
An administrative open without authorization allocates no VDEV.
Regulatory updates revoke capture immediately, then revalidate cached
value-only geometry under cfg80211's lock. Valid geometry is reauthorized
using the current power and flags; an invalid channel remains paused,
with STOP/DOWN/status restoration and no VDEV deletion. Recovery
joins the endpoint and closes the wiphy callbacks, drains the original
HIF, unregisters the child, then frees its wiphy. The platform supplies
independent board channel restrictions and EHT policy, rather than a
fabricated PHY capability table. Ordered VDEV ingress drainage and physical RF/DMA qualification remain separate.

### ath12k boot-derived PHY profile

The original selected full 59-word MAC/PHY record and matching EXT2 EHT
record remain owned by WMI discovery, separate from the copied INIT plan.
The native frontend obtains these capabilities only after Unified Ready
and validates the exact boot/radio identity. IPQ5332 and QCN6432 both use
per-radio capability records (`single_pdev_only = false`); no unrelated
mode's 320 MHz bit is merged. EHT requires firmware service 289 and
board policy, with an exact matching EXT2 record. VHT/HE require services
8/98. The physical band profile maps firmware HT/VHT flags, HE/EHT MAC
and PHY words, MCS/NSS and PPE threshold encodings; it retains asymmetric
sparse TX/RX chains and derives compact logical NSS maps independently
for TX and RX, including the supported half/one 160 MHz ratios. Unsupported
ratio selectors cannot advertise HE160. The original C uses the TX mask
for RX160 and clips shifted sparse masks; the Rust profile counts
physical chains independently rather than copying those defects.
Contiguous 160 capability survives removing 80+80, and 320 is limited to
6 GHz. Channel numbers and legacy rates follow the original inventory.
The profile intersects the independent board channel list, then the
shared Linux wiphy/regulatory validation; current DFS region qualifies
5.9 GHz admission (firmware service 247 or a known non-FCC region).
The monitor policy advertises no station/AP/scan operation.
`scripts/ath12k-profile-parity.sh` extracts and compiles the hash-pinned
original C tables and HE/EHT PPE functions; 102 channels, 12 rates and
368 NSS/RU combinations match byte-for-byte. The platform supplies the
actual board channel power/flags and EHT enable policy; no RF power is
inferred from the capability range. Country change firmware programming
remains independent of this host profile.

### ath12k regulatory WMI wire and ingress

`wmi_regulatory` implements SET_CURRENT_COUNTRY (0x3a001),
SET_INIT_COUNTRY (0x3a004), REG_CHAN_LIST_CC_EXT (0x3a003), and
SCAN_CHAN_LIST (0x3003) from the pinned `wmi.h` and `wmi.c`. Country
selectors retain the original physical radio identifier. The extended event
validates the 78-word fixed record and all nested rules before exposing
any rule set. It preserves eleven independent groups: 2/5 GHz, three
6 GHz AP power classes, and two client classes for each AP class. Fixed
header group order differs from wire rule order; reserved client slots
are not accepted as supported groups. Duplicated 6 GHz rules in the 5 GHz
list are removed by frequency, rather than assuming they form a suffix.
PSD, flags, bandwidth and domain selectors retain their original meaning
and representation. Failed country responses may carry no rules.

The scan-list encoder validates the complete caller-qualified inventory
before constructing replace/append batches, each bounded by negotiated
message capacity and the firmware limit of 58 channels. It preserves the
reference's unusual ARRAY_STRUCT length (four bytes shorter than the
physical nested records). It does not interpret CE completion as an
acknowledgment of RF programming. The extended event now has typed
primary-WMI ingress, including before Unified Ready; validated event
metadata and the original payload extent reach the protocol consumer
without allocating a large rule array under the ingress lock. Other
WMI services cannot impersonate the original radio's regulatory ingress.
The original C differential covers country commands, scan-list batching
and regulatory rule decoding. The boot owner retains the validated rule
inventory with an exact radio and revision identity. Host policy revisions
revoke capture admission immediately; an unpublished country reservation
can be cancelled, while a published request must receive its correlated
response before a replacement proceeds. An ambiguous response or timeout
faults the original epoch. Scan-list reservations retain the exact host,
firmware and program identities; publication advances the immutable list
only after the CE doorbell, with bounded message and credit capacity.
All batches must publish before START, UP or capture activation is admitted.
Publication does not imply a firmware acknowledgment or hardware fence.

The native monitor worker intersects Linux regulatory and board limits
with firmware rule coverage, bandwidth, power, PSD, antenna gain, DFS
and passive restrictions, using the explicit 6 GHz power class rather
than unioning classes. Only explicit user country notifications send
INIT_COUNTRY; other Linux regulatory hints qualify the existing firmware
inventory. The shared wiphy bridge is not a self-managed regulatory
presentation. A policy change pauses the monitor through STOP/DOWN and
status restoration before publishing the replacement list, then rechecks
every occupied subchannel and chooses the actual allowed PHY generation
before resuming the retained VDEV. Missing or empty qualified inventories
leave capture blocked. Other transmit, CAC and scan-offload producers
still need their own regulatory admission and drainage integration.

LMAC worker bindings own the descriptor allocation and retain both
coherent pointer tables. Each host pointer slot has a single writer.
`hal.c`'s `ath12k_hal_srng_access_end` defines the publication boundary:
source uses dma_wmb followed by WRITE_ONCE of the head, destination uses
dma_mb followed by WRITE_ONCE of the tail. The kernel probe exposes those
narrow operations; allocation retirement requires a matching quiescence
fence and the last worker reference. Kernel compilation and real hardware
qualification are separate from the hosted native tests.

### Group copy-cache conversion tables

`cookie_hw` follows backports 7.2 `dp.c` (ath12k_dp_cc_init,
ath12k_dp_cc_desc_init, ath12k_dp_cmem_init, ath12k_dp_partner_cc_init),
`dp.h`, `core.c` and Wave 7 patches 702 and 720. The default profile
allocates 256 local TX SPT pages (four pools of 64) and 24 RX pages.
Both reduced profiles allocate 128 TX pages (four pools of 32) and 12 RX
pages. Each SPT is exactly 4 KiB with 512 eight-byte numeric descriptor
identities; the CMEM PPT entries hold the DMA page address shifted by 12.
The native group planner reserves the largest local TX prefix and then
assigns disjoint RX ranges in inventory order. Homogeneous groups match
the original device-index formula; heterogeneous groups avoid its
overlap risk. Each destination radio receives its own TX mappings and all
group RX mappings, with explicit per-device DMA views of the same backing
pages. Preflight rejects stale devices, wrong page slots, missing peer
views, overlapping DMA regions and ambiguous numeric identity ranges.

The adapter fills all SPTs, orders coherent DMA publication, and only then
writes the PPTs. For QCN6432 the exclusive dynamic CMEM selector owner
attaches to the existing BAR setup, preserving the fixed CE and UMAC
windows. MMIO access errors and selector readback failures stop the
transaction, with no successful group witness. IPQ5332 uses checked direct
register offsets. The platform retains all armed allocations and partner
DMA mappings through the group fence. Tests exercise profile combinations,
exact local/partner programming and failure boundaries, selector access
errors and alias rejection. Actual partner DMA mapping acquisition and
hardware startup orchestration remain platform integration work.

### REO queue lookup and owned datapath allocations

`reo_lookup` binds the link and MLD queue-reference tables to the discovered
boot and radio plan. Backports 7.2 `ath12k/dp.h`, `wifi7/dp_rx.c`,
`wifi7/hal.c`, `wifi7/hal_rx.c` and `wifi7/hal_qcn9274.c` supply the
2,048-peer × 17-TID × 8-byte layout and register offsets. Wave 7 patch
730 enables the same protocol on IPQ5332 as QCN6432 (including the missing
control/max-peer registers), so both resource configurations advertise
QREF support. The original C WMI INIT parity harness applies that capability
and compares 1,152 distinct commands, rather than duplicating identical
chip profiles. Queue-reference updates follow patches 745/746's ordered
coherent write and shared-cache invalidation; host identity additionally
includes the allocation serial, not just its DMA address. The native owner
programs the maximum peer ID to 2,047 to match the actual allocated extent
instead of the reference's 8,191 value. This deliberate register difference
requires actual target qualification. Both 272 KiB coherent tables are
allocated before arming DMA; identity metadata is CPU-only. An uncertain
update faults lookup admission, retains the queue owner and requires group
quiescence before resources can be released. WMI INIT requires the live,
matching lookup and idle-list witnesses. `dp_resources` includes the lookup
allocations in its profile-specific coherent allocation budget. Packet
buffers, SPT pages, shared RDP and CPU-only owner metadata are separate.

### Immutable SPT RAM and device DMA views

The original `ath12k/dp.c` allocates 4 KiB coherent SPT pages and writes
the owner's DMA handle into each partner's CMEM. This assumes identical
DMA translation. The native implementation instead allocates ordinary RAM,
fills all 512 little-endian numeric descriptor identities once, and maps the
immutable page separately on every actual DMA device with `DMA_TO_DEVICE`.
TX pages map only to their source; RX pages map to all group members.
This avoids the coherent-memory-to-streaming alias hazards explicitly
documented in Linux 6.18 `kernel/dma/mapping.c` above
`dma_get_sgtable_attrs`. Mappings are checked for exact 4 KiB extent and
alignment, and each map's own handle is used for the target PPT entry.
A DMA API bounce view, if used, is valid because the contents never change.
The native acquisition transaction releases every successful mapping before
freeing RAM on any prepublication failure. After arming, all mappings remain
owned until every physical producer is fenced. The publication witness is
owned by the mapping group rather than borrowing setup-stack metadata.
All 1024 PPT entries per radio are rewritten, including zero for unused
slots, eliminating stale addresses outside a new profile after recovery.
The actual Wave 7 target mapping and hardware cookie-conversion behavior
remain target qualification items.

## Qualcomm VDEV command oracle

`scripts/wmi-vdev-parity.sh` accepts the pinned backports archive, scratch
and Cargo target directories, and the configured compiler command. It extracts
original ath12k WMI command builders and compares 5,808 serialized commands
(528 parameter sets across create, start, up, restart, down, stop, delete and
four typed parameter commands).
The inputs exercise radio IDs, interface types, SSIDs, stream counts, MBSSID,
MLO partner arrays, puncturing and HE/EHT channel-center transformations.
The Rust lifecycle tests separately cover ownership, completion correlation,
monitor ordering, cancellation, timeout and malformed event handling.

## Qualcomm peer lifetime command oracle

`scripts/wmi-peer-parity.sh` extracts the original peer create/delete builders,
command/event enumerations, and event structures from the pinned backports
archive. It compares all 256 wire VDEV values, three peer types and both MLO
flags (3,072 commands and 3,072 fixed completion records). The Rust decoder
checks the address-qualified deletion and association events independently.
The host lifecycle tests cover independent HTT unmap and WMI delete response
ordering, publication rollback, cancellation, stale reservations and reset
proof. Neither event embeds a host incarnation: ordered ingress and dependent
owner drain are mandatory before firmware ID reuse.


### MT7925 boot-derived wiphy profile

`crates/mt7925/src/profile.rs` derives per-band PHY advertisement from the
original NIC capability TLV plus explicit frontend qualifications. The
vendor capability bandwidth encoding is documented in
`include/nic_cmd_event.h` (`CAP_PHY_CAP`) and `include/wlan_lib.h` at
[MediaTek vendor WLAN revision 2ba37a3](https://github.com/riverqh/moto-6878_mediatek_kernel_modules_connectivity_wlan_core_gen4m/tree/2ba37a3a43ffe0d086b3eb51796edee5437a64f1).
It is not the channel-command bandwidth enumeration. Capability width
0/1/2/3 maps to 20/40/80/160 MHz; 4/5/6 are wider modes projected onto the
native contiguous 160 MHz ceiling. `mt7925/main.c`, `mt7925/init.c`,
`mac80211.c`, `mt76.h`, and `mt76_connac_mac.c` at the pinned mt76 revision
supply the reference feature and rate inventory. The native profile
narrows that inventory by actual width, streams, mode, role and coding
flags; reserved unused MCS/bandwidth fields and unsupported wide modes
are not advertised. The 2.4 GHz HE PPE uses two RU groups at 40 MHz,
5/6 GHz four at 160 MHz; narrower profiles generate the exact bit-packed
subset rather than copying the full-width record.

`scripts/mt7925-profile-parity.sh` hash-checks and extracts the original
C inventory and fixed-rate/PPE helpers. It compares all 101 primary
channels (frequency and power), 12 rates, 12 programmed fixed-rate
slots and 12 stock-width PPE records. Rust tests additionally exercise
896 width/stream combinations, all 16 directional coding bitmaps,
qualified roles and mode absence, and the actual firmware-backed
regulatory transition/permission matrix. The C harness suppresses the
original signed/unsigned loop comparison warning only; it does not edit
the extracted functions.

## Transmit Block Ack state and action oracle

`scripts/tx-ba-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the original ADDBA/DELBA action constructors, extension handling,
TX BA start/ready/operational/stop callbacks and both timer callbacks from
backports 7.2 `net/mac80211/agg-tx.c`, `agg-rx.c` and `ht.c`. The C
harness supplies packet storage, timers, serialization and driver results,
then compares the complete action bytes, negotiated driver parameters,
stop operations and queue admission at serialized boundaries across 16,384
deterministic traces. The oracle uses canonical, in-range peer responses;
malformed responses and deliberately strengthened lifetime invariants are
covered by native tests. It does not emulate firmware or kernel scheduling.

A per-link/TID native session retains a unique link lifetime and monotonic
negotiation generation. The original on-air eight-bit token can wrap and
is not sufficient to distinguish arbitrarily delayed wire frames. Peer
identity, authenticated management dispatch and actual producer drainage
remain adapter obligations. Host BA uses the existing TXQ owner; admission
is closed before sampling the next sequence or withdrawing an active
agreement, and the same FIFO is resumed only after the driver acknowledges
enable/stop. The device owns aggregate construction, retry and actual
sequence-window enforcement. Destroy escalates ordinary stop to flush and
never reopens the queue. An old continue callback cannot complete a flush.
There is no timer-based assumption of driver quiescence. Setup watchdogs
bound driver readiness and enable waits separately from the one-second
peer response timer. Inactivity starts when the driver becomes operational;
unlike the C path, malformed or unrelated responses cannot change live
A-MSDU eligibility. Effective windows are bounded by protocol and hardware.

The original MT7925 `mt7925_ampdu_action` returns immediate start, programs
TX BA with `mt7925_mcu_uni_tx_ba` at operational/stop and calls the stop
callback for STOP_CONT; flush completion requires actual teardown evidence.
The original ath12k MAC advertises TX_AMPDU_SETUP_IN_HW and rejects host TX
BA operations. Its firmware-owned path must not issue host ADDBA/DELBA or
duplicate firmware aggregate state. RX BA remains independent.

## Native nl80211 request dispatch

The typed dispatcher follows the command handlers in pinned backports 7.2
`net/wireless/nl80211.c`; structural attribute validation remains in the
original native schema decoder. Privilege checks precede payload validation.
Interface selection and asynchronous reservations use namespace-qualified
registration, activation, connection, socket, link and key incarnations,
rather than recyclable ifindices, port IDs, link numbers or MAC addresses.

The dispatcher reserves the existing inventory, regulatory, scan, MLME, AP,
key and endpoint owners under the caller's serialization boundary. The
platform supplies allocated resources and qualified hardware capabilities,
executes the returned work outside that lock, and reports original operation
identities at completion. Reply encoders expose only actual owner state.
Multipart dump continuations retain the exact record and section cursor;
scan completion retains its original request until terminal delivery or
definitive destination loss. No key material is returned in GET_KEY.

`scripts/dispatch-parity.sh` extracts the unmodified key index, cipher and
key settings validators from pinned backports 7.2 `net/wireless/util.c`.
The oracle covers 142,560 combinations of capabilities, cipher, key index,
pairwise scope, installation mode, material length and sequence length and
compares Linux errno values. Native integration transcripts independently
exercise discovery, scan cancellation/delivery, namespace and privilege
boundaries, stale registrations, BSS holds/expiry, key transactions, AP
channel validation, endpoint ownership, and interrupted multipart encoding.
This oracle is not a full kernel socket or radio simulation. The generic
netlink transport and hardware-specific runtime composition remain separate
integration steps; only actually supported operations may be advertised.
## Software security provider and framing oracle

`scripts/crypto-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the original CCMP/GCMP authenticated header and nonce construction
from backports 7.2 `net/mac80211/wpa.c` and both TKIP mixing phases and the
S-box from `net/mac80211/tkip.c`, checking the pinned archive digest.
It compares 32,768 deterministic inputs per algorithm with the native
implementation, including four-address and QoS headers, SPP A-MSDU,
management address translation and packet-number boundaries.

AES, ARC4 and CRC primitives use the Linux crypto implementation, with
preallocated, per-context request and scatterlist storage. Diagnostic kernel
probes include independent OpenSSL EVP AES known answers generated by
`scripts/crypto-kat-vectors.sh`, RFC 6229 ARC4 and a CRC32 known answer.
This oracle is a development dependency only. Host ownership tests exercise
failed authentication and stale key/link evidence; neither those tests nor
the framing comparison proves runtime kernel-provider or hardware parity.

Software TX ownership is exclusive for the entire temporal-key lifetime;
a firmware-owned generator must not share that key's nonce space. The
adapter owns ordering of reserved batches on each traffic flow, retains
ciphertext for retries, discards rejected plaintext owners and drains users
before key replacement. RX uses the existing replay authority and commits
only after authenticated MPDU or complete TKIP Michael validation. Firmware
offload evidence still follows the separate, qualified driver contracts.

### Allocation-owning BSS cache and hidden beacon grouping

The native BSS cache owns its caller-allocated storage container (array,
kernel allocation or test vector). The slot index is only an acceleration
hint inside an identity also qualified by the original wiphy and monotonic
serial. Closing stops observations and new holds; release and drain return
original frame owners. The non-copy Counters returned by into_empty retain
the serial and dump generation if storage is reallocated for the same wiphy.

Pinned backports 7.2 net/wireless/scan.c is the reference for BSS identity,
hidden-beacon combination, eviction and expiry. A hidden beacon retains its
own record and original frame; distinct probe responses share that beacon by
exact parent identity without copying IEs. Zero-length hidden SSID takes
precedence over matching-length zero-filled SSID for a new probe; existing
parent relationships do not change. Parent removal is prohibited while any
published child exists, including association-held children. Both arrival
orders are supported. Named probe IEs stay preferred; the last accepted
capability, beacon interval and observation metadata are separate fields.
The 30-second expiry boundary is inclusive, with wrapping monotonic time.

`scripts/bss-parity.sh` extracts cmp_bss, cfg80211_combine_bsses,
__cfg80211_unlink_bss, cfg80211_bss_expire_oldest and __cfg80211_bss_expire
from the verified backports archive. The reference adapter supplies
userspace list/RCU/allocation bookkeeping and compares 40,032 actual Rust
cache decisions across missing/hidden/named SSID lengths, address/channel
matching, both arrival orders, pressure, holds, expiry and wraparound.
Focused tests additionally check original buffer pointers and returned
ownership, reallocation, stale identities and failed admissions. This is
not derived MBSSID/MLD profile discovery; only actually observed frame
owners are admitted by this cache.

### Multiple-BSSID profile reconstruction

`ieee80211::discovery::mbssid` borrows the actual beacon/probe observation,
iterates profile starts, joins continued subelements across Multiple-BSSID
IEs, and materializes inherited IEs into independently owned caller scratch.
It does not fabricate a received frame. Derived identity contains the
transmitted BSSID, calculated nontransmitted BSSID, maximum indicator,
profile index and original subelement offset. The fixed capability is
the nontransmitted capability; the original observation retains timing
and transmitter metadata. Explicit support policy distinguishes disabled,
HE-only and enabled discovery.

Pinned backports 7.2 net/wireless/scan.c supplies the reference profile
selection, continuation, inheritance, fragment-copy and MLD-ID match
semantics. The shared raw TLV parser preserves both ordinary and extension
identities; inheritance groups contiguous fragment runs, overrides all
occurrences of a matching type at the first parent position, honors valid
non-inheritance lists and retains only a matching Basic MLE from the parent.
Scratch and reconstructed IE limits are checked. Malformed profile geometry,
duplicate/invalid index, inconsistent continuation indicators, invalid
non-inheritance lists or ambiguous reconstructed SSID are rejected. Unlike
the reference's u8 local merged-length variable, complete profiles larger
than 255 bytes retain their full length.

`scripts/mbssid-parity.sh` extracts the original cfg80211 profile parser,
IE reconstruction and BSSID generation, with exact Basic MLE helpers, from
the verified backports archive. The userspace publication boundary records
generated bytes, comparing 16,384 deterministic full-advertisement
transcripts. Focused tests additionally cover long continued profiles,
original-source pointer identity, hidden SSID, malformed data and capacity
failure. This is profile decoding, not BSS cache insertion, MLD partner
discovery or hardware qualification.

### Reduced Neighbor Reports

`wireless_ieee80211::rnr::Records` checks the complete group extent before
yielding a borrowed TBTT record, supports all four field types and preserves
unknown layouts. The BSSID-bearing layouts follow the pinned
`ieee80211_tbtt_info_7_8_9` and `ieee80211_tbtt_info_ge_11` definitions.
The full TBTT MLD and MLD-only interpretations follow
`cfg802121_mld_ap_rnr_iter`; operating classes follow
`ieee80211_operating_class_to_band`. Missing BSSID information, nontransmitted
membership, disabled links and unknown channels remain explicit evidence;
the parser never grants regulatory permission or manufactures a BSS.

`find_partner` checks the entire stream instead of accepting the reference's
first match, merges compatible full/MLD-only evidence, and rejects conflicting
channel, parameter or BSSID claims. The differential harness compares the
original iterator transcript, original first-match MLD callback and all
256 operating classes, including truncated group geometry. Focused native
tests separately cover the stricter ambiguity/outer-IE checks and disabled
link flags. Run `scripts/rnr-parity.sh ARCHIVE SCRATCH TARGET COMPILER...`.

### Rate-quality evidence

The shared MAC rate-quality estimator keeps the measured attempt denominator
separate from the inferred retry-chain denominator. The latter follows the
pinned Linux `net/mac80211/rc80211_minstrel_ht.c` status-accounting branch:
try count multiplied by original aggregate length, with reported successful
MPDUs credited to the final rate. It does not infer member ACKs or individual
retry counts. `scripts/rate-quality-parity.sh` extracts and runs that original
C branch for both status layouts, including repeated rates and no-ACK and
missing-aggregate status; fixtures avoid the original 16-bit counter overflow.
The Rust estimator uses checked widened counts and independently verifies
freshness, source, measurement granularity, scope and paired byte/airtime
coverage. Host probe receipts are advisory and require explicit host rate-control
delegation; no target firmware probing support is presumed.

### SMPS and operating-mode transition ownership

`scripts/smps-parity.sh ARCHIVE SCRATCH TARGET COMPILER [ARGS...]`
extracts the pinned mac80211 HT SMPS transmit and receive switches,
nl80211 mode conversion, managed automatic policy, VHT operating-mode
handler, receive-chain context aggregation and HE OMI prepare/finalize
functions. It compares 46,935 transcript lines, including every VHT
operating-mode byte against the reference capability/current-mode cases
(the VHT oracle compares the operating-mode fields before RF clipping).
The HE comparison exercises bandwidth transition ordering, not a Linux
HE A-Control parser; Rust tests separately exhaust the normalized 12-bit
HE OM information field.

The shared authority retains distinct requested, acknowledged advertised
and applied modes, with an owner incarnation and per-operation generation.
Widen physical capacity before advertising, retain the union until an
acknowledged notification and completed TXOP where required, and narrow
only afterwards. An uncertain publication or chain completion requires a
real producer fence; a definite unsent notification can be rolled back.
Physical chain requirements are supplied by width-specific PHY profiles
rather than equating chain counts with advertised NSS.

The station mode gate consumes the live MLME association, inventory and
RF grant, existing MLD residency/conflict and directional TTLM evidence,
actual wake (including host-owned TWT service evidence), and scheduler
service constraints. Rebuild under the same serialization immediately
before publication; mode selection is not a packet or RF permit. The
adapter must supply qualified HE A-Control extraction/transmission, actual
chain programming and acknowledgement/TXOP evidence, and apply the
resulting rate/RTS/UL restrictions through the original owners. Do not
advertise unsupported capabilities based on the shared policy alone.


### Same-kernel native nl80211 client qualification (#247)

The isolated native and original-C guest modes of
`scripts/client-abi-parity.sh` now pass on the same rebuilt Linux 6.18.64
kernel image, configuration and client binaries. The exact normalized
comparison is 18/18 solicited request/reply/ACK/DONE exchanges, with 97
additional exact native PHY records. The guest kernel ring is emitted
separately after all client traces to prevent asynchronous printk from
corrupting strace byte rows. The normalizer rejects missing log framing
and malformed or incomplete hex dumps. The test does not infer a radio
association, throughput or AP success from empty-namespace client exits.
See the reproduction procedure and target-kernel gate in
`kernel/probe/README.md`.

### Production station statistics and regulatory queries

The production router handles station and regulatory multipart discovery
using original frontend peer incarnations and regulatory owner revisions.
The station membership revision is independent of traffic counters, and the
reply generation is its low 32 bits. Short appends leave the continuation
unchanged. Linux's station dump selector uses its original newest-first
wdev registration order, with an explicit WDEV constraining the PHY and
WDEV/ifindex matching alternatively. The deployed OpenWrt 7.2-21 patch
series adds exact optional unicast MAC filtering: a filtered dump invokes
the direct original peer lookup, not enumeration, and a missing peer
completes successfully with no records. Invalid MAC addresses fail EINVAL.
Unfiltered dumps still use monotonic original peer incarnations. The
patched scalar STA_INFO nest carries NLA_F_NESTED. The reference includes
WDEV in station replies and permits NAN dumps without a netdev, unlike the
older base kernel. Single station queries require an exact MAC and a netdev.
The fragmented-link flag is supported for non-MLD interfaces (aggregate-only
as in the C reference); MLD per-link record publication requires a qualified
peer link snapshot and is explicitly unsupported by the scalar owner.

Regulatory dumps ignore request attributes and enumerate the global domain
followed by actual private domains in newest-first registration order,
across namespaces as the original UAPI does. Inherited domains are not
duplicated. Single queries select the private owner or inherit the global
domain without fabricating a private owner; a self-managed frontend without
its required domain returns EINVAL. Private domain changes invalidate the
inventory discovery revision; global changes advance the global owner
revision.

`scripts/station-reply-parity.sh` extracts the patched OpenWrt C station and
rate encoder paths and compares 18,432 records across scalar validity masks,
32/64-bit counter validity, PHY rate fields, station and NAN identities,
alignment, and NEW/DEL commands. The oracle uses qualified bitrate inputs
rather than testing PHY rate arithmetic and does not exercise the optional
per-TID, association IE, or MLO detail blocks. Existing regulatory reply
parity compares 4,864 original records. The production-core guest exercises
unmodified iw station dump/get and regulatory queries using explicitly
simulated owner records bound to the guest loopback selector; it does not
measure radio traffic.

### Runtime ranging burst aggregation (#270)

The stock four-image RTT estimator uses a 31-sample cap, median
deviation gates of 105000/46330/35000/28000 ps (indexed by the smaller
width code), and in mode 2 can select the minimum of two chain means.
The native policy deliberately does not inherit these empirical constants
or select a minimum without qualification: selecting the earliest of
equally accurate noisy paths introduces negative selection bias.

The session owner supplies the exact scope, channel and session
incarnations, admitted measurement/path receipts and representative
qualified path contexts. Both fully calibrated exchanges and qualified
peer feedback use the original timestamp and uncertainty evidence.
Distinct paths of one exchange share one weight; duplicate receipts,
foreign incarnations and incompatible calibration/clock provenance cannot
inflate coverage. Per-path median/MAD, explicit deviation and coverage
gates, and cross-path agreement precede the pooled median or mean of
per-exchange medians. An independently qualified earliest-path model
instead includes its explicit selection adjustment. Empirical inlier
envelopes retain all contributing intervals and add common systematic
error only once. They are not confidence intervals; nominal-only peer
feedback cannot yield a bounded distance.

Caller-provided scratch holds all samples and reports; no runtime
allocation or vendor sample cap is necessary. A shared bounded-stack
median/MAD implementation uses insertion sort for small arrays and
iterative heapsort otherwise. The ARM64 qualification gate includes
the complete mac80211 object: the original generic unstable sort
instantiation reached 3728 bytes per frame, above the 2048-byte target
limit. Independent allocating oracle tests compare 1024 randomized
bursts, including correlated paths and shuffled input, to the native
implementation. Physical path qualification, antenna calibration and
hardware ranging performance remain the responsibility of the owner.
