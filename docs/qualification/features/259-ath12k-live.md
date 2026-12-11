# Wave7 original HTT PPDU capture (#259)

## Current checkpoint (2026-12-10)

Parent #259 requires producer qualification and live native integration; #317
already implements explicit Backports and AcerStock decoders and bounded
correlation. Do not select either by guessing from a TLV length.

The deployed stock Wave7 (OpenWrt WBE 6.18.64) exposes per-radio
`htt_stats`, `htt_stats_type`, and `htt_stats_reset` under debugfs.
A read-only lease found no PPDU tracepoint (only ath12k management lifetime)
but `ath12k_dp_htt_htc_t2h_msg_handler` and
`ath12k_htt_tlv_ppdu_stats_parse` are ftrace-filterable. The older
stock-fence experiment confirms no kprobes/fprobe/function-graph support.
The first lease was released with no router configuration changes.

Archived source at Acer
`/home/jan/build/wave7/rebase-20261127/aql-owner/source/drivers/net/wireless/ath/ath12k/dp_htt.c`
establishes the exported handler prototype (ath12k_base *, sk_buff *) and
original skb ownership: it dispatches the low message byte, passes PPDU
indications to the parser, then frees the skb. The archived source is not
by itself an exact deployed binary or producer capture. The actual live
stock core is expected to be SHA256
0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30;
the live FIT is expected to be
59e930b46ec0d0d173c91be1951fe3efc61e6c3a11816556686ad57941920e4e.
Recheck both, actual module entry instructions and stock kernel export
closure before any observer insertion. The generic #354 exact-stock
preflight is reusable; do not treat vermagic alone as an ABI proof.

## Original capture boundary

`kernel/probe/wave7_ppdu_capture.c` is a standalone diagnostic observer,
not a native production dependency. It pins the original stock ath12k
module and both original platform device bindings, filters the exact stock
HTT callback through ftrace SAVE_ARGS, then copies only complete message
0x1d skbs with skb_copy_bits. No firmware command, MMIO write, skb
ownership transfer or original completion-path change. It identifies
physical ingress separately from pdev/MAC/PPDU wire selectors:
member 0 = c000000.wifi (IPQ5332), member 1 = soc@0:wifi (QCN6432).
The experiment must retain the original binding throughout; no concurrent
driver restart/unbind/rebind is permitted.

The fixed 4 MiB buffer is preallocated; no callback allocation, no
overwriting, explicit counts of unclassifiable/rejected messages,
unknown source and capacity losses. The first open of the debugfs
reports file unregisters and joins ftrace before exposing immutable
bytes. Binding changes are reported. Do not take a capture boundary
for a terminal PPDU or assume absence of observer loss means firmware
completeness.

Wire envelope: eight bytes WRPPDU1 followed by NUL, five LE64 values
(record count, unknown source, rejected, capacity dropped, binding
changed). Then records of LE64 host boottime nanoseconds, LE32 physical
member, LE32 original skb length, and exactly that many original bytes.
No implicit padding. Host timestamp is observation time, not RF time.

`ppdu_telemetry::capture::Capture` validates the complete envelope,
extent, physical source, clock ordering, message identifier and exact
record count before exposing any original records. Firmware decoding
requires an explicitly chosen profile, independent of envelope validity.
The replay example is:
```sh
cargo run -p wireless-ath12k --example ppdu_capture -- backports CAPTURE
cargo run -p wireless-ath12k --example ppdu_capture -- acer-stock CAPTURE
```
Use campaign pinned nightly/managed cache, not a local fallback.
The example returns failure for loss, empty captures or firmware decode
errors while printing the original report metadata and TLV shapes.

## Exact deployed stock entry correction (12:40 Warsaw)

Initial ARM64 observer compiled and modpost passed against stock
Module.symvers deb03395fd135a8bc0327ab85b73c9c7886a3a33fcb9fcaed51ac5530a20814b.
The target config intentionally strips MODULE_DESCRIPTION; no unresolved
imports or module dependencies. Candidate 956611a26143431cc3e39c44ffe1b8cc4894cb7ee2a28b3a632c22aa6308f938
passed generic #354 FIT/ABI/export preflight after retry from the scoped
worktree (the first invocation from the home directory failed managed
sccache scratch-path admission). **This candidate is obsolete and was
never inserted.**

The actual router core ELF hash exactly matches the expected stock.
The file has a locally bound HTT handler symbol, but the complete
ELF relocation table confirms an ordinary export: .rela__ksymtab offsets
0xa8/0xac/0xb0 reference the handler, name and namespace. Runtime kallsyms
reports T. This is not a GPL-only export; Linux 6.18 __symbol_get only
admits GPL-only exports, so the initial symbol_get design cannot work. Exact ELF and live
observations during boot b916552d-0815-4b7b-b39b-0a49020f2117:

| Symbol | ELF offset | Live address |
| --- | --- | --- |
| ath12k module text | 0 | ffffffc0796e1ec0 |
| ath12k_ahb_probe | 0x4b0d8 | ffffffc07972cf98 |
| ath12k_ahb_remove | 0x4be08 | ffffffc07972dcc8 |
| ath12k_dp_htt_htc_t2h_msg_handler | 0x3c890 | ffffffc07971e750 |
| actual ftrace instruction | 0x3c894 | ffffffc07971e754 |

The first two entry instructions are NOPs (not BTI); original handler
loads skb data at +0xc8 and linear length via len/data_len at
+0x70/+0x74, with PPDU dispatch explicitly comparing type 0x1d.
Compile-time skb offset checks and exact original driver probe/remove
pair now constrain the observer. The independent physical preflight
also verifies module hash, original symbols and exact ftrace instruction.
No use of symbol_get or arbitrary caller-supplied address.

The new host/remote harness binds the generic exact-stock ABI receipt
to candidate digest, actual boot, wired route, stock ELF hash, live
symbols and ftrace site. It inserts only the temporary observer, freezes
the capture, unloads it on exit and compares original boot, module hash,
both stock driver bindings, committed configuration and AP info. A
short bounded interval minimizes diagnostic overhead; an empty or
lossy capture is not accepted as producer qualification. ShellCheck
passed for both scripts. The second read-only lease was released while
rebuilding; no observer has yet been inserted.

Physical receipts on Asus:
`/home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-ppdu-259-20261210`.
The original candidate must not be used; rerun preflight for the corrected
artifact and the actual current boot.

## Validation and next steps

Pinned nightly 2026-12-03, managed sccache: eight existing PPDU tests
and three capture-envelope tests passed, strict Clippy for the new
integration test and example passed. Tests include every truncation
of a complete capture, distinct physical sources with identical PPDU
numbers, malformed source/message/time/size, preserved original suffix,
explicit loss metadata and independent firmware decode rejection.
The corrected stock ARM64 module compiled, linked and passed modpost
against the archived stock kernel tree on Acer using managed sccache.
Source SHA256:
45aa9f1aeef14b4c0d7a0dfcfca04942d9854e29649be3f450aab44fde3f27ae.
Candidate SHA256:
915f50d27b52729a07f8a7cf290f3f3066ac053b9f09f3291c1ea73311fff78c.
Candidate retained as corrected.ko in the receipt directory; no
external module dependencies. Physical capture and producer qualification
remain outstanding.

## Deployed WBE consumer ABI (12:49 Warsaw)

Disassembly of the exact stock-ath12k.ko (not the archived source)
confirms that the deployed WBE consumer is structurally distinct from
the Acer vendor host consumer previously examined. The parser symbol
ath12k_htt_tlv_ppdu_stats_parse at 0x3c098 is 580 bytes. It checks and
copies these prefixes:

| Tag | Minimum bytes | Size copied | Peer selector |
| --- | ---: | ---: | --- |
| 0 common | 36 | 36 | none |
| 2 rate | 28 | 28 | LE16 at +2 |
| 6 completion | 16 | 16 | LE16 at +2 |
| 9 ACK/BA | 20 | 20 | LE16 at +4 |

All other tags are ignored by this callback. It accepts at least the
minimum length, which does not establish a producer extension contract.
The handler at 0x3ca38 through 0x3cb24 bounds the payload by linear skb
length minus 16, obtains payload length from bits 16..31, pdev from
bits 10..11 and compares the full LE32 PPDU ID at +4 without a 24-bit
mask. It invokes the TLV iterator starting at +16. These observations
support replaying the WBE capture with Backports first; actual emitted
record lengths, semantics and producer identity remain to be verified.
Do not broaden the decoder merely to match permissive legacy C
consumption. Raw disassemblies retained in the receipt directory.

Next: run corrected artifact preflight, capture
under a fresh Wave7 lease with original bindings and wired management,
unload the observer immediately, preserve capture hashes and original
configuration. Decode both original streams, qualify producer profile
and terminal/deferred response semantics, and connect only qualified
evidence to original shared peer/transport/airtime owners. The issue requires live target validation and trace replay, not a
performance baseline gate. Native producer accounting and integration
with the actual upper owner remain required before completion.

## Physical WBE producer capture (13:05 Warsaw)

The corrected module passed a fresh generic exact-stock FIT, module
shape, export and live-symbol preflight. The exclusive Wave7 lease
`lease.l4iA1ujq` admitted a ten-second original-stock capture. The
capture harness verifies the original configuration and AP identity
without comparing dynamic TX queue counters; all three remoteprocs
remained running. The observer unloaded successfully and the lease was
released. No firmware configuration change or stock driver restart.

Original receipt: `wave7-ppdu-259-20261210/passive-10s` under the
physical qualification root. Capture SHA256
a6e23f7b001f3e58dbf4b8bf5567cb0a7c35e2de00fb4b90c403b3b5727f8e46.
334 reports, zero unknown source, rejected, capacity-dropped or changed
bindings. Both physical devices use wire pdev 1, MAC 0; therefore neither
wire selector alone identifies the original physical radio.

| Physical source | Original reports | Full records | Standalone tag 20 |
| --- | ---: | ---: | ---: |
| IPQ5332 | 118 | 118 | 0 |
| QCN6432 | 216 | 98 | 118 |

All full records contain six TLVs in order 1, 2, 9, 6, 0, 5.
Actual lengths: 64, 32, 20, 88, 76, 72 bytes respectively. Tag 20
is 24 bytes. All 334 declared streams have no outside suffix.
This disproves interpreting the WBE producer as exact short Backports
structs even though its host consumer copies short prefixes. The
new explicit Wave7Wbe profile uses the observed extended lengths
and preserves unknown variants as raw bytes. Header and embedded
common and ACK/BA PPDU IDs agree in all 216 full records; full
32-bit identity is retained. The upper half of the common PHY word
is the observed RF frequency (2412 on IPQ5332, 5975 on QCN6432),
not bandwidth. The low half is retained as a raw PHY code. RU and
response interpretation are not qualified by these passive samples.
Unknown user-common/scheduler/tag 20 layouts are retained opaque.

All common records have raw frame code 15 and one user. Rate,
completion and ACK/BA peer and TID selectors agree in all 216
full records: peer 2, traffic code 18 (196 reports) or 20 (20).
Both radios report the same raw rate word 0xc0030201. QCN6432
has 98 completion OK with tried/succeeded = 1/1; IPQ5332 has 99
OK 1/1 and 19 timeout 1/0. Yet all 216 ACK/BA reports carry MPDU
and MSDU counts 1/1. This explicitly rules out treating ACK/BA
count as acknowledged original TX ownership. WBE aggregate
estimator accounting remains disabled until direct/deferred
semantics and non-overlap are physically qualified.

QCN6432 has 98 distinct full 32-bit wire IDs across 216 messages;
93 IDs recur, including a standalone tag 20 after a six-record
message with the same ID but a different report timestamp. Neither
the scheduler TLV nor a single message's end can be used as a
terminal occurrence boundary.

Three verbatim original packet fixtures (no capture host metadata
or packet payload) extracted from the original capture at byte offsets:
- IPQ5332 timeout 0x494, 392 bytes at offset 7192, SHA256
  5148eb4f1bd16101d45d55c3fa1397a6ef77639ded73c3a92a1b91504ed07eae.
- QCN6432 complete 0x20000d, 392 bytes at offset 64, SHA256
  19ef1d1ffa905a0a269a60e29d7a40732eba8e8e78a0400ca021c56d79f04e26.
- QCN6432 tag20 0x20000d, 44 bytes at offset 472, SHA256
  c1af691f5db6ee72254f3c3b7ade344480d2c50cdda19fab03c0657479a472e6.

Profile-independent Framing retains a declared payload even when
typed TLV decoding fails. The offline replay audit prints per-physical
member/PDEV/MAC TLV shape histograms, original wire ID repetition,
framing and typed errors separately, embedded ID mismatches and
inconsistent completion counts. It never interprets repeated wire
IDs as unique occurrences. Use `wave7-wbe` explicitly with the full
capture; `--details` additionally prints individual records.

Native CE5 and HTC service paths now distinguish PPDU indications
from generic HTT, retaining the exact original extent, checked
header or diagnostic framing error, and optional HTC transmit
poll pipe. The original upper protocol owner receives the CPU
packet and the original boot identity, not a borrowed DMA buffer.
Malformed optional telemetry does not bypass HTC trailer credit
processing or manufacture a completion/fault. The profile and
peer occurrence are deliberately not inferred in the transport.

## Controlled traffic capture (13:24 Warsaw)

The exclusive combined Wave7/Wyse lease admitted a temporary Wyse
association to the existing lab AP, using a clone of its existing
profile. The initial DHCP attempt timed out and restored the station;
the successful retry used duplicate-address detection and temporary
192.168.76.240/24 with source-bound ICMP, preserving wired management.
A redundant cache-backed preflight timed out; the prior passing
exact-stock preflight matched the unchanged boot and artifact, and
the capture harness freshly verified the stock ELF and live symbols.
All 120 pings succeeded. Observer unload and original AP/binding
restoration passed, temporary address/profile were removed, station
was disconnected, and the combined lease was released.

Receipt: traffic/capture/reports.bin, SHA256
931c8d81ac819821d2d9617cf3663c9311754e3f79656516b2aa3baba949baec.
146060 bytes, 587 reports (223 IPQ5332, 364 QCN6432).
Zero observer losses, binding changes, raw framing errors, typed
decode errors, outside suffixes, or foreign embedded common/ACK IDs.
The replay audit also reported no completion with succeeded > tried.
Together with the passive capture this is 921 original reports.

Unlike passive traffic, both members emitted 50 standalone tag-9
ACK/BA messages. IPQ5332 also emitted 45 messages with tag 19
(24 bytes) and no tag 9; QCN6432 emitted 42 full messages without
tag 9. One IPQ5332 message lacked tag 2. Thus neither presence of
a completion nor any fixed TLV set is a valid lifetime seal.

Cross-member candidate evidence (diagnostic only): in the passive
capture all 118 standalone QCN tag-20 header IDs occurred among
QCN common IDs. Its fourth LE32 payload word matched an IPQ common
ID exactly in 98/118 records, or after masking with 0x3ffff in
118/118. The traffic capture yielded 164/165 local header matches,
98/165 exact opposite-member word matches and 116/165 masked
matches. The mask is an observation, not a qualified wire contract:
it loses information and does not establish peer/occurrence ownership.
Tag 19 and 20 remain opaque, and no inferred terminal boundary,
cross-member deduplication, or estimator credit is enabled.

## Validation and remaining work

Final focused validation: 24 tests across HTT, PPDU decoder,
integration and capture example passed; the dedicated CE5/HTC
credit-preservation ingress test also passed. Strict Clippy passed.
The native AArch64 wireless_ath12k and ath12k_adapter_check objects
compiled through managed sccache; native-ingress-arm64.log retained.
Both full original capture files replayed using the explicit WBE
profile. Raw captures and replay receipts remain in the scoped
qualification directory, rather than copying whole captures into git.
The original native upper owner still needs a qualified producer and
terminal/deferred accounting policy; decoding and ingress routing
alone are not a completed native implementation.

## WBE extended layout and replicated ACK evidence (13:50 Warsaw)

The archived Qualcomm 2024 vendor HTT PPDU definitions
(Acer: /home/jan/build/wave7/rebase-20261127/rx-release-ring-sizing/reo-abi/vendor-htt-ppdu-stats.h,
SHA256 a906d579c8cf1f656c0f7af4a5e220d339f550aef8bb4e04a092bbe100b7697a)
match the observed extended common/user-common/rate/completion sizes
and identify tags 19 and 20 as MLO response and notification. This
supersedes the earlier candidate interpretation of tag 20 word 3:
it contains scheduler ID and command ring, not an independently
qualified cross-member PPDU identity. Scheduler coordinates may
numerically coincide with PPDU IDs; they must not be used as an
occurrence seal. Tag 5 remains hardware-specific opaque status.

WBE common timing includes CCA wait, RX wait, enqueue-to-completion,
PHY transmit duration excluding response, and 64-bit start timestamp.
User-common retains peer/VDEV/TID, flags, frame/QoS control and the
conditional delayed-BA data PPDU word. The rate extension retains
puncture pattern, extra EHT LTF and minimum-rate flags; RU format
and response validity follow the matching vendor layout. MLO records
remain independent observations, including scheduler coordinates,
partner validity, durations and reference timestamp.

All 50 distinct standalone tag-9 payloads in the controlled traffic
capture are byte-identical across the two physical ingress members.
Each has one candidate common in the capture if the candidate ID
is either exact or differs by bit 25: 20 IPQ exact, 1 QCN exact,
29 QCN bit-25 difference. All corresponding common records arrive
after the standalone ACK; peer/TID and successful MPDU count match.
This is evidence of replicated observations, not proof of a universal
ID normalization contract or permission to count both copies.
The controlled data's ACK reports 594 bytes for a 512-byte ICMP payload;
the byte field cannot be blindly treated as application throughput.

Three additional original fixtures, all from traffic/capture/reports.bin:
- IPQ data offset 84656, length 396, SHA256 beeec68b10ebbd129d887bf21fa84bcb0c7eed4025fb39dadd9c94b062130e7b.
- IPQ standalone ACK offset 84544, length 40, SHA256 81a1254bc5481c0c9e9c15c89afdae2c3579e0e5e86b33147eb8cdca99f3d8a6.
- QCN standalone ACK offset 84600, length 40, SHA256 d58c5f0459053a0040246883ad3bcce73c2e864e9b4dae07641dce5d3499a0bb.

For that IPQ data occurrence, PPDU 0x2790, peer 5, TID 0,
frame control 0x4288, successful completion 1/1, FES 330 us
and actual PHY transmit duration 149 us are decoded separately.
Tag 19 reports PPDU duration 143 us and response duration 40 us;
its self schedule is 0x2790 while common schedule is 0x39cd.
Both standalone ACK copies report sequence 45 and 594 bytes.

The exact stock ELF ath12k_mac_op_start at 0x1fd20 loads
mask 0x0e67 before calling ath12k_dp_tx_htt_h2t_ppdu_stats_req.
That function at 0x3d938 constructs H2T 0x11 with the mask at
bits 16..31 and the host-local PDEV mask at bits 9..15. This
matches the native explicit subscription encoder. The transport
now owns its enable/disable transaction and records only successful
CE publication, not firmware acknowledgement; cancellation and
failed publication retain the previous intent. The two Wave7
members have independent local indices; WMI PDEV identity is not
a host-local mask index. The discovery-only frontend does not
automatically subscribe. The native composition worker was informed
of the optional PPDU event/poll integration on issue #355.

Focused tests: 27 passed, including original replicated data fixtures
and publication/cancellation. Strict Clippy initially identified a
documentation paragraph formatting issue; corrected before checkpoint.

## Reproducible replication audit (14:05 Warsaw)

The Rust capture example now inventories byte-identical standalone
ACK patterns across independent physical members and checks both
exact and bit-25 alternative common IDs. Repeated candidate IDs
become ambiguity rather than a best-match decision. This is a
capture-wide diagnostic, not a live occurrence or accounting policy.
Original-fixture regression covers unmatched, unique and ambiguous
candidate outcomes.

Both captures replayed again: 334 + 587 reports, zero loss,
framing errors, typed errors, foreign IDs or inconsistent counts.
Controlled replay independently reproduces all 50 replicated patterns
(exactly one copy per member), 20/1 exact IPQ/QCN candidates, 0/29
bit-25 alternatives, all common reports after both copies, all
peer/TID and completion success counts matching, zero ambiguity.
Receipts: passive-10s/wbe-extended-replay.log and
traffic/capture/wbe-extended-replay.log. 28 distinct focused tests
passed across the combined suites; strict focused Clippy passed after
the documentation fix, and the changed capture example passed separately.
Actual ARM64 Kbuild of wireless_ath12k.o and ath12k_adapter_check.o
passed with the managed compiler wrapper; receipt
native-wbe-extended-arm64.log. This is a compile check, not a
new full stack-frame or physical native acceptance qualification.

## Current peer mapping and independent routing namespaces

The WBE wire header identifies PDEV 1 / MAC 0 on both physical
members. The native peer group uses host-local PDEV 0 and the WMI
radio carries an independent firmware identifier. The PPDU
assembler's key now explicitly carries the wire PDEV rather than
assuming the WMI number fits the two-bit HTT selector.

The common-anchored local inspection path resolves a selected exact
peer/TID against the existing group registry, validates the original
user-common VDEV and physical boot/radio, and retains independent
rate/completion/inline ACK observations. The transport requires
the original boot, a committed nonzero subscription and current
VDEV incarnation; the kernel controller uses group-before-ingress
serialization. Standalone ACK reports lack a common anchor and do
not resolve either duplicate to a transmitting peer. The returned
current mapping is deliberately not a historical ownership receipt:
late reports across peer-ID reuse still need a separate lifetime
contract before any estimator accounting.

16 focused decoder/integration tests passed, including the original
IPQ data report and both original replicated ACKs with peer 5 live
on both simulated native registry members. Wrong wire route/VDEV
and a peer after deletion starts are rejected. The synthetic WMI
PDEV values deliberately exceed the two-bit wire namespace.

## Shared PHY rate projection and concrete adapter codegen

The archived WBE vendor definitions and reference stock consumer
specify OFDM/CCK hardware-code order, PHY families, zero-based
NSS, GI and scheduler mode. Shared rate projection now retains
qualified fields without assigning raw puncture patterns or
unqualified RU ranges as physical placements. Explicit indexed
RU/MRU sizes use the vendor enum, not nl80211 numbering.
Width codes 6/7 remain dynamic/unknown; the vendor enum's
explicit 320 MHz code is 8 (not yet a physical 320 MHz capture).
Unknown nonlegacy GI stays absent. This does not grant host RA or
estimator accounting.

Additional original QCN EHT160 fixture from the same traffic capture:
offset 3272, length 368, SHA256
b3b7e2f0220cfbfe4feec403170cac7eaa95973820d71ec6fc186f7e747efb84.
The rate word 0x60591501 reports EHT MCS9, NSS2, 160 MHz, GI 800 ns;
the extension word 0x000100ff is retained raw, not interpreted as
a puncture mask. IPQ data fixture projects EHT MCS6/NSS1/20 MHz.
Both OFDM fixtures project 6 Mbps and no fabricated GI.

Capture replay now independently projects all 537 observed rate
records (118/98 passive IPQ/QCN, 172/149 active IPQ/QCN), zero
unprojectable, unknown width or unknown nonlegacy GI. Original
921 report decoding and replication diagnostics still pass.
Receipts: passive-10s/wbe-rate-projection.log and
traffic/capture/wbe-rate-projection.log.

The CE lifecycle regression exposed a prepared disable temporarily
hiding the committed report subscription through the general
radio-ready accessor. Inspection now uses the acknowledged radio
while the subscription accessor rejects a faulted boot; preparation
does not invalidate the original publication. 24 focused tests
passed (3 CE, 13 decoder, 5 integration, 3 capture example).

Concrete controller method references force AArch64 codegen. Final
native object build with stack-size emission passed after the lifecycle
fix. Measured frame sizes: rate projection 160 B, local resolve 576 B,
transport inspect 1152 B, controller inspect 464 B, transport prepare
416 B, controller prepare 880 B. Each new measured frame is below
2048 B. Receipts native-ppdu-peer-rate-arm64.log and
native-ppdu-peer-rate-stack.txt; this is not physical native acceptance.

Final focused verification: all 24 focused tests pass (3 CE, 13 decoder, 5 integration, 3 capture example); the last eight integration/example tests were rerun after extracting framing and registry setup helpers. Strict Clippy passed for all four targets with the pinned nightly and managed compiler cache.

## 2026-12-10 15:23 Warsaw — simultaneous original HTT and WBM TX status

Exact stock Wi-Fi7 plugin SHA256
8d1ba9898861aa194c10f86e9f798effa846c5160ac216c1d0ab22431b3a9bf3,
core SHA256 unchanged (0305f554...). The deployed
ath12k_wifi7_dp_tx_completion_handler starts at text+0x92e8 and
calls ath12k_hal_srng_dst_get_next_entry at +0x93c8, return PC
+0x93cc, while holding the original destination ring lock, then
copies the returned 32-byte descriptor into its bounded batch.
Exact core getter at +0x3e28, live ftrace instruction +0x3e2c:
ring virtual base +0x10, size in words +0x1c, stride +0x24,
tail +0x70 and cached head +0x80. The mixed observer reads only
the original nonempty, 8-word WBM2SW descriptor status words
2..7, using nofault reads and explicit geometry checks; never
copies the DMA/converted address words, never modifies indices,
releases packets or issues MMIO/firmware commands. Exact callsite
and live plugin base are checked by the leased harness, with
before/after verification. Both original source streams share the
same capture lock and host-boottime observation order. New
WRPPDU2 envelope uses member high bit for status-only WBM records,
payload 4-byte little-endian ring ID plus 24 original status bytes.
Archived WRPPDU1 receipts remain explicitly recognized as their
original distinct format.

C source SHA256 f375f472e2711de78a8ed3be11d046c13adde669a125596728cbbe89f62a1c7d;
mixed.ko SHA256 f091452050dac2d0c011512db3a5ba1a4ed76a872d2c369fc60d5f0b1d5d871f.
Actual ARM64 Kbuild/modpost with managed sccache and 2048-byte
C frame limit passed. Exact stock Module.symvers digest
deb03395fd135a8bc0327ab85b73c9c7886a3a33fcb9fcaed51ac5530a20814b.
Fresh FIT/export/ABI preflight passed. The source includes
MODULE_DESCRIPTION; stock stripped module metadata causes modpost
warning. Artifact vermagic 6.18.64 SMP mod_unload aarch64.

Wave7 + Wyse lease kGprPIH3; exact Linux boot
b916552d-0815-4b7b-b39b-0a49020f2117, actual plugin text
0xffffffc0797aa640, WBM caller PC 0xffffffc0797b3a0c.
Ten-second mixed observer capture during the same temporary
station profile and bounded 120-ping test (120/120 received).
Stock bindings, AP configuration, original module removal and
Wyse wired/disconnected NM state restored; lease released.
No new physical native acceptance is claimed. Receipt root
/home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-ppdu-259-20261210/wbm-traffic
with abi-mixed, traffic-capture-mixed.sh, traffic/station.log,
traffic/capture/reports.bin SHA256
47dc5a40e90d5e4d5e7c47f06ce02fd2a6ef22e3f7d6cb6cf1bb98ae47f90d85.
139704 bytes, 621 records, zero observer loss/binding changes.

| Source | IPQ ring/ingress | QCN ring/ingress |
| --- | ---: | ---: |
| HTT PPDU | 206 | 344 |
| WBM firmware source 3 reason 0 | 11 | 10 |
| WBM TQM source 0 reason 0 | 0 | 50 |

All 71 WBM observations use ring128. All 50 TQM entries have
details_valid and rate_valid, and exactly one common-bearing
HTT report with the same raw PPDU ID in the capture; 37 QCN,
13 IPQ, with common arrival about 637–722 us BEFORE WBM.
All TQM peer fields are 0x2000 (existing MLD-bit namespace,
MLD ID 0), while the matching HTT user-common and completion
fields are link peer3/TID0, each completion status OK, 1/1
MPDU. One WBM transmit count is 16 despite that 1/1 success;
do not infer retry counts or account twice. Actual WBM ring
owner is not the physical transmitting radio. Current firmware
peer number equality is not a valid join either.

Raw WBM rate TSF minus common start low word modulo 2^32:
37 QCN reports exactly 169 us, 12 IPQ reports 1669808258,
one IPQ report 1669808190. The earlier #224 offset low word
2135557310 does NOT explain this later IPQ relationship.
The Linux boot ID is unchanged but intervening stock driver
retirement/rebind experiments occurred; require same original
firmware/radio clock incarnation and contemporaneous timing
evidence. Do not reuse the previous offset, assume WBM TSF
is the transmitting link clock or infer exact RF boundary.
The 50 matched raw MCS fields agree; rate TX duration and FES
remain distinct. Exact ID relationship in this window does not
prove global low-24 normalization or uniqueness across wraps.

Original additional fixtures (offsets in reports.bin):
- QCN data offset2952 length368, SHA256 3884f2abe8f4d81eb94c6ae9b0cb03313c83552406bdb72d1e2162a8ace56324.
- QCN ring status offset3336 length28, SHA256 a1b4bdabd14019287f03febc1432f297f7a4f3df82cf438f80ef17593a0fec79.
- IPQ data offset76140 length396, SHA256 1d057396ef46a5e562780a78386766ef46d064ded7fae5d91788da7f6c50ad68.
- QCN ring status for IPQ offset76552 length28, SHA256 1f4bae69764852a83a6d965c0006e18ff337cf3d35e955a6e41b1020a41e3371.

CurrentUser now carries the stable peer-operation revision. The
TQM diagnostic candidate comparison takes original selected link
and independent ring boot, revalidates the current HTT link/revision,
compares the explicit group MLD ID (or mapped hardware peer ID),
TID and low-24 candidate. A different live link of the same
MLD is reported distinctly, never relabeled or credited. No
historical packet/occurrence proof is derived. Native MLO frontend
and original per-TX association revision storage remain separate
work; live peer-map/0x28 capture across association and the same
firmware epoch is the next qualification step. No accounting
authorization based on raw ID equality.

Independent mixed replay reproduced all 621 records, 50 unique
same-ID TQM candidates (13 cross-radio), 300/300 projected rates,
and no decoding failures. Focused decoder/integration/example
tests: 25 passed (13+8+4), with strict Clippy. The additional
regression requires an explicit hardware-peer mapping rather than
a software peer ID, and invalidates a candidate after cancellation
changes the association revision. AArch64 native objects and
production adapter compile successfully: compare_tqm 400 bytes,
LocalReport::resolve 592 bytes, Transport::inspect_wbe_ppdu_user
1168 bytes, adapter controller inspection 464 bytes (stack-size
metadata; all listed below 2048 bytes).

## 2026-12-10 — shared typed timing capture replay and ingress recovery

Recovered serial validator job 000000218 (merge conflict, not a
reported decoder regression) into wr-clock-ppdu-20261210-2141.
7f2619a0 reconciles 34abd95e, preserving both original TWT ingress
and typed PPDU events. LocalReport exposes its original validated
physical Route and Header independently of the current peer lookup;
this is the interface for the subsequent #224 PPDU clock bridge,
not a new clock assignment. The common start and report-header
timestamp remain independent. 8c70f2ba factors original native CE5
versus negotiated HTC PPDU extents and management RX conversion,
without removing other typed event paths.

The archived original WRPPDU1/2/3 data formats are decoded by
one Capture implementation. WRPPDU1 and 2 can both contain HTT
0x28 timing messages of exactly 32 bytes; only versions 2/3 admit
WBM source records. WRPPDU3 additionally admits source bit30 for
the original fixed 72-byte MMIO record with explicit aperture result,
selector before/after, resolution, independent TQM/MXI host brackets
and unmodified counter words. Source bit31 remains WBM status-only,
combined or foreign source flags rejected. An invalid aperture record
is retained as invalid with original raw values, not silently dropped
or treated as a calibrated clock measurement. Valid brackets must be
ordered inside the original record's observer boundaries. The mixed
iterator preserves capture ordering and all loss counters; the PPDU
iterator explicitly selects PPDU entries. No new firmware decoder,
counter identity, epoch, frequency, packet boundary or accounting
authorization is inferred by capture decoding.

Original exact register/offset regression payloads at offsets
124 (QCN), 1028 (IPQ), 6432 (HTT offset) of #224 third-boot
long-baseline-2112/capture/reports.bin SHA256
37a45667095471326c0eb5dad1a04d9134a901e3bd67e77409b52c4247ca6573.
Raw bytes extracted from original capture, not generated from the
expected semantic fields. Regressions exercise original host brackets
and physical source separation, all truncations, malformed validity,
foreign source flags, reversed bracket, version discriminators,
preservation of failed aperture and original short HTT message.
Original LocalReport route/header also checked against original
common-bearing fixture.

156 focused host tests and strict Clippy passed before the final
archival HTT-only offset admission. Original four WRPPDU3 files
(329+324+637+354 = 1644 records, zero loss) decoded successfully
by the Rust audit, 40 MLO reports and 80 valid register batches.
No additional hardware experiment; this is replay of the retained
original #224 physical evidence. All capture receipts and replay
logs remain in the original scoped Asus receipt root:
 /home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-clock-224-20261210/stock-1915/ppdu-decoder-replay
The existing #224 candidate fa7264c0 also failed its serial merge
(000000222) after new main changes. Keep implementation publication
separate and reconcile typed timing ingress after #259 publishes;
do not silently discard either TWT/PPDU or clock event paths.

Final validation at 8c70f2ba: latest 11 integration and 4 example
tests, strict Clippy passed. All 14 original #224 capture envelopes
replayed with one Rust decoder: 5408 records, 140 MLO indications,
80 valid direct register records, 133 WBM records and 5055 PPDU
reports, zero observer loss and zero decoding failures. Replay
manifest SHA256SUMS in the scoped receipt directory above.
Exact AArch64: wireless_ath12k 822 functions/max1952 B (pass);
adapter 1255 functions/max2208 B (existing rx_skb::admit_packets
only). Both objects compile, no new stack violation. Coordinator
independently recovered #224 job 222 into job 228 (4b0f5b90);
merge-tree against this candidate retains conflicts in five
shared files (HTC ingress, HTT, transport, CE tests, kernel HTC);
the adapter probe now merges. Preserve both typed event paths
when the serial queue orders publication. No additional hardware
lease or physical acceptance claimed.

Serial publication recovery 2026-12-10: corrected the two capture
example formatting lints from job 235, then reconciled current main.
At exact source 010aee2a7a0cb75f146b3507d174f11639944656, strict
all-target/all-feature policy and 197 focused tests passed. Real
AArch64 Kbuild passed: wireless_ath12k 848 functions/max1952 B;
adapter 1290 functions/max2032 B, both within 2048 B. The formerly
oversized RX admission frame is resolved by the published main
split, not by weakening the stack gate. Object SHA256 and complete
receipts retained in Asus quality/ppdu-recovery-20261210-2331.
No new physical traffic or acceptance claimed.
