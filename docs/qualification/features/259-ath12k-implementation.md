# Qualcomm HTT PPDU telemetry — software qualification

Issue #317 implements a bounded native decoder and correlation layer for
parent #259. The original source is pinned backports-7.2, SHA-256
6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454.
See drivers/net/wireless/ath/ath12k/dp_htt.h, HTT PPDU report and tag
definitions, and dp_htt.c, TLV iterator and typed records. Those definitions
describe a wire profile, not a proof of the stock 067/WBE target layout.

## Wire profile

HTT T2H message 0x1d: 16-byte header. First word: type (7:0), MAC (9:8),
pdev (11:10), reserved (15:12), payload length in bytes (31:16). PPDU ID,
raw microsecond timestamp and reserved word follow. The payload consists of
LE32 TLV headers with tag bits 11:0 and value-length bits 23:12, followed
by exactly the declared value. No implicit alignment. Any extra transport
bytes outside the declared payload are accessible but not parsed.

| Tag | Exact qualified payload | Typed fields |
| --- | ---: | --- |
| 0 common | 36 bytes | PPDU ID, schedule ID, ring, users, frame/queue/BW flags, chain mask, FES duration, three scheduler/PPDU timestamps, PHY mode and explicit bandwidth |
| 2 user rate | 28 bytes | peer/TID, user position and MU group, transmit/response RU indices, PPDU type, response-valid bit, transmit/response rate flags including LTF, TXBF, BW, zero-based NSS, MCS, preamble, GI, STBC, ER, DCM, LDPC |
| 6 user completion | 16 bytes | status, peer/TID, relative ACK RSSI, tried/successful MPDUs, retry nibbles, AMPDU and response fields |
| 9 ACK/BA | 20 bytes | original PPDU ID, peer/TID, MPDU/MSDU counts, sequence fields and successful bytes |

Other tags and longer variants of the above retain their entire original
value and header as opaque records. Known undersized records and malformed
TLV framing are rejected transactionally. Tag 1 user-common and tag 5
scheduler-status are enumerated in the pinned header, but their payload
schemas are not defined there; the common record already exposes scheduler
ID and timestamps. Do not copy offsets from other chip generations or
invent a delayed-BA flag. The pinned C code's delayed-BA branches depend on
unpopulated user-common metadata; they are not evidence of working delayed
BA accounting. A recent upstream review also identifies that omission:
https://lore-kernel.gnuweeb.org/ath12k/20261101203718.60679-1-gsustek%40gmail.com/.

## Correlation and accounting

The decoder preserves raw values, including unknown rate codes, unqualified
response-rate data, reversed RU ranges, relative RSSI and raw retry fields.
The firmware timestamp has not been extended or associated with a host
clock. Use #223 for explicit counter correlation and #257/#258 for qualified
rate geometry and estimator windows; do not assume PHY mode from MCS alone.

Each assembler is bound to the exact ingress boot/radio, MAC selector,
PPDU number and unique host occurrence. The owner must assign this
occurrence from qualified producer evidence; the wrapping PPDU number
cannot identify a reused occurrence by itself. Use actual peer-registry
resolution to bind each record to its association/link incarnation, not
a second peer registry. Bounded caller-supplied storage and scratch permit
atomic rejection of foreign peers, different PPDUs, conflicting duplicate
records and capacity failures. Identical repeated records are idempotent.
A delayed ACK/BA reference to a different PPDU is not attached to the current
PPDU; retain the raw report for separately qualified delayed association.

The owner supplies a qualified terminal boundary or an expiry. A sealed
occurrence cannot be ingested or sealed again. Only an explicitly qualified
direct completed report from an exclusive measurement source can contribute
shared Counts: acknowledged/actual MPDU attempts and delivered original
payload bytes are separately gated. Missing denominators remain absent.
Do not count retry nibbles as original retried MPDUs, treat common FES
duration as each user's airtime, assume ACK RSSI is dBm, infer individual
packet ACKs, or retire packet/DMA/token ownership. Expired and filtered/
aborted reports do not manufacture RF attempts. Actual rate, clock interval,
measurement source and overlap ownership must be supplied by the existing
shared rate-quality estimator owner.

## Remaining parent integration

The target profile must be established using actual HTT captures on
IPQ5332 and QCN6432 (stock and selected WBE image), including exact header
lengths, record layouts, extension variants, scheduler-status and delayed
BA semantics, actual per-peer radio/association lifetime, frame-exchange
vs RF airtime and unique accounting source. The transport dispatch remains
under the production driver owner. The shared clock and signal calibration
owners qualify raw timestamps and RSSI, including the independent WMI
0x402b RSSI conversion evidence. No rate-control changes or firmware
configuration are implied by this implementation.

The independent vectors in tests/ppdu_telemetry.rs are synthetic literal
wire fixtures from the packed declarations, not live captures. They cover
malformed and incomplete streams, exact fields, odd-length opaque TLVs,
unknown and extended layouts, original report identity, multiple users,
distinct TIDs, duplicate/reordered reports, atomic failure, stale epochs,
expiry and incomplete or invalid counts.

## Acer stock 006 / 055 / 067 consumer profile

The stock ARM host module monitor.ko contains dp_ppdu_stats_ind_handler
at .text 0x5f88, size 10980 bytes. The function bytes are identical across
the three archived stock builds (SHA-256
33dd50a81ee8708daa46d844eed943ec87b03dc8ab9a13c21f20825b71c2cc88).
The 067 module SHA-256 is
1b93b53344d039bd3cd639d00c54f80ac1da02fe385207519be633a7cdd83988.
Source archive on Acer:
 /home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/monitor.ko
(and rootfs-055 and 006/rootfs). Function offsets are relative to .text,
file offset 0x58. Evidence is static host consumption, not a radio capture.

The stock handler starts TLVs at +16 (0x6150), reads the 16-bit payload
length (0x615c), masks the PPDU word to 24 bits (0x6160–0x616c),
and extracts TLV lengths from bits 12:23 (0x6194). Its dispatch table at
0x8a18–0x8a44 and zero-fill paths reveal expected consumer record extents:

| Tag | Stock payload extent | Observed consumer offsets (including TLV header) |
| --- | ---: | --- |
| 0 common | 76 | +8 schedule, +11 users, +12 flags, +20 FES, +32 timestamp low, +36 PHY/BW, +56 timestamp high (0x66c0–0x6874) |
| 1 user common | 64 | +5 vdev, +6 peer, +8 flags, +12 frame control; bit 14 selects deferred/BAR processing (0x692c–0x6a6c, 0x7e6c, 0x820c) |
| 2 rate | 32 | +4 TID, +6 peer, +8 user/group and RU format, +12 range/alternate allocation, +20 PPDU-type flags, +24 rate flags (0x6f14, 0x70d8–0x7154, 0x728c–0x73c4) |
| 5 scheduler | unknown | Dispatch to 0x7dc8; terminal logic uses accumulated state, not an independently established scheduler payload layout |
| 6 completion | 88 | +4 status/TID, +6 peer, +8 ACK RSSI word, +12 MPDU counts, +16 flags (0x7534–0x76a8) |
| 9 ACK/BA | 20 | +8 peer, +12 MPDU/MSDU counts, +18 sequence, +20 bytes (0x78f0–0x7978) |

Lengths include no TLV header in the middle column. Stock zero-length
records stop TLV consumption (0x61c0–0x61e0, 0x89c8–0x89d0); the Rust
decoder preserves the original marker and suffix without treating it as
PPDU completion. The Rust parser does not reproduce host zero-filling:
only fully present typed prefixes are decoded, and missing timestamp
high words remain absent. It keeps all raw bytes in the original borrowed
report and does not infer a TID or referenced PPDU from stock ACK/BA
fields whose interpretation has not been recovered.

Profile selection is explicit. Stock IDs normalize to 24 bits and the
raw header remains accessible. Stock common timing, peer-only user
metadata and ACK/BA records remain distinct from TID-specific rate and
completion records. Stock RU format 1 is indexed, not an inclusive range;
the raw response flags are not treated as qualified response validity.
Stock scheduler presence does not seal a report. A separate bounded
peer-only slot avoids fabricating a traffic class. Stock evidence is
diagnostic only until live producer layout, accounting and delayed
association are qualified. The documented backports profile can emit
explicitly qualified direct accounting as described above.

The 8 focused tests include literal synthetic stock profile fixtures,
full and absent timestamp high words, preserved extension bytes and
zero-length marker suffix, profile mismatch, 24-bit normalization,
peer-only deferred/ACK metadata, indexed RU selection and suppression
of unqualified stock accounting.
