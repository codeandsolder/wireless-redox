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
