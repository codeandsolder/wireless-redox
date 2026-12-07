# MT7925 TX status telemetry — software qualification

Issue #316 implements the software-only portion of #260. The existing
`mac_txs::Reports`, `Status` and `status::Pool` remain the wire and
ownership authorities. No new PID registry, DMA ownership, polling or
firmware command path is introduced.

## Wire provenance

Pinned mt76 commit `467ae2e3f190baf737e15e318906da0dc7d0ab91`:

| Source | SHA256 |
| --- | --- |
| mt76_connac3_mac.h | 65f970c7a5cd1868b047ce536710f0b103ea31d5f7dd7c9456b109fda204ecd2 |
| mt7925/mac.c | fe90ce898681b8e179c5f2f9cfc82f4ab8be224aa441ec99727ebec2a68717f1 |
| mac80211.c | a7a9f878dcd3196dfb9e9a944bc476dec01b8c354120417f7f93c6bce17f52ef |

The Connac3 header defines the twelve-word record and overlapping formats.
The MT7925 handler accepts formats 0 and 1 and host PID >= 3, not the
distinct MT7928 scaled PPDU counters. Format 0 exposes final-MPDU, QoS,
TX-count, front-time, four noise and four RCPI field codes. Format 1
exposes TX, failed and retry MPDU counts (8 bits each) and byte fields
(24 bits each). Words 8–11 remain opaque. Common metadata includes the
independent status indicators, sequence, hardware band/WCID/PID, response
rate, RX-vector sequence, power, beamforming, delay, source, fixed rate,
shared antenna, last rate and timestamp fields.

`mac_txs::Prefix` represents only words 0–4; a prefix cannot be passed to
the completion pool. A full record is required for `Report::body`.
Only an original matching `Completion` with reported outcome exposes
`Matched` telemetry; identity checks retain the original ticket's epoch
and station incarnation. Explicit original ACK eligibility is required
for packet delivery accounting. Aggregate reports, unknown ACK policy,
timeouts and fences do not supply packet success or byte denominators.
No attempt, airtime or retry estimates are manufactured from status codes.

The shared rate-quality projection uses the existing legacy rate table,
maps HT combined indices to per-stream MCS and rejects inconsistent NSS.
It preserves the reported bandwidth and mode without guessing GI, RU
allocation, coding, beamforming or MU grouping. The caller must supply
the original channel band, not the numerical firmware hardware band.

## Captured prefix replay

The original lab tracepoint in
`scripts/wave7/host/secondary-ap/mt7925-client-roc-wire-trace.patch`
of the Wave7 consolidation tree captures five raw words before the mt76
TX status ownership checks. It does not record format-specific words
5–11, nor establish that a given record retired an original packet.

Archive on Acer:
`/home/jan/firmware/wave7/trials/20261120-secondary-ap-guard8/client-validation/`.
Each directory below contains `client-kernel-trace.txt`.

| Directory | TXS rows reviewed | SHA256 | Replayed original lines |
| --- | ---: | --- | --- |
| 0498-20261122-111110 | 663 | 7d8334f92f5ee2af649dacffa35099ef2a0bc912e5c4941531f3b648fdedefe5 | 543, 1067, 3923, 23660 |
| 0498-20261122-112330 | 20 | 9dc352224c018a937f2ad0a24be8a76df02d45cb1db92bc7e902bafcad8c5284 | 555, 814, 1425, 1831 |
| 0498-20261122-113200 | 654 | 6cb1898a7e3d5cea5849e30d6217c9631f64d1df93e57e32bf1b86fffbd8e5d9 | 526, 1044, 4029, 25126 |

All 1,337 reviewed records were format 0, WCID 1, PID 3, hardware band
0 or 1. The twelve representative raw prefixes cover CCK, OFDM, EHT MU,
EHT trigger, both hardware bands, ACK timeout, 20/80 MHz and timestamp
and delay codes. The test replays those exact captured words with literal
expected identities, rates, sequences and error observations. No suffix
is synthesized. Full-body tests are independent specification-derived
literal fixtures, not physical captures.

## Validation and integration boundary

Focused tests: `tx_status_telemetry`, `mac`, `status`, `ring`
(40 tests). Exercise scatter boundaries, both wire layouts, independent
indicators, unsupported formats, original ownership, stale epochs,
duplicates, timeouts, fenced completion, ACK eligibility, legacy code
domains and normalized modern rates.

A production caller should obtain `Completion::telemetry()` from the
existing status owner before feeding the shared measurement path. It
must supply original payload extent, ACK policy, channel and timing
context, and avoid counting a repeated observation. #260 retains device
integration and physical qualification: capture full format 0/1 records,
determine counter coverage, verify noise/power/RCPI validity and units,
and calibrate device timestamps before deriving calibrated measurement
or policy. No unsupported physical capability is asserted.
