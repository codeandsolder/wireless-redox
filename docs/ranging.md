# Shared ranging measurement contract

Issue #262 provides the no-std, allocation-free measurement and reference-path
characterization model in `wireless_mac80211::ranging`. It owns neither a
firmware request nor a station, DMA mapping, security session or nl80211 reply.

## Driver handoff

The existing FTM/802.11az session owner (#219 MT7925; #229 Qualcomm) must
associate each observation with the actual local scope, channel generation,
session incarnation and unique exchange identity. A fully calibrated exchange
additionally binds the independently established remote radio/clock identity;
ordinary peer feedback does not invent one. A dialog token alone is not an incarnation. Invalidate those
identities at reset, cancellation, peer replacement and channel-context
replacement; stale completions cannot be combined. If the firmware provides
only a summary RTT, retain that separately rather than inventing T1–T4 or
clock provenance.

For a fully calibrated exchange, supply T1 (responder TX), T2 (initiator RX), T3 (initiator TX), T4 (responder
RX), with their native counter width, nominal rate and qualified fractional
rate error in ppb. Use distinct clock domains for distinct endpoints even if
their frequencies match. A zero rate error is an explicit assumption of an
exact rate. The caller must bound the actual duration strictly below the
fastest plausible half-period of both counters. The model extends each pair
using the common clock-correlation wrap implementation, then subtracts the
two durations, never the clocks of different peers.

The calibration key includes actual device/radio, board/caldata, PHY, generation,
direction, active chains, configured/dynamic/packet channel geometry, physical
preamble/LTF, measurement mode/security and temperature when available.
The adapter supplies the required stages for its qualified hardware path.
Absent required corrections are not zero; an independently qualified zero
contribution is explicit. Do not copy calibration between board, channel,
chain, direction, mode or reset generations. Correction signs are additive to
timestamps, not unsigned magnitudes of propagation delay.

- Qualcomm stock PD2 nominal PHY conversion is floor(cycles * 3125 / 3) ps
  (960 MHz; d007cb54–d007cba0). Its signed fine descriptor conversion is
  trunc(-3125 * code / 32) ps, with 0x8000 invalid (d007c7bc–d007c7d4).
  The nominal functions preserve firmware arithmetic; the fine evidence
  interval includes fractional rounding and explicit physical uncertainty.
- The qualified high-level group-delay unit is 100 ps
  (d030f610–d030f628). Use `Contribution::from_100ps` only after decoding the
  actual signed high-level result. Lower-level raw PHY coefficients and the
  independent 2.4 GHz path offset (d030f5fc) must be interpreted by the adapter;
  do not apply the 100-ps scale to arbitrary register/table fields.
- A firmware-corrected report carries its applied calibration key and optional
  original raw counter evidence. Never pass a host group-delay calibration
  along with it. For fine correction already applied, supply original evidence
  and actual applied value if available; only the residual is added. Otherwise
  the reported measurement uncertainty must cover the applied correction.
  Unknown correction/validity is rejected, not silently treated as raw.
- MT7925 does not inherit Qualcomm frequency, fine descriptor, calibration
  units, or capability claims. #222 CFR/DBR may share qualified clock/path
  identities, but remains responsible for capture and DMA lifetime.

## Results and lab qualification

Signed RTT is (T4 - T1) - (T3 - T2); negative values are retained as
diagnostics. Bounds account for counter rate and signed timestamp uncertainty
with outward rounding. Free-space distance uses c * RTT / 2 and signed
millimetre bounds; multipath and antenna effects are not guaranteed by this
arithmetic. The pinned OpenWrt backports 7.2
`include/net/cfg80211.h`, `include/uapi/linux/nl80211.h` and
`net/wireless/pmsr.c` specify signed RTT ps and distance mm fields; a
median/MAD or interval is not a mean/variance and must not be encoded as one.

Reference characterization accepts repeated unique exchanges with matching
calibration, counter, peer and channel incarnations. Caller-provided scratch
is sorted in place; a median residual gate requires a strict majority and
explicit minimum count. The inlier envelope includes the full uncertainty
of each accepted sample, and shared systematic bounds are added once, never
reduced by sample count. Record reference-path identity and independent RTT
bounds. Establish actual hardware precision across known-distance paths,
temperature, bandwidth, chains and modes before advertising accuracy or
capability. This model does not itself qualify either device.


## Classic FTM peer feedback (#268)

`wireless_ieee80211::ranging::Ftm` decodes the clear Public Action FTM
response (category 4, action 33) using the common management header parser.
The body contains the current dialog token, previous exchange's follow-up
token, 48-bit little-endian TOD and TOA, two little-endian error words and
borrowed optional IEs. Zero follow-up means absent feedback, not zero
timestamps. A final zero dialog token does not suppress valid follow-up.
The 48-bit timestamp unit is **1 ps**. The low five bits of each
error word are an exponent F: zero is unknown, 1..30 represent 2^(F-1)
ps, and 31 is saturated (at least 2^30 ps, no finite upper bound).
TOD bit 15 describes a change of timebase relative to the preceding
reported TOA, not intra-pair continuity. Bits 5..14 of TOD and 5..15 of
TOA are reserved in classic FTM. Preserve all original bits. Intel AX200
reports a relative interval (TOD zero and TOA equal to the elapsed
interval); a correctly correlated interval supports RTT, but cannot
establish an absolute remote clock phase.

Normative source: IEEE Std 802.11-2016, pp. 1203–1204, and IEEE Std
802.11-2020, §9.6.7.33, pp. 1489–1491, Figs. 9-897/898 and Eq. (9-4).
The 2020 prose referring to exponent 1 as unknown contradicts its own
equation and the consistent 2016 equation/text; decode the equation.
This supersedes the earlier contribution-based interpretation of 100-ps
ticks and linear errors. It does not change the separately qualified
Qualcomm 100-ps group-delay unit or the 802.11az LMR layout.

The fixed field layout has original Linux backports 7.2 provenance
(`ieee80211_mgmt.u.action.ftm`). Behavior tests check frame controls,
category/action and token combinations, 48-bit lanes, role-specific
error decoding, header geometry and borrowed optional IEs. A captured
AX200 response (Redmi monitor, 2026-12-07, dialog 13 / follow-up 12)
reports 115,762,374 ps; a regression combines it with an explicitly
synthetic local interval to test nominal RTT and unknown peer error.

The driver/session owner creates one `ranging::peer::Pending` for the
previous exchange with exact local link and peer addresses, optional BSSID,
logical exchange identity and monotonic deadline. Supply the original
capture identity, capture time, independently determined T1/T4 validity
and common-pair timebase evidence, as well as the current live identity.
Successful correlation consumes the receipt; incorrect, absent, stale and
expired feedback is rejected. An invalid timestamp pair remains available
as a correlated raw report. The owner must fence token reuse and capture
provenance across resets; a public frame cannot authenticate these facts.
This receipt does not allocate sessions, execute firmware commands or
implement 802.11az security.

Measure with the original calibrated local T2/T3. The remote TOD/TOA delta
uses nominal reporting units and the same modular/rational arithmetic as
the calibrated exchange. Unknown remote rate or unknown/saturated error
produces nominal diagnostics only. A conditional finite RTT/range bound
requires both finite peer-declared errors and separate exchange-specific
rate evidence; sum the errors, never assume independence or equate RF CFO
with timestamp-clock rate. Even finite conditional bounds are not
independently calibrated remote antenna delay or physical accuracy.

`ExchangeId` is now purely logical; the calibrated `Exchange::new` takes
the independently established remote radio explicitly. Both calibrated and
peer measurements can share this logical identity without manufacturing a
remote physical counter or calibration key. Firmware summary results remain
separate. Neither peer nor calibrated measurements advertise support.

## Independent burst behavior tests (#290)

Known signed populations establish exact per-path medians, strict majority,
inclusive outlier thresholds, unique exchange weighting across unequal path
coverage, pooled mean and median, and earliest-path selection. Deterministic
permutations test delivery-order invariance at more than 31 samples per
path. Independent widening of per-sample intervals changes the envelope,
not the center; shared systematic error is applied once. Existing receipt,
identity, provenance, calibration and overflow regressions remain in place.
These checks do not model or claim physical ranging accuracy.
