# Shared ranging measurement contract

Issue #262 provides the no-std, allocation-free measurement and reference-path
characterization model in `wireless_mac80211::ranging`. It owns neither a
firmware request nor a station, DMA mapping, security session or nl80211 reply.

## Driver handoff

The existing FTM/802.11az session owner (#219 MT7925; #229 Qualcomm) must
associate each observation with the actual local scope, remote radio/clock
incarnation, channel generation, session incarnation and unique exchange
identity. A dialog token alone is not an incarnation. Invalidate those
identities at reset, cancellation, peer replacement and channel-context
replacement; stale completions cannot be combined. If the firmware provides
only a summary RTT, retain that separately rather than inventing T1–T4 or
clock provenance.

Supply T1 (responder TX), T2 (initiator RX), T3 (initiator TX), T4 (responder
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
