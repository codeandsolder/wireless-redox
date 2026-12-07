# Shared transmission-mode planner (#258)

The allocation-free MAC planner evaluates a bounded set of SU, OFDMA,
MU-MIMO and combined candidates. It is not a hardware scheduler or a second
PHY encoder. Firmware-owned scheduling remains observational; the caller
must explicitly qualify host ownership and controllable modes before a host
proposal is returned. Uplink SU remains observational because the remote
station controls that transmission.

## Ownership and input contract

- The runtime supplies the original device, radio, interface, channel,
  chain, geometry and policy generations; each peer carries association,
  capability and current operating-mode ownership/revision.
- The existing TXQ owner (#190/#199) supplies queue identity, eligible
  payload/MPDU counts and station/AC and radio AQL credits. Credits are
  explicit limited or unlimited amounts in ns. They are accounting budgets,
  not a substitute for shared RF occupancy. The planner neither reserves
  credit nor dequeues packets. Publication must revalidate all generations.
- The existing link/TWT owners (#216/#227) supply the actual residency,
  awake/admission state and current service window. Directional MLO
  eligibility uses the current TTLM receipt and revision. Future or stale
  evidence cannot stand in for admission. Remote BSR and local queue
  evidence retain their distinct origins and ages.
- Service urgency, starvation and deadlines consume the existing service
  policy (#225). Channel puncturing (#230), MU-EDCA (#248) and spatial
  reuse (#250) remain controlled by their respective owners; the caller
  qualifies actual contention/protection overhead and the applicable TXOP.
- The PHY/driver supplies the actual legal signaled layout, including
  placement, group membership, PSDU lengths and common encoder-qualified
  symbol counts. The planner does not enumerate every legal MRU signaling
  tuple, invent firmware grouping, or infer unsupported hardware modes.

## Geometry, sounding and cost

Geometry maps actual occupied resources onto a canonical four-block leaf
bitmap (37 RU26 positions per 80 MHz block, including its center; 9 or 18
for 20 or 40 MHz). A placement matches the shared PHY allocation shape,
cannot overlap a punctured subchannel, and must satisfy component counts,
bounds and alignment. The producer still owns qualification of the
signaled tuple. Spatial users must share an identical allocation footprint
and shape; partial frequency overlaps are rejected. Spatial groups need
independently qualified membership, compatible streams and common LTF
capacity. Disjoint frequency groups reuse physical chains.

The sounding owner (#253) retains the completed transaction ticket and
its exact peer, association, capability, channel, profile and coverage.
Downlink beamforming requires fresh qualifying feedback, including
appropriate MU feedback and independently qualified spatial compatibility
for MU groups. Uplink does not treat downlink feedback as an uplink channel
matrix. Current SMPS/operating-mode restrictions (#255) and available
physical chains constrain NSS and STS before timing arithmetic.

Power is an explicit qualified distribution in nW per 20 MHz subchannel
and pW per peak spectral reference bin. Shared downlink power is bounded
in total, per subchannel and across cofrequency users; uplink transmitters
have separate power limits. These are supplied regulatory/hardware limits,
not claims about chipset capabilities.

Use the shared PHY (#261) duration and allocation types. Each simultaneous
user must fit the actual common encoded duration, with packet extension
and training. Account separately for protection, trigger, response,
sounding and access delay; amortized future sounding is not occupied RF
time. Enforce PPDU/TXOP/service-window bounds and aggregate both station
and radio AQL debits. Payload and MPDU counts must match the PSDU evidence;
unknown timing or power is not silently treated as zero.

The recovered stock scheduling cost is
ceil(total_psdu_duration / effective_psdu_duration) *
(effective_psdu_duration + overhead). The checked implementation is
repeated_duration_cost. Evidence: stock PD2 sched_algo_tx_mode
d020a3dc..d020a408 and WBE1.4 PD2 d024ae48..d024ae70, documented at
https://app.notion.com/p/42ef74be90208160857df89c0c64f257 .
No proprietary tuning table is hard-coded.

## Rate history and selection

Rate-quality (#257) uses the shared phy::Allocation shape instead of a
parallel partial RU vocabulary. Key::layout is optional LayoutContext:
geometry generation, exact signaled layout, canonical resource bitmap,
association/capability identity, and operating-mode owner/revision.
Unknown layout remains distinct and cannot qualify an exact measured MU
candidate. Do not mix histories across these keys or relabel incomplete
firmware observations as qualified measurements.

Measured quality uses actual MPDU-attempt evidence, freshness, coverage,
sample count and uncertainty margins, not inferred retry-chain counts.
Explicit priors are separate. Expected useful payload bounds account for
heterogeneous MPDU sizes and the attempt-success fraction without assuming
independent successes or that MPDU probability equals byte probability.

The selector ranks starvation relief, urgent deadlines, fewer prospective
deadline misses, service pressure, lower and upper expected useful-byte
efficiency, worst-case latency and stable candidate identity. It exposes
both the best observational candidate and the best eligible host proposal,
using caller-owned bounded workspace.

Plan::compare accepts only the matching original decision clock, identity,
candidate, layout, mode/direction and selected payload. Occupied airtime,
latency and delivered payload are independently measured optional values;
per-user airtimes must not be summed into shared PPDU occupancy. Synthetic
trace replay verifies this contract but does not establish hardware parity.

## Integration and verification

Driver/runtime consumers (#252/#259/#260) must supply exact legal layouts
and qualified budget, timing, power and observation evidence. Firmware
autonomy is preserved unless host control is independently established.
No 320 MHz, host-MU, or hardware-calibration capability is inferred.
The module can be used without hardware ownership for observation and
comparison. Target operation and calibration remain separate qualification.

Focused regressions exercise all four modes, RU geometry, timing, power,
queue credit, stale evidence, directional TTLM, sounding ticket/coverage,
and trace correlation. Pinned Linux C sources document the legacy frame duration and rate-chain
accounting. Native behavior tests verify timing and geometry; the retired
PHY comparison remains historical evidence only. The
recovered scheduling formula has an independent exhaustive bounded oracle.
