# Wave7 native datapath

## Station TX transaction (issue #357)

The station bridge retains the scheduler reservation while mapping the
original skb. A reusable process-context staging allocation separates
RF admission, physical-peer qualification and DMA mapping. The caller
must serialize the shared station, key and RF state through publication.
A physical route is checked again under the controller's original peer
and ingress locks. AQL arming precedes the descriptor doorbell; a failed
unpublished transaction returns the original skb and reservation.
Once the accounting callback indicates possible visibility, only the
original physical terminal or fenced recovery path may retire it.

The station terminal joins the complete physical owner, not a TSO
segment. It discharges AQL with unmeasured airtime, preserves actual ACK
evidence and returns the original skb for status or disposal.

The current Ethernet offload path qualifies only the supported
single-link station route and exact hardware key authority. Clear
control-port traffic after key installation needs the actual native
WiFi/HTT firmware exception, not an Ethernet descriptor with invented
crypto metadata. AP and STA runtime producer integration, the remaining
RX delivery and control/status path, and physical qualification are
still part of #357.

## Target build evidence

On the Wave7 ARM64 Linux 6.18.64 target, the station transaction and
existing adapter code were instantiated together on the published
#265 foundation (199cb71). The new compile-only fixture is
`kernel/probe/wave7_datapath_check.rs`. Integration into the shared
probe requires declaring the Wave7 datapath and fixture modules, and
adding `-Zemit-stack-sizes` to the ath12k adapter object's Rust flags.
Those shared probe files remain with the #266 owner for coordination.

With these declarations, the actual target object compiled and
`kernel/probe/check-stack.sh 2048 ath12k_adapter_check.o` passed:
1,205 functions, maximum frame 2,032 bytes. The new physical TX
publication path is at most 1,952 bytes. The existing RX admission
frame was reduced by separating single-MSDU and aggregate scratch;
ordinary single-MSDU admission still needs no new allocation.

This is code-generation evidence, not a physical traffic result.

## Scheduler producer and deferred delivery checkpoint

The station cursor now executes bounded AC rounds against the original
shared scheduler; the resolver returns the actual live link for the selected
route. It tries qualified physical rings without remapping a private skb,
requeues only definite never-visible backpressure, retires failed originals
with their status owner, and releases every selected queue. A lost private
physical owner requires group recovery, and empty staging activity must not
obstruct the fence. The common endpoint accepts the original normalized skb
into the shared queue, while netlink control requests commit their actual
cookies through the same gate.

Deferred RX captures the original endpoint activation, verifies it matches
the actual inventory activation, revalidates the live physical peer, key
epoch and authenticated proof, and checks current controlled-port admission
for every delivered frame. Process-context Ethernet uses netif_rx, retaining
the exact endpoint through enqueue; netlink traffic retains the original
encoded destination without Ethernet fallback. Terminal TX status uses the
original CPU-owned linear skb, retains pre-send failures, and never retries
an attempted multicast (which may partially succeed).

Actual target object qualification on bc474a1 with both the endpoint and
genlink adapters instantiated: 1,242 functions, maximum frame 2,032 bytes,
2,048-byte limit. No physical traffic claim. The production frontend must
supply real link resolution, worker wakeups and the original namespace;
AP/control integration and native-WiFi clear EAPOL exception remain.

## Published-foundation reconciliation

#266 published at 182f06d and #334 at 9b000ed. The Wave7 candidate
uses the actual common link queue index and WMM classification (including
the original skb priority), exact endpoint activation, native pairwise
key table and common bounded control-port status queue. Reserve a
notification credit before acceptance and commit only after successful
scheduler enqueue. Requalify the retained netlink request under the
current association and check its actual Ethernet bytes. Before terminal
completion or cancellation, match the reserved route/cookie. Original
linear skb storage backs status encoding; the common frontend event
transaction must send outside its control lock and finish exactly once
after transport. No second status owner or allocator is needed.

Upstream scatter control-port RX encoding is retained. The final candidate
on 9b000ed passed ARM64 ath12k adapter object code generation with 1,257
functions and maximum 2,032-byte stack frame (2,048-byte limit). The
compile-only probe includes genl and netdev adapters and uses the managed
cache. No installable production module or physical traffic is claimed.
