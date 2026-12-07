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
