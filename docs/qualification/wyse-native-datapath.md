# MT7925 native station datapath composition

Issue #361. Development checkpoint, not a physical radio qualification.

## Ownership and flow control

The runtime retains the original PCI graph's deferred terminal and RX association
owners. It binds them while the frontend is private, closes receive ingress
before association/endpoint release, joins terminal receipts after the physical
DMA fence, and detaches the sink. No additional radio, scheduler or netdev is
allocated.

The terminal worker resolves the existing pump by retained WiphyId, exact
device epoch and live, quiescing or paused phase. It records returned credit
in the original host FIFOs and queues a pump wake under Core without entering
Port or waiting for the producer. Paused FIFOs retain credits without running;
closing or stale callbacks cannot restart publication. Host lifecycle wake is
reserved for actual terminal joins.

TX WFDMA descriptor reclaim and token reclaim are separate sources of
physical credit, independent of TX status/ACK and logical scheduler retirement.
A bounded reap batch issues one notification outside the queue lock.
A firmware release without matching DMA completion does not free a token.
The same deferred terminal worker coalesces credit-only wakeups, ignores them
after sealing, and never fabricates a terminal packet.

The production pump parks when native capacity is exhausted and restarts on
actual credit. Virtual airtime debt still permits another bounded pass.
The host FIFO similarly parks the original rejected head until downstream
capacity returns. A credit delivered during dispatch is retained so it cannot
be lost before the rejection is recorded. New arrivals cannot bypass the
head or cause repeated futile submissions. Software cancellation/draining
also returns scheduler credit. The direct-submit compile-only diagnostic
retains a bounded timer retry; it is not the production path.

## Association activation and teardown

The original ManagementTransport association-install transition joins native
link policy and the exact MLME Installed completion under the station operation,
association producer and Core guards. It then verifies the connected physical
interface, original peer/link identity, current RF proof and shared connection.
The existing endpoint reserves a unique activation serial, installs the shared
association receipt and commits host admission/carrier in the same transaction.
There is no second transport or association owner. Failure after native policy
commit faults the original interface rather than publishing an unqualified
carrier.

The original exposed-connection drain closes admission and scheduler queues,
joins host producers outside Core and Port, and requests retirement through the
existing terminal worker. That worker retires only software-owned packets,
reports never-published control status and returns their scheduler credit.
Armed packets remain owned until terminal receipt or physical fencing.
An empty closed FIFO still transitions to Drained and wakes the waiting control
owner. Old activation receipts cannot close replacement connections.

The original shared peer retires only after host closure, software drain,
physical terminal receipts and control status transport have joined. The
subsequent acknowledged firmware removal is not a WCID reuse fence: independent
exclusion of old RX/TXS and BSS event producers and the original event-prefix
join remain mandatory.

## TX statistics

The original netdev and shared station retain the same lifetime counters,
without retaining a netdev pointer after unregister. Host FIFO admission is
not a transmission. The original MAC terminal receipt identifies Ethernet
origin independently of the optional netlink status cookie. Actual physical
completion counts a TX packet/bytes (not an ACK claim); never-published
cancellation counts a drop. Netlink control frames, with or without a status
cookie, do not count as host Ethernet. Immediate host rejection and closed
FIFO disposal count drops; retry leaves counters unchanged. Direct-submit
diagnostic counts definitive physical handoff. The C ndo_get_stats64 bridge
combines native Rust TX counters with existing Linux RX/generic statistics.

## Qualification

The ARM64 production module composed with queued #359 source
0eaf19419e7c57d88e576cc60f0e3bdc2742cfca and #361 checkpoint 7e130bc
linked with vermagic 6.18.64 SMP mod_unload aarch64. The diagnostic module
instantiates activation, close and retirement. Maximum stack frames:
production 1920, diagnostic 2016, MT7925 1072, mac80211 1744 bytes;
limit 2048. Managed compiler cache used. The module root .stack_sizes section
emits a modpost warning but both link.

The 70 earlier datapath behavioral tests cover saturated descriptor credit
return before firmware terminal, token-limited credit, and 2400 published
packets through wrap. The current cfg80211 suites pass 56 tests (27 dispatch,
7 endpoint, 14 production, 8 runtime). All 16 MAC runtime tests pass,
including a closed peer with an armed physical owner, original queued
Ethernet and netlink frames (with and without cookie), and independent
peer scheduling. Strict affected MAC Clippy passed.

The x86 KVM guest on the existing exact test-kernel build (not the Wyse
running kernel) passed actual iw/ip create, rename, admin up/down,
delete/recreate and module unload, including sysfs TX-statistics reads
on the inactive and replacement interfaces. This exercises the actual
stats ABI, not physical RF packet delivery.

## Integration gate

Publication requires #353, #359 and #360 through the campaign gate.
The #360 control and CNM checkpoint b9bb7a85 and exact queued #361 source
dc17a9b1 were reconciled in 5a7799c8 (ten conflicting paths). The combined
source passed 82 focused hosted tests: 38 dispatch, 13 endpoint, 8 cfg80211
runtime, 18 MAC runtime and 5 MT7925 datapath behavior. The endpoint suite
includes preservation of credit received during a host pause. The subsequent
b7969706 integration routes exposed-connection software retirement exclusively
through the terminal worker and preserves native credit during Core pause.
Native Wyse module and strict validation are source-pinned separately; the
earlier results above apply only to their stated revisions.

The independent firmware producer exclusion required for per-WCID reuse remains
the decisive physical blocker. No physical target was modified by this
integration pass.
