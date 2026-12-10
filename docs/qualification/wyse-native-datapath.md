# MT7925 native station datapath composition

Issue #361. Development checkpoint, not a physical radio qualification.

## Ownership and flow control

The runtime retains the original PCI graph's deferred terminal and RX association
owners. It binds them while the frontend is private, closes receive ingress
before association/endpoint release, joins terminal receipts after the physical
DMA fence, and detaches the sink. No additional radio, scheduler or netdev is
allocated.

The terminal worker resolves the existing pump by retained WiphyId, live phase,
and exact device epoch. It copies the pump reference under Core and kicks it
after dropping Core. Closing/stale callbacks may retire terminal ownership
without restarting publication. Host lifecycle wake is reserved for actual
scheduler joins.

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

After the real association acknowledgement and shared link qualification,
capture Device::data_transport(id, exact_connection) under Core. Release Core
and Port before calling transport.activate(). It verifies the native connected
BSS, exact physical and shared association, current RF proof, and original
endpoint identity. A private endpoint activation guard burns a unique serial;
shared admission is joined before committing the guard and opening carrier.
Rejection leaves carrier and admission closed.

Retain the transport and exact activation receipt. Call
transport.close(activation) before replacing the native WCID/BSS or shared
connection. It revokes exact shared admission, closes the original scheduler
queues, requests terminal drainage and joins host producers outside Core/Port.
The same terminal worker retires only software-owned packets, reports
never-published control status, and releases their scheduler credit. Armed
hardware packets remain owned until actual completion or DMA fencing.
Unrelated peers continue scheduling. Even an empty closed FIFO transitions to
Drained and wakes the lifecycle owner. Old receipts cannot close replacement
connections.

Then call transport.retire() for the exact connection. BUSY retains ownership
until host producer closure, software drain, physical terminal receipts and
control status transport have joined. Terminal progress wakes the original
control owner. This is separate from the native WCID/event fence required
before recycling a physical station.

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
The #360 claim expired; pump and witness adaptations are committed.
Combined production compilation previously failed because the concrete #359
host implements the old Management::non_data signature and lacks
receive_management. The real #360 Service/Effects must be bound into the
concrete host, including the DataTransport lifecycle above.

The combined nonbinding diagnostic module now compiles and links with
archived #360 be55548, queued #359 0eaf194 and #361 7e130bc.
The two disposable merge resolutions retain the control branch's
with_tx_publication producer gate while returning Submission::Published,
and retain its runtime_control imports alongside netdev::TxStats.
Stack gate passes: 1511 adapter functions, maximum 2016 bytes; 310 MT7925
functions, maximum 1072 bytes; 446 mac80211 functions, maximum 1744 bytes.
These are scratch merge resolutions, not edits to the archived control branch.

#359 serial job 163 remains gated by #353 exact-target qualification,
which is blocked by sccache-deduplicated #1089 (managed standalone rustc
--emit link rejection reproduced again). No physical target was changed
and no RF result is claimed.
