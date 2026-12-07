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
connection. It revokes exact shared admission first and then joins host
producers outside Core/Port. Old receipts cannot close replacement connections.

## Qualification

The ARM64 production module composed with queued #359 source
0eaf19419e7c57d88e576cc60f0e3bdc2742cfca and the #361 activation checkpoint
25907c40f1dbf5c8dd60d5b9ba625153ccbb581e linked with vermagic
6.18.64 SMP mod_unload aarch64. The diagnostic module forces instantiation of
DataTransport::activate and close, not just their generic definitions.

Maximum stack frames: production 1920, diagnostic 2016, MT7925 1072, mac80211
1744 bytes; limit 2048. Managed compiler cache used. The production/diagnostic
module root .stack_sizes section emits a modpost warning but both link.

The 70 earlier datapath behavioral tests cover saturated descriptor credit
return before firmware terminal, token-limited credit, and 2400 published
packets through wrap. The current cfg80211 suites pass 56 tests (27 endpoint,
7 dispatch, 14 production, 8 runtime), including parked FIFO ordering,
racing credit, stale teardown and rejected activation. Strict affected Clippy
passes after making the infallible activation commit const (edc84b3).

## Integration gate

Publication requires #353, #359 and #360 through the campaign gate.
The #360 claim expired; the pump and witness adaptations are now committed,
including the CoreSink::bind wake callback, Delivery::credit and
terminal::Sink::wake joined_terminal argument.

A disposable merge of queued #359, archived #360 be55548, and #361 at
3d8629b had no source conflicts. Combined production compilation still
fails because the concrete #359 host implements the old Management::non_data
signature and lacks receive_management. The real #360 Service/Effects must
be bound into the concrete host, including the DataTransport lifecycle
above. Do not paper over this with placeholder callbacks.

#359 serial job 163 remains gated by #353 exact-target qualification,
which is blocked by sccache-deduplicated #1089. No physical target was
changed and no RF result is claimed.

The combined nonbinding diagnostic module also compiles and links with
archived #360 be55548, queued #359 0eaf194, and #361 edc84b3. The merge
has no source conflicts. Stack gate passes: 1503 adapter functions, maximum
2016 bytes; 310 MT7925 functions, maximum 1072 bytes; 446 mac80211 functions,
maximum 1744 bytes. This isolates the remaining production integration
failure to the concrete control-host handoff rather than the shared
datapath compilation.
