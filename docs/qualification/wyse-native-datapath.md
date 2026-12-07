# MT7925 native station datapath composition

Issue #361. Development checkpoint, not a physical radio qualification.

## Ownership and wakeup

The runtime retains the original PCI graph's deferred terminal and RX association
owners. It binds them while the frontend is private, closes receive ingress
before association/endpoint release, then joins terminal receipts after the
physical DMA fence and detaches the sink. No additional radio, scheduler, or
netdev is allocated.

The terminal worker resolves the existing pump by retained WiphyId, live phase,
and exact device epoch. It copies the pump reference under Core and kicks it
after dropping Core. Closing/stale callbacks may retire terminal ownership
without restarting data publication. Host lifecycle wake is reserved for actual
scheduler joins.

TX WFDMA descriptor reclaim and token reclaim are separate sources of
physical credit, independent of TX status/ACK and logical scheduler retirement.
A bounded reap batch issues one notification outside the queue lock.
A firmware release without matching DMA completion does not free a token.
The same deferred terminal worker coalesces credit-only wakeups, ignores them
after sealing, and never fabricates a terminal packet. Terminal receipts
continue through the existing ownership-preserving status path.

## Integration dependencies

Publication requires #353, #359 and #360 through the campaign gate.
The #360 worker currently owns the production frontend and pump/witness
files. The updated interfaces require the compile witness to supply the
CoreSink::bind wake callback, implement Delivery::credit, and accept the
joined_terminal argument to terminal::Sink::wake. These adaptations are
tested only in a disposable source export until that claim is released.

The pump's delayed retry remains until the real control frontend is integrated
and its wake paths can be checked together. Do not remove the fallback or
claim that ordinary station traffic can run before the association,
authorization, and native radio operation gates are satisfied.

## Qualification

Composed ARM64 build uses the queued #359 source 0eaf19419e7c57d88e576cc60f0e3bdc2742cfca
plus this issue's production files, using the existing native target and
managed cache. The production module linked with vermagic
6.18.64 SMP mod_unload aarch64; measured maximum stack frames were
1920 (module), 1072 (MT7925), 1744 (mac80211) bytes against the 2048-byte
gate. This is a compile/link qualification, not an actual firmware/RF run.

The regression exercises saturated descriptor capacity with a separate token
pool and token-limited completion over ring wrap. No physical target was
changed.

All 70 focused behavioral tests passed, including saturated descriptor-credit
return before firmware terminal and token-limited credit assertions over
2400 published packets. Strict affected Clippy passed. The adapted disposable
diagnostic module also linked; an initial concurrent scratch build collision
was resolved by rebuilding in a clean output directory. Neither diagnostic
adaptation is a committed change to the other worker's files.
