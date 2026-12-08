# DFS detector-loss retirement

Issue #381, prerequisite of #377. The durable exposure handshake in #376
protects a process/power crash, but an in-process firmware recovery also must
not discard unresolved detector exposure by releasing a grant and committing
a clean journal after a physical fence alone.

The shared owner now distinguishes two retirement contracts:

- `release_after_drain`: actual producer stop and complete radar-event drain.
  Clean ETSI retirement keeps indefinite qualified CAC credit, even when the
  exact stop timestamp is unknown. A verified timestamp can retain timed
  pre-CAC credit in applicable other regions.
- `release_after_uncertain_drain`: close affected admission immediately on
  loss, fence the physical producers, then retire the exact ticket. If durable
  detector exposure could have occurred, exclude its occupied physical tuning
  context for the applicable NOP from the fence time, revoke overlapping grants,
  invalidate the previous NOP deadline bound, and schedule durable history
  update. Do not invent a radar detection timestamp. This is equivalent to
  conservative crash recovery, not a new periodic CAC requirement. A never
  durably authorized reservation, or a provably unarmed prospective retune,
  does not create exposure. If the upper has proof that radar-event continuity
  was retained, it must use clean retirement instead.

Tests exercise loss during a pending checkpoint, a subsequent clean checkpoint
and cold restore, wide physical context with an overlapping narrower grant,
unaffected channel credit, loss of a monitor-start receipt after durable
authorization, never-authorized reservations, and stale duplicate retirement.
The upper must select the loss contract based on actual event continuity and
physical fencing in #377. No on-air behavior is claimed by this shared test.
