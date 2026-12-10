# Peer link priority: live ownership integration

The independently recovered wire contract is in [238-ath12k-implementation.md](238-ath12k-implementation.md).
Command 0x48005 addresses the original firmware link peer, not the logical MLD MAC.
The equal-numbered broadcast TTLM event is separate.

The typed projection now requires the remote MLD address to match the original
station registry and records each original live link's lifecycle serial.
Before actual publication, revalidate the immutable projection against the shared
TTLM revision, exact original target, complete live cohort and lifecycle serials.
An unrelated association, stale mapping, pending lifecycle command or changed
cohort cannot authorize this publication. The generic WMI submission path rejects
this command before reserving credits.

Remaining production contract: resolve the original boot-local firmware capability
for this command; join the committed VDEV, peer and shared TTLM owners with the
existing TX, BA, key and PN serialization; retain the immutable command bytes
and validated projection through the actual CE descriptor publication and doorbell.
Do not infer a firmware acknowledgment from CE retirement or the equal-numbered
broadcast TTLM event. The firmware's multicast selector is derived from mapping
union and internal state, not an independently programmable multicast field.

Physical routing, ordering and delivery measurements belong to #418.
No live capability advertisement or native command publication is established by
this checkpoint.
