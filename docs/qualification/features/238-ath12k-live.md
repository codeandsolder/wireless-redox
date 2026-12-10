# Peer link priority: live ownership integration

The independently recovered wire contract is in [238-ath12k-implementation.md](238-ath12k-implementation.md).
Command 0x48005 addresses the original firmware link peer, not the logical MLD MAC.
The equal-numbered broadcast TTLM event is separate.

## Software contract

The native controller accepts a mapping-only projection of the original shared
association and TTLM authorities. Service 379
(WMI_SERVICE_MLO_TID_TO_LINK_MAPPING_SUPPORT in the pinned QSDK
wmi_services.h:632) qualifies mapping, not independently the optional tuple
or preferred-link records. Mapping-only writes eight or sixteen TID records,
followed by two empty arrays, and does not request optional control changes.
A static map is not derived from an unresolved negotiation or scheduled map.

The exact remote MLD address must match the original station registry.
Every live link must be present exactly once and join the shared association
link incarnation with the original firmware peer and committed VDEV (local
MLD, local and remote link addresses, BSSID, role, boot, VDEV revision).
All partner radios must be ready, have the boot-local mapping service and a
committed regulatory configuration, and have no incompatible pending
monitor/key work. The group peer lock protects cohort capture; each original
controller's ingress lock is acquired separately, then the destination ingress
lock is held for reservation or CE publication.

The typed transport owns one pending projection per radio. Mapping and
descriptor preparation do not commit it. Generic WMI submission and generic
publication cannot consume its reservation. The original shared owners and
the entire committed cohort are revalidated at the actual CE doorbell; ring
failure retains the packet and credits, and cancellation returns credits.
The group peer lock is retained through destination CE commit. DMA mapping
is outside that lock. The controller's prepare, reserve, cohort and publish
frames are separated for the kernel's 2048-byte stack limit.

## Remaining integration and acceptance

The real upper TX, BA, key and PN producer gates must be held by the native
MLO caller, including quiescence of incompatible queued and submitted work.
The typed transport does not itself implement that upper-layer drain or
prove firmware command completion. Optional tuple/preference control still
requires command-specific qualification for the original boot, and the
mapping-only path does not establish a prior firmware tuple or multicast
route. Do not infer firmware acknowledgment from CE retirement or the
equal-numbered broadcast TTLM event. Firmware multicast selection is derived
from mapping union and internal state, not an independently programmable field.

Physical routing, ordering and delivery measurements belong to #418.
No live capability advertisement or native hardware execution has been
established by these software checkpoints.
