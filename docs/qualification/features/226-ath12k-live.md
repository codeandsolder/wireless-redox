# #226 native SAWF class and relative latency publication

## Current implementation boundary

The boot-qualified service-class table in `sawf::class_owner` owns the
128 stock class indices and exact original shared-contract consumers.
Equivalent wire settings share a global class; a conflicting configuration
cannot overwrite a retained consumer. Class disable is eligible only after
the last consumer's actual queue and latency obligations have retired.
The upper integration must supply that terminal dependency evidence.

The typed transport path reserves a class ticket and HTC credits together,
retains the original mapped packet on descriptor/ring failure, and retires
the exact pair on mapping failure or cancellation. The class table commits
only through CE publication; class submission alone is not firmware
acceptance, queue mapping or measured service.

The relative peer-latency table retains the original shared policy
operation (including attempt), association route/revision, original
firmware contribution and exact publication ticket. The existing peer
registry owns a TID dependency bit for each contribution: reassociation,
station/link deletion and primary migration cannot destroy that association
while the contribution remains. A definitely unpublished add releases the
dependency; a cancelled subtraction preserves it. A submitted relative
change cannot be replayed. Independent positive effect evidence, not the
CE doorbell, credit return or TX DMA completion, establishes an installed
contribution. Subtraction projects the exact retained actual contribution
even when the upper aggregate contract is accepted differently or remains
uncertain. Ambiguous effect retains the obligation through the original
producer fence. Upper policy acceptance is distinct from this evidence.
The native adapter retains mapped and failed-retirement owners and uses
the existing group/ingress/CE lock order. No polling worker.

The current native adapter entry points require explicit image/boot
qualification, supplied by the actual upper owner. They are compile-probe
entry points; they are not yet enabled by the production group frontend.

## Recovered EXT2 table geometry

Stock 067 `wifi_3_0.ko` ARM WMI TLV attribute selector at .text
0x13d4 reads the event table at .data +0x38. Event 0x4022 entry
at .data +0x88 has 18 TLV positions. Position 0 is tag 820, size 80
including header. Position 8 (parsed pointer/count offsets +0x60/+0x64)
is ARRAY_STRUCT tag 18 with eight-byte elements (descriptor 0x7fc08012).
The stock extractor 0x15530 verifies the low byte of each element's
second word is its index and returns the next byte as qtype. Other
eight-byte arrays occur in the same event, so shape alone is not enough.
The exact nested tag and live capability enabling evidence still require
target/capture confirmation. No arbitrary inferred capability bit or
queue-layout default is installed.

## Remaining integration

- Establish image-qualified service-ready capability/queue-layout and
  actual terminal WMI latency-effect evidence; do not infer acceptance
  from generic acknowledgements.
- Retain peer-wide HTT map/unmap/report state through actual publication
  and correlated source ingress, including class sharing and retirement,
  dynamic queue selection, queue reuse and the existing TX owner.
- Join class and latency retirement with that queue owner and actual
  shared admission/upper production frontend; physically qualify on
  cooperative competing flows (actual goodput, p99 latency and drops).

## Validation scope

Hosted tests use real peer and shared policy authorities, negotiated
transport, CE descriptor publication and injected write failure. No live
radio change or automatic feature enablement in this implementation
checkpoint. Physical qualification remains an explicit separate gate.
