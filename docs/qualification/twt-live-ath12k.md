# Qualcomm TWT live integration (#341)

Software checkpoint; physical acceptance requires #311. The exact stock
wire ABI and its known limitations are recorded in
[the #339 implementation evidence](features/228-ath12k-implementation.md).

## Original ingress and association

The acknowledged per-boot WMI endpoint and physical radio qualify the
original event stream. HTC rejects wrong boots and physical CE routes.
TWT radio results must identify the acknowledged firmware PDEV; known
TWT records are checked including the complete nested parameter extent.
The CE ingress returns the original CPU packet and exact WMI extent,
with the original transmit pipe to poll. No dialog or VDEV number is
promoted to a live peer incarnation by the decoder. ACK, radio result,
dialog result and unsequenced notification are separate record types;
an ACK is not a successful installation receipt.

A scope binding is constructed for the original associated peer and
captures its registry TX revision. Preparation, validation immediately
before publication, and completion reject any other association revision,
even when the firmware peer mapping is unchanged. Retain the binding
with its original scope; a reassociation must retire the original scope
and establish a fresh one. An old binding cannot be reused to prepare
a new command after reassociation.

Tests on the campaign pinned nightly-2026-12-03 with managed sccache:
105 CE ownership tests and 8 TWT dialog tests pass. New cases exercise
the original endpoint, wrong boot/CE pipe/PDEV/secondary endpoint,
malformed records, nested 64-bit TSF and an association update retaining
the identical numeric firmware mapping. These are software results.

## Remaining production and physical gates

The production protocol must consume Event::Twt on the original boot,
retaining its packet through ordered dispatch. A concrete radio policy
and original per-dialog publication owner must join the shared TWT
authority to CE descriptor/doorbell commit and retain the exact pending
operation until terminal evidence or fenced recovery. The WMI dialog
selector has no action generation; a matching ID, firmware ACK, or even
the association revision does not prove a delayed event belongs to the
current action. Prevent handle reuse until the original producer and
ordered delivery are drained. Revalidate association and RF eligibility
at actual publication.

Do not infer role eligibility or bit-11 polarity from command existence.
Before any RF qualification, establish the boot's advertised services,
radio enable policy, actual association, negotiated schedule and clock
mapping. The examined PD2 nudge handler logs and returns; do not claim
working nudge from an encoded request alone. Physical service windows,
wake/teardown, reset behavior and power/latency measurements remain
unqualified. No Wave7 hardware lease was acquired for this checkpoint;
the native baseline and critical-path owners retain precedence.
