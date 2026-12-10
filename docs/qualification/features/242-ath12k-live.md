# Native WSI topology load: transport qualification

The topology projection and firmware ABI are documented in
[242-ath12k-implementation.md](242-ath12k-implementation.md).
This stage connects that owner to the native HTC/CE publication transaction.
It does not establish firmware application or enable the feature automatically.

## Publication contract

- The original group topology owner supplies the complete committed revision
  and live association registry; the controller uses the acknowledged radio,
  negotiated WMI endpoint and original boot service 388.
- Preparing a dirty absolute snapshot reserves its WSI ticket and HTC credit
  together; credit rejection rolls back the new ticket.
- Generic raw WMI publication cannot send command 0x4051. The actual CE
  preflight requires the exact still-current owner ticket, and only the CE
  commit advances submitted state. Descriptor failure retains both owners.
- The kernel HTC adapter maps outside ingress locking and holds the original
  topology authorization during publication. Cancellation retires both the
  original WSI and HTC reservations in one transaction, even after revision
  replacement. Generic and foreign-owner cancellation cannot split them.
  Failed mapping with retained ownership returns the original reservation.
- The physical-group adapter owns one WSI authority, qualified member runtimes
  and per-member pending mapped/unmapped operations. It retains the original
  committed input outside the registry lock and revalidates it under that
  lock at the actual CE transaction, including empty snapshots. Every MLD
  with an assigned ID must have a committed primary and appear exactly once.
  Even a noncontributing MLD is represented explicitly.
- The actual upper topology owner must supply participation eligibility and
  serialize all association/link/primary transitions with block/observe/allow.
  Temporary channel residency and TID eligibility are not WSI membership.
  Credit and ring backpressure are exposed to the original event-driven
  frontend. No separate polling worker is introduced.
- Close before producer shutdown, retain mapped/unmapped ownership, and
  retire against the original physical group's DevicesDrained proof.
  No speculative snapshot, inferred capability, or firmware-applied receipt
  is manufactured.

## Validation (2026-12-10)

Intermediate checkpoint 7669e7f926c9a3ac8e9ca0d7b114374fe416f3f6:

- Pinned nightly 2026-12-03, managed sccache: CE owner 115 tests, primary
  migration 27 tests and WSI owner 10 tests passed. Actual migration and
  terminal deletion exercise the existing registry, not synthetic routes.
- Shared RX stack blocker: the original 2208-byte admit_packets frame was
  corrected by separating single-MSDU and aggregate admission. Single-MSDU
  reception stays allocation-free. The intermediate target composite and
  core stack audit passed at 2032/1952 bytes (2048-byte limit), using
  the actual Wave7 OpenWrt Linux 6.18.64 Kbuild and LLVM stack-size metadata.
  This receipt predates the final group extension and revalidation.
- Final revalidation checkpoint fdef9935530e50dacc26791a7983e1592182167c
  additionally checks the full committed projection against the original
  live registry under serialization at CE publication, including changes
  between reservation and doorbell. The new deletion regression exercises
  rejection of the old snapshot without changing submitted state.

Final group-extension native target receipt on fdef9935:

- Actual Wave7 AArch64 composite linked; 1279 adapter frames max 2032 B,
  826 ath12k core frames max 1952 B. All 2105 checked frames <=2048 B.
- Single-MSDU admission 1424 B; aggregate admission 1728 B. New WSI group
  constructor 1632 B, advance 592 B, publish 384 B; HTC WSI prepare 992 B,
  publish 672 B and cancel 128 B. No waived stack gates.
- Compact logs retained in the campaign worker build directory; private
  24 MiB native scratch removed after extracting symbol/frame receipts.

## Remaining integration and physical acceptance

The native group adapter is an explicit integration interface; the actual
production association/MLD frontend must instantiate and drive it using
committed topology, including correct stock participation eligibility.
No production feature exposure or hardware operation has been performed.
Physical acceptance #420 must establish actual qualified eligibility, group
publication and firmware selector behavior after native baseline #311.
