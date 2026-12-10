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
  topology authorization during publication. Cancellation is available after
  revision replacement; a failed mapping with retained reservation returns
  the original ticket through the reservation.
- The production group must retain one owner across all acknowledged radios
  and call observe after committed association/link/primary transitions,
  including block/allow during reconfiguration. No speculative snapshot,
  inferred capability, or firmware-applied receipt is manufactured.

## Validation (2026-12-10)

Revision 02a3d466a589ffefa15df98ff474dbfb576662e4, merged locally with
main 34abd95e3fd9c4636f2b74f91445d55f566590d6:

- Pinned nightly 2026-12-03, managed sccache: CE owner 115 tests and WSI
  owner 10 tests passed; strict ath12k all-targets/all-features Clippy passed.
- Native AArch64 `wireless_redox_probe.o` linked using the existing Wave7
  OpenWrt Linux 6.18.64 Kbuild, with LLVM stack-size metadata.
- Stack admission failed: `rx_skb::admit_packets::<[u8; 32], ProbeMichael>`
  has a 2208-byte frame, against 2048 bytes. That function's source is
  unchanged from main; comparative baseline codegen has not yet been run.
  The check stopped at the adapter object, so the ath12k core stack result
  is not established by this receipt. Do not waive this gate.
- No physical exposure. Physical acceptance #420 must establish actual
  qualified eligibility, group publication and firmware selector behavior
  after native production association operation.

Next: resolve the RX admission frame and verify both objects with a
non-masked stack check, then serial publication. Compact receipts are in
the campaign worker build directory; temporary native build outputs removed.
