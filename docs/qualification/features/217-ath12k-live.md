# Primary UMAC migration: production integration checkpoint

Status: portable transaction hardening qualified; production admission and physical
publication remain blocked by the Wave7 native baseline and live MLO ownership.
Keep migration disabled on the current ordinary native frontend. The existing
wire-codec evidence is in 217-ath12k-implementation.md.

## Stock command origin and eligibility

Read-only disassembly of stock 067 ARM modules, using llvm-objdump -dr,
llvm-readelf -rW, llvm-nm and offset-qualified strings. The source files are
Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213 in the Acer firmware
repository. Copies were SHA256-verified on Asus.

| Module | SHA256 |
| --- | --- |
| wifi_3_0.ko | 0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a |
| qca_ol.ko | 4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a |
| umac.ko | 733d48b80b05f28bbedbb0639a8d25b79b682641c7150f0b72ca34d00f09292e |

Offsets below are text offsets, except identified file-offset strings.

- umac.ko ieee80211_ucfg_set_peer_ptqm_migrate (0x2238c): checks
  wlan_vdev_mlme_is_mlo_vdev at 0x223ac, MLD context and actual ML peer
  lookup before calling wlan_mlo_set_ptqm_migration at 0x22444.
  The adjacent full-link command at 0x22454 sets the full-link flag
  and requests link 255; this is not a literal destination hardware ID.
- wlan_mlo_set_ptqm_migration (0x2c6af8) rejects single-link peers
  (peer byte +0x68 == 1, trace string at file 0x3b1898) and in-progress
  migration (peer byte +0x2f3, trace at file 0x3b1514).
  At 0x2c6cac it retrieves the current primary IEEE link; 0xff is
  invalid. At 0x2c6ce4 mlo_get_vdev_by_link_id resolves the **original
  primary VDEV**; that VDEV is passed to the sender at 0x2c6dd8.
- Sender helper 0x2c4b78 copies the original VDEV's +0x58 ID at
  0x2c4c60..0x2c4c74, writes ML peer ID and target hardware link at
  0x2c4d1c..0x2c4d24, and calls the MLO TX operation at +0x44c
  (0x2c4db4..0x2c4db8).
- qca_ol.ko target_if_mlo_register_tx_ops at 0x9b57c..0x9b58c
  installs target_if_mlo_send_peer_ptqm_migrate_cmd at +0x44c.
  Its body at 0x9b264..0x9b2c4 obtains the PDEV WMI handle with
  lmac_get_pdev_wmi_handle and invokes wmi_unified_peer_ptqm_migrate_send.
  Therefore command 0x4800b must go to the original primary VDEV's
  physical boot/PDEV WMI service, not simply the destination boot or
  an arbitrary group controller.
- Eligibility helper 0x2c5868 checks authorization (0x2c58fc, trace
  file offset 0x3b1290), valid current primary, distinct requested link,
  target VDEV lookup, and a target policy field (+0x54, rejection trace
  file offset 0x3b133c). Do not assign semantics to that field without
  further evidence. Three participating links have a separate central
  selection path at 0x2c5a80.
- No dedicated service bit was identified in these functions. This is
  static eligibility evidence, not proof of actual firmware capability
  or which boot produces the WMI completion and HTT indication/response.
  Keep those bindings explicitly qualified, not inferred from chip index.

## Ownership regression fixes

Base d5683b0db3559b4481051a98914172837bb9edb2.

- e7b7089a388ca8300f304e7f1dc0d5529755259b: ambiguous elapsed time after
  publication enters Recovery, never allowing a later valid stamp to
  restore eligibility to commit. Contradictory status codes retain the
  original observation but require Recovery; an unqualified extension
  byte is not interpreted as a terminal status.
- 1000066473407849e5de766997878489e0a4b545: a matching original WMI/HTT
  event delivered after the corresponding boot's held Events barrier
  disproves that barrier. Admission remains closed; neither logical
  restore nor commit is legal. Require a physical Quiesced proof covering
  both exact original boots to retire, including when already recovering.

Pinned nightly-2026-12-03, managed /usr/local/libexec/sccache-client:
cargo test -p wireless-ath12k --test primary_migration: 12 passed,
0 failed, 0 ignored. The physical retirement proof in the tests is a
fixture, not a physical DMA qualification.

## Production integration contract and remaining acceptance

The current #355 Wave7 module explicitly rejects nonzero MLO roles. Do not
invent an independent MLD/authorization owner in the migration module.
Bind to the actual MAC authorization, shared peer registry, real TX/RX,
REO/TQM/PPE/crypto and routing owners. Associated is not authorized:
the existing MAC controlled-port state must authorize the actual peer.

Use the original HIF/HTC service ownership (prepare_service, publish,
cancel); only true doorbell acceptance changes the command/response
publication state. Serialize event dispatch and publication accounting
so that a fast completion cannot overtake the original ticket's
publication transition. A deferred event must retain the original boot,
VIF incarnation and operation ticket when captured, not resolve a
reused numeric peer ID after queueing. Drain both ingress streams and
deferred work before claiming Events. Keep admission closed on an
uncertain publication; preserve the real mapped packet and credit owners.

The existing Binding deliberately leaves completion/HTT routing
unqualified. Capture actual original firmware command/response/indication
and event routes passively under an authorized hardware lease with a
qualified MLO peer, before enabling migration. Confirm real independent
producer holds and both physical boot retirement/recovery paths; ordinary
native association and traffic alone are not MLO or migration acceptance.
No hardware lease was taken during this checkpoint. The Wave7 physical
baseline #311 is a publication gate and the current native module #355
does not yet expose a qualified MLO frontend.
