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
- qca_ol.ko ol_ath_soc_attach at 0x21cd4..0x21cec gets the SoC
  WMI handle and registers the migration handler (host enum 268; not
  wire ID 268) without a local dedicated service check. The handler
  uses its originating PSOC to decode and resolve the event VDEV
  (0xc330..0xc3cc) before checking MLO context and outstanding ML peer
  migration (0xc400..0xc52c). This proves PSOC-local lookup, not which
  physical boot the firmware actually chooses to emit the event.
- wifi_3_0.ko dp_htt_t2h_msg_handler at 0x56f30..0x56f48 calls
  dp_htt_reo_migration with the ingress SoC context. That routine
  resolves the destination chip at 0xcc000..0xcc00c into r11, and
  calls dp_h2t_ptqm_migration_msg_send on that destination (r0=r11)
  for both response paths at 0xcc764..0xcc790 and
  0xcc7d8..0xcc804. The sender loads the selected SoC's HTT context
  (+0x18 at 0x57dc8), packet endpoint (+0x30 at 0x57f9c), and
  HTC handle (+0x28 at 0x57fc8) before htc_send_pkt at 0x57fcc.
  Therefore the successful response must use the destination SoC's
  negotiated HTT service, independently of the indication ingress.
- No dedicated service bit was identified in these functions. This is
  static eligibility and routing evidence, not proof of actual firmware
  capability or exact live WMI completion/HTT indication boot mapping.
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

- 97e76a561e4925e8d346171b4880680b21615e21: Owner::encode returns
  the original VIF/boot/PDEV together with encoded length, and the
  PreparedResponse::frame returns the destination boot together with
  the original 12 bytes. Neither is a publication receipt from hardware.
  A new regression covers independent ingress and destination routing.
  Final focused suite at this code revision: 13 passed, 0 failed,
  0 ignored (147.72 s wall clock), followed by strict focused Clippy
  with -D warnings (only a documentation markup fix required).
  An earlier whole-crate run lost its reporting connection and was
  stopped when the interface changed; no whole-crate pass is claimed.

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

The existing Binding deliberately leaves completion and HTT indication
ingress unqualified. The response route derives from the qualified
destination peer boot, not the indication ingress. Capture actual
original firmware command/response/indication and event routes passively under an authorized hardware lease with a
qualified MLO peer, before enabling migration. Confirm real independent
producer holds and both physical boot retirement/recovery paths; ordinary
native association and traffic alone are not MLO or migration acceptance.
No hardware lease was taken during this checkpoint. The Wave7 physical
baseline #311 is a publication gate and the current native module #355
does not yet expose a qualified MLO frontend.

## Shared peer-registry gate and complete participant ownership (2026-12-10)

The committed primary and exclusive migration generation are owned by the
original peer registry. All affected RX/MLD lookups, mapped-link queue
preparation, TX route validation, link/station deletion, association
publication, topology mutation and peer retirement are serialized with it.
A second migration handle cannot replace the original primary or reserve a
competing migration. The old TX revision is invalidated on every participating
hardware link when the transaction starts; it cannot revive on withdrawal,
rollback or successful primary publication. Unrelated stations retain admission.

The data and event barriers cover the complete original hardware-link set,
and retirement requires a physical Quiesced proof covering every original
participating boot. Prepublication withdrawal validates the complete set and
restores adapter-local gates while the registry is exclusively borrowed.
An unsolicited unmap of any original participant or failed local restoration
keeps the gate closed and requires explicit recovery. The gate never reopens
because an owning handle was discarded.

Recovered checkpoint 9e02859a0e1d82fa5cc5fe22f4f57952e531b602 contains
the eight-suite regression (68 passed, zero failed) and clean focused
strict Clippy. ARM64 Linux 6.18.64 Kbuild passed with the managed sccache
wrapper, compiler-emitted stack metadata; migration and peer-registry
frames <=608 bytes. The entire ath12k object exceeds the 2048-byte frame
limit in three unrelated UL-OFDMA functions (2272, 3152, 2112 bytes;
already reported on #252). This is not a global stack-gate pass.

Lifecycle follow-up fe840803f051896295bcc550dd8a2c0a0eaff213: 19 migration
and 11 peer lifecycle tests passed. No physical migration or production
publication acceptance is inferred. The native frontend still requires
actual MLO authorization, mapped transport owners, producer barriers and
#311 qualification.

## Owned ordered ingress and reset retirement

- df2b183cdacda497f80174293e685bfadca5bb8e: physical reset retirement of
  a migrating link first checks every original station participant's boot.
  Complete proof terminates the registry migration gate without requiring
  the initiating handle. Partial proof leaves all original owners intact.
- 36293a084254de057a5b1cc2c63a01942bbd3e9b: the registry now owns the
  qualified ingress binding and publication state. Completion batches
  and HTT indications capture the exact migration ticket at original
  serialized ingress, including original boot/VIF and observation stamp.
  A premature or post-fence event latches a registry fault immediately,
  even if it is never dispatched. No later restore can clear that fault.
- 176cb363edc76abb6fdb1354e11b9fa4a6c9c82a: each owned captured event
  increments its original boot's outstanding count. The event fence
  refuses to advance while that count is nonzero. Wrong-owner delivery
  retains the exact token; correlated delivery consumes it exactly once.
  A discarded token requires complete physical reset. Independent reset
  invalidates an outstanding token without relying on deferred dispatch.

Final test checkpoint 6b61131a51ec9125d0217a7b42cde6575b796339:
26 migration and 11 peer lifecycle tests passed, zero failures.
Strict focused Clippy passed after the test-only helper extraction.
ARM64 Linux 6.18.64 Kbuild passed using managed sccache and emitted stack
metadata (maximum migration/peer registry frame 608 bytes). Global
stack audit still failed the three preexisting UL-OFDMA frames; #252
was claimed independently to correct their storage ownership.

For eventual HIF integration, the doorbell publication and
`Owner::published` must execute under the same peer registry serialization.
Do not invoke the current self-locking HTC publish helper while already
holding that lock. Extend the original controller's publication path to
run the typed migration publication transition before dropping the lock,
with actual negotiated WMI/HTT endpoints and retained mapped send tokens.
Capture with `Completion::capture` or `Indication::capture` at original
ordered ingress, then dispatch the owned token with `Owner::deliver`.
Neither the raw wire command nor an event received after numeric-ID lookup
in deferred work qualifies. This requires coordination with the active
transport/frontend owners and actual MLO authorization; no hardware
publication is claimed.

## Implementation publication boundary

Checkpoint 1bf71fc338d9091c92463dd09baa7e66bff4eb3d latches the first
terminal timeout or clock failure before publication. Later valid stamps
cannot revive encoding. Known-unpublished withdrawal remains permitted;
late transport acceptance arms ingress and enters Recovery instead.
The combined checkpoint passed 27 migration and 11 peer registry tests,
and strict focused Clippy (`-D warnings`), using pinned nightly-2026-12-03
and managed sccache. The physical acceptance task is now #416, dependent
on #217 and #311. The portable implementation is independently eligible
for serial validation; native MLO admission, mapped publication integration,
and physical producer/route qualification remain mandatory for #416.
