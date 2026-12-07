# Wave7 native AP control — implementation status

Issue [#356](https://github.com/codeandsolder/wireless-redox/issues/356). This
checkpoint is an adapter component, not a production hardware qualification.

## Ownership

`kernel/adapter/wave7_control.rs` contains the AP and remote-peer composition.
The frontend serializes them with the original inventory, regulatory grant,
VDEV, firmware peer registry, shared MAC AP lifecycle and radio-wide power-save
pool. No separate firmware peer table or TIM authority is introduced.

- `Ap` retains the qualified grant and beacon through START, replacement,
  STOP and terminal receipts. The original self peer and VDEV remain owned by
  the frontend. `data_grant` rechecks the exact running hardware/RF context.
- `Ap::unassociated` admits initial clear management only after exact VDEV,
  original boot, source radio, RF channel, BSSID and peer-absence checks.
  A reserved, closing or faulted peer does not become an unknown peer.
- `ApPeer` allows creation before association, retains negotiated association
  parameters across asynchronous WMI/REO work, registers the AID in the original
  AP and station in the radio-wide power-save pool. The frontend retains its
  original RX, TX and key owners. Hardware activation requires actual peer
  association and queue evidence. Normal and fenced retirement return the AID
  and station registration after producer drainage.
- `SingleAssociation` captures the bounded variable legacy, HT, HE and EHT
  rate data without borrowing the transient netlink message. MLO is rejected.

## Evidence

Pinned Linux 6.18.64 ath12k `mac.c` AP beacon and VDEV start sequence,
`ath12k_peer_assoc_h_basic`, `ath12k_peer_assoc_h_crypto`, and
`ath12k_mac_station_authorize` were reviewed. AP authorization is host-side
in the reference; the explicit WMI peer authorization parameter is used for
station VIFs. Reference also sets AP_LINK_PS; actual firmware power-save
capability must qualify the selected policy, not be inferred from station
capabilities.

Focused portable regression: `cargo test -p wireless-ath12k --test ap_control
--test wmi_mgmt --test peer` (19 passing before retained-association addition;
subsequent ap_control run 4/4). Strict affected Clippy passed after the addition.
ARM64 pinned target `ath12k_adapter_check.o` compiled with all new AP and peer
methods concretely instantiated in an isolated qualification scratch copy.
Largest new measured individual stack frame: ApPeer::associate, 1632 bytes.
The temporary probe wiring is not a production module entry.

## Outstanding integration

Complete netlink station capability derivation and authorization, exact known
peer/preassociation management RX and protected management TX, key and BA
operation dispatch and recovery, plus actual module-entry (#355) and datapath
(#357) composition. Do not advertise independent beacon/probe/association
offload templates, firmware 802.1X/PMK handshake offload, or MLO from this
implementation. Physical association and full target integration remain to be
qualified. Keep the issue open until the complete behavior passes the serial
campaign validator.

## Management RX follow-up

Established AP RX now checks exact VDEV incarnation, live RF channel and
acknowledged, non-transitional firmware association before invoking the
shared PMF/BIP/AEAD admission and replay authority. Cryptography can run
outside the IRQ-safe peer-registry lock while the process-context owner
retains the original peer. A known preassociation peer has its own exact
identity route; closing peers cannot use unknown-peer fallback. Five
focused management tests and strict affected Clippy pass; the expanded
concrete ARM64 adapter probe compiles.

Physical qualification uses the campaign hardware lease API. Acquire
Wave7 and the client radio (Asus AX200 or Wyse MT7925) atomically for 30
minutes, run physical commands via hardware-run, renew and release with
the receipt. Preserve wired management connectivity. Wave7 is currently
leased by #354; production module registration #355 is still open, so no
native AP association evidence yet. Do not reserve radios while doing
host-only development.
