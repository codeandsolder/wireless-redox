# Wave7 native AP control — implementation status

Issue [#356](https://github.com/codeandsolder/wireless-redox/issues/356). This
is an adapter component, not production hardware qualification.

## Ownership and behavior

The frontend serializes AP and remote-peer owners with the original inventory,
regulatory grant, VDEV, firmware peer registry, shared MAC AP lifecycle and
radio-wide power-save pool. There is no separate peer table or TIM authority.

- AP START, beacon replacement and STOP retain the qualified RF grant and
  beacon until terminal receipts. Live replacement cannot change RSN/WPA
  security elements or privacy. Handshake requirements come from the actual
  advertised security, not independent userspace guesses.
- Initial clear management RX checks the exact VDEV incarnation, boot, source
  radio, channel, BSSID and peer absence. Known preassociation peers have a
  separate exact identity route; closing peers cannot use unknown-peer fallback.
  Established RX also requires acknowledged non-transitional firmware
  association and uses shared PMF/BIP/AEAD admission and replay authority.
- Management TX retains the original DMA and status ownership for clear,
  protected unicast and group-BIP frames.
- The station decoder preserves WME/U-APSD, operating mode, HE 6 GHz and
  explicit station flag changes. NEW_STATION requires the reference mandatory
  attributes and normalizes implicit authenticated/associated state at the
  external ABI boundary.
- ApPeer association consumes a typed nl80211 Peer and physical StationPolicy,
  rather than arbitrary prebuilt WMI parameters. It derives legacy/HT/VHT/HE/
  EHT parameters from the acknowledged VDEV and boot-derived radio profile.
  Directional MCS maps, bandwidth, NSS ratio, aggregation and PPE are derived
  from the common capabilities. SingleAssociation owns all variable fields
  across asynchronous WMI/REO work. MLO is not supported.
- Partial station changes retain the original nl80211 intent; the shared
  port is the sole authorization authority. Disassociation closes admission,
  retires the old REO queues and returns the AID/PS registration without
  deleting the firmware peer. Reassociation requires fresh WMI evidence.
- Pairwise/GTK changes retain exact original key operations and WMI/REO
  completions. Identical live reinstall does not reset counters; replacement
  waits for removal. Previously active hardware TX keys cannot be restored
  without TX PN evidence. Group BIP uses the AP's own IGTK table and actual
  host IPN, with selected epoch revalidation before management publication.
- RX ADDBA/DELBA derives aggregation mode from the acknowledged association.
  The original REO queue owns the agreement and only installs or clears it
  after the exact update status. The command modifies window/SSN, not PN.
  Failed updates fault that queue; timeouts require original boot fencing.
  TX BA remains firmware-owned, matching ath12k. RX BA dispatch consumes
  admitted management, bound to association revision and authenticated key
  epoch. PMF policy derives from the negotiated station and actual key table.
  ADDBA replies use the original management TX owner and interface sequence
  authority; success requires the acknowledged REO agreement epoch, rechecked
  at publication. Declines preserve the original dialog token and TID.

## Qualification

Pinned Linux 6.18.64 ath12k mac.c peer association helpers (basic, crypto,
rates, HT, VHT, HE, HE 6 GHz, SMPS, QoS, PHY mode, EHT), mac80211 capability
parsing and nl80211 station operations were reviewed. Reference AP authorization
is host-side; station VIF WMI authorization is not an AP replacement.

Focused portable tests exercise reference-derived expected values, malformed
capability combinations, common bandwidth/stream limits, beacon security,
management and port policy, station decoding/retention, peer disassociation,
key replacement and exact REO command/status handling. These are not a compiled
C differential. Concrete ARM64 adapter probes instantiate association,
management, authorization, key and BA methods in a temporary qualification
copy; this does not establish production module registration. Association
preparation now uses staged bounded calls; the largest measured Wave7 AP
control frame in the latest concrete probe is 1840 bytes (BA reply
preparation), below the 2048-byte qualification target. The latest focused
management/key/REO regression run passed all 32 tests and strict Clippy.

## Outstanding integration

Complete actual frontend module-entry (#355) and datapath (#357) composition,
including sole port borrowing, management dispatch and physical producer
gates around key and BA updates. Join RX BA inactivity timers and the existing frontend's management TX
queue and per-TID RX producer fences to the admitted management path. Current small-layout REO
descriptors permit a 256-slot maximum; 1K EHT requires a separately qualified
descriptor-layout transition (not rewriting live descriptor headers).
GTK default selection is host state until actual firmware multicast selection
is qualified. Hardware TX PN query/restore, extended pairwise key IDs and
BIGTK are not qualified; do not advertise them or independent beacon/probe/
association templates, firmware 802.1X/PMK handshake offload, or MLO.

Physical association requires production module registration and a campaign
hardware lease for Wave7 and the client radio, preserving wired management.
Do not reserve radios during host-only work. Keep the issue open until the
complete behavior passes the serial campaign validator and physical checks.
