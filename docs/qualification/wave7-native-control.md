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
- Controlled-port authorization uses the original key ownership authority.
  AID and radio-wide power-save registrations are returned on normal/fenced
  retirement after producer drainage.

## Qualification

Pinned Linux 6.18.64 ath12k mac.c peer association helpers (basic, crypto,
rates, HT, VHT, HE, HE 6 GHz, SMPS, QoS, PHY mode, EHT), mac80211 capability
parsing and nl80211 station operations were reviewed. Reference AP authorization
is host-side; station VIF WMI authorization is not an AP replacement.

Focused portable tests exercise reference-derived expected values, malformed
capability combinations, common bandwidth/stream limits, beacon security,
management and port policy, and station decoding. These are not a compiled C
differential. Strict affected Clippy passes. Concrete ARM64 adapter probes
instantiate association, management and authorization methods in a temporary
qualification copy; this does not establish production module registration.

## Outstanding integration

Complete retained station mutation/reauthentication state across partial
NEW_STATION and SET_STATION requests, key and BA operation dispatch/recovery,
and actual frontend module-entry (#355) and datapath (#357) composition.
Do not advertise independent beacon/probe/association templates, firmware
802.1X/PMK handshake offload, or MLO.

Physical association requires production module registration and a campaign
hardware lease for Wave7 and the client radio, preserving wired management.
Do not reserve radios during host-only work. Keep the issue open until the
complete behavior passes the serial campaign validator and physical checks.
