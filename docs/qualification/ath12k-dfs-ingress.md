# ath12k original PDEV DFS ingress and enable publication

Issue #380, prerequisite of the actual persistent DFS composition in #377.
The pinned source is backports-7.2, ath12k/wmi.h and wmi.c, with
mac.c ath12k_mac_start and ath12k_mac_vdev_start_restart.

## Wire and ownership

The original C enum declarations, extracted and compiled using the managed
compiler, give the following IDs:

| Operation | WMI ID | TLV tag | Required value |
| --- | ---: | ---: | --- |
| PDEV DFS PHY-error offload enable | 0xa005 | 592 | pdev_id (4 bytes) |
| PDEV DFS radar detection event | 0xa001 | 596 | ten little-endian 32-bit words (40 bytes) |

The radar record retains the exact pdev_id, detection_mode, chan_freq,
chan_width, detector_id, segment_id, timestamp, is_chirp, signed freq_offset
and signed sidx. The firmware does not return the host tuning incarnation,
CAC ticket, or a qualified subchannel localization. The timestamp is a raw
firmware value, not UTC or host monotonic time.

WMI event ingress validates the entire TLV sequence, mandatory fixed prefix,
exactly one radar record, receiving CE/HTC binding, original acknowledged
radio PDEV and boot. It accepts a radar observation during unrelated prepared
or awaiting control operations without advancing those operations. Credits
are processed by the original transport. An ambiguous radar event on an
acknowledged radio faults the epoch and closes ingress; the physical recovery
owner must close producers and preserve journal exposure. Wrong boot/pipe
completions cannot mutate the current epoch.

The existing HTC controller delivers the typed owned Radar event to the
original upper protocol outside the ingress lock. The concrete #377 upper
must synchronously revoke affected RF admission before returning, correlate
potentially exposed physical tuning contexts (including retiring producers),
schedule actual TX shutdown and durable persistence, and report the correct
nl80211 radar event. Do not select an arbitrary current VDEV, narrow to the
reported detector index, treat a raw timestamp as trusted UTC, or grant CAC
credit from the report. An ambiguous context must be recovered without losing
unresolved exposure.

The native HIF startup now publishes PDEV DFS offload enable after LMAC
ring publication and before group runtime publication, using the existing
command/CE owner, matching the pinned stock ath12k_mac_start's unconditional
enable. No explicit firmware ACK is defined. The per-boot publication ticket
records only CE publication, never monitor/CAC readiness. Generic raw WMI
publication cannot bypass the typed DFS command group. Service bit 113
(DFS_PHYERR_OFFLOAD) is retained as a capability, not regional qualification.

## Detector activation

Pinned stock AP VDEV start sets chan_radar from the channel's radar flag,
freq2_radar from the channel context, passive and the actual firmware DFS
region; it waits for VDEV setup completion before beginning the host CAC
observation interval. Its CAC flag drops RX during CAC. The host cfg80211/
mac80211 timer supplies completion; WMI VDEV_DFS_CAC_COMPLETE is declared but
not handled by this pinned ath12k WMI dispatch. No synthetic firmware CAC
completion is introduced. Actual detector activation, observation continuity,
physical drain, AP/STA role constraints, journal commit and regulatory
qualification belong to #377, with native AP and fence integration.

## Qualification

116 targeted tests passed (102 CE-owner, 10 transport, 4 DFS), including
raw ABI prefix, extension/truncation/duplicate records, exact boot/PDEV,
wrong pipe, unrelated control transaction, credit return, malformed radar
fault, offload cancellation and original publication, no raw disable bypass.
Tests use original startup wire exchanges and existing hardware fixtures;
no live radar or transmission assertion.

Final ingress simplification repeated all 116 focused tests, passed the full
strict ath12k Clippy matrix (all targets/features), and compiled the actual
ARM64 kernel adapter probe against the prepared OpenWrt 6.18.64 kernel.

Read-only Wave7 stock inspection on 2026-12-08 under the campaign hardware
lease found the live 2.4/6 GHz profile (2412 MHz and 5975 MHz, both AP links
intact). Its self-managed PL/DFS-ETSI rules include 5250–5330 MHz indoor DFS,
5490–5590 MHz DFS, 5590–5650 MHz DFS with 600000 ms CAC, and 5650–5710 MHz
DFS. Advertised radar widths alone do not prove a usable 5 GHz detector in
the selected profile. No RF configuration was changed and the lease was
released. Actual native 5 GHz detector activation and radar qualification
remain part of #377; no stock or synthetic report constitutes that proof.
