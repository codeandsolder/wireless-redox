# ath12k independent behavior gate (#287)

The shared retirement (#347) removed the legacy comparisons, including the
beacon harness introduced by the production foundation. The independently
specified tranches #304–307 are published. The inventory below maps every
ath12k comparison example from the pre-retirement revision
0d31f04cc061fe4b1a0140c327903dc8f0b98ca1 and the later beacon comparison
to the native behavior gate. For each domain, its Rust comparison example,
shell parity entrypoint and C oracle are retired, not renamed or retained as
an executable acceptance gate. The profile script used the ath12k-profile
name; the corresponding example was radio_profile_reference.rs.

| Retired domain | Native tests in crates/ath12k/tests and observed contract |
|---|---|
| ce | behavior_boot_qmi, behavior_tx_rings, ce_hw, ce_owner, ce_irq, ce_refill: mapped extent, status metadata, ownership and reset |
| control | behavior_wmi_control, control, transport, vdev, peer: exact command layouts, transactions, response identity and rejection |
| firmware-files | board_data, firmware_files, firmware_boot, qmi_download, wlfw: input and transfer bounds, board selection, completion and failures |
| htt | behavior_rx_monitor, htt, ppdu_telemetry: independent command bit fields, report and monitor mode semantics |
| mgmt-tx | mgmt_tx, wmi_mgmt: exact frame/cookie ownership, completion, cancellation and reset |
| monitor | behavior_rx_monitor, monitor, monitor_control, monitor_mpdu, monitor_status: capture geometry, DMA extent and flags |
| qmi | behavior_boot_qmi, qmi, qmi_boot, qmi_download, qmi_group, qmi_host, qmi_session, qmi_target, qmi_wlan, wlfw: message extents, grants and lifecycle |
| radio-profile | behavior_boot_qmi, radio_profile: channel edges, rate selectors and capability intersection |
| rx | behavior_rx_monitor, rx_wire, rx_owner, rx_msdu, rx_admission: framing, terminal completion, admission and ownership |
| rx-compact | behavior_rx_monitor, rx_compact: independent fragments, length publication, malformed and atomic rejection |
| rx-decap | behavior_rx_monitor, rx_decap: preserved header, scatter boundaries and reconstructed frame semantics |
| scan | scan: exact channel/SSID command extents, event identity, abort and completion |
| srng-reo | behavior_tx_rings, srng, reo, reo_descriptor, reo_peer, reo_wire, ring_io: FIFO, wrap, replay and queue ownership |
| tcl | behavior_tx_rings, tcl, tx_packet, tx_publication: descriptor semantics, ordinary/scattered ownership and completion |
| wbm | behavior_tx_rings, wbm: terminal vs diagnostic events and original cookie ownership |
| wmi-assoc | wmi_assoc, peer: association fields, capabilities and lifecycle |
| wmi-beacon | wmi_beacon, ap_control: literal command and status bytes, TIM offset, padding, malformed input, unsequenced status and template ownership |
| wmi-init | wmi_startup, runtime_start, platform_group: resource/extension wire fields and startup ordering |
| wmi-key | behavior_wmi_control, wmi_key, key_program: cipher selectors, material extents, installation/removal and stale completion |
| wmi-peer | wmi_peer, peer: exact command and peer identity/lifecycle |
| wmi-regulatory | wmi_regulatory, control: channel/rule layout and independent regulatory authorization |
| wmi-startup | wmi_startup, runtime_start: service bitmaps, negotiated capabilities and staged startup |
| wmi-vdev | behavior_wmi_control, vdev, ap_control: raw selector bytes, transmitting/nontransmitting BSSID and lifecycle |

The shared MSDU/PHY/regulatory comparisons were retired by their shared-layer
owners. The remaining declaration-only nl80211 schema generator is a
userspace ABI check, not a legacy behavioral oracle; its shared build helper
is outside this task.

The beacon fixtures use fixed numeric WMI command/tag identifiers and the
packed layouts in the pinned backports ath12k/wmi.h and ath12k/wmi.c
(see docs/reference.md for the source revision), not Rust's own message
parser or legacy generated output. They assert the literal bytes on both
sides of the command/event boundary, including untouched output and padding.

Physical AP/STA association, traffic, RF permission, and reset qualification
remain separately tracked production integration and physical acceptance
tasks. No RF operation is established by retirement of the old harnesses.
