# Wave7 production module

## Physical RF ownership

The immutable Acer Wave 7 RF selection belongs to the original platform
binding, not the QMI board-data identity. The package's two device-tree
profiles select opposite GPIO 49/50 values and matching calibration
firmware. The IPQ5332 integrated radio is connected to 2.4 GHz; QCN6432
board 0x53 is connected to 5 GHz, and board 0x91 is connected to 6 GHz.
A missing or unknown QCN6432 selector fails platform preparation before
the original UserPD is acquired. The bound device must be a platform
device on the acer,wave7 machine. The C boundary only reads the exact
single-cell DT property; native Rust owns the RF policy.

Binding retains Wave7Rf, from which the chip and physical band are
derived. Exact callback and assembly identities include that RF choice.
The boot-scoped wiphy inventory intersects the connected band with the
original firmware PHY capabilities; it cannot advertise the disconnected
front end. The selected RF path does not confer regulatory admission.

Pinned backports 7.2 (OpenWrt revision
cddc97c3999149e28f42fe0a2f5ede28868d7506), ath12k/qmi.c and
ath12k/core.c, use the correlated QMI target identity for board-data
lookup and QMI transfer file ID. Do not substitute the DT selector for
that identity. The OpenWrt native package verifies the matching physical
firmware/calibration manifest separately.

## Actual router evidence

Read-only leased observation on 2026-12-08, stock ath12k, Linux 6.18.64,
boot a0a58c7e-3367-47f1-b2ce-6817babc4ff1:
- Root compatible: acer,wave7 qcom,ipq5332.
- QCN6432 DT qcom,board_id: 00000091 (big-endian).
- QCN6432 QMI board ID: 0xff; IPQ5332 QMI board ID: 0xffffffff.
- Operating links: 2412 MHz / 20 MHz and 5975 MHz / 160 MHz.

Both leases were released after read-only inspection. This is physical
evidence of the board identity distinction, not native driver RF
qualification.

## Original group composition

Binding owns the chip-specific host advertisement. IPQ5332 advertises
QDSS configuration-missing; QCN6432 supplies the actual root DT model
(up to 64 bytes). WLFW retains the real memory mode, and a fresh normal
boot does not claim completed calibration or an internal sleep clock.

The original platform group prepares private member owners before
publication. BootControl routes asynchronous failures to the physical
group coordinator; it does not join the notifying WLFW worker.
Publications and GroupRecovery share the same group inventory and
registration slots. The concrete fence and upper owners must establish
producer drainage and hardware quiescence before retiring the group.

Physical spectrum ranges use the shared IEEE 802.11 union of occupied
20 MHz intervals, preserving gaps rather than advertising a continuous
min/max envelope. MT7925's equivalent implementation must migrate to
this shared helper after coordination with its current file owner.

The production Kbuild excludes the legacy netdev helper and emits stack
sizes for all five Rust objects. The production qualification script
requires a clean committed source tree and checks the actual linked
ARM64 module, native-only target configuration, OF aliases, imports,
entry/exit symbols, ABI release and stack bounds. The exact qualified
module bytes and receipts are retained for physical qualification.

## Checkpoint qualification

Focused platform_group, qmi_host, radio_profile and ul_ofdma tests:
29 passed. Strict affected Clippy, shellcheck and shell syntax passed.
The original UL OFDMA streaming revalidation fix was recovered from
696d9a7; the previously reproduced ARM64 3152-byte stack frame is now
below the 2048-byte target bound. Native ARM64 object compilation against
prepared Linux 6.18.64 succeeds: module 1968, ath12k 1952, mac80211 1744,
cfg80211 1456, ieee80211 544 bytes maximum. Managed sccache and pinned
nightly used.

## Integration boundary

Earlier architectural checkpoint 933c924 remains in the campaign
checkpoint archive. Its shared PHY/wiphy report, verified regulatory
database and per-radio policy changes must be reconciled with currently
owned shared files. The concrete module still requires the actual DMA
fence (#354), upper AP/STA control (#356) and packet/completion ownership
(#357), including reconciliation of the recovery interfaces with the
actual producer drainage and powered DMA fence sequence.
No dummy fence, unconnected upper or legacy fallback is permitted.
This checkpoint is not a linked or physically bound native module.
