# Native Wave7 production module

## Module contract

The intended ARM64 module is wireless_ath12k_native.ko with device-tree
aliases qcom,ipq5332-wifi and qcom,qcn6432-wifi. One module-owned native
nl80211 family and netdev notifier serve all physical members. Initial
publication is one wiphy per physical radio, with no logical MLO claim.
Native production must not link the legacy cfg80211/wiphy/netdev bridge.

The module-level owner orders registration of the family, callback routing
slot, and platform bus; destruction reverses that order. The physical group
owns private resource preparation, original WLFW and HTC controllers and the
sole recovery cursor. BootControl selects the actual chip-specific host
advertisement and forwards asynchronous faults to the original group
coordinator. It does not duplicate firmware startup or remoteproc shutdown.

Publications creates one linear group recovery owner and clonable startup
handles. Each exact original boot can reserve, prepare, attach and publish
one wiphy. Post-reservation failure retains the original transaction for
fenced retirement, even before logical visibility. The WLFW startup gate
serializes publication with group invalidation. The slot mutex is not held
across Core, Linux device registration, command joins or hardware work.
GroupRecovery closes shared admission and upper producers, joins commands and
upper work, and retires wiphys only after the actual DevicesDrained proof
covers the entire original inventory. The original upper owner must actually
join and drain its producers; it is not replaced by a diagnostic stand-in.

## Firmware and capability provenance

Pinned OpenWrt source revision
cddc97c3999149e28f42fe0a2f5ede28868d7506 (backports 7.2):
ath12k/wifi7/hw.c, ath12k/qmi.c and ath12k/qmi.h, and
701-wifi-ath12k-add-qcn6432-hybrid-support.patch.

IPQ5332 advertises CNSS_QDSS_CFG_MISS (bit 3); QCN6432 advertises the
root OF model (at most 64 bytes) without that feature bitmap. Neither
advertises internal sleep clock. The retained per-device DT resource owns
the memory-mode selector. Normal fresh boot uses calibration_done=0;
do not infer completed calibration. M3 loader ownership remains remoteproc.

Published captures the matching acknowledged firmware boot, selected PHY,
permanent MAC, actual physical parent and ordered band inventory. Common
role/feature capabilities must come from the implemented host frontend;
the board and regulatory owners remain separate. The common profile
rejects roles outside the physical Station/AP/Mesh/Monitor set and rejects
MLO during separate-wiphy qualification. Physical occupied spectrum is
the union of 20 MHz intervals, retaining gaps; the same implementation
is used by MT7925. It does not establish regulatory authorization.

## Qualification boundary

Use scripts/ath12k-production-qualification.sh with the original prepared
Wave7 kernel output, private campaign build scratch and the managed
kernel make wrapper. It requires the native kernel configuration and
real sender-cookie exports, builds the actual module and checks AArch64,
release/vermagic, both OF aliases, imports and emitted stack frames.
It must not treat a metadata-only adapter object as a module pass.

Checkpoint evidence: focused ath12k qmi_host (6), ath12k radio_profile (6)
and mt7925 profile (7) tests passed, with strict affected Clippy passing.
Actual Linux 6.18.64 ARM64 Kbuild compiled the adapter graph (module.o)
and target Rust crates. The concrete production module entry is not yet
linked or qualified: it requires the shared physical DMA fence owner
from #354, plus the real upper callback and capability composition.
The package contract is coordinated with #272; the AP/STA control and
packet owners are coordinated with #356/#357. A success-returning
diagnostic fence, dummy hardware consumer or legacy fallback is not an
acceptable substitute. Physical qualification requires the exclusive
coordinator hardware lease and actual target evidence.
