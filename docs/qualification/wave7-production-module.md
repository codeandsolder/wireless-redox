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
Both drivers derive their own capabilities using the shared IEEE HT/VHT/HE/EHT
wire types and a single native wiphy serializer. EHT MCS/NSS and PPE
attributes carry their actual wire extent rather than backing-array padding.
The shared report requires identical physical channel order and retains all
intrinsic PHY restrictions even after live regulatory policy is installed.

## Global regulatory source

Native family initialization first loads the installed regulatory.db and
regulatory.db.p7s through the kernel firmware loader. The signature must
validate against the dedicated regulatory certificate anchors in the target
kernel source (sforshee and wens), not the system module-signing trust ring.
The native package must supply both firmware objects and build in
CONFIG_SYSTEM_DATA_VERIFICATION; no unsigned database fallback is provided.

The shared cfg80211 regdb parser handles version 20 collections, exact ordered
rules, DFS region, CAC duration, flags and WMM records. A single verified
database owns both the exact nl80211 report and the independent normalized RF
source. In v20 the 6 GHz power class is not explicit: the original generic
spectral ceiling and flags constrain the independently selected class. No
NO_IR or NO_CLIENT flag is invented. Class-specific firmware and board
authority, network evidence and AFC for standard-power initiation remain
independent requirements. Family registration hands the verified database and
world snapshot to the concrete global control constructor; any subsequent
country change requires revocation of the original radio owners.

Wave7 ath12k is explicitly firmware self-managed, as in the pinned
backports 7.2 ath12k_reg_init() and Linux ignore_reg_update(). The
global verified domain is used for global GET_REG discovery and
kernel-managed devices, not intersected a second time into Wave7 RF
admission. Initial Wave7 radio programming uses its original boot
firmware domain; an explicit user country hint uses the actual correlated
firmware country command. The global world table has no 6 GHz entry and
must not suppress an otherwise authorized self-managed radio.
HostDomain makes the distinction explicit in shared policy; real
firmware and board sources, per-class and network authority, DFS and
AFC requirements remain unchanged. MT7925's existing kernel-managed
board policy continues to use the original host domain.

Native scan input retains the original physical radio, power evidence
and optional explicit user country through programming. Actual firmware
rules determine the region-specific upper-5 GHz exception and independent
EIRP/PSD/gain limits; the self-managed preflight does not presume a global
country. Indoor-only rules prohibit outdoor transmission, not passive RX.

Firmware rule alternatives retain their original ordering, using the same
ordered selection and AUTO_BW calculations as the global source (Linux
reg.c freq_reg_info_regd and reg_get_max_bandwidth_from_range). Separate
board, firmware and network constraints still intersect. The original
ath12k ETSI weather radar split applies 600000 ms CAC only to the
intersection with 5590-5650 MHz, not the entire DFS band or all mapped
ETSI-like firmware regions. A materialized firmware domain contains the
selected role/power-class rules, actual alpha2 and DFS region, and exact
completed scan program channels. Its revision and original program ticket
must remain current; it is not itself an RF grant or a firmware ACK of the
scan list. The concrete radio owner must revoke grants when superseded.

The released 2026.09.03-1 fixture is test-only (182 countries, 1014 ordered
references). Run the cfg80211 regdb test and the isolated real-kernel signed
loader qualification. The latter builds the actual loader helper against a
signed x86 kernel, loads it only in a disposable guest and proves acceptance,
rejection of modified data, missing/truncated signatures and an unrelated
signer, then successful restored load and unload. It is not a Wave7 DMA,
firmware or production-entry qualification.

## Qualification boundary

Run `scripts/ath12k-production-qualification.sh KERNEL_OUTPUT SCRATCH ARTIFACT_DIR MANAGED_KERNEL_MAKE`
with the original prepared Wave7 kernel output, private campaign build
scratch, a new destination directory and the managed kernel make wrapper.
The script requires a clean committed source tree, native kernel configuration,
module unload support and real sender-cookie exports. It builds the actual
module and checks AArch64, release/vermagic, both OF aliases, module entry
symbols, imports and emitted stack frames in all five Rust objects.
After all checks pass it atomically retains the exact validated .ko and its
SHA-256, source/ABI, import and frame receipts for the leased physical bind.
Temporary build objects are removed regardless of the result.
A metadata-only adapter object is not a module pass.

Checkpoint evidence is retained in the campaign worker records. The
recovered adapter graph compiles against the actual Linux 6.18.64 ARM64
Kbuild ABI; all five Rust object frame maxima are below 2048 bytes.
The concrete production module entry is not yet linked or qualified:
it requires the shared physical DMA fence owner
from #354, plus the real upper callback and capability composition.
The package contract is coordinated with #272; the AP/STA control and
packet owners are coordinated with #356/#357. A success-returning
diagnostic fence, dummy hardware consumer or legacy fallback is not an
acceptable substitute. Physical qualification requires the exclusive
coordinator hardware lease and actual target evidence.
