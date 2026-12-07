# Qualcomm dynamic MU-EDCA feedback — software qualification

Issue #335 implements the independent software phase of #249. Use the
existing shared mac80211 MU-EDCA owner (#248) rather than a second
contention or beacon authority.

## Static source evidence

The decoded event is present in all four archived stock 067/WBE1.4 PD1
and PD2 images. The recovery notes and original firmware offsets are
documented in
https://app.notion.com/p/42ef74be902081aeb437c718f3b233f2.
The source disassembly is on Acer under
/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata.
PD2 d02403ec..d0240410 constructs the four local byte records, the named
trace at d0240418 identifies their fields, and d02405cc..d02405fc
deinterleaves them into four LE32 wire arrays. The send sequence
d0240604..d024060c derives event ID 0x1d01e. The corresponding constructors
and sends in the other images are b021e1d4/b021e210,
b022ca3c/b022ca78 and d024a258/d024a294.

Stock host consumers: rootfs-067/lib/modules/5.4.213/wifi_3_0.ko
extract_muedca_params_tlv at .text 0x2ff60..0x2ffe0 converts the PDEV
and copies the arrays; qca_ol.ko ol_extract_muedca_params_handler
0x49c1c..0x49e74 iterates eligible AP VDEVs, compares per-AC values,
increments the four-bit update count on change, and requests beacon
updates. It retains a locally owned extra field. Neither the presence
of the code nor this static ABI analysis proves target feature enablement.

## Event layout and conversion

WMI T2H ID 0x1d01e (24-bit), TLV header 0x032a0044.
Fixed value 68 bytes, record 72 bytes including TLV header, message
76 bytes including the WMI header. Offsets below are relative to the TLV
header; all fields are little-endian 32-bit words.

| Offset | Field |
| ---: | --- |
| 4 | Firmware PDEV |
| 8 | AIFSN[4] |
| 24 | ECWmin[4] |
| 40 | ECWmax[4] |
| 56 | Timer[4] |

Arrays are BE/BK/VI/VO, not the native scheduler's VO/VI/BE/BK.
The entire fixed record must be present exactly once and have the
qualified size. Other structurally valid TLVs are left to the original
message consumer. Validate all 16 values before exposing the proposal.
No silent narrowing, inverted exponents, AIFSN 1 or out-of-range values;
no zero timer in a present HE MU-EDCA table. AIFSN zero disables STA
contention, not trigger-based service. The shared Record type owns the
actual exponent and timer validation and eight-TU wire duration.

The event has no ACM, ordinary AP EDCA, TXOP, QoS Info flags, VDEV,
beacon update count, source timestamp, source serial or transaction
generation. Preserve the local fields and do not manufacture the absent
ones. A zero timer or invalid AC is not a request to withdraw a policy
or partially publish a table.

## Ownership and integration

The existing radio/VIF lifecycle and AP beacon owners establish one
Binding (acknowledged VifTarget and shared AP-link Identity) per eligible
AP link; the adapter owns exactly one shared ap::Authority in Device mode.
It is created only after actual firmware policy/capability qualification
and explicitly enabling a MU table. Host adaptation uses the existing
Host authority instead; do not activate both controllers.

At ingress assign a unique nonrepeating serial and original receipt
timestamp in the shared authority clock, retain the original boot/radio,
and resolve the exact eligible AP-link binding and confirmed joined
generation at receipt. A PDEV event is not a VDEV event. If the owner
fan-outs to multiple eligible AP links, bind each delivery to its own
VIF incarnation, shared link identity and base generation. Do not replay
a queued old delivery with a newly constructed identity or generation.
Fence old sources before re-use, reset, controller-mode changes or
link retirement; the event itself has no firmware nonce to solve this.
This is a serialized host-side ingress ordering contract, not proof
that a delayed firmware observation was actually generated after the
current baseline. Parent #249 must qualify the original producer.

Shared ap::Authority::begin_initial can stage the actual configured
baseline independently of feedback, avoiding an AP-start dependency
cycle. begin_device now returns Option<Publication>: on an already
confirmed generation, identical configuration consumes the original
serial and advances the same authority clock without allocating a
transaction or incrementing the wire count. Initial state requires real
publication. Source timestamp and serial are monotonic, the original
base must match, and age is explicitly bounded. No-op uses the same
busy/closed/uncertain and clock checks as changed proposals. All
physical publication state remains in the shared authority.

A changed proposal preserves actual AP local EDCA and QoS flags/ACM
while replacing the complete advertised MU table. Stage the complete
new IE and physical policy together under the same AP ownership.
Revalidate immediately before visibility; finish Applied only with the
actual joined immutable beacon and physical application receipt.
A rejected transaction consumes its accepted feedback, but changes
neither current count nor confirmed configuration. A partially visible
or unknown outcome invalidates confirmation and prevents further
updates until a real producer fence and fresh owner. A WMI indication,
successful submission, or staged beacon alone is not Applied.

## Verification and remaining hardware work

Eight independent driver behavioral tests use literal synthetic event
bytes from the recovered four-array layout, not an oracle. They check
exact category mapping, all truncations, malformed/duplicate fixed
records, invalid high bits and all-AC rejection, preservation of local
policy, exact HE IE bytes, original identities/generation/time, no-op
serial consumption, joined outcomes, disabled/STA rejection, and
separate two-link fan-out with independent receipts.

Eleven shared MU-EDCA behavior tests, including the new regression for
no-op and initial publication, exercise device/host authority, exact
counts and wrap, timer transitions, stale source order and rejected
transaction clock. The changed shared API has no other production call
sites in the claimed base.

Parent #249 owns actual IPQ5332/QCN6432 WMI dispatch, source fencing,
feature enablement/exclusive controller qualification, exact AP/MLD-link
fan-out and beacon-template/physical integration, plus on-air inspection
and mixed HE/legacy client traffic performance. No hardware commands,
feature enablement or live radio measurements were performed here.
