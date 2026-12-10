# Qualcomm TWT live integration (#341)

Software checkpoint; physical acceptance requires #311. The exact stock
wire ABI and its known limitations are recorded in
[the #339 implementation evidence](features/228-ath12k-implementation.md).

## Original ingress and association

The acknowledged per-boot WMI endpoint and physical radio qualify the
original event stream. HTC rejects wrong boots and physical CE routes.
TWT radio results must identify the acknowledged firmware PDEV; known
TWT records are checked including the complete nested parameter extent.
The CE ingress returns the original CPU packet and exact WMI extent,
with the original transmit pipe to poll. No dialog or VDEV number is
promoted to a live peer incarnation by the decoder. ACK, radio result,
dialog result and unsequenced notification are separate record types;
an ACK is not a successful installation receipt.

A scope binding is constructed for the original associated peer and
captures its registry TX revision. Preparation, validation immediately
before publication, and completion reject any other association revision,
even when the firmware peer mapping is unchanged. Retain the binding
with its original scope; a reassociation must retire the original scope
and establish a fresh one. An old binding cannot be reused to prepare
a new command after reassociation.

Tests on the campaign pinned nightly-2026-12-03 with managed sccache:
105 CE ownership tests and 10 TWT dialog tests pass. New cases exercise
the original endpoint, wrong boot/CE pipe/PDEV/secondary endpoint,
malformed records, nested 64-bit TSF and an association update retaining
the identical numeric firmware mapping. These are software results.

## Remaining production and physical gates

The production protocol must consume Event::Twt on the original boot,
retaining its packet through ordered dispatch. A concrete radio policy
and original per-dialog publication owner must join the shared TWT
authority to CE descriptor/doorbell commit and retain the exact pending
operation until terminal evidence or fenced recovery. The WMI dialog
selector has no action generation; a matching ID, firmware ACK, or even
the association revision does not prove a delayed event belongs to the
current action. Prevent handle reuse until the original producer and
ordered delivery are drained. Revalidate association and RF eligibility
at actual publication.

Do not infer role eligibility or bit-11 polarity from command existence.
Before any RF qualification, establish the boot's advertised services,
radio enable policy, actual association, negotiated schedule and clock
mapping. The examined PD2 nudge handler logs and returns; do not claim
working nudge from an encoded request alone. Physical service windows,
wake/teardown, reset behavior and power/latency measurements remain
unqualified. No Wave7 hardware lease was acquired for this checkpoint;
the native baseline and critical-path owners retain precedence.

## Recovered radio-enable policy

Static source evidence: Acer Predator T7c rootfs-067, original
`lib/modules/5.4.213/umac.ko`, SHA-256
`733d48b80b05f28bbedbb0639a8d25b79b682641c7150f0b72ca34d00f09292e`.
`wlan_twt_cfg_init` (0x2cbd70–0x2cbf18) reads the configuration
fields into the component; `wlan_twt_send_enable_cmd`
(0x2cc258–0x2cc404) copies the sixteen fields in order into its
zero-initialized host command structure. In the corresponding
`wifi_3_0.ko`, `send_twt_enable_cmd_tlv` (0x33694–0x33878)
copies those words after the translated PDEV.

The stock `cfg_meta_lookup_table` in umac.ko .rodata begins at
0x20e1c, with 493 entries of 28 bytes. The TWT entries occupy
0x21618 through 0x21810. Each configuration value offset, type and
range can be resolved through the string pointer and the numeric
handler at 0x1ff4f8 (loads offset at entry+4, min/max at +16/+20).
These are host configuration limits, not independently established
firmware limits.

| Word | Config offset | Original configuration name | Host domain |
| --- | --- | --- | --- |
| 0 | 0x134 | twt_sta_config_timer_ms | u32 |
| 1 | 0x138 | twt_mbss_support | bool |
| 2 | 0x13c | twt_default_slot_size | u32 |
| 3 | 0x140 | twt_congestion_thresh_setup | 0–100 |
| 4 | 0x144 | twt_congestion_thresh_teardown | 0–100 |
| 5 | 0x148 | twt_congestion_thresh_critical | 0–100 |
| 6 | 0x14c | twt_interference_thresh_teardown | 0–100 |
| 7 | 0x150 | twt_interference_thresh_setup | 0–100 |
| 8 | 0x154 | twt_min_no_sta_setup | 0–4096 |
| 9 | 0x158 | twt_min_no_sta_teardown | 0–4096 |
| 10 | 0x15c | twt_no_of_bcast_mcast_slots | 0–100 |
| 11 | 0x160 | twt_min_no_twt_slots | 0–1000 |
| 12 | 0x164 | twt_max_no_sta_twt | 0–1000 |
| 13 | 0x168 | twt_mode_check_interval | u32 |
| 14 | 0x16c | twt_add_sta_slot_interval | u32 |
| 15 | 0x170 | twt_remove_sta_slot_interval | u32 |

The named RadioPolicy type replaces the positional word array and
enforces these recovered configuration ranges before encoding. The
test verifies independent field positions and rejects out-of-domain
values without modifying the destination. It deliberately does not
choose policy defaults or infer timer units beyond the original names.

The enable TLV flag construction at 0x33788–0x33820 maps host
byte +0x4d bits 0/1/2 to wire bits 0/1/2, host byte +0x4e
to bit 6, and conditionally, when byte +0x4c is nonzero,
sets bit 3 and copies low bits of words +0x44/+0x48 to
bits 4/5. In umac.ko, wlan_twt_send_enable_cmd sets byte
+0x4c to one, bit 1 of byte +0x4d to one and its bit 2
from MBSS support. The responder enable path at 0x2cd018
checks its configuration, sets word +0x44 to one and sets
word +0x48 and byte +0x4d bit 0 from broadcast responder
configuration. Preserve independently qualified flags; this static
mapping is not yet a physical role or service enable receipt.
The extended event/tx/rx registration entry points at
0x2cc420–0x2cc438 are stubs in this stock host build, another
reason not to infer live dialog service availability from their
presence.

The actual shipped file `ini/internal/global_i.ini` in rootfs-067
(SHA-256 `e45f22d3e71b2db176213e81bb6c75da0ad4914488b4a42641af85d420282192`,
lines 11–26) supplies the following reference policy in the above
wire order:

    5000 0 10 50 20 100 80 50 10 2 2 2 500 10000 1000 5000

This is a stock shipped configuration, not a measured runtime
command. The shipped `ini/global.ini` (SHA-256
`e0c0475b835ae86c759157fe31452b379fe52b8811fde18f1f0ae8f8c1849b8c`,
lines 124–126) selects `twt_enable=1`, `b_twt_enable=0`,
`r_twt_enable=0`. These settings do not establish that the current
physical radio advertises the relevant role or negotiated a service
window. Never treat this reference policy as automatic admission.

## 2026-12-10 — deployed Wave7 radio ABI and publication

The deployed stock ath12k.ko (SHA256
0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30)
uses a different radio-command extent from Acer 067. The original
enable function at 0xe748 (size 0xfc) allocates 72 bytes including
the TLV header, writes tag 0x2d5 length 68 at e7c4, PDEV and
sixteen policy words at e7c8/e7d4/e7e0/e7e4. Command 0x3e001
at e7cc/e7dc. The disable function at 0xe850 (size 0xb8)
allocates 8 bytes including TLV header and writes tag 0x2d6
length 4 and PDEV at e8a8; command 0x3e002 at e894/e8a4.
With WMI headers the payloads are 76 and 12 bytes. The exact
binary policy words match the earlier shipped INI reference:
5000 0 10 50 20 100 80 50 10 2 2 2 500 10000 1000 5000.
This is binary encoder evidence, not actual runtime admission.
The archived matching backports wmi.c/wmi.h independently agree.
Stock mac.c BSS_CHANGED_TWT invokes these radio commands when
requester/responder flags change; its handlers log PDEV/status.

Separate RadioCommand (Wave7 fixed) and AcerRadioCommand
(extended vendor) types prevent appending or silently truncating
the wrong flags/reason. Native Transport reserves exact HTC
credits and boot ticket; descriptor failure/cancellation does not
publish radio state. Actual CE batch commit publishes under the
original ingress lock. Raw radio-command bypass is rejected.
Only matching original WMI endpoint/PDEV results advance the
published operation. Unsolicited/prepublication results do not
authorize state; nonzero status/timeout retain the unresolved
selector, and late matching success may reconcile it. A retired
selector cannot be reused without original producer/delivery
fencing: one enable/disable cycle per firmware boot until a
within-boot fence is qualified. Enable requires advertised
requester or responder service. The radio owner is not a
per-dialog install or RF admission owner. Controller methods
use the original ingress/CE mapping owner. No native RF TWT
negotiation or service windows claimed.

Receipt root /home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-twt-341-20261210
contains stock-radio-command-disassembly.txt. No hardware
lease used; critical baseline work retained precedence.

Final Wave7 ABI host run: 107 CE owner and 11 TWT dialog tests
passed. Concrete native AArch64 crate and adapter codegen passed
with managed sccache and stack-size emission: Transport radio
prepare 912 B, controller prepare 752 B, phase 48 B, timeout
80 B, Wave7 encoder 32 B. All new measured frames below 2048 B.
Receipts native-twt-radio-arm64.log and native-twt-radio-stack.txt.

Final strict Clippy passed for both focused targets; all five TWT
CE ingress tests passed again after the test-only helper extraction.

## 2026-12-10 — Original dialog publication and recovery

The native per-radio Dialogs namespace uses caller-owned storage of up
to 255 non-wildcard firmware handles, independent of the shared MAC
authority's recyclable agreement slots. A published handle remains
reserved for the original agreement even after definitive retirement;
each unsequenced operation selector can be published only once on that
handle before a qualified producer fence. An unpublished cancellation
returns the reservation and does not consume selector history. Different
handles have independent outstanding operations. Nudge is not admitted
on WBE14, and invite/remove are not shared agreement actions.

Ingress stamps an owned ACK or fixed result (including the original
sole nested add parameter record when present) under the original WMI
ingress lock. It also retains the original CPU packet and exact extent.
An observation stamped before or at the CE publication boundary cannot
complete the later command, even when processed after the doorbell.
An ACK is never a completion. The result still requires independently
qualified actual negotiation, installation or no-effect evidence; a
status word alone is insufficient. Unsupported result geometry does not
become a candidate. The original shared authority, binding/association
revision, radio, role, VDEV and regulatory admission are revalidated
through CE submission. Ordinary raw CE publication cannot bypass this
authorization. Descriptor failure preserves both owners; cancellation
returns original HTC credit. A retained published agreement prevents
radio disable. A timeout preserves the original unresolved selector.
The final device-drain proof must cover the original boot and the
authority epoch; only already-closed owned agreements are fenced,
leaving unrelated agreements untouched. Old namespaces cannot reopen.

The WBE14 archived PD1 and PD2 disassemblies on Acer, under
firmware/wave7/research/20261202-full-firmware-ghidra/metadata, independently
show the add handlers at b02e1298 and d0302858, and result builders at
b02e1584 and d0302b44. The builders select 24 or 56 bytes including TLV
headers (b02e15d0 and d0302b90); the latter extent includes one nested
parameter record. Both deployed nudge handlers merely log and return.
These are static ABI observations, not proof of actual negotiated RF
service.

Software qualification on pinned nightly-2026-12-03: 111 CE owner and
11 dialog tests passed. Four new CE-path tests exercise early/deferred
events, descriptor failure, ACK versus result, late reconciliation,
independent concurrent agreements, shared-slot reuse without firmware
handle reuse, authority expiry before the real doorbell, credit return,
and exact boot/authority fenced retirement. Native AArch64 codegen
passed using managed sccache with stack-size emission. Measured TWT
controller prepare 1600 B, publish 752 B, complete 1632 B; namespace
reserve 1312 B, cancel 1424 B, timeout 608 B, fenced retirement 48 B.
All these functions are below the 2048 B limit. Unrelated inherited
large frames in UL OFDMA and RX admission remain the responsibility of
the corresponding baseline work. Receipts:
native-twt-dialog-arm64-final.log and native-twt-dialog-stack-final.txt
in the receipt root above.

The discovery-only frontend has no associated VDEV or RF grant. Its
operational successor must retain the original per-radio dialog
namespace, shared authority and ordered ingress dispatch, and supply
independently qualified negotiation evidence. The finite selector
namespace is intentionally not recycled within a boot until firmware
producer/delivery fencing is physically qualified. Repeated
pause/resume cycles on the same handle therefore require that additional
qualification. No hardware lease acquired; native #311 remains the
physical qualification dependency.

## Native route ownership interlock (2026-12-10)

Recovered the archived dialog implementation 53bf1d40 onto e16236cf.
The transport now retains the exact VIF target and peer link for each
prepared or live firmware dialog, separately from the permanent selector
tombstone. Destructive VDEV operations, reassociation and peer deletion
are rejected at preparation and revalidated at publication while the
original route is owned. Unpublished cancellation returns the route;
ACK, timeout and uncertain results do not. Definitive termination
releases the route, but not the selector history. Unrelated VDEVs are
not blocked. Native peer drain and deletion use the same guarded
transport under the original group peer and ingress locks, including
the original upper VIF identity. The enlarged host-only transport
storage is allocated directly in KVBox; no large stack temporary.

Frozen implementation d5f6613782e40b455c6c09f9bb362566baf2d000:
114 CE tests and 11 dialog tests passed, zero failures, and strict
focused all-feature Clippy passed. Native ARM64 probe codegen passed
with managed sccache: peer transition 336 B, transport allocation 32 B,
prepare_peer 320 B, prepare_vdev_payload 432 B, dependency validation
800 B, CE commit 288 B. Largest measured TWT frame 1632 B (limit 2048 B).
Receipts are in the qualification evidence directory
wave7-twt-341-20261210/route-interlock-d5f66137. Temporary objects removed.

Upper callers must finish or fence original TWT ownership before peer
drain/delete, and retain ordered ingress through the original boot.
Operational role dispatch, independently demonstrated negotiation,
service windows, wake/teardown, recovery and power/latency remain the
physical acceptance tranche #428, dependent on native baseline #311.
No hardware lease was acquired for this checkpoint.

Serial publication initially conflicted with concurrent calibration/HTC
changes. Reconciled both independent routes at a3e500d8, retaining the
common HTC payload extent helper. Combined frozen regression passed:
114 CE, 11 TWT and 5 calibration tests, strict focused all-feature
Clippy, and native ARM64 adapter codegen. The measured TWT/peer
frames remain within the 2048 B gate (maximum 1632 B; guard 336 B).
Receipts: wave7-twt-341-20261210/route-interlock-a3e500d8.
