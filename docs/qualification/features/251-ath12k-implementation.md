# Qualcomm OBSS-PD and SRG control (#333, physical parent #251)

## Software interface

The native ath12k control module uses the existing cfg80211 spatial-reuse
budget and regulatory owner (#250), not a parallel RF authorization model.
Both independent class thresholds and actual enforced power must be
authorized for every live TX VDEV on a physical radio. Membership and
enable masks are distinct: SRG enables must be subsets of advertised
membership; the non-SRG mask is interpreted only after SRG classification.
Color zero is not qualified colored-BSS evidence. Inactive classes cannot
have enabled masks. A VDEV range requires power and authority for every
candidate offset, not just its maximum.

A typed HTC command validates the acknowledged boot, actual service map
and live VDEV incarnations. Raw WMI admission rejects all owned commands
and relevant PDEV parameters. The VDEV revision guards reservations
against intervening lifecycle transitions; regulatory revocation and
monitor activation also invalidate active SR publication. The physical
owner retains the power/RF fence through CE publication and firmware
ordering. Cancel any HTC reservation before retiring its update attempt.

The radio-wide transaction orders disable, six maps (when SRG is
qualified), AC control, SR prohibit and final enable. It reauthorizes
all live links before each non-disable stage and requires the original
stage receipt. Ambiguity faults the update; the physical adapter must
disable/fence/reset before retry. Completed ordering is not applied
hardware state. The default-range command is a codec only: a current
RF grant cannot authorize future roaming or AP initialization on an
unknown channel.

## Exact wire profiles and provenance

All words are little endian. WMI IDs include the four-byte WMI message
header separately from the TLV header.

| WMI ID | TLV tag/length | Payload |
| --- | --- | --- |
| 0x40001 | 0x2ef/16 | enable, min, max, VDEV |
| 0x40001 | 0x2ef/20 | zero PDEV, enable, min, max, VDEV |
| 0x40002 | 0x2f6/12 | signed dBm min, max, AP (1) or STA (2) |
| 0x403b, 0x403c | 0x37b, 0x37c /12 | target PDEV, membership low/high |
| 0x403d–0x4040 | 0x381–0x384 /12 | target PDEV, enable low/high |
| 0x4003 | 0x52/12 | target PDEV, parameter, value |

Pinned Linux 6.18.64 ath12k/wmi.h and wmi.c and pinned OpenWrt
backports 7.2 (archive SHA256
6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454):
wmi.c spatial-reuse encoders and ath12k_wmi_build_obss_pd, mac.c
ath12k_mac_config_obss_pd, wmi.h service and parameter enums.
Service 162 is OBSS-PD; 249 selects signed absolute dBm and SRG/SRP
bitmaps. Without 249 the qualified non-SRG convention is relative to
the firmware detector's actual noise floor. PDEV parameter 0xbc
contains non-SRG byte 0, SRG byte 1, bit 29 dBm, bit 30 SRG enable,
bit 31 non-SRG enable; zero disables. Parameters 0xbe and 0xc6 are AC
mask and the HE-SIG-A value-15 control, respectively.

The X7 stock wifi_3_0.ko (SHA256
a702bb20a0c3f1343bd8a30c4fa219a81fda8adc1579ba445e8e03c712fde69f,
build ID c3aeb11dddacc6f65d008e9a8ef17d00c1b5eb50) provides independent
compact layout evidence at .text 0x1715c, default at 0x170c0, and
six bitmap encoder entry points 0x16ffc, 0x16f38, 0x16e74, 0x16db0,
0x16cec, 0x16c28. Its qca_ol.ko callers at 0x86508 and 0x84e70
copy offset fields into the compact VDEV command. This is corroboration,
not a new measurement of Wave 7 stock 067. The older public Qualcomm
WMI declaration (Android msm commit
1dc4d80f6bae00ec0cfdd8012eca4fc43d97287d, wmi_unified.h) documents
signed dBm compact/default ranges and STA/AP default type.
The pinned Linux encoder uses HE offsets with the zero PDEV field.
The firmware capability owner explicitly selects the proven ABI;
service bits alone do not choose VDEV layout or units.

## Verification

Focused regression tests cover independent fixed wire words, all 384
individual bitmap-bit positions, service gating, class/group/identity
constraints, actual shared power authority, revoked grants, range
boundaries, ordered state, cancellation, stale receipts, ambiguous
completion and raw WMI bypass rejection.

An independent C executable extracted the original
ath12k_wmi_build_obss_pd function, argument struct and three flag
definitions from the pinned backports. Using its caller's zero disable
word, it enumerated non-SRG and SRG absent/offset 0..20 in nested order
(484 words), then non-SRG-only absent/offset 0..20 at -95 dBm (22 words).
The FNV-1a 64-bit digest of all 506 little-endian words is
2d164ec48c98d0c8. The persistent Rust regression reproduces that digest.
The oracle was compiled with the managed sccache C wrapper; no alternate
runtime C implementation is retained.

## Physical parent qualification

Select the exact firmware profile using the target evidence for each
IPQ5332/QCN6432 boot; confirm effective range units and PDEV mapping,
firmware ordering barriers and actual enforced TXOP power and applied
state. Verify mixed-BSS traffic, detector classification, transition
fencing, teardown and recovery on hardware. Until then neither physical
feature support nor effective reuse is inferred from wire encoding,
service discovery, simulation or ordered CE completion.

## ARM64 build evidence

The exact managed 6.18.64 ARM64 kernel Kbuild command built and linked
wireless_redox_probe.o, including wireless_ath12k.o and the shared native
wireless_cfg80211.o. ELF machine is AArch64; the linked object has no
undefined unsupported wide-integer arithmetic helper. The complete
module attempt reached modpost but could not resolve the existing
C cfg80211/wiphy helper imports with CONFIG_CFG80211 unset (native
configuration). This is a production probe composition dependency
reported to #265, not an additional import introduced by spatial reuse.
No kernel configuration was changed and no module was loaded.
