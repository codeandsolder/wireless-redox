# Wave7 sounding and DBR metadata qualification (#254)

## Public schema, independently matched to original target

Qualcomm QSDK 13.0 FW API, branch NHSS.QSDK.13.0.0.6, exact commit
d6cea55b254ce1d500d7c44b569825b5af2ec6fe:

https://github.com/CodeLinaro-mirror/qsdk_platform_vendor_qcom-opensource_wlan_fw-api/tree/d6cea55b254ce1d500d7c44b569825b5af2ec6fe/fw

Three original headers retained on Acer at
`/home/jan/firmware/wave7/research/20261210-dbr-sounding/`:

| Header | SHA256 |
| --- | --- |
| wmi_tlv_defs.h | ded3e8e7308142338686fca5656e651c094111ba7ad4cd51850da667906a5f7c |
| wmi_unified.h | 7b12309fd029e6ae66c66ff7863cb23e7f1a76de797f20e22f6db656482e7651 |
| wmi_services.h | af857ba750bf2ecf1edc762f2b443f7380c69c3a5d6e02ea2258e6968a8a5f52 |

The full TLV enum has no conditional branches; independently evaluate
from reserved/array initial values, following each explicit alias/value.
The resulting 0x2c0/0x2c1/0x2c2/0x2c3/0x2e7/0x491/0x492/0x4ae/0x4af
agree with original host/firmware evidence; 0x4cd agrees with the WBE
module 3 serializer. See #222 and #324 implementation evidence for
original host ELF offsets, instruction addresses and record strides.
This is source evidence for the matching ABI, not proof that any
particular firmware image advertises or executes every feature.

- CV upload tag 0x490, body 28 bytes (32 including TLV).
- CQI upload tag 0x4b5, body 32 bytes (36 including TLV).
- DBR release 0x401c: exact ordered array schema from
  wmi_tlv_defs.h:7327..7333, descriptor, spectral, CV, CQI, Wi-Fi radar.
  Only the array belonging to the selected module is consumed.
  For sounding, original host callback chooses one feedback class per
  release; mixed populations without qualified per-entry association
  remain rejected. Empty or invalid feedback does not imply a failed
  DMA release, and must not be published as a measurement.
- WMI service 369 = standalone sounding (wmi_services.h:622).
  Command 0x1d023, fixed 0x491/12 and MAC array 0x13; completion
  0x1d026, fixed 0x492/12 and u32 array tag 16. The published bandwidth
  selectors are 0/1/2/3/4 = 20/40/80/160/320 MHz; 5..7 reserved.
  Actual negotiated width, peer capabilities and RF authorization
  remain separate gates.
- Module 3 is explicitly Wi-Fi radar (service 400, metadata 0x4cd/40).
  WBE PD1 b01d8774..b01d8778 selects module3, serializer
  b01d87d4..b01d8858; WBE PD2 d01f3d00..d01f3d04. This supersedes
  the earlier unknown-module label. Do not mix with sounding.

## Exact metadata semantics

wmi_unified.h:48723..48932 and original wifi_3_0.ko extraction at
0x3090c..0x30ad4:

CV body words: original validity flag; feedback type; average SNR
extent; differential SNR extent; two MAC words; packed feedback
parameters (Nc bits 0..1, NSS bits 2..3, DDR buffer index 4..5).
Extents are length low16 and offset high16. A zero validity word
may accompany a returned buffer and need not contain a valid peer
address. Never expose its ranges as feedback. Preserve the raw
geometry codes rather than inferring a count or physical phase/power.

CQI body: common average SNR extent, three MAC addresses, flags word.
Active mask bits 0..2; Nc selectors at 3+2*i. OEM extractor at
0x30978 adds 512*i to base offset for actual slot i, not compact
ordinal. Reject duplicate active peer identities and overlapping
extents. Empty active mask is no feedback. Retain reserved flag bits.
Never read outside the original synchronized mapping.

Completion status is the published enumeration 0..9:
success, peer-count, grouping, repeat-count, bandwidth, invalid peer,
invalid VDEV, unsupported MU feedback, DMA not configured, complete
failure. Unknown status remains unknown. Upload count denotes CV
buffers reported uploaded, and each array word denotes the number of
failures in that sounding repetition. Neither is evidence of a
particular observed mapping or a producer fence.

## Acknowledged ring configuration

WMI ring configuration reply 0x401b, fixed 0x2c1/12: PDEV, module,
A_STATUS. Original serializers across stock and WBE:
PD1 b0261c28..b0261c44, PD2 d0284428..d0284444, WBE PD1
b027684c and WBE PD2 d0297a6c..d0297a88. This matches the published
wmi_dma_ring_cfg_rsp_fixed_param declaration at wmi_unified.h:40816.
The portable owner retains the exact prepared geometry and original
radio boot, consumes only a correlated response, preserves a wrong
identity for the correct pending request, and retains raw firmware
failure separately. Request encoding requires an acknowledged
sounding ring for the exact original radio as well as advertised
service 369. No nonce exists on the wire: actual adapter must serialize
the ring/module configuration and preserve the original ingress boot.
The receipt is neither RF permission nor a physical retirement proof.

## Integration and qualification boundary

The corrected shared release parser uses the original tags instead of
a caller-selected synthetic pair. The sounding observation join returns
borrowed raw CV average/differential spans or sparse CQI samples with
exact original peer association/link identity, ingress and descriptor.
No normalized CSI, physical scaling or copies of the original samples.
No duplicate DMA owner is introduced. Invalid or absent feedback does
not consume an observation slot; a returned DMA resource is still
retired by the shared DBR owner independently of this observation.
Status may arrive before or after data; retune/cancel closes logical
observations without releasing DMA.

No hardware changes. Actual feature advertisement, dedicated HTC DBR
service negotiation, physical DMA setup/ACK, safe RF admission,
live commands, non-slot context echo, continuous ring-local reuse,
and native end-to-end export remain dependent on #311 and #222.
An event classifier recognizing 0x1d026 alone does not establish a
firmware command handler. In the four original disassemblies the
common classifier is present, but no direct 0x492000c or 0x4900000/
0x4b50000 immediate constructor was found; indirect construction or
feature omission are both possible. Do not claim active support
without live service advertisement and a qualified transaction.
