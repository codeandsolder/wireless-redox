# Physical oscillator diagnostic qualification (#271)

## Status

The four exact images from [#319's static audit](271-ath12k-implementation.md)
contain the same read-only host unit-test dispatch route to crystal
register-derived and RAM BDF diagnostics. The command encoder and normalized
diagnostic decoder are implemented in `oscillator_trim::diagnostic`.
They are not connected to automatic firmware startup or a public
arbitrary-unit-test interface. Native transport capture and physical
qualification are gated by #311.

## Host and firmware dispatch evidence

OEM host source artifacts on Acer:
`/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/`.
Inspect with llvm-objdump -dr --disassemble-symbols on the original ARM
objects, retaining relocation labels.

- wifi_3_0.ko send_unit_test_cmd_tlv (0x19f6c..0x1a0e0)
  allocates and encodes WMI 0x1f003, fixed TLV 0x147 length 16
  (VDEV, module, word count, diagnostic token), and u32-array
  TLV 0x10. qca_ol.ko ol_ath_fw_unit_test (0x2a70c) uses the
  original VDEV and its physical WMI handle.
- The pinned Linux ath12k wmi.h struct wmi_unit_test_cmd and wmi.c
  ath12k_wmi_send_unit_test_cmd independently establish the same
  fixed fields and u32-array structure.
- The exact crystal dump request is module 67 (0x43), words
  [1, 0, 4]: HALPHY register-dump subcommand, local PHY zero, crystal
  dump selector. The internal operations 0x10a01 and 0x11639 are
  **not** WMI commands. Do not send either as a WMI ID.

The original ELF records for WMI 0x1f003 (file offsets) and the
module table entry (virtual addresses) were checked directly using
the bounded PT_LOAD extractor from extract_rate_tables.py.

| Image | WMI entry file offset | WMI handler | Module 67 entry | Trampoline |
|---|---:|---:|---:|---:|
| Stock PD1 | 0x463308 | b02b7b14 | b04372e8 | b00eb8b4 |
| Stock PD2 | 0x4cbcd0 | d02daea8 | d049a6a8 | d010a678 |
| WBE PD1 | 0x47aa20 | b02cb8b8 | b044c808 | b00ece00 |
| WBE PD2 | 0x4e2418 | d02eca30 | d04af710 | d010a810 |

Each WMI handler checks argument count against the supplied array,
selects the module from a fixed table, narrows VDEV to u8, and
dispatches the argument count and original words. The token is not
passed to the HALPHY diagnostic.

| Image | HALPHY dispatch | Outer table | Subcommand 1 | Inner table | Selector 4 branch | Crystal dump |
|---|---|---|---|---|---|---|
| Stock PD1 | b023c7e8 | b045e378 | b023e820 | b04309b0 | b023e890 | b023e134 |
| Stock PD2 | d025eda0 | d04c6d40 | d0260df4 | d0493d48 | d0260e64 | d0260708 |
| WBE PD1 | b024c524 | b0475a40 | b024e5f8 | b0445720 | b024e668 | b024df0c |
| WBE PD2 | d0269ef0 | d04dd430 | d026bfe0 | d04a85f0 | d026c050 | d026b8f4 |

Outer table index 1 and inner table index 4 reach the crystal dump.
The latter uses the singleton getter with local PHY zero regardless
of the original selector. There is no basis to expose an arbitrary
PHY selector or claim that a VDEV number establishes the physical PHY.

Stock PD2 d0260708..d02607b8 initializes its output buffers, calls
d026b0b8 (0x10a01) for register-derived codes, logs three words,
then calls d026971c with the BDF branch 0x11639 and emits separate
BDF words. The four images have equivalent readback/log control
flow, including zero initialization, unsigned u16 capacitor fields,
signed i16 PPM field, and magnitude for the negative descriptor.
PD2's underlying PHY field extractor d00e3c38..d00e3c74 is
read-only and reads offset 0x2d44ac; the original RMW implementation
is separate. The host command encoder is fixed to the read-only
selector; it exposes no raw address or write argument.

## Normalized diagnostic records

| Image | Namespace | Register dump | BDF nonnegative | BDF negative |
|---|---|---:|---:|---:|
| Stock PD1 | Dictionary ID | 7581 | 7582 | 7583 |
| Stock PD2 | Dictionary ID | 7842 | 7843 | 7844 |
| WBE PD1 | Embedded ordinal | 7075 | 7076 | 7077 |
| WBE PD2 | Embedded ordinal | 7329 | 7330 | 7331 |

All records have three normalized u32 words. Register log contains
dump selector 4, input, output; BDF logs contain input, output and
PPM magnitude. Validate physical widths (PD1 10/9, PD2 10/10) for
register-derived codes; preserve full u16 BDF words separately.
BDF nonnegative magnitude is 0..32767; negative 1..32768.
Embedded WBE ordinals are not yet qualified live dictionary IDs.

The dump initializes buffers to zero and does not check or return
a getter success receipt. BDF and register reports are separate log
messages, not an atomic snapshot. No token, boot, VDEV or PHY identity
is echoed. Therefore the normalized record carries independently
established capture origin and exact profile but cannot become a
Tracker Observation; no synthesized register word, inferred trim
epoch or actual frequency correction follows from these records.

OEM diagnostic ingress: wifi_3_0.ko is_diag_event_tlv at 0x14298
recognizes WMI event 0x1d011. Its diag_fw_handler forwards a byte
array (maximum 1500 bytes) to the OEM diagnostic netlink consumer.
qca_ol.ko wmi_diag_connect_pdev_htc_service at 0xa12c4 connects
HTC service 0x107 to wmi_control_diag_rx; the stock Linux ath12k
wmi_diag_event only exports a raw trace event. The precise target
diagnostic envelope, service negotiation, raw capture, log namespace
and live request attribution remain to qualify. Do not assume the
standard WMI endpoint supplies the same log stream or synthesize
a receipt from TX publication.

## Physical inventory and next acceptance

Exclusive lease wr-oscillator-20261210-1337 / lease.iEc8L4c9:
stock OpenWrt 6.18.64, boot b916552d-0815-4b7b-b39b-0a49020f2117,
two ath12k debugfs device directories; MLD AP remained on 2412 MHz
20 MHz and 5975 MHz 160 MHz. Neither wifitool nor iwpriv was
available; no dedicated crystal or generic unit-test diagnostic
debugfs file was exposed. Used existing wave7-openwrt SSH alias.
No firmware commands, register access, module changes, association
or RF configuration changes were made. Lease released immediately;
a second queued passive inspection was canceled to avoid interfering
with the critical-path hardware worker.

Native acceptance needs exact image and boot-qualified diagnostic
service/event capture, proven mapping of local PHY zero, validated
VDEV owner, confirmation of actual getter success and independent
measurement of frequency/clock ratio. Preserve capture gaps and
discontinuities. Never infer physical clock accuracy from equal
register log values, RAM BDF, nominal LUT, or digital CFO.

## Verification

Focused hosted tests: 8 original trim/epoch tests and 5 new
diagnostic integration tests (13/13). Exact fixed 40-byte encoder
vector on each image profile; reject VDEV truncation, cross-radio/
boot/chip, wrong namespace, unknown descriptors, wrong word counts,
invalid dump selector and capacitor/magnitude limits. Valid zero
logs remain reports rather than verified physical observations.
Strict targeted Clippy (library, both test targets, all features,
-D warnings) passes. No hardware trim or clock response claimed.

Reproduction: Acer
`/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/`
for four *-llvm-disassembly.txt, *.xrefs.tsv and descriptors;
`/home/jan/firmware/wave7/research/20261206-phy-rate-calibration/extract_rate_tables.py`
for PROFILES/read_segment. Exact digests are in the #319 document.
